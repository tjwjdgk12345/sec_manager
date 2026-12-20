"""전문가 에이전트용 원시 관측 도구 (프리미티브).

멀티에이전트 설계의 핵심: 도구는 "취약하다/아니다" 판정을 돌려주지 않고,
**관측값(반영됐나·오류났나·응답 길이/시간·상태코드)**만 돌려준다.
그 관측을 보고 "다음에 뭘 시도할지, 취약한지"를 판단하는 건 LLM(전문가)의 몫이다.

  - xss_probe  : 주어진 '컨텍스트 탈출 접두(prefix)' + 표준 실행 프로브를 주입하고
                 DOM 파싱/스크립트 실행 여부를 관측 (브라우저 세션 필요)
  - sql_probe  : 주어진 값을 파라미터에 넣어 보내고 상태/길이/오류/시간을 관측
  - http_as    : 주어진 쿠키 토큰으로 URL 을 요청해 상태/길이/본문 일부를 관측 (IDOR용)
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

import requests

from ..agent.tools import ToolRegistry
from ..detectors import xss_oracle
from ..detectors.sqli import _DB_ERRORS, _summarize_response


def _url_with_param(url: str, param: str, value: str, raw_encoded: bool = False) -> str:
    """param=value 를 쿼리에 얹는다. raw_encoded=True 면 value 를 **이미 와이어 인코딩된 문자열**로
    보고 quote() 없이 그대로 삽입한다 — 와이드바이트(%BF%27)·이중인코딩(%2527) 같은 인코딩-우회
    페이로드는 quote() 를 거치면 %→%25 로 뭉개지거나 raw 바이트를 못 만들기 때문(다른 param 은 유지)."""
    p = urlsplit(url)
    if raw_encoded and not p.fragment:
        # 우리 param 만 raw 삽입, 나머지는 정상 인코딩 유지
        parts = []
        seen = False
        for k, v in parse_qsl(p.query, keep_blank_values=True):
            if k == param:
                parts.append(f"{quote(k, safe='')}={value}"); seen = True
            else:
                parts.append(f"{quote(k, safe='')}={quote(str(v), safe='')}")
        if not seen:
            parts.append(f"{quote(param, safe='')}={value}")
        return urlunsplit((p.scheme, p.netloc, p.path, "&".join(parts), ""))
    if p.fragment:
        # SPA 해시 라우트(#/search?q=): 파라미터는 fragment 의 쿼리스트링에 '교체'로 얹는다
        #   (기존 q 가 있으면 덮어씀 — append 하면 q=1&q=PAYLOAD 중복으로 페이로드 무시됨).
        frag = p.fragment
        route, _, fq = frag.partition("?")
        items = dict(parse_qsl(fq, keep_blank_values=True))
        items[param] = value
        new_frag = route + "?" + "&".join(
            f"{k}={quote(str(v), safe='')}" for k, v in items.items())
        return urlunsplit((p.scheme, p.netloc, p.path, p.query, new_frag))
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))


def _url_with_path_segment(url: str, value: str) -> str:
    """경로 반사(PHP_SELF 류): 스크립트 경로 뒤에 값을 경로 세그먼트로 덧붙인다.

    서버가 요청 경로(PHP_SELF/REQUEST_URI)를 응답에 반사하는 채널 — 쿼리 파라미터가 아니라
    '경로 자체'가 입력이다. 쿼리/프래그먼트는 보존하고, 값은 경로 세그먼트로 URL 인코딩한다
    (브라우저가 요청, 서버가 디코드해 반사 → 특수문자가 HTML 로 되살아나 실행).

    `/` 는 인코딩하지 않는다(safe="/"): Apache 기본값 AllowEncodedSlashes Off 는 경로 안의
    %2F 를 404 로 거부하므로, 페이로드의 닫는태그(`</script>` 등) 슬래시를 %2F 로 바꾸면 PATH_INFO
    라우팅이 깨져 PHP_SELF 반사에 도달조차 못 한다. 리터럴 `/` 는 PATH_INFO 로 전달돼 그대로 반사됨.
    """
    p = urlsplit(url)
    base_path = p.path if p.path.endswith("/") else p.path + "/"
    return urlunsplit((p.scheme, p.netloc, base_path + quote(value, safe="/"), p.query, p.fragment))


def _sqli_request(target: Any, value: str, cookies: dict | None = None,
                  raw_encoded: bool = False):
    """바인딩된 타깃의 kind 에 맞게 값을 주입해 요청. query/form_body/json_body 지원.

    LLM 은 '무슨 값'만 정하고 '어디에(어느 URL/param, 쿼리냐 본문이냐)'는 코드가 고정 —
    이로써 엉뚱한 엔드포인트/본문 미주입 같은 브리틀한 결합을 구조적으로 제거한다.
    raw_encoded=True 면 value 를 **이미 와이어 인코딩된 문자열**로 보고 quote() 우회로 전송한다
    (인코딩-우회 SQLi 탐지용 — 와이드바이트/이중인코딩. json_body 는 raw 미지원).
    """
    kind = getattr(target, "kind", "query") or "query"
    method = (getattr(target, "method", "GET") or "GET").upper()
    ck = cookies or None   # 로그인-게이트 앱(bWAPP 류): 세션 쿠키 없으면 302 → 취약페이지 미도달
    if kind == "json_body":
        body = dict(getattr(target, "body_template", None) or {})
        body[target.param] = value
        return requests.request(method if method != "GET" else "POST",
                                target.url, json=body, cookies=ck, timeout=10)
    if kind in ("form_body", "form"):
        # urlencoded POST 본문 주입(나머지 필드는 틀 유지) — GET 로 보내면 폼 핸들러 미도달
        body = dict(getattr(target, "body_template", None) or {})
        if raw_encoded:
            # 우리 param 만 raw 삽입한 본문 문자열을 직접 구성(requests 는 str data 를 재인코딩 안 함)
            parts = [f"{quote(str(k), safe='')}={quote(str(v), safe='')}"
                     for k, v in body.items() if k != target.param]
            parts.append(f"{quote(str(target.param), safe='')}={value}")
            return requests.request(
                method if method != "GET" else "POST", target.url, data="&".join(parts),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                cookies=ck, timeout=10)
        body[target.param] = value
        return requests.request(method if method != "GET" else "POST",
                                target.url, data=body, cookies=ck, timeout=10)
    # 기본: 쿼리 파라미터(GET)
    return requests.get(_url_with_param(target.url, target.param, value, raw_encoded),
                        cookies=ck, timeout=10)


def _observe(r, value: str) -> dict[str, Any]:
    low = r.text.lower()
    hit = next((s for s in _DB_ERRORS if s in low), None)
    return {
        "value": value, "status": r.status_code, "length": len(r.text),
        "db_error": hit,
        # 정제된 핵심 한 줄 — 에이전트가 raw 본문 대신 신호를 바로 보게(판정 품질↑).
        "summary": _summarize_response(r.text),
        "body_excerpt": r.text[:120].replace("\n", " "),
    }


# --- XSS 전문가 도구 --------------------------------------------------------

def _xss_observe(session: Any, inject_url: str, probe, prefix: str) -> dict[str, Any]:
    """공용 XSS 오라클(drive_and_observe)로 관찰 — SPA 해시라우트면 라우터 구동+폴링, 아니면 단발.

    이전엔 단발 session.get 만 써서 SPA 비동기 렌더(예: `#/search?q=`)를 놓칠 수 있었다.
    반사형 탐지기(XSSDetector)와 **같은 오라클**을 타므로 판정 일관·SPA 리콜 동일.
    """
    try:
        res = xss_oracle.drive_and_observe(session.driver, inject_url, probe)
    except Exception as exc:  # noqa: BLE001
        return {"error": str(exc)[:160]}
    return {
        "prefix": prefix,
        "reflected": bool(res.reflected_raw or res.parsed or res.executed),
        "dom_parsed": res.parsed,
        "executed": res.executed,
    }


def build_xss_tools(session: Any, target: Any = None) -> ToolRegistry:
    """XSS 관측 도구. target 을 주면 그 타깃(url/param)에 바인딩된 xss_probe(prefix) 노출.

    각 prefix 로 **다중 실행 벡터**(img/svg/input/script, 모두 같은 window 마커) 페이로드를
    만들어 한 번에 주입 → 단일 벡터(img onerror) 필터에도 실행형 리콜 유지(xss_oracle.build_probe).
    """
    reg = ToolRegistry()

    if target is not None:
        @reg.register(
            name="xss_probe",
            description=(
                f"고정된 반영 지점({target.url} [{target.param}])에 컨텍스트 탈출 접두(prefix)를 "
                "주면 고유 태그+실행 프로브를 붙여 주입하고 reflected/dom_parsed/executed 를 관측한다. "
                "URL/파라미터는 고정이니 prefix 만 정하라(빈문자열, \", ', \"'>, </title> 등)."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "prefix": {"type": "string", "description": "컨텍스트 탈출용 접두 문자열"},
                },
                "required": ["prefix"],
            },
        )
        def xss_probe(prefix: str) -> dict[str, Any]:
            probe = xss_oracle.build_probe(prefix)
            k = getattr(target, "kind", "query") or "query"
            drv = session.driver
            # 비-query 반사 채널(헤더·쿠키): 페이로드를 그 채널에 넣고 '맨 URL' 로드 → 실행 오라클
            # 공유(_xss_observe 는 채널 무관, window 마커만 봄) → 0-FP 유지.
            if k == "header":   # 헤더 반사 (CDP, 문자 제약 없음)
                # Referer 는 navigation referrer 라 setExtraHTTPHeaders 로 안 덮인다(브라우저가
                # referrer 정책으로 덮어씀) → Page.navigate 의 referrer 파라미터로 설정 후 현재
                # 페이지 관측. 그 외(User-Agent/커스텀/X-Forwarded-For)는 setExtraHTTPHeaders.
                if (target.param or "").lower() == "referer":
                    # 브라우저는 임의값(비-URL) Referer 를 안 보냄(Page.navigate referrer 도 버림).
                    # → requests 로 Referer 헤더에 페이로드 실어 응답 HTML 획득 후, 그 HTML 을
                    #   브라우저에 렌더해 실행 확인. 응답에 인라인-스크립트 차단 CSP 가 있으면 실제
                    #   페이지서도 실행 안 되므로 미확정(0-FP 보존).
                    import base64 as _b64
                    import time as _t
                    # 직전 probe 가 data: 페이지를 렌더했으면 get_cookies 가 빈 값(다른 origin)이라
                    # 비로그인 요청이 된다(재프로브가 항상 미재현으로 떨어지던 원인, 2026-12-20).
                    # → 대상 origin 으로 먼저 돌아가 세션 쿠키를 읽는다.
                    try:
                        if not (drv.current_url or "").startswith(("http://", "https://")):
                            _p = urlsplit(target.url)
                            drv.get(urlunsplit((_p.scheme, _p.netloc, "/", "", "")))
                    except Exception:  # noqa: BLE001
                        pass
                    ck = {c["name"]: c["value"] for c in (drv.get_cookies() or [])}
                    try:
                        rr = requests.get(target.url, headers={"Referer": probe.payload},
                                          cookies=ck, timeout=10)
                    except Exception as exc:  # noqa: BLE001
                        return {"prefix": prefix, "error": f"requests Referer 실패: {str(exc)[:80]}"}
                    csp = (rr.headers.get("Content-Security-Policy", "") or "").lower()
                    if "script-src" in csp and "unsafe-inline" not in csp:
                        return {"prefix": prefix, "reflected": probe.marker in rr.text,
                                "dom_parsed": False, "executed": False, "note": "CSP 인라인차단→미확정"}
                    try:
                        drv.get("data:text/html;base64," +
                                _b64.b64encode(rr.text.encode("utf-8", "ignore")).decode())
                        _t.sleep(0.5)
                        r = xss_oracle.observe(drv, probe)
                    except Exception as exc:  # noqa: BLE001
                        return {"prefix": prefix, "error": f"render 실패: {str(exc)[:80]}"}
                    return {"prefix": prefix,
                            "reflected": bool(r.reflected_raw or r.parsed or r.executed),
                            "dom_parsed": r.parsed, "executed": r.executed}
                try:
                    drv.execute_cdp_cmd("Network.enable", {})
                    drv.execute_cdp_cmd("Network.setExtraHTTPHeaders",
                                        {"headers": {target.param: probe.payload}})
                except Exception as exc:  # noqa: BLE001
                    return {"prefix": prefix, "error": f"CDP 헤더 설정 실패: {str(exc)[:80]}"}
                res = _xss_observe(session, target.url, probe, prefix)
                try:    # 다음 probe 로 헤더가 새지 않게 해제
                    drv.execute_cdp_cmd("Network.setExtraHTTPHeaders", {"headers": {}})
                except Exception:  # noqa: BLE001
                    pass
                return res
            if k == "cookie":   # 쿠키 반사 (값 문자 제약: ;,공백," → 일부 prefix 미주입 가능)
                p = urlsplit(target.url)
                origin = urlunsplit((p.scheme, p.netloc, "/", "", ""))
                try:
                    drv.get(origin)                 # 쿠키 설정엔 같은 도메인 선방문 필요
                    try:
                        drv.delete_cookie(target.param)
                    except Exception:  # noqa: BLE001
                        pass
                    drv.add_cookie({"name": target.param, "value": probe.payload, "path": "/"})
                except Exception as exc:  # noqa: BLE001
                    return {"prefix": prefix, "reflected": False, "dom_parsed": False,
                            "executed": False, "note": f"쿠키 설정 실패(값 제약): {str(exc)[:60]}"}
                return _xss_observe(session, target.url, probe, prefix)
            if k == "form":
                # POST 폼 반사 XSS: **라이브 폼을 브라우저로 제출**(페이지 로드 → 대상 필드에 페이로드 →
                # 제출버튼 클릭) → 결과 페이지 실행 관측. recon body_template 이 불완전(제출버튼·select
                # 누락)해도 라이브 폼은 모든 필드/세션 보안레벨/게이트 버튼을 갖춰 핸들러에 도달한다.
                # 0-FP: 실행 오라클(window 마커)만 최종 확정(헤더/쿼리 채널과 동일 게이트).
                import time as _t

                from selenium.webdriver.common.by import By
                page = getattr(target, "page_url", None) or target.url
                try:
                    drv.get(page)
                    field = drv.find_element(By.NAME, target.param)
                    field.clear()
                    field.send_keys(probe.payload)
                    # 형제 빈 텍스트 필드를 benign 값으로 채운다 — 핸들러가 전 필드 비어있지 않아야 반사하는
                    # 폼(bWAPP 'Welcome first last' 류)에서 대상만 채우면 반사 안 됨. + 제출 컨트롤 클릭
                    # (버튼 name=value 가 본문에 실려 isset($_POST['form']) 게이트 통과); 없으면 form.submit().
                    drv.execute_script(
                        "var t=arguments[0]; var f=t.form; if(!f){return;}"
                        "for (var el of f.elements){ if(el!==t && el.name && !el.value &&"
                        " /^(text|textarea|email|search|url|tel|)$/i.test(el.type||'')){el.value='wva';} }"
                        "var b=f.querySelector('button[type=submit],input[type=submit],"
                        "input[type=image],button:not([type])');"
                        "if(b){b.click();}else{f.submit();}", field)
                    _t.sleep(0.6)
                    r = xss_oracle.observe(drv, probe)
                except Exception as exc:  # noqa: BLE001
                    return {"prefix": prefix, "error": f"폼 제출 실패: {str(exc)[:80]}"}
                return {"prefix": prefix,
                        "reflected": bool(r.reflected_raw or r.parsed or r.executed),
                        "dom_parsed": r.parsed, "executed": r.executed}
            # kind-aware URL 주입: path_self(PHP_SELF 류)는 '경로'에, 그 외는 쿼리 파라미터에.
            if k == "path_self":
                inject_url = _url_with_path_segment(target.url, probe.payload)
            else:
                inject_url = _url_with_param(target.url, target.param, probe.payload)
            return _xss_observe(session, inject_url, probe, prefix)

        return reg

    @reg.register(
        name="xss_probe",
        description=(
            "반영 위치의 컨텍스트를 깨기 위한 '접두 문자열(prefix)'을 주면, 그 뒤에 "
            "고유 태그와 실행 프로브(img onerror)를 붙여 주입하고 결과를 관측한다. "
            "reflected(응답에 등장), dom_parsed(태그로 파싱됨), executed(스크립트 실행됨)를 돌려준다. "
            "다양한 prefix(빈문자열, \", ', \"'>, </title> 등)를 시도해 실행을 유도하라."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "prefix": {"type": "string", "description": "컨텍스트 탈출용 접두 문자열"},
            },
            "required": ["url", "param", "prefix"],
        },
    )
    def xss_probe(url: str, param: str, prefix: str) -> dict[str, Any]:
        probe = xss_oracle.build_probe(prefix)
        return _xss_observe(session, _url_with_param(url, param, probe.payload),
                            probe, prefix)

    return reg


# --- SQLi 전문가 도구 -------------------------------------------------------

def build_sqli_tools(target: Any = None, cookies: dict | None = None) -> ToolRegistry:
    """SQLi 관측 도구.

    target 을 주면 **그 타깃에 바인딩**된 sql_probe(value) 를 노출한다 — URL/param/kind
    (쿼리냐 json_body 냐)는 코드가 고정하고 LLM 은 값만 정한다(브리틀 결합 제거,
    본문 주입도 자동). target 이 없으면 기존 sql_probe(url, param, value) 로 동작.
    cookies: 인증 세션 쿠키(로그인-게이트 앱에서 취약 페이지 도달용 — 없으면 302 리다이렉트).
    """
    reg = ToolRegistry()

    if target is not None:
        ep = f"{(target.method or 'GET').upper()} {target.url} [{target.param}/{target.kind}]"

        @reg.register(
            name="sql_probe",
            description=(
                f"고정된 주입 지점({ep})에 주어진 값을 넣어 요청하고 관측값을 돌려준다: "
                "status, length, db_error, body_excerpt. URL/파라미터/본문위치는 고정이니 "
                "value(페이로드)만 정하라. 기준값과 변형값(1, 1', \"1 AND 1=1\", "
                "\"1 AND 1=2\", ' OR 1=1-- 등)을 보내 비교하라."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "value": {"type": "string", "description": "주입할 값/페이로드"},
                    "raw_encoded": {"type": "boolean", "description":
                                    "값이 이미 와이어 인코딩됐으면 true(인코딩-우회 페이로드 전송용)"},
                },
                "required": ["value"],
            },
        )
        def sql_probe(value: str, raw_encoded: bool = False) -> dict[str, Any]:
            t0 = time.monotonic()
            try:
                r = _sqli_request(target, value, cookies, raw_encoded)
            except Exception as exc:  # noqa: BLE001
                return {"error": str(exc)[:160]}
            out = _observe(r, value)
            out["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
            return out

        return reg

    @reg.register(
        name="sql_probe",
        description=(
            "쿼리 파라미터에 주어진 값을 넣어 요청하고 관측값을 돌려준다: status(상태코드), "
            "length(본문 길이), elapsed_ms(응답시간), db_error(DB 오류 문자열 감지 여부), "
            "body_excerpt(본문 일부). 기준값과 변형값(예: 1, 1', \"1 AND 1=1\", \"1 AND 1=2\", "
            "공백을 /**/로 바꾼 변형)을 보내 비교하라."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "value": {"type": "string", "description": "파라미터에 넣을 값/페이로드"},
            },
            "required": ["url", "param", "value"],
        },
    )
    def sql_probe(url: str, param: str, value: str) -> dict[str, Any]:
        full = _url_with_param(url, param, value)
        t0 = time.monotonic()
        try:
            r = requests.get(full, cookies=cookies or None, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:160]}
        out = _observe(r, value)
        out["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        return out

    return reg


# --- IDOR 전문가 도구 -------------------------------------------------------

def build_idor_tools() -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        name="http_as",
        description=(
            "주어진 쿠키 토큰으로 URL 을 GET 요청해 관측값을 돌려준다: status, length, "
            "body_excerpt. 같은 객체 URL 을 서로 다른 계정 토큰으로 요청해 비교하라 "
            "(공격자 토큰으로 피해자 객체가 나오면 IDOR)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "token": {"type": "string", "description": "쿠키 token 값 (예: tokenA / tokenB)"},
            },
            "required": ["url", "token"],
        },
    )
    def http_as(url: str, token: str) -> dict[str, Any]:
        try:
            r = requests.get(url, cookies={"token": token}, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:160]}
        return {
            "token": token,
            "status": r.status_code,
            "length": len(r.text),
            "body_excerpt": r.text[:160].replace("\n", " "),
        }

    return reg
