"""관리자(권한 오라클) 인증 상태로 재크롤해 '관리자 전용' API 표면을 관측 (수직 IDOR 후보 확장).

익명 크롤은 보호 라우트/관리자 네비게이션을 밟지 못해 admin GET 엔드포인트(사용자 목록·인증
상세·관리 설정 등)를 **관측하지 못한다**. 그래서 수직 IDOR 패스가 검사할 '권한 전용 리소스'
후보가 비어 전체 스캔에선 0건이 됐다(로직은 정상, 표면 커버리지 한계).

해결: 관리자 베어러 토큰을 브라우저 스토리지에 주입하고 **같은 크롤러**로 재방문하면, 관리자
UI 가 스스로 발사하는 XHR 로 그 표면이 드러난다. 발견된 GET API 경로를 수직 IDOR 후보로 넘긴다.

범용(앱 비과적합):
  - 관리자 라우트를 하드코딩하지 않는다 — PageExplorer 가 로그인 상태에서 '보이게 된' 관리자
    네비게이션 링크를 따라가며 자연히 관리자 뷰를 밟는다.
  - 토큰 저장 키도 앱마다 달라 흔한 JWT 키 다수에 주입(SPA 베어러 토큰 관례).

안전: **수동적 관측만** — 관리자 세션으로 폼을 제출하거나 액션 버튼을 누르거나 상태를 바꾸지
않는다(FormExerciser/액션버튼 미실행 → 파괴 안전). **인가된 테스트 대상에만** 사용한다.
"""

from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from ..browser.explorer import PageExplorer
from ..browser.network import NetworkCollector
from ..browser.session import BrowserSession

# 정적 자원(주입면 아님) — 후보에서 제외.
_STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
           ".woff", ".woff2", ".ttf", ".map", ".json")

# 흔한 JWT 저장 키(범용) — 앱마다 키가 달라 다수 후보에 주입(SPA 베어러 토큰 관례).
_TOKEN_KEYS = ("token", "access_token", "jwt", "id_token", "auth_token",
               "bearer", "bToken", "authentication")

# 토큰을 local/sessionStorage 양쪽의 여러 관례 키에 심는다(앱 부팅 때 읽도록).
_INJECT_JS = """
var t = arguments[0], keys = arguments[1];
for (var i = 0; i < keys.length; i++) {
  try { window.localStorage.setItem(keys[i], t); } catch (e) {}
  try { window.sessionStorage.setItem(keys[i], t); } catch (e) {}
}
return true;
"""


def _token_of(admin: Any) -> str:
    """admin 컨텍스트에서 베어러 토큰 추출(.token 우선, 없으면 Authorization 헤더)."""
    token = getattr(admin, "token", "") or ""
    if token:
        return str(token)
    hdr = getattr(admin, "headers", {}) or {}
    auth = hdr.get("Authorization") or hdr.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth.split(" ", 1)[1]
    return auth or ""


def _norm_candidates(base_url: str, api_endpoints: list[dict], scope_host: str) -> list[str]:
    """관측된 GET API 엔드포인트 → 정규화된 절대 URL 후보(정적/소켓 제외, 중복 제거).

    _vertical_candidates 와 동일 규약: query/fragment 제거, path 기준 유일. 순수 함수(테스트용)."""
    base = urlsplit(base_url)
    netloc = base.netloc or ((base.hostname or "") + (f":{base.port}" if base.port else ""))
    seen: set = set()
    out: list[str] = []
    for ep in api_endpoints:
        if (ep.get("method") or "GET").upper() != "GET":
            continue
        path = ep.get("path") or ""
        if not path or path.lower().endswith(_STATIC) or "socket.io" in path:
            continue
        url = urlunsplit((base.scheme, netloc,
                          path if path.startswith("/") else "/" + path, "", ""))
        if url in seen:
            continue
        seen.add(url)
        out.append(url)
    return out


def _declared_routes(session: Any, base_url: str, scope: str, limit: int = 30) -> list[str]:
    """앱이 JS 번들에 선언한 SPA 라우트 경로 목록(범용 — 앱의 라우트 테이블에서 수확).

    브라우저에 로드된 스크립트 URL을 모아 본문을 내려받고 harvest_js 로 `path:'...'` 라우트를
    추출한다. 관리자 라우트 하드코딩 없이 '그 앱이 실제로 가진 뷰'만 방문 대상으로 삼는다.
    limit: 상한(알파벳 정렬이라 't'로 시작하는 track-result 등이 잘리지 않게 호출측이 조정).
    """
    try:
        from .js_analyzer import fetch_js, harvest_js
    except Exception:  # noqa: BLE001
        return []
    try:
        urls = session.driver.execute_script(
            "return performance.getEntriesByType('resource')"
            ".map(function(e){return e.name;}).filter(function(u){return /\\.js(\\?|$)/.test(u);});")
    except Exception:  # noqa: BLE001
        urls = []
    urls = [u for u in (urls or []) if (urlsplit(u).hostname or "").lower() == scope]
    if not urls:
        return []
    cookies = {}
    try:
        cookies = {c["name"]: c["value"] for c in session.driver.get_cookies()}
    except Exception:  # noqa: BLE001
        pass
    try:
        texts = fetch_js(urls[:12], cookies=cookies, scope_host=scope)
        routes = sorted(harvest_js(texts).routes)
    except Exception:  # noqa: BLE001
        return []
    # 파라미터/보간 토큰이 박힌 라우트는 제외(구체 값 없이는 뷰가 안 뜸): ':id', '*', '${..}'. 상한.
    _BAD = (":", "*", "$", "{", "}", "(", ")", "?")
    return [r for r in routes if not any(c in r for c in _BAD)][:limit]


def _drive_declared_routes(session: Any, col: Any, base_url: str, scope: str,
                           settle: float, verbose: bool) -> None:
    """선언된 SPA 라우트들을 admin 상태로 직접 방문해 각 뷰의 XHR을 관측(수동)."""
    routes = _declared_routes(session, base_url, scope)
    if not routes:
        return
    if verbose:
        print(f"    [admin recon] 선언된 SPA 라우트 {len(routes)}개 admin 방문")
    root = base_url.rstrip("/")
    for route in routes:
        url = f"{root}/#{route if route.startswith('/') else '/' + route}"
        try:
            session.driver.get(url)
            time.sleep(min(settle, 2.0))
            col.collect()
        except Exception:  # noqa: BLE001 - 한 라우트 실패가 전체를 막지 않도록
            continue


def admin_recon_endpoints(
    base_url: str,
    admin: Any,
    scope_host: str | None = None,
    max_pages: int = 14,
    max_depth: int = 2,
    settle: float = 2.0,
    headless: bool = True,
    verbose: bool = True,
) -> list[str]:
    """관리자 토큰을 주입하고 재크롤해 관측된 관리자 GET API 엔드포인트(절대 URL)를 반환.

    관측만 하므로 FormExerciser/액션버튼은 돌리지 않는다. 실패(토큰 없음/크롤 예외) 시 빈 리스트.
    """
    token = _token_of(admin)
    if not token:
        if verbose:
            print("    [admin recon] 관리자 토큰 없음 → 건너뜀")
        return []
    scope = (scope_host or urlsplit(base_url).hostname or "").lower()
    try:
        with BrowserSession(headless=headless) as session:
            col = NetworkCollector(session, scope_host=scope)
            # 토큰을 origin 스토리지에 심고(앱이 부팅 때 읽도록) 재크롤.
            try:
                session.get(base_url)
                time.sleep(min(settle, 2.0))
                session.driver.execute_script(_INJECT_JS, token, list(_TOKEN_KEYS))
            except Exception:  # noqa: BLE001 - 주입 실패해도 크롤은 시도
                pass

            def _after(profile: Any) -> None:
                # 각 방문 직후 네트워크만 수집(수동 관측). 안착 대기로 지연 XHR 포착.
                try:
                    time.sleep(min(settle, 2.0))
                    col.collect()
                except Exception:  # noqa: BLE001
                    pass

            explorer = PageExplorer(
                session, max_depth=max_depth, max_pages=max_pages,
                keep_fragment=None, include_subdomains=False,
                verbose=False, after_visit=_after,
            )
            explorer.crawl(base_url)
            prof = col.snapshot()
            # 링크follow 크롤은 메뉴 뒤 관리자 네비(Angular routerLink)를 못 열 수 있다.
            # 앱이 **자기 JS 번들에 선언한 라우트**를 수확해 admin 상태로 직접 방문하면,
            # 각 관리자 뷰가 스스로 발사하는 XHR(사용자 목록·인증상세 등)이 드러난다(범용·신뢰성).
            _drive_declared_routes(session, col, base_url, scope, settle, verbose)
            prof = col.snapshot()
    except Exception as exc:  # noqa: BLE001 - 관리자 recon 실패가 스캔을 막지 않도록
        if verbose:
            print(f"    [admin recon] 크롤 실패: {str(exc)[:80]}")
        return []

    cands = _norm_candidates(base_url, prof.api_endpoints(), scope)
    if verbose:
        print(f"    [admin recon] 관리자 인증 크롤 관측 GET 엔드포인트 {len(cands)}개")
    return cands[:60]


# 로그인 폼을 범용 셀렉터로 채워 제출(앱 자신의 로그인 → 토큰+부가 세션상태를 스스로 저장).
# 토큰만 주입하면 앱별 추가 상태(예: 장바구니 id)가 없어 쓰기가 실패할 수 있어 UI 로그인이 더 견고.
_LOGIN_FILL_JS = r"""
var email = arguments[0], pw = arguments[1];
function setVal(el, v) {
  var proto = el.tagName === 'TEXTAREA' ? window.HTMLTextAreaElement.prototype
                                        : window.HTMLInputElement.prototype;
  var setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
  setter.call(el, v);
  el.dispatchEvent(new Event('input', {bubbles: true}));
  el.dispatchEvent(new Event('change', {bubbles: true}));
}
var ef = document.querySelector(
  'input[type=email],input[name*=email i],input[id*=email i],input[name*=user i],'
  + 'input[name=login],input[name*=login i],input[id*=user i],input[id*=login i]');
var pf = document.querySelector('input[type=password]');
if (!ef || !pf) return 'no-fields';
setVal(ef, email); setVal(pw ? pf : pf, pw);
// 제출: type=submit 버튼/입력, login 라벨 버튼, 또는 폼 .submit() 폴백(버튼 없는 폼 대응)
var btn = document.querySelector('button[type=submit],input[type=submit],button[id*=login i]') ||
  Array.from(document.querySelectorAll('button')).find(function(b){
    return /log ?in|sign ?in/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')); });
if (btn) { btn.click(); return 'submitted'; }
if (pf.form) { pf.form.submit(); return 'submitted'; }
return 'no-button';
"""


def _has_session_token(session: Any) -> bool:
    """로그인 성공 가늠 — 스토리지에 토큰처럼 보이는 값(흔한 키)이 있나."""
    try:
        return bool(session.driver.execute_script(
            "var ks=arguments[0];for(var i=0;i<ks.length;i++){"
            "var v=window.localStorage.getItem(ks[i])||window.sessionStorage.getItem(ks[i]);"
            "if(v&&v.length>20)return true;}return false;", list(_TOKEN_KEYS)))
    except Exception:  # noqa: BLE001
        return False


def form_login(session: Any, login_url: str, user: str, password: str,
               settle: float = 1.2, verbose: bool = True) -> bool:
    """범용 폼 로그인 — 주어진 로그인 URL로 가서 login/user/email + password 필드를 채워 제출.

    로그인-게이트 앱(bWAPP/Mutillidae 류 세션쿠키 MPA, 또는 토큰 SPA)의 **인증 크롤**용 —
    세션이 서면 이후 크롤이 보호 페이지(취약 페이지)를 밟는다. 범용 셀렉터만 사용(앱별 하드코딩
    없음). 성공 가늠 = 쿠키/토큰 생성 또는 로그인 페이지 이탈. 실패 시 False(익명 크롤 진행)."""
    try:
        session.get(login_url)
        time.sleep(min(settle, 2.0))
        res = session.driver.execute_script(_LOGIN_FILL_JS, user, password)
        if res != "submitted":
            if verbose:
                print(f"    [폼로그인] 폼 미발견({res}) @ {login_url}")
            return False
        time.sleep(min(settle + 1.0, 3.0))
        landed = session.driver.current_url or ""
        has_cookie = False
        try:
            has_cookie = len(session.driver.get_cookies()) > 0
        except Exception:  # noqa: BLE001
            pass
        ok = _has_session_token(session) or has_cookie or (login_url.split("?")[0] not in landed)
        if verbose:
            print(f"    [폼로그인] {'성공' if ok else '세션 미확인'} ({user}) @ {login_url}")
        return bool(ok)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [폼로그인] 예외: {str(exc)[:60]}")
        return False


def _ui_login(session: Any, base_url: str, scope: str, email: str, password: str,
              settle: float, verbose: bool) -> bool:
    """앱 자신의 로그인 폼을 구동해 로그인(범용 — 앱이 토큰+부가 세션상태를 스스로 저장).

    앱이 JS 에 선언한 라우트 중 'login' 류로 이동 → email/password 범용 셀렉터로 채워 제출.
    라우트를 못 찾으면 흔한 경로(#/login, /login)를 시도. 로그인 폼 셀렉터만 쓰고 앱별 하드코딩 없음."""
    root = base_url.rstrip("/")
    routes = _declared_routes(session, base_url, scope)
    login_routes = [r for r in routes if "login" in r.lower()]
    candidates = [f"{root}/#{r if r.startswith('/') else '/' + r}" for r in login_routes]
    candidates += [f"{root}/#/login", f"{root}/login"]   # 흔한 폴백
    for url in candidates:
        try:
            session.driver.get(url)
            time.sleep(min(settle, 2.0))
            res = session.driver.execute_script(_LOGIN_FILL_JS, email, password)
        except Exception:  # noqa: BLE001
            continue
        if res == "submitted":
            time.sleep(min(settle + 1.0, 3.0))
            if _has_session_token(session):
                if verbose:
                    print(f"    [인증 능동크롤] UI 로그인 성공 ({email}) @ {url}")
                return True
    return False


def authed_write_endpoints(
    base_url: str,
    email: str,
    password: str,
    scope_host: str | None = None,
    max_pages: int = 12,
    max_depth: int = 2,
    settle: float = 1.5,
    headless: bool = True,
    verbose: bool = True,
) -> list:
    """인증 상태 **능동크롤** → 관측된 json_body 쓰기 엔드포인트를 InputPoint(json_body)로 반환.

    익명 크롤은 로그인 뒤에만 되는 쓰기(장바구니 담기=POST /api/BasketItems 등, anon 은 401)를
    못 밟아 그 쓰기 표면을 놓친다. **UI 로그인**(앱 자신의 로그인 폼 구동)으로 완전한 세션상태를
    세우고, 그 상태로 크롤하면서 FormExerciser 로 쓰기 액션(add-to-…, save, post 류)을 발사하면
    auth-gated 쓰기 XHR 이 드러난다. 그 엔드포인트를 프로파일 입력점에 합치면 탐지기가 구동된다.

    범용(비과적합): 엔드포인트/셀렉터 하드코딩 없음 — 로그인은 범용 폼 셀렉터, 쓰기 액션은 라벨
    의미(FormExerciser 쓰기 동사 + 파괴 veto). 발견 전용(판정은 탐지기의 결정론 게이트)."""
    scope = (scope_host or urlsplit(base_url).hostname or "").lower()
    from .form_exercise import FormExerciser
    from .profile import InputPoint
    try:
        with BrowserSession(headless=headless) as session:
            col = NetworkCollector(session, scope_host=scope)
            try:
                session.get(base_url)
                time.sleep(min(settle, 2.0))
            except Exception:  # noqa: BLE001
                pass
            if not _ui_login(session, base_url, scope, email, password, settle, verbose):
                if verbose:
                    print(f"    [인증 능동크롤] UI 로그인 실패 ({email}) — 생략")
                return []
            ex = FormExerciser(verbose=False)

            def _after(profile: Any) -> None:
                try:
                    col.collect()
                except Exception:  # noqa: BLE001
                    pass
                # 능동: 폼 제출 + (오버레이 제거 후) 쓰기 액션버튼 클릭 → 숨은 쓰기 XHR 발사
                try:
                    ex.exercise_current_page(session.driver, profile.url)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ex.dismiss_overlays(session.driver)
                    ex.exercise_action_buttons(session.driver, profile.url)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    time.sleep(min(settle, 2.0))
                    col.collect()
                except Exception:  # noqa: BLE001
                    pass

            explorer = PageExplorer(
                session, max_depth=max_depth, max_pages=max_pages,
                keep_fragment=None, include_subdomains=False,
                verbose=False, after_visit=_after,
            )
            explorer.crawl(base_url)
            prof = col.snapshot()
    except Exception as exc:  # noqa: BLE001 - 인증 능동크롤 실패가 스캔을 막지 않도록
        if verbose:
            print(f"    [인증 능동크롤] 실패: {str(exc)[:80]}")
        return []

    out: list = []
    seen: set = set()
    for ep in prof.json_post_endpoints():
        body = ep.get("example_body") or {}
        for fname in ep.get("fields", []):
            key = (ep.get("path", ""), fname)
            if key in seen:
                continue
            seen.add(key)
            fval = body.get(fname)
            out.append(InputPoint(
                kind="json_body", method=ep.get("method", "POST"),
                location=ep.get("path", ""), param=fname,
                source=f"authed-crawl:{ep.get('method')} {ep.get('path')}",
                vuln_hint=["sqli"],
                example_value=(str(fval) if fval is not None else None),
                body_example=body))
    if verbose:
        print(f"    [인증 능동크롤] 쓰기 엔드포인트 관측 → json_body 입력점 {len(out)}개")
    return out


# 선언 라우트에서 '반사되는 쿼리 파라미터'를 캐낼 때 시도할 흔한 이름(범용 관례 — 앱별 아님).
# 라우트가 어떤 쿼리키를 읽는지 블랙박스로 모르므로, 흔한 이름들을 마커와 함께 주입해 반사를 본다.
# 검색계열(q/search/s/query)은 제외 — SPA 검색 하베스터가 이미 담당하고, 전역 검색이 네비게이션을
# 하이재킹해(라우트→#/search 리다이렉트) 다른 라우트의 반사를 가린다.
_ROUTE_PARAM_NAMES = (
    "id", "name", "title", "page", "ref", "redirect", "redirectUrl", "url",
    "returnUrl", "next", "token", "msg", "message", "error", "lang", "type",
    "category", "user", "email", "callback", "text", "value", "orderId", "trackingId",
)


_SEARCH_PARAMS = {"q", "query", "search", "s"}   # 전역 검색 하이재킹 방지용(네비 리다이렉트)


def _llm_route_params(routes: list[str], model: str, verbose: bool = False) -> list[str]:
    """LLM 라우트 분석가 — 선언 라우트 이름을 보고 각 뷰가 읽을 법한 쿼리 파라미터 이름 제안(리콜).

    고정 워드리스트(_ROUTE_PARAM_NAMES)가 못 맞추는 앱별 파라미터(예: trackingId)를 LLM 이 맥락으로
    제안하고, 실제 반사/실행은 결정론 오라클이 확정(과대제안 안전). 실패 시 빈 리스트(폴백=워드리스트)."""
    import json as _json
    import re as _re
    try:
        from ..llm.client import OllamaClient
    except Exception:  # noqa: BLE001
        return []
    sys = ("너는 웹 앱 '라우트 분석가'다. SPA 라우트 경로 이름 목록을 보고, 각 뷰가 URL 쿼리스트링에서 "
           "읽을 법한 **쿼리 파라미터 이름**들을 추론해 JSON 하나만 답하라(설명·코드펜스 금지). "
           "예: track-result→id/orderId, reset-password→token, redirect→to/url, order-summary→id. "
           '전역 검색(q/search)은 제외. 스키마: {"params":["..."]}')
    ev = "라우트:\n" + "\n".join(routes[:60])
    try:
        raw = OllamaClient(model=model).generate(ev, system=sys)
        m = _re.search(r"\{.*\}", raw or "", _re.S)
        data = _json.loads(m.group(0)) if m else {}
        out = [str(x) for x in (data.get("params") or []) if x
               and _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", str(x))
               and str(x).lower() not in _SEARCH_PARAMS]
        if verbose and out:
            print(f"    [라우트 반사·LLM] 제안 파라미터 +{len(out[:30])}: {out[:8]}")
        return out[:30]
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [라우트 반사·LLM 실패→워드리스트] {str(exc)[:60]}")
        return []


def nav_option_targets(session: Any, base_url: str, scope_keywords: list | None = None,
                       max_targets: int = 80, settle: float = 0.4,
                       verbose: bool = True) -> list[str]:
    """드롭다운/`<select>` 네비(옵션→페이지)를 **자동 열거** → 각 옵션의 대상 페이지 절대 URL 리스트.

    링크(`<a href>`)가 아니라 select 로 페이지를 고르는 앱(bWAPP 포털 `<select name="bug">` 류)의
    취약 페이지를 자동 발견한다. 폼(action·method·히든필드)을 파싱하고 각 옵션 값으로 **폼 제출** →
    리다이렉트 랜딩 URL을 수집. 브라우저 쿠키를 requests 에 실어 빠르게. 범용(앱별 하드코딩 없음).

    scope_keywords: 옵션 라벨에 이 키워드가 있는 것만(in-scope 우선 — SQLi/XSS/IDOR 라벨). 비용 상한."""
    import re as _re
    import requests
    from urllib.parse import urljoin
    scope = (urlsplit(base_url).hostname or "").lower()
    try:
        session.get(base_url)
        time.sleep(min(settle + 0.8, 2.0))
        html = session.driver.page_source or ""
        cookies = {c["name"]: c["value"] for c in session.driver.get_cookies()}
        cur = session.driver.current_url or base_url
    except Exception:  # noqa: BLE001
        return []
    out: list[str] = []
    seen: set = set()
    for fm in _re.finditer(r"<form\b[^>]*>.*?</form>", html, _re.S | _re.I):
        block = fm.group(0)
        selm = _re.search(r"<select\b[^>]*name=['\"]([^'\"]+)['\"][^>]*>(.*?)</select>",
                          block, _re.S | _re.I)
        if not selm:
            continue
        sel_name, opts_html = selm.group(1), selm.group(2)
        options = _re.findall(r"<option\b[^>]*value=['\"]([^'\"]*)['\"][^>]*>([^<]*)</option>",
                              opts_html, _re.I)
        if len(options) < 3:            # nav dropdown 이 아님(작은 select)
            continue
        head = _re.search(r"<form\b[^>]*>", block).group(0)
        am = _re.search(r"action=['\"]([^'\"]*)['\"]", head)
        mm = _re.search(r"method=['\"]([^'\"]*)['\"]", head)
        action_url = urljoin(cur, am.group(1)) if am and am.group(1) else cur
        method = (mm.group(1).upper() if mm else "GET")
        base_fields: dict = {}          # 폼의 히든/서브밋 필드(제출에 필요할 수 있음)
        for inm in _re.finditer(r"<(?:input|button)\b[^>]*>", block, _re.I):
            tg = inm.group(0)
            nm = _re.search(r"name=['\"]([^'\"]+)['\"]", tg)
            vv = _re.search(r"value=['\"]([^'\"]*)['\"]", tg)
            if nm and nm.group(1) != sel_name:
                base_fields[nm.group(1)] = vv.group(1) if vv else "submit"
        n = 0
        for val, label in options:
            label = label.strip()
            if not val or val in ("0", "") or label.startswith("/") or "---" in label:
                continue
            if scope_keywords and not any(k in label.lower() for k in scope_keywords):
                continue
            data = {**base_fields, sel_name: val}
            try:
                if method == "POST":
                    r = requests.post(action_url, data=data, cookies=cookies,
                                      allow_redirects=False, timeout=10)
                else:
                    r = requests.get(action_url, params=data, cookies=cookies,
                                     allow_redirects=False, timeout=10)
                loc = r.headers.get("Location")
                landed = urljoin(action_url, loc) if loc else (action_url if r.status_code == 200 else None)
            except Exception:  # noqa: BLE001
                continue
            if not landed or (urlsplit(landed).hostname or "").lower() != scope:
                continue
            key = urlsplit(landed)._replace(query="", fragment="").geturl()
            if key in seen:
                continue
            seen.add(key)
            out.append(landed)
            n += 1
            if n >= max_targets or len(out) >= max_targets:
                break
        if len(out) >= max_targets:
            break
    if verbose:
        print(f"    [드롭다운 열거] select 네비에서 대상 페이지 {len(out)}개 자동 발견")
    return out


def auto_login(session: Any, base_url: str, user: str, password: str,
               settle: float = 1.2, verbose: bool = True) -> tuple[bool, str | None]:
    """로그인 URL/폼을 **자동 발견**해 폼 로그인(운영자는 자격증명만 제공).

    발견 순서(범용): ① base 페이지에 이미 password 필드가 있나 ② 페이지의 login/signin 링크
    ③ 앱이 선언한 SPA 라우트 중 login ④ 흔한 로그인 경로 폴백. 각 후보에 form_login 시도.
    성공 시 (True, login_url) — 호출측이 그 URL을 크롤/탐지/계정 인증에 재사용한다.
    로그인-게이트 앱(bWAPP/Mutillidae/워드프레스 류)에서 `--crawl-login`의 URL 지정을 없앤다."""
    root = base_url.rstrip("/")
    scope = (urlsplit(base_url).hostname or "").lower()
    candidates: list[str] = []
    try:
        session.get(base_url)
        time.sleep(min(settle, 2.0))
        if session.driver.execute_script(
                "return !!document.querySelector('input[type=password]')"):
            candidates.append(session.driver.current_url)   # base 자체가 로그인 페이지
        links = session.driver.execute_script(
            "return Array.from(document.querySelectorAll('a[href]')).map(function(a){return a.href;})"
            ".filter(function(h){return /log ?in|sign ?in|auth|account/i.test(h);});") or []
        candidates += [h for h in links if (urlsplit(h).hostname or "").lower() == scope][:4]
        for r in _declared_routes(session, base_url, scope, limit=80):
            if "login" in r.lower() or "signin" in r.lower():
                candidates.append(f"{root}/#{r if r.startswith('/') else '/' + r}")
    except Exception:  # noqa: BLE001
        pass
    # 흔한 로그인 경로 폴백(앱별 하드코딩이 아니라 '웹 관례 경로' — 과대시도, 실패는 무해)
    candidates += [f"{root}/login", f"{root}/login.php", f"{root}/index.php?page=login.php",
                   f"{root}/#/login", f"{root}/users/sign_in", f"{root}/signin",
                   f"{root}/wp-login.php", f"{root}/account/login", f"{root}/auth/login"]
    seen: set = set()
    for url in candidates:
        if not url or url in seen:
            continue
        seen.add(url)
        if form_login(session, url, user, password, settle, verbose=False):
            if verbose:
                print(f"    [자동로그인] 로그인 폼 자동발견·성공 ({user}) @ {url}")
            return True, url
    if verbose:
        print(f"    [자동로그인] 로그인 폼 못 찾음 ({user}) — 익명 진행")
    return False, None


def reflected_route_inputs(
    base_url: str,
    scope_host: str | None = None,
    settle: float = 1.2,
    headless: bool = True,
    verbose: bool = True,
    model: str | None = None,
) -> list:
    """선언된 SPA 라우트를 파라미터와 함께 구동해 **반사되는 쿼리 파라미터를 XSS 입력점으로 승격**.

    익명 크롤은 '검색해야 생기는' 라우트 외의 파라미터 라우트(예: `#/track-result?id=`)를
    공격면으로 못 올린다. 앱이 선언한 라우트 각각에 흔한 쿼리 이름(_ROUTE_PARAM_NAMES)을
    유니크 마커와 함께 한 번에 주입해 구동 → **페이지 소스에 마커가 반영되는 파라미터**만
    query(xss) 입력점으로 올린다. 실행 여부(실제 XSS)는 이후 XSS 탐지기의 실행 오라클이
    확정한다(정화된 반영은 반사만 되고 실행 안 됨 → 0-FP). 범용: 라우트/파라미터 하드코딩 없음.

    저장형 XSS(R5·R6)의 렌더 표면 후보로도 재사용 가능(반사 라우트 = 입력이 렌더되는 뷰)."""
    from urllib.parse import quote
    from .profile import InputPoint
    scope = (scope_host or urlsplit(base_url).hostname or "").lower()
    root = base_url.rstrip("/")
    out: list = []
    seen: set = set()
    try:
        with BrowserSession(headless=headless) as session:
            try:
                session.get(base_url)
                time.sleep(min(settle, 2.0))
            except Exception:  # noqa: BLE001
                pass
            routes = _declared_routes(session, base_url, scope, limit=80)   # 전 라우트(알파벳 컷 방지)
            # 파라미터 후보 = 고정 워드리스트 ∪ LLM 제안(앱별 param, 예: trackingId). 검색계열 제외.
            param_names = list(_ROUTE_PARAM_NAMES)
            if model:
                extra = [p for p in _llm_route_params(routes, model, verbose) if p not in param_names]
                param_names = param_names + extra
            if verbose:
                print(f"    [라우트 반사] 선언 라우트 {len(routes)}개 × 파라미터 {len(param_names)}개 탐색")
            # 파라미터명 → 유니크 알파뉴메릭 마커(정화기 통과해도 영숫자는 남아 반영 탐지).
            markers = {p: f"zzr{i}q{hex(abs(hash(p)) % 0xFFFF)[2:]}" for i, p in enumerate(param_names)}
            qs = "&".join(f"{p}={quote(m)}" for p, m in markers.items())
            for route in routes:
                r = route if route.startswith("/") else "/" + route
                url = f"{root}/#{r}?{qs}"
                try:
                    # 서로 다른 라우트는 해시 변경만으로도 재렌더됨(컴포넌트 교체) → base-reset 불필요.
                    session.get(url)
                    time.sleep(min(settle, 2.0))
                    src = session.driver.page_source or ""
                    landed = (session.driver.current_url or "")
                except Exception:  # noqa: BLE001
                    continue
                # 네비게이션 하이재킹(어떤 param 이 다른 라우트로 리다이렉트)되면 귀속이 어긋남 → 스킵.
                if r.split("/")[1] not in landed:
                    continue
                for p, m in markers.items():
                    if m in src:                     # 이 파라미터가 반영됨 → XSS 입력점 승격
                        key = (f"/#{r}", p)
                        if key in seen:
                            continue
                        seen.add(key)
                        out.append(InputPoint(
                            kind="query", method="GET", location=f"/#{r}", param=p,
                            source="route-reflect", vuln_hint=["xss"]))
            if verbose:
                print(f"    [라우트 반사] 반사 query 입력점 {len(out)}개 승격")
    except Exception as exc:  # noqa: BLE001 - 하베스터 실패가 스캔을 막지 않도록
        if verbose:
            print(f"    [라우트 반사] 실패: {str(exc)[:80]}")
        return []
    return out
