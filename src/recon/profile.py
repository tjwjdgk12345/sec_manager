"""웹 환경 프로파일 결합 (2-3주차 마무리).

PageExplorer(페이지 구조)와 NetworkCollector(네트워크 경로)의 결과를 하나로 합쳐
탐지기(XSS/SQLi/IDOR Detector)가 그대로 순회할 수 있는 통합 프로파일을 만든다.

핵심 산출물은 **입력 지점(InputPoint) 목록** — 공격 표면(injection surface)이다.
각 입력 지점은 "어디에(location) 어떤 방법으로(method) 어떤 값을(param) 넣을 수 있는가"를
정규화해, 이후 각 Detector가 vuln_type 에 맞춰 페이로드를 주입할 대상이 된다.

  - query      : URL 쿼리 파라미터 (GET)
  - form       : HTML 폼 필드 (method/action 기준)
  - api_param  : XHR/Fetch API 의 쿼리 파라미터 (GET)
  - json_body  : XHR/Fetch API 의 JSON 본문 필드 (POST/PUT/PATCH) — 현대 API 공격면
  - path_id    : 경로에 박힌 식별자(숫자/UUID) — 주로 IDOR 후보
  - path_self  : 서버 스크립트가 요청 경로(PHP_SELF/REQUEST_URI)를 응답에 되비추는 채널 —
                 '경로 자체'가 입력(쿼리 파라미터 아님). 폼 action==자기경로 시그니처로 발견, XSS 후보
  - header     : 요청 헤더 값(User-Agent/Referer/X-Forwarded-For 등 주입 후보)
  - cookie     : 관찰된 쿠키 값
  - file_upload: 파일 업로드 폼 필드(표면 인식 — 파일명/Content-Type 공격면)
  - websocket  : WebSocket/socket.io 채널(표면 인식)

ReconRunner 는 세션 하나에서 크롤 + 네트워크 수집 + 프로파일 결합을 한 번에 수행한다.
"""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..browser.explorer import CrawlResult, PageExplorer, PageProfile
from ..browser.network import NetworkCollector, NetworkProfile
from ..browser.session import BrowserSession
from .form_exercise import FormExerciser

# 경로 세그먼트가 식별자(IDOR 후보)로 보이는지 판단하는 패턴
_NUMERIC_RE = re.compile(r"^\d+$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEXID_RE = re.compile(r"^[0-9a-fA-F]{16,}$")


@dataclass
class LoginConfig:
    """폼 기반 로그인에 필요한 정보. 대상마다 셀렉터만 바꿔 재사용한다.

    인증이 필요한 페이지(IDOR 대상 등)를 탐색하려면 크롤 전에 로그인해야 한다.
    """

    url: str
    username: str
    password: str
    user_selector: str
    pass_selector: str
    submit_selector: str
    success_selector: str | None = None  # 로그인 성공 시에만 나타나는 요소

    def as_login_kwargs(self) -> dict[str, str]:
        return {
            "url": self.url,
            "username": self.username,
            "password": self.password,
            "user_selector": self.user_selector,
            "pass_selector": self.pass_selector,
            "submit_selector": self.submit_selector,
        }


@dataclass
class InputPoint:
    kind: str                 # query|form|api_param|json_body|path_id|header|cookie|file_upload|websocket
    method: str               # GET | POST | ...
    location: str             # 대상 경로/URL (path 우선)
    param: str                # 파라미터/필드 이름 또는 식별자 위치 표기
    input_type: str | None = None  # 폼 필드 타입(text/password/hidden 등)
    source: str = ""          # 어디서 발견했는지 (디버그/증거용)
    vuln_hint: list[str] = field(default_factory=list)  # 우선 시도할 취약점 유형
    example_value: str | None = None  # 정찰이 관찰한 원래 값 (탐지 기준값으로 사용)
    body_example: dict[str, Any] | None = None  # json_body: 관찰된 본문 전체(타 필드 유지용)

    def key(self) -> tuple[str, str, str, str]:
        return (self.kind, self.method, self.location, self.param)


@dataclass
class WebProfile:
    target: str
    scope_host: str
    crawl: CrawlResult
    network: NetworkProfile
    input_points: list[InputPoint] = field(default_factory=list)

    def input_points_by_kind(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for ip in self.input_points:
            counts[ip.kind] = counts.get(ip.kind, 0) + 1
        return counts

    def summary(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "scope_host": self.scope_host,
            "pages_visited": len(self.crawl.pages),
            "unique_page_endpoints": len(self.crawl.endpoints()),
            "api_endpoints": len(self.network.api_endpoints()),
            "forms": len(self.crawl.all_forms()),
            "input_points": len(self.input_points),
            "input_points_by_kind": self.input_points_by_kind(),
            "hosts_contacted": self.network.hosts(),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "input_points": [asdict(ip) for ip in self.input_points],
            "page_structure": self.crawl.to_dict(),
            "network": self.network.to_dict(),
        }


def _looks_like_id(segment: str) -> bool:
    return bool(
        _NUMERIC_RE.match(segment)
        or _UUID_RE.match(segment)
        or _HEXID_RE.match(segment)
    )


def _page_location(url: str) -> str:
    """입력 지점 location 계산 — 보통은 path, 단 SPA 해시 라우트(#/route)면 라우트까지 보존.

    예) http://h/#/search?q=x       → '/#/search'
        http://h/app#/search?q=x    → '/app#/search'
    프래그먼트 라우트를 버리면(단순 path) 탐지기가 SPA 뷰가 아니라 서버 쿼리(`/?q=`)를
    때리게 돼 DOM XSS 를 놓친다. Angular 류 해시 라우트(`#/`로 시작)만 보존하고,
    일반 앵커(`#section`)는 무시한다.
    """
    p = urlsplit(url)
    path = p.path or "/"
    if p.fragment.startswith("/"):
        route = p.fragment.split("?", 1)[0]
        return f"{path}#{route}"
    return path


def _benign_form_value(name: str, itype: str, observed: Any = None) -> str:
    """폼 본문 틀(body_example)에 넣을 정상값. 관찰값이 있으면 그걸, 없으면 타입/이름으로
    추정(이메일/비밀번호/숫자). 서버 유효성 검사를 통과해 SQL 레이어까지 도달시키기 위함.
    앱별 하드코딩이 아니라 HTML input 타입/이름 관례만 사용(범용)."""
    if observed:
        return str(observed)
    t, n = (itype or "").lower(), (name or "").lower()
    if t == "email" or "email" in n:
        return "test@example.com"
    if t == "password" or "pass" in n or "pwd" in n:
        return "Passw0rd!"
    if t in ("number", "tel", "range"):
        return "1"
    return "test"


def build_web_profile(
    target: str,
    crawl: CrawlResult,
    network: NetworkProfile,
    js_texts: list[str] | None = None,
    header_cookies: dict[str, str] | None = None,
) -> WebProfile:
    """크롤 결과 + 네트워크 결과 → 통합 프로파일(입력 지점 목록 포함).

    js_texts: JS 번들 본문들(선택). 주면 정적 분석으로 '안 눌러본' 엔드포인트·id경로·
    파라미터를 추가 발견해 표면을 넓힌다(passive 크롤의 천장 보완).

    header_cookies: 세션 쿠키(선택). 주면 헤더 입력점 시딩에 '반사 사전게이트'를 켠다 —
    각 (페이지,헤더)에 싸구려 HTTP GET 한 번으로 반사 여부를 확인해, 반사하는 페이지만
    XSS 후보(비싼 브라우저 렌더 오라클 대상)로 승격하고 나머지는 SQLi-only 로 남긴다.
    헤더 XSS 는 '헤더값이 응답에 반사'돼야 성립하므로 리콜 손실 0 으로 렌더 수를 급감시킨다.
    None(단위테스트 등)이면 게이트를 끄고 기존처럼 전 페이지×헤더를 그대로 시딩(동작 보존).
    """
    scope_host = crawl.scope_host
    points: dict[tuple[str, str, str, str], InputPoint] = {}

    def add(ip: InputPoint) -> None:
        points.setdefault(ip.key(), ip)

    # 1) 폼 필드 → form(브라우저 제출=실행형 XSS) + form_body(urlencoded POST=SQLi) 입력 지점
    #    브라우저 제출은 XSS 실행 오라클이 담당하고, SQLi 는 HTTP 로 본문을 직접 실어 본다.
    #    (SQLiDetector 는 브라우저 제출 form kind 를 다루지 않으므로 form 에 sqli 힌트를
    #     줘도 항상 무효였다 → form=xss, form_body=sqli 로 역할을 분리.)
    for fm in crawl.all_forms():
        method = (fm.get("method") or "get").upper()
        action = fm.get("action") or fm.get("page") or ""
        loc = urlsplit(action).path or action
        src = f"page:{fm.get('page','')} form#{fm.get('id') or '-'}"

        # 값을 담는 필드 전체로 urlencoded 본문 틀을 구성(주입 시 나머지 필드 정상값 유지).
        # submit/image 버튼은 **value 와 함께 포함** — 쿼리라우팅 PHP MPA(Mutillidae·bWAPP 류)는
        # 핸들러가 isset($_POST['...submit-button']) 로 게이트해, 버튼이 본문에 없으면 취약 코드가
        # 아예 실행 안 된다(폼기반 SQLi/XSS 통째 미탐). reset/일반 button/file 은 제외(비제출/특수).
        # 제출 컨트롤은 **첫 번째 하나만** 싣는다 — 브라우저도 눌린(기본=첫) 버튼 하나의
        # name=value 만 보낸다. 여러 개를 다 실으면 '삭제' 같은 다른 분기를 섞어 탈 수 있다.
        # <button name value> 도 포함(크롤러가 button[name] 을 type 기본 submit 으로 수집).
        body_example: dict[str, str] = {}
        submit_taken = False
        for i in fm.get("inputs", []):
            name = i.get("name")
            itype = (i.get("type") or "").lower()
            if not name or itype in ("reset", "button", "file"):
                continue
            if itype in ("submit", "image"):
                if submit_taken:
                    continue
                submit_taken = True
                body_example[name] = i.get("value") or "submit"   # 핸들러 게이트 통과용
            else:
                body_example[name] = _benign_form_value(name, itype, i.get("value"))

        # GET 폼 '제출형 URL': 페이지 라우팅(?page=X) + 모든 필드(제출버튼 포함) benign 값.
        # query 입력점 source 에 실어, 타깃 구성이 '깨끗한 baseline'(형제 필드 유효)을 만들게 한다.
        # (user-info.php?username=&password=&submit 류 — 혼자 username 만 주입하면 baseline 이
        #  이미 오류라 error 기반 델타가 사라져 SQLi 를 놓침.)
        get_submit_url = ""
        if method == "GET":
            pg_u = fm.get("page", "") or action
            pp = urlsplit(pg_u)
            allf = dict(parse_qsl(pp.query, keep_blank_values=True))
            for fi in fm.get("inputs", []):
                n2 = fi.get("name")
                it2 = (fi.get("type") or "").lower()
                if not n2 or it2 in ("file", "reset", "button"):
                    continue
                if it2 in ("submit", "image"):
                    if n2 not in body_example:   # 첫 제출 컨트롤만(본문 틀과 동일 규칙)
                        continue
                    allf[n2] = body_example[n2]
                    continue
                allf[n2] = _benign_form_value(n2, it2, fi.get("value"))
            get_submit_url = urlunsplit((pp.scheme, pp.netloc,
                                         pp.path or urlsplit(action).path,
                                         urlencode(allf), ""))

        for i in fm.get("inputs", []):
            name = i.get("name")
            if not name:
                continue
            itype = (i.get("type") or "").lower()
            # 값을 담는 필드만 (버튼/서브밋 제외)
            if itype in ("submit", "button", "reset", "image"):
                continue
            if itype == "file":
                # 파일 업로드 지점(표면 인식) — 파일명/Content-Type 조작 공격면
                add(InputPoint(kind="file_upload", method=method, location=loc,
                               param=name, input_type="file", source=src,
                               vuln_hint=[]))
                continue
            # form: 브라우저로 채워 제출 → 실행형 XSS. body_example(형제필드+제출버튼 틀)을 함께
            #   실어, 스캐폴드 백스톱이 POST 본문을 직접 실어 렌더·관측할 때 핸들러 게이트를 통과.
            add(InputPoint(kind="form", method=method, location=loc, param=name,
                           input_type=itype or None, source=src, vuln_hint=["xss"],
                           body_example=dict(body_example)))
            # form_body: urlencoded POST 본문 주입 → SQLi. GET 폼은 쿼리스트링이라 제외
            # (GET 폼 필드의 서버 주입면은 query 입력점이 담당 — 아래).
            if method == "POST":
                add(InputPoint(kind="form_body", method="POST", location=loc,
                               param=name, input_type=itype or None, source=src,
                               vuln_hint=["sqli"], body_example=dict(body_example)))
            # GET 폼: 서버 쿼리 주입면(SQLi/IDOR). source 의 '제출형 URL'이 라우팅+형제 benign 을
            # 담아, 타깃 구성(_target_with_context)이 깨끗한 baseline 을 만든다. form 보다 먼저
            # 추가되진 않지만 page 기반 query(§2)보다 먼저라 풍부한 source 가 우선(add=선착순).
            elif method == "GET":
                add(InputPoint(kind="query", method="GET", location=loc, param=name,
                               input_type=itype or None, source=f"page:{get_submit_url}",
                               vuln_hint=["sqli", "xss", "idor"],
                               example_value=_benign_form_value(name, itype, i.get("value"))))

    # 2) 페이지 URL 쿼리 파라미터 → query 입력 지점
    #    SPA 해시 라우트(#/search?q=)면 location 에 라우트를 보존해 탐지기가 '라우트 뷰'를
    #    브라우저로 구동하게 한다. 라우트 파라미터는 클라이언트 렌더 공격면이므로 힌트는
    #    DOM XSS 중심(xss)으로 좁힌다 — 서버 쿼리(sqli/idor)는 REST api_param 이 담당.
    for prof in crawl.pages.values():
        loc = _page_location(prof.url)
        is_spa_route = "#/" in loc
        hint = ["xss"] if is_spa_route else ["xss", "sqli", "idor"]
        for pname in prof.param_names:
            add(
                InputPoint(
                    kind="query",
                    method="GET",
                    location=loc,
                    param=pname,
                    source=f"page:{prof.url}",
                    vuln_hint=hint,
                    example_value=prof.param_values.get(pname),
                )
            )

    # 2b) 링크의 쿼리 파라미터 → query 입력 지점 (방문 안 해도 승격)
    #     사이트가 파라미터화된 엔드포인트를 '링크'로 노출하면(예: Firing Range 의
    #     /reflected/parameter/body?q=a, 중첩 인덱스 하위 링크 등), 크롤이 그 링크를 방문하지
    #     않았어도 href 의 쿼리키를 주입면으로 올린다. 구조(href 에 ?param=)만 보고 올리므로
    #     특정 앱 과적합 아님 — 깊은 링크 트리(max_depth 한계)·적응형 조기종료로 못 밟은 표면 보완.
    #     source 에 full href 를 실어 깨끗한 baseline(형제 파라미터 유지), add() 선착순 dedup 이
    #     이미 방문/폼으로 올라온 건 흡수한다.
    _seen_linkq: set = set()
    for prof in crawl.pages.values():
        for link in getattr(prof, "links", []) or []:
            if not getattr(link, "in_scope", False):
                continue
            lp = urlsplit(link.url)
            if not lp.query:
                continue
            loc = _page_location(link.url)
            hint = ["xss"] if "#/" in loc else ["xss", "sqli", "idor"]
            for pname, pval in parse_qsl(lp.query, keep_blank_values=True):
                if not pname or (loc, pname) in _seen_linkq:
                    continue
                _seen_linkq.add((loc, pname))
                add(InputPoint(
                    kind="query", method="GET", location=loc, param=pname,
                    source=f"link:{link.url}", vuln_hint=hint,
                    example_value=pval or None))

    # 2c) 자기-경로 반사(PHP_SELF 류) → path_self 입력 지점
    #     서버 스크립트가 요청 경로(PHP_SELF/REQUEST_URI)를 응답에 되비추면 '경로 자체'가 입력 채널이
    #     된다 — 쿼리 파라미터가 아니라서 param 기반 표면 밖(구조적 사각). 시그니처: 폼 action 경로가
    #     페이지 자신 경로와 같음(페이지가 제 경로를 action 으로 반사). 스크립트 페이지(.php/.asp*/.jsp/
    #     .cgi/.pl)로 한정해 표면 폭증 방지. 실제 확정은 XSS 오라클(executed)이 경로에 페이로드를 얹어
    #     검증하므로, 후보가 느슨해도(자기제출 폼) FP 로 새지 않는다(오라클이 최종 게이트).
    _script_ext = (".php", ".asp", ".aspx", ".jsp", ".jspx", ".cgi", ".pl")
    _seen_self: set = set()
    for prof in crawl.pages.values():
        ppath = urlsplit(prof.url).path
        if not ppath or ppath in _seen_self or not ppath.lower().endswith(_script_ext):
            continue
        for fm in getattr(prof, "forms", []) or []:
            if urlsplit(getattr(fm, "action", "") or "").path == ppath:
                _seen_self.add(ppath)
                add(InputPoint(kind="path_self", method="GET", location=ppath,
                               param="__PATH__", source=f"page:{prof.url}",
                               vuln_hint=["xss"]))
                break

    # 3) API 엔드포인트 쿼리 파라미터 → api_param 입력 지점 (GET 만)
    #    POST/PUT/PATCH 의 본문 필드는 아래 json_body 가 담당하므로 중복 수집하지 않는다.
    for ep in network.api_endpoints():
        if (ep.get("method") or "GET").upper() != "GET":
            continue
        for pname in ep.get("params", []):
            add(
                InputPoint(
                    kind="api_param",
                    method="GET",
                    location=ep.get("path", ""),
                    param=pname,
                    source=f"api:{ep.get('method')} {ep.get('path')}",
                    vuln_hint=["sqli", "idor", "xss"],
                )
            )

    # 4) API JSON 본문 필드 → json_body 입력 지점 (POST/PUT/PATCH)
    #    관찰된 JSON 쓰기 요청의 각 최상위 필드가 주입 대상. 예시 본문을 함께 실어
    #    주입 시 나머지 필드를 정상값으로 유지한다. (현대 SPA API 공격면)
    for ep in network.json_post_endpoints():
        for fname in ep.get("fields", []):
            example_body = ep.get("example_body") or {}
            fval = example_body.get(fname)
            add(
                InputPoint(
                    kind="json_body",
                    method=ep.get("method", "POST"),
                    location=ep.get("path", ""),
                    param=fname,
                    source=f"api-json:{ep.get('method')} {ep.get('path')}",
                    vuln_hint=["sqli"],
                    example_value=str(fval) if fval is not None else None,
                    body_example=example_body,
                )
            )

    # 5) 경로 식별자 → path_id 입력 지점 (IDOR 후보)
    #    페이지 URL + API 경로 모두에서 숫자/UUID 세그먼트를 찾는다.
    api_paths = [ep.get("path", "") for ep in network.api_endpoints()]
    page_paths = [urlsplit(p.url).path for p in crawl.pages.values()]
    for path in set(api_paths) | set(page_paths):
        segs = [s for s in path.split("/") if s]
        for idx, seg in enumerate(segs):
            if _looks_like_id(seg):
                # 식별자 위치를 템플릿으로 표기 (예: /rest/user/{id})
                templated = "/" + "/".join(
                    ("{id}" if j == idx else s) for j, s in enumerate(segs)
                )
                add(
                    InputPoint(
                        kind="path_id",
                        method="GET",
                        location=templated,
                        param=f"seg[{idx}]={seg}",
                        source=f"path:{path}",
                        vuln_hint=["idor"],
                    )
                )

    # 6) 헤더/쿠키 입력 지점
    #    헤더: 흔한 주입 후보(User-Agent/Referer/X-Forwarded-For)를 **크롤된 각 페이지**에 부여.
    #    (이전엔 타깃 base 경로 하나에만 → 헤더-반사 페이지 xss_user_agent/referer 등을 통째로
    #     놓쳤다. 헤더 반사는 어느 페이지에서나 가능하므로 완결성으로 전 페이지에 시딩. 실행
    #     오라클이 반사 없는 페이지는 0-FP 로 거르므로 과다시딩은 리콜만 돕고 정밀도 무해.)
    #    쿠키: 크롤 중 '관찰된' 쿠키 이름(근거 있음)을 입력 지점으로 승격.
    _hdr_paths: set[str] = {urlsplit(target).path or "/"}
    for _prof in crawl.pages.values():
        _pp = urlsplit(_prof.url).path
        if _pp:
            _hdr_paths.add(_pp)

    # 반사 사전게이트(header_cookies 제공 시): (페이지,헤더)마다 센티넬을 실어 싸구려 GET 1회 →
    # 응답에 센티넬이 보이면 반사=XSS 후보, 아니면 SQLi-only. 비싼 브라우저 렌더(executed 오라클)를
    # 반사 페이지로만 한정해 런타임을 급감(리콜 무손실 — 헤더 XSS 는 반사가 전제).
    _HDR_SENTINEL = "Zq9HdrRefl7x"

    def _header_reflects(_path: str, _header: str) -> bool:
        try:
            import requests as _rq  # 지연 임포트(순수 변환 경로엔 I/O 없음)
            from urllib.parse import urljoin as _urljoin
            _url = _urljoin(target, _path or "/")
            _r = _rq.get(_url, headers={_header: _HDR_SENTINEL},
                         cookies=(header_cookies or None), timeout=4,
                         allow_redirects=True)
            return _HDR_SENTINEL in (_r.text or "")
        except Exception:
            return True   # 프로브 실패 → 보수적으로 반사 간주(네트워크 흔들림에 리콜 안 깎임)

    _gate_on = header_cookies is not None
    for _sp in sorted(_hdr_paths):
        for h in ("User-Agent", "Referer", "X-Forwarded-For"):
            _hints = ["sqli", "xss"]
            if _gate_on and not _header_reflects(_sp, h):
                _hints = ["sqli"]   # 반사 없음 → XSS 제외(렌더 생략), 헤더 SQLi(error-based)만 유지
            add(InputPoint(kind="header", method="GET", location=_sp, param=h,
                           source="candidate-header", vuln_hint=_hints))
    cookie_names: set[str] = set()
    for r in network.requests:
        ck = r.request_headers.get("Cookie") or r.request_headers.get("cookie")
        for part in (ck or "").split(";"):
            name = part.strip().split("=", 1)[0]
            if name:
                cookie_names.add(name)
    for cn in sorted(cookie_names):
        add(InputPoint(kind="cookie", method="GET", location=seed_path, param=cn,
                       source="observed-cookie", vuln_hint=["sqli", "xss"]))

    # 7) WebSocket/socket.io 엔드포인트 (표면 인식 — 실시간 채널 공격면)
    for r in network.requests:
        scheme = urlsplit(r.url).scheme.lower()
        if scheme in ("ws", "wss") or "socket.io" in r.path:
            add(InputPoint(kind="websocket", method=r.method or "GET",
                           location=r.path, param="(channel)",
                           source=f"net:{r.url[:80]}", vuln_hint=[]))

    # 8) JS 번들 정적 분석 → 트리거 없이 발견한 엔드포인트/id경로/파라미터 (표면 확장)
    if js_texts:
        from .js_analyzer import harvest_js
        h = harvest_js(js_texts)
        # 8a) JS 에서 본 쿼리 파라미터가 있는 엔드포인트 → api_param
        for path, names in h.params.items():
            for name in sorted(names):
                add(InputPoint(kind="api_param", method="GET", location=path,
                               param=name, source="js-static",
                               vuln_hint=["sqli", "idor", "xss"]))
        # 8b) id 템플릿 경로 → path_id (IDOR 후보)
        for tpl in sorted(h.id_paths):
            add(InputPoint(kind="path_id", method="GET", location=tpl,
                           param="id", source="js-static", vuln_hint=["idor"]))
        # 8c) 파라미터 못 찾은 순수 엔드포인트도 표면으로 기록(재크롤/수동 확장 후보).
        #     주입 대상이 아니므로 vuln_hint 비움(탐지기는 param 필요).
        known = {ip.location for ip in points.values()}
        for ep in sorted(h.endpoints):
            if ep not in h.params and ep not in known:
                add(InputPoint(kind="api_param", method="GET", location=ep,
                               param="", source="js-static-endpoint", vuln_hint=[]))

    return WebProfile(
        target=target,
        scope_host=scope_host,
        crawl=crawl,
        network=network,
        input_points=list(points.values()),
    )


class ReconRunner:
    """세션 하나로 크롤 + 네트워크 수집 + 프로파일 결합을 수행하는 오케스트레이터."""

    def __init__(
        self,
        headless: bool = True,
        max_depth: int = 2,
        max_pages: int = 30,
        adaptive_pages: bool = False,
        keep_fragment: bool | None = False,
        include_subdomains: bool = False,
        login: LoginConfig | None = None,
        login_creds: tuple | None = None,
        seed_urls: list[str] | None = None,
        exercise_forms: bool = False,
        form_advisor: Any = None,
        analyze_js: bool = True,
        probe_spa_search: bool | str = False,
        surface_advisor: Any = None,
        nav_advisor: Any = None,
        verbose: bool = True,
    ) -> None:
        self.headless = headless
        self.max_depth = max_depth
        self.max_pages = max_pages
        # 적응형 예산: max_pages 를 안전 상한으로만 쓰고 신규 주입면 정체 시 조기종료.
        self.adaptive_pages = adaptive_pages
        self.keep_fragment = keep_fragment
        self.include_subdomains = include_subdomains
        self.login = login
        # 범용 폼 로그인 자격(login_url, user, pass) — 로그인-게이트 앱(bWAPP 류)의 인증 크롤용.
        # LoginConfig(명시 셀렉터)와 달리 범용 셀렉터로 자동 로그인(authed_recon.form_login).
        self.login_creds = login_creds
        # 운영자 시드 URL — 드롭다운/링크없는 네비로 크롤이 못 밟는 알려진 페이지 보강.
        self.seed_urls = seed_urls or []
        # 능동 크롤: 로그인/검색 폼을 테스트값으로 제출해 숨은 쓰기 API(POST/JSON) 유발.
        # 인가된 대상에만 사용 (기본 off). FormExerciser 의 안전 게이트가 적용된다.
        self.exercise_forms = exercise_forms
        # LLM 조언 층(LLMFormAdvisor). 있으면 FormExerciser 가 제출 판단에 활용하되,
        # 파괴적 액션 차단은 결정론 게이트가 최종 거부권을 가진다. (하이브리드)
        self.form_advisor = form_advisor
        # JS 번들 정적 분석: 안 눌러본 엔드포인트/id경로/파라미터를 추가 발견(표면 확장).
        self.analyze_js = analyze_js
        # SPA 검색 하베스터: 검색창에 양성 마커를 제출해 '검색해야 생기는' 해시 라우트
        # (#/search?q=)를 자율 발견 → DOM XSS 공격면. 능동 크롤과 같은 인가 수준에서만 켠다.
        # True=강제 ON, False=OFF, "auto"=explorer 의 SPA 자동감지 결과를 따름(일반 사이트엔 불필요).
        self.probe_spa_search = probe_spa_search
        # LLM 표면 자문(LLMSurfaceAdvisor). 있으면 정규식이 남긴 死엔드포인트를 REST 의미로
        # 쓰기 입력점(json_body)으로 승격 제안 → 결정론 탐지기/게이트가 확정(과대제안 안전).
        self.surface_advisor = surface_advisor
        # LLM 내비 자문(LLMNavAdvisor). 있으면 '콘텐츠 폼이 있을 법한 라우트'를 제안받아
        # 크롤 후 방문+폼 제출 → 숨은 쓰기 API 노출(SPA 라우트 미도달 보완). 제출/판정은 결정론.
        self.nav_advisor = nav_advisor
        self.verbose = verbose
        self.detected_spa = bool(keep_fragment)  # run() 후 explorer 자동감지 결과로 갱신

    def run(self, target_url: str) -> WebProfile:
        scope = (urlsplit(target_url).hostname or "").lower()
        with BrowserSession(headless=self.headless) as session:
            # 인증이 필요하면 크롤 전에 로그인해 세션을 인증 상태로 만든다.
            if self.login is not None:
                if self.verbose:
                    print(f"[로그인] {self.login.url} (user={self.login.username})")
                session.login_form(**self.login.as_login_kwargs())
                if self.login.success_selector:
                    session.wait_for(self.login.success_selector, timeout=10)
            # 범용 폼 로그인(로그인-게이트 MPA) — 범용 셀렉터로 자동 로그인 후 인증 상태로 크롤.
            elif self.login_creds:
                from .authed_recon import form_login
                form_login(session, self.login_creds[0], self.login_creds[1],
                           self.login_creds[2], verbose=self.verbose)

            collector = NetworkCollector(session, scope_host=scope)
            exerciser = (FormExerciser(advisor=self.form_advisor, verbose=self.verbose)
                         if self.exercise_forms else None)
            spa_routes: list[str] = []  # 하베스터가 발견한 검색 라우트(합성 페이지로 승격)
            spa_seen: set[tuple] = set()  # (프래그먼트 라우트, 파라미터) — 같은 뷰 중복 방지
            search_backends: set = set()  # (path, param) — 마커로 인과 상관된 검색 백엔드 XHR
            search_markers: set = set()   # 제출한 검색 마커들(최종 스냅샷 재상관용)

            def _after_visit(profile: Any) -> None:
                # 각 페이지 방문 직후 네트워크 로그를 수집해 크롤과 동기화
                collector.collect()
                # 능동 크롤: 폼을 안전하게 제출해 숨은 쓰기 API 를 유발한 뒤 재수집
                if exerciser is not None and not profile.error:
                    try:
                        exerciser.exercise_current_page(session.driver, profile.url)
                    except Exception:  # noqa: BLE001 - 폼 조작 실패가 크롤을 막지 않도록
                        pass
                    # 상호작용 확장: 막는 오버레이를 걷어내고, 폼 없는 '쓰기 액션 버튼'
                    # (Add to Cart·Save·Post 류)을 안전하게 클릭해 숨은 쓰기 XHR 을 발사.
                    # 선택은 라벨 의미(쓰기 동사)+파괴 veto 로만 — 앱 비과적합. 발견 전용.
                    # A/B 토글(기본 ON): INTERACT_EXERCISE=0 이면 이 단계만 끈다(ablation용).
                    if os.environ.get("INTERACT_EXERCISE", "1") != "0":
                        try:
                            exerciser.dismiss_overlays(session.driver)
                            exerciser.exercise_action_buttons(session.driver, profile.url)
                        except Exception:  # noqa: BLE001 - 액션 실패가 크롤을 막지 않도록
                            pass
                    collector.collect()
                # SPA 검색 하베스터: 검색창에 양성 마커 제출 → 생긴 해시 라우트를 수집.
                # "auto" 면 explorer 의 SPA 자동감지 결과를 따른다(일반 사이트면 건너뜀).
                _ps = self.probe_spa_search
                _do_harvest = (_ps is True
                               or (_ps == "auto" and getattr(explorer, "is_spa", False)))
                if _do_harvest and not profile.error:
                    try:
                        import uuid as _uuid
                        from urllib.parse import urlsplit

                        from .spa_search import harvest_search_routes
                        from ..core.urls import query_pairs
                        marker = "sq" + _uuid.uuid4().hex[:8]
                        search_markers.add(marker)
                        for r in harvest_search_routes(session.driver, scope, marker=marker):
                            # 같은 SPA 뷰(프래그먼트 라우트 + 파라미터 집합)는 경로가 달라도
                            # 한 번만 — 중복 라우트 표현을 제거(리포트 품질·부하 절감).
                            route = urlsplit(r).fragment.split("?", 1)[0]
                            sig = (route, tuple(sorted(k for k, _ in query_pairs(r))))
                            if sig in spa_seen:
                                continue
                            spa_seen.add(sig)
                            spa_routes.append(r)
                            if self.verbose:
                                print(f"[SPA검색] 라우트 발견: {r}")
                        # 백엔드 상관: 검색이 유발한 XHR 을 신선할 때(페이지 이탈 전) 수집하고,
                        # 제출한 마커가 쿼리 '값'으로 담긴 GET 요청을 '검색 백엔드'로 인과 확정한다.
                        # (클라이언트 라우트만이 아니라 검색이 때리는 서버 주입면을 타이밍·분류 운에
                        #  기대지 않고 발견 — 범용: 값을 백엔드로 보내는 어떤 SPA 검색이든.)
                        # snapshot() 이 내부에서 collect()(버퍼 드레인) 후 레코드를 돌려준다.
                        for req in collector.snapshot().requests:
                            # JSON API 백엔드만 — HTML(SPA 쉘 index.html 류)은 주입면이 아님.
                            if (req.method or "GET").upper() != "GET" or not req.is_api:
                                continue
                            for k, v in query_pairs(req.url):
                                if v == marker:
                                    search_backends.add((req.path, k))
                    except Exception:  # noqa: BLE001 - 하베스터 실패가 크롤을 막지 않도록
                        pass

            explorer = PageExplorer(
                session,
                max_depth=self.max_depth,
                max_pages=self.max_pages,
                adaptive=self.adaptive_pages,
                keep_fragment=self.keep_fragment,
                include_subdomains=self.include_subdomains,
                verbose=self.verbose,
                after_visit=_after_visit,
            )
            crawl = explorer.crawl(target_url)
            self.detected_spa = explorer.is_spa     # 자동감지(또는 수동) 결과 노출(운영자 투명성)
            # 하베스터가 발견한 SPA 검색 라우트를 합성 페이지로 추가 →
            # build_web_profile step2 가 라우트를 보존한 query 입력 지점으로 올린다.
            self._add_spa_routes(crawl, spa_routes)
            # LLM 내비 자문: 제안 라우트를 방문+폼 제출해 숨은 쓰기 API 유발(네트워크 스냅샷 전)
            if self.nav_advisor is not None:
                self._nav_visit(session, collector, exerciser, crawl, target_url)
            # 운영자 시드 URL(드롭다운 네비 등으로 크롤이 못 밟는 취약 페이지) 방문 → 입력점 표면화.
            # 범용: 어떤 앱이든 '발견이 어려운 알려진 페이지'를 시드로 보강(탐지 측정용).
            if self.seed_urls:
                self._visit_urls(session, collector, exerciser, crawl, self.seed_urls)
            network = collector.snapshot()
            js_texts = None
            if self.analyze_js:
                js_texts = self._fetch_js(session, network, scope)
            # 세션 쿠키 추출(세션 닫히기 전) → 헤더 입력점 반사 사전게이트에 사용.
            header_cookies: dict[str, str] = {}
            try:
                header_cookies = {c["name"]: c["value"]
                                  for c in session.driver.get_cookies()}
            except Exception:
                header_cookies = {}
        profile = build_web_profile(target_url, crawl, network, js_texts=js_texts,
                                    header_cookies=header_cookies)
        # SPA 검색 백엔드(마커로 인과 확정): 검색이 때리는 서버 엔드포인트를 query 공격면으로
        # 확정 등록한다. api_param(GET)은 target_from_input_point 가 쿼리 주입으로 매핑하므로
        # SQLi/XSS/IDOR 탐지기가 바로 구동된다. 이미 있으면 건너뜀(중복 방지).
        # 최종 누적 스냅샷 재상관: 신선 스냅샷이 놓친(느리게 잡힌) 검색 백엔드까지 마커로 회수.
        if search_markers:
            from ..core.urls import query_pairs as _qp
            for req in network.requests:
                if (req.method or "GET").upper() != "GET" or not req.is_api:
                    continue                          # JSON API 백엔드만(HTML/SPA 쉘 제외)
                for _k, _v in _qp(req.url):
                    if _v in search_markers:
                        search_backends.add((req.path, _k))
        if search_backends:
            existing = {p.key() for p in profile.input_points}
            for path, param in sorted(search_backends):
                ip = InputPoint(kind="api_param", method="GET", location=path, param=param,
                                source="spa-search-xhr", vuln_hint=["sqli", "idor", "xss"])
                if ip.key() not in existing:
                    profile.input_points.append(ip)
                    existing.add(ip.key())
                    if self.verbose:
                        print(f"[SPA검색-백엔드] query 공격면 신규 등록(상관 발견): GET {path} param={param}")
                elif self.verbose:
                    print(f"[SPA검색-백엔드] 백엔드 인과 확정(이미 수집됨): GET {path} param={param}")
        # LLM 표면 자문: 死엔드포인트를 쓰기 입력점으로 승격(과대제안 — 게이트가 확정)
        if self.surface_advisor is not None:
            try:
                extra = self.surface_advisor.propose(profile, target_url)
                if extra:
                    profile.input_points.extend(extra)
                    if self.verbose:
                        print(f"[표면자문] LLM 쓰기 입력점 +{len(extra)}")
            except Exception:  # noqa: BLE001 - 자문 실패가 정찰을 막지 않도록
                pass
        return profile

    def _nav_visit(self, session: Any, collector: Any, exerciser: Any,
                   crawl: CrawlResult, target_url: str) -> None:
        """LLM 이 제안한 '콘텐츠 폼 라우트'를 방문해 폼을 제출(숨은 쓰기 API 유발) 후 재수집.

        LLM 은 '어디를 방문할지'만 정하고, 실제 제출은 FormExerciser 의 안전 게이트가 한다.
        방문한 라우트는 합성 페이지로 추가(조회 뷰 후보)하고 네트워크를 다시 수집한다.
        """
        import time
        try:
            routes = self.nav_advisor.propose(list(crawl.pages.keys()), target_url)
        except Exception:  # noqa: BLE001
            routes = []
        from ..browser.explorer import _EXTRACT_JS, profile_from_extract
        for url in routes:
            try:
                session.driver.get(url)
                time.sleep(0.6)   # SPA 렌더 안착
            except Exception:  # noqa: BLE001
                continue
            # 추출은 폼 제출 전에(exerciser 가 페이지를 결과화면으로 이탈시키기 전에 주입면 캡처).
            if url not in crawl.pages:
                try:
                    data = session.driver.execute_script(_EXTRACT_JS)
                    final = session.current_url()
                except Exception:  # noqa: BLE001
                    data, final = {}, url
                crawl.pages[url] = profile_from_extract(url, 1, data, final_url=final)
            if exerciser is not None:
                try:
                    exerciser.exercise_current_page(session.driver, url)
                except Exception:  # noqa: BLE001
                    pass
            collector.collect()
            if self.verbose:
                print(f"[내비자문] 방문+제출: {url}")

    def _visit_urls(self, session: Any, collector: Any, exerciser: Any,
                    crawl: CrawlResult, urls: list[str]) -> None:
        """운영자 시드 URL(크롤이 못 밟는 알려진 페이지)을 방문 → 폼 제출·네트워크 수집 → 페이지 등록.

        링크 크롤(_visit)과 **같은 추출**(profile_from_extract: 폼·단독입력·쿼리)을 공유 —
        시드/드롭다운 열거로 밟은 페이지도 폼 주입면이 표면화된다(이전엔 쿼리 파라미터만
        올라가 폼기반 GET/POST 취약 페이지를 통째로 놓쳤음). 범용 — 앱별 로직 없음."""
        import time
        from ..browser.explorer import _EXTRACT_JS, profile_from_extract
        for url in urls:
            try:
                session.driver.get(url)
                time.sleep(0.8)
            except Exception:  # noqa: BLE001
                continue
            # ★ 추출은 **폼 제출 전에** — exerciser 가 폼을 제출하면 페이지가 결과화면으로
            #   이탈해 원본 폼(특히 GET 검색폼)이 사라진다. 먼저 주입면을 캡처하고 나서 제출.
            registered = url in crawl.pages
            if not registered:
                try:
                    data = session.driver.execute_script(_EXTRACT_JS)
                    final = session.current_url()
                except Exception:  # noqa: BLE001
                    data, final = {}, url
                # 시드 페이지는 더 크롤하지 않으므로 링크 in_scope 는 무의미(None→False).
                crawl.pages[url] = profile_from_extract(url, 1, data, final_url=final)
            if exerciser is not None:
                try:
                    exerciser.exercise_current_page(session.driver, url)
                except Exception:  # noqa: BLE001
                    pass
            try:
                collector.collect()
            except Exception:  # noqa: BLE001
                pass
            if registered:
                continue
            if self.verbose:
                nf = len(crawl.pages[url].forms)
                print(f"[시드방문] {url} (폼 {nf}개)")

    @staticmethod
    def _add_spa_routes(crawl: CrawlResult, routes: list[str]) -> None:
        """발견한 검색 라우트 URL 들을 CrawlResult 에 합성 PageProfile 로 추가."""
        from ..core.urls import query_pairs
        for rurl in routes:
            if rurl in crawl.pages:
                continue
            qp = query_pairs(rurl)
            crawl.pages[rurl] = PageProfile(
                url=rurl, final_url=rurl, title="", depth=1,
                param_names=[k for k, _ in qp],
                param_values={k: v for k, v in qp},
            )

    def _fetch_js(self, session: Any, network: NetworkProfile,
                  scope: str) -> list[str] | None:
        """정찰 세션의 쿠키로 동일 호스트 JS 본문을 내려받아 정적 분석에 쓴다."""
        try:
            from .js_analyzer import fetch_js
            urls = network.js_resources()
            if not urls:
                return None
            cookies = {}
            try:
                cookies = {c["name"]: c["value"] for c in session.driver.get_cookies()}
            except Exception:  # noqa: BLE001
                pass
            texts = fetch_js(urls, cookies=cookies, scope_host=scope)
            if self.verbose:
                print(f"[JS정적분석] 스크립트 {len(urls)}개 중 {len(texts)}개 분석")
            return texts
        except Exception:  # noqa: BLE001 - JS 분석 실패가 정찰을 막지 않도록
            return None
