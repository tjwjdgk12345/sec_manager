"""Detector 공통 인터페이스와 주입 대상(InjectionTarget) 정의.

각 탐지기(XSS/SQLi/IDOR)는 Detector 를 상속해 run() 을 구현한다.
run() 은 브라우저 세션과 하나의 주입 대상을 받아 Finding 목록을 돌려준다.

InjectionTarget 은 정찰 단계의 InputPoint(공격 표면)를
"실제로 값을 주입할 수 있는 구체적 위치"로 바꾼 것이다.
targets_from_profile() 로 WebProfile → InjectionTarget 목록을 만든다.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from ..core.finding import Finding

if TYPE_CHECKING:
    from ..browser.session import BrowserSession


@dataclass
class InjectionTarget:
    """값을 주입할 구체적 위치.

    - kind="query"    : url 의 쿼리 파라미터 `param` 에 값을 넣는다 (GET).
    - kind="form"     : page_url 페이지에서 name=`param` 필드를 채우고 제출한다.
    - kind="json_body": url 로 JSON 본문을 POST/PUT/PATCH 하되, body_template 의
                        `param` 필드에 값을 주입한다(나머지 필드는 정상값 유지).
    - kind="form_body": url 로 application/x-www-form-urlencoded 본문을 POST 하되,
                        body_template 의 `param` 필드에 값을 주입한다(나머지 유지).
                        (고전적 폼 POST 주입면 — json_body 의 urlencoded 짝)
    """

    url: str                         # 대상 URL (query면 여기에 파라미터를 얹음)
    param: str                       # 주입할 파라미터/필드 이름
    method: str = "GET"
    kind: str = "query"              # query | form | form_body | json_body | header | cookie
    page_url: str | None = None      # form: 폼이 있는 페이지 URL
    submit_selector: str | None = None  # form: 제출 버튼 CSS (없으면 form.submit())
    body_template: dict[str, Any] | None = None  # json_body/form_body: 주입 시 유지할 본문 틀


class Detector(ABC):
    vuln_type: str = ""

    @abstractmethod
    def run(
        self, session: "BrowserSession", target: InjectionTarget
    ) -> list[Finding]:
        """주어진 주입 대상에 대해 탐지를 수행하고 Finding 목록을 반환."""
        raise NotImplementedError

    def scan(
        self, session: "BrowserSession", targets: list[InjectionTarget]
    ) -> list[Finding]:
        """여러 주입 대상을 순회하며 탐지."""
        findings: list[Finding] = []
        for t in targets:
            findings.extend(self.run(session, t))
        return findings


def _base_of(url: str) -> str:
    p = urlsplit(url)
    netloc = (p.hostname or "").lower() + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, netloc, "", "", ""))


def target_from_input_point(ip: Any, base_url: str) -> InjectionTarget | None:
    """InputPoint 하나 → InjectionTarget.

    query / api_param(GET) 은 쿼리 주입 대상으로, json_body 는 JSON 본문 주입 대상으로,
    form 은 폼 주입 대상으로 변환한다. path_id 는 None (IDOR 단계에서 별도 처리).
    """
    from ..core.urls import set_query_param

    base = _base_of(base_url)
    abs_url = base + (ip.location if ip.location.startswith("/") else "/" + ip.location)

    # query 와 GET api_param 은 동일하게 쿼리 파라미터 주입으로 다룬다.
    # (api_param: SPA 뒤 XHR 로 발견된 엔드포인트 — Juice Shop /rest/products/search?q 등)
    if ip.kind in ("query", "api_param") and (ip.method or "GET").upper() == "GET":
        example = getattr(ip, "example_value", None)
        if example:
            abs_url = set_query_param(abs_url, ip.param, example)
        return InjectionTarget(url=abs_url, param=ip.param, method="GET", kind="query")
    # json_body: POST/PUT/PATCH JSON 본문의 한 필드에 주입 (나머지 필드는 틀에서 유지)
    if ip.kind == "json_body":
        body = getattr(ip, "body_example", None) or {ip.param: ""}
        return InjectionTarget(
            url=abs_url, param=ip.param, method=(ip.method or "POST").upper(),
            kind="json_body", body_template=dict(body),
        )
    # form_body: POST urlencoded 본문의 한 필드에 주입 (나머지 필드는 틀에서 유지).
    #   고전적 폼 POST(application/x-www-form-urlencoded) 주입면. 브라우저 제출(form)이
    #   XSS 실행을 담당하고, 이쪽은 HTTP 로 본문을 직접 실어 SQLi 를 본다.
    if ip.kind == "form_body":
        body = getattr(ip, "body_example", None) or {ip.param: ""}
        return InjectionTarget(
            url=abs_url, param=ip.param, method=(ip.method or "POST").upper(),
            kind="form_body", body_template=dict(body),
        )
    # header/cookie: 요청 헤더·쿠키 값에 주입 (param 은 헤더/쿠키 이름)
    if ip.kind in ("header", "cookie"):
        return InjectionTarget(url=abs_url, param=ip.param,
                               method=(ip.method or "GET").upper(), kind=ip.kind)
    if ip.kind == "form":
        page = None
        if ip.source.startswith("page:"):
            page = ip.source[len("page:"):].split(" ")[0]
        return InjectionTarget(
            url=abs_url, param=ip.param, method=ip.method, kind="form", page_url=page,
            body_template=dict(getattr(ip, "body_example", None) or {}),
        )
    # path_self: 경로 반사(PHP_SELF 류) — 스크립트 경로 자체가 입력. 값은 경로 세그먼트로 덧붙는다
    #   (param 은 위치 표기 '__PATH__'; XSS 전용 — build_xss_tools 가 kind 보고 경로에 주입).
    if ip.kind == "path_self":
        return InjectionTarget(url=abs_url, param=ip.param, method="GET", kind="path_self")
    return None


def targets_from_profile(
    profile: Any, base_url: str, kinds: tuple[str, ...] = ("query", "form")
) -> list[InjectionTarget]:
    """WebProfile 의 InputPoint 목록 → InjectionTarget 목록."""
    targets: list[InjectionTarget] = []
    for ip in profile.input_points:
        if ip.kind not in kinds:
            continue
        t = target_from_input_point(ip, base_url)
        if t is not None:
            targets.append(t)
    return targets
