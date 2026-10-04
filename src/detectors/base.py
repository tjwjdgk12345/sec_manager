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
from urllib.parse import urlencode, urlsplit, urlunsplit

from ..core.finding import Finding

if TYPE_CHECKING:
    from ..browser.session import BrowserSession


@dataclass
class InjectionTarget:
    """값을 주입할 구체적 위치.

    - kind="query": url 의 쿼리 파라미터 `param` 에 값을 넣는다 (GET).
    - kind="form" : page_url 페이지에서 name=`param` 필드를 채우고 제출한다.
    """

    url: str                         # 대상 URL (query면 여기에 파라미터를 얹음)
    param: str                       # 주입할 파라미터/필드 이름
    method: str = "GET"
    kind: str = "query"              # query | form
    page_url: str | None = None      # form: 폼이 있는 페이지 URL
    submit_selector: str | None = None  # form: 제출 버튼 CSS (없으면 form.submit())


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

    query/form 만 일반 주입 대상으로 변환한다.
    api_param/path_id 는 None 을 돌려준다(SQLi/IDOR 탐지기 단계에서 별도 처리).
    """
    base = _base_of(base_url)
    abs_url = base + (ip.location if ip.location.startswith("/") else "/" + ip.location)
    if ip.kind == "query":
        # 정찰이 관찰한 원래 값(example_value)을 URL 에 실어 기준값으로 전달.
        # 문자열/LIKE 컨텍스트는 기준값이 실제 데이터와 매칭돼야 참/거짓 구분이 됨.
        example = getattr(ip, "example_value", None)
        if example:
            abs_url = abs_url + "?" + urlencode({ip.param: example})
        return InjectionTarget(url=abs_url, param=ip.param, method="GET", kind="query")
    if ip.kind == "form":
        page = None
        if ip.source.startswith("page:"):
            page = ip.source[len("page:"):].split(" ")[0]
        return InjectionTarget(
            url=abs_url, param=ip.param, method=ip.method, kind="form", page_url=page
        )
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
