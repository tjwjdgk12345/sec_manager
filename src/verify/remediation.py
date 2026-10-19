"""검색 기반 재시도 (OT 9-10주: "실패하거나 증거 부족하면 검색 결과와 코드를 수정해 재실행").

Verifier 가 재현에 실패하면, RemediationAdvisor 가 대체 페이로드를 제안하고
해당 탐지기로 **재시도**한다. 제안 출처는 두 가지(graceful):
  - Gemini(Google Search 그라운딩): 최신 웹 지식으로 우회/대체 페이로드 제안
  - 휴리스틱 폴백: 키가 없으면 결정론적 대체 페이로드 세트 사용

안전: 재시도도 탐지 때와 같은 비파괴 원칙. 제안 페이로드는 주입 테스트에만 쓴다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from ..core.finding import VULN_SQLI, Finding
from ..detectors.base import InjectionTarget
from ..detectors.sqli import SQLiDetector
from ..llm.gemini import GeminiClient

# 키가 없을 때 쓰는 결정론적 대체 SQLi 페이로드(컨텍스트/인코딩 다양화)
_HEURISTIC_SQLI = [
    "1')", "1')-- ", "1\")", "1\")-- ",          # 괄호/따옴표 컨텍스트
    "1'||'", "1'+'", "1' AND '1'='1",             # 문자열 연결/조건
    "1%27", "1%2527",                              # URL/이중 URL 인코딩
    "1`", "1;", "1/**/AND/**/1=1",                 # 백틱/주석 우회
]

_SYSTEM = (
    "너는 웹 보안 전문가다. 이미 의심되지만 **재현에 실패한** 취약점에 대해, "
    "최신 웹 지식을 검색해 재현을 성사시킬 **대체 주입 페이로드**를 제안한다. "
    "비파괴 테스트 페이로드만 제안한다. 반드시 아래 JSON 하나만 출력:\n"
    '{"analysis": "<실패 원인 추정 한줄>", "payloads": ["<값1>", "<값2>", ...]}'
)


@dataclass
class RemediationSuggestion:
    payloads: list[str] = field(default_factory=list)
    analysis: str = ""
    sources: list[str] = field(default_factory=list)
    via: str = "heuristic"           # gemini-search | heuristic


class RemediationAdvisor:
    def __init__(self, gemini: GeminiClient | None = None) -> None:
        self.gemini = gemini or GeminiClient()

    def suggest(self, finding: Finding, failure_note: str = "") -> RemediationSuggestion:
        """재현 실패한 finding 에 대해 대체 페이로드를 제안."""
        if self.gemini.is_available():
            s = self._suggest_gemini(finding, failure_note)
            if s and s.payloads:
                return s
        # 폴백: 결정론적 대체 페이로드
        return RemediationSuggestion(
            payloads=list(_HEURISTIC_SQLI), analysis="휴리스틱 대체 페이로드", via="heuristic",
        )

    def _suggest_gemini(self, finding: Finding, failure_note: str) -> RemediationSuggestion | None:
        loc = finding.location
        prompt = (
            f"취약점 유형: {finding.vuln_type}\n"
            f"위치: {loc.get('method')} {loc.get('url')} (파라미터 {loc.get('param')})\n"
            f"관측 신호: {finding.signal}\n재현 실패 메모: {failure_note}\n"
            f"증거: {json.dumps(finding.evidence.detail, ensure_ascii=False)[:400]}\n"
            "이 대상에서 재현을 성사시킬 대체 페이로드를 검색 기반으로 제안하라."
        )
        try:
            text, sources = self.gemini.generate_grounded(
                prompt, system=_SYSTEM, use_search=True)
        except Exception:  # noqa: BLE001 - API 실패 → 폴백
            return None
        data = _parse_json(text)
        if not data:
            return None
        payloads = data.get("payloads")
        if not isinstance(payloads, list):
            return None
        return RemediationSuggestion(
            payloads=[str(p) for p in payloads][:12],
            analysis=str(data.get("analysis") or ""),
            sources=sources, via="gemini-search",
        )


def _target_of(finding: Finding) -> InjectionTarget:
    loc = finding.location
    return InjectionTarget(
        url=loc.get("url", ""), param=loc.get("param", ""),
        method=loc.get("method", "GET"), kind=loc.get("kind", "query"),
        body_template=loc.get("body_template"),
    )


def verify_with_retry(
    finding: Finding,
    session,
    verifier,
    advisor: RemediationAdvisor,
    sqli_detector: SQLiDetector | None = None,
) -> Finding:
    """먼저 일반 재현 검증. 실패하면 advisor 제안 페이로드로 재시도(현재 SQLi).

    재시도로 성사되면 verified=True 와 사용한 페이로드/출처를 근거에 남긴다.
    """
    verifier.verify(finding, session=session)
    if finding.verified:
        return finding
    if finding.vuln_type != VULN_SQLI:
        return finding  # 재시도는 현재 SQLi 페이로드 변형만 지원

    det = sqli_detector or SQLiDetector()
    target = _target_of(finding)
    sugg = advisor.suggest(finding, finding.verify_note or "")
    for payload in sugg.payloads:
        hit = det.try_payload(session, target, payload)
        if hit:
            finding.verified = True
            finding.verify_note = f"재시도 성공({sugg.via}): payload={payload!r}"
            finding.evidence.detail["remediation"] = {
                "via": sugg.via, "payload": payload,
                "analysis": sugg.analysis, "sources": sugg.sources,
            }
            return finding
    finding.verify_note = (finding.verify_note or "") + f" | 재시도 실패({sugg.via})"
    return finding


def _parse_json(text: str) -> dict | None:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
