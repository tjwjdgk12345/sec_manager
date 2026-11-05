"""탐지·검증 단계가 공유하는 결과 스키마 (4주차: 입출력 형식 통일).

Detector 는 Finding 을 만들어내고, Verifier(9-10주차)는 같은 Finding 에
verified 플래그와 추가 증거를 채워 넣는다. ReportGenerator 는 Finding 목록을 읽어
보고서를 만든다. 즉 파이프라인 전 구간이 이 한 가지 구조를 공유한다.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# 취약점 유형 상수
VULN_XSS = "xss"
VULN_SQLI = "sqli"
VULN_IDOR = "idor"

# near-miss 신호 — 탐지기가 '반응은 감지했으나 결정론 게이트(0 FP)의 확정 시그니처에는
# 못 미친' 경우. 확정 finding 이 아니다. 오케스트레이터가 report.findings 가 아니라
# report.near_misses 로 격리하고, LLM 트리아지(선택)가 '검토 필요'로 승격할 수 있다.
# (FN 을 줄이기 위한 별도 티어 — 확정 권한은 여전히 결정론, 0 FP 보존.)
SIGNAL_NEAR_MISS = "near-miss"


@dataclass
class Evidence:
    """왜 취약(또는 성공)이라 판단했는지에 대한 근거."""

    request: str = ""            # 재현 요청 요약 (method + url + payload)
    response_excerpt: str = ""   # 응답/DOM 에서 근거가 되는 부분 발췌
    detail: dict[str, Any] = field(default_factory=dict)  # 신호별 상세값


@dataclass
class Finding:
    """탐지된 취약점 후보(또는 검증된 취약점) 하나."""

    vuln_type: str                          # VULN_XSS | VULN_SQLI | VULN_IDOR
    location: dict[str, Any]                # {"url","method","param"}
    signal: str                             # 예: "reflected-executed", "error-based"
    confidence: float                       # 0.0 ~ 1.0 (탐지 신뢰도)
    evidence: Evidence = field(default_factory=Evidence)
    repro_steps: list[str] = field(default_factory=list)
    preconditions: dict[str, Any] = field(default_factory=dict)

    # 검증 단계(Verifier)가 채우는 필드
    verified: bool = False                  # 공격 성공이 확정되었는가
    verify_note: str = ""                   # 검증 결과/실패 사유

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def summary_line(self) -> str:
        loc = self.location
        v = "확정" if self.verified else "후보"
        return (
            f"[{self.vuln_type}/{self.signal}] "
            f"{loc.get('method','')} {loc.get('url','')} "
            f"param={loc.get('param','')} "
            f"conf={self.confidence:.2f} ({v})"
        )
