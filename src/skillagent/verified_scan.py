"""검증 게이트 (스킬 에이전트 심화).

스킬 에이전트(LLM)는 자유롭게 조사해 '취약/아님' 결론을 낸다 — 그러나 7B 는
환각(없는데 취약 주장)·누락(있는데 못 봄)이 있다. 그래서 LLM 결론을 그대로 믿지
않고, **같은 대상에 결정론 탐지기를 돌려 교차확인**한다.

verdict 매트릭스 (LLM 주장 × 결정론 확인):
  - CONFIRMED            : 둘 다 취약 → 신뢰(보고 대상)
  - LLM_CLAIM_UNCONFIRMED: LLM 만 취약 주장, 결정론 미확인 → 환각 의심(보고 보류)
  - MISSED_BY_LLM        : 결정론은 취약, LLM 이 놓침 → 탐지기가 구제
  - AGREES_SAFE          : 둘 다 안전

핵심: **'취약 확정'은 결정론 확인이 있을 때만.** LLM 은 탐색·설명, 판정은 결정론.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..core.finding import Finding
from ..detectors.base import InjectionTarget
from ..detectors.sqli import SQLiDetector
from ..detectors.xss import XSSDetector
from .agent import SkillAgent

_POS = ("취약", "vulnerable", "injection 가능", "우회 성공", "확인됨", "exploitable")
_NEG = ("취약하지 않", "취약점 없", "not vulnerable", "no vulnerability", "아닙니다", "아님")


def claims_vulnerable(text: str) -> bool:
    """에이전트 결론 문장이 '취약하다'는 주장인지(부정 표현 제외)."""
    low = (text or "").lower()
    neg = any(n in text or n in low for n in _NEG)
    pos = any(p in text or p in low for p in _POS)
    return pos and not neg


@dataclass
class VerifiedResult:
    skill: str
    agent_conclusion: str
    agent_claims_vuln: bool
    confirmed: bool               # 결정론 탐지기가 확인했는가(이게 '확정'의 기준)
    verdict: str
    finding: Finding | None = None


def _confirm(skill: str, target: InjectionTarget, session: Any,
             delay: float = 0.0, try_time_based: bool = False) -> Finding | None:
    """결정론 탐지기로 교차확인. (IDOR 는 두 계정 컨텍스트 필요 → 여기선 미지원)

    delay: 연약한 타깃 보호용 요청 간 지연(젠틀 모드). SQLi 탐지기에 전달.
    try_time_based: 완전 블라인드(응답차·에러 없음) 타깃을 시간 기반으로도 확정할지.
      느리므로 기본 off(opt-in). SQLite 는 sleep 미지원이라 실효 낮음.
    XSS 는 브라우저 세션이 필수 — 세션이 없으면 결정론 확인 불가로 None(크래시 방지).
    """
    if skill == "sqli":
        f = SQLiDetector(try_time_based=try_time_based, delay=delay).run(None, target)
    elif skill == "xss":
        if session is None:
            return None  # 세션 없이는 XSS 결정론 확인 불가(직접 호출 크래시 방지)
        f = XSSDetector().run(session, target)
    else:
        return None
    return f[0] if f else None


class VerifiedSkillScan:
    """스킬 에이전트 조사 + 결정론 교차확인."""

    def __init__(self, agent: Any = None, try_time_based: bool = False) -> None:
        self.agent = agent or SkillAgent()
        self.try_time_based = try_time_based   # 게이트의 시간 기반 확정(opt-in)

    def scan(self, skill: str, target: InjectionTarget, task: str,
             session: Any = None, delay: float = 0.0) -> VerifiedResult:
        # target 을 에이전트에 전달 → 도구가 주입 지점에 바인딩(좌표 고정·본문 주입 자동)
        res = self.agent.run(skill, task, session=session, target=target)
        conclusion = getattr(res, "final_content", str(res))
        claims = claims_vulnerable(conclusion)
        finding = _confirm(skill, target, session, delay=delay,
                           try_time_based=self.try_time_based)
        confirmed = finding is not None
        verdict = (
            "CONFIRMED" if (claims and confirmed) else
            "LLM_CLAIM_UNCONFIRMED" if (claims and not confirmed) else
            "MISSED_BY_LLM" if (not claims and confirmed) else
            "AGREES_SAFE"
        )
        return VerifiedResult(skill, conclusion, claims, confirmed, verdict, finding)
