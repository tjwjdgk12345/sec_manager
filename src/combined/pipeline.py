"""A+B 결합 파이프라인 (두 실험을 하나로).

흐름: **B(스킬 에이전트 + 결정론 검증 게이트)**가 플레이북 따라 넓게 탐색·교차확인 →
'결정론으로 확정된' 주입점만 **A(기법 레지스트리 + LLM 순서)**로 넘겨 완성형
익스플로잇(UNION/덤프/인증우회/블라인드)까지 밀어붙인다.

설계 불변식(두 브랜치가 공유하던 것을 한 줄로):
  - **탐색·전략은 LLM**(B의 자유 조사, A의 기법 순서),
  - **판정·완성형은 결정론**(B의 검증 게이트, A의 성공 판정).
  - 그래서 A 에 넘기는 건 **vr.confirmed 인 지점뿐** — LLM 환각(LLM_CLAIM_UNCONFIRMED)은
    절대 익스플로잇하지 않는다. 누락(MISSED_BY_LLM)은 게이트가 구제했으니 그대로 완성형행.

인가된 테스트 대상 전용.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.finding import Finding
from ..detectors.base import InjectionTarget
from ..detectors.idor import IDORDetector, IDORTarget
from ..skillagent.verified_scan import VerifiedSkillScan, claims_vulnerable
from ..techniques.registry import TechniqueRegistry
from ..techniques.selector import TechniqueSelector


def _verdict(claims: bool, confirmed: bool) -> str:
    return ("CONFIRMED" if (claims and confirmed) else
            "LLM_CLAIM_UNCONFIRMED" if (claims and not confirmed) else
            "MISSED_BY_LLM" if (not claims and confirmed) else
            "AGREES_SAFE")

# 브라우저 세션이 반드시 필요한 스킬(관측 도구가 DOM 실행/탐지에 driver 사용).
# sqli/idor 는 HTTP(requests)만으로 동작 → 세션 불필요.
_SESSION_REQUIRED_SKILLS = {"xss"}


@dataclass
class CombinedResult:
    """B 탐색/확정 + A 완성형 익스플로잇을 한 번에 담은 결과."""

    skill: str
    target: str
    verdict: str                    # B 검증 게이트: CONFIRMED / MISSED_BY_LLM / LLM_CLAIM_UNCONFIRMED / AGREES_SAFE
    confirmed: bool                 # 결정론 확인(= A 로 넘길 자격)
    exploited: bool                 # A 가 완성형 PoC 를 만들었는가
    technique: str | None = None    # 성공한 기법 이름
    complete_poc: dict = field(default_factory=dict)
    agent_conclusion: str = ""
    finding: Finding | None = None

    def one_line(self) -> str:
        tail = f" → {self.technique}" if self.exploited else ""
        return f"[{self.verdict}] confirmed={self.confirmed} exploited={self.exploited}{tail}"


class CombinedScanner:
    """B(스킬 에이전트+게이트) → A(기법 레지스트리) 결합 스캐너."""

    def __init__(self, agent: Any = None, registry: TechniqueRegistry | None = None,
                 client: Any = None, verbose: bool = False) -> None:
        # B: LLM 자유 조사 + 결정론 교차확인
        self.verifier = VerifiedSkillScan(agent=agent)
        # A: 적용 가능한 기법을 LLM 순서로 시도, 성공 판정은 결정론
        self.selector = TechniqueSelector(registry or TechniqueRegistry(),
                                          client=client, verbose=verbose)
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def scan(self, skill: str, target: InjectionTarget, task: str,
             session: Any = None, delay: float = 0.0) -> CombinedResult:
        # 세션 가드: xss 는 브라우저 세션 필수 — 없으면 깊은 곳에서 크래시하지 말고 즉시 실패.
        if skill in _SESSION_REQUIRED_SKILLS and session is None:
            raise ValueError(
                f"스킬 '{skill}' 은 브라우저 세션이 필요합니다(session=BrowserSession(...)). "
                "sqli/idor 는 세션 없이 가능.")
        # 1) B: 스킬 플레이북으로 조사하고, 결정론 탐지기로 교차확인(delay=젠틀 전파)
        vr = self.verifier.scan(skill, target, task, session=session, delay=delay)
        self._log(f"[B] {skill} {target.url} → verdict={vr.verdict} "
                  f"confirmed={vr.confirmed}")
        res = CombinedResult(
            skill=skill, target=target.url, verdict=vr.verdict,
            confirmed=vr.confirmed, exploited=False,
            agent_conclusion=vr.agent_conclusion or "", finding=vr.finding)

        # 2) A: '결정론으로 확정된' 지점만 완성형 익스플로잇으로 승격.
        #    환각 주장(LLM_CLAIM_UNCONFIRMED)은 여기서 걸러져 A 로 가지 않는다.
        if vr.confirmed and vr.finding is not None:
            tr = self.selector.exploit(vr.finding, session=session, delay=delay)
            if tr.success:
                res.exploited = True
                res.technique = tr.technique
                res.complete_poc = (vr.finding.evidence.detail.get("complete_poc")
                                    or tr.poc or {})
                self._log(f"[A] 완성형: {tr.technique} — {tr.summary[:80]}")
            else:
                self._log(f"[A] 확정됐으나 완성형 기법 실패: {tr.summary[:80]}")
        return res

    def scan_idor(self, idor_target: IDORTarget, task: str, session: Any = None,
                  delay: float = 0.0, run_agent: bool = True) -> CombinedResult:
        """IDOR 전용 결합 — 단일 주입점이 아니라 두 계정 컨텍스트(IDORTarget)가 입력.

        B(idor 스킬 LLM 조사, 선택) + 결정론 교차확인(IDORDetector) → 확정 시 A 의
        idor_access 기법으로 교차 접근 완성형 PoC 표면화. 검증 게이트 의미는 동일:
        confirmed(결정론 교차접근 재현)일 때만 완성형으로 승격.
        """
        conclusion, claims = "", False
        if run_agent:
            res = self.verifier.agent.run("idor", task, session=session)
            conclusion = getattr(res, "final_content", str(res))
            claims = claims_vulnerable(conclusion)
        findings = IDORDetector().run(None, idor_target)
        finding = findings[0] if findings else None
        confirmed = finding is not None
        verdict = _verdict(claims, confirmed)
        self._log(f"[B] idor {idor_target.url_template} → verdict={verdict} "
                  f"confirmed={confirmed}")
        out = CombinedResult(
            skill="idor", target=idor_target.url_template, verdict=verdict,
            confirmed=confirmed, exploited=False, agent_conclusion=conclusion,
            finding=finding)
        if confirmed and finding is not None:
            tr = self.selector.exploit(finding, session=session, delay=delay)
            if tr.success:
                out.exploited = True
                out.technique = tr.technique
                out.complete_poc = (finding.evidence.detail.get("complete_poc")
                                    or tr.poc or {})
                self._log(f"[A] 완성형: {tr.technique}")
        return out
