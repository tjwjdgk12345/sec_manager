"""GuidedCoordinator — 입력점을 하이브리드 전문가(GuidedAgent)로 라우팅·집계.

멀티에이전트의 상위 조율: 각 입력점(공격 표면)을 vuln 종류에 맞는 GuidedAgent 로 보내고,
결과를 티어로 모은다 — CONFIRMED(확정·0 FP) / NEAR_MISS(검토필요) / SAFE.

역할 분담 유지: 코디네이터(결정론)가 '어디에 어떤 전문가를' 배정(라우팅)·집계,
각 전문가 내부는 결정론 드라이버 + 초점 LLM(guided.py). 교차공유(한 전문가가 얻은
자격증명·토큰을 다른 전문가에)는 share_state 훅으로 확장 가능.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from .guided import GuidedAgent, GuidedResult, VulnSpec


@dataclass
class SharedState:
    """전문가 간 교차공유 상태 — 한 전문가의 발견을 다른 전문가가 쓴다(오케스트레이터 중재).

    예: SQLi 전문가가 덤프한 이메일/자격증명을 로그인·IDOR 전문가가 소비. 측정으로 얻은
    사실만 담는다(상상 아님).
    """
    emails: set = field(default_factory=set)        # SQLi 덤프 등에서 발견한 사용자 이메일
    credentials: list = field(default_factory=list)  # (email, secret) 쌍(해시일 수 있음)
    notes: list = field(default_factory=list)        # 교차공유 로그(리포트/감사용)


@dataclass
class GuidedTarget:
    """전문가에 배정할 대상 — vuln 종류 + 표시 라벨 + (측정이 배선된) spec + 메타(입력점 등)."""
    vuln: str
    label: str
    spec: VulnSpec
    meta: Any = None                                # 리포트용 입력점/위치 등(호출측이 채움)


@dataclass
class CoordResult:
    confirmed: list = field(default_factory=list)   # [(GuidedTarget, GuidedResult)]
    review: list = field(default_factory=list)      # [(GuidedTarget, GuidedResult)] NEAR_MISS
    safe: int = 0
    shared: Any = None                              # 교차공유 SharedState(run_guided 가 채움)

    def summary(self) -> dict:
        return {"confirmed": len(self.confirmed), "review": len(self.review),
                "safe": self.safe}


# 입력점 kind → vuln 종류(라우팅 규칙). 결정론 라우팅(스캔 라우터와 별개의 전문가 배정).
_KIND_VULN = {
    "query": ("sqli", "xss"), "json_body": ("sqli",), "form_body": ("sqli",),
    "api_param": ("sqli",), "header": ("sqli",), "cookie": ("sqli",),
    "path_id": ("idor",),
}


class GuidedCoordinator:
    def __init__(self, client: Any, max_steps: int = 6, verbose: bool = False) -> None:
        self.client = client
        self.max_steps = max_steps
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def run(self, targets: list[GuidedTarget]) -> CoordResult:
        """각 대상을 해당 전문가로 조사해 티어로 집계."""
        out = CoordResult()
        for t in targets:
            self._log(f"[배정] {t.vuln} ← {t.label}")
            try:
                r = GuidedAgent(self.client, t.spec, self.max_steps, self.verbose).run()
            except Exception as exc:  # noqa: BLE001
                self._log(f"       (전문가 오류, 스킵: {str(exc)[:80]})")
                continue
            if r.verdict == "CONFIRMED":
                out.confirmed.append((t, r))
                self._log(f"       → CONFIRMED [{r.signal}] (LLM주장={r.llm_vulnerable})")
            elif r.verdict == "NEAR_MISS":
                out.review.append((t, r))
                self._log(f"       → NEAR_MISS (LLM 취약주장, 측정신호 없음 → 검토)")
            else:
                out.safe += 1
        return out


def route_vuln_kinds(kind: str) -> tuple:
    """입력점 kind 에 배정할 vuln 종류들(결정론 라우팅)."""
    return _KIND_VULN.get(kind, ())


def build_targets(input_points: list[Any],
                  spec_for: Callable[[str, Any], VulnSpec | None]) -> list[GuidedTarget]:
    """입력점 목록 → GuidedTarget 목록. spec_for(vuln, input_point)→VulnSpec(측정 배선)은
    호출측이 제공(측정 프리미티브를 입력점에 바인딩). None 이면 그 대상은 건너뛴다.
    """
    targets: list[GuidedTarget] = []
    for ip in input_points:
        kind = getattr(ip, "kind", "") or ""
        hints = set(getattr(ip, "vuln_hint", []) or [])
        for vuln in route_vuln_kinds(kind):
            if hints and vuln not in hints:
                continue                       # hint 가 있으면 존중(없으면 kind 기본 배정)
            spec = spec_for(vuln, ip)
            if spec is None:
                continue
            label = f"{vuln}:{getattr(ip, 'location', '')}[{getattr(ip, 'param', '')}]"
            targets.append(GuidedTarget(vuln, label, spec, meta=ip))
    return targets
