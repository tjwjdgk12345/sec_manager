"""탐지 결과 통합 및 우선순위화 (8주차).

여러 탐지기(XSS/SQLi/IDOR)가 만든 Finding 을 하나로 모아 중복을 정리하고,
영향도(impact) × 신뢰도(confidence)로 PoC 대상 후보를 우선순위화한다.
결과(PoCCandidate 목록)는 9-10주차 검증 단계의 입력이 된다.

우선순위 점수 = impact_weight[vuln_type] × confidence  (+ 신호 가중)
  - impact_weight: SQLi > IDOR > XSS (데이터/DB 영향 관점의 기본 심각도)
  - severity 라벨: high(≥0.7) / medium(≥0.45) / low
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .finding import VULN_IDOR, VULN_SQLI, VULN_XSS, Finding

# 끝 세그먼트가 객체 id(숫자/UUID/긴 hex)면 {id} 로 — 같은 엔드포인트의 다른 객체 인스턴스를
# 한 근본결함으로 접기 위함. src/agents/multiagent._endpoint_template 과 동일 규칙(순환 import 회피 복제).
_OBJ_SEG_RE = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{20,}|[0-9a-fA-F]{16,})$")


def _endpoint_template(url: str) -> str:
    """구체 객체 URL → 엔드포인트 템플릿(끝 객체 세그먼트를 {id}로). `/x/1`·`/x/52`·`/x/{uuid}` → `/x/{id}`."""
    p = urlsplit(url)
    segs = p.path.rstrip("/").split("/")
    if segs and _OBJ_SEG_RE.match(segs[-1]):
        segs[-1] = "{id}"
    return urlunsplit((p.scheme, p.netloc, "/".join(segs), "", ""))

# 취약점 유형별 기본 영향도 가중치
IMPACT_WEIGHT: dict[str, float] = {
    VULN_SQLI: 1.0,   # DB 직접 영향(데이터 유출/조작)
    VULN_IDOR: 0.85,  # 타 사용자 데이터 노출
    VULN_XSS: 0.7,    # 피해자 상호작용 필요(반사형)
}

# 신호 강도에 따른 소폭 가중 (실행/오류 확인은 재현성 높음)
SIGNAL_BONUS: dict[str, float] = {
    "reflected-executed": 0.1,
    "error-based": 0.1,
    "horizontal-idor": 0.05,
    "reflected-parsed": 0.05,
    "boolean-based": 0.05,
    "time-based": 0.0,
}


@dataclass
class PoCCandidate:
    finding: Finding
    priority: float
    severity: str            # high | medium | low
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "priority": self.priority,
            "severity": self.severity,
            "rationale": self.rationale,
            "vuln_type": self.finding.vuln_type,
            "signal": self.finding.signal,
            "location": self.finding.location,
            "confidence": self.finding.confidence,
            "preconditions": self.finding.preconditions,
            "repro_steps": self.finding.repro_steps,
        }


def _severity(priority: float) -> str:
    if priority >= 0.7:
        return "high"
    if priority >= 0.45:
        return "medium"
    return "low"


def _dedup(findings: list[Finding]) -> list[Finding]:
    """중복 제거(신뢰도 높은 쪽 유지).

    - IDOR: **엔드포인트 템플릿** 기준(param/signal 무관) — 같은 객체 엔드포인트의 다른 인스턴스
      (`/api/BasketItems/9`·`/10`·`/11`, 트레일링 슬래시 변형)와 같은-싱크 다른-목표를 한 root 로 접는다.
      서로 다른 엔드포인트/싱크(`/rest/basket/{id}` vs `/api/BasketItems` vs `/api/BasketItems/{id}`)는
      템플릿이 달라 유지 — 프로젝트 root 정의("같은 싱크 다른 목표=같은 root / 엔드포인트 다르면 별개 싱크").
    - SQLi/XSS: 기존대로 (url, param, signal) 기준(주입점별 구분 유지).
    """
    best: dict[tuple, Finding] = {}
    members: dict[tuple, list[Finding]] = {}
    for f in findings:
        if f.vuln_type == VULN_IDOR:
            key = (f.vuln_type, _endpoint_template(f.location.get("url", "")))
        else:
            key = (f.vuln_type, f.location.get("url", ""),
                   f.location.get("param", ""), f.signal)
        members.setdefault(key, []).append(f)
        cur = best.get(key)
        if cur is None or f.confidence > cur.confidence:
            best[key] = f
    # 접힌 인스턴스(같은 엔드포인트의 다른 객체 id)를 대표 finding 에 주석 — 정보 보존(리포트 표기용).
    for key, win in best.items():
        folded = [m.location.get("url", "") for m in members[key] if m is not win]
        if folded and isinstance(win.evidence.detail, dict):
            win.evidence.detail["folded_instances"] = folded[:20]
    return list(best.values())


def prioritize(findings: list[Finding]) -> list[PoCCandidate]:
    """Finding 목록 → 우선순위화된 PoC 후보 목록 (높은 순)."""
    candidates: list[PoCCandidate] = []
    for f in _dedup(findings):
        impact = IMPACT_WEIGHT.get(f.vuln_type, 0.5)
        bonus = SIGNAL_BONUS.get(f.signal, 0.0)
        priority = round(min(1.0, impact * f.confidence + bonus), 3)
        sev = _severity(priority)
        rationale = (
            f"{f.vuln_type.upper()} {f.signal} "
            f"(영향도 {impact:.2f} × 신뢰도 {f.confidence:.2f}"
            + (f" + 신호가중 {bonus:.2f}" if bonus else "")
            + f" = {priority:.2f})"
        )
        candidates.append(PoCCandidate(f, priority, sev, rationale))

    candidates.sort(key=lambda c: c.priority, reverse=True)
    return candidates


@dataclass
class TriageReport:
    candidates: list[PoCCandidate] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        by_sev: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for c in self.candidates:
            by_sev[c.severity] = by_sev.get(c.severity, 0) + 1
            by_type[c.finding.vuln_type] = by_type.get(c.finding.vuln_type, 0) + 1
        return {
            "total": len(self.candidates),
            "by_severity": by_sev,
            "by_type": by_type,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "candidates": [c.to_dict() for c in self.candidates],
        }


def triage(findings: list[Finding]) -> TriageReport:
    return TriageReport(candidates=prioritize(findings))
