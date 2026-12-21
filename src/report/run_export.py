"""run_export — 스캔 1회 결과를 기계가 읽을 구조화 JSON 으로 내보낸다.

이 JSON 이 리포트·후속 집계의 **데이터 계약**이다. 상세 서사는
Markdown/HTML 리포트가 담당하고, 여기서는 집계·지표에 필요한 구조만 뽑는다.

핵심은 각 확정 finding 의 **proof(확정 근거)** 요약 — "왜 이게 진짜인가"를 한 줄로.
확정 권한은 여전히 결정론 측정에 있으며(0 FP), 여기서는 그 측정 신호를 요약만 한다.
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from ..core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS

SCHEMA = "webvulnagent.run/1"


def summarize_proof(finding: Any) -> dict[str, str]:
    """확정 finding 의 측정 신호를 {kind,label,detail} 로 요약('확정 근거').

    결정론 게이트가 무엇을 보고 확정했는지를 사람이 읽을 한 줄로 압축한다.
    (판정을 바꾸지 않는다 — 이미 확정된 것에 대한 설명일 뿐.)
    """
    d = (getattr(finding.evidence, "detail", None) or {}) if finding.evidence else {}
    sig = finding.signal or ""
    excerpt = (getattr(finding.evidence, "response_excerpt", "") or "") if finding.evidence else ""

    # SQLi — UNION 실측 추출(가장 강한 증거)
    ge = d.get("grounded_exploit")
    if ge and ge.get("confirmed"):
        extra = f", 추출 {str(ge.get('extracted'))[:60]}" if ge.get("extracted") else ""
        return {"kind": "union-extract", "label": "UNION 데이터 추출(실측)",
                "detail": f"컬럼 {ge.get('columns')}개 · 반영 #{ge.get('reflected_column')}{extra}"}

    # 완성형 PoC 계열
    cp = d.get("complete_poc")
    if cp:
        t = cp.get("type")
        note = str(cp.get("note", ""))[:90]
        if t == "idor":
            return {"kind": "cross-access", "label": "인증 교차 접근(실측)", "detail": note}
        if t == "auth_bypass":
            return {"kind": "auth-bypass", "label": "인증 우회(비번 없이 로그인)", "detail": note}
        if t == "xss":
            return {"kind": "browser-exec", "label": "브라우저 실행", "detail": note}
        if t == "body-idor":
            return {"kind": "forged-write", "label": "본문 위조 쓰기(리드백 차등)", "detail": note}

    # 파라미터 오염(HPP) 쓰기 IDOR — 피해자 자원 리드백 차등
    before, after = d.get("verify_before"), d.get("verify_after")
    if sig == "param-pollution-idor" or (before is not None and after is not None):
        if before is not None and after is not None:
            return {"kind": "readback-diff", "label": "파라미터오염 쓰기(리드백 차등)",
                    "detail": f"피해자 자원 대상값 {before}→{after}"}

    # XSS — 브라우저에서 스크립트가 실제 실행됨
    if d.get("script_executed"):
        return {"kind": "browser-exec", "label": "브라우저 스크립트 실행",
                "detail": "onerror 핸들러 실행(window 마커 HIT)"}

    # SQLi — DB 오류 시그니처
    if "error" in sig or d.get("db_error"):
        snippet = (d.get("db_error") or excerpt or "")
        return {"kind": "db-error", "label": "DB 오류 시그니처", "detail": str(snippet)[:80]}

    # SQLi — 시간 기반(SLEEP 재현)
    if "time" in sig or "blind" in sig:
        delay = d.get("delay") or d.get("elapsed") or d.get("delta")
        return {"kind": "time-based", "label": "시간 지연 재현(SLEEP)",
                "detail": f"지연 {delay}s" if delay else "지연 재현"}

    # IDOR 일반 — 교차 접근
    if finding.vuln_type == VULN_IDOR:
        return {"kind": "cross-access", "label": "교차 접근 재현",
                "detail": str(getattr(finding, "verify_note", "") or "")[:80]}

    # 폴백 — 신호 자체
    return {"kind": "signal", "label": sig or "탐지 신호",
            "detail": str(getattr(finding, "verify_note", "") or "")[:80]}


def _finding_row(finding: Any) -> dict[str, Any]:
    loc = finding.location or {}
    ev = finding.evidence
    return {
        "vuln_type": finding.vuln_type,
        "signal": finding.signal,
        "confidence": finding.confidence,
        "location": {"url": loc.get("url", ""), "method": loc.get("method", ""),
                     "param": loc.get("param", ""), "kind": loc.get("kind", "")},
        "verified": bool(getattr(finding, "verified", False)),
        "verify_note": getattr(finding, "verify_note", "") or "",
        "evidence": {
            "request": (getattr(ev, "request", "") or "") if ev else "",
            "response_excerpt": (getattr(ev, "response_excerpt", "") or "")[:300] if ev else "",
        },
        "proof": summarize_proof(finding),
    }


def _nearmiss_worth_review(nm: Any) -> bool:
    d = ((getattr(nm.evidence, "detail", None) or {}) if nm.evidence else {})
    return bool(d.get("triage", {}).get("worth_review"))


def build_run_export(
    candidates: list[Any],
    target: str,
    *,
    near_misses: list[Any] | None = None,
    elapsed_s: float = 0.0,
    scans_run: int = 0,
    stages: list[dict] | None = None,
    timings: list[tuple[str, float]] | None = None,
    mode: str = "deterministic",
    model: str = "",
    judged_endpoints: int = 0,
    judge_mode: str = "",
    self_consistency_n: int = 0,
) -> dict[str, Any]:
    """triage 후보 + near-miss → 대쉬보드용 구조화 dict.

    confirmed = rep.candidates (게이트 통과한 확정 집합), near_misses = 미확정 반응(FN 티어).
    false_positives 는 **이 스캐너가 측정하지 못한다** — FP 는 독립 GT 대조로만 산출되므로
    null(미측정)로 내보낸다. 예전엔 0 으로 하드코딩했으나 "측정값 아닌 0" 이 리포트·표에
    그대로 새어 삭제함(2026-12-21). GT 채점은 eval/score_bwapp.py 가 별도로 한다.
    """
    near_misses = near_misses or []
    stages = stages or []

    by_type = {VULN_XSS: 0, VULN_SQLI: 0, VULN_IDOR: 0}
    by_sev = {"high": 0, "medium": 0, "low": 0}
    findings_out: list[dict[str, Any]] = []
    for c in candidates:
        f = c.finding
        by_type[f.vuln_type] = by_type.get(f.vuln_type, 0) + 1
        by_sev[c.severity] = by_sev.get(c.severity, 0) + 1
        row = _finding_row(f)
        row["severity"] = c.severity
        row["priority"] = round(float(c.priority), 3)
        row["rationale"] = c.rationale
        findings_out.append(row)

    nm_review = [nm for nm in near_misses if _nearmiss_worth_review(nm)]
    nm_out = []
    for nm in nm_review:
        d = ((getattr(nm.evidence, "detail", None) or {}) if nm.evidence else {})
        tri, nmd = d.get("triage", {}), d.get("near_miss", {})
        loc = nm.location or {}
        nm_out.append({
            "vuln_type": nm.vuln_type,
            "guess": tri.get("guess") or nm.vuln_type,
            "votes": tri.get("votes", ""),
            "reason": tri.get("reason", ""),
            "location": {"url": loc.get("url", ""), "method": loc.get("method", ""),
                         "param": loc.get("param", "")},
            "reaction": f"{nmd.get('base_status', '?')}→{nmd.get('status', '?')}",
        })

    verified = sum(1 for c in candidates if getattr(c.finding, "verified", False))
    return {
        "schema": SCHEMA,
        "meta": {
            "target": target,
            "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "mode": mode,
            "model": model or None,
            "pipeline": "orchestrated-multiagent",
            "elapsed_s": round(float(elapsed_s), 1),
            "scans_run": int(scans_run),
            "stages": stages,
            "timings": [{"name": n, "s": round(float(s), 1)} for n, s in (timings or [])],
            # E2 재현용: 어떤 판정 arm·몇 표 투표로 돌았는지(ablation 집계가 파일만 보고 식별).
            "judge_mode": judge_mode or None,
            "self_consistency_n": int(self_consistency_n) or None,
        },
        "summary": {
            "confirmed": len(candidates),
            "verified": verified,
            "by_type": by_type,
            "by_severity": by_sev,
            "near_miss_total": len(near_misses),
            "near_miss_worth_review": len(nm_review),
            # FP 는 이 스캐너가 측정하지 않는다(확정/미확정만 집계). 진짜 FP 는 독립 GT 대조(eval/
            # score_bwapp.py)로만 나오므로 null = 미측정. "측정값 아닌 0" 을 출력하지 않는다.
            "false_positives": None,
            "false_positives_measured": False,
            # E1: 0-FP 분모 — 판정이 평가한 주입면(input_point) 수. "N개 중 0 FP" 를 분모와 함께 보고.
            # clean_negatives = 판정했으나 미확정(= 주입면 − 확정; 사후패스 확정이 주입면 외여도 음수 방지).
            "judged_endpoints": int(judged_endpoints),
            "clean_negatives": max(0, int(judged_endpoints) - len(candidates)),
        },
        "findings": findings_out,
        "near_misses": nm_out,
    }


def write_run_export(path: str | Path, export: dict[str, Any]) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(export, ensure_ascii=False, indent=2), encoding="utf-8")
    return p
