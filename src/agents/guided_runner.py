"""guided_runner — GuidedCoordinator 를 실제 recon 프로파일에 배선하고 결과를 Finding 으로.

측정 함수(measure_fn)를 입력점에 바인딩해 spec 을 만들고, 코디네이터로 전문가를 돌린다.
CONFIRMED → 확정 Finding(0 FP: 측정 신호 기준), NEAR_MISS → near-miss Finding(검토 티어).

v1 배선: SQLi(query/json_body). XSS(브라우저 세션)·IDOR(2계정)는 spec_for 에서 None →
스킵(다음 단계에서 배선). 인가된 대상 전용.
"""

from __future__ import annotations

import time
from typing import Any

from ..core.finding import (SIGNAL_NEAR_MISS, VULN_IDOR, VULN_SQLI, VULN_XSS,
                            Evidence, Finding)
from ..core.urls import get_query_param
from ..detectors.base import target_from_input_point
from ..detectors.sqli import _summarize_response
from .coordinator import GuidedCoordinator, build_targets
from .expert_tools import _observe, _sqli_request
from .guided_specs import sqli_spec

_VULN_CONST = {"sqli": VULN_SQLI, "xss": VULN_XSS, "idor": VULN_IDOR}


def _sqli_measure(target: Any):
    def measure(value: str) -> dict:
        t0 = time.monotonic()
        try:
            r = _sqli_request(target, value)
        except Exception as exc:  # noqa: BLE001
            return {"status": 0, "length": 0, "db_error": None, "elapsed_ms": 0,
                    "summary": f"요청실패:{str(exc)[:30]}"}
        o = _observe(r, value)
        o["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        o["summary"] = _summarize_response(r.text)
        return o
    return measure


def _sqli_base_value(target: Any) -> str:
    if target.kind == "query":
        return get_query_param(target.url, target.param) or "1"
    bt = getattr(target, "body_template", None) or {}
    v = bt.get(target.param)
    return str(v) if v not in (None, "") else "1"


def _spec_for(vuln: str, ip: Any, base_url: str):
    if vuln == "sqli":
        t = target_from_input_point(ip, base_url)
        if t is None or t.kind not in ("query", "json_body"):
            return None                      # _sqli_request 가 처리하는 종류만(v1)
        return sqli_spec(_sqli_measure(t), base_value=_sqli_base_value(t))
    # XSS(세션)·IDOR(2계정) 는 다음 단계에서 배선 — 지금은 스킵
    return None


# 전문가 배정 우선순위(멀티스텝 에이전트는 비싸니 실 주입면부터). 낮을수록 먼저.
_KIND_PRIORITY = {"query": 0, "json_body": 0, "form_body": 1, "api_param": 2,
                  "header": 3, "cookie": 3, "path_id": 1}


def run_guided(profile: Any, base_url: str, client: Any, max_steps: int = 6,
               max_targets: int = 12, verbose: bool = False) -> tuple[list, list, Any]:
    """프로파일 입력점 → 하이브리드 전문가 조사 → (확정 findings, near-miss findings, CoordResult).

    멀티스텝 에이전트는 비싸므로 max_targets 로 상한(실 주입면=query/json_body 우선 배정).
    """
    targets = build_targets(getattr(profile, "input_points", []),
                            lambda v, ip: _spec_for(v, ip, base_url))
    targets.sort(key=lambda t: _KIND_PRIORITY.get(getattr(t.meta, "kind", ""), 5))
    if max_targets and len(targets) > max_targets:
        targets = targets[:max_targets]
    res = GuidedCoordinator(client, max_steps=max_steps, verbose=verbose).run(targets)
    findings = [_to_finding(t, r, base_url) for t, r in res.confirmed]
    near = [_to_near_miss(t, r, base_url) for t, r in res.review]
    return findings, near, res


def _loc(target: Any, base_url: str) -> dict:
    ip = target.meta
    t = target_from_input_point(ip, base_url)
    return {"url": t.url if t else getattr(ip, "location", ""),
            "method": (t.method if t else "GET"),
            "param": getattr(ip, "param", ""), "kind": getattr(ip, "kind", "")}


def _to_finding(target: Any, r: Any, base_url: str) -> Finding:
    meas = (r.evidence or {}).get("measurements", [])
    f = Finding(
        vuln_type=_VULN_CONST.get(target.vuln, target.vuln),
        location=_loc(target, base_url),
        signal=r.signal, confidence=0.9,
        evidence=Evidence(
            request=f"하이브리드 에이전트({target.vuln}) — {r.steps}스텝",
            response_excerpt=(r.llm_reason or "")[:160],
            detail={"hybrid_agent": True, "llm_reason": r.llm_reason,
                    "steps": r.steps, "measurements": meas[-3:]}),
        repro_steps=[f"에이전트가 측정 도구로 조사 후 {r.signal} 신호 확정"],
    )
    f.verified = True
    f.verify_note = "하이브리드 에이전트 확정(LLM 조사 + 측정 신호 교차)"
    return f


def _to_near_miss(target: Any, r: Any, base_url: str) -> Finding:
    loc = _loc(target, base_url)
    f = Finding(
        vuln_type=_VULN_CONST.get(target.vuln, target.vuln),
        location=loc, signal=SIGNAL_NEAR_MISS, confidence=0.3,
        evidence=Evidence(
            request=f"하이브리드 에이전트({target.vuln})",
            response_excerpt=(r.llm_reason or "")[:160],
            detail={"near_miss": {"why": "에이전트는 취약 의심, 측정 신호 미확정",
                                  "base_status": "-", "status": "-",
                                  "summary": (r.llm_reason or "")[:160]},
                    "triage": {"worth_review": True, "guess": target.vuln,
                               "reason": (r.llm_reason or "에이전트 의심")[:200],
                               "votes": "agent"}}),
    )
    return f
