"""대쉬보드 데이터 계약(run_export) + 집계 렌더(dashboard) 테스트 — 오프라인.

run_export: 확정 집합/near-miss 를 구조화 dict 로. 핵심은 각 finding 의 proof(확정 근거)
요약이 측정 신호를 올바로 집어내는지. dashboard: dict 목록 → 집계 HTML, 핵심 마커 포함 +
HTML 이스케이프.

단독 실행:  python tests/test_dashboard.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.finding import (VULN_IDOR, VULN_SQLI, VULN_XSS,  # noqa: E402
                              Evidence, Finding)
from src.report.dashboard import generate_dashboard, load_runs  # noqa: E402
from src.report.run_export import (SCHEMA, build_run_export,  # noqa: E402
                                   summarize_proof, write_run_export)


class _Cand:
    """triage PoCCandidate 모사(finding/priority/severity/rationale)."""

    def __init__(self, finding, severity="high", priority=1.0, rationale="r"):
        self.finding = finding
        self.severity = severity
        self.priority = priority
        self.rationale = rationale


def _f(vt, signal, detail=None, **loc):
    location = {"url": loc.get("url", "http://t/x"), "method": loc.get("method", "GET"),
                "param": loc.get("param", "id"), "kind": loc.get("kind", "query")}
    return Finding(vuln_type=vt, location=location, signal=signal, confidence=0.9,
                   evidence=Evidence(detail=detail or {}), verified=True,
                   verify_note="ok")


# ---- summarize_proof: 신호별 '확정 근거'를 올바로 집어내는가 ----

def test_proof_union_extract():
    f = _f(VULN_SQLI, "error-based",
           {"grounded_exploit": {"confirmed": True, "columns": 2, "reflected_column": 0,
                                 "extracted": "products,users"}})
    p = summarize_proof(f)
    assert p["kind"] == "union-extract" and "컬럼 2" in p["detail"], p


def test_proof_db_error():
    f = _f(VULN_SQLI, "error-based", {"db_error": "syntax error near"})
    assert summarize_proof(f)["kind"] == "db-error"


def test_proof_xss_browser_exec():
    f = _f(VULN_XSS, "reflected-executed", {"script_executed": True})
    assert summarize_proof(f)["kind"] == "browser-exec"


def test_proof_param_pollution_readback():
    f = _f(VULN_IDOR, "param-pollution-idor", {"verify_before": 0, "verify_after": 1})
    p = summarize_proof(f)
    assert p["kind"] == "readback-diff" and "0→1" in p["detail"], p


def test_proof_cross_access_idor():
    f = _f(VULN_IDOR, "cross-access", {"complete_poc": {"type": "idor", "note": "A→B"}})
    assert summarize_proof(f)["kind"] == "cross-access"


def test_proof_auth_bypass():
    f = _f(VULN_SQLI, "login-sqli", {"complete_poc": {"type": "auth_bypass", "note": "no pw"}})
    assert summarize_proof(f)["kind"] == "auth-bypass"


# ---- build_run_export: 집계/스키마 ----

def test_export_schema_and_counts():
    cands = [_Cand(_f(VULN_SQLI, "error-based", {"db_error": "x"})),
             _Cand(_f(VULN_XSS, "reflected-executed", {"script_executed": True}),
                   severity="medium")]
    ex = build_run_export(cands, target="http://t", elapsed_s=12.3, scans_run=5,
                          stages=[{"name": "정찰", "detail": "d"}])
    assert ex["schema"] == SCHEMA
    s = ex["summary"]
    assert s["confirmed"] == 2 and s["verified"] == 2
    assert s["by_type"]["sqli"] == 1 and s["by_type"]["xss"] == 1
    assert s["by_severity"]["high"] == 1 and s["by_severity"]["medium"] == 1
    assert s["false_positives"] == 0           # 설계상 0
    assert ex["meta"]["scans_run"] == 5 and ex["meta"]["mode"] == "deterministic"
    assert all("proof" in f for f in ex["findings"])


def test_export_roundtrip_file(tmp_path=None):
    import tempfile
    d = Path(tempfile.mkdtemp())
    cands = [_Cand(_f(VULN_SQLI, "error-based", {"db_error": "x"}))]
    ex = build_run_export(cands, target="http://t")
    p = write_run_export(d / "r.json", ex)
    assert p.exists()
    loaded = load_runs([str(p)])
    assert len(loaded) == 1 and loaded[0]["schema"] == SCHEMA


# ---- generate_dashboard: 핵심 마커 + 이스케이프 ----

def test_dashboard_renders_markers():
    cands = [_Cand(_f(VULN_SQLI, "error-based", {"db_error": "x"}))]
    ex = build_run_export(cands, target="http://t")
    html = generate_dashboard([ex])
    for marker in ("확정 근거", "오탐 (설계상 0)", "유형 분포", "심각도 분포", "DB 오류 시그니처"):
        assert marker in html, marker
    assert "<!doctype html>" in html.lower()


def test_dashboard_escapes_html():
    # 위치/신호에 HTML 이 들어와도 이스케이프되어야(인젝션 방지)
    cands = [_Cand(_f(VULN_XSS, "<script>", {"script_executed": True},
                      url="http://t/<b>x</b>"))]
    html = generate_dashboard([build_run_export(cands, target="http://t")])
    assert "<script>" not in html.replace("<script>", "")  # 리터럴 <script> 태그 없음
    assert "&lt;script&gt;" in html


def test_dashboard_empty_runs_message():
    html = generate_dashboard([build_run_export([], target="http://t")])
    assert "확정된 취약점이 없습니다" in html


def test_load_runs_filters_by_schema():
    import json
    import tempfile
    d = Path(tempfile.mkdtemp())
    (d / "good.json").write_text(json.dumps(build_run_export([], target="http://t")),
                                 encoding="utf-8")
    (d / "bad.json").write_text(json.dumps({"schema": "other", "x": 1}), encoding="utf-8")
    runs = load_runs([str(d / "good.json"), str(d / "bad.json")])
    assert len(runs) == 1 and runs[0]["schema"] == SCHEMA


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    passed = 0
    for fn in tests:
        try:
            fn(); print(f"  [PASS] {fn.__name__}"); passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
