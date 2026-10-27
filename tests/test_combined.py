"""A+B 결합 파이프라인 테스트 (가짜 에이전트 — Ollama 불필요).

B 검증 게이트의 verdict 에 따라 A 완성형 익스플로잇으로 넘어가는지를 결정론 검증:
  - CONFIRMED            → A 로 완성형 익스플로잇 (exploited=True)
  - MISSED_BY_LLM        → LLM 이 놓쳤어도 게이트 확정 → A 로 완성형 (exploited=True)
  - LLM_CLAIM_UNCONFIRMED→ 환각 → A 로 '안' 넘김 (exploited=False) [핵심 안전]
  - AGREES_SAFE          → 아무것도 안 함
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.combined.pipeline import CombinedScanner  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.idor import IDORTarget  # noqa: E402

PORT = 8783
_BASE = f"http://127.0.0.1:{PORT}"
_SRV = None


def _ensure():
    global _SRV
    if _SRV is None:
        _SRV = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SRV.serve_forever, daemon=True).start()


class _FakeAgent:
    """고정 결론을 내는 가짜 스킬 에이전트(LLM 대역)."""
    def __init__(self, conclusion):
        self.conclusion = conclusion
    def run(self, skill, task, session=None, target=None):
        return type("R", (), {"final_content": self.conclusion, "steps": 1})()


def _scan(conclusion, path):
    t = InjectionTarget(url=f"{_BASE}{path}", param="id", kind="query")
    sc = CombinedScanner(agent=_FakeAgent(conclusion))  # A 선택기는 client=None(결정론 순서)
    return sc.scan("sqli", t, "task")


def test_confirmed_then_exploited():
    _ensure()
    r = _scan("취약함", "/product?id=1")
    assert r.verdict == "CONFIRMED" and r.confirmed
    assert r.exploited and r.technique in ("union_dump", "union_extract", "blind_boolean"), r
    blob = f"{r.complete_poc.get('tables','')}{r.complete_poc.get('extracted','')}"
    assert "users" in blob or "products" in blob, r.complete_poc


def test_missed_by_llm_still_exploited():
    _ensure()  # LLM 은 놓쳤지만 게이트가 확정 → 그래도 완성형까지
    r = _scan("취약하지 않음", "/product?id=1")
    assert r.verdict == "MISSED_BY_LLM" and r.confirmed
    assert r.exploited, r   # 7B 가 놓쳐도 파이프라인은 완성형 PoC 산출


def test_hallucination_not_exploited():
    _ensure()  # 안전 엔드포인트인데 LLM 이 취약 주장 → A 로 넘기지 않음(핵심 안전)
    r = _scan("취약함", "/product_safe?id=1")
    assert r.verdict == "LLM_CLAIM_UNCONFIRMED" and not r.confirmed
    assert not r.exploited and r.technique is None, r
    assert not r.complete_poc, r   # 완성형 PoC 가 만들어지면 안 됨


def test_agrees_safe_noop():
    _ensure()
    r = _scan("취약하지 않음", "/product_safe?id=1")
    assert r.verdict == "AGREES_SAFE" and not r.confirmed and not r.exploited, r


def test_xss_without_session_fails_fast():
    """#3: xss 스킬에 세션을 안 주면 깊은 크래시 대신 즉시 ValueError."""
    t = InjectionTarget(url=f"{_BASE}/reflect?q=1", param="q", kind="query")
    sc = CombinedScanner(agent=_FakeAgent("취약함"))
    raised = False
    try:
        sc.scan("xss", t, "task", session=None)
    except ValueError:
        raised = True
    assert raised, "xss + session=None 은 ValueError 로 즉시 실패해야 함"


def test_bound_tool_injects_into_json_body():
    """#6: 타깃 바인딩 도구는 json_body 로그인에서 '본문'에 주입한다.
    (query 전용 도구가 놓치던 것을 바인딩이 해결 — value 만으로 인증 우회 관측)."""
    _ensure()
    from src.agents.expert_tools import build_sqli_tools
    from src.detectors.base import InjectionTarget

    login = InjectionTarget(url=f"{_BASE}/api/login", param="email", kind="json_body",
                            method="POST", body_template={"email": "t@t.com", "password": "x"})
    reg = build_sqli_tools(login)
    base = reg.call("sql_probe", {"value": "t@t.com"})          # 거짓(로그인 실패)
    inj = reg.call("sql_probe", {"value": "' OR 1=1-- "})       # 인증 우회 시도
    # 본문에 실제로 주입됐다면 우회 시 응답(상태/길이)이 기준과 달라진다
    assert (inj.get("status"), inj.get("length")) != (base.get("status"), base.get("length")), \
        (base, inj)


def _idor_target(path):
    return IDORTarget(
        url_template=f"{_BASE}{path}?id={{id}}", owner_id="1", victim_id="2",
        attacker_cookies={"token": "tokenA"}, victim_cookies={"token": "tokenB"},
        param="id")


def test_idor_confirmed_then_exploited():
    _ensure()  # /account: 소유권 검사 없음 → A 가 B 객체 접근
    sc = CombinedScanner(agent=_FakeAgent("취약함"))
    r = sc.scan_idor(_idor_target("/account"), "A 자격으로 타 계정 접근 시도")
    assert r.verdict == "CONFIRMED" and r.confirmed, r
    assert r.exploited and r.technique == "idor_access", r
    assert r.complete_poc.get("type") == "idor" and r.complete_poc.get("curl"), r.complete_poc


def test_idor_safe_noop():
    _ensure()  # /account_safe: 남의 객체면 403 → 교차 접근 실패
    sc = CombinedScanner(agent=_FakeAgent("취약하지 않음"))
    r = sc.scan_idor(_idor_target("/account_safe"), "A 자격으로 타 계정 접근 시도")
    assert r.verdict == "AGREES_SAFE" and not r.confirmed and not r.exploited, r


def test_idor_missed_by_llm_still_exploited():
    _ensure()  # LLM 이 놓쳐도 결정론 교차확인 → 완성형 승격
    sc = CombinedScanner(agent=_FakeAgent("취약하지 않음"))
    r = sc.scan_idor(_idor_target("/account"), "조사")
    assert r.verdict == "MISSED_BY_LLM" and r.confirmed and r.exploited, r


def test_orchestrator_combined_routes_sqli_and_idor():
    """#7: 오케스트레이터가 combined 로 per-target 라우팅 — query SQLi + path_id IDOR
    둘 다 B→게이트→A 를 거쳐 완성형까지 report 에 모인다."""
    _ensure()
    from src.agent.orchestrator import ScanOrchestrator
    from src.detectors.idor import IDORDetector
    from src.detectors.sqli import SQLiDetector
    from src.recon.profile import InputPoint

    a = type("AC", (), {"owned_id": "1",
                        "headers": {"Authorization": "Bearer tok-alice@example.com"}})()
    b = type("AC", (), {"owned_id": "2",
                        "headers": {"Authorization": "Bearer tok-bob@example.com"}})()
    profile = type("P", (), {"input_points": [
        InputPoint(kind="query", method="GET", location="/product", param="id",
                   vuln_hint=["sqli"]),
        InputPoint(kind="path_id", method="GET", location="/api/profile/{id}", param="id",
                   vuln_hint=["idor"]),
    ]})()
    orch = ScanOrchestrator(
        detectors={"sqli": SQLiDetector(try_time_based=False)},
        idor_detector=IDORDetector(), auth_contexts=[a, b],
        combined=CombinedScanner(agent=_FakeAgent("취약함")), verbose=False)
    report = orch.run(None, profile, _BASE)
    vts = {f.vuln_type for f in report.findings}
    assert "sqli" in vts and "idor" in vts, [f.vuln_type for f in report.findings]
    sqli_f = next(f for f in report.findings if f.vuln_type == "sqli")
    assert sqli_f.evidence.detail.get("complete_poc"), sqli_f.evidence.detail


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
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
