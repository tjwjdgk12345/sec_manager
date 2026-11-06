"""하이브리드 SQLi 오케스트레이터 테스트 — 오프라인(스크립트 LLM + 가짜 측정).

결정론 가드가 7B 멀티스텝 실패를 막는지 검증:
  - CONFIRMED: 새 db_error 측정 + LLM 동의
  - 최소증거 게이트: 따옴표 프로브 전 '정상' 결론 거부(포기 방지)
  - 중복 차단: 같은 값 재선택 시 재측정 안 함(반복 방지)
  - NEAR_MISS: 측정 신호 없는데 LLM 만 취약 주장 → 확정 아님(0 FP)
  - 구제: 측정은 취약(new db_error)인데 LLM 이 '정상' → 그래도 CONFIRMED
  - 예산 폴백: 결론 없이 예산 소진 → 측정 신호로 결정론 판정
  - timing: LLM 은 'timing' 선택만, 드라이버가 재측정+대조군

단독 실행:  python tests/test_guided_sqli.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.guided_sqli import GuidedSQLiAgent  # noqa: E402


class _SeqClient:
    """스크립트된 결정을 순서대로 반환(7B 대역)."""
    def __init__(self, decisions):
        self._d, self._i = decisions, 0

    def chat(self, messages):
        d = self._d[min(self._i, len(self._d) - 1)]
        self._i += 1
        return type("R", (), {"content": json.dumps(d)})()


def _m_vuln(value):
    # 따옴표가 들어가면 기준엔 없던 db_error 가 새로 뜬다(취약 측정)
    if "'" in value and "SLEEP" not in value:
        return {"status": 500, "length": 90, "db_error": "sqlite",
                "elapsed_ms": 30, "summary": "SQLITE_ERROR: syntax error"}
    return {"status": 200, "length": 200, "db_error": None, "elapsed_ms": 30, "summary": "ok"}


def _m_safe(value):
    return {"status": 200, "length": 200, "db_error": None, "elapsed_ms": 30, "summary": "ok"}


def _m_timing(value):
    if "SLEEP(3)" in value:
        return {"status": 200, "length": 200, "db_error": None, "elapsed_ms": 3000, "summary": "ok"}
    if "SLEEP(0)" in value:
        return {"status": 200, "length": 200, "db_error": None, "elapsed_ms": 30, "summary": "ok"}
    return {"status": 200, "length": 200, "db_error": None, "elapsed_ms": 30, "summary": "ok"}


def test_confirmed_error_based():
    c = _SeqClient([{"action": "probe", "value": "1'"},
                    {"action": "conclude", "vulnerable": True, "reason": "새 sqlite 오류"}])
    r = GuidedSQLiAgent(c, _m_vuln).run()
    assert r.verdict == "CONFIRMED" and r.vulnerable and r.signal == "error-based", r


def test_min_evidence_rejects_early_safe():
    # step1 에 바로 '정상' 결론 → 거부(따옴표 프로브 전). 이후 프로브→정상결론 수용.
    c = _SeqClient([{"action": "conclude", "vulnerable": False, "reason": "그냥"},
                    {"action": "probe", "value": "1'"},
                    {"action": "conclude", "vulnerable": False, "reason": "신호 없음"}])
    r = GuidedSQLiAgent(c, _m_safe).run()
    assert r.verdict == "SAFE" and r.steps == 3, r   # 1스텝 포기가 거부돼 3스텝까지 감


def test_dedup_blocks_repeat():
    # 같은 값 반복 → 재측정 안 하고 가드. (측정 호출 수로 확인)
    calls = {"n": 0}
    def m(v):
        calls["n"] += 1
        return _m_vuln(v)
    c = _SeqClient([{"action": "probe", "value": "1'"},
                    {"action": "probe", "value": "1'"},   # 중복
                    {"action": "conclude", "vulnerable": True, "reason": "x"}])
    r = GuidedSQLiAgent(c, m).run()
    # base(1) + 1' 한 번 = 2회 측정. 중복은 재측정 안 됨.
    assert calls["n"] == 2 and r.verdict == "CONFIRMED", (calls, r)


def test_near_miss_no_measured_signal():
    # LLM 은 취약 주장하나 측정에 새 db_error 없음 → 확정 아님(NEAR_MISS, 0 FP)
    c = _SeqClient([{"action": "probe", "value": "1'"},
                    {"action": "conclude", "vulnerable": True, "reason": "느낌상 취약"}])
    r = GuidedSQLiAgent(c, _m_safe).run()
    assert r.verdict == "NEAR_MISS" and r.vulnerable is False and r.llm_vulnerable is True, r


def test_rescue_missed_by_llm():
    # 측정은 취약(new db_error)인데 LLM 이 '정상' → 결정론이 구제 CONFIRMED
    c = _SeqClient([{"action": "probe", "value": "1'"},
                    {"action": "conclude", "vulnerable": False, "reason": "놓침"}])
    r = GuidedSQLiAgent(c, _m_vuln).run()
    assert r.verdict == "CONFIRMED" and r.vulnerable and r.llm_vulnerable is False, r


def test_budget_fallback_keeps_signal():
    # 결론 없이 예산 소진 — 하지만 측정에 new db_error 있으면 결정론 폴백이 확정
    c = _SeqClient([{"action": "probe", "value": "a'"},
                    {"action": "probe", "value": "b'"}])
    r = GuidedSQLiAgent(c, _m_vuln, max_steps=2).run()
    assert r.verdict == "CONFIRMED" and r.vulnerable and "폴백" in r.llm_reason, r


def test_timing_handled_by_driver():
    # LLM 은 'timing'만 선택, 드라이버가 재측정+대조군으로 확정
    c = _SeqClient([{"action": "timing"},
                    {"action": "conclude", "vulnerable": True, "reason": "지연 재현"}])
    r = GuidedSQLiAgent(c, _m_timing).run()
    assert r.verdict == "CONFIRMED" and r.signal == "time-based", r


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
