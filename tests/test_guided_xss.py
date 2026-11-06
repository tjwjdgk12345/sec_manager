"""하이브리드 XSS 오케스트레이터 테스트 — 오프라인(스크립트 LLM + 가짜 xss_probe).

범용 GuidedAgent + xss_spec. 확정 신호 = executed(스크립트 실행). 가드는 SQLi 와 공유.
단독 실행:  python tests/test_guided_xss.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.guided import GuidedAgent  # noqa: E402
from src.agents.guided_specs import xss_spec  # noqa: E402


class _SeqClient:
    def __init__(self, decisions):
        self._d, self._i = decisions, 0

    def chat(self, messages):
        d = self._d[min(self._i, len(self._d) - 1)]
        self._i += 1
        return type("R", (), {"content": json.dumps(d)})()


def _p_vuln(prefix):
    # 특정 컨텍스트 탈출 prefix 에서만 스크립트 실행
    if prefix == "\"'>":
        return {"reflected": True, "dom_parsed": True, "executed": True}
    return {"reflected": True, "dom_parsed": False, "executed": False}


def _p_safe(prefix):
    return {"reflected": False, "dom_parsed": False, "executed": False}


def _run(client, probe_fn, max_steps=6):
    return GuidedAgent(client, xss_spec(probe_fn), max_steps=max_steps).run()


def test_xss_confirmed_on_executed():
    c = _SeqClient([{"action": "probe", "prefix": "\"'>"},
                    {"action": "conclude", "vulnerable": True, "reason": "실행됨"}])
    r = _run(c, _p_vuln)
    assert r.verdict == "CONFIRMED" and r.signal == "reflected-executed", r


def test_xss_min_evidence_rejects_early_safe():
    # 1스텝 '정상' 결론(시도 0개) 거부 → 2개 prefix 후에야 수용
    c = _SeqClient([{"action": "conclude", "vulnerable": False, "reason": "no"},
                    {"action": "probe", "prefix": ""},
                    {"action": "probe", "prefix": "\""},
                    {"action": "conclude", "vulnerable": False, "reason": "실행 없음"}])
    r = _run(c, _p_safe)
    assert r.verdict == "SAFE" and r.steps == 4, r


def test_xss_dedup_blocks_repeat():
    calls = {"n": 0}
    def p(pre):
        calls["n"] += 1
        return _p_vuln(pre)
    c = _SeqClient([{"action": "probe", "prefix": "\"'>"},
                    {"action": "probe", "prefix": "\"'>"},     # 중복
                    {"action": "conclude", "vulnerable": True, "reason": "x"}])
    r = _run(c, p)
    assert calls["n"] == 1 and r.verdict == "CONFIRMED", (calls, r)


def test_xss_near_miss_no_execution():
    c = _SeqClient([{"action": "probe", "prefix": "x"},
                    {"action": "conclude", "vulnerable": True, "reason": "느낌상"}])
    r = _run(c, _p_safe)
    assert r.verdict == "NEAR_MISS" and r.vulnerable is False, r


def test_xss_rescue_missed_by_llm():
    c = _SeqClient([{"action": "probe", "prefix": "\"'>"},
                    {"action": "conclude", "vulnerable": False, "reason": "놓침"}])
    r = _run(c, _p_vuln)
    assert r.verdict == "CONFIRMED" and r.llm_vulnerable is False, r


def test_xss_safe_after_probes():
    c = _SeqClient([{"action": "probe", "prefix": "a"},
                    {"action": "probe", "prefix": "b"},
                    {"action": "conclude", "vulnerable": False, "reason": "실행 없음"}])
    r = _run(c, _p_safe)
    assert r.verdict == "SAFE", r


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
