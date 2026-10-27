"""스킬 에이전트 검증 게이트 테스트 (가짜 에이전트 — Ollama 불필요).

LLM 주장 × 결정론 확인의 4가지 verdict 를 결정론적으로 검증한다.
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.skillagent.verified_scan import VerifiedSkillScan, claims_vulnerable  # noqa: E402

PORT = 8779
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
    return VerifiedSkillScan(agent=_FakeAgent(conclusion)).scan("sqli", t, "task")


def test_claims_vulnerable_parsing():
    assert claims_vulnerable("id 파라미터가 취약함")
    assert not claims_vulnerable("취약하지 않음")
    assert claims_vulnerable("SQL injection is exploitable")
    assert not claims_vulnerable("no vulnerability found")


def test_confirmed_when_both_agree():
    _ensure()
    r = _scan("취약함", "/product?id=1")
    assert r.verdict == "CONFIRMED" and r.confirmed and r.finding is not None


def test_llm_claim_unconfirmed_is_flagged():
    _ensure()  # 안전 엔드포인트인데 LLM 이 취약 주장 → 환각 의심
    r = _scan("취약함", "/product_safe?id=1")
    assert r.verdict == "LLM_CLAIM_UNCONFIRMED" and not r.confirmed


def test_missed_by_llm_rescued_by_detector():
    _ensure()  # 실제 취약인데 LLM 이 놓침 → 결정론이 구제
    r = _scan("취약하지 않음", "/product?id=1")
    assert r.verdict == "MISSED_BY_LLM" and r.confirmed


def test_agrees_safe():
    _ensure()
    r = _scan("취약하지 않음", "/product_safe?id=1")
    assert r.verdict == "AGREES_SAFE" and not r.confirmed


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
