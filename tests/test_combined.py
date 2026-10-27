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
    def run(self, skill, task, session=None):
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
