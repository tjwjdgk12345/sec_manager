"""판정층 LLM 교차검토 테스트 — 오프라인(가짜 LLM).

불변식 검증: LLM 은 확정을 '생성/삭제' 못 하고, FP 의심건만 신뢰도 강등 + 플래그한다.
  - 동의건은 그대로(불변)
  - 의심건만 강등 + "⚠️ LLM 검토" 주석
  - finding 자체는 삭제 안 됨(결정론 권한 유지)

단독 실행:  python tests/test_verdict_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.verdict_advisor import LLMVerdictAdvisor, apply_reviews  # noqa: E402


class _LLM:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


def _f(conf=0.9, vt="sqli", signal="error-based"):
    ev = type("E", (), {"response_excerpt": "some response", "detail": {"signals": {}}})()
    return type("F", (), {"confidence": conf, "vuln_type": vt, "signal": signal,
                          "location": {"url": "/x", "param": "q", "method": "GET"},
                          "evidence": ev, "verify_note": ""})()


class _Cand:
    def __init__(self, f):
        self.finding = f


def test_review_parses_agree_and_suspect():
    content = ('{"reviews":{"0":{"agree":true,"concern":""},'
               '"1":{"agree":false,"concern":"리다이렉트 406, SQL 오류 아님"}}}')
    out = LLMVerdictAdvisor(client=_LLM(content)).review([_f(), _f()])
    assert out[0]["agree"] is True
    assert out[1]["agree"] is False and "리다이렉트" in out[1]["concern"]


def test_apply_downgrades_only_suspect_keeps_findings():
    cands = [_Cand(_f(0.9)), _Cand(_f(0.9))]
    reviews = {0: {"agree": True, "concern": ""},
               1: {"agree": False, "concern": "FP 의심"}}
    n = apply_reviews(cands, reviews)
    assert n == 1
    assert cands[0].finding.confidence == 0.9                 # 동의 → 불변
    assert cands[1].finding.confidence == round(0.9 * 0.6, 2)  # 의심 → 강등
    assert getattr(cands[1].finding, "llm_flagged", False) is True
    assert "LLM 검토" in cands[1].finding.verify_note
    assert len(cands) == 2                                     # finding 삭제 없음(권한 유지)


def test_cannot_create_from_empty():
    assert LLMVerdictAdvisor(client=_LLM("{}")).review([]) == {}


def test_unavailable_returns_empty():
    assert LLMVerdictAdvisor(client=_LLM("x", avail=False)).review([_f()]) == {}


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
