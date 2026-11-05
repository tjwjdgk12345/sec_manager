"""FN 트리아지 LLM 테스트 — 오프라인(가짜 LLM).

불변식 검증(판정층의 반대 방향):
  - 입력은 near-miss(확정 아님)뿐. 확정 finding 은 구조적으로 못 만진다.
  - LLM 은 near-miss 를 '확정'으로 못 올린다 — worth_review 플래그/사유만 기록.
  - worth_review=true 인 것만 '검토 필요'로 승격(FN 축소), false 는 잡음으로 남김.

단독 실행:  python tests/test_triage_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.triage_advisor import (  # noqa: E402
    LLMTriageAdvisor, apply_triage, review_needed)
from src.core.finding import SIGNAL_NEAR_MISS, VULN_SQLI, Evidence, Finding  # noqa: E402


class _LLM:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


class _SeqLLM:
    """호출마다 다른 응답을 돌려 7b 의 런-투-런 흔들림을 흉내낸다(다수결 테스트용)."""
    def __init__(self, contents, avail=True):
        self._c, self._i, self._a = contents, 0, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        c = self._c[self._i % len(self._c)]
        self._i += 1
        return type("R", (), {"content": c})()


def _nm(url="/x", param="q", status=500, base=200):
    return Finding(
        vuln_type=VULN_SQLI,
        location={"url": url, "method": "GET", "param": param},
        signal=SIGNAL_NEAR_MISS, confidence=0.3,
        evidence=Evidence(response_excerpt="Internal Server Error",
                          detail={"near_miss": {"probe": "'", "status": status,
                                                "base_status": base}}))


def test_triage_parses_worth_and_noise():
    content = ('{"reviews":{"0":{"worth_review":true,"guess":"blind sqli","reason":"구조 프로브만 500"},'
               '"1":{"worth_review":false,"guess":"","reason":"리다이렉트 검증 406"}}}')
    out = LLMTriageAdvisor(client=_LLM(content)).triage([_nm(), _nm("/y")])
    assert out[0]["worth_review"] is True and "sqli" in out[0]["guess"]
    assert out[1]["worth_review"] is False and "리다이렉트" in out[1]["reason"]


def test_majority_vote_true_wins():
    # 3샘플 true/false/true → 다수결 true(2/3). 단발 플립을 재샘플로 흡수.
    T = '{"reviews":{"0":{"worth_review":true,"guess":"sqli","reason":"구조프로브 500"}}}'
    F = '{"reviews":{"0":{"worth_review":false,"guess":"","reason":"프로토콜 오류"}}}'
    out = LLMTriageAdvisor(client=_SeqLLM([T, F, T]), samples=3).triage([_nm()])
    assert out[0]["worth_review"] is True and out[0]["votes"] == "2/3", out


def test_majority_vote_noise_wins():
    # 3샘플 true/false/false → 다수결 false(1/3). 과승격 단발을 다수결이 눌러줌.
    T = '{"reviews":{"0":{"worth_review":true,"guess":"sqli","reason":"x"}}}'
    F = '{"reviews":{"0":{"worth_review":false,"guess":"","reason":"프로토콜"}}}'
    out = LLMTriageAdvisor(client=_SeqLLM([T, F, F]), samples=3).triage([_nm()])
    assert out[0]["worth_review"] is False and out[0]["votes"] == "1/3", out


def test_apply_promotes_only_worth_review():
    nms = [_nm("/a"), _nm("/b")]
    tri = {0: {"worth_review": True, "guess": "sqli", "reason": "의심"},
           1: {"worth_review": False, "guess": "", "reason": "잡음"}}
    promoted = apply_triage(nms, tri)
    assert promoted == 1
    # 주석은 둘 다 기록되지만 '검토 필요' 승격은 worth_review=True 만
    assert nms[0].evidence.detail["triage"]["worth_review"] is True
    assert nms[1].evidence.detail["triage"]["worth_review"] is False
    rn = review_needed(nms)
    assert len(rn) == 1 and rn[0].location["url"] == "/a"


def test_cannot_fabricate_from_empty():
    # near-miss 가 없으면 아무것도 못 만든다(확정은 물론 검토필요도 생성 불가)
    assert LLMTriageAdvisor(client=_LLM("{}")).triage([]) == {}
    assert review_needed([]) == []


def test_unavailable_returns_empty():
    assert LLMTriageAdvisor(client=_LLM("x", avail=False)).triage([_nm()]) == {}


def test_triage_only_touches_near_misses_not_confirmed():
    # apply_triage 는 넘겨준 near_misses 리스트만 만진다 — 확정 finding 은 입력 자체가 안 됨.
    confirmed = Finding(vuln_type=VULN_SQLI, location={"url": "/c", "param": "id"},
                        signal="error-based", confidence=0.9, verified=True)
    nms = [_nm("/a")]
    apply_triage(nms, {0: {"worth_review": True, "guess": "x", "reason": "y"}})
    # 확정건은 그대로(이 층이 닿지 못함)
    assert confirmed.confidence == 0.9 and confirmed.verified is True
    assert "triage" not in (confirmed.evidence.detail or {})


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
