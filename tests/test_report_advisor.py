"""④ 리포트층 LLM 자문 테스트 — 오프라인(가짜 LLM).

확정 finding 위 글쓰기(수정가이드·그룹·요약). 판정 불변 — 인덱스 위생·폴백만 검증.
단독 실행:  python tests/test_report_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.report_advisor import LLMReportAdvisor  # noqa: E402


class _LLM:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


def _f(vt, url, param, signal):
    return type("F", (), {"vuln_type": vt,
                          "location": {"url": url, "param": param, "method": "POST"},
                          "signal": signal})()


def test_advise_parses_remediations_groups_summary():
    content = ('{"remediations":{"0":"login 수정","1":"search 수정"},'
               '"groups":[{"root":"SQLi sink","members":[0,1],"note":"같은 원인"}],'
               '"summary":"요약 문장"}')
    fs = [_f("sqli", "/login", "email", "error-based"),
          _f("sqli", "/search", "q", "error-based")]
    out = LLMReportAdvisor(client=_LLM(content)).advise(fs)
    assert out["remediations"][0] == "login 수정" and out["remediations"][1] == "search 수정"
    assert out["groups"][0]["members"] == [0, 1]
    assert out["summary"] == "요약 문장"


def test_advise_rejects_out_of_range():
    # 범위 밖 인덱스(5, 9)는 버림 → 유효 없음
    content = '{"remediations":{"5":"x"},"groups":[{"root":"r","members":[9]}],"summary":""}'
    out = LLMReportAdvisor(client=_LLM(content)).advise([_f("sqli", "/a", "q", "s")])
    assert out == {}, out


def test_advise_unavailable_returns_empty():
    assert LLMReportAdvisor(client=_LLM("x", avail=False)).advise([_f("sqli", "/a", "q", "s")]) == {}


def test_advise_empty_findings():
    assert LLMReportAdvisor(client=_LLM("{}")).advise([]) == {}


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
