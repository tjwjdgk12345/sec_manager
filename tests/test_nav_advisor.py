"""LLMNavAdvisor 테스트 — 오프라인(가짜 LLM). 라우트 제안의 정규화·중복·위생.

LLM 은 '어디 방문할지'만 제안, 실제 제출/판정은 결정론. 여기선 제안→방문 URL 변환을 검증.
단독 실행:  python tests/test_nav_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.nav_advisor import LLMNavAdvisor  # noqa: E402


class _Client:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


def test_proposes_routes_as_abs_urls():
    content = '{"routes":[{"route":"#/contact","why":"피드백"},{"route":"/complain","why":"x"}]}'
    out = LLMNavAdvisor(client=_Client(content)).propose(["http://h/#/search"], "http://h")
    assert "http://h/#/contact" in out, out      # 해시 라우트
    assert "http://h/complain" in out, out        # 경로


def test_dedups_known_and_rejects_bad():
    # #/search 는 이미 알고(중복), 외부 URL 은 위생 거부 → #/contact 만
    content = ('{"routes":[{"route":"#/search"},{"route":"http://evil/x"},'
               '{"route":"#/contact"}]}')
    out = LLMNavAdvisor(client=_Client(content)).propose(["http://h/#/search"], "http://h")
    assert out == ["http://h/#/contact"], out


def test_unavailable_returns_empty():
    assert LLMNavAdvisor(client=_Client("x", avail=False)).propose([], "http://h") == []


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
