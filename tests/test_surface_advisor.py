"""LLMSurfaceAdvisor 테스트 — 오프라인(가짜 LLM). 쓰기 표면 제안의 검증·승격·중복 처리.

LLM 은 '제안'만, 판정은 결정론 — 여기선 제안→json_body 입력점 변환의 결정론 부분을 검증한다.
단독 실행:  python tests/test_surface_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.profile import InputPoint  # noqa: E402
from src.recon.surface_advisor import LLMSurfaceAdvisor  # noqa: E402


class _Client:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


def _profile(points):
    return type("P", (), {"input_points": points})()


def test_proposes_write_points_from_dead_endpoint():
    # 死엔드포인트(/api/Feedbacks 빈 param)를 LLM 이 쓰기(comment/rating)로 승격 → json_body
    pts = [InputPoint(kind="api_param", method="GET", location="/api/Feedbacks",
                      param="", vuln_hint=[])]
    content = ('{"writes":[{"path":"/api/Feedbacks","method":"POST",'
               '"fields":["comment","rating"],"why":"피드백"}]}')
    out = LLMSurfaceAdvisor(client=_Client(content)).propose(_profile(pts))
    locs = {(ip.location, ip.param, ip.kind, ip.method) for ip in out}
    assert ("/api/Feedbacks", "comment", "json_body", "POST") in locs, locs
    assert all(ip.body_example == {"comment": "", "rating": ""} for ip in out), out
    assert all(ip.source == "llm-surface" for ip in out)


def test_dedups_known_writes():
    # 이미 아는 json_body 쓰기(comment)는 중복 제안 안 함
    pts = [InputPoint(kind="json_body", method="POST", location="/api/Feedbacks",
                      param="comment", body_example={"comment": ""})]
    content = '{"writes":[{"path":"/api/Feedbacks","method":"POST","fields":["comment"]}]}'
    out = LLMSurfaceAdvisor(client=_Client(content)).propose(_profile(pts))
    assert out == [], out


def test_rejects_bad_proposals():
    # 외부경로·비쓰기메서드·빈필드는 전부 거부(과대제안이어도 위생 검증)
    content = ('{"writes":['
               '{"path":"http://evil/x","method":"POST","fields":["c"]},'
               '{"path":"/ok","method":"GET","fields":["c"]},'
               '{"path":"/ok2","method":"POST","fields":[]}]}')
    out = LLMSurfaceAdvisor(client=_Client(content)).propose(_profile([]))
    assert out == [], out


def test_unavailable_returns_empty():
    out = LLMSurfaceAdvisor(client=_Client("x", avail=False)).propose(_profile([]))
    assert out == []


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
