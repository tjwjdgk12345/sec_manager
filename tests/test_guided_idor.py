"""하이브리드 IDOR 오케스트레이터 테스트 — 오프라인(스크립트 LLM + 가짜 access).

범용 GuidedAgent + idor_spec. 확정 신호 = 공격자가 피해자 데이터에 닿음(200+동일) & 공개 아님.
공개데이터(비인증으로도 동일)는 IDOR 아님으로 억제. 가드는 SQLi/XSS 와 공유.
단독 실행:  python tests/test_guided_idor.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.guided import GuidedAgent  # noqa: E402
from src.agents.guided_specs import idor_spec  # noqa: E402

# url → (attacker, victim, unauth) 각 (status, body)
SCEN = {
    "/basket/2": (("200", "SECRET-2-xyz"), ("200", "SECRET-2-xyz"), ("401", "Unauthorized")),  # IDOR
    "/basket/1": (("403", "Forbidden"), ("200", "SECRET-1-abc"), ("401", "Unauthorized")),      # 안전(403)
    "/public/x": (("200", "PUBLIC-INFO"), ("200", "PUBLIC-INFO"), ("200", "PUBLIC-INFO")),       # 공개(IDOR 아님)
}


def _access(url, token):
    a, v, u = SCEN.get(url, (("404", "nf"), ("404", "nf"), ("404", "nf")))
    r = a if token == "atk" else (v if token == "vic" else u)
    return {"status": int(r[0]), "body": r[1]}


class _SeqClient:
    def __init__(self, decisions):
        self._d, self._i = decisions, 0

    def chat(self, messages):
        d = self._d[min(self._i, len(self._d) - 1)]
        self._i += 1
        return type("R", (), {"content": json.dumps(d)})()


def _run(client, access_fn=_access, max_steps=6):
    return GuidedAgent(client, idor_spec(access_fn, "atk", "vic"), max_steps=max_steps).run()


def test_idor_confirmed_cross_access():
    c = _SeqClient([{"action": "access", "url": "/basket/2"},
                    {"action": "conclude", "vulnerable": True, "reason": "공격자가 피해자 바스켓"}])
    r = _run(c)
    assert r.verdict == "CONFIRMED" and r.signal == "horizontal-idor", r


def test_idor_safe_when_forbidden():
    c = _SeqClient([{"action": "access", "url": "/basket/1"},
                    {"action": "conclude", "vulnerable": False, "reason": "403"}])
    r = _run(c)
    assert r.verdict == "SAFE", r


def test_idor_public_not_idor():
    # 비인증으로도 같은 데이터(public) → 교차접근처럼 보여도 IDOR 아님
    c = _SeqClient([{"action": "access", "url": "/public/x"},
                    {"action": "conclude", "vulnerable": False, "reason": "공개데이터"}])
    r = _run(c)
    assert r.verdict == "SAFE", r


def test_idor_dedup_blocks_repeat():
    calls = {"n": 0}
    def a(url, token):
        calls["n"] += 1
        return _access(url, token)
    c = _SeqClient([{"action": "access", "url": "/basket/2"},
                    {"action": "access", "url": "/basket/2"},    # 중복
                    {"action": "conclude", "vulnerable": True, "reason": "x"}])
    r = _run(c, a)
    # 한 access 당 3호출(공격자/피해자/비인증). 중복은 재접근 안 함 → 3회.
    assert calls["n"] == 3 and r.verdict == "CONFIRMED", (calls, r)


def test_idor_rescue_missed_by_llm():
    c = _SeqClient([{"action": "access", "url": "/basket/2"},
                    {"action": "conclude", "vulnerable": False, "reason": "놓침"}])
    r = _run(c)
    assert r.verdict == "CONFIRMED" and r.llm_vulnerable is False, r


def test_idor_min_evidence_rejects_early_safe():
    c = _SeqClient([{"action": "conclude", "vulnerable": False, "reason": "no"},
                    {"action": "access", "url": "/basket/1"},
                    {"action": "conclude", "vulnerable": False, "reason": "403"}])
    r = _run(c)
    assert r.verdict == "SAFE" and r.steps == 3, r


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
