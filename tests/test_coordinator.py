"""GuidedCoordinator 테스트 — 라우팅(입력점→전문가) + 집계(CONFIRMED/NEAR_MISS/SAFE).

단독 실행:  python tests/test_coordinator.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.coordinator import (  # noqa: E402
    GuidedCoordinator, GuidedTarget, build_targets, route_vuln_kinds)
from src.agents.guided import VulnSpec  # noqa: E402


class _IP:
    def __init__(self, kind, param, location="/x", vuln_hint=None):
        self.kind, self.param, self.location = kind, param, location
        self.vuln_hint = vuln_hint if vuln_hint is not None else []


class _SeqClient:
    def __init__(self, decisions):
        self._d, self._i = decisions, 0

    def chat(self, messages):
        d = self._d[min(self._i, len(self._d) - 1)]
        self._i += 1
        return type("R", (), {"content": json.dumps(d)})()


def _spec(name, confirmed, min_ev=True):
    return VulnSpec(name, "sys", actions={},
                    detect_signal=lambda obs: (True, "sig") if confirmed else (False, ""),
                    has_min_evidence=lambda tried: min_ev,
                    format_obs=lambda obs: "obs")


# ---- 라우팅 ----
def test_route_vuln_kinds():
    assert route_vuln_kinds("query") == ("sqli", "xss")
    assert route_vuln_kinds("json_body") == ("sqli",)
    assert route_vuln_kinds("path_id") == ("idor",)
    assert route_vuln_kinds("unknown") == ()


def test_build_targets_routes_and_respects_hints():
    ips = [_IP("query", "q", vuln_hint=["sqli", "xss"]),     # → sqli + xss
           _IP("json_body", "email", vuln_hint=["sqli"]),     # → sqli
           _IP("path_id", "id", vuln_hint=["idor"]),          # → idor
           _IP("query", "n", vuln_hint=["sqli"])]             # hint 로 xss 제외 → sqli 만
    targets = build_targets(ips, spec_for=lambda vuln, ip: _spec(vuln, False))
    vulns = sorted(t.vuln for t in targets)
    assert vulns == ["idor", "sqli", "sqli", "sqli", "xss"], vulns


def test_build_targets_skips_when_spec_none():
    ips = [_IP("query", "q", vuln_hint=["sqli"])]
    targets = build_targets(ips, spec_for=lambda vuln, ip: None)
    assert targets == []


# ---- 집계 ----
def test_coordinator_aggregates_tiers():
    # 3 대상: 측정신호있음+취약주장=CONFIRMED / 신호없음+취약주장=NEAR_MISS / 안전=SAFE
    targets = [GuidedTarget("sqli", "a", _spec("sqli", confirmed=True)),
               GuidedTarget("xss", "b", _spec("xss", confirmed=False)),
               GuidedTarget("idor", "c", _spec("idor", confirmed=False))]
    client = _SeqClient([{"action": "conclude", "vulnerable": True, "reason": "x"},
                         {"action": "conclude", "vulnerable": True, "reason": "y"},
                         {"action": "conclude", "vulnerable": False, "reason": "z"}])
    res = GuidedCoordinator(client).run(targets)
    assert res.summary() == {"confirmed": 1, "review": 1, "safe": 1}, res.summary()
    assert res.confirmed[0][0].label == "a" and res.review[0][0].label == "b"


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
