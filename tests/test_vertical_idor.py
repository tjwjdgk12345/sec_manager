"""수직 IDOR(권한상승) 원자 판정·후보 열거 테스트 (오프라인 — 네트워크 없음).

_vertical_idor_check:
- 저권한 사용자가 admin 전용 리소스를 200+본문유사로 접근 → 취약(vertical-idor)
- 저권한 거부(401/403) → 음성(정상 접근통제)
- 저권한 200 이나 본문이 admin 과 다름(자기 스코프) → 음성(정상 스코핑)
- admin 본문이 사소(<50B) → 음성(에러/빈응답 매칭 방지)
_vertical_candidates: GET API 엔드포인트만, 정적자원 제외, path 기준 중복 제거.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.multiagent import (  # noqa: E402
    _vertical_candidates, _vertical_idor_check)


def test_check_escalation():
    sig, _ = _vertical_idor_check(
        {"status": 401, "length": 20}, {"status": 200, "length": 5000},
        {"status": 200, "length": 5000})
    assert sig == "vertical-idor"


def test_check_within_tolerance():
    # admin 5000, attacker 4700 → 300 <= max(60, 500) → 유사 → 취약
    sig, _ = _vertical_idor_check(
        {"status": 401, "length": 20}, {"status": 200, "length": 5000},
        {"status": 200, "length": 4700})
    assert sig == "vertical-idor"


def test_check_attacker_denied():
    sig, _ = _vertical_idor_check(
        {"status": 401, "length": 20}, {"status": 200, "length": 5000},
        {"status": 403, "length": 30})
    assert sig == ""


def test_check_attacker_own_scope():
    # 저권한 200 이나 본문이 admin 과 많이 다름(자기 빈 스코프) → 음성(정상 스코핑, FP 방지)
    sig, _ = _vertical_idor_check(
        {"status": 401, "length": 20}, {"status": 200, "length": 5000},
        {"status": 200, "length": 30})
    assert sig == ""


def test_check_trivial_admin_body():
    # admin 본문이 사소하면(두 빈 응답 매칭 방지) 음성
    sig, _ = _vertical_idor_check(
        {"status": 401, "length": 20}, {"status": 200, "length": 10},
        {"status": 200, "length": 10})
    assert sig == ""


class _FakeNet:
    def __init__(self, eps):
        self._eps = eps

    def api_endpoints(self):
        return self._eps


class _FakeProfile:
    def __init__(self, eps):
        self.network = _FakeNet(eps)


def test_candidates_filters_and_dedups():
    eps = [
        {"method": "GET", "path": "/api/Users/"},
        {"method": "GET", "path": "/api/Users/"},          # dup → 1개로
        {"method": "POST", "path": "/api/Feedbacks"},       # POST 제외
        {"method": "GET", "path": "/main.js"},              # 정적 제외
        {"method": "GET", "path": "/assets/logo.png"},      # 정적 제외
        {"method": "GET", "path": "/rest/user/authentication-details/"},
    ]
    cands = _vertical_candidates(_FakeProfile(eps), "http://h")
    assert "http://h/api/Users/" in cands
    assert "http://h/rest/user/authentication-details/" in cands
    assert all("main.js" not in c and ".png" not in c for c in cands)
    assert not any(c.endswith("/api/Feedbacks") for c in cands)
    assert len(cands) == 2  # Users(중복제거) + auth-details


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
