"""관리자 인증 recon 후보 정규화 테스트 (오프라인 — 네트워크/브라우저 없음).

_token_of: admin 컨텍스트에서 베어러 토큰 추출(.token 우선, Authorization 헤더 폴백).
_norm_candidates: 관측 GET API 엔드포인트 → 절대 URL 후보(정적/소켓 제외, 중복 제거, POST 제외).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.authed_recon import _norm_candidates, _token_of  # noqa: E402


class _Ctx:
    def __init__(self, token="", headers=None):
        self.token = token
        self.headers = headers or {}


def test_token_prefers_token_field():
    assert _token_of(_Ctx(token="abc.def.ghi")) == "abc.def.ghi"


def test_token_falls_back_to_bearer_header():
    ctx = _Ctx(token="", headers={"Authorization": "Bearer xyz.123"})
    assert _token_of(ctx) == "xyz.123"


def test_token_empty_when_none():
    assert _token_of(_Ctx()) == ""


def test_norm_filters_and_dedups():
    eps = [
        {"method": "GET", "path": "/rest/user/authentication-details/"},
        {"method": "GET", "path": "/rest/user/authentication-details/"},  # dup
        {"method": "GET", "path": "/api/Users/"},
        {"method": "POST", "path": "/api/Feedbacks"},        # POST 제외
        {"method": "GET", "path": "/main-es2015.js"},        # 정적 제외
        {"method": "GET", "path": "/assets/logo.png"},       # 정적 제외
        {"method": "GET", "path": "/socket.io/"},            # 소켓 제외
        {"method": "GET", "path": "/assets/i18n/en.json"},   # .json 정적 제외
    ]
    cands = _norm_candidates("http://localhost:3001", eps, "localhost")
    assert "http://localhost:3001/rest/user/authentication-details/" in cands
    assert "http://localhost:3001/api/Users/" in cands
    assert all("socket.io" not in c for c in cands)
    assert all(not c.endswith(".js") and not c.endswith(".png") and not c.endswith(".json")
               for c in cands)
    assert not any(c.endswith("/api/Feedbacks") for c in cands)
    assert len(cands) == 2   # auth-details(중복제거) + Users


def test_norm_builds_absolute_from_base():
    cands = _norm_candidates("http://h:8080", [{"method": "GET", "path": "/a/b"}], "h")
    assert cands == ["http://h:8080/a/b"]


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
