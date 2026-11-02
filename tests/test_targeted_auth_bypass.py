"""특정 유저로 로그인하는 SQLi(Login Bender/Jim) 테스트 (오프라인 — _post 주입).

일반 auth_bypass 는 '아무나 로그인'만 본다. 타깃형은 피해자 이메일을 주입해 '그 신원으로
토큰 발급'(응답의 인증 신원==피해자)을 확정. 신원이 다르면(=일반 우회) 미탐이어야 한다.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.finding import VULN_SQLI, Evidence, Finding  # noqa: E402
from src.verify.exploit import (  # noqa: E402
    _identity_in_response, attach_targeted_auth_bypass)

VICTIMS = ["bender@juice-sh.op", "jim@juice-sh.op"]


def _login_finding():
    return Finding(
        VULN_SQLI,
        {"url": "http://x/rest/user/login", "method": "POST", "param": "email",
         "kind": "json_body", "body_template": {"email": "a@x", "password": "p"}},
        "error-based", 0.9, Evidence(request="r", detail={}))


def _fake_vuln(val):
    """주입값에 피해자 이메일 + 주석(--)이 있으면 그 신원으로 로그인(200+token+umail)."""
    for v in VICTIMS:
        if v in val and "--" in val:
            return 200, json.dumps({"authentication": {"token": "eyJabc", "bid": 1, "umail": v}})
    return 401, json.dumps({"error": "invalid"})


def _fake_safe(val):
    return 401, json.dumps({"error": "invalid"})


def _fake_wrong_identity(val):
    # 토큰은 나오지만 신원이 피해자가 아님(=일반 우회) → 타깃형은 미탐이어야
    return 200, json.dumps({"authentication": {"token": "eyJabc", "umail": "someoneelse@x"}})


def test_targeted_login_confirms_specific_users():
    f = _login_finding()
    out = attach_targeted_auth_bypass(f, VICTIMS, _post=_fake_vuln)
    assert out is not None
    emails = {e for e, _pl in out}
    assert emails == set(VICTIMS)
    rec = f.evidence.detail["targeted_auth_bypass"]
    assert len(rec) == 2 and all("payload" in r and "victim" in r for r in rec)


def test_safe_login_no_finding():
    f = _login_finding()
    assert attach_targeted_auth_bypass(f, VICTIMS, _post=_fake_safe) is None


def test_wrong_identity_not_counted():
    # 토큰은 발급되나 피해자 신원이 아니면 타깃형 성공 아님(일반 우회와 구분)
    f = _login_finding()
    assert attach_targeted_auth_bypass(f, VICTIMS, _post=_fake_wrong_identity) is None


def test_non_login_finding_returns_none():
    f = Finding(VULN_SQLI, {"url": "http://x", "method": "GET", "param": "id",
                            "kind": "query"}, "error-based", 0.9, Evidence(detail={}))
    assert attach_targeted_auth_bypass(f, VICTIMS, _post=_fake_vuln) is None


def test_identity_helper():
    assert _identity_in_response(
        json.dumps({"authentication": {"token": "x", "umail": "bender@juice-sh.op"}}),
        "bender@juice-sh.op")
    # 토큰 없으면 불인정
    assert not _identity_in_response(json.dumps({"umail": "bender@juice-sh.op"}),
                                     "bender@juice-sh.op")
    # 다른 신원이면 불인정
    assert not _identity_in_response(
        json.dumps({"authentication": {"token": "x", "umail": "other@x"}}),
        "bender@juice-sh.op")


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
