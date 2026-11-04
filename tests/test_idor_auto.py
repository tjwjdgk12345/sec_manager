"""IDOR 자동화 테스트 (AuthHarness → 토큰 추출 → IDOR 자동 검사).

브라우저 불필요. 로컬 서버에 두 계정을 HTTP 로그인해 토큰을 뽑고,
취약 path_id 엔드포인트는 탐지, 안전 엔드포인트는 미탐지됨을 확인.

단독 실행:  python tests/test_idor_auto.py
pytest:     pytest tests/test_idor_auto.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.recon.auth import auto_idor_findings, login_http  # noqa: E402

PORT = 8796
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ctxs():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()
    a = login_http(f"{_BASE}/api/login", "alice@example.com", "pw-alice")
    b = login_http(f"{_BASE}/api/login", "bob@example.com", "pw-bob")
    return a, b


def test_login_extracts_token_and_id():
    a, b = _ctxs()
    assert a and a.token == "tok-alice@example.com" and a.owned_id == "1"
    assert b and b.token == "tok-bob@example.com" and b.owned_id == "2"
    assert a.headers["Authorization"] == "Bearer tok-alice@example.com"


def test_auto_idor_detects_vulnerable():
    a, b = _ctxs()
    findings = auto_idor_findings([f"{_BASE}/api/profile/{{id}}"], a, b)
    assert findings, "취약 path_id 에서 IDOR 탐지 실패"
    assert findings[0].signal == "horizontal-idor"


def test_auto_idor_no_false_positive_on_safe():
    a, b = _ctxs()
    findings = auto_idor_findings([f"{_BASE}/api/profile_safe/{{id}}"], a, b)
    assert not findings, "안전 엔드포인트가 IDOR 로 오탐"


def test_auto_idor_no_fp_on_public_collection():
    # 공개 리뷰 목록(/api/products/{id}/reviews)은 비인증으로도 열림 → 미인증 베이스라인이
    # 공개 데이터 오탐을 억제해야 한다(수평 IDOR 아님).
    a, b = _ctxs()
    findings = auto_idor_findings([f"{_BASE}/api/products/{{id}}/reviews"], a, b)
    assert not findings, "공개 컬렉션이 IDOR 로 오탐(미인증 베이스라인 누락)"


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn()
            print(f"  [PASS] {fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
