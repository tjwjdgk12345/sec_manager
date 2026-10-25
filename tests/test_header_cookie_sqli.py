"""헤더·쿠키 주입 SQLi 탐지 테스트 (브라우저 불필요).

요청 헤더(User-Agent)/쿠키 값이 SQL 에 결합되는 취약점을 탐지한다.
입력 지점 종류를 query/form/api_param/json_body/path_id 너머로 확장(header/cookie).

단독 실행:  python tests/test_header_cookie_sqli.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402

PORT = 8787
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ensure():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()


def test_header_sqli_detected():
    _ensure()
    t = InjectionTarget(url=f"{_BASE}/ua_sqli", param="User-Agent", kind="header")
    f = SQLiDetector(try_time_based=False).run(None, t)
    assert f and f[0].signal in ("error-based", "boolean-based"), f


def test_cookie_sqli_detected():
    _ensure()
    t = InjectionTarget(url=f"{_BASE}/cookie_sqli", param="track", kind="cookie")
    f = SQLiDetector(try_time_based=False).run(None, t)
    assert f and f[0].signal in ("error-based", "boolean-based"), f


def test_header_on_safe_param_no_signal():
    _ensure()
    # /reflect 는 헤더를 SQL 에 안 쓰므로 헤더 주입 신호가 없어야 함(오탐 방지)
    t = InjectionTarget(url=f"{_BASE}/safe", param="User-Agent", kind="header")
    assert not SQLiDetector(try_time_based=False).run(None, t)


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
