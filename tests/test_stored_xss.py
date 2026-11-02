"""저장형(Stored) XSS 탐지 테스트 (브라우저 필요).

쓰기 지점에 저장한 페이로드가 조회 페이지에서 실행되면 탐지, escape 되는
안전 조회 페이지는 미탐지됨을 확인.

단독 실행:  python tests/test_stored_xss.py
pytest:     pytest tests/test_stored_xss.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.detectors.stored_xss import StoredXSSDetector, StoredXSSTarget  # noqa: E402

PORT = 8792
_RESULT = None


def _run():
    global _RESULT
    if _RESULT is not None:
        return _RESULT
    server = QuietServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{PORT}"
    det = StoredXSSDetector()
    try:
        with BrowserSession(headless=True) as session:
            vuln = det.run(session, StoredXSSTarget(
                write_url=f"{base}/api/comment", write_param="text",
                view_url=f"{base}/comments"))
            safe = det.run(session, StoredXSSTarget(
                write_url=f"{base}/api/comment", write_param="text",
                view_url=f"{base}/comments_safe"))
            # 헤더 벡터(#4): X-Client-IP 헤더 → /lastip 에서 렌더
            hvuln = det.run(session, StoredXSSTarget(
                write_url=f"{base}/api/track", write_param="X-Client-IP",
                view_url=f"{base}/lastip", write_kind="header", method="POST"))
            hsafe = det.run(session, StoredXSSTarget(
                write_url=f"{base}/api/track", write_param="X-Client-IP",
                view_url=f"{base}/lastip_safe", write_kind="header", method="POST"))
    finally:
        server.shutdown()
    _RESULT = {"vuln": vuln, "safe": safe, "hvuln": hvuln, "hsafe": hsafe}
    return _RESULT


def test_stored_xss_detected_on_vulnerable_view():
    vuln = _run()["vuln"]
    assert vuln, "저장형 XSS 탐지 실패"
    assert vuln[0].signal in ("stored-executed", "stored-parsed")


def test_stored_xss_no_false_positive_on_safe_view():
    assert not _run()["safe"], "안전 조회 페이지가 저장형 XSS 로 오탐"


def test_header_xss_detected_on_vulnerable_view():
    hvuln = _run()["hvuln"]
    assert hvuln, "헤더 기반 저장형 XSS 탐지 실패"
    assert hvuln[0].signal in ("stored-executed", "stored-parsed")


def test_header_xss_no_false_positive_on_safe_view():
    assert not _run()["hsafe"], "안전 조회 페이지가 헤더 XSS 로 오탐"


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
