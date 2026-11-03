"""SPA DOM XSS 자율 탐지 테스트 (브라우저 필요).

미니 SPA(해시 라우팅) 픽스처에서:
  1) XSS 탐지기가 `#/search?q=<payload>` 라우트 뷰를 구동해 실행을 확정한다(/spa).
  2) textContent 로 반영하는 안전 뷰(/spa_safe)는 오탐하지 않는다.
  3) 검색 하베스터가 검색창에 마커를 제출해 '검색해야 생기는' 해시 라우트를 자율 발견한다.

이로써 recon(하베스터) → 라우트 발견 → 탐지기(SPA 구동) → DOM XSS 확정의 자율 사슬을
한 픽스처로 검증한다. 주스숍 특화 셀렉터/하드코딩 없음.

단독 실행:  python tests/test_spa_dom_xss.py
pytest:     pytest tests/test_spa_dom_xss.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.spa_search import harvest_search_routes  # noqa: E402

PORT = 8793
_RESULT = None


def _run():
    global _RESULT
    if _RESULT is not None:
        return _RESULT
    server = QuietServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{PORT}"
    det = XSSDetector()
    try:
        with BrowserSession(headless=True) as session:
            # 1) 취약 DOM XSS 라우트 뷰
            vuln = det.run(session, InjectionTarget(
                url=f"{base}/spa#/search", param="q", method="GET", kind="query"))
            # 2) 안전(textContent) 라우트 뷰
            safe = det.run(session, InjectionTarget(
                url=f"{base}/spa_safe#/search", param="q", method="GET", kind="query"))
            # 3) 하베스터: /spa 로드 후 검색창에 마커 제출 → 해시 라우트 발견
            session.get(f"{base}/spa")
            import time
            time.sleep(0.8)
            routes = harvest_search_routes(session.driver, "127.0.0.1")
    finally:
        server.shutdown()
    _RESULT = {"vuln": vuln, "safe": safe, "routes": routes}
    return _RESULT


def test_dom_xss_detected_on_vulnerable_route():
    vuln = _run()["vuln"]
    assert vuln, "SPA DOM XSS 탐지 실패"
    assert vuln[0].signal in ("reflected-executed", "reflected-parsed")


def test_no_false_positive_on_safe_route():
    assert not _run()["safe"], "안전(textContent) 라우트가 DOM XSS 로 오탐"


def test_harvester_discovers_search_route():
    routes = _run()["routes"]
    assert routes, "검색 하베스터가 라우트를 발견하지 못함"
    assert any("#/search?q=" in r for r in routes), routes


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
