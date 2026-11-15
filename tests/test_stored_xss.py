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
from src.recon.profile import InputPoint  # noqa: E402
from src.recon.write_surface import (build_header_stored_xss_targets,  # noqa: E402
                                     build_stored_xss_targets)

PORT = 8792
_RESULT = None


class _AutoProfile:
    """build_stored_xss_targets 자동짝 검증용 최소 프로파일(크롤 뷰 + json_body 쓰기 필드)."""

    def __init__(self, base):
        self.crawl = type("C", (), {"pages": {f"{base}/comments": None,
                                              f"{base}/comments_safe": None}})()
        # 자유 텍스트 쓰기 필드(text) — 자동짝이 뷰들과 묶어야 함
        self.input_points = [InputPoint(kind="json_body", method="POST",
                                        location="/api/comment", param="text",
                                        body_example={"text": ""})]


class _HdrProfile:
    """헤더 저장형 자동배선 검증용 — 트리거 엔드포인트(POST /api/track) + 렌더 뷰(/lastip)."""

    def __init__(self, base):
        self.crawl = type("C", (), {"pages": {f"{base}/lastip": None,
                                              f"{base}/lastip_safe": None}})()
        # 트리거 후보(헤더를 저장할 법한 관측 엔드포인트) — spec 없이 자동 발견돼야 함
        self.input_points = [InputPoint(kind="json_body", method="POST",
                                        location="/api/track", param="noop",
                                        body_example={})]


def _run():
    global _RESULT
    if _RESULT is not None:
        return _RESULT
    server = QuietServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{PORT}"
    det = StoredXSSDetector()
    # 자동짝: spec 없이 프로파일에서 쓰기 필드 × 뷰들을 묶은 대상 구성
    auto_targets = build_stored_xss_targets(_AutoProfile(base), base)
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
            # 자동짝 end-to-end: 자동 구성 대상으로 실행 확정되는지
            auto = det.run(session, auto_targets[0]) if auto_targets else []
            # 헤더 저장형 자동배선: spec 없이 _HdrProfile 에서 트리거(/api/track)×헤더 자동생성
            hdr_targets = build_header_stored_xss_targets(_HdrProfile(base), base)
            xcip = next((t for t in hdr_targets if t.write_param == "X-Client-IP"), None)
            hauto = det.run(session, xcip) if xcip else []
    finally:
        server.shutdown()
    _RESULT = {"vuln": vuln, "safe": safe, "hvuln": hvuln, "hsafe": hsafe,
               "auto": auto, "auto_targets": auto_targets,
               "hdr_targets": hdr_targets, "hauto": hauto}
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


def test_stored_xss_auto_pairing_builds_target():
    # spec 없이 프로파일에서 쓰기 필드(text) × 뷰들(/comments, /comments_safe)을 묶어야 함
    tgts = _run()["auto_targets"]
    assert len(tgts) == 1, tgts
    t = tgts[0]
    assert t.write_param == "text" and t.write_url.endswith("/api/comment")
    assert any(v.endswith("/comments") for v in t.views())
    assert any(v.endswith("/comments_safe") for v in t.views())


def test_stored_xss_auto_pairing_detects_execution():
    # 자동 구성한 대상으로도 취약 뷰(/comments)에서 실행이 결정론 확정돼야 함
    auto = _run()["auto"]
    assert auto, "자동짝 저장형 XSS 탐지 실패"
    assert auto[0].signal in ("stored-executed", "stored-parsed")
    assert auto[0].location["url"].endswith("/comments")   # 안전 뷰 아님


def test_header_stored_xss_auto_wiring_builds_target():
    """spec 없이 트리거(/api/track)×후보헤더로 헤더 저장형 타깃을 자동생성해야(R6 자율발견)."""
    tgts = _run()["hdr_targets"]
    assert tgts, "헤더 저장형 자동 타깃 0개"
    assert all(t.write_kind == "header" for t in tgts), tgts
    assert any(t.write_param == "X-Client-IP" for t in tgts), [t.write_param for t in tgts]
    xcip = next(t for t in tgts if t.write_param == "X-Client-IP")
    assert xcip.write_url.endswith("/api/track"), xcip.write_url
    assert any(v.endswith("/lastip") for v in xcip.views()), xcip.views()


def test_header_stored_xss_auto_wiring_detects_execution():
    """자동생성한 헤더 타깃으로도 실행이 결정론 확정돼야(쓰기=헤더, 렌더=다른 뷰 /lastip)."""
    hauto = _run()["hauto"]
    assert hauto, "헤더 저장형 자동배선 실행 탐지 실패"
    assert hauto[0].signal in ("stored-executed", "stored-parsed")
    assert hauto[0].location["url"].endswith("/lastip")   # 안전 뷰 아님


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
