"""파일 업로드·WebSocket 표면 인식 테스트 (브라우저 불필요, build_web_profile 직접).

입력 지점 종류를 file_upload / websocket 으로 확장한 recon 수집을 검증한다.
(익스플로잇이 아니라 '공격 표면 매핑' 수준 — 파일 업로드/실시간 채널 인식)

단독 실행:  python tests/test_surface_kinds.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.browser.explorer import CrawlResult, FormInfo, InputField, PageProfile  # noqa: E402
from src.browser.network import NetworkProfile, RequestRecord  # noqa: E402
from src.recon.profile import build_web_profile  # noqa: E402


def _profile():
    # 파일 업로드 폼이 있는 페이지
    page = PageProfile(
        url="http://h/upload", final_url="http://h/upload", title="", depth=0,
        forms=[FormInfo(action="/upload", method="POST",
                        inputs=[InputField(name="avatar", type="file"),
                                InputField(name="title", type="text")])],
    )
    crawl = CrawlResult(seed="http://h/", scope_host="h", pages={"http://h/upload": page})
    # socket.io 요청이 관찰된 네트워크
    net = NetworkProfile(scope_host="h", requests=[
        RequestRecord(request_id="1", url="http://h/socket.io/?EIO=4&transport=polling",
                      method="GET"),
    ])
    return build_web_profile("http://h/", crawl, net)


def test_file_upload_kind_detected():
    prof = _profile()
    fu = [ip for ip in prof.input_points if ip.kind == "file_upload"]
    assert fu and fu[0].param == "avatar", fu


def test_regular_field_still_form():
    prof = _profile()
    forms = [ip for ip in prof.input_points if ip.kind == "form"]
    assert any(ip.param == "title" for ip in forms), forms  # 일반 필드는 그대로 form


def test_websocket_kind_detected():
    prof = _profile()
    ws = [ip for ip in prof.input_points if ip.kind == "websocket"]
    assert ws and "socket.io" in ws[0].location, ws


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
