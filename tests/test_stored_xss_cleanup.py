"""저장형 XSS 쓰기 정리(cleanup) 단위 테스트 — 브라우저 불필요(mock).

사고 회귀 방지: 저장형 XSS 프로브가 `POST` 로 생성한 레코드(예: 주스숍 제품)를
관측 후 **DELETE 로 정리**하는지, 그리고 `PATCH`(기존 수정)·헤더 쓰기는 **삭제하지
않는지**(실데이터 파괴 방지) 확인한다.

단독 실행:  python tests/test_stored_xss_cleanup.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import src.detectors.stored_xss as sx  # noqa: E402
from src.detectors.stored_xss import StoredXSSDetector, StoredXSSTarget  # noqa: E402
from src.detectors.xss_oracle import OracleResult  # noqa: E402


class _Resp:
    def __init__(self, payload, status=201):
        self._p = payload
        self.status_code = status

    def json(self):
        return self._p


class _FakeDriver:
    def get_cookies(self):
        return []


class _FakeSession:
    driver = _FakeDriver()


def _run_with_mocks(target, write_resp, observe_result):
    calls = {"request": [], "delete": [], "get": []}

    def fake_request(method, url, **kw):
        calls["request"].append((method, url)); return write_resp

    def fake_delete(url, **kw):
        calls["delete"].append(url); return _Resp({"status": "success"}, 200)

    def fake_get(url, **kw):
        calls["get"].append(url); return write_resp

    def fake_observe_urls(driver, probe, urls, **kw):
        return (None, observe_result)

    orig = (sx.requests.request, sx.requests.delete, sx.requests.get, sx.observe_urls)
    sx.requests.request, sx.requests.delete, sx.requests.get = fake_request, fake_delete, fake_get
    sx.observe_urls = fake_observe_urls
    try:
        findings = StoredXSSDetector().run(_FakeSession(), target)
    finally:
        sx.requests.request, sx.requests.delete, sx.requests.get, sx.observe_urls = orig
    return calls, findings


_NEG = OracleResult(executed=False, parsed_count=0, reflected_raw=False, excerpt="")
_POS = OracleResult(executed=True, parsed_count=1, reflected_raw=True, excerpt="HIT")


def test_post_create_is_cleaned_up():
    """POST 생성 쓰기 → 응답 id 로 DELETE write_url/{id} 정리."""
    t = StoredXSSTarget(write_url="http://x/api/Products", write_param="name",
                        view_url="http://x/#/search", write_kind="json_body", method="POST")
    calls, _ = _run_with_mocks(t, _Resp({"status": "success", "data": {"id": 77}}), _NEG)
    assert calls["delete"], "POST-create 는 정리(DELETE)돼야 함"
    assert calls["delete"][0].endswith("/api/Products/77"), calls["delete"][0]
    print("OK post-create cleanup →", calls["delete"][0])


def test_patch_modify_is_not_deleted():
    """PATCH(기존 수정)는 삭제하지 않는다 — 실데이터 파괴 방지."""
    t = StoredXSSTarget(write_url="http://x/api/Products/5", write_param="name",
                        view_url="http://x/#/search", write_kind="json_body", method="PATCH")
    calls, _ = _run_with_mocks(t, _Resp({"status": "success", "data": {"id": 5}}), _NEG)
    assert not calls["delete"], "PATCH(수정)는 삭제하면 안 됨"
    print("OK patch not deleted")


def test_cleanup_runs_even_on_positive_and_recorded():
    """실행(stored-executed) 확정돼도 정리하고, cleanup 상태가 finding 에 기록된다."""
    t = StoredXSSTarget(write_url="http://x/api/Products", write_param="name",
                        view_url="http://x/#/search", write_kind="json_body", method="POST")
    calls, findings = _run_with_mocks(t, _Resp({"status": "success", "data": {"id": 9}}), _POS)
    assert calls["delete"] and calls["delete"][0].endswith("/9")
    assert findings and findings[0].signal == "stored-executed"
    cu = (findings[0].evidence.detail or {}).get("cleanup", {})
    assert "삭제시도(9)" in cu.get("status", ""), cu
    print("OK positive still cleaned + recorded →", cu.get("status"))


def test_header_write_not_deleted():
    """헤더 쓰기(True-Client-IP 류)는 삭제 대상 아님."""
    t = StoredXSSTarget(write_url="http://x/rest/saveLoginIp", write_param="True-Client-IP",
                        view_url="http://x/#/", write_kind="header", method="GET")
    calls, _ = _run_with_mocks(t, _Resp({"status": "success"}, 200), _NEG)
    assert not calls["delete"], "헤더(GET) 쓰기는 삭제하면 안 됨"
    print("OK header write not deleted")


if __name__ == "__main__":
    test_post_create_is_cleaned_up()
    test_patch_modify_is_not_deleted()
    test_cleanup_runs_even_on_positive_and_recorded()
    test_header_write_not_deleted()
    print("ALL CLEANUP TESTS PASSED")
