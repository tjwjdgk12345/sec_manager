"""폼 동반 파라미터(제출 버튼 name/value·hidden 값) 테스트 (브라우저 불필요).

폼 입력점을 프로브할 때 기본 본문은 '폼 전체'여야 한다: 대상 필드만 바꾸고 제출 버튼의
name=value, hidden 필드의 원래 값 등은 그대로 실어야 서버 핸들러의 처리 분기가 실행된다.
제출 버튼 값이 빠지면 isset($_POST['버튼']) 류 게이트에 막혀 응답이 매번 같아진다
(<button name=.. value=..> 로 만든 폼이 그 예 — 예전 크롤러는 button 을 수집하지 않았고
value 속성도 버렸다).

단독 실행:  python tests/test_form_companion_params.py
"""

from __future__ import annotations

import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.browser.explorer import (  # noqa: E402
    _EXTRACT_JS, CrawlResult, FormInfo, InputField, PageProfile, profile_from_extract,
)
from src.browser.network import NetworkProfile  # noqa: E402
from src.detectors.base import target_from_input_point  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.recon.profile import build_web_profile  # noqa: E402


# --- 크롤러 추출: button[name] 수집 + value 속성 보존 -------------------------------

def test_extract_js_collects_named_buttons_and_values():
    # 폼 필드 셀렉터에 button[name] 포함, fieldOf 가 value 를 싣고 button 기본 type=submit
    assert "button[name]" in _EXTRACT_JS
    assert "value:" in _EXTRACT_JS
    assert "'submit'" in _EXTRACT_JS


def test_profile_from_extract_keeps_value():
    data = {"forms": [{
        "action": "http://h/blog.php", "method": "post", "id": None, "name": None,
        "inputs": [
            {"name": "entry", "type": "textarea", "value": None},
            {"name": "token", "type": "hidden", "value": "abc123"},
            {"name": "blog", "type": "submit", "value": "add"},
        ]}]}
    prof = profile_from_extract("http://h/blog.php", 0, data)
    vals = {i.name: i.value for i in prof.forms[0].inputs}
    assert vals == {"entry": None, "token": "abc123", "blog": "add"}, vals


# --- 프로파일: 본문 틀 = 폼 전체(첫 제출 컨트롤 1개만) ---------------------------------

def _crawl(method: str, inputs: list[InputField]) -> CrawlResult:
    page = PageProfile(
        url="http://h/blog.php", final_url="http://h/blog.php", title="", depth=0,
        forms=[FormInfo(action="http://h/blog.php", method=method, inputs=inputs)],
    )
    return CrawlResult(seed="http://h/", scope_host="h", pages={"http://h/blog.php": page})


_BLOG_INPUTS = [
    InputField(name="entry", type="textarea"),
    InputField(name="token", type="hidden", value="abc123"),
    InputField(name="blog", type="submit", value="add"),
    InputField(name="wipe", type="submit", value="delete"),   # 두 번째 버튼: 실리면 안 됨
]


def test_form_body_template_carries_whole_form():
    prof = build_web_profile("http://h/", _crawl("POST", _BLOG_INPUTS),
                             NetworkProfile(scope_host="h", requests=[]))
    fb = [ip for ip in prof.input_points if ip.kind == "form_body"]
    assert {ip.param for ip in fb} == {"entry", "token"}, fb   # 버튼은 주입 대상 아님
    for ip in fb:
        # hidden 은 원래 값, 제출 버튼은 첫 번째 것의 실제 value, 두 번째 버튼은 제외
        assert ip.body_example == {"entry": "test", "token": "abc123", "blog": "add"}, \
            ip.body_example
    # 타깃으로 바꾸면 그 틀이 그대로 body_template 이 된다(대상 필드만 치환됨)
    t = target_from_input_point(next(ip for ip in fb if ip.param == "entry"), "http://h/")
    assert t.kind == "form_body" and t.body_template["blog"] == "add"


def test_get_form_submit_url_uses_first_button_value():
    prof = build_web_profile("http://h/", _crawl("GET", _BLOG_INPUTS),
                             NetworkProfile(scope_host="h", requests=[]))
    q = [ip for ip in prof.input_points if ip.kind == "query" and ip.param == "entry"
         and ip.source.startswith("page:http")]
    assert q, prof.input_points
    qs = dict(parse_qsl(urlsplit(q[0].source[len("page:"):]).query))
    assert qs.get("blog") == "add" and "wipe" not in qs and qs.get("token") == "abc123", qs


# --- 종단: 제출 버튼 게이트 뒤 SQLi 가 폼 전체 본문으로 탐지된다 ------------------------

class _GatedBlog(BaseHTTPRequestHandler):
    """POST entry 를 SQL 에 그대로 결합하되, blog 버튼 값이 본문에 있을 때만 처리."""

    def log_message(self, *a):  # noqa: D401
        pass

    def do_POST(self):  # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(),
                                              keep_blank_values=True).items()}
        out = "<html><body>blog</body></html>"
        if "blog" in form:
            db = sqlite3.connect(":memory:")
            db.execute("CREATE TABLE b (e TEXT)")
            try:
                db.execute(f"INSERT INTO b VALUES ('{form.get('entry', '')}')")
                out = "<html><body>saved</body></html>"
            except sqlite3.Error as e:
                out = f"<html><body>Error: sqlite3.OperationalError: {e}</body></html>"
        body = out.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _serve():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _GatedBlog)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _entry_target(base: str, inputs: list[InputField]):
    page = PageProfile(url=f"{base}/blog", final_url=f"{base}/blog", title="", depth=0,
                       forms=[FormInfo(action=f"{base}/blog", method="POST", inputs=inputs)])
    crawl = CrawlResult(seed=f"{base}/", scope_host="127.0.0.1",
                        pages={f"{base}/blog": page})
    prof = build_web_profile(f"{base}/", crawl,
                             NetworkProfile(scope_host="127.0.0.1", requests=[]))
    ip = next(i for i in prof.input_points if i.kind == "form_body" and i.param == "entry")
    return target_from_input_point(ip, f"{base}/")


def test_gated_form_sqli_detected_with_button_value():
    srv, base = _serve()
    try:
        t = _entry_target(base, _BLOG_INPUTS)
        f = SQLiDetector(try_time_based=False).run(None, t)
        assert f and f[0].location.get("kind") == "form_body", f
    finally:
        srv.shutdown()


def test_gated_form_silent_without_button():
    # 대조: 제출 버튼이 수집 안 되면(예전 크롤러) 처리 분기가 안 돌아 신호 없음
    srv, base = _serve()
    try:
        t = _entry_target(base, [InputField(name="entry", type="textarea")])
        assert "blog" not in (t.body_template or {})
        assert not SQLiDetector(try_time_based=False).run(None, t)
    finally:
        srv.shutdown()


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok", name)
