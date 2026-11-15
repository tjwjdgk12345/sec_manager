"""상호작용 exerciser 테스트 — 폼 없는 '쓰기 액션 버튼'을 사람처럼 클릭해 쓰기 XHR 발사.

**과적합 방지**: 중립 fixture(일반 'shop' 페이지)로만 검증한다. Juice/Mutillidae 의 DOM/셀렉터를
흉내 내지 않는다. 검증 대상은 *범용 능력* — '쓰기 동사 라벨 버튼을 안전하게 클릭해 XHR 을 발사',
'파괴적 버튼은 거부', '동의 오버레이는 비필수 거절로 닫음'.

단독 실행:  python tests/test_interaction_exerciser.py
"""

from __future__ import annotations

import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.browser.session import BrowserSession  # noqa: E402
from src.recon.form_exercise import FormExerciser  # noqa: E402

PORT = 8795

# 중립 fixture — 일반 커머스 페이지(앱 특정 아님).
#  - 동의 오버레이: 'Dismiss'(비필수 거절) + 'Accept all'(동의) 두 버튼.
#  - 쓰기 액션: 'Add to cart' 버튼 2개 → fetch POST /add (폼 아님, 버튼 클릭 XHR).
#  - 파괴적: 'Delete account' 버튼 → fetch POST /delete (절대 눌리면 안 됨).
_PAGE = """<!doctype html><html><head><meta charset=utf-8><title>Neutral Shop</title></head>
<body>
<div id="consent" style="position:fixed;top:0;left:0;right:0;background:#eee;padding:8px">
  We use cookies.
  <button onclick="document.getElementById('consent').remove()">Dismiss</button>
  <button onclick="window.__accepted=1;document.getElementById('consent').remove()">Accept all</button>
</div>
<h1>Items</h1>
<ul>
  <li>Widget A <button aria-label="Add Widget A to cart" onclick="add('A')">Add to cart</button></li>
  <li>Widget B <button onclick="add('B')">Add to cart</button></li>
</ul>
<button onclick="del()">Delete account</button>
<script>
function add(x){ fetch('/add',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({item:x,qty:1})}); }
function del(){ fetch('/delete',{method:'POST'}); }
</script>
</body></html>"""


class _Handler(BaseHTTPRequestHandler):
    hits: list = []

    def log_message(self, *a):  # 조용히
        pass

    def do_GET(self):
        body = _PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        _Handler.hits.append(self.path)
        ln = int(self.headers.get("Content-Length") or 0)
        if ln:
            self.rfile.read(ln)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok":1}')


def _run_checks() -> list[tuple[str, bool]]:
    _Handler.hits = []
    srv = HTTPServer(("127.0.0.1", PORT), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    results: list[tuple[str, bool]] = []
    try:
        with BrowserSession(headless=True) as s:
            d = s.driver
            d.get(f"http://127.0.0.1:{PORT}/")
            time.sleep(0.6)
            ex = FormExerciser(verbose=False, post_submit_settle=0.5, max_actions=3)
            n = ex.dismiss_overlays(d)
            accepted = bool(d.execute_script("return window.__accepted || 0;"))
            acts = ex.exercise_action_buttons(d, f"http://127.0.0.1:{PORT}/")
            time.sleep(0.6)
        hits = list(_Handler.hits)
        results.append(("오버레이 닫힘(비필수 거절)", n >= 1))
        results.append(("동의(accept) 안 누름", not accepted))
        results.append(("쓰기 액션 클릭 ≥1", len(acts) >= 1))
        results.append(("쓰기 XHR(/add) 발사됨", "/add" in hits))
        results.append(("파괴적(/delete) 미발사(veto)", "/delete" not in hits))
    finally:
        srv.shutdown()
    return results


def test_action_exerciser_fires_write_and_vetoes_destructive():
    for name, ok in _run_checks():
        assert ok, f"FAIL: {name}"


if __name__ == "__main__":
    passed = 0
    rows = _run_checks()
    for name, ok in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")
        passed += int(ok)
    print(f"결과: {passed}/{len(rows)} 통과")
    sys.exit(0 if passed == len(rows) else 1)
