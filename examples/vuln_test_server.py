"""로컬 테스트용 취약/안전 웹 서버 (탐지기 검증 전용).

외부 사이트에 의존하지 않고 결정적으로 탐지기를 검증하기 위한 최소 서버.
표준 라이브러리만 사용한다. **학습/검증 목적의 로컬 전용 서버**다.

엔드포인트:
  GET /reflect?q=...      → q 를 이스케이프 없이 HTML 에 삽입 (반사형 XSS 취약)
  GET /safe?q=...         → q 를 HTML 이스케이프해서 삽입 (안전)
  GET /product?id=...     → id 를 SQL 에 문자열 결합 (SQLi 취약: 숫자 컨텍스트)
  GET /product_safe?id=...→ 파라미터 바인딩 (안전)
  GET /search?q=...       → name LIKE '%q%' 문자열 결합 (SQLi 취약: 문자열/LIKE 컨텍스트)
  GET /filter?q=...       → /search 와 같지만 공백 포함 입력을 차단(순진한 필터)
                            → 원형 페이로드는 막히고 /**/ 로 표현을 바꾸면 우회됨
  GET /account?id=...     → 소유권 검사 없음 (IDOR 취약) — 쿠키 token 으로 사용자 식별
  GET /account_safe?id=...→ 소유권 검사 있음 (안전, 남의 것이면 403)
  POST /api/login         → JSON 본문 email/password 를 SQL 에 결합 (SQLi 취약: 본문 주입)
  POST /api/login_safe    → 파라미터 바인딩 (안전)
  GET /form-login         → 로그인 폼. 제출해야만 POST /api/login 발생
                            → 능동 크롤(FormExerciser)만 발견하는 json_body 공격면
  GET /classic-login      → 네이티브 urlencoded POST 폼(action/method 명시)
  POST /api/form_login    → urlencoded 본문 username/password 를 SQL 에 결합 (form_body 취약)
  POST /api/form_login_safe → 파라미터 바인딩 (안전)
  GET /                   → 안내

인증: 쿠키 token=tokenA(사용자 A, 계정1 소유) / token=tokenB(사용자 B, 계정2 소유)

실행:
    python examples/vuln_test_server.py --port 8000
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit


# IDOR용: 토큰→사용자→소유 계정, 계정 데이터
_TOKENS = {"tokenA": {"user": "A", "owns": [1]}, "tokenB": {"user": "B", "owns": [2]}}
_ACCOUNTS = {
    1: {"id": 1, "owner": "A", "email": "alice@example.com", "balance": 100},
    2: {"id": 2, "owner": "B", "email": "bob@example.com", "balance": 250},
}

# 베어러 토큰(로그인 시 "tok-<email>" 발급) → 소유 계정 id (profile 엔드포인트용)
_TOKEN_OWNER = {"tok-alice@example.com": 1, "tok-bob@example.com": 2}

# 저장형 XSS 검증용: 댓글을 서버에 보관(쓰기)했다가 조회 페이지에서 출력(읽기).
import threading as _threading  # noqa: E402

_COMMENTS: list[str] = []
_COMMENTS_LOCK = _threading.Lock()
# 헤더 기반 저장형 XSS: 요청 헤더(X-Client-IP) 값을 '마지막 IP'로 보관 → 뷰에서 출력
# (Juice Shop True-Client-IP → last-login-IP 흐름 모사)
_HEADER_STORE: list[str] = []

# 객체참조 쓰기 IDOR(Forged Review 류) 픽스처: 상품별 리뷰를 보관. 수정(PATCH)이 _id 로만
# 레코드를 찾고 소유자 검사를 안 해(취약), 남의 리뷰를 위조 가능. seed-then-forge 자율 발견용.
_REVIEWS_LOCK = _threading.Lock()
_REVIEWS: list[dict] = []
_REVIEW_SEQ = {"n": 0}


def _seed_reviews() -> None:
    """발견(필드 추론)용으로 기존 리뷰 1건을 보장(남이 쓴 것처럼 admin 소유)."""
    with _REVIEWS_LOCK:
        if not _REVIEWS:
            _REVIEWS.append({"_id": "r1", "product": 1,
                             "author": "admin@example.com", "message": "nice product"})


# 정찰(js_analyzer)이 리뷰 서브컬렉션·엔드포인트를 정적 추출하도록 노출하는 미니 번들.
# (Angular 류 `${host}/api/products/${id}/reviews` 템플릿 — 트리거 없이도 표면 발견)
_APP_JS = (
    "const host = location.origin;\n"
    "function allProducts(){ return fetch('/api/products'); }\n"
    "function loadReviews(id){ return fetch(`${host}/api/products/${id}/reviews`); }\n"
    "function addReview(id, body){ return fetch(`${host}/api/products/${id}/reviews`,"
    "{method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)}); }\n"
    "function editReview(body){ return fetch('/api/products/reviews',"
    "{method:'PATCH', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)}); }\n"
)


def _cookie_value(cookie_header: str | None, name: str) -> str:
    """Cookie 헤더에서 특정 이름의 값 추출 (없으면 빈 문자열)."""
    if not cookie_header:
        return ""
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v
    return ""


def _token_of(cookie_header: str | None) -> str | None:
    if not cookie_header:
        return None
    for part in cookie_header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == "token":
            return v
    return None


def _fresh_db() -> sqlite3.Connection:
    """요청마다 새 in-memory DB (스레드 안전 + 결정적)."""
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE products (id INTEGER, name TEXT)")
    conn.executemany(
        "INSERT INTO products VALUES (?, ?)",
        [(1, "Apple"), (2, "Banana"), (3, "Cherry")],
    )
    conn.execute("CREATE TABLE users (id INTEGER, email TEXT, password TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?, ?, ?)",
        [(1, "alice@example.com", "pw-alice"), (2, "bob@example.com", "pw-bob")],
    )
    return conn


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, obj: dict, status: int = 200) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            obj = json.loads(raw.decode("utf-8") or "{}")
            return obj if isinstance(obj, dict) else {}
        except Exception:  # noqa: BLE001
            return {}

    def _read_form_body(self) -> dict:
        """application/x-www-form-urlencoded 본문 → {필드: 첫 값} dict."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            parsed = parse_qs(raw.decode("utf-8"), keep_blank_values=True)
            return {k: v[0] for k, v in parsed.items()}
        except Exception:  # noqa: BLE001
            return {}

    def _create_review(self, pid: int) -> None:
        """리뷰 생성 — author 를 본문에서 그대로 신뢰(피해자 B 가 자기 리뷰를 심는 경로)."""
        _seed_reviews()
        body = self._read_json_body()
        _REVIEW_SEQ["n"] += 1
        rid = f"r{100 + _REVIEW_SEQ['n']}"
        rec = {"_id": rid, "product": pid,
               "author": str(body.get("author", "")),
               "message": str(body.get("message", ""))}
        with _REVIEWS_LOCK:
            _REVIEWS.append(rec)
        self._send_json({"status": "success"}, status=201)

    def do_PUT(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        parts = urlsplit(self.path)
        m = re.match(r"^/api/products/(\d+)/reviews$", parts.path)
        if m:
            self._create_review(int(m.group(1)))
            return
        self._send_json({"error": "not found"}, status=404)

    def do_PATCH(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        parts = urlsplit(self.path)
        if parts.path in ("/api/products/reviews", "/api/products/reviews_safe"):
            _seed_reviews()
            body = self._read_json_body()
            rid = str(body.get("id", ""))
            with _REVIEWS_LOCK:
                rec = next((r for r in _REVIEWS if str(r.get("_id")) == rid), None)
                if rec is None:
                    self._send_json({"error": "not found"}, status=404)
                    return
                if parts.path == "/api/products/reviews_safe":
                    # 안전: 세션 사용자(Bearer tok-<email>)가 리뷰 소유자일 때만 수정
                    auth = self.headers.get("Authorization", "")
                    token = auth[7:] if auth.startswith("Bearer ") else ""
                    session_email = token[4:] if token.startswith("tok-") else ""
                    if rec.get("author") != session_email:
                        self._send_json({"error": "401 forbidden"}, status=401)
                        return
                # 취약(/api/products/reviews): 소유자 검사 없이 _id 로 수정 → Forged Review
                rec["message"] = str(body.get("message", rec.get("message", "")))
            self._send_json({"status": "success", "modified": 1})
            return
        self._send_json({"error": "not found"}, status=404)

    def do_POST(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        parts = urlsplit(self.path)
        m = re.match(r"^/api/products/(\d+)/reviews$", parts.path)
        if m:
            self._create_review(int(m.group(1)))
            return
        if parts.path == "/api/search":
            # JSON 본문 검색 API (결과 반영형) — json_body UNION 추출 검증용
            q = str(self._read_json_body().get("q", ""))
            conn = _fresh_db()
            try:
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
                )
                self._send_json({"results": [[r[0], r[1]] for r in cur.fetchall()]})
            except Exception as exc:  # noqa: BLE001 - 오류 노출(ORDER BY 탐지 가능)
                self._send_json({"error": f"SQL error: {exc}"}, status=500)
            finally:
                conn.close()
            return
        if parts.path == "/api/comment":
            # 저장형 XSS 쓰기 단계: 댓글을 escape 없이 서버에 보관
            text = str(self._read_json_body().get("text", ""))
            with _COMMENTS_LOCK:
                _COMMENTS.append(text)
            self._send_json({"stored": True, "count": len(_COMMENTS)})
            return
        if parts.path == "/api/track":
            # 헤더 기반 저장형 XSS 쓰기: X-Client-IP 헤더 값을 escape 없이 보관
            ip = self.headers.get("X-Client-IP", "")
            with _COMMENTS_LOCK:
                _HEADER_STORE.append(ip)
            self._send_json({"stored": True})
            return
        if parts.path in ("/api/form_login", "/api/form_login_safe"):
            # urlencoded 폼 본문 SQLi 픽스처 (form_body). JSON 로그인의 urlencoded 짝.
            form = self._read_form_body()
            username = str(form.get("username", ""))
            password = str(form.get("password", ""))
            conn = _fresh_db()
            try:
                if parts.path == "/api/form_login_safe":
                    # 안전: 파라미터 바인딩 (오탐 0 확인용)
                    cur = conn.execute(
                        "SELECT id, email FROM users WHERE email = ? AND password = ?",
                        (username, password),
                    )
                else:
                    # 취약: urlencoded 본문 값을 SQL 에 그대로 결합 (문자열 컨텍스트)
                    cur = conn.execute(
                        "SELECT id, email FROM users "
                        f"WHERE email = '{username}' AND password = '{password}'"
                    )
                row = cur.fetchone()
                self._send_json({"authenticated": bool(row)},
                                status=200 if row else 401)
            except Exception as exc:  # noqa: BLE001 - 취약 서버: DB 오류를 응답에 노출
                self._send_json({"error": f"SQL error: {exc}"}, status=500)
            finally:
                conn.close()
            return
        if parts.path not in ("/api/login", "/api/login_safe"):
            self._send_json({"error": "not found"}, status=404)
            return
        body = self._read_json_body()
        email = str(body.get("email", ""))
        password = str(body.get("password", ""))
        conn = _fresh_db()
        try:
            if parts.path == "/api/login_safe":
                # 안전: 파라미터 바인딩
                cur = conn.execute(
                    "SELECT id, email FROM users WHERE email = ? AND password = ?",
                    (email, password),
                )
            else:
                # 취약(/api/login): JSON 본문 값을 SQL 에 그대로 결합 (문자열 컨텍스트)
                cur = conn.execute(
                    "SELECT id, email FROM users "
                    f"WHERE email = '{email}' AND password = '{password}'"
                )
            row = cur.fetchone()
            if row:
                # 로그인 성공 시 베어러 토큰 발급(JWT 유사). AuthHarness 가 이걸 추출해
                # IDOR 등 인증 필요한 검사의 두 계정 컨텍스트를 자동 구성한다.
                self._send_json({"authenticated": True, "id": row[0],
                                 "email": row[1], "token": f"tok-{row[1]}"})
            else:
                self._send_json({"authenticated": False}, status=401)
        except Exception as exc:  # noqa: BLE001 - 취약 서버: DB 오류를 응답에 노출
            # 오류 기반 SQLi 신호: DB 오류 메시지를 JSON 응답에 그대로 노출
            self._send_json({"error": f"SQL error: {exc}"}, status=500)
        finally:
            conn.close()

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        parts = urlsplit(self.path)
        q = parse_qs(parts.query).get("q", [""])[0]

        # 베어러 인증 path_id 엔드포인트 (IDOR 자동화 검증용)
        #   /api/profile/{id}       → 소유권 검사 없음 (IDOR 취약)
        #   /api/profile_safe/{id}  → 토큰 소유자만 (안전, 남의 것이면 403)
        if parts.path.startswith(("/api/profile/", "/api/profile_safe/")):
            safe = parts.path.startswith("/api/profile_safe/")
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            owner_id = _TOKEN_OWNER.get(token)
            if owner_id is None:
                self._send_json({"error": "401 unauthenticated"}, status=401)
                return
            try:
                pid = int(parts.path.rstrip("/").rsplit("/", 1)[-1])
            except ValueError:
                self._send_json({"error": "bad id"}, status=400)
                return
            acct = _ACCOUNTS.get(pid)
            if acct is None:
                self._send_json({"error": "404"}, status=404)
                return
            if safe and pid != owner_id:
                self._send_json({"error": "403 forbidden"}, status=403)
                return
            # 취약(/api/profile): 소유권 검사 없이 어떤 프로필이든 반환 → IDOR
            self._send_json(acct)
            return

        # 리뷰 서브컬렉션(객체참조 쓰기 IDOR = Forged Review 류) 조회/발견 경로
        if parts.path == "/app.js":
            data = _APP_JS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if parts.path == "/api/products":
            # 부모 컬렉션(상품) — 발견 단계가 부모 id 를 뽑아 서브컬렉션을 탐색
            self._send_json({"status": "success", "data": [
                {"id": 1, "name": "Apple"}, {"id": 2, "name": "Banana"},
                {"id": 3, "name": "Cherry"}]})
            return
        m = re.match(r"^/api/products/(\d+)/reviews$", parts.path)
        if m:
            _seed_reviews()
            pid = int(m.group(1))
            with _REVIEWS_LOCK:
                data = [dict(r) for r in _REVIEWS if int(r.get("product", -1)) == pid]
            self._send_json({"status": "success", "data": data})
            return

        if parts.path in ("/spa", "/spa_safe"):
            # 미니 SPA(해시 라우팅) — DOM 기반 XSS 검증용. 서버는 입력을 안 보고,
            # 클라이언트가 location.hash 의 q 를 DOM 에 반영한다.
            #   /spa       : innerHTML 로 반영 (DOM XSS 취약)
            #   /spa_safe  : textContent 로 반영 (안전)
            # 검색 입력은 Enter 시 location.hash='#/search?q=<값>' 로 라우팅 →
            # 범용 검색 하베스터(SPA 라우트 자율 발견) 검증에도 쓰인다.
            sink = "textContent" if parts.path == "/spa_safe" else "innerHTML"
            render = (
                "el.textContent = 'Search Results - ' + q;"
                if sink == "textContent"
                else "el.innerHTML = '<p>Search Results - ' + q + '</p>';"
            )
            self._send(
                "<html><body><h1>Mini SPA</h1>"
                '<input type="search" id="q" aria-label="Search" '
                'placeholder="Search products">'
                '<div id="results"></div>'
                "<script>"
                "function parseQ(){var h=location.hash||'';var i=h.indexOf('?');"
                "if(i<0)return '';"
                "return (new URLSearchParams(h.slice(i+1))).get('q')||'';}"
                "function render(){var q=parseQ();var el=document.getElementById('results');"
                "if(!q){el.textContent='';return;}" + render + "}"
                "window.addEventListener('hashchange',render);"
                "var box=document.getElementById('q');"
                "box.addEventListener('keydown',function(e){"
                "if(e.key==='Enter'){var v=encodeURIComponent(box.value);"
                # 클라이언트 라우트(DOM XSS) + 백엔드 JSON 검색 XHR 둘 다 — 실제 SPA 검색
                # (Juice Shop /rest/products/search 류)과 동일. 검색 하베스터의 '백엔드 마커 상관'
                # 검증용(백엔드는 JSON API — SPA 쉘 HTML 이 아니라 is_api 필터를 통과).
                "location.hash='/search?q='+v;fetch('/api/products/search?q='+v);}});"
                "render();"
                "</script></body></html>"
            )
            return

        if parts.path == "/guestbook":
            # 방명록 쓰기 폼 — 제출 시 fetch 로 POST /api/comment {text} 발생(능동 크롤 유발).
            # 로드만으로는 쓰기가 안 나가므로 FormExerciser 가 제출해야 json_body 가 노출됨 →
            # 저장형 XSS 자동짝(쓰기 필드 × 조회 뷰 /comments)의 쓰기 지점 자율 발견 경로.
            self._send(
                "<html><body><h1>Guestbook</h1>"
                '<form id="gb">'
                '<input type="text" name="message" placeholder="message">'
                '<button type="submit" id="post">Post</button>'
                "</form>"
                "<script>"
                "document.getElementById('gb').addEventListener('submit',"
                "function(e){e.preventDefault();"
                "fetch('/api/comment',{method:'POST',"
                "headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify({text:document.getElementsByName('message')[0].value})});});"
                "</script>"
                '<p><a href="/comments">view comments</a></p>'
                "</body></html>"
            )
            return

        if parts.path in ("/comments", "/comments_safe"):
            # 저장형 XSS 읽기 단계: 보관된 댓글을 페이지에 출력
            with _COMMENTS_LOCK:
                items = list(_COMMENTS)
            if parts.path == "/comments_safe":
                body = "".join(f"<li>{html.escape(c)}</li>" for c in items)  # 안전
            else:
                body = "".join(f"<li>{c}</li>" for c in items)  # 취약: escape 없음
            self._send(f"<html><body><h1>Comments</h1><ul>{body}</ul></body></html>")
            return

        if parts.path in ("/lastip", "/lastip_safe"):
            # 헤더 기반 저장형 XSS 읽기: 보관된 X-Client-IP 를 페이지에 출력
            with _COMMENTS_LOCK:
                items = list(_HEADER_STORE)
            if parts.path == "/lastip_safe":
                body = "".join(f"<li>{html.escape(c)}</li>" for c in items)  # 안전
            else:
                body = "".join(f"<li>{c}</li>" for c in items)  # 취약: escape 없음
            self._send(f"<html><body><h1>Last IP</h1><ul>{body}</ul></body></html>")
            return

        if parts.path == "/blind":
            # 블라인드 SQLi: 데이터 반영 없이 YES/NO 만, 오류 숨김 (불리언 추출 검증용)
            pid = parse_qs(parts.query).get("id", ["1"])[0]
            conn = _fresh_db()
            try:
                found = conn.execute(
                    f"SELECT 1 FROM products WHERE id={pid} LIMIT 1").fetchone()
                self._send("<html><body>" + ("YES" if found else "NO") + "</body></html>")
            except Exception:  # noqa: BLE001 - 블라인드: 오류 숨김 → NO
                self._send("<html><body>NO</body></html>")
            finally:
                conn.close()
            return

        if parts.path in ("/ua_sqli", "/cookie_sqli"):
            # 헤더/쿠키 값을 SQL 에 그대로 결합 (헤더/쿠키 주입 취약)
            if parts.path == "/ua_sqli":
                val = self.headers.get("User-Agent", "")
            else:
                val = _cookie_value(self.headers.get("Cookie"), "track")
            conn = _fresh_db()
            try:
                cur = conn.execute(f"SELECT id, name FROM products WHERE name = '{val}'")
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no result)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception as exc:  # noqa: BLE001 - 오류 노출
                self._send(f"<html><body><p>SQL error: {exc}</p></body></html>",
                           status=500)
            finally:
                conn.close()
            return

        if parts.path == "/reflect":
            # 취약: 사용자 입력을 그대로 출력
            self._send(
                f"<html><body><h1>Search</h1>"
                f"<p>You searched for: {q}</p></body></html>"
            )
        elif parts.path == "/safe":
            # 안전: 이스케이프 처리
            self._send(
                f"<html><body><h1>Search</h1>"
                f"<p>You searched for: {html.escape(q)}</p></body></html>"
            )
        elif parts.path in ("/product", "/product_safe", "/product_blind"):
            pid = parse_qs(parts.query).get("id", ["1"])[0]
            conn = _fresh_db()
            try:
                if parts.path == "/product_safe":
                    # 안전: 파라미터 바인딩
                    cur = conn.execute(
                        "SELECT id, name FROM products WHERE id = ?", (pid,)
                    )
                else:
                    # 취약(/product, /product_blind): 입력을 SQL 에 그대로 결합
                    cur = conn.execute(
                        f"SELECT id, name FROM products WHERE id = {pid}"
                    )
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no product)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception as exc:  # noqa: BLE001 - 취약 서버: DB 오류 처리
                if parts.path == "/product_blind":
                    # 블라인드: 오류를 숨기고 일반 페이지 반환 (오류 기반은 안 됨,
                    # 불리언/시간 기반으로만 탐지 가능)
                    self._send("<html><body><ul>(no product)</ul></body></html>")
                else:
                    # 오류 기반 SQLi 신호: DB 오류 메시지를 응답에 그대로 노출
                    self._send(
                        f"<html><body><p>SQL error: {exc}</p></body></html>",
                        status=500,
                    )
            finally:
                conn.close()

        elif parts.path == "/paren":
            # 취약(SQLi) — but id 를 '괄호로 감싼' 비표준 숫자 컨텍스트: WHERE id = ({pid}).
            # 탐지(에러기반)는 되지만, 결정론 PoC 빌더의 고정 스타일(따옴표/순수숫자)은 괄호를
            # 못 깨 UNION 재구성 실패 → LLM 이 '0) UNION SELECT ...-- ' 컨텍스트를 제안해야
            # 완성형이 된다. (검증형 LLM PoC 생성의 효과 측정용 픽스처)
            pid = parse_qs(parts.query).get("id", ["1"])[0]
            conn = _fresh_db()
            try:
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE id = ({pid})"
                )
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no product)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception as exc:  # noqa: BLE001 - 오류 기반 신호 노출
                self._send(f"<html><body><p>SQL error: {exc}</p></body></html>",
                           status=500)
            finally:
                conn.close()
        elif parts.path == "/search_paren":
            # 괄호로 감싼 LIKE 컨텍스트 (Juice Shop 검색 유사): 탈출에 ')) 필요
            q = parse_qs(parts.query).get("q", [""])[0]
            conn = _fresh_db()
            try:
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE ((name LIKE '%{q}%'))"
                )
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no result)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception as exc:  # noqa: BLE001 - 오류 노출(ORDER BY 탐지 가능)
                self._send(f"<html><body><p>SQL error: {exc}</p></body></html>",
                           status=500)
            finally:
                conn.close()
        elif parts.path == "/api/products/search":
            # JSON 검색 API (Juice Shop /rest/products/search 류) — 반영형, SQLi 취약(LIKE 결합).
            # SPA 검색창이 때리는 '진짜 백엔드'. 응답이 JSON 이라 is_api 필터를 통과한다.
            q = parse_qs(parts.query).get("q", [""])[0]
            conn = _fresh_db()
            try:
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
                )
                self._send_json({"status": "success",
                                 "data": [{"id": r[0], "name": r[1]} for r in cur.fetchall()]})
            except Exception as exc:  # noqa: BLE001 - 취약 서버: DB 오류 노출
                self._send_json({"error": f"SQL error: {exc}"}, status=500)
            finally:
                conn.close()
            return

        elif parts.path in ("/search", "/filter", "/wafop"):
            q = parse_qs(parts.query).get("q", [""])[0]
            # 순진한 필터: 공백이 들어오면 차단 (표현을 바꾸면 우회됨을 보여주기 위함)
            if parts.path == "/filter" and " " in q:
                self._send("<html><body><ul>(blocked by filter)</ul></body></html>")
                return
            # '=' 차단 필터: 1=1 류를 막음 → 부등호/LIKE/BETWEEN 등으로 우회해야 함
            if parts.path == "/wafop" and "=" in q:
                self._send("<html><body><ul>(blocked: equals)</ul></body></html>")
                return
            conn = _fresh_db()
            try:
                # 취약: LIKE 절에 입력을 그대로 결합 (문자열/LIKE 컨텍스트)
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE name LIKE '%{q}%'"
                )
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no result)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception as exc:  # noqa: BLE001
                # /filter, /wafop 은 블라인드(오류 숨김) → 오류 기반 막히고 불리언만 통함
                if parts.path in ("/filter", "/wafop"):
                    self._send("<html><body><ul>(no result)</ul></body></html>")
                else:
                    self._send(
                        f"<html><body><p>SQL error: {exc}</p></body></html>",
                        status=500,
                    )
            finally:
                conn.close()
        elif parts.path == "/wafenc":
            # 이중 디코드 구조: WAF(1차 디코드 후 따옴표 검사) → 앱(2차 디코드 후 사용)
            # parse_qs 가 1차 디코드한 값 = WAF 가 보는 값
            q_once = parse_qs(parts.query).get("q", [""])[0]
            if "'" in q_once or '"' in q_once:
                self._send("<html><body><ul>(blocked by WAF: quote)</ul></body></html>")
                return
            # 앱이 한 번 더 디코드 → 이중 인코딩(%2527)이면 여기서 따옴표가 복원됨
            q = unquote(q_once)
            conn = _fresh_db()
            try:
                # 문자열 동등 비교 컨텍스트 (취약, 블라인드: 오류 숨김)
                cur = conn.execute(
                    f"SELECT id, name FROM products WHERE name = '{q}'"
                )
                rows = cur.fetchall()
                body = "".join(f"<li>{r[0]}: {r[1]}</li>" for r in rows) or "(no result)"
                self._send(f"<html><body><ul>{body}</ul></body></html>")
            except Exception:  # noqa: BLE001 - 블라인드
                self._send("<html><body><ul>(no result)</ul></body></html>")
            finally:
                conn.close()
        elif parts.path == "/form-login":
            # 제출해야만 POST /api/login 이 발생하는 로그인 폼 (능동 크롤 검증용).
            # 로드만으로는 아무 쓰기 요청도 안 나간다 → FormExerciser 가 제출해야 발견됨.
            self._send(
                "<html><body><h1>Login</h1>"
                '<form id="loginForm">'
                '<input type="email" name="email" placeholder="email">'
                '<input type="password" name="password" placeholder="password">'
                '<button type="submit" id="loginButton">Log in</button>'
                "</form>"
                "<script>"
                "document.getElementById('loginForm').addEventListener('submit',"
                "function(e){e.preventDefault();"
                "fetch('/api/login',{method:'POST',"
                "headers:{'Content-Type':'application/json'},"
                "body:JSON.stringify({email:document.getElementsByName('email')[0].value,"
                "password:document.getElementsByName('password')[0].value})});});"
                "</script>"
                "</body></html>"
            )
        elif parts.path == "/classic-login":
            # 네이티브 urlencoded POST 폼 (action/method 명시) — form_body SQLi 경로.
            # 크롤러가 폼을 추출 → build_web_profile 이 form_body 입력 지점 방출 →
            # SQLiDetector 가 POST 본문 username 을 주입해 탐지.
            self._send(
                "<html><body><h1>Classic Login</h1>"
                '<form method="POST" action="/api/form_login">'
                '<input type="text" name="username" placeholder="username">'
                '<input type="password" name="password" placeholder="password">'
                '<button type="submit">Log in</button>'
                "</form></body></html>"
            )
        elif parts.path in ("/account", "/account_safe"):
            token = _token_of(self.headers.get("Cookie"))
            user = _TOKENS.get(token or "")
            if user is None:
                self._send("<html><body>401 인증 필요</body></html>", status=401)
                return
            try:
                acct_id = int(parse_qs(parts.query).get("id", ["0"])[0])
            except ValueError:
                acct_id = 0
            acct = _ACCOUNTS.get(acct_id)
            if acct is None:
                self._send("<html><body>404 계정 없음</body></html>", status=404)
                return
            # 안전 버전: 요청자가 소유한 계정만 허용
            if parts.path == "/account_safe" and acct_id not in user["owns"]:
                self._send("<html><body>403 권한 없음</body></html>", status=403)
                return
            # 취약 버전(/account): 소유권 검사 없이 아무 계정이나 반환 → IDOR
            self._send(
                f"<html><body><ul>"
                f"<li>id: {acct['id']}</li><li>owner: {acct['owner']}</li>"
                f"<li>email: {acct['email']}</li><li>balance: {acct['balance']}</li>"
                f"</ul></body></html>"
            )
        else:
            # 정찰(PageExplorer)이 q 파라미터를 발견하도록 실제 앵커 링크로 노출
            self._send(
                "<html><body><h1>Vuln Test Server</h1><ul>"
                '<li><a href="/reflect?q=test">reflect (XSS 취약)</a></li>'
                '<li><a href="/safe?q=test">safe (안전)</a></li>'
                '<li><a href="/product?id=1">product (SQLi 숫자 컨텍스트)</a></li>'
                '<li><a href="/product_safe?id=1">product_safe (안전)</a></li>'
                '<li><a href="/search?q=Apple">search (SQLi LIKE 컨텍스트)</a></li>'
                '<li><a href="/filter?q=Apple">filter (공백 차단 — 표현변형 우회)</a></li>'
                '<li><a href="/wafenc?q=Apple">wafenc (따옴표 WAF — 이중 인코딩 우회)</a></li>'
                '<li><a href="/wafop?q=Apple">wafop (= 차단 — 부등호/LIKE 조건 우회)</a></li>'
                '<li><a href="/account?id=1">account (IDOR 취약)</a></li>'
                '<li><a href="/account_safe?id=1">account_safe (안전)</a></li>'
                '<li><a href="/spa">spa (DOM XSS — 해시 라우트 검색)</a></li>'
                '<li><a href="/spa_safe">spa_safe (안전 — textContent)</a></li>'
                '<li><a href="/form-login">form-login (로그인 폼 → 제출 시 POST /api/login)'
                '</a> — 능동 크롤(--exercise-forms)로만 발견되는 JSON 본문 SQLi</li>'
                '<li><a href="/classic-login">classic-login (네이티브 urlencoded POST 폼 '
                '→ form_body SQLi)</a></li>'
                '<li><a href="/api/products">api/products (리뷰 객체참조 IDOR — Forged '
                'Review 류, /app.js 가 서브컬렉션 노출)</a></li>'
                '<li><a href="/guestbook">guestbook (방명록 폼 → 제출 시 POST /api/comment)'
                '</a> — 능동 크롤이 쓰기 노출 → 저장형 XSS 자동짝</li>'
                '<li><a href="/comments">comments (저장형 XSS 조회 뷰 — escape 없음)</a></li>'
                "</ul>"
                # 리뷰 API 를 참조하는 미니 번들 로드 → js_analyzer 가 서브컬렉션 정적 추출
                '<script src="/app.js"></script>'
                "</body></html>"
            )

    def log_message(self, *args) -> None:  # 조용히
        pass


class QuietServer(ThreadingHTTPServer):
    """브라우저가 연결을 끊을 때 나는 ConnectionResetError 트레이스백을 억제."""

    daemon_threads = True

    def handle_error(self, request, client_address) -> None:  # noqa: D401
        import sys

        exc = sys.exc_info()[1]
        if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
            return  # 정상적인 클라이언트 연결 종료 — 무시
        super().handle_error(request, client_address)


def main() -> None:
    parser = argparse.ArgumentParser(description="로컬 취약 테스트 서버")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    server = QuietServer(("127.0.0.1", args.port), Handler)
    print(f"http://127.0.0.1:{args.port} 에서 실행 중 (Ctrl+C 로 종료)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
