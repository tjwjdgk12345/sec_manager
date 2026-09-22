"""로컬 테스트용 취약/안전 웹 서버 (탐지기 검증 전용).

외부 사이트에 의존하지 않고 결정적으로 탐지기를 검증하기 위한 최소 서버.
표준 라이브러리만 사용한다. **학습/검증 목적의 로컬 전용 서버**다.

엔드포인트:
  GET /reflect?q=...  → q 를 이스케이프 없이 그대로 HTML 에 삽입 (반사형 XSS 취약)
  GET /safe?q=...     → q 를 HTML 이스케이프해서 삽입 (안전 — 오탐 없어야 함)
  GET /               → 안내

실행:
    python examples/vuln_test_server.py --port 8000
"""

from __future__ import annotations

import argparse
import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit


class Handler(BaseHTTPRequestHandler):
    def _send(self, body: str, status: int = 200) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
        parts = urlsplit(self.path)
        q = parse_qs(parts.query).get("q", [""])[0]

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
        else:
            # 정찰(PageExplorer)이 q 파라미터를 발견하도록 실제 앵커 링크로 노출
            self._send(
                "<html><body><h1>Vuln Test Server</h1><ul>"
                '<li><a href="/reflect?q=test">reflect (XSS 취약)</a></li>'
                '<li><a href="/safe?q=test">safe (안전)</a></li>'
                "</ul></body></html>"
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
