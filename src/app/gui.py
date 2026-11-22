"""데스크톱 앱 진입점 — 로컬 제어판 서버를 백그라운드로 띄우고 네이티브 창으로 감싼다.

  python -m src.app.gui            # pywebview 네이티브 창
  python -m src.app.gui --browser  # 창 대신 기본 브라우저 탭으로(폴백/디버그)

pywebview 가 없거나 창 생성에 실패하면 기본 브라우저로 자동 폴백한다(기능 동일).
Windows 에서는 Edge WebView2 런타임을 사용한다(Win11 기본 내장).
"""

from __future__ import annotations

import socket
import sys
import threading
import webbrowser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.app.server import make_server  # noqa: E402

TITLE = "웹취약점 스캐너 — XSS · SQLi · IDOR"


def _free_port(preferred: int = 8780) -> int:
    """선호 포트가 비었으면 그대로, 아니면 OS 가 주는 빈 포트."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main() -> None:
    use_browser = "--browser" in sys.argv
    port = _free_port(8780)
    srv = make_server(port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    print(f"제어판 서버: {url}", flush=True)

    if not use_browser:
        try:
            import webview  # type: ignore
            print("네이티브 창을 엽니다… (안 보이면 작업표시줄 확인)", flush=True)
            webview.create_window(TITLE, url, width=1180, height=820,
                                  min_size=(820, 600))
            webview.start()          # 창 닫힐 때까지 블록
            return
        except Exception as exc:  # noqa: BLE001 - pywebview 미설치/런타임 실패 → 폴백
            print(f"[pywebview 사용 불가 → 기본 브라우저로 폴백] {exc}", flush=True)

    opened = webbrowser.open(url)
    print(f"기본 브라우저에서 제어판을 엽니다: {url}", flush=True)
    if not opened:
        print(f"브라우저가 자동으로 안 열리면 위 주소를 직접 입력하세요.", flush=True)
    print("이 창을 닫으면 서버가 종료됩니다. (종료: Ctrl+C)", flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\n종료합니다.", flush=True)


if __name__ == "__main__":
    main()
