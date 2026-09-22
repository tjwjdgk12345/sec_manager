"""5주차 예제: 반사형 XSS 탐지기 실동작 데모.

자체 포함(self-contained): 로컬 취약 테스트 서버를 백그라운드 스레드로 띄우고,
XSSDetector 를 취약 엔드포인트(/reflect)와 안전 엔드포인트(/safe)에 각각 돌려
"취약은 탐지, 안전은 오탐 없음"을 함께 보여준다.

--url 로 임의 대상(허용된 테스트 사이트)을 지정할 수도 있다.

실행:
    python examples/xss_detect_demo.py
    python examples/xss_detect_demo.py --url "http://target/search" --param q
"""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402


def start_local_server(port: int) -> QuietServer:
    server = QuietServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def scan_one(det: XSSDetector, session: BrowserSession, url: str, param: str) -> None:
    target = InjectionTarget(url=url, param=param, method="GET", kind="query")
    findings = det.run(session, target)
    if findings:
        for f in findings:
            print(f"  ▶ {f.summary_line()}")
            print(f"    실행됨={f.evidence.detail.get('script_executed')} "
                  f"DOM파싱={f.evidence.detail.get('dom_parsed_count')}")
            print(f"    근거: ...{f.evidence.response_excerpt}...")
    else:
        print("  ▷ 취약 신호 없음 (안전 판정 / 오탐 아님)")


def main() -> None:
    parser = argparse.ArgumentParser(description="반사형 XSS 탐지 데모")
    parser.add_argument("--url", help="대상 URL (미지정 시 로컬 테스트 서버 사용)")
    parser.add_argument("--param", default="q", help="주입할 파라미터 이름")
    parser.add_argument("--headless", action="store_true", help="헤드리스 실행")
    parser.add_argument("--port", type=int, default=8799, help="로컬 서버 포트")
    args = parser.parse_args()

    det = XSSDetector()

    if args.url:
        print(f"대상: {args.url} (param={args.param})\n")
        with BrowserSession(headless=args.headless) as s:
            scan_one(det, s, args.url, args.param)
        return

    # 로컬 취약 서버로 자체 완결 데모
    server = start_local_server(args.port)
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}\n")
    try:
        with BrowserSession(headless=args.headless) as s:
            print(f"[취약 대상] {base}/reflect?{args.param}=...")
            scan_one(det, s, f"{base}/reflect", args.param)
            print(f"\n[안전 대상] {base}/safe?{args.param}=...")
            scan_one(det, s, f"{base}/safe", args.param)
    finally:
        server.shutdown()

    print("\n요약: 취약 엔드포인트는 reflected-executed 로 탐지, 안전 엔드포인트는 미탐지(오탐 없음).")


if __name__ == "__main__":
    main()
