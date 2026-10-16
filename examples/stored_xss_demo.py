"""저장형(Stored) XSS 데모: 댓글로 저장한 페이로드가 조회 페이지에서 실행되는지 확인.

쓰기(POST /api/comment)로 페이로드를 저장한 뒤, 조회 페이지(/comments)를 브라우저로
로드해 실행 여부를 본다. 안전 버전(/comments_safe)은 escape 되어 실행되지 않는다.

실행:  python examples/stored_xss_demo.py [--headless]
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
from src.detectors.stored_xss import StoredXSSDetector, StoredXSSTarget  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="저장형 XSS 데모")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--port", type=int, default=8794)
    args = ap.parse_args()

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}")

    det = StoredXSSDetector()
    try:
        with BrowserSession(headless=args.headless) as session:
            for label, view in [("취약(escape 없음)", "/comments"),
                                ("안전(escape)", "/comments_safe")]:
                target = StoredXSSTarget(
                    write_url=f"{base}/api/comment", write_param="text",
                    view_url=f"{base}{view}", write_kind="json_body",
                )
                findings = det.run(session, target)
                print(f"\n[{label}] 쓰기 {base}/api/comment → 읽기 {base}{view}")
                if not findings:
                    print("  ▷ 저장형 XSS 신호 없음 (안전/오탐 아님)")
                for f in findings:
                    print(f"  ▶ {f.summary_line()}")
                    print(f"    상세: 실행={f.evidence.detail.get('script_executed')} "
                          f"파싱수={f.evidence.detail.get('dom_parsed_count')}")
    finally:
        server.shutdown()

    print("\n요약: 쓰기 지점에 저장된 스크립트가 별도 조회 페이지에서 실행되면 저장형 XSS.")


if __name__ == "__main__":
    main()
