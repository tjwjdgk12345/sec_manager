"""6주차 예제: SQL Injection 탐지기 실동작 데모.

자체 포함: 로컬 취약 서버를 띄우고 SQLiDetector 를 세 엔드포인트에 돌린다.
  /product       → 오류 노출형 (error-based + boolean-based)
  /product_blind → 오류 숨김형 (boolean-based 만)
  /product_safe  → 파라미터 바인딩 (안전 — 오탐 없어야 함)

실행:
    python examples/sqli_detect_demo.py
    python examples/sqli_detect_demo.py --url "http://target/item" --param id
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
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402


def scan(det: SQLiDetector, url: str, param: str) -> None:
    findings = det.run(None, InjectionTarget(url=url, param=param, kind="query"))
    if findings:
        f = findings[0]
        print(f"  ▶ {f.summary_line()}")
        print(f"    신호: {list(f.evidence.detail['signals'].keys())}")
        print(f"    근거: {f.evidence.response_excerpt}")
    else:
        print("  ▷ SQLi 신호 없음 (안전 판정 / 오탐 아님)")


def main() -> None:
    parser = argparse.ArgumentParser(description="SQLi 탐지 데모")
    parser.add_argument("--url", help="대상 URL (미지정 시 로컬 서버)")
    parser.add_argument("--param", default="id", help="검사할 파라미터")
    parser.add_argument("--port", type=int, default=8794)
    args = parser.parse_args()

    det = SQLiDetector()

    if args.url:
        print(f"대상: {args.url} (param={args.param})\n")
        scan(det, args.url, args.param)
        return

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}\n")
    try:
        for path, label in [
            ("/product", "오류 노출형"),
            ("/product_blind", "오류 숨김형(블라인드)"),
            ("/product_safe", "안전(파라미터 바인딩)"),
        ]:
            print(f"[{label}] {base}{path}?{args.param}=...")
            scan(det, f"{base}{path}", args.param)
            print()
    finally:
        server.shutdown()

    print("요약: 취약(오류/블라인드)은 탐지, 안전은 미탐지(오탐 없음).")


if __name__ == "__main__":
    main()
