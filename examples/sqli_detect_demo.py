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
    # url 에 기준값(seed)이 포함돼 있으면 detector 가 그 값을 기준 요청에 사용한다.
    findings = det.run(None, InjectionTarget(url=url, param=param, kind="query"))
    if findings:
        f = findings[0]
        print(f"  ▶ {f.summary_line()}")
        print(f"    신호: {list(f.evidence.detail['signals'].keys())}")
        b = f.evidence.detail["signals"].get("boolean-based")
        if b:
            print(f"    불리언: 컨텍스트={b['context']} 표현={b['obfuscation']}")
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
        # (경로, 파라미터, 기준값 seed, 설명)
        cases = [
            ("/product", "id", "1", "숫자 컨텍스트(오류 노출)"),
            ("/product_blind", "id", "1", "숫자 컨텍스트(블라인드)"),
            ("/search", "q", "Apple", "문자열/LIKE 컨텍스트"),
            ("/filter", "q", "Apple", "공백 차단 필터 → 표현변형(/**/)으로 우회"),
            ("/wafenc", "q", "Apple", "따옴표 WAF → 이중 URL 인코딩(문자 인코딩)으로 우회"),
            ("/product_safe", "id", "1", "안전(파라미터 바인딩)"),
        ]
        for path, param, seed, label in cases:
            print(f"[{label}] {base}{path}?{param}={seed}")
            scan(det, f"{base}{path}?{param}={seed}", param)
            print()
    finally:
        server.shutdown()

    print("요약: 컨텍스트(숫자/문자열/LIKE)별 탐지 + 필터 우회(공백→/**/, 따옴표→이중인코딩), 안전은 미탐지.")


if __name__ == "__main__":
    main()
