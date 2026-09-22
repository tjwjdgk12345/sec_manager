"""7주차 예제: IDOR 탐지기 실동작 데모.

자체 포함: 로컬 서버를 띄우고, 공격자 A(계정1 소유) 세션으로 피해자 B(계정2) 객체에
접근을 시도한다.
  /account      → 소유권 검사 없음 (IDOR 취약: A가 B의 계정을 읽음)
  /account_safe → 소유권 검사 있음 (안전: 403 → 오탐 없어야 함)

실행:
    python examples/idor_detect_demo.py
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
from src.detectors.idor import IDORDetector, IDORTarget  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="IDOR 탐지 데모")
    parser.add_argument("--port", type=int, default=8793)
    args = parser.parse_args()

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}\n")

    det = IDORDetector()
    # A = 계정1 소유(tokenA), B = 계정2 소유(tokenB). A가 계정2 접근을 시도.
    try:
        for path, label in [("/account", "취약(소유권 검사 없음)"),
                            ("/account_safe", "안전(소유권 검사)")]:
            target = IDORTarget(
                url_template=f"{base}{path}?id={{id}}",
                owner_id="1", victim_id="2",
                attacker_cookies={"token": "tokenA"},
                victim_cookies={"token": "tokenB"},
            )
            print(f"[{label}] {base}{path}")
            findings = det.run(None, target)
            if findings:
                f = findings[0]
                print(f"  ▶ {f.summary_line()}")
                print(f"    근거: {f.evidence.request}")
                print(f"    상세: {f.evidence.detail}")
            else:
                print("  ▷ IDOR 신호 없음 (안전 판정 / 오탐 아님)")
            print()
    finally:
        server.shutdown()

    print("요약: 취약 엔드포인트는 A가 B 계정 접근 성공(IDOR), 안전은 403으로 차단.")


if __name__ == "__main__":
    main()
