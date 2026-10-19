"""검색 기반 재시도 데모 (OT 9-10주: 실패 시 검색/수정 후 재실행).

재현에 실패한 SQLi 후보를, RemediationAdvisor 가 제안한 대체 페이로드로 재시도해
복구하는 흐름을 보여준다. Gemini 키가 있으면 Google Search 그라운딩으로 페이로드를
제안하고(+출처), 없으면 결정론적 휴리스틱 페이로드로 폴백한다.

실행:  python examples/remediation_demo.py
(Gemini 사용 시: 환경변수 GEMINI_API_KEY 또는 .gemini_key 파일)
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.core.finding import VULN_SQLI, Evidence, Finding  # noqa: E402
from src.llm.gemini import GeminiClient  # noqa: E402
from src.verify.remediation import RemediationAdvisor, verify_with_retry  # noqa: E402


class _FailVerifier:
    """데모용: 1차 재현을 실패로 만들어 재시도 경로를 보여준다."""
    def verify(self, finding, session=None, idor_target=None):
        finding.verified = False
        finding.verify_note = "1차 재현 실패(데모)"
        return finding


def main() -> None:
    port = 8793
    server = QuietServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    print(f"로컬 테스트 서버 기동: {base}")

    mode = "Gemini 검색 그라운딩" if GeminiClient().is_available() else "휴리스틱 폴백(키 없음)"
    print(f"재시도 제안 출처: {mode}\n")

    finding = Finding(
        vuln_type=VULN_SQLI,
        location={"url": f"{base}/product", "method": "GET", "param": "id", "kind": "query"},
        signal="error-based", confidence=0.9,
        evidence=Evidence(request="GET /product [id]", detail={"note": "1차 payload 실패 가정"}),
    )

    try:
        print("[1] 1차 재현 검증 → (데모상 실패)")
        print("[2] 실패 → RemediationAdvisor 가 대체 페이로드 제안 → 재시도")
        out = verify_with_retry(finding, session=None, verifier=_FailVerifier(),
                                advisor=RemediationAdvisor())
    finally:
        server.shutdown()

    print(f"\n결과: verified={out.verified}")
    print(f"  메모: {out.verify_note}")
    rem = out.evidence.detail.get("remediation")
    if rem:
        print(f"  재시도 출처: {rem['via']}")
        print(f"  성공 payload: {rem['payload']!r}")
        if rem.get("sources"):
            print(f"  검색 출처: {rem['sources'][:3]}")

    print("\n요약: 1차 재현 실패 → 검색/휴리스틱으로 대체 페이로드 확보 → 재시도로 재현 성사.")


if __name__ == "__main__":
    main()
