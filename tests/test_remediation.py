"""검색 기반 재시도(remediation) 테스트 — 브라우저/API 키 불필요.

재현에 실패한 SQLi finding 을, advisor 가 제안한 대체 페이로드로 재시도해
복구되는지 확인한다(휴리스틱 폴백 경로). Gemini 키가 있으면 검색 그라운딩이
우선되지만, 이 테스트는 키 없이도 결정론적으로 통과한다.

단독 실행:  python tests/test_remediation.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.core.finding import VULN_SQLI, Evidence, Finding  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.verify.remediation import (  # noqa: E402
    RemediationAdvisor, verify_with_retry,
)

PORT = 8790
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ensure_server():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()


def _sqli_finding() -> Finding:
    return Finding(
        vuln_type=VULN_SQLI,
        location={"url": f"{_BASE}/product", "method": "GET", "param": "id",
                  "kind": "query"},
        signal="error-based", confidence=0.9,
        evidence=Evidence(request="GET /product [id]", detail={"signals": {}}),
    )


class _FailVerifier:
    """일반 재현을 무조건 실패로 만드는 가짜 Verifier(재시도 경로 격리용)."""
    def verify(self, finding, session=None, idor_target=None):
        finding.verified = False
        finding.verify_note = "강제 실패(테스트)"
        return finding


class _PassVerifier:
    def verify(self, finding, session=None, idor_target=None):
        finding.verified = True
        return finding


def test_try_payload_detects_error():
    _ensure_server()
    t = InjectionTarget(url=f"{_BASE}/product", param="id", method="GET", kind="query")
    hit = SQLiDetector().try_payload(None, t, "1'")
    assert hit and hit["signal"] == "error-based"


def test_advisor_heuristic_without_key():
    adv = RemediationAdvisor()
    sugg = adv.suggest(_sqli_finding(), "실패")
    # 키 유무와 무관하게 제안 페이로드는 비어있지 않아야 함
    assert sugg.payloads and sugg.via in ("heuristic", "gemini-search")


def test_retry_recovers_forced_failure():
    _ensure_server()
    finding = _sqli_finding()
    out = verify_with_retry(finding, session=None, verifier=_FailVerifier(),
                            advisor=RemediationAdvisor())
    assert out.verified, "재시도로 복구되지 않음"
    assert "재시도 성공" in out.verify_note
    assert "remediation" in out.evidence.detail


def test_retry_skipped_when_first_verify_passes():
    _ensure_server()
    finding = _sqli_finding()
    out = verify_with_retry(finding, session=None, verifier=_PassVerifier(),
                            advisor=RemediationAdvisor())
    assert out.verified and "remediation" not in out.evidence.detail


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn()
            print(f"  [PASS] {fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
