"""전체 파이프라인 통합 테스트 (11-12주차).

로컬 취약 서버에 대해 정찰 → 탐지(XSS/SQLi/IDOR) → 통합/우선순위화 →
검증(재현) → 보고서까지 한 번에 돌리고, 기대 결과를 자동 검사한다.

검사 항목:
  - 취약 엔드포인트는 모두 탐지된다 (참 양성)
  - 안전 엔드포인트는 탐지되지 않는다 (오탐 없음)
  - 탐지된 후보는 모두 재현 검증(verified)된다
  - 보고서가 비어있지 않게 생성된다

의존성 없이 단독 실행 가능:  python tests/test_pipeline.py
pytest 가 있으면:            pytest tests/test_pipeline.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.core.triage import triage  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.idor import IDORDetector, IDORTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402
from src.verify.report import ReportGenerator  # noqa: E402
from src.verify.verifier import Verifier  # noqa: E402

PORT = 8771

# 기대값: 취약 경로(탐지돼야) / 안전 경로(탐지되면 안 됨)
EXPECT_VULN = {"/reflect", "/product", "/search", "/filter", "/wafenc", "/wafop",
               "/account", "/api/login"}
EXPECT_SAFE = {"/safe", "/product_safe", "/account_safe", "/api/login_safe"}


def run_pipeline() -> dict:
    """파이프라인을 실행하고 결과를 모아 반환."""
    server = QuietServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{PORT}"
    idor_target = IDORTarget(
        url_template=f"{base}/account?id={{id}}", owner_id="1", victim_id="2",
        attacker_cookies={"token": "tokenA"}, victim_cookies={"token": "tokenB"},
    )
    # json_body(POST JSON 본문) SQLi — 취약/안전 각각 수동 타깃으로 결정적 검증
    login_body = {"email": "alice@example.com", "password": "x"}
    login_vuln = InjectionTarget(
        url=f"{base}/api/login", param="email", method="POST",
        kind="json_body", body_template=dict(login_body),
    )
    login_safe = InjectionTarget(
        url=f"{base}/api/login_safe", param="email", method="POST",
        kind="json_body", body_template=dict(login_body),
    )
    findings = []
    try:
        profile = ReconRunner(headless=True, max_depth=1, max_pages=15,
                              verbose=False).run(base)
        orch = ScanOrchestrator(
            detectors={"xss": XSSDetector(), "sqli": SQLiDetector()},
            budget=Budget(time_limit_s=120), verbose=False)
        with BrowserSession(headless=True) as session:
            report = orch.run(session, profile, base)
            findings.extend(report.findings)
            findings.extend(IDORDetector().run(None, idor_target))
            findings.extend(SQLiDetector().run(session, login_vuln))
            findings.extend(SQLiDetector().run(session, login_safe))
            rep = triage(findings)
            verifier = Verifier(repeats=2)
            for c in rep.candidates:
                verifier.verify(c.finding, session=session, idor_target=idor_target)
        md = ReportGenerator().generate(rep.candidates, target=base)
    finally:
        server.shutdown()
    return {"candidates": rep.candidates, "report": md, "base": base}


def _vuln_paths(candidates) -> set[str]:
    return {urlsplit(c.finding.location.get("url", "")).path for c in candidates}


# --- pytest 스타일 테스트 (단독 실행도 지원) -------------------------------

_RESULT = None


def _result() -> dict:
    global _RESULT
    if _RESULT is None:
        _RESULT = run_pipeline()
    return _RESULT


def test_true_positives_detected():
    paths = _vuln_paths(_result()["candidates"])
    missing = EXPECT_VULN - paths
    assert not missing, f"탐지 못한 취약 엔드포인트: {missing}"


def test_no_false_positives():
    paths = _vuln_paths(_result()["candidates"])
    leaked = EXPECT_SAFE & paths
    assert not leaked, f"안전 엔드포인트가 취약으로 오탐: {leaked}"


def test_all_verified():
    cands = _result()["candidates"]
    unverified = [c.finding.location.get("url") for c in cands if not c.finding.verified]
    assert not unverified, f"재현 검증 실패: {unverified}"


def test_report_generated():
    md = _result()["report"]
    assert md and "# " in md and "요약" in md, "보고서 생성 실패"


# --- 단독 실행 러너 --------------------------------------------------------

def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass

    print("=== 전체 파이프라인 통합 테스트 ===")
    tests = [
        ("취약 엔드포인트 전부 탐지", test_true_positives_detected),
        ("안전 엔드포인트 오탐 없음", test_no_false_positives),
        ("후보 전부 재현 검증", test_all_verified),
        ("보고서 생성", test_report_generated),
    ]
    passed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  [PASS] {name}")
            passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {name}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {name}: {e}")

    cands = _result()["candidates"]
    print(f"\n탐지 {len(cands)}건 (검증 {sum(1 for c in cands if c.finding.verified)}건)")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
