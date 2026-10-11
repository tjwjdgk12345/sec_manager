"""9-10주차 예제: 전체 파이프라인 — 탐지 → 통합/우선순위화 → 검증 → 보고서.

자체 포함: 로컬 취약 서버를 띄워 오프라인·결정적으로 동작.
  1) 정찰 + 오케스트레이터(XSS/SQLi 자동 스캔)
  2) IDOR 검사(A→B)
  3) triage 로 통합·우선순위화
  4) Verifier 로 각 후보 재현 검증 (verified 확정)
  5) ReportGenerator 로 Markdown 보고서 생성 → reports/report.md

실행:
    python examples/verify_report_demo.py --headless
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
from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.core.triage import triage  # noqa: E402
from src.detectors.idor import IDORDetector, IDORTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402
from src.verify.report import ReportGenerator  # noqa: E402
from src.verify.verifier import Verifier  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="검증 + 보고서 생성 데모")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--port", type=int, default=8784)
    parser.add_argument("--out", default="reports/report.md")
    args = parser.parse_args()

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}")

    idor_target = IDORTarget(
        url_template=f"{base}/account?id={{id}}",
        owner_id="1", victim_id="2",
        attacker_cookies={"token": "tokenA"}, victim_cookies={"token": "tokenB"},
    )

    findings = []
    try:
        print("[1] 정찰 + XSS/SQLi 자동 스캔")
        profile = ReconRunner(headless=args.headless, max_depth=1, max_pages=15,
                              verbose=False).run(base)
        orch = ScanOrchestrator(
            detectors={"xss": XSSDetector(), "sqli": SQLiDetector()},
            budget=Budget(time_limit_s=120), verbose=False)
        with BrowserSession(headless=args.headless) as session:
            report = orch.run(session, profile, base)
            findings.extend(report.findings)
            print(f"    XSS/SQLi {len(report.findings)}건")

            print("[2] IDOR 검사")
            idor_findings = IDORDetector().run(None, idor_target)
            findings.extend(idor_findings)
            print(f"    IDOR {len(idor_findings)}건")

            print("[3] 통합/우선순위화")
            rep = triage(findings)
            print(f"    후보 {len(rep.candidates)}건")

            print("[4] 검증(재현)")
            verifier = Verifier(repeats=2)
            for c in rep.candidates:
                verifier.verify(c.finding, session=session, idor_target=idor_target)
                print(f"    - {c.finding.vuln_type}/{c.finding.signal}: "
                      f"{'✅' if c.finding.verified else '⚠️'} {c.finding.verify_note}")
    finally:
        server.shutdown()

    print("[5] 보고서 생성")
    # IDOR PoC 에 공격자 세션 헤더를 넣기 위한 매핑
    headers_by_url = {
        c.finding.location.get("url", ""): {"Cookie": "token=tokenA"}
        for c in rep.candidates if c.finding.vuln_type == "idor"
    }
    md = ReportGenerator().generate(rep.candidates, target=base,
                                    extra_headers_by_url=headers_by_url)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(f"    보고서 저장: {out}  ({len(md)} bytes)")


if __name__ == "__main__":
    main()
