"""8주차 예제: 탐지 결과 통합 및 PoC 우선순위화.

세 탐지기(XSS/SQLi/IDOR)의 Finding 을 한데 모아 중복을 정리하고,
영향도 × 신뢰도로 PoC 대상 후보를 우선순위화한다.

자체 포함: 로컬 취약 서버를 띄워 오프라인·결정적으로 검증한다.
  - 정찰 → 오케스트레이터(XSS+SQLi 자동 스캔)
  - IDORDetector(A→B 계정 접근) 별도 실행
  - 모든 Finding 통합 → triage → 우선순위 리포트

실행:
    python examples/triage_demo.py
    python examples/triage_demo.py --headless
"""

from __future__ import annotations

import argparse
import json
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


def main() -> None:
    parser = argparse.ArgumentParser(description="탐지 결과 통합/우선순위화 데모")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--port", type=int, default=8790)
    args = parser.parse_args()

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}")

    findings = []
    try:
        # 1) 정찰 + 오케스트레이터 (XSS + SQLi 자동 스캔)
        print("\n[1] 정찰 + XSS/SQLi 자동 스캔")
        profile = ReconRunner(
            headless=args.headless, max_depth=1, max_pages=15, verbose=False
        ).run(base)
        orch = ScanOrchestrator(
            detectors={"xss": XSSDetector(), "sqli": SQLiDetector()},
            budget=Budget(time_limit_s=120), verbose=False,
        )
        with BrowserSession(headless=args.headless) as session:
            report = orch.run(session, profile, base)
        findings.extend(report.findings)
        print(f"    XSS/SQLi Finding {len(report.findings)}건")

        # 2) IDOR (A 세션으로 B 계정 접근)
        print("[2] IDOR 검사 (A→B 계정)")
        idor = IDORDetector()
        idor_target = IDORTarget(
            url_template=f"{base}/account?id={{id}}",
            owner_id="1", victim_id="2",
            attacker_cookies={"token": "tokenA"},
            victim_cookies={"token": "tokenB"},
        )
        idor_findings = idor.run(None, idor_target)
        findings.extend(idor_findings)
        print(f"    IDOR Finding {len(idor_findings)}건")
    finally:
        server.shutdown()

    # 3) 통합 + 우선순위화
    print("\n[3] 통합 + PoC 우선순위화")
    rep = triage(findings)
    s = rep.summary()
    print(f"    통합 후보 {s['total']}건 | 심각도 {s['by_severity']} | 유형 {s['by_type']}")
    print("\n=== PoC 우선순위 (높은 순) ===")
    for i, c in enumerate(rep.candidates, 1):
        loc = c.finding.location
        print(f"  {i}. [{c.severity.upper()}] p={c.priority} "
              f"{c.finding.vuln_type}/{c.finding.signal} "
              f"{loc.get('method')} {loc.get('url')} param={loc.get('param')}")
        print(f"     └ {c.rationale}")

    out = Path("reports/triage_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep.to_dict(), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"\n리포트 저장: {out}")


if __name__ == "__main__":
    main()
