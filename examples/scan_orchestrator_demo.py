"""4주차 예제: 정찰 → 탐지기 자동 선택 → 스캔 → 리포트 (오케스트레이션).

정찰(ReconRunner)로 입력 지점을 찾고, ScanOrchestrator 가 각 입력 지점의
vuln_hint 를 근거로 어떤 탐지기를 돌릴지 스스로 판단해 실행한 뒤, 결과를 통합한다.

자체 포함: 로컬 취약/안전 테스트 서버를 띄워 오프라인·결정적으로 검증한다.
(/reflect = XSS 취약, /safe = 안전 → 오케스트레이터가 /reflect 만 취약으로 보고)

실행:
    python examples/scan_orchestrator_demo.py
    python examples/scan_orchestrator_demo.py --headless
    python examples/scan_orchestrator_demo.py --url http://target --headless   # 임의 대상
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
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="스캔 오케스트레이션 데모")
    parser.add_argument("--url", help="대상 URL (미지정 시 로컬 테스트 서버)")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--depth", type=int, default=1)
    parser.add_argument("--max-pages", type=int, default=15)
    parser.add_argument("--spa", action="store_true",
                        help="SPA 해시 라우팅(#/route) 크롤 (Angular 앱: Juice Shop 등)")
    parser.add_argument("--exercise-forms", action="store_true",
                        help="능동 크롤: 로그인/검색 폼을 테스트값으로 제출해 "
                             "숨은 POST/JSON API 를 발견 (인가된 대상에만)")
    parser.add_argument("--llm-crawl", action="store_true",
                        help="능동 크롤에 LLM 조언층 사용(제출 판단을 LLM이 제안, "
                             "파괴적 액션은 결정론 게이트가 거부). --exercise-forms 포함")
    parser.add_argument("--llm-route", action="store_true",
                        help="스캔 우선순위·탐지기 선택을 LLM 라우터가 제안(결정론 검증). "
                             "큰 공격면+예산 제한 시 유리")
    parser.add_argument("--time-limit", type=float, default=120.0)
    parser.add_argument("--delay", type=float, default=0.0,
                        help="젠틀 모드: SQLi 요청 간 간격(초). 연약한/공유 대상"
                             "(Juice Shop 등)을 과부하로 죽이지 않도록 (예: 0.3)")
    parser.add_argument("--port", type=int, default=8797)
    args = parser.parse_args()

    server = None
    if args.url:
        base = args.url
    else:
        server = QuietServer(("127.0.0.1", args.port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{args.port}"
        print(f"로컬 테스트 서버 기동: {base}")

    advisor = None
    if args.llm_crawl:
        from src.recon.form_advisor import LLMFormAdvisor  # noqa: E402
        advisor = LLMFormAdvisor()
        print("능동 크롤 LLM 조언층 활성화 (파괴적 액션은 결정론 게이트가 거부)")

    try:
        # 1) 정찰 — 입력 지점(공격 표면) 수집
        print("\n[1] 정찰: 입력 지점 수집")
        profile = ReconRunner(
            headless=args.headless, max_depth=args.depth, max_pages=args.max_pages,
            keep_fragment=args.spa,
            exercise_forms=args.exercise_forms or args.llm_crawl,
            form_advisor=advisor, verbose=False,
        ).run(base)
        print(f"    입력 지점 {len(profile.input_points)}개: "
              f"{profile.input_points_by_kind()}")
        for ip in profile.input_points:
            print(f"      - [{ip.kind}] {ip.location} param={ip.param} hint={ip.vuln_hint}")

        # 2) 오케스트레이션 — (LLM 라우터 또는 vuln_hint) 로 탐지기 선택 후 스캔
        print("\n[2] 탐지기 선택 + 스캔")
        router = None
        if args.llm_route:
            from src.agent.scan_router import LLMScanRouter  # noqa: E402
            router = LLMScanRouter(verbose=True)  # LLM 판단 과정 출력
            print("LLM 스캔 라우터 활성화 (우선순위·탐지기 제안, 결정론 검증)")
        if args.delay:
            print(f"젠틀 모드: SQLi 요청 간 {args.delay}s 간격 (공유/연약 대상 보호)")
        orch = ScanOrchestrator(
            detectors={"xss": XSSDetector(), "sqli": SQLiDetector(delay=args.delay)},
            budget=Budget(time_limit_s=args.time_limit, max_scans=100),
            router=router,
        )
        with BrowserSession(headless=args.headless) as session:
            report = orch.run(session, profile, base)
    finally:
        if server is not None:
            server.shutdown()

    # 3) 리포트
    print("\n[3] 스캔 리포트")
    s = report.to_dict()["summary"]
    for k, v in s.items():
        print(f"    {k}: {v}")
    print("\n    취약 후보:")
    for f in report.vulnerable():
        print(f"      ▶ {f.summary_line()}")
    if not report.vulnerable():
        print("      (없음)")
    if report.skipped:
        print("\n    건너뜀(미구현 탐지기 등):")
        for sk in report.skipped[:10]:
            print(f"      - {sk}")

    out = Path("reports/scan_report.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report.to_dict(), ensure_ascii=False, indent=2),
                   encoding="utf-8")
    print(f"\n리포트 저장: {out}")


if __name__ == "__main__":
    main()
