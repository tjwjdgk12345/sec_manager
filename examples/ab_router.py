"""A/B 측정: LLM 스캔 라우터 vs 결정론 순서 — '실 취약점 선점 효율'.

같은 정찰 프로파일을 두 번 스캔한다:
  (A) 결정론 순서(vuln_hint 기반, router 없음)
  (B) LLM 라우터 순서(LLMScanRouter — 상황 인지 우선순위)

판정 게이트는 둘 다 결정론(동일) — 바뀌는 건 '어디를 먼저 보나(순서)'뿐이다. 따라서
최종 findings 는 (예산이 넉넉하면) 같지만, **각 취약점을 몇 번째 스캔에 발견하느냐**
(order_trace 의 at_scan)로 라우팅 품질을 정량 비교한다. 공격 표면이 크고 예산이 빡빡할수록
좋은 우선순위가 '적은 스캔으로 실 취약점 선점'으로 이득을 낸다.

LLM 은 '탐색 전략(순서)'만 바꾼다. 취약 여부 '확정'은 결정론 탐지기가 그대로 한다(0 FP 유지).

실행:
  python examples/ab_router.py                 # 로컬 취약 서버
  python examples/ab_router.py --url http://localhost:3000   # 주스숍
"""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.agent.scan_router import LLMScanRouter  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402


def _scan(profile, origin, router, headless):
    det = {"xss": XSSDetector(), "sqli": SQLiDetector()}
    orch = ScanOrchestrator(detectors=det, budget=Budget(time_limit_s=600, max_scans=300),
                            router=router, verbose=False)
    with BrowserSession(headless=headless) as session:
        return orch.run(session, profile, origin)


def _real_hits(report):
    """order_trace 에서 '확정 취약점'의 (키 → 최초 at_scan). 키=vuln+param."""
    hits: dict[str, int] = {}
    for t in report.order_trace:
        key = f"{t['vuln']}:{t['param']}"
        if key not in hits:
            hits[key] = t["at_scan"]
    return hits


def _summary(name, report):
    hits = _real_hits(report)
    scans_to_all = max(hits.values()) if hits else 0
    wk = {k: sum(1 for v in hits.values() if v <= k) for k in (3, 5, 10)}
    print(f"\n-- {name} --")
    print(f"  findings(확정): {len(report.vulnerable())} | scans_run: {report.scans_run}")
    print(f"  실 취약점 선점(스캔#): " +
          ", ".join(f"{k}@{v}" for k, v in sorted(hits.items(), key=lambda x: x[1])))
    print(f"  첫 K스캔 내 발견: 3→{wk[3]}  5→{wk[5]}  10→{wk[10]} | 전부 발견까지: {scans_to_all}스캔")
    return {"all": scans_to_all, "n": len(hits), "wk": wk}


def main() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    ap = argparse.ArgumentParser(description="LLM 라우터 vs 결정론 A/B")
    ap.add_argument("--url", help="대상 URL(미지정 시 로컬 취약 서버)")
    ap.add_argument("--headless", action="store_true", default=True)
    ap.add_argument("--spa", action="store_true")
    ap.add_argument("--exercise-forms", action="store_true")
    ap.add_argument("--max-pages", type=int, default=15)
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--port", type=int, default=8830)
    args = ap.parse_args()

    server = None
    if args.url:
        base = args.url.rstrip("/")
    else:
        server = QuietServer(("127.0.0.1", args.port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{args.port}"
        print(f"로컬 취약 서버: {base}")
    origin = base.split("#")[0].rstrip("/")

    try:
        print("[1] 정찰 1회(두 모드 공유)...")
        profile = ReconRunner(headless=args.headless, max_depth=1, max_pages=args.max_pages,
                              keep_fragment=args.spa,
                              exercise_forms=args.exercise_forms,
                              probe_spa_search=args.spa and args.exercise_forms,
                              verbose=False).run(base)
        kinds = profile.input_points_by_kind()
        print(f"    입력 지점 {len(profile.input_points)}개: {kinds}")

        router = LLMScanRouter(model=args.model, verbose=False)
        print(f"    LLM 라우터 가용: {router.available()} (model={args.model})")

        print("\n[2] (A) 결정론 순서 스캔...")
        rep_det = _scan(profile, origin, None, args.headless)
        print("[3] (B) LLM 라우터 순서 스캔...")
        rep_llm = _scan(profile, origin, router, args.headless)
    finally:
        if server is not None:
            server.shutdown()

    a = _summary("(A) 결정론", rep_det)
    b = _summary("(B) LLM 라우터", rep_llm)

    print("\n================ A/B 결론 ================")
    d = b["n"] - a["n"]
    note = ("동일" if d == 0 else
            (f"LLM +{d}건 — 힌트 밖 탐지기까지 돌려 FN 회복 가능(게이트가 확정하나, 엣지 FP 아닌지 검증 요망)"
             if d > 0 else f"LLM {d}건 누락 — 점검"))
    print(f"  확정 취약점 수:  결정론 {a['n']}  vs  LLM {b['n']}  → {note}")
    print(f"  빡빡예산(첫 K스캔 내 선점):")
    for k in (3, 5, 10):
        mark = "LLM 우위" if b["wk"][k] > a["wk"][k] else ("결정론 우위" if a["wk"][k] > b["wk"][k] else "동률")
        print(f"     K={k:<2}:  결정론 {a['wk'][k]}  vs  LLM {b['wk'][k]}   → {mark}")
    print(f"  전부 선점까지:  결정론 {a['all']}  vs  LLM {b['all']}스캔  (작을수록 좋음)")
    print("  해석: '빡빡한 예산에서 실 취약점을 먼저 선점'하는 게 라우터 핵심 가치(표면이 크고")
    print("        dead 가 많을수록 LLM 우선순위 이득↑). 0 FP 는 양쪽 동일(판정=결정론). findings 수는")
    print("        LLM 이 힌트 밖 탐지기까지 돌려 더 많을 수 있음(FN 회복) — 추가건은 검증 권장.")


if __name__ == "__main__":
    main()
