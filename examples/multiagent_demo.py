"""멀티에이전트 데모 — 전문가 협업 (XSS/SQLi/IDOR).

감독(Supervisor)이 정찰 결과를 받아 입력 지점을 전문가들에게 분배한다.
각 전문가는 로컬 LLM(qwen2.5:7b)으로 스스로 여러 시도를 하며 판단한다.
(실험 브랜치: 결정적 파이프라인과 비교되는 두 번째 트랙)

자체 포함: 로컬 취약 서버를 띄워 오프라인으로 동작. LLM 호출이 많아 느릴 수 있다.

실행:
    python examples/multiagent_demo.py --headless
    python examples/multiagent_demo.py --headless --trace   # 전문가 추론 과정 출력
    python examples/multiagent_demo.py --headless --max 1    # 유형별 1개만 (빠름)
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
from src.agents.supervisor import Supervisor  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="멀티에이전트(전문가 협업) 데모")
    parser.add_argument("--model", default="qwen2.5:7b")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--trace", action="store_true", help="전문가 추론 과정 출력")
    parser.add_argument("--max", type=int, default=1, help="유형별 최대 조사 수")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}")

    idor_cfg = {
        "victim_url": f"{base}/account?id=2",
        "attacker_token": "tokenA", "victim_token": "tokenB",
    }

    try:
        print("\n[정찰] 입력 지점 수집")
        profile = ReconRunner(headless=args.headless, max_depth=1, max_pages=15,
                              verbose=False).run(base)
        print(f"    입력 지점 {len(profile.input_points)}개")

        with BrowserSession(headless=args.headless) as session:
            sup = Supervisor(session, base, model=args.model, trace=args.trace,
                             idor_cfg=idor_cfg)
            result = sup.run(profile, max_per_kind=args.max)
    finally:
        server.shutdown()

    print("\n" + "=" * 56)
    print("전문가 판단 요약")
    print("=" * 56)
    for v in result.verdicts:
        verdict = "취약" if "취약함" in v.conclusion or "취약성" in v.conclusion else "판단"
        head = v.conclusion.strip().splitlines()[-1][:90]
        print(f"\n[{v.expert.upper():4}] {v.target}  (steps={v.steps})")
        print(f"   → {head}")


if __name__ == "__main__":
    main()
