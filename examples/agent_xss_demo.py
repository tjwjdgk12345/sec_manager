"""에이전트가 스스로 XSS를 탐지하는 데모.

실제 로컬 모델(Ollama qwen2.5)이 목표를 받고, scan_xss 도구를 스스로 호출해
반사형 XSS 취약점을 판정하고 결과를 보고한다.

자체 포함: 로컬 취약 테스트 서버를 백그라운드로 띄운다 (오프라인·결정적).
explore_site 도구도 함께 물려, 원하면 "탐색 후 탐지"까지 시킬 수 있다.

실행:
    python examples/agent_xss_demo.py            # 크롬 창 표시
    python examples/agent_xss_demo.py --headless # 백그라운드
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
from src.agent.loop import Agent  # noqa: E402
from src.agent.tools import build_detector_registry, build_recon_registry  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.llm.client import OllamaClient  # noqa: E402

SYSTEM_PROMPT = (
    "너는 웹 취약점 탐지 에이전트다. 제공된 도구를 사용해 목표를 수행한다.\n"
    "특정 입력 지점에 반사형 XSS 가 있는지 확인하려면 scan_xss 도구를 호출한다 "
    "(url 과 param 을 인자로). 필요하면 explore_site 로 먼저 입력 지점을 찾는다.\n"
    "도구를 호출하기 전에, 왜 그 도구를 선택했는지 한 문장으로 먼저 설명한 뒤 호출해라.\n"
    "도구 결과(vulnerable/signal/confidence)를 근거로 취약 여부를 한국어로 결론 내린다."
)


def main() -> None:
    parser = argparse.ArgumentParser(description="에이전트 XSS 탐지 데모")
    parser.add_argument("--model", default="qwen2.5:7b", help="Ollama 모델")
    parser.add_argument("--headless", action="store_true", help="헤드리스 실행")
    parser.add_argument("--port", type=int, default=8798, help="로컬 서버 포트")
    parser.add_argument("--trace", action="store_true", help="전체 트랜스크립트 출력")
    parser.add_argument(
        "--think", action="store_true",
        help="추론 모델의 사고 과정 출력 (deepseek-r1, qwen3 등에서 유효)",
    )
    args = parser.parse_args()

    llm = OllamaClient(model=args.model, think=args.think)
    if not llm.is_available():
        print(f"[오류] Ollama/모델({args.model}) 미가용. ollama pull {args.model} 확인")
        sys.exit(1)

    server = QuietServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{args.port}"
    print(f"로컬 테스트 서버 기동: {base}")

    goal = (
        f"대상 사이트 {base}/reflect 의 q 파라미터에 반사형 XSS 취약점이 있는지 "
        f"scan_xss 도구로 확인하고, 결과를 알려줘."
    )

    try:
        with BrowserSession(headless=args.headless) as session:
            registry = build_detector_registry(session)
            registry.merge(build_recon_registry(session))  # explore_site 도 함께 제공
            agent = Agent(
                llm, registry, system_prompt=SYSTEM_PROMPT, max_steps=5,
                trace=args.trace,
            )

            print(f"=== model={args.model} | 도구: "
                  f"{[t['function']['name'] for t in registry.to_schemas()]} ===")
            print(f"목표: {goal}\n")

            result = agent.run(goal)
    finally:
        server.shutdown()

    print("\n=== 최종 결과 ===")
    print(f"단계 수: {result.steps}")
    print(f"응답: {result.final_content}")


if __name__ == "__main__":
    main()
