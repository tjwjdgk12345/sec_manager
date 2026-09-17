"""4주차 향(向) 예제: LLM이 스스로 로그인하고 사이트를 탐색한다.

실제 로컬 모델(Ollama qwen2.5)이 목표를 받고,
  1) login 도구로 대상에 로그인한 뒤
  2) explore_site 도구로 인증된 상태의 페이지 구조를 탐색
하는 것을 라이브로 보여준다.

자격증명은 LoginConfig(클로저)에만 담기고 LLM 에는 노출되지 않는다.
기본 대상은 Selenium 연습용 공개 사이트(saucedemo.com)다. 허용된 사이트에만 실행한다.

실행:
    python examples/agent_recon_demo.py            # 크롬 창 표시
    python examples/agent_recon_demo.py --headless # 백그라운드
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.loop import Agent  # noqa: E402
from src.agent.tools import build_recon_registry  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.llm.client import OllamaClient  # noqa: E402
from src.recon.profile import LoginConfig  # noqa: E402

SYSTEM_PROMPT = (
    "너는 웹 취약점 탐지를 돕는 정찰 에이전트다. 도구를 사용해 목표를 수행한다.\n"
    "인증이 필요한 페이지를 탐색해야 하면 반드시 먼저 login 도구를 호출해 로그인하고, "
    "그다음 explore_site 도구로 대상 URL을 탐색한다. "
    "탐색 결과(폼·입력 지점)를 근거로 어떤 입력 지점이 있는지 한국어로 간단히 정리한다."
)

TARGET = "https://www.saucedemo.com/inventory.html"


def main() -> None:
    parser = argparse.ArgumentParser(description="에이전트 정찰(로그인+탐색) 데모")
    parser.add_argument("--model", default="qwen2.5:7b", help="Ollama 모델")
    parser.add_argument("--headless", action="store_true", help="헤드리스 실행")
    args = parser.parse_args()

    llm = OllamaClient(model=args.model)
    if not llm.is_available():
        print(f"[오류] Ollama/모델({args.model}) 미가용. ollama pull {args.model} 확인")
        sys.exit(1)

    login = LoginConfig(
        url="https://www.saucedemo.com/",
        username="standard_user",
        password="secret_sauce",
        user_selector="#user-name",
        pass_selector="#password",
        submit_selector="#login-button",
        success_selector=".inventory_list",
    )

    goal = (
        f"이 사이트는 로그인해야 내용을 볼 수 있다. 먼저 로그인한 뒤, "
        f"{TARGET} 를 탐색해서 어떤 입력 지점(폼/파라미터/엔드포인트)이 있는지 알려줘."
    )

    with BrowserSession(headless=args.headless) as session:
        registry = build_recon_registry(session, login_config=login)
        agent = Agent(llm, registry, system_prompt=SYSTEM_PROMPT, max_steps=5)

        print(f"=== model={args.model} | 도구: {[t['function']['name'] for t in registry.to_schemas()]} ===")
        print(f"목표: {goal}\n")

        result = agent.run(goal)

    print("\n=== 최종 결과 ===")
    print(f"단계 수: {result.steps}")
    print(f"응답: {result.final_content}")


if __name__ == "__main__":
    main()
