"""스킬 주도 에이전트 데모 (실험). 로컬 취약 서버 대상.

스킬 플레이북(skills/*.md)을 시스템 프롬프트로, 안전 관측 도구만으로 LLM 에이전트가
취약 여부를 조사한다. Ollama(qwen2.5:7b) 필요.

실행:  python examples/skill_agent_demo.py --skill sqli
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
from src.browser.session import BrowserSession  # noqa: E402
from src.skillagent.agent import SkillAgent, list_skills  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser(description="스킬 주도 에이전트 데모")
    ap.add_argument("--skill", default="sqli", choices=["sqli", "xss", "idor"])
    ap.add_argument("--trace", action="store_true")
    args = ap.parse_args()

    print(f"사용 가능한 스킬: {list_skills()}")
    if not SkillAgent.available():
        print("[오류] Ollama(qwen2.5:7b) 필요 — 실행 후 모델 pull.")
        return

    server = QuietServer(("127.0.0.1", 8781), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:8781"
    print(f"로컬 테스트 서버 기동: {base}")

    agent = SkillAgent(trace=args.trace)
    session = None
    try:
        if args.skill == "sqli":
            task = f"{base}/product 의 id 파라미터가 SQLi 에 취약한지 조사하라."
            res = agent.run("sqli", task)
        elif args.skill == "xss":
            session = BrowserSession(headless=True).__enter__()
            task = f"{base}/reflect 의 q 파라미터가 반사형 XSS 에 취약한지 조사하라."
            res = agent.run("xss", task, session=session)
        else:
            task = (f"url_template={base}/account?id={{id}} 에서 owner=1, victim=2, "
                    "attacker token=tokenA, victim token=tokenB 로 IDOR 를 조사하라.")
            res = agent.run("idor", task)
        print("\n=== 에이전트 결론 ===")
        print(res.final_content)
        print(f"(스텝 {res.steps}회)")
    finally:
        if session is not None:
            session.quit()
        server.shutdown()


if __name__ == "__main__":
    main()
