"""스킬 주도 에이전트 (ARTEX 류 접근 — 실험, 그러나 bounded·safe).

ARTEX 는 LLM 에이전트가 `skills/` 플레이북을 참고해 **Kali 안에서 임의 명령**을 실행한다
(강력하지만 비결정·위험). 여기서는 같은 '스킬 플레이북' 아이디어를 쓰되, 에이전트가
쓰는 도구를 **우리의 안전한 관측 도구(expert_tools)로 한정**한다 — 임의 Bash/Kali 없음.

  - 스킬(`skills/*.md`) = 에이전트의 시스템 프롬프트(편집 가능한 플레이북)
  - 도구 = sql_probe / xss_probe / http_as 등 **비파괴 관측 도구만**
  - 판정 근거 = 도구가 돌려준 관측값(결정론) — LLM 은 해석·전략만

이것이 ARTEX 와의 핵심 안전 차이: **무엇을 실행할 수 있는지가 코드로 제한**된다.
**인가된 테스트 대상에만** 사용한다.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..agent.loop import Agent, AgentResult
from ..agents.expert_tools import (
    build_idor_tools, build_sqli_tools, build_xss_tools,
)
from ..llm.client import OllamaClient

_SKILLS_DIR = Path(__file__).resolve().parents[2] / "skills"

# 스킬 이름 → (그 스킬이 쓰는 안전 도구 집합). 도구는 여기서만 정해진다(= 능력 제한).
_TOOLSET = {
    "sqli": lambda session: build_sqli_tools(),
    "xss": lambda session: build_xss_tools(session),
    "idor": lambda session: build_idor_tools(),
}


def list_skills() -> list[str]:
    return sorted(p.stem for p in _SKILLS_DIR.glob("*.md"))


def load_skill(name: str) -> str:
    path = _SKILLS_DIR / f"{name}.md"
    if not path.exists():
        raise FileNotFoundError(f"스킬 없음: {name} (사용 가능: {list_skills()})")
    return path.read_text(encoding="utf-8")


class SkillAgent:
    """스킬(플레이북)을 로드해, 제한된 안전 도구로 LLM 에이전트를 돌린다."""

    def __init__(self, model: str = "qwen2.5:7b", max_steps: int = 8,
                 time_limit_s: int = 180, trace: bool = False) -> None:
        self.model = model
        self.max_steps = max_steps
        self.time_limit_s = time_limit_s
        self.trace = trace

    def run(self, skill: str, task: str, session: Any = None) -> AgentResult:
        """skill(플레이북)을 시스템 프롬프트로, 해당 도구셋으로 task 를 수행."""
        if skill not in _TOOLSET:
            raise ValueError(f"지원 안 되는 스킬: {skill} (가능: {list(_TOOLSET)})")
        prompt = load_skill(skill)
        tools = _TOOLSET[skill](session)
        agent = Agent(OllamaClient(model=self.model), tools, system_prompt=prompt,
                      max_steps=self.max_steps, time_limit_s=self.time_limit_s,
                      trace=self.trace)
        return agent.run(task)

    @staticmethod
    def available() -> bool:
        try:
            return OllamaClient().is_available()
        except Exception:  # noqa: BLE001
            return False
