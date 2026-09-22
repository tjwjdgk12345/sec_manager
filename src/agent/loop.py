"""최소 Agent 오케스트레이션 루프.

LLM이 도구를 호출하면 실행하고, 결과를 다시 모델에 돌려주는 것을 반복한다.
무한 루프 방지를 위해 도구 호출 횟수 상한(max_steps)을 둔다.
(4주차에서 상태 관리·종료 조건·시간 상한을 여기서 확장한다.)
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

from ..llm.client import ChatResult, LLMClient
from .tools import ToolRegistry


@dataclass
class AgentResult:
    final_content: str
    steps: int
    transcript: list[dict[str, Any]] = field(default_factory=list)


class Agent:
    def __init__(
        self,
        llm: LLMClient,
        registry: ToolRegistry,
        system_prompt: str | None = None,
        max_steps: int = 5,
        time_limit_s: float | None = None,
        verbose: bool = True,
        trace: bool = False,
    ) -> None:
        self.llm = llm
        self.registry = registry
        self.system_prompt = system_prompt
        self.max_steps = max_steps
        # 무한 루프/과다 실행 방지: 호출 횟수(max_steps) + 벽시계 시간 상한
        self.time_limit_s = time_limit_s
        self.verbose = verbose
        # trace=True 면 모델의 판단 과정(추론/중간 발화)과 전체 트랜스크립트까지 출력
        self.trace = trace

    def _log(self, *args: Any) -> None:
        if self.verbose:
            print(*args)

    def _show_thinking(self, step: int, result: ChatResult) -> None:
        """모델이 이번 턴에 내놓은 판단 근거(있으면)를 출력."""
        if not self.verbose:
            return
        thinking = getattr(result, "thinking", "") or ""
        if thinking.strip():
            print(f"[step {step}] 🧠 추론:\n    " + thinking.strip().replace("\n", "\n    "))
        if result.content and result.content.strip():
            print(f"[step {step}] 💬 발화: {result.content.strip()}")

    def _dump_transcript(self, messages: list[dict[str, Any]]) -> None:
        print("\n===== 전체 트랜스크립트 =====")
        for m in messages:
            role = m.get("role", "?")
            if role == "assistant" and m.get("tool_calls"):
                calls = ", ".join(
                    f"{c['function']['name']}({c['function']['arguments']})"
                    for c in m["tool_calls"]
                )
                print(f"[assistant→tool] {m.get('content','') or ''}  ⇒ {calls}")
            elif role == "tool":
                print(f"[tool:{m.get('name','')}] {m.get('content','')}")
            else:
                print(f"[{role}] {m.get('content','')}")
        print("============================")

    def run(self, user_goal: str) -> AgentResult:
        messages: list[dict[str, Any]] = []
        if self.system_prompt:
            messages.append({"role": "system", "content": self.system_prompt})
        messages.append({"role": "user", "content": user_goal})

        tools = self.registry.to_schemas()
        start = time.monotonic()

        for step in range(1, self.max_steps + 1):
            if self.time_limit_s is not None and (time.monotonic() - start) >= self.time_limit_s:
                self._log(f"[중단] 시간 상한({self.time_limit_s}s) 도달")
                if self.trace:
                    self._dump_transcript(messages)
                return AgentResult(
                    final_content="(시간 상한 도달로 종료)",
                    steps=step - 1,
                    transcript=messages,
                )

            result: ChatResult = self.llm.chat(messages, tools=tools)
            self._show_thinking(step, result)

            if not result.wants_tool:
                self._log(f"[step {step}] 모델 최종 응답")
                messages.append({"role": "assistant", "content": result.content})
                if self.trace:
                    self._dump_transcript(messages)
                return AgentResult(
                    final_content=result.content,
                    steps=step,
                    transcript=messages,
                )

            # 모델이 도구를 호출하기로 함 -> assistant 턴 기록
            messages.append(
                {
                    "role": "assistant",
                    "content": result.content,
                    "tool_calls": [
                        {
                            "function": {
                                "name": tc.name,
                                "arguments": tc.arguments,
                            }
                        }
                        for tc in result.tool_calls
                    ],
                }
            )

            for tc in result.tool_calls:
                self._log(f"[step {step}] 도구 호출: {tc.name}({tc.arguments})")
                if tc.name not in self.registry:
                    output: Any = {"error": f"unknown tool: {tc.name}"}
                else:
                    try:
                        output = self.registry.call(tc.name, tc.arguments)
                    except Exception as exc:  # noqa: BLE001 - 도구 오류를 모델에 전달
                        output = {"error": str(exc)}

                self._log(f"          결과: {output}")
                messages.append(
                    {
                        "role": "tool",
                        "name": tc.name,
                        "content": json.dumps(output, ensure_ascii=False),
                    }
                )

        # 상한 도달
        self._log(f"[중단] max_steps({self.max_steps}) 도달")
        if self.trace:
            self._dump_transcript(messages)
        return AgentResult(
            final_content="(도구 호출 상한 도달로 종료)",
            steps=self.max_steps,
            transcript=messages,
        )
