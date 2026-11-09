"""LLM 클라이언트 추상화.

계획서 제약(경량 로컬 모델)에 맞춰 기본 백엔드는 Ollama이지만,
Agent 코드가 특정 제공자에 묶이지 않도록 공통 인터페이스(LLMClient)로 감싼다.
나중에 다른 제공자를 붙이려면 chat()만 같은 형태로 구현하면 된다.

- OllamaClient : 로컬 Ollama 서버(http://localhost:11434) 호출

tool calling(도구 호출)을 지원하는 chat() 하나로 통일한다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Protocol

import requests


@dataclass
class ToolCall:
    """모델이 호출하기로 결정한 도구 하나."""

    name: str
    arguments: dict[str, Any]


@dataclass
class ChatResult:
    """chat() 한 번의 결과. 도구 호출이 있으면 tool_calls가 채워진다."""

    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    thinking: str = ""          # 추론 모델(think=True)의 사고 과정
    raw: dict[str, Any] | None = None

    @property
    def wants_tool(self) -> bool:
        return bool(self.tool_calls)


class LLMClient(Protocol):
    """Agent 루프가 의존하는 최소 인터페이스."""

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> ChatResult:
        ...


class OllamaClient:
    """로컬 Ollama 서버를 호출하는 클라이언트.

    사전 준비:
      1) https://ollama.com 에서 Ollama 설치
      2) 도구 호출 지원 모델 pull (예: `ollama pull qwen2.5:7b`)
      3) 서버 실행(설치 시 자동) — 기본 포트 11434
    """

    # 전역 LLM 토큰 집계(모든 인스턴스·자문층 공유). Ollama 응답의
    # prompt_eval_count/eval_count 를 chat() 마다 누적. 런 시작 시 reset_usage().
    _usage: dict[str, int] = {"prompt": 0, "completion": 0, "calls": 0}

    def __init__(
        self,
        model: str = "qwen2.5:7b",
        host: str = "http://localhost:11434",
        timeout: int = 300,  # 콜드 스타트(모델을 메모리에 처음 로드) 대비 넉넉히
        think: bool = False,  # 추론 모델일 때 사고 과정(thinking)을 별도로 받기
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.think = think

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> ChatResult:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if tools:
            payload["tools"] = tools
        if self.think:
            payload["think"] = True  # deepseek-r1, qwen3 등 추론 모델에서 유효

        resp = requests.post(
            f"{self.host}/api/chat", json=payload, timeout=self.timeout
        )
        resp.raise_for_status()
        data = resp.json()
        u = OllamaClient._usage                       # 전역 토큰 집계(모든 자문층 공유)
        u["prompt"] += int(data.get("prompt_eval_count") or 0)
        u["completion"] += int(data.get("eval_count") or 0)
        u["calls"] += 1
        message = data.get("message", {}) or {}

        tool_calls: list[ToolCall] = []
        for call in message.get("tool_calls", []) or []:
            fn = call.get("function", {}) or {}
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_raw": args}
            tool_calls.append(ToolCall(name=fn.get("name", ""), arguments=args or {}))

        content = message.get("content", "") or ""

        # 폴백: 경량 모델이 도구 호출을 구조화하지 않고 본문 텍스트로 뱉는 경우
        # (qwen2.5 등이 <tool_call>{...}</tool_call> 또는 맨 JSON 으로 출력) 파싱한다.
        if not tool_calls and content:
            inline, cut = _extract_inline_tool_calls(content)
            if inline:
                tool_calls = inline
                content = content[:cut].strip()

        return ChatResult(
            content=content,
            tool_calls=tool_calls,
            thinking=message.get("thinking", "") or "",
            raw=data,
        )

    def generate(self, prompt: str, system: str | None = None) -> str:
        """단발 생성 편의 메서드 (chat 래핑) — 리포트 자문 등 도구 없이 텍스트만 필요할 때."""
        messages: list[dict[str, Any]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return self.chat(messages).content

    def is_available(self) -> bool:
        """서버가 떠 있고 지정 모델이 있는지 가볍게 확인."""
        try:
            resp = requests.get(f"{self.host}/api/tags", timeout=5)
            resp.raise_for_status()
            names = {m.get("name", "") for m in resp.json().get("models", [])}
            # 태그 없이 지정한 경우도 느슨하게 매칭
            return any(n == self.model or n.startswith(self.model) for n in names)
        except requests.RequestException:
            return False

    @classmethod
    def usage(cls) -> dict[str, int]:
        """전역 LLM 토큰 사용 누계(prompt/completion/total/calls)."""
        u = dict(cls._usage)
        u["total"] = u["prompt"] + u["completion"]
        return u

    @classmethod
    def reset_usage(cls) -> None:
        """런 시작 시 토큰 집계 초기화(제자리 갱신)."""
        cls._usage.update(prompt=0, completion=0, calls=0)


def _extract_inline_tool_calls(content: str) -> tuple[list[ToolCall], int]:
    """본문에 섞여 나온 도구 호출(JSON)을 추출한다.

    경량 모델이 구조화된 tool_calls 대신 '<tool_call>{"name":..,"arguments":..}</tool_call>'
    또는 맨 JSON 으로 도구 호출을 출력하는 경우에 대응.
    반환: (추출된 ToolCall 목록, 본문에서 잘라낼 시작 위치)
    """
    decoder = json.JSONDecoder()
    calls: list[ToolCall] = []
    cut = len(content)
    i = 0
    n = len(content)
    while i < n:
        if content[i] == "{":
            try:
                obj, end = decoder.raw_decode(content, i)
            except json.JSONDecodeError:
                i += 1
                continue
            if isinstance(obj, dict) and "name" in obj and "arguments" in obj:
                args = obj.get("arguments", {})
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                calls.append(ToolCall(name=str(obj["name"]), arguments=args or {}))
                # 본문은 첫 도구 호출 직전까지만 남긴다 (<tool_call> 태그 포함 제거)
                marker = content.rfind("<tool_call>", 0, i)
                cut = min(cut, marker if marker != -1 else i)
                i = end
                continue
        i += 1
    return calls, cut
