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
    # AnthropicClient 도 이 dict 를 공유해 리포트(프롬프트/생성 합계)가 그대로 작동한다.
    _usage: dict[str, int] = {"prompt": 0, "completion": 0, "calls": 0}

    def __new__(cls, model: str = "qwen2.5:7b", *args: Any, **kwargs: Any):
        # 모델 이름이 'claude-*' 면 기존 OllamaClient(model=...) 호출부 수정 없이 Claude 로 라우팅.
        # (어디서도 isinstance(_, OllamaClient) 를 쓰지 않아 다른 타입 반환이 안전.)
        if cls is OllamaClient and isinstance(model, str) and model.startswith("claude-"):
            # seed·num_ctx·temperature 는 전달하지 않는다: Anthropic 은 seed 미지원이고, 핀한 SDK
            # (anthropic 2.23.0)는 thinking 파라미터와 함께 temperature 를 거부한다(TypeError). 재현성
            # 고정은 Ollama(qwen) 경로에만 적용되고, Haiku 는 API 기본값을 쓴다(seed 불가라 어차피 비결정).
            return AnthropicClient(model=model)
        return super().__new__(cls)

    def __init__(
        self,
        model: str = "qwen2.5:7b",
        host: str = "http://localhost:11434",
        timeout: int = 300,  # 콜드 스타트(모델을 메모리에 처음 로드) 대비 넉넉히
        think: bool = False,  # 추론 모델일 때 사고 과정(thinking)을 별도로 받기
        num_ctx: int | None = None,  # Ollama 컨텍스트 창(미지정 시 Ollama 기본값 2048!)
        temperature: float | None = None,  # 생성 온도(미지정=Ollama 기본). 재현/변동성 스터디(E7)용 노출.
        seed: int | None = None,  # 샘플링 시드(미지정=비결정). 고정 시 재현성 확보(E7).
    ) -> None:
        self.model = model
        self.host = host.rstrip("/")
        self.timeout = timeout
        self.think = think
        self.temperature = temperature
        self.seed = seed
        # 멀티스텝 오케스트레이션처럼 히스토리가 길게 누적되는 경우, 기본 2048 창에 갇히면
        # 오래된 메시지(시스템 프롬프트·과제목록·자기 디스패치 기록)가 잘려 모델이 길을 잃는다.
        # 호출부가 필요 창을 명시하면 options.num_ctx 로 넘겨 창을 넓힌다(VRAM 여유 내에서).
        self.num_ctx = num_ctx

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
        _opts: dict[str, Any] = {}
        if self.num_ctx:
            _opts["num_ctx"] = self.num_ctx  # 창 넓힘(기본 2048 탈출)
        if self.temperature is not None:
            _opts["temperature"] = self.temperature  # 재현/변동성 스터디(E7)
        if self.seed is not None:
            _opts["seed"] = self.seed  # 샘플링 시드 고정 → 재현성(E7)
        if _opts:
            payload["options"] = _opts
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


class AnthropicClient:
    """Claude(Anthropic Messages API) 백엔드 — OllamaClient 와 동일한 LLMClient 인터페이스.

    실험용(모델 교체 A/B): 로컬 qwen 대신 클라우드 Claude 로 surfacing/판정을 돌려 '모델이
    병목인가'를 검증한다. 내부 메시지 포맷(Ollama식 system/user/assistant+tool_calls/tool)을
    Anthropic 포맷(top-level system + tool_use/tool_result 블록, id 매칭)으로 변환한다.

    비용 제어: thinking 비활성(기본) + max_tokens 상한 → 출력 토큰 최소화(qwen 과 공정 비교).
    API 키는 ANTHROPIC_API_KEY 환경변수에서 SDK 가 자동으로 읽는다(코드에 하드코딩 금지).
    토큰 집계는 OllamaClient._usage 를 공유해 기존 리포트(프롬프트/생성 합계)가 그대로 작동한다.
    """

    def __init__(self, model: str = "claude-haiku-5-5", timeout: int = 120,
                 think: bool = False, max_tokens: int = 4096,
                 temperature: float | None = None, **_ignored: Any) -> None:
        import anthropic  # 지연 임포트(미설치 환경에서 모듈 로드 실패 방지)
        _load_dotenv_once()            # 프로젝트 .env 에서 ANTHROPIC_API_KEY 로드(이미 있으면 유지)
        self.model = model
        self.max_tokens = max_tokens
        self.think = think          # True 면 adaptive thinking(비용↑), 기본 False(disabled)
        # 재현성: temperature 고정(판정 정책). seed 는 Anthropic API 미지원이라 무시(_ignored 로 흡수).
        self.temperature = temperature
        self._client = anthropic.Anthropic(timeout=timeout)

    # ── 포맷 변환 ───────────────────────────────────────────────────────────
    @staticmethod
    def _to_anthropic(messages: list[dict[str, Any]]) -> tuple[str | None, list[dict[str, Any]]]:
        """Ollama식 메시지 → (top-level system, Anthropic messages). tool_use↔tool_result id 매칭."""
        system_parts: list[str] = []
        out: list[dict[str, Any]] = []
        n = len(messages)
        i = 0
        ctr = 0
        while i < n:
            m = messages[i]
            role = m.get("role")
            if role == "system":
                if m.get("content"):
                    system_parts.append(str(m["content"]))
                i += 1
            elif role == "user":
                out.append({"role": "user", "content": str(m.get("content", "") or "")})
                i += 1
            elif role == "assistant":
                blocks: list[dict[str, Any]] = []
                txt = str(m.get("content", "") or "").strip()
                if txt:
                    blocks.append({"type": "text", "text": txt})
                ids: list[str] = []
                for tc in m.get("tool_calls") or []:
                    fn = tc.get("function", {}) or {}
                    tid = f"call_{ctr}"; ctr += 1
                    ids.append(tid)
                    blocks.append({"type": "tool_use", "id": tid,
                                   "name": fn.get("name", ""), "input": fn.get("arguments") or {}})
                if not blocks:
                    blocks = [{"type": "text", "text": "(continuing)"}]
                out.append({"role": "assistant", "content": blocks})
                # 뒤따르는 tool 메시지들을 순서대로 tool_result 로 묶어 user 턴 생성(id 매칭)
                j = i + 1; k = 0
                results: list[dict[str, Any]] = []
                while j < n and messages[j].get("role") == "tool" and k < len(ids):
                    results.append({"type": "tool_result", "tool_use_id": ids[k],
                                    "content": str(messages[j].get("content", "") or "")})
                    j += 1; k += 1
                # tool_use 가 결과보다 많으면(절삭) 더미 결과로 패딩 — 모든 id 에 result 필수(400 방지)
                while k < len(ids):
                    results.append({"type": "tool_result", "tool_use_id": ids[k],
                                    "content": "(no result)"}); k += 1
                if results:
                    out.append({"role": "user", "content": results})
                i = j
            elif role == "tool":
                # 선행 assistant 없이 뜬 tool(비정상) → 평범 user 텍스트로 흡수
                out.append({"role": "user", "content": str(m.get("content", "") or "")})
                i += 1
            else:
                i += 1
        return ("\n\n".join(system_parts) or None), out

    @staticmethod
    def _tools_to_anthropic(tools: list[dict[str, Any]] | None) -> list[dict[str, Any]] | None:
        if not tools:
            return None
        out = []
        for t in tools:
            fn = t.get("function", t) or {}
            out.append({"name": fn.get("name", ""), "description": fn.get("description", "") or "",
                        "input_schema": fn.get("parameters") or {"type": "object", "properties": {}}})
        return out or None

    # ── 호출 ───────────────────────────────────────────────────────────────
    def chat(self, messages: list[dict[str, Any]],
             tools: list[dict[str, Any]] | None = None) -> ChatResult:
        system, amsgs = self._to_anthropic(messages)
        atools = self._tools_to_anthropic(tools)
        kwargs: dict[str, Any] = {
            "model": self.model, "max_tokens": self.max_tokens, "messages": amsgs,
            "thinking": {"type": "adaptive"} if self.think else {"type": "disabled"},
        }
        # NOTE: 핀한 anthropic SDK(2.23.0)는 thinking 파라미터와 함께 temperature 를 거부한다.
        # 재현성 고정은 Ollama(qwen) 경로 전용이므로 여기선 temperature 를 넘기지 않는다.
        if system:
            kwargs["system"] = system
        if atools:
            kwargs["tools"] = atools
        resp = self._client.messages.create(**kwargs)

        content = ""
        thinking = ""
        tool_calls: list[ToolCall] = []
        for block in resp.content:
            bt = getattr(block, "type", "")
            if bt == "text":
                content += getattr(block, "text", "") or ""
            elif bt == "tool_use":
                tool_calls.append(ToolCall(name=getattr(block, "name", ""),
                                           arguments=getattr(block, "input", None) or {}))
            elif bt == "thinking":
                thinking += getattr(block, "thinking", "") or ""

        u = getattr(resp, "usage", None)
        if u is not None:
            shared = OllamaClient._usage
            shared["prompt"] += int(getattr(u, "input_tokens", 0) or 0) \
                + int(getattr(u, "cache_read_input_tokens", 0) or 0) \
                + int(getattr(u, "cache_creation_input_tokens", 0) or 0)
            shared["completion"] += int(getattr(u, "output_tokens", 0) or 0)
            shared["calls"] += 1
        return ChatResult(content=content, tool_calls=tool_calls, thinking=thinking, raw=None)

    def generate(self, prompt: str, system: str | None = None) -> str:
        messages: list[dict[str, Any]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        return self.chat(messages).content

    def is_available(self) -> bool:
        """API 키가 있는지만 확인(과금 방지 위해 실제 호출 안 함)."""
        import os
        return bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))


_DOTENV_LOADED = False


def _load_dotenv_once() -> None:
    """프로젝트 루트 .env 에서 환경변수를 1회 로드(의존성 없이 KEY=VALUE 파싱).

    이미 os.environ 에 있는 키는 덮어쓰지 않는다. 값은 읽어 환경변수로만 넣고 출력하지 않는다
    (API 키 같은 자격증명이 로그·컨텍스트에 노출되지 않도록). .env 는 .gitignore 로 커밋 제외.
    """
    global _DOTENV_LOADED
    if _DOTENV_LOADED:
        return
    _DOTENV_LOADED = True
    import os
    from pathlib import Path
    # src/llm/client.py → 프로젝트 루트는 parents[2]
    for base in (Path.cwd(), Path(__file__).resolve().parents[2]):
        env = base / ".env"
        if not env.is_file():
            continue
        try:
            for line in env.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, _, v = line.partition("=")
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k and k not in os.environ:
                    os.environ[k] = v
        except Exception:  # noqa: BLE001 - .env 파싱 실패는 무시(키 없으면 호출 시 에러)
            pass
        break


def make_llm(model: str = "qwen2.5:7b", **kw: Any) -> LLMClient:
    """모델 이름으로 백엔드 선택: 'claude-*' → AnthropicClient, 그 외 → OllamaClient."""
    if isinstance(model, str) and model.startswith("claude-"):
        return AnthropicClient(model=model, **kw)
    return OllamaClient(model=model, **kw)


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
