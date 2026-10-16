"""LLMFormAdvisor — 능동 크롤의 LLM 조언 층 (멀티에이전트 실험).

FormExerciser 의 결정론 규칙(로그인/검색만 양성 식별)은 보수적이라, 처음 보는
표현의 폼을 놓치거나 과하게 건너뛸 수 있다. 이 조언 층은 LLM 에게 페이지의 폼
정보를 주고 "제출할 가치가 있는 안전한 폼인가 / 어떤 값·버튼을 쓸까"를 묻는다.

**안전 설계(하이브리드)**: LLM 은 *제안만* 한다. 파괴적 액션 차단 등 최종
거부권은 FormExerciser 의 결정론 게이트가 가진다. LLM 이 "제출하라"고 해도
파괴적 버튼이면 실행되지 않는다. (LLM 판단은 확률적이므로 단독 안전장치로 쓰지 않음)

Ollama 가 없거나 응답 파싱 실패 시 advise()는 None 을 돌려주고,
FormExerciser 는 결정론 규칙으로 자동 fallback 한다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..llm.client import OllamaClient

_SYSTEM = (
    "너는 인가된 보안 테스트 사이트를 크롤하는 에이전트의 보조자다. "
    "목표는 숨은 쓰기 API(예: 로그인 POST)를 드러내기 위해 **안전한 폼만** "
    "테스트값으로 제출하는 것이다.\n"
    "규칙:\n"
    "- 로그인/검색/필터처럼 부작용이 없는 폼만 제출(submit=true).\n"
    "- 결제/주문/구매/삭제/송금/탈퇴/댓글게시 등 부작용이 있으면 submit=false.\n"
    "- 값은 비파괴 테스트값만(실제 개인정보·공격 페이로드 아님).\n"
    "반드시 아래 JSON 하나만 출력:\n"
    '{"submit": true/false, "intent": "login|search|other", '
    '"button": "<누를 버튼 라벨 또는 null>", '
    '"values": {"<필드라벨>": "<테스트값>"}, "reason": "<짧은 이유>"}'
)


@dataclass
class FormAdvice:
    submit: bool
    intent: str = "other"
    button: str | None = None
    values: dict[str, str] = field(default_factory=dict)
    reason: str = ""


class LLMFormAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b") -> None:
        self.client = client or OllamaClient(model=model)

    def advise(
        self, page_url: str,
        fields: list[tuple[str, str]],      # (type, label)
        buttons: list[str],                 # 버튼 라벨들
    ) -> FormAdvice | None:
        """LLM 에게 폼 제출 여부·값·버튼을 묻는다. 실패 시 None(→결정론 fallback)."""
        field_lines = "\n".join(f"  - 입력 [{t}] 라벨='{l}'" for t, l in fields) or "  (없음)"
        btn_lines = "\n".join(f"  - 버튼 '{b}'" for b in buttons) or "  (없음)"
        user = (
            f"페이지: {page_url}\n입력 필드:\n{field_lines}\n버튼:\n{btn_lines}\n"
            "이 폼을 제출해도 되는지 판단해 JSON 으로만 답하라."
        )
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": user}]
            )
        except Exception:  # noqa: BLE001 - Ollama 미기동 등 → 결정론 fallback
            return None

        data = _parse_json(result.content)
        if data is None:
            return None
        values = data.get("values")
        return FormAdvice(
            submit=bool(data.get("submit")),
            intent=str(data.get("intent") or "other"),
            button=(data.get("button") or None),
            values={str(k): str(v) for k, v in values.items()} if isinstance(values, dict) else {},
            reason=str(data.get("reason") or ""),
        )


def _parse_json(text: str) -> dict[str, Any] | None:
    """LLM 출력에서 첫 JSON 객체를 추출(7B가 앞뒤에 설명을 붙여도 견디게)."""
    if not text:
        return None
    # ```json ... ``` 코드펜스 제거
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
