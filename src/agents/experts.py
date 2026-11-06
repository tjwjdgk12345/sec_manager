"""취약점별 전문가 에이전트 (멀티에이전트).

각 전문가는 우리 기존 Agent 루프(Ollama 도구호출) 위에, 그 취약점에 특화된
시스템 프롬프트 + 전용 관측 도구(expert_tools)를 붙인 것이다.
전문가(LLM)는 관측 도구로 여러 시도를 하며 추론·적응하고, 마지막에 결론을 낸다.

설계: 전문가는 "전략·해석", 도구는 "결정적 관측". 판정의 근거(관측값)는 도구가 보장한다.
"""

from __future__ import annotations

from typing import Any

from ..agent.loop import Agent
from ..llm.client import OllamaClient
from .expert_tools import build_idor_tools, build_sqli_tools, build_xss_tools

XSS_PROMPT = (
    "너는 반사형 XSS 전문가다. 목표 URL의 특정 파라미터가 XSS에 취약한지 판단한다.\n"
    "도구 xss_probe(url, param, prefix)로 여러 '컨텍스트 탈출 접두(prefix)'를 시도하라. "
    "예: 빈 문자열, \", ', \"'>, </title>, </script>. 반환값의 executed가 true면 "
    "스크립트 실행에 성공한 것이다(취약 확정). dom_parsed만 true면 주입은 되나 실행 전 단계다.\n"
    "실행을 유도할 prefix를 찾으면 즉시 결론을 내라. 2~4회 시도 후, 한국어로 "
    "'취약함/취약하지 않음'과 어떤 prefix로 실행됐는지를 간단히 보고하라."
)

SQLI_PROMPT = (
    "너는 SQL Injection 전문가다. 목표의 주입 지점이 SQLi에 취약한지 **측정 도구로 확인**해 판단한다.\n"
    "도구 sql_probe로 기준값과 변형값을 보내 관측(status, length, db_error, elapsed_ms, summary)을 비교하라.\n"
    "- 먼저 기준값(원래 값 또는 1)으로 기준 응답 확보.\n"
    "- 오류 기반: 값 끝에 ' 를 붙여 **기준엔 없던 db_error가 새로** 나타나는지(새 SQL 오류면 취약).\n"
    "- 불리언 기반: \"<기준> AND 1=1\"(참)과 \"<기준> AND 1=2\"(거짓)의 length/본문 차이.\n"
    "- 문자열 컨텍스트면 \"<기준>' AND '1'='1\" 형태, 막히면 공백을 /**/로 바꿔 재시도.\n"
    "- 시간 기반(주의!): elapsed_ms가 높아도 **한 번은 네트워크/부하로 튈 수 있다**. "
    "\"<기준>' AND SLEEP(3)-- \"로 큰 지연이 보이면, 바로 확정하지 말고 ① **같은 SLEEP을 재측정**해 "
    "지연이 재현되는지 ② 대조군 \"<기준>' AND SLEEP(0)-- \"가 **빠른지** 확인한 뒤에만 취약으로 판단하라 "
    "(일시적 스파이크·엔드포인트 자체 지연을 SQL로 오판하지 않기 위함).\n"
    "**판정 근거는 반드시 네가 실제로 관측한 값이어야 한다(상상·추측 금지).** 3~8회 시도 후 한국어로 "
    "'취약함/취약하지 않음'과 근거(어떤 값에서 어떤 관측)를 보고하라."
)

IDOR_PROMPT = (
    "너는 IDOR(접근통제) 전문가다. 객체 식별자를 바꿔 다른 사용자의 객체에 접근되는지 본다.\n"
    "도구 http_as(url, token)로 같은 객체 URL을 서로 다른 계정 토큰으로 요청해 비교하라.\n"
    "공격자 토큰으로 피해자 객체를 요청했을 때 status가 200이고 본문이 피해자 데이터면 IDOR다. "
    "403/404거나 공격자 자신의 데이터면 취약이 아니다.\n"
    "제공된 토큰/URL로 2~4회 시도 후 한국어로 '취약함/취약하지 않음'과 근거를 보고하라."
)


def _llm(model: str) -> OllamaClient:
    return OllamaClient(model=model)


def build_xss_expert(session: Any, model: str = "qwen2.5:7b",
                     trace: bool = False) -> Agent:
    return Agent(_llm(model), build_xss_tools(session), system_prompt=XSS_PROMPT,
                 max_steps=6, time_limit_s=180, trace=trace)


def build_sqli_expert(model: str = "qwen2.5:7b", trace: bool = False) -> Agent:
    return Agent(_llm(model), build_sqli_tools(), system_prompt=SQLI_PROMPT,
                 max_steps=8, time_limit_s=180, trace=trace)


def build_idor_expert(model: str = "qwen2.5:7b", trace: bool = False) -> Agent:
    return Agent(_llm(model), build_idor_tools(), system_prompt=IDOR_PROMPT,
                 max_steps=6, time_limit_s=180, trace=trace)
