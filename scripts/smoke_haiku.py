# -*- coding: utf-8 -*-
"""Haiku 어댑터 스모크 테스트 — 아주 싼 호출 2개로 (1)텍스트 (2)툴콜 왕복 확인.
.env 의 ANTHROPIC_API_KEY 를 코드가 로드한다(이 스크립트는 키를 출력하지 않음)."""
import sys, io, os
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.llm.client import AnthropicClient, OllamaClient

c = AnthropicClient(model="claude-haiku-5-5", max_tokens=256)
if not c.is_available():
    print("XX ANTHROPIC_API_KEY 미설정 — .env 에 키를 넣어주세요(이 스크립트는 키를 안 봅니다).")
    sys.exit(1)

# (1) 텍스트 생성
r1 = c.generate("한국어로 딱 'OK' 한 단어만 답해.", system="간결하게.")
print("1) generate ->", repr(r1.strip()[:40]))

# (2) 툴콜 왕복 (sql_probe 흉내 도구)
tools = [{"type": "function", "function": {
    "name": "ping", "description": "숫자 n 을 받아 그대로 돌려준다",
    "parameters": {"type": "object", "properties": {"n": {"type": "integer"}}, "required": ["n"]}}}]
res = c.chat([{"role": "system", "content": "도구가 있으면 반드시 도구를 호출하라."},
             {"role": "user", "content": "ping 도구를 n=7 로 호출해."}], tools=tools)
print("2) tool_calls ->", [(t.name, t.arguments) for t in res.tool_calls], "| text:", repr(res.content[:30]))

u = OllamaClient.usage()
print(f"usage: prompt={u['prompt']} completion={u['completion']} calls={u['calls']}")
print("OK — 어댑터 정상" if (r1 and res.tool_calls) else "△ 일부 응답 비정상(확인 필요)")
