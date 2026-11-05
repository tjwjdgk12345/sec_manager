"""LLMPayloadAdvisor — 표준 페이로드가 막혔을 때 LLM 이 문맥 맞춤 변이를 제안(①).

SQLiDetector 는 고정 페이로드 셋(따옴표/주석/표현변형)으로 탐지한다. 그런데 주입점이
특이한 쿼리 구조(`'))` 로 닫아야 함)이거나 WAF 가 공백/따옴표를 거르면, 고정 셋이 '반응은
있는데(상태변화·에러) 확정은 못 하는' 롱테일에 걸린다. 이때 LLM 이 응답 맥락을 보고 대안
페이로드(다른 닫기·주석·우회)를 제안한다.

하이브리드(불변식): LLM 은 **페이로드 문자열만** 준다. 취약 '확정'은 SQLiDetector 의 결정론
게이트(_error_hits 의 SQL 오류 시그니처 / 불리언 차등)가 그대로 한다 — 변이가 실제 SQL
오류를 새로 유발할 때만 finding. 즉 **LLM 이 오탐을 만들 수 없다**(0 FP 보존). 바운드: 표준이
'반응했으나 미확정'일 때만 호출(매 프로브 아님), 제안 수 상한.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 SQL 인젝션 보조자다. 한 파라미터에 따옴표 프로브를 넣었더니 앱이 '반응'(상태변화/"
    "에러)했지만 표준 페이로드로는 확정을 못 했다. 아래 응답 맥락을 보고, **주입 컨텍스트를 "
    "깨고 나올 대안 SQLi 페이로드 꼬리(suffix)**를 제안하라. 다양한 닫기(`'`, `')`, `'))`, "
    "`\"`), 주석(`-- `, `#`, `/**/`), 공백우회(`/**/`, `%0a`), 숫자/문자열 컨텍스트를 고려. "
    "기준값 뒤에 이어붙일 꼬리만, 설명 없이. 반드시 아래 JSON 하나만 출력:\n"
    '{"payloads":["\') OR 1=1-- ","\')) OR (\'1\'=\'1","/**/OR/**/1=1-- "]}\n'
    "- 파괴적 구문(DROP/DELETE/UPDATE/INSERT)·시간지연 남발 금지. 읽기/구조 깨기 위주. 최대 6개."
)

_DESTRUCTIVE = re.compile(r"\b(drop|delete|update|insert|truncate|alter|shutdown)\b", re.IGNORECASE)


class LLMPayloadAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False, max_payloads: int = 6) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose
        self.max_payloads = max_payloads

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def mutate(self, context: dict) -> list[str]:
        """응답 맥락 → 대안 SQLi 페이로드 꼬리 목록(파괴적 제외, 상한). LLM 제안만 — 확정은 게이트."""
        ctx = (f"기준 상태코드: {context.get('base_status')}\n"
               f"프로브 상태코드: {context.get('probe_status')}\n"
               f"응답 발췌: {str(context.get('snippet',''))[:240]}")
        self._log("[페이로드자문] LLM 에 변이 요청...")
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": ctx + "\n대안 페이로드를 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return []
        data = _parse_json(getattr(result, "content", "") or "")
        if not data or not isinstance(data.get("payloads"), list):
            return []
        out: list[str] = []
        seen: set[str] = set()
        for p in data["payloads"]:
            if not isinstance(p, str) or not p.strip():
                continue
            p = p.strip("\r\n")     # 개행만 제거 — '-- '처럼 의미있는 끝 공백은 보존(주석 깨짐 방지)
            if _DESTRUCTIVE.search(p) or p in seen:   # 파괴적 구문 거부(안전 게이트)
                continue
            seen.add(p)
            out.append(p)
            if len(out) >= self.max_payloads:
                break
        self._log(f"[페이로드자문] 변이 {len(out)}개(파괴적 제외)")
        return out


def _parse_json(text: str) -> dict | None:
    if not text:
        return None
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
