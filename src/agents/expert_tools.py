"""전문가 에이전트용 원시 관측 도구 (프리미티브).

멀티에이전트 설계의 핵심: 도구는 "취약하다/아니다" 판정을 돌려주지 않고,
**관측값(반영됐나·오류났나·응답 길이/시간·상태코드)**만 돌려준다.
그 관측을 보고 "다음에 뭘 시도할지, 취약한지"를 판단하는 건 LLM(전문가)의 몫이다.

  - xss_probe  : 주어진 '컨텍스트 탈출 접두(prefix)' + 표준 실행 프로브를 주입하고
                 DOM 파싱/스크립트 실행 여부를 관측 (브라우저 세션 필요)
  - sql_probe  : 주어진 값을 파라미터에 넣어 보내고 상태/길이/오류/시간을 관측
  - http_as    : 주어진 쿠키 토큰으로 URL 을 요청해 상태/길이/본문 일부를 관측 (IDOR용)
"""

from __future__ import annotations

import time
import uuid
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from ..agent.tools import ToolRegistry
from ..detectors.sqli import _DB_ERRORS


def _url_with_param(url: str, param: str, value: str) -> str:
    p = urlsplit(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    q[param] = value
    return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))


# --- XSS 전문가 도구 --------------------------------------------------------

def build_xss_tools(session: Any) -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        name="xss_probe",
        description=(
            "반영 위치의 컨텍스트를 깨기 위한 '접두 문자열(prefix)'을 주면, 그 뒤에 "
            "고유 태그와 실행 프로브(img onerror)를 붙여 주입하고 결과를 관측한다. "
            "reflected(응답에 등장), dom_parsed(태그로 파싱됨), executed(스크립트 실행됨)를 돌려준다. "
            "다양한 prefix(빈문자열, \", ', \"'>, </title> 등)를 시도해 실행을 유도하라."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "prefix": {"type": "string", "description": "컨텍스트 탈출용 접두 문자열"},
            },
            "required": ["url", "param", "prefix"],
        },
    )
    def xss_probe(url: str, param: str, prefix: str) -> dict[str, Any]:
        marker = uuid.uuid4().hex[:8]
        tag = "xp" + marker
        prop = "__" + marker
        payload = f"{prefix}<{tag}></{tag}><img src=x onerror=window.{prop}=1>"
        try:
            session.get(_url_with_param(url, param, payload))
            time.sleep(0.5)
            d = session.driver
            parsed = d.execute_script(f"return document.getElementsByTagName('{tag}').length;")
            executed = d.execute_script(f"return window.{prop}||0;")
            src = d.page_source or ""
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:160]}
        return {
            "prefix": prefix,
            "reflected": marker in src or tag in src,
            "dom_parsed": bool(parsed),
            "executed": bool(executed),
        }

    return reg


# --- SQLi 전문가 도구 -------------------------------------------------------

def build_sqli_tools() -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        name="sql_probe",
        description=(
            "쿼리 파라미터에 주어진 값을 넣어 요청하고 관측값을 돌려준다: status(상태코드), "
            "length(본문 길이), elapsed_ms(응답시간), db_error(DB 오류 문자열 감지 여부), "
            "body_excerpt(본문 일부). 기준값과 변형값(예: 1, 1', \"1 AND 1=1\", \"1 AND 1=2\", "
            "공백을 /**/로 바꾼 변형)을 보내 비교하라."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "param": {"type": "string"},
                "value": {"type": "string", "description": "파라미터에 넣을 값/페이로드"},
            },
            "required": ["url", "param", "value"],
        },
    )
    def sql_probe(url: str, param: str, value: str) -> dict[str, Any]:
        full = _url_with_param(url, param, value)
        t0 = time.monotonic()
        try:
            r = requests.get(full, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:160]}
        low = r.text.lower()
        hit = next((s for s in _DB_ERRORS if s in low), None)
        return {
            "value": value,
            "status": r.status_code,
            "length": len(r.text),
            "elapsed_ms": int((time.monotonic() - t0) * 1000),
            "db_error": hit,
            "body_excerpt": r.text[:120].replace("\n", " "),
        }

    return reg


# --- IDOR 전문가 도구 -------------------------------------------------------

def build_idor_tools() -> ToolRegistry:
    reg = ToolRegistry()

    @reg.register(
        name="http_as",
        description=(
            "주어진 쿠키 토큰으로 URL 을 GET 요청해 관측값을 돌려준다: status, length, "
            "body_excerpt. 같은 객체 URL 을 서로 다른 계정 토큰으로 요청해 비교하라 "
            "(공격자 토큰으로 피해자 객체가 나오면 IDOR)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "token": {"type": "string", "description": "쿠키 token 값 (예: tokenA / tokenB)"},
            },
            "required": ["url", "token"],
        },
    )
    def http_as(url: str, token: str) -> dict[str, Any]:
        try:
            r = requests.get(url, cookies={"token": token}, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:160]}
        return {
            "token": token,
            "status": r.status_code,
            "length": len(r.text),
            "body_excerpt": r.text[:160].replace("\n", " "),
        }

    return reg
