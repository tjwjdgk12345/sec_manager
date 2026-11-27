"""PoC(최소 재현) 구성 및 실행 (9-10주차).

탐지된 Finding 으로부터 "사람이 바로 돌릴 수 있는 최소 재현"을 만든다.
탐지 단계에서 이미 성공한 페이로드/요청이 Finding.evidence 에 있으므로,
PoCRetriever 가 그걸 꺼내 재현 전략을 고르고 PoCGenerator 가 실행 가능한 형태(curl 등)로 만든다.
PoCRunner 는 HTTP 기반 PoC 를 시간·횟수 제한 하에 실제로 실행한다.

보안 메모: 재현 요청은 탐지 때 쓴 것과 동일한 비파괴 페이로드만 사용한다.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from ..core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS, Finding
from ..core.urls import set_query_param


@dataclass
class PoC:
    vuln_type: str
    method: str
    url: str                     # 페이로드가 적용된, 바로 실행 가능한 URL
    param: str
    payload: str
    curl: str                    # 사람이 복사해 쓸 수 있는 curl 명령
    headers: dict[str, str] = field(default_factory=dict)
    note: str = ""
    json_body: dict[str, Any] | None = None  # json_body: 전송할 JSON 본문(페이로드 포함)


def _url_with_param(url: str, param: str, value: str) -> str:
    return set_query_param(url, param, value)


class PoCRetriever:
    """Finding 에서 재현에 쓸 페이로드/요청을 꺼낸다 (탐지 때 성공한 것 그대로)."""

    @staticmethod
    def payload_for(finding: Finding) -> str:
        d = finding.evidence.detail or {}
        if finding.vuln_type == VULN_XSS:
            return d.get("payload", "")
        if finding.vuln_type == VULN_SQLI:
            # 멀티에이전트 경로가 실측한 '실제로 깬 페이로드'가 있으면(완성형 미부착 시) 우선 사용.
            # 단 직접치환 kind 에서만 — json_body/form_body 는 base+payload 로 합쳐지므로 제외(이중화 방지).
            pp = d.get("poc_payload")
            if pp and (finding.location or {}).get("kind", "query") in (
                    "query", "header", "cookie", "path_self", ""):
                return pp
            signals = d.get("signals", {})
            e = signals.get("error-based")
            b = signals.get("boolean-based")
            # 대표 신호에 맞는 재현 페이로드 선택
            if finding.signal == "error-based" and isinstance(e, dict):
                return "1" + e.get("probe", "'")  # 기준값 + 오류 프로브
            if isinstance(b, dict) and b.get("true_payload"):
                return b["true_payload"]
            if isinstance(e, dict) and e.get("probe"):
                return "1" + e["probe"]
            return "'"
        if finding.vuln_type == VULN_IDOR:
            return d.get("victim_id", "")
        return ""


class PoCGenerator:
    """재현 전략 → 실행 가능한 PoC (URL + curl)."""

    @staticmethod
    def build(finding: Finding, extra_headers: dict[str, str] | None = None) -> PoC:
        loc = finding.location
        url = loc.get("url", "")
        param = loc.get("param", "")
        method = loc.get("method", "GET")
        kind = loc.get("kind", "query")
        payload = PoCRetriever.payload_for(finding)
        headers = dict(extra_headers or {})
        json_body: dict[str, Any] | None = None

        if finding.vuln_type == VULN_IDOR:
            # IDOR 은 식별자를 바꿔 피해자 객체를 요청 (공격자 세션 헤더 필요)
            run_url = url
            note = "공격자(A) 세션 쿠키로 피해자 객체 URL 을 요청"
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            curl = f'curl -s{hdr} "{run_url}"'
        elif kind == "json_body":
            # JSON 본문의 해당 필드에 페이로드를 실어 POST/PUT/PATCH
            template = loc.get("body_template") or {}
            base = template.get(param, "1")
            json_body = dict(template)
            json_body[param] = f"{base}{payload}"
            run_url = url
            note = f"{param} 필드(JSON 본문)에 페이로드 주입"
            headers.setdefault("Content-Type", "application/json")
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            data = json.dumps(json_body, ensure_ascii=False)
            curl = f"curl -s -X {method}{hdr} -d '{data}' \"{run_url}\""
        elif kind == "form_body":
            # urlencoded 폼 본문의 해당 필드에 페이로드를 실어 POST (--data-urlencode 로
            # 각 필드를 안전하게 인코딩 → GET 쿼리 재현이 아니라 실제 본문 재현).
            template = loc.get("body_template") or {}
            base = template.get(param, "1")
            form_body = dict(template)
            form_body[param] = f"{base}{payload}"
            run_url = url
            note = f"{param} 필드(폼 본문, urlencoded)에 페이로드 주입"
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            data_args = " ".join(f'--data-urlencode "{k}={v}"'
                                 for k, v in form_body.items())
            curl = f"curl -s -X {method}{hdr} {data_args} \"{run_url}\""
        elif kind == "header":
            # 요청 헤더 값에 페이로드를 주입해 재현 (쿼리 파라미터가 아님).
            # payload 는 이미 기준값("1", SQLiDetector._base_value)+프로브 꼴이라
            # 그대로 헤더 값으로 쓴다(예: User-Agent: 1').
            run_url = url
            note = f"{param} 요청 헤더 값에 페이로드 주입"
            headers[param] = payload           # 주입 헤더를 전송 헤더에 포함 → PoCRunner 도 재현
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            curl = f'curl -s{hdr} "{run_url}"'
        elif kind == "cookie":
            # 쿠키 값에 페이로드를 주입해 재현 (-b). payload 는 이미 기준값+프로브 꼴.
            run_url = url
            note = f"{param} 쿠키 값에 페이로드 주입"
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            curl = f'curl -s{hdr} -b "{param}={payload}" "{run_url}"'
        else:
            run_url = _url_with_param(url, param, payload) if param else url
            note = f"{param} 파라미터에 페이로드 주입"
            hdr = "".join(f' -H "{k}: {v}"' for k, v in headers.items())
            curl = f'curl -s{hdr} "{run_url}"'

        return PoC(
            vuln_type=finding.vuln_type,
            method=method,
            url=run_url,
            param=param,
            payload=payload,
            curl=curl,
            headers=headers,
            note=note,
            json_body=json_body,
        )


@dataclass
class PoCResult:
    status: int | None
    elapsed_s: float
    body_excerpt: str
    error: str | None = None


class PoCRunner:
    """HTTP 기반 PoC 를 시간·횟수 제한 하에 실행 (비파괴 재현)."""

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def run(self, poc: PoC) -> PoCResult:
        t0 = time.monotonic()
        try:
            if poc.json_body is not None:
                r = requests.request(
                    poc.method or "POST", poc.url, json=poc.json_body,
                    headers=poc.headers, timeout=self.timeout,
                )
            else:
                r = requests.get(poc.url, headers=poc.headers, timeout=self.timeout)
            return PoCResult(
                status=r.status_code,
                elapsed_s=round(time.monotonic() - t0, 3),
                body_excerpt=r.text[:200].replace("\n", " "),
            )
        except Exception as exc:  # noqa: BLE001
            return PoCResult(status=None, elapsed_s=round(time.monotonic() - t0, 3),
                             body_excerpt="", error=str(exc)[:200])
