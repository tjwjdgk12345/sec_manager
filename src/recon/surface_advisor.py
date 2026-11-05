"""LLMSurfaceAdvisor — LLM 이 '정규식이 놓친 쓰기 표면'을 REST 의미 추론으로 제안.

정규식(js_analyzer)은 엔드포인트 문자열은 잘 뽑지만, 그게 **무엇을 받는 쓰기 지점인지**는
모른다. 예) 주스숍 `/api/Feedbacks` 는 번들에 리터럴로 있어 엔드포인트로 수집되지만, 본문
필드(comment 등)를 몰라 **빈-param 死엔드포인트**로 남아 스캔에서 스킵된다. LLM 은 발견된
엔드포인트/라우트 목록을 보고 "이건 피드백 컬렉션 → POST {comment,rating}", "리뷰 → message"
처럼 **쓰기 엔드포인트+필드 의미**를 추론한다 → json_body 쓰기 입력점으로 승격.

하이브리드(불변식): LLM 은 **후보를 제안**할 뿐, 취약 여부 '확정'은 결정론 탐지기/게이트가
한다. 존재하지 않는 경로/필드는 프로빙(404)·게이트에서 걸러지므로 과대제안은 안전.

바운딩(7b 현실): 원시 미니파이 JS 를 통째로 주지 않는다 — 정규식이 **1차 추출한 구조화
요약**(엔드포인트/라우트/관찰된 쓰기)만 상한까지 줘서 프롬프트를 작게 유지(컨텍스트 천장).
인가된 대상 전용.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .profile import InputPoint

_SYSTEM = (
    "너는 웹 정찰 보조자다. 아래는 한 웹앱에서 '정적 분석으로 발견한 엔드포인트/라우트/관찰된 "
    "쓰기' 요약이다. 여기서 **사용자 콘텐츠를 저장할 법한 쓰기 엔드포인트**(POST/PUT/PATCH)를 "
    "추론해, 각 엔드포인트가 받을 **본문 필드**를 제안하라. 목적은 SQLi·저장형 XSS·본문 IDOR "
    "프로빙 대상 확보다. 존재 확실치 않아도 제안 가능(결정론 프로빙이 거른다). 반드시 아래 "
    "JSON 하나만 출력:\n"
    '{"writes":[{"path":"/api/Feedbacks","method":"POST","fields":["comment","rating"],'
    '"why":"피드백 쓰기"}]}\n'
    "- path 는 앱 내부 경로(/ 로 시작). 가능하면 발견된 엔드포인트 목록의 것을 쓰고, 없으면 "
    "그 컬렉션의 흔한 REST 형제를 제안.\n"
    "- fields 는 자유 텍스트/소유자 필드 이름(comment, message, name, description, author, "
    "userId 등). 1~5개.\n"
    "- 로그인/검색/정적자원처럼 '저장'과 무관한 건 제안하지 마라."
)

# 쓰기 제안 검증용
_INTERNAL = re.compile(r"^/[A-Za-z0-9_\-/.{}]+$")
_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]{0,40}$")
_WRITE_METHODS = {"POST", "PUT", "PATCH"}


class LLMSurfaceAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False, max_endpoints: int = 40,
                 max_proposals: int = 12) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose
        self.max_endpoints = max_endpoints      # LLM 에 줄 엔드포인트 요약 상한(프롬프트 바운드)
        self.max_proposals = max_proposals      # 수용할 제안 수 상한(부하 보호)

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def propose(self, profile: Any, base_url: str = "") -> list[InputPoint]:
        """정찰 프로파일 → LLM 이 추론한 '쓰기 입력점'(json_body) 목록(과대제안, 게이트가 확정)."""
        if not self.available():
            return []
        summary = _summarize(profile, self.max_endpoints)
        if not summary.strip():
            return []
        self._log("[표면자문] LLM 에 쓰기 표면 추론 요청...")
        writes = self._ask(summary)
        if not writes:
            self._log("[표면자문] 제안 없음/파싱 실패")
            return []
        # 이미 아는 json_body/form_body 쓰기는 중복 제외
        known = {(ip.location, ip.param) for ip in getattr(profile, "input_points", [])
                 if ip.kind in ("json_body", "form_body")}
        out: list[InputPoint] = []
        seen: set[tuple[str, str]] = set()
        for w in writes:
            path = str(w.get("path") or "").strip()
            method = str(w.get("method") or "POST").upper()
            fields = [f for f in (w.get("fields") or []) if isinstance(f, str) and _FIELD.match(f)]
            if not (_INTERNAL.match(path) and method in _WRITE_METHODS and fields):
                continue
            fields = fields[:5]
            body = {f: "" for f in fields}
            for f in fields:
                key = (path, f)
                if key in known or key in seen:
                    continue
                seen.add(key)
                out.append(InputPoint(
                    kind="json_body", method=method, location=path, param=f,
                    source="llm-surface", vuln_hint=["sqli"], body_example=dict(body)))
                if len(out) >= self.max_proposals:
                    break
            if len(out) >= self.max_proposals:
                break
        self._log(f"[표면자문] LLM 쓰기 입력점 {len(out)}개 제안(과대제안 — 게이트가 확정)")
        return out

    def _ask(self, summary: str) -> list[dict] | None:
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": summary + "\n쓰기 표면을 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return None
        data = _parse_json(getattr(result, "content", "") or "")
        if not data or not isinstance(data.get("writes"), list):
            return None
        return data["writes"]


def _summarize(profile: Any, max_endpoints: int) -> str:
    """프로파일을 LLM 추론용 구조화 요약으로(원시 JS 아님 — 바운드)."""
    ips = getattr(profile, "input_points", []) or []
    endpoints: list[str] = []
    seen: set[str] = set()
    writes_obs: list[str] = []
    routes: list[str] = []
    for ip in ips:
        loc = ip.location or ""
        if ip.kind in ("json_body", "form_body"):
            writes_obs.append(f"{ip.method} {loc} field={ip.param}")
        elif "#/" in loc and loc not in seen:
            seen.add(loc); routes.append(loc)
        elif loc and loc not in seen:
            seen.add(loc); endpoints.append(f"{loc} (param={ip.param or '-'})")
    lines = ["[발견된 엔드포인트]"]
    lines += ["  " + e for e in endpoints[:max_endpoints]]
    if routes:
        lines.append("[SPA 라우트]")
        lines += ["  " + r for r in routes[:15]]
    if writes_obs:
        lines.append("[관찰된 쓰기(이미 아는 것)]")
        lines += ["  " + w for w in writes_obs[:15]]
    return "\n".join(lines)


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
