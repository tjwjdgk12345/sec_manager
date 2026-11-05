"""LLMNavAdvisor — LLM 이 '콘텐츠 쓰기 폼이 있을 법한 라우트'를 제안(크롤 확장).

PageExplorer 는 링크를 따라가며 크롤하지만, SPA 는 링크 없이 라우터로만 닿는 뷰(#/contact
피드백, #/complain, #/privacy-security 등)가 많아 **폼까지 도달을 못 한다**. 그래서 저장형
XSS·본문 IDOR 의 쓰기 지점이 노출되지 않는다. 이 자문은 이미 발견된 라우트/경로를 보고,
**콘텐츠 제출 폼이 있을 법한 라우트**를 추가로 제안한다 → 크롤러가 방문해 FormExerciser 가
제출(= 숨은 쓰기 API 유발) → 표면 노출.

하이브리드(불변식): LLM 은 '어디를 방문할지'만 제안한다. 실제 제출은 FormExerciser 의 안전
게이트(파괴적 버튼 거부)가, 취약 판정은 결정론 탐지기가 한다. 없는 라우트는 빈 페이지로
끝나므로 과대제안은 안전(부하만). 바운드: 라우트 요약만 상한까지. 인가된 대상 전용.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 웹 크롤 보조자다. 아래는 한 SPA 에서 지금까지 발견한 라우트/경로다. 여기에 더해, "
    "**사용자 콘텐츠를 제출하는 폼**(피드백/문의/불만/리뷰/댓글/프로필수정 등)이 있을 법한 "
    "라우트를 추가로 제안하라. 목적은 그 폼을 제출해 숨은 쓰기 API 를 드러내는 것이다. 확실치 "
    "않아도 제안 가능(없으면 빈 페이지로 끝난다). 반드시 아래 JSON 하나만 출력:\n"
    '{"routes":[{"route":"#/contact","why":"피드백 폼"},{"route":"#/complain","why":"불만"}]}\n'
    "- route 는 해시 라우트(#/...) 또는 앱 내부 경로(/...).\n"
    "- 로그인/검색/정적 페이지처럼 '콘텐츠 제출'과 무관한 건 제안하지 마라. 최대 8개."
)

_ROUTE = re.compile(r"^(#/[A-Za-z0-9_\-/]+|/[A-Za-z0-9_\-/]+)$")


class LLMNavAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False, max_routes: int = 8) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose
        self.max_routes = max_routes

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def propose(self, known_urls: list[str], base_url: str) -> list[str]:
        """이미 아는 URL 목록 → LLM 이 제안한 '방문할 라우트' 절대 URL 목록(과대제안)."""
        if not self.available():
            return []
        known_routes = _routes_of(known_urls)
        summary = "[발견된 라우트/경로]\n" + "\n".join("  " + r for r in known_routes[:40])
        self._log("[내비자문] LLM 에 방문 라우트 제안 요청...")
        routes = self._ask(summary)
        if not routes:
            return []
        base = base_url.split("#")[0].rstrip("/")
        known_set = set(known_routes)
        out: list[str] = []
        seen: set[str] = set()
        for r in routes:
            route = str(r.get("route") or "").strip()
            if not _ROUTE.match(route) or route in known_set or route in seen:
                continue
            seen.add(route)
            url = (base + "/" + route) if route.startswith("#/") else (base + route)
            out.append(url)
            if len(out) >= self.max_routes:
                break
        self._log(f"[내비자문] 방문 라우트 {len(out)}개 제안")
        return out

    def _ask(self, summary: str) -> list[dict] | None:
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": summary + "\n방문할 라우트를 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return None
        data = _parse_json(getattr(result, "content", "") or "")
        if not data or not isinstance(data.get("routes"), list):
            return None
        return data["routes"]


def _routes_of(urls: list[str]) -> list[str]:
    """URL 목록에서 라우트/경로 표현만 뽑아 요약(해시 라우트 우선, 중복 제거)."""
    out: list[str] = []
    seen: set[str] = set()
    for u in urls or []:
        if not isinstance(u, str):
            continue
        if "#/" in u:
            r = "#/" + u.split("#/", 1)[1].split("?", 1)[0]
        else:
            path = u.split("://", 1)[-1]
            path = "/" + path.split("/", 1)[1] if "/" in path else "/"
            r = path.split("?", 1)[0]
        if r and r not in seen:
            seen.add(r)
            out.append(r)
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
