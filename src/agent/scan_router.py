"""LLMScanRouter — 스캔 우선순위·탐지기 선택을 LLM 이 판단 (상황 인지형 라우팅).

기존 오케스트레이터는 각 입력 지점의 vuln_hint 로 등록 탐지기를 '전부' 돌렸다(결정론 if).
공격 표면이 크고 예산(시간/스캔 횟수)이 제한될 때는, **어디를 어떤 탐지기로 먼저 볼지**
우선순위가 중요하다. 이 라우터는 입력 지점 요약을 LLM 에 주고 스캔 계획(순서+탐지기)을 받는다.

하이브리드(능동 크롤과 동일 철학):
  - LLM 은 **우선순위·탐지기 선택을 제안**한다.
  - 결정론 게이트가 유효성을 보장: 등록된 탐지기만 남기고, LLM 이 누락한 입력 지점은
    계획 끝에 덧붙여 **커버리지 손실이 없게** 한다(실제 컷은 오케스트레이터의 budget).
  - LLM 이 없거나 응답 파싱 실패 시 결정론 순서(vuln_hint 기반)로 폴백.

즉 LLM 은 '순서(우선순위)'를 정하고, budget 이 '어디까지 실행할지'를 정한다.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 웹 취약점 스캐너의 라우터다. 입력 지점(공격 표면) 목록을 보고, 제한된 "
    "예산 안에서 취약 가능성이 높은 순서로 **스캔 우선순위**와 각 지점에 돌릴 **탐지기**를 "
    "정한다. 사용 가능한 탐지기 중에서만 고른다. 반드시 아래 JSON 하나만 출력:\n"
    '{"plan": [{"index": <입력지점 번호>, "detectors": ["sqli"], "reason": "<짧은 이유>"}, ...]}\n'
    "우선순위가 높은 것부터 배열 앞에 둔다. 가능성이 낮으면 뒤로 미루되 임의로 빼지 마라.\n"
    "판단 힌트(참고용, 절대규칙 아님): \n"
    "- 인증/자격 필드(email, password, user, login, token, auth)는 SQLi 인증우회 가능성 높음.\n"
    "- 검색/필터 param(q, query, search, name, keyword, filter)은 SQLi·XSS 반영 가능성 높음.\n"
    "- 객체 id/참조(id, *_id, path_id, basket, order, user)는 IDOR 가능성 높음.\n"
    "- observed 값이 숫자면 숫자컨텍스트 주입, 문자열이면 문자열/LIKE 컨텍스트로 가늠.\n"
    "- param 이 비었거나(순수 엔드포인트), 정적자원/추적성 경로로 보이면 우선순위를 뒤로."
)


class LLMScanRouter:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False, max_llm_points: int = 40) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose          # True 면 LLM 의 판단 과정을 출력
        # LLM 에 한 번에 줄 입력점 상한(프롬프트 바운딩). 죽은 빈-param 엔드포인트까지
        # 통째로 주면 7b 컨텍스트(4096) 천장·CPU offload 로 느려지고 잘릴 수 있어, '스캔
        # 가능한 점'만 상한까지 보낸다. 나머지는 결정론 꼬리로 붙여 커버리지는 유지.
        self.max_llm_points = max_llm_points

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def plan(
        self, input_points: list[Any], detector_names: list[str]
    ) -> list[tuple[Any, list[str]]]:
        """입력 지점 → (지점, 돌릴 탐지기들) 우선순위 정렬 목록.

        LLM 제안을 등록 탐지기로 검증하고, 누락 지점은 뒤에 덧붙여 커버리지를 지킨다.
        LLM 불가 시 결정론 순서(hint 기반)로 폴백.
        """
        deterministic = [(ip, _hint_detectors(ip, detector_names)) for ip in input_points]
        if not self.available():
            self._log("[라우터] LLM 사용 불가 → 결정론(hint) 순서로 폴백")
            return deterministic

        # 바운딩: '스캔 가능한 점'(등록 탐지기 hint 보유)만 상한까지 LLM 에 보낸다. 죽은
        # 빈-param 엔드포인트는 오케스트레이터가 어차피 스킵하므로 라우팅 대상이 아니다.
        scannable = [ip for ip in input_points if _hint_detectors(ip, detector_names)]
        llm_points = scannable[:self.max_llm_points]
        if not llm_points:
            return deterministic

        self._log(f"[라우터] 입력 {len(input_points)}개 중 스캔가능 {len(scannable)}개 "
                  f"→ LLM 에 {len(llm_points)}개 라우팅 요청(상한 {self.max_llm_points})")
        advice = self._ask(llm_points, detector_names)
        if advice is None:
            self._log("[라우터] LLM 응답 파싱 실패 → 결정론(hint) 순서로 폴백")
            return deterministic

        self._log("[라우터] LLM 판단(우선순위 순):")
        ordered: list[tuple[Any, list[str]]] = []
        used: set[int] = set()          # llm_points 인덱스
        for rank, entry in enumerate(advice, 1):
            idx = entry.get("index")
            if not isinstance(idx, int) or idx < 0 or idx >= len(llm_points) or idx in used:
                self._log(f"    - (무시) 잘못된/중복 index={idx}")
                continue
            ip = llm_points[idx]
            proposed = entry.get("detectors") or []
            dets = [d for d in proposed if d in detector_names]
            dropped = [d for d in proposed if d not in detector_names]
            via = ""
            if not dets:  # LLM 이 탐지기를 안 줬으면 hint 기반으로 채움
                dets = _hint_detectors(ip, detector_names)
                via = " (LLM 미지정 → hint 보완)"
            if not dets:
                continue
            used.add(idx)
            ordered.append((ip, dets))
            reason = str(entry.get("reason") or "")
            self._log(f"    {rank}. [{ip.kind}] {ip.location} param={ip.param} "
                      f"→ {dets}{via}"
                      + (f"  ❌거부:{dropped}" if dropped else "")
                      + (f"  (이유: {reason})" if reason else ""))
        # 커버리지: 바운딩으로 뺀 꼬리 + LLM 이 누락한 점을 모두 뒤에 덧붙임(손실 방지).
        ordered_ids = {id(ip) for ip, _ in ordered}
        appended = []
        for ip in input_points:
            if id(ip) in ordered_ids:
                continue
            dets = _hint_detectors(ip, detector_names)
            if dets:
                ordered.append((ip, dets))
                appended.append(ip.location)
        if appended:
            self._log(f"[라우터] 커버리지 위해 뒤에 추가: {len(appended)}개")
        return ordered or deterministic

    def _ask(self, input_points: list[Any], detector_names: list[str]) -> list[dict] | None:
        user = ("사용 가능한 탐지기: " + ", ".join(detector_names) + "\n"
                "입력 지점:\n" + _format_points(input_points) +
                "\n스캔 계획을 JSON 으로 내라.")
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": user}]
            )
        except Exception:  # noqa: BLE001
            return None
        data = _parse_json(getattr(result, "content", "") or "")
        if not data or not isinstance(data.get("plan"), list):
            return None
        return data["plan"]


def _format_points(input_points: list[Any]) -> str:
    """입력 지점을 LLM 라우팅용으로 요약 — 단순 kind/param 을 넘어 '상황 신호'를 싣는다.

    method/관찰값(example_value)/본문 필드/출처(source)를 함께 줘서, LLM 이 '이 param 이
    숫자 id 라 IDOR·숫자SQLi', '검색 q 라 LIKE SQLi·XSS' 처럼 상황 인지로 우선순위를
    매기게 한다. (라우팅=탐색 전략. 판정은 여전히 결정론 게이트 몫.)
    """
    lines = []
    for i, ip in enumerate(input_points):
        extras = []
        if getattr(ip, "method", None) and ip.method != "GET":
            extras.append(f"method={ip.method}")
        ev = getattr(ip, "example_value", None)
        if ev not in (None, ""):
            extras.append(f"observed={str(ev)[:40]!r}")
        be = getattr(ip, "body_example", None)
        if be:
            extras.append(f"body_fields={list(be)[:6]}")
        src = getattr(ip, "source", "")
        if src:
            extras.append(f"src={src[:40]}")
        tail = ("  " + " ".join(extras)) if extras else ""
        lines.append(f"  [{i}] kind={ip.kind} {ip.location} param={ip.param or '(none)'} "
                     f"hint={ip.vuln_hint}{tail}")
    return "\n".join(lines)


def _hint_detectors(ip: Any, detector_names: list[str]) -> list[str]:
    """vuln_hint 중 등록된 탐지기만 (기존 결정론 규칙)."""
    return [vt for vt in ip.vuln_hint if vt in detector_names]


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
