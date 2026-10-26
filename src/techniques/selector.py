"""기법 선택기 + 실행기 (하이브리드).

레지스트리의 '적용 가능한 기법' 중, LLM 이 상황(응답/맥락)을 보고 **시도 순서**를
제안한다. 그 순서대로 시도하되 **성공 판정은 각 기법의 결정론 검증**이 한다
(첫 성공에서 멈춤). LLM 이 없거나 실패하면 레지스트리 기본 순서로 폴백.

LLM 은 '무엇을/어떤 순서로'만, '성공 여부'는 결정론 — 환각/오탐 차단.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..core.finding import Finding
from .registry import Technique, TechniqueRegistry, TechniqueResult

_SYSTEM = (
    "너는 웹 취약점 익스플로잇 전략가다. 확인된 취약점과 적용 가능한 기법 목록을 보고, "
    "성공 가능성이 높은 순서로 시도 순서를 정한다. 사용 가능한 기법 이름 중에서만 고른다. "
    "반드시 아래 JSON 하나만 출력:\n"
    '{"order": ["<기법이름>", ...], "reason": "<짧은 근거>"}'
)


class TechniqueSelector:
    def __init__(self, registry: TechniqueRegistry | None = None,
                 client: Any = None, verbose: bool = False) -> None:
        self.registry = registry or TechniqueRegistry()
        self.client = client            # OllamaClient 류(.chat/.is_available) 또는 None
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def _order(self, finding: Finding, applicable: list[Technique]) -> list[Technique]:
        """LLM 이 시도 순서를 제안(검증은 각 기법 결정론). 실패 시 레지스트리 순서."""
        names = [t.name for t in applicable]
        if self.client is None or not _available(self.client) or len(applicable) < 2:
            return applicable
        loc = finding.location
        user = (
            f"취약점: {finding.vuln_type} / 신호 {finding.signal}\n"
            f"위치: {loc.get('method')} {loc.get('url')} (param {loc.get('param')}, "
            f"kind {loc.get('kind','query')})\n"
            f"증거: {json.dumps(finding.evidence.detail, ensure_ascii=False)[:300]}\n"
            "적용 가능한 기법:\n"
            + "\n".join(f"  - {t.name}: {t.description}" for t in applicable)
            + "\n시도 순서를 JSON 으로."
        )
        try:
            content = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": user}]).content
            data = _parse_json(content or "")
            order = data.get("order") if data else None
        except Exception:  # noqa: BLE001
            order = None
        if not isinstance(order, list):
            return applicable
        # LLM 제안 순서로 정렬 + 누락 기법은 뒤에(커버리지 유지)
        picked = [self.registry.by_name(n) for n in order if n in names]
        picked = [t for t in picked if t is not None]
        for t in applicable:
            if t not in picked:
                picked.append(t)
        self._log(f"[선택기] 순서: {[t.name for t in picked]}")
        return picked

    def exploit(self, finding: Finding, session=None, delay: float = 0.0) -> TechniqueResult:
        """적용 가능 기법을 (LLM 순서로) 시도, 첫 성공 반환. 성공 시 finding 에 PoC 기록."""
        applicable = self.registry.applicable(finding)
        if not applicable:
            return TechniqueResult("none", False, "적용 가능한 기법 없음")
        for t in self._order(finding, applicable):
            self._log(f"[시도] {t.name}")
            res = t.attempt(finding, session=session, delay=delay)
            if res.success:
                if res.poc:
                    finding.evidence.detail["complete_poc"] = res.poc
                self._log(f"  → 성공: {res.summary}")
                return res
            self._log(f"  → 실패: {res.summary}")
        return TechniqueResult("none", False, "모든 적용 기법 실패")


def _available(client: Any) -> bool:
    try:
        return client.is_available()
    except Exception:  # noqa: BLE001
        return False


def _parse_json(text: str) -> dict | None:
    m = re.search(r"\{.*\}", text, re.DOTALL)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None
