"""LLMVerdictAdvisor — 결정론 확정건을 LLM 이 교차검토(판정층, 보수적·가산적).

프로젝트 불변식: 취약 '확정'의 권한은 결정론 게이트다(0 FP). 이 층은 그걸 **대체하지 않고**,
확정된 finding 의 증거를 LLM 이 2차 검토해 **FP 의심만 플래그**한다:
  - LLM 은 미확정을 확정으로 올리지 못한다(FP 생성 불가).
  - LLM 은 확정을 삭제하지 못한다(FN 생성 불가 — LLM 환각으로 실취약 날리기 방지).
  - 할 수 있는 건 '의심' 플래그 + 신뢰도 강등뿐 → 사람이 엣지/플래키 건을 보게 한다.

즉 결정론 확정은 그대로 두되, `sqli:to`(오픈리다이렉트 플래키 FP) 같은 걸 "⚠️ LLM 검토"로
표시한다. 효과는 **FP 를 줄이는 방향으로만** 작용(0 FP 보존·개선). 배치 1콜, 7b 가볍다.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 보안 판정 검토자다. 아래는 결정론 스캐너가 '확정'한 웹 취약점과 그 증거다. 각 항목이 "
    "**진짜 취약**인지, 아니면 **오탐 의심**(이스케이프된 반영, SQL 이 아닌 일반 500/차단 페이지, "
    "공개 데이터라 IDOR 아님, 리다이렉트 검증 오류 등)인지 증거만 보고 판단하라. 너는 확정을 "
    "'생성'하거나 '삭제'할 수 없다 — 의심이면 플래그만 한다. 반드시 아래 JSON 하나만 출력:\n"
    '{"reviews":{"0":{"agree":true,"concern":""},'
    '"1":{"agree":false,"concern":"응답이 SQL 오류가 아니라 리다이렉트 검증 406로 보임"}}}\n'
    "- agree=true 는 '진짜 취약에 동의', false 는 'FP 의심'. concern 은 의심 사유(짧게).\n"
    "- 증거가 명확한 취약 신호(SQL 오류문자열·스크립트 실행·교차 데이터)면 agree=true."
)


class LLMVerdictAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def review(self, findings: list[Any]) -> dict:
        """확정 finding 목록 → {idx: {"agree": bool, "concern": str}}. 불가/실패 시 {}."""
        if not findings or not self.available():
            return {}
        lines = []
        for i, f in enumerate(findings):
            loc = f.location or {}
            ev = f.evidence
            excerpt = (getattr(ev, "response_excerpt", "") or "")[:200]
            sig_detail = str((getattr(ev, "detail", {}) or {}).get("signals", ""))[:200]
            lines.append(
                f"  [{i}] {getattr(f, 'vuln_type', '?')} signal={getattr(f, 'signal', '')} "
                f"{loc.get('method', '')} {loc.get('url', '')} param={loc.get('param', '')}\n"
                f"       증거: {excerpt}\n"
                f"       신호: {sig_detail}")
        self._log("[판정검토] LLM 에 확정건 2차 검토 요청...")
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": "확정 취약점:\n" + "\n".join(lines) +
                  "\n검토를 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return {}
        data = _parse_json(getattr(result, "content", "") or "")
        if not isinstance(data, dict):
            return {}
        n = len(findings)
        out: dict[int, dict] = {}
        for k, v in (data.get("reviews") or {}).items():
            try:
                idx = int(k)
            except (TypeError, ValueError):
                continue
            if 0 <= idx < n and isinstance(v, dict):
                out[idx] = {"agree": bool(v.get("agree", True)),
                            "concern": str(v.get("concern") or "")[:200]}
        return out


def apply_reviews(candidates: list[Any], reviews: dict, downgrade: float = 0.6) -> int:
    """검토 결과를 candidate.finding 에 반영 — '의심'건만 신뢰도 강등 + 검토 플래그.

    확정(verified)·finding 존재는 그대로 둔다(결정론 권한). LLM 은 의심 주석과 신뢰도
    하향만 한다. 플래그된 건수를 반환(측정용). LLM 이 FP 를 못 만들고 실취약을 못 지운다.
    """
    flagged = 0
    for i, c in enumerate(candidates):
        r = reviews.get(i)
        if not r or r.get("agree", True):
            continue
        f = c.finding
        concern = r.get("concern") or "FP 의심"
        try:
            f.confidence = round(float(f.confidence) * downgrade, 2)
        except Exception:  # noqa: BLE001
            pass
        f.llm_flagged = True            # 리포트/트리아지가 참고
        f.llm_concern = concern
        note = getattr(f, "verify_note", "") or ""
        f.verify_note = (note + f"  ⚠️ LLM 검토: 가능한 FP — {concern}").strip()
        flagged += 1
    return flagged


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
