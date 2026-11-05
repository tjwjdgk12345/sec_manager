"""LLMTriageAdvisor — 결정론 게이트가 '확정 못 하고 버린' near-miss 를 LLM 이 검토(FN 티어).

왜 이 방향인가(판정층의 교훈):
  이전 판정층은 **결정론이 '확정'한 것(0 FP)을 LLM 이 재의심**했다. 게이트가 이미 0 FP 를
  보장하므로 거의 무의미했다. 0 FP 로 빡세게 튜닝한 탐지기의 진짜 약점은 FP 가 아니라
  **FN(놓친 취약점)**. 그래서 이 층은 **반대쪽**을 본다: 결정론이 '반응은 감지했으나 확정
  시그니처 미달'로 **버린 near-miss** 를 LLM 이 검토해, 사람이 수동 확인할 가치가 있는지 판단.

이 티어에서는 **LLM 이 1차 판단자**다(사이드킥이 아니라). 다만 두 가지 안전장치를 둔다:
  1. **가시성 비게이트**: near-miss 는 전부 리포트에 노출한다 — LLM 은 '순위·라벨'만 매기고,
     '숨기는' 권한은 없다. (7b 가 실제 FN 을 '잡음'으로 묻어버리는 것을 방지.)
  2. **self-consistency 다수결**: 7b 단발 판정은 런마다 흔들린다(실측). time-based 를 재측정으로
     고쳤듯, 7b 도 **N회 샘플 → 다수결**로 안정화한다(분산 제거). 체계적 편향은 프롬프트로 완화.

불변식(0 FP 보존): LLM 은 near-miss 만 본다(확정 finding 입력 불가). near-miss 를 '확정'으로
올리지 못한다 — '검토 필요(미확정)' 라벨·사유만. 확정 티어(0 FP)는 결정론 전용 그대로.
배치 1콜 × N 샘플, 7b 가볍다. 인가된 대상 전용.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 보안 트리아지 판단자다. 아래는 스캐너가 '반응은 감지했으나 확정(0 FP 게이트)에는 "
    "못 미친' near-miss 목록이다(상태변화/에러성 응답은 있었지만 SQL 오류 시그니처 등 확정 "
    "신호가 없었음). 각 항목이 **SQL 주입 등 실제 취약일 가능성이 있어 사람이 수동 확인할 "
    "가치가 있는지**(worth_review=true), 아니면 **SQL 과 무관한 잡음**인지(false) 증거로 판단하라.\n"
    "다음은 **명백한 비-SQL 잡음 → worth_review=false** 로 하라:\n"
    "- 소켓/웹소켓 프로토콜 오류(예: 'Unsupported protocol version', 'Transport unknown').\n"
    "- 인증/인가 오류(예: 'Unauthorized', 'No Authorization header', 401/403).\n"
    "- 라우팅 404 'Not Found', 또는 입력검증 400 중 메시지가 형식/파라미터/프로토콜 문제로 "
    "SQL 과 무관한 경우.\n"
    "다음은 **worth_review=true** 로 올려라:\n"
    "- DB/SQL 을 시사하는 신호(SQL/구문/쿼리 관련 오류 문자열 일부, 따옴표에서 500 등).\n"
    "- '정상값엔 200인데 구조 프로브(따옴표)에만 5xx' 처럼 SQL 주입이 그럴듯한 불명확한 서버오류.\n"
    "원칙: **비-SQL 임이 분명하면 false, SQL 가능성이 보이면 true.** 반드시 아래 JSON 하나만 출력:\n"
    '{"reviews":{"0":{"worth_review":true,"guess":"blind sqli","reason":"구조 프로브에만 500, '
    '정상값엔 200"},"1":{"worth_review":false,"guess":"","reason":"socket.io 프로토콜 오류 — SQL 무관"}}}\n'
    "- worth_review=true=수동 검토 권장, false=잡음. guess=의심 유형(짧게), reason=근거(짧게)."
)


class LLMTriageAdvisor:
    def __init__(self, client: Any = None, model: str = "qwen2.5:7b",
                 verbose: bool = False, max_items: int = 30, samples: int = 3) -> None:
        if client is None:
            from ..llm.client import OllamaClient
            client = OllamaClient(model=model)
        self.client = client
        self.verbose = verbose
        self.max_items = max_items      # 한 번에 LLM 에 줄 near-miss 상한(프롬프트 바운드)
        self.samples = samples          # self-consistency 샘플 수(다수결) — 홀수 권장

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def triage(self, near_misses: list[Any], samples: int | None = None) -> dict:
        """near-miss 목록 → {idx: {worth_review, guess, reason, votes}}.

        self-consistency: 같은 프롬프트를 N회 샘플(기본 temperature>0 로 변동) → 항목별
        worth_review 다수결. 단발 플립을 제거해 리포트 재현성을 확보한다(분산↓). 불가/실패 시 {}.
        """
        if not near_misses or not self.available():
            return {}
        items = near_misses[:self.max_items]
        n_samp = self.samples if samples is None else samples
        n_samp = max(1, n_samp)
        self._log(f"[트리아지] near-miss {len(items)}건 × {n_samp}샘플 다수결...")

        collected: list[dict] = []
        for s in range(n_samp):
            d = self._ask_once(items)
            if d:
                collected.append(d)
        if not collected:
            self._log("[트리아지] 유효 응답 없음")
            return {}

        out: dict[int, dict] = {}
        for i in range(len(items)):
            per = [d[i] for d in collected if i in d]
            if not per:
                continue
            yes = sum(1 for v in per if v["worth_review"])
            total = len(per)
            worth = yes * 2 > total                      # 과반 다수결
            side = [v for v in per if v["worth_review"] == worth]
            rep = side[0] if side else per[0]            # 다수측 대표 사유
            out[i] = {"worth_review": worth, "votes": f"{yes}/{total}",
                      "guess": rep.get("guess", ""), "reason": rep.get("reason", "")}
        return out

    def _ask_once(self, items: list[Any]) -> dict | None:
        """한 번 샘플 → {idx: {worth_review, guess, reason}} (검증·클램프됨)."""
        lines = []
        for i, f in enumerate(items):
            loc = f.location or {}
            ev = f.evidence
            nm = (getattr(ev, "detail", {}) or {}).get("near_miss", {})
            # 정제된 핵심 한 줄(summary) 우선 — raw 본문은 7b 가 신호를 묻힌다.
            core = nm.get("summary") or (getattr(ev, "response_excerpt", "") or "")
            lines.append(
                f"  [{i}] {getattr(f, 'vuln_type', '?')} "
                f"{loc.get('method', '')} {loc.get('url', '')} param={loc.get('param', '')}\n"
                f"       반응: 상태 {nm.get('base_status')}→{nm.get('status')} "
                f"probe={nm.get('probe')!r}\n"
                f"       응답(핵심): {str(core)[:160]}")
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": "near-miss 목록:\n" + "\n".join(lines) +
                  "\n트리아지를 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return None
        data = _parse_json(getattr(result, "content", "") or "")
        if not isinstance(data, dict):
            return None
        n = len(items)
        out: dict[int, dict] = {}
        for k, v in (data.get("reviews") or {}).items():
            try:
                idx = int(k)
            except (TypeError, ValueError):
                continue
            if 0 <= idx < n and isinstance(v, dict):
                out[idx] = {"worth_review": bool(v.get("worth_review", False)),
                            "guess": str(v.get("guess") or "")[:120],
                            "reason": str(v.get("reason") or "")[:200]}
        return out


def apply_triage(near_misses: list[Any], triage: dict) -> int:
    """트리아지 결과를 near-miss 에 기록한다 — evidence.detail['triage'] 에 주석(투표 포함).

    near-miss 자체를 '확정'으로 바꾸지 않는다(그런 경로가 없다). worth_review=True 인 것만
    승격(검토필요)으로 표시하고, 승격 건수를 반환한다. 확정 finding 과는 무관(near_misses
    리스트만 만짐) → 0 FP 불변.
    """
    promoted = 0
    for i, nm in enumerate(near_misses):
        r = triage.get(i)
        if not r:
            continue
        detail = nm.evidence.detail if nm.evidence and nm.evidence.detail is not None else {}
        detail["triage"] = {"worth_review": bool(r.get("worth_review")),
                            "guess": r.get("guess", ""),
                            "reason": r.get("reason", ""),
                            "votes": r.get("votes", "")}
        if nm.evidence is not None:
            nm.evidence.detail = detail
        if r.get("worth_review"):
            promoted += 1
    return promoted


def review_needed(near_misses: list[Any]) -> list[Any]:
    """트리아지가 'worth_review=True' 로 승격한 near-miss 만 추린다(콘솔 요약·우선 노출용)."""
    out = []
    for nm in near_misses:
        detail = (nm.evidence.detail or {}) if nm.evidence else {}
        if (detail.get("triage") or {}).get("worth_review"):
            out.append(nm)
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
