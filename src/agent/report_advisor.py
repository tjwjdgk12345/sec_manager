"""LLMReportAdvisor — 확정 finding 위에 문맥 수정가이드·근본원인 그룹핑·요약 생성(④).

리포트의 조치 방안이 그동안 유형별 '일반론'이었다(파라미터화 쓰세요 등). 이 자문은 각
확정 finding 의 위치/파라미터/신호를 보고 **그 엔드포인트에 맞춘 구체 수정안**과, 여러
finding 을 **근본 원인으로 묶는 그룹핑**("이 3개 SQLi 는 같은 sink")·간단 요약을 만든다.

불변식(가장 안전한 LLM 층): **확정된 finding 위에서만** 동작한다 — LLM 은 취약 여부를 바꾸지
못하고, 글쓰기(수정안·묶기·요약)만 한다. 따라서 오탐/확정에 영향 0. LLM 불가 시 호출측이
기존 정적 조치안으로 폴백. 배치 1콜(finding 소수)이라 7b 에 가볍다. 인가된 대상 전용.
"""

from __future__ import annotations

import json
import re
from typing import Any

_SYSTEM = (
    "너는 보안 리포트 보조자다. 아래는 '이미 확정된' 웹 취약점 목록이다. 각 항목에 대해 "
    "**그 엔드포인트/파라미터에 맞춘 구체적 수정 방안**을 쓰고, 같은 근본 원인끼리 묶어라. "
    "취약 여부를 바꾸지 말고(이미 확정됨) 수정·설명만. 반드시 아래 JSON 하나만 출력:\n"
    '{"remediations":{"0":"POST /rest/user/login 의 email 을 파라미터 바인딩으로...",'
    '"1":"..."},"groups":[{"root":"로그인 SQL 문자열결합","members":[1],'
    '"note":"같은 sink"}],"summary":"핵심 2~3문장"}\n'
    "- remediations 키는 항목 번호(문자열). 값은 구체적 한국어 수정안 1~2문장.\n"
    "- groups 는 근본 원인별 묶음(members = 항목 번호들).\n"
    "- **모든 출력 문자열(remediations 값, groups 의 root·note, summary)은 반드시 한국어로 "
    "쓴다. 중국어·영어 금지.** JSON 객체 하나만 출력하고 그 외 텍스트 금지."
)


class LLMReportAdvisor:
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

    def advise(self, findings: list[Any]) -> dict:
        """확정 finding 목록 → {remediations:{idx:text}, groups:[...], summary:text}.

        LLM 불가/파싱 실패 시 {} (호출측이 정적 조치안으로 폴백).
        """
        if not findings or not self.available():
            return {}
        lines = []
        for i, f in enumerate(findings):
            loc = f.location or {}
            lines.append(f"  [{i}] {getattr(f, 'vuln_type', '?')} "
                         f"{loc.get('method', '')} {loc.get('url', '')} "
                         f"param={loc.get('param', '')} signal={getattr(f, 'signal', '')}")
        self._log("[리포트자문] LLM 에 수정가이드·그룹핑 요청...")
        try:
            result = self.client.chat(
                [{"role": "system", "content": _SYSTEM},
                 {"role": "user", "content": "확정 취약점:\n" + "\n".join(lines) +
                  "\n수정가이드·그룹·요약을 JSON 으로 내라."}])
        except Exception:  # noqa: BLE001
            return {}
        data = _parse_json(getattr(result, "content", "") or "")
        if not isinstance(data, dict):
            return {}
        n = len(findings)
        rem: dict[int, str] = {}
        for k, v in (data.get("remediations") or {}).items():
            try:
                idx = int(k)
            except (TypeError, ValueError):
                continue
            if 0 <= idx < n and isinstance(v, str) and v.strip():
                rem[idx] = v.strip()
        groups = []
        for g in (data.get("groups") or []):
            if not isinstance(g, dict):
                continue
            members = [m for m in (g.get("members") or []) if isinstance(m, int) and 0 <= m < n]
            if members:
                groups.append({"root": str(g.get("root") or "")[:120],
                               "members": members, "note": str(g.get("note") or "")[:160]})
        summary = str(data.get("summary") or "")[:800]
        out: dict = {}
        if rem:
            out["remediations"] = rem
        if groups:
            out["groups"] = groups
        if summary.strip():
            out["summary"] = summary.strip()
        self._log(f"[리포트자문] 수정안 {len(rem)}개, 그룹 {len(groups)}개")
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
