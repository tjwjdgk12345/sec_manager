"""GuidedSQLiAgent — 하이브리드 LLM 오케스트레이터(결정론 스캐폴딩 + 초점 LLM 결정).

원래 설계(OT 4주차: "다음 탐지 도구를 고르는 Agent 판단 규칙 + 상태 관리 + 종료 조건")를
7B 에서 신뢰성 있게 돌리기 위한 구조. 실측된 7B 멀티스텝 실패를 결정론 가드로 막는다:

  7B 실패(실측)                     →  결정론 가드
  - 2스텝만에 포기(결론 비움)         →  최소 증거 게이트('정상' 결론은 최소 프로브 후에만)
  - 같은 payload 반복→타임아웃        →  중복 차단 + 스텝 예산 + 결정론 폴백
  - 타이밍 스파이크 오판              →  timing 은 드라이버가 재측정+대조군(7B 아님)
  - 깨진 자유서술 결론                →  매 스텝 '행동 1개' 구조화 JSON(단발=7B 강점)

역할 분담: **LLM 이 운전(어떤 프로브·언제 멈출지·판정), 결정론이 떠받침(상태/중복/예산/측정).**
0 FP: '확정'은 측정에서 '진짜 신호'(기준엔 없던 db_error, 재현된 SLEEP)가 있을 때만 —
LLM 이 상상으로 확정 못 함. 측정값은 주입된 measure_fn 이 실제로 만든 것이어야 한다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable

# 측정 프리미티브: value(페이로드) → 관측 dict {status,length,db_error,elapsed_ms,summary}
MeasureFn = Callable[[str], dict]

_SYS = (
    "너는 SQL injection 조사 오케스트레이터다. 지금까지의 '관측'을 보고 **다음 한 가지 행동만** "
    "JSON 으로 정하라(한 번에 하나). 가능한 행동:\n"
    "- {\"action\":\"probe\",\"value\":\"<주입할 값>\"} : 그 값을 파라미터에 넣어 측정.\n"
    "- {\"action\":\"timing\"} : 시간 기반 점검(드라이버가 SLEEP 재측정+대조군을 알아서 처리).\n"
    "- {\"action\":\"conclude\",\"vulnerable\":true/false,\"reason\":\"<근거>\"} : 판정.\n"
    "지침:\n"
    "- 먼저 기준값 뒤에 ' 를 붙여(예: \"1'\") **기준엔 없던 db_error 가 새로 뜨는지** 보라(SQLi 강신호).\n"
    "- 애매하면 불리언(\"<기준> AND 1=1\" vs \"<기준> AND 1=2\")으로 length 차이를 보라.\n"
    "- **이미 시도한 값은 다시 고르지 마라**(아래 목록 제공). 진전이 없으면 다른 컨텍스트를 시도하라.\n"
    "- db_error 가 새로 떴으면 그걸 근거로 conclude(vulnerable=true). 여러 시도에도 신호가 전혀 "
    "없으면 conclude(vulnerable=false).\n"
    "반드시 JSON 하나만 출력."
)

_TIME_MS = 2500          # 지연 '있음' 임계(ms)
_CTRL_MARGIN_MS = 2000   # SLEEP(n)이 대조군보다 이만큼 더 느려야 '실제 SLEEP'


@dataclass
class GuidedResult:
    verdict: str                 # CONFIRMED | NEAR_MISS | SAFE | BUDGET_FALLBACK
    vulnerable: bool             # 최종(확정) — det 신호 기준
    signal: str = ""             # error-based | time-based | ""
    llm_vulnerable: bool = False # LLM 의 주장(교차확인용)
    llm_reason: str = ""
    steps: int = 0
    evidence: dict = field(default_factory=dict)
    trace: list = field(default_factory=list)


class GuidedSQLiAgent:
    def __init__(self, client: Any, measure_fn: MeasureFn, base_value: str = "1",
                 max_steps: int = 6, verbose: bool = False) -> None:
        self.client = client
        self.measure = measure_fn
        self.base_value = base_value
        self.max_steps = max_steps
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    # --- 결정론 신호 판정(측정값에서만) ---------------------------------------
    @staticmethod
    def _new_error(obs: dict, base_err: Any) -> bool:
        e = obs.get("db_error")
        return bool(e) and e != base_err

    def _timing_check(self, base_ms: int) -> dict:
        """드라이버가 소유한 결정론 재측정: SLEEP(3) 재현 + SLEEP(0) 대조군 차등."""
        p3 = f"{self.base_value}' AND SLEEP(3)-- "
        t1 = self.measure(p3).get("elapsed_ms", 0)
        if t1 < _TIME_MS:
            return {"check": "timing", "verdict": "no_delay", "t1_ms": t1}
        t2 = self.measure(p3).get("elapsed_ms", 0)            # 재현
        c = self.measure(f"{self.base_value}' AND SLEEP(0)-- ").get("elapsed_ms", 0)  # 대조군
        ok = t1 >= _TIME_MS and t2 >= _TIME_MS and (min(t1, t2) - c) >= _CTRL_MARGIN_MS
        return {"check": "timing", "verdict": "confirmed" if ok else "rejected",
                "t1_ms": t1, "t2_ms": t2, "control_ms": c}

    def _has_min_evidence(self, tried: set) -> bool:
        """'정상' 결론을 받으려면 최소한 따옴표(오류 유발) 프로브는 했어야(포기 방지)."""
        return any(v.rstrip().endswith("'") or "'" in v for v in tried if v != self.base_value)

    # --- LLM 초점 결정(단발) --------------------------------------------------
    def _decide(self, base: dict, obs: list, tried: set) -> dict:
        lines = [f"기준값 {self.base_value!r}: status={base.get('status')} "
                 f"length={base.get('length')} db_error={base.get('db_error')!r}"]
        for o in obs[1:]:
            if "check" in o:
                lines.append(f"  timing점검: {o}")
            elif "note" in o:
                lines.append(f"  (가드: {o['note']})")
            else:
                flag = " **새 SQL오류!**" if o.get("_new_err") else ""
                lines.append(f"  value={o.get('value')!r}: status={o.get('status')} "
                             f"length={o.get('length')} db_error={o.get('db_error')!r}{flag} "
                             f"summary={str(o.get('summary',''))[:70]!r}")
        user = ("관측:\n" + "\n".join(lines) +
                f"\n이미 시도한 값: {sorted(tried)}\n다음 행동을 JSON 하나로.")
        try:
            r = self.client.chat([{"role": "system", "content": _SYS},
                                  {"role": "user", "content": user}])
            return _parse_json(getattr(r, "content", "") or "") or {}
        except Exception:  # noqa: BLE001
            return {}

    # --- 메인 루프(결정론이 운전) ---------------------------------------------
    def run(self) -> GuidedResult:
        base = self.measure(self.base_value)
        base_err = base.get("db_error")
        tried: set = {self.base_value}
        obs: list = [base]
        trace: list = []
        det_error = False
        det_timing = ""

        for step in range(1, self.max_steps + 1):
            d = self._decide(base, obs, tried)
            trace.append(d)
            self._log(f"[step {step}] 결정: {d}")
            action = d.get("action")

            if action == "conclude":
                llm_vuln = bool(d.get("vulnerable"))
                # 포기 방지: '정상' 결론은 최소 증거(따옴표 프로브) 후에만 수용
                if not llm_vuln and not self._has_min_evidence(tried):
                    obs.append({"note": "아직 따옴표(') 오류 프로브를 안 했다. '정상' 결론 거부 — 계속 조사하라."})
                    self._log("          가드: 최소증거 미달 → 결론 거부, 계속")
                    continue
                return self._finalize(llm_vuln, d.get("reason", ""), det_error,
                                      det_timing, step, obs, trace)

            if action == "timing":
                res = self._timing_check(base.get("elapsed_ms", 0))
                obs.append(res)
                if res.get("verdict") == "confirmed":
                    det_timing = "time-based"
                self._log(f"          timing: {res}")
                continue

            if action == "probe":
                v = str(d.get("value", ""))
                if not v or v in tried:
                    # 중복/빈값 차단(반복 방지)
                    obs.append({"note": f"'{v}' 는 빈값이거나 이미 시도함. 새 값이나 conclude 하라."})
                    self._log("          가드: 중복/빈값 → 재사용, 다른 걸 요구")
                    continue
                tried.add(v)
                o = self.measure(v)
                if self._new_error(o, base_err):
                    o["_new_err"] = True
                    det_error = True
                obs.append(o)
                self._log(f"          probe {v!r} → status={o.get('status')} db_error={o.get('db_error')!r}")
                continue

            # 알 수 없는 행동 → 한 번 가드 후 계속
            obs.append({"note": "행동을 probe/timing/conclude 중 하나로."})

        # 예산 소진 → 결정론 폴백(무한루프 방지)
        self._log("[예산소진] 결정론 폴백 판정")
        return self._finalize(det_error or bool(det_timing), "(예산 소진 — 결정론 폴백)",
                              det_error, det_timing, self.max_steps, obs, trace,
                              fallback=True)

    def _finalize(self, llm_vuln: bool, reason: str, det_error: bool, det_timing: str,
                  steps: int, obs: list, trace: list, fallback: bool = False) -> GuidedResult:
        # 0 FP: '확정'은 측정의 진짜 신호가 있을 때만(LLM 상상 불가).
        signal = "error-based" if det_error else (det_timing or "")
        det_signal = bool(signal)
        if det_signal:
            verdict = "BUDGET_FALLBACK" if fallback and not llm_vuln else "CONFIRMED"
            return GuidedResult("CONFIRMED", True, signal, llm_vuln, reason, steps,
                                {"measurements": obs}, trace)
        # 측정 신호 없음: LLM 이 취약 주장하면 '검토필요'(near-miss), 아니면 안전
        if llm_vuln:
            return GuidedResult("NEAR_MISS", False, "", True, reason, steps,
                                {"measurements": obs}, trace)
        return GuidedResult("SAFE", False, "", False, reason, steps,
                            {"measurements": obs}, trace)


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
