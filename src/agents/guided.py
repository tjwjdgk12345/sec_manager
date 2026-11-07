"""GuidedAgent — 범용 하이브리드 오케스트레이터(결정론 드라이버 + 초점 LLM).

guided_sqli 에서 라이브 검증된 루프(5/5, 0 FP)를 vuln-종류 비의존으로 일반화한다.
종류별 차이는 VulnSpec 으로 주입: 어떤 '행동(action)'이 있고, 어떤 측정에서 '진짜 신호'가
나오며, '정상' 결론에 필요한 최소 증거가 무엇인지.

역할 분담(불변):
  - 결정론 드라이버: 루프 운전 · 상태/중복 차단 · 최소증거 게이트 · 스텝 예산 · 폴백 ·
    '확정'은 측정 신호가 있을 때만(LLM 상상 불가 = 0 FP).
  - LLM: 매 스텝 '다음 행동 1개'만 구조화 JSON(단발 = 7b 강점). 어떤 프로브·언제 멈출지·판정.

7b 멀티스텝 raw 의 실패(2스텝 포기·payload 반복·깨진 결론)를 가드로 차단한다.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class GuidedResult:
    verdict: str                 # CONFIRMED | NEAR_MISS | SAFE
    vulnerable: bool             # 최종(확정) — 측정 신호 기준
    signal: str = ""             # 종류별 확정 신호명
    llm_vulnerable: bool = False # LLM 의 주장(교차확인용)
    llm_reason: str = ""
    steps: int = 0
    evidence: dict = field(default_factory=dict)
    trace: list = field(default_factory=list)


@dataclass
class VulnSpec:
    """취약 종류별 사양 — 드라이버에 주입."""
    name: str
    system_prompt: str
    actions: dict[str, Callable[[dict], dict]]          # action명 → handler(decision)→관측 dict
    detect_signal: Callable[[list], tuple]              # 관측목록 → (확정?, 신호명)
    has_min_evidence: Callable[[set], bool]             # 시도한 키 집합 → '정상' 결론 허용?
    format_obs: Callable[[list], str]                   # 관측목록 → LLM 프롬프트 텍스트
    dedup_keys: dict[str, str] = field(default_factory=dict)   # action → 중복검사할 param 키
    base_fn: Callable[[], dict] | None = None           # 초기 측정(옵션)


class GuidedAgent:
    def __init__(self, client: Any, spec: VulnSpec, max_steps: int = 6,
                 verbose: bool = False) -> None:
        self.client, self.spec, self.max_steps, self.verbose = client, spec, max_steps, verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def _decide(self, obs: list, tried: set) -> dict:
        user = (self.spec.format_obs(obs) +
                f"\n이미 시도한 것: {sorted(tried)}\n다음 행동을 JSON 하나로.")
        try:
            r = self.client.chat([{"role": "system", "content": self.spec.system_prompt},
                                  {"role": "user", "content": user}])
            return _parse_json(getattr(r, "content", "") or "") or {}
        except Exception:  # noqa: BLE001
            return {}

    def run(self) -> GuidedResult:
        obs: list = []
        if self.spec.base_fn:
            obs.append(self.spec.base_fn())
        tried: set = set()
        trace: list = []

        probes = 0                       # 실제 측정(handler) 횟수 = probe 예산(max_steps)
        fumbles = 0                      # 포맷오류·중복·최소증거미달 등 비생산 스텝(별도 예산)
        max_fumbles = self.max_steps     # 7b 가 포맷을 더듬어도 probe 예산을 까먹지 않게 분리
        step = 0

        while probes < self.max_steps and fumbles <= max_fumbles:
            step += 1
            d = self._decide(obs, tried)
            trace.append(d)
            self._log(f"[step {step}] {d}")
            action = d.get("action")

            if action == "conclude":
                llm_v = bool(d.get("vulnerable"))
                # 포기 방지: '정상' 결론은 최소 증거 후에만
                if not llm_v and not self.spec.has_min_evidence(tried):
                    obs.append({"note": "최소 증거 미달 — '정상' 결론 거부, 계속 조사하라."})
                    self._log("        가드: 최소증거 미달 → 결론 거부")
                    fumbles += 1
                    continue
                return self._finalize(llm_v, str(d.get("reason", "")), step, obs, trace)

            handler = self.spec.actions.get(action)
            if handler is None:
                # 포맷 교정 피드백(예시 포함) — probe 예산 대신 fumble 예산만 소모
                ex = next(iter(self.spec.actions))
                opts = list(self.spec.actions) + ["conclude"]
                obs.append({"note": f"유효한 \"action\" 키가 없음. {opts} 중 하나로, "
                                    f"JSON 객체 하나만 출력. 예: {{\"action\":\"{ex}\", ...}}"})
                self._log("        가드: 포맷오류 → 교정 요청")
                fumbles += 1
                continue

            # 중복 차단(반복 방지)
            dk = self.spec.dedup_keys.get(action)
            if dk is not None:
                key = str(d.get(dk, ""))
                if key in tried:
                    obs.append({"note": f"{dk}={key!r} 는 이미 시도함. 새 값이나 conclude 하라."})
                    self._log("        가드: 중복 → 재사용")
                    fumbles += 1
                    continue
                tried.add(key)
            try:
                o = handler(d)
            except Exception as exc:  # noqa: BLE001
                o = {"error": str(exc)[:120]}
            obs.append(o)
            self._log(f"        → {o}")
            probes += 1

        # 예산 소진 → 결정론 폴백(무한루프 방지; 측정 신호 있으면 확정 보존)
        self._log("[예산소진] 결정론 폴백")
        return self._finalize(False, "(예산 소진 — 결정론 폴백)", step, obs, trace)

    def _finalize(self, llm_v: bool, reason: str, steps: int, obs: list,
                  trace: list) -> GuidedResult:
        confirmed, signal = self.spec.detect_signal(obs)
        if confirmed:                                   # 0 FP: 측정 신호 있을 때만 확정
            return GuidedResult("CONFIRMED", True, signal, llm_v, reason, steps,
                                {"measurements": obs}, trace)
        if llm_v:                                       # 신호 없는데 LLM 만 주장 → 검토필요
            return GuidedResult("NEAR_MISS", False, "", True, reason, steps,
                                {"measurements": obs}, trace)
        return GuidedResult("SAFE", False, "", False, reason, steps,
                            {"measurements": obs}, trace)


def _signal_scan(obs: list) -> tuple:
    """관측 중 'signal' 플래그가 붙은 첫 항목 → (True, 신호명). 핸들러가 측정 시 플래그를 단다."""
    for o in obs:
        if isinstance(o, dict) and o.get("signal"):
            return True, str(o["signal"])
    return False, ""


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
