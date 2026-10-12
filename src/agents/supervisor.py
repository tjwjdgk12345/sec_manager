"""감독(Supervisor) — 정찰 결과를 전문가들에게 분배하고 결론을 모은다.

v1 라우팅은 결정적이다: 입력 지점의 vuln_hint 를 보고 해당 전문가에게 목표를 준다.
(이 라우팅 자체를 LLM 에게 맡기는 건 다음 단계 확장 지점.)

각 전문가는 LLM 으로 스스로 여러 시도를 하며 판단하고 자연어 결론을 낸다.
감독은 전문가별 결론을 ExpertVerdict 로 수집한다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from .experts import build_idor_expert, build_sqli_expert, build_xss_expert


@dataclass
class ExpertVerdict:
    expert: str                 # xss | sqli | idor
    target: str                 # 대상 (url 또는 설명)
    conclusion: str             # 전문가의 자연어 결론
    steps: int = 0


@dataclass
class SupervisorResult:
    verdicts: list[ExpertVerdict] = field(default_factory=list)


def _abs(base: str, path: str) -> str:
    p = urlsplit(base)
    netloc = (p.hostname or "") + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, netloc, path if path.startswith("/") else "/" + path, "", ""))


class Supervisor:
    """정찰 프로파일을 받아 전문가들을 호출한다.

    session   : XSS 전문가(브라우저) 용
    idor_cfg  : IDOR 전문가에게 넘길 {victim_url, attacker_token, victim_token} (선택)
    """

    def __init__(self, session: Any, base_url: str, model: str = "qwen2.5:7b",
                 trace: bool = False, idor_cfg: dict | None = None,
                 verbose: bool = True) -> None:
        self.session = session
        self.base = base_url
        self.model = model
        self.trace = trace
        self.idor_cfg = idor_cfg
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    def run(self, profile: Any, max_per_kind: int = 2) -> SupervisorResult:
        result = SupervisorResult()
        done = {"xss": 0, "sqli": 0}

        for ip in profile.input_points:
            if ip.kind != "query":
                continue
            url = _abs(self.base, ip.location)
            seed = getattr(ip, "example_value", None) or "1"
            target_url = f"{url}?{ip.param}={seed}"

            # XSS 전문가
            if "xss" in ip.vuln_hint and done["xss"] < max_per_kind:
                done["xss"] += 1
                self._log(f"\n=== [XSS 전문가] {ip.location} param={ip.param} ===")
                agent = build_xss_expert(self.session, self.model, self.trace)
                goal = (f"대상 URL {url} 의 파라미터 '{ip.param}' 가 반사형 XSS 에 "
                        f"취약한지 xss_probe 로 조사하라.")
                res = agent.run(goal)
                result.verdicts.append(
                    ExpertVerdict("xss", f"{ip.location}?{ip.param}", res.final_content, res.steps))

            # SQLi 전문가
            if "sqli" in ip.vuln_hint and done["sqli"] < max_per_kind:
                done["sqli"] += 1
                self._log(f"\n=== [SQLi 전문가] {ip.location} param={ip.param} ===")
                agent = build_sqli_expert(self.model, self.trace)
                goal = (f"대상 URL {url} 의 파라미터 '{ip.param}' (기준값 '{seed}') 가 "
                        f"SQL Injection 에 취약한지 sql_probe 로 조사하라.")
                res = agent.run(goal)
                result.verdicts.append(
                    ExpertVerdict("sqli", f"{ip.location}?{ip.param}", res.final_content, res.steps))

        # IDOR 전문가 (설정이 있으면)
        if self.idor_cfg:
            self._log("\n=== [IDOR 전문가] ===")
            agent = build_idor_expert(self.model, self.trace)
            goal = (
                f"피해자 객체 URL {self.idor_cfg['victim_url']} 에 대해, 공격자 토큰 "
                f"'{self.idor_cfg['attacker_token']}' 과 피해자 토큰 "
                f"'{self.idor_cfg['victim_token']}' 로 각각 http_as 요청해 비교하고, "
                f"IDOR 취약 여부를 판단하라."
            )
            res = agent.run(goal)
            result.verdicts.append(
                ExpertVerdict("idor", self.idor_cfg["victim_url"], res.final_content, res.steps))

        return result
