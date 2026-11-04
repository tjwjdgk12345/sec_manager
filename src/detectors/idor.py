"""IDOR (Insecure Direct Object Reference) 탐지기 (7주차).

객체 식별자를 바꿔 요청했을 때, 권한 검사 없이 다른 사용자의 객체에 접근되는지 확인한다
(docs/vuln-scenarios.md 기준). 반사형/SQLi 와 달리 **두 개의 인증 컨텍스트**가 필요하다.

판정 로직 (수평 권한 이동):
  1. 공격자 A 가 자기 객체(owner_id) 요청 → 기준(정상 접근)
  2. 공격자 A 가 피해자 객체(victim_id) 요청 → 이게 성공하면 의심
  3. 피해자 B 가 자기 객체(victim_id) 요청 → B 의 실제 데이터(정답)
  → A 의 교차 요청 응답이 (200 이고) B 의 정답과 일치하고, A 자신의 데이터와 다르면
     "A 가 B 의 객체에 접근함" = IDOR 확정에 가까운 신호.

오탐 구분:
  - 교차 요청이 403/404 → 취약 아님
  - 교차 요청이 A 자신의 데이터로 재해석됨 → 취약 아님
  - 교차 응답이 B 의 정답과 다르면(공개/무관 데이터) 신중히 판단
"""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher

import requests

from ..core.finding import VULN_IDOR, Evidence, Finding
from .base import Detector


@dataclass
class IDORTarget:
    """IDOR 검사에 필요한 두 계정 컨텍스트와 식별자.

    인증은 쿠키(cookies)와 헤더(headers) 둘 다 지원한다 — 쿠키 기반 세션뿐 아니라
    JWT Bearer(Authorization 헤더)를 쓰는 앱(Juice Shop 등)도 다룰 수 있다.
    """

    url_template: str            # 예: "http://host/account?id={id}" ({id} 치환)
    owner_id: str                # 공격자 A 소유 객체 id (기준)
    victim_id: str               # 피해자 B 소유 객체 id (접근 시도 대상)
    attacker_cookies: dict = field(default_factory=dict)  # A 세션 쿠키
    victim_cookies: dict = field(default_factory=dict)     # B 세션 쿠키
    attacker_headers: dict = field(default_factory=dict)   # A 세션 헤더(예: Authorization)
    victim_headers: dict = field(default_factory=dict)     # B 세션 헤더
    param: str = "id"


class IDORDetector(Detector):
    vuln_type = VULN_IDOR

    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout

    def _get(self, url: str, cookies: dict, headers: dict | None = None):
        return requests.get(url, cookies=cookies, headers=headers or {},
                            timeout=self.timeout)

    def run(self, session, target: IDORTarget) -> list[Finding]:  # type: ignore[override]
        tpl = target.url_template
        url_own = tpl.format(id=target.owner_id)
        url_victim = tpl.format(id=target.victim_id)
        a_ck, a_hd = target.attacker_cookies, target.attacker_headers
        v_ck, v_hd = target.victim_cookies, target.victim_headers

        try:
            r_own = self._get(url_own, a_ck, a_hd)           # A→A
            r_cross = self._get(url_victim, a_ck, a_hd)      # A→B (핵심)
            r_victim = self._get(url_victim, v_ck, v_hd)     # B→B (정답)
        except Exception:  # noqa: BLE001
            return []

        # 교차 요청이 거부되면 취약 아님
        if r_cross.status_code != 200:
            return []

        sim_cross_victim = SequenceMatcher(
            None, r_cross.text[:4000], r_victim.text[:4000]
        ).ratio()
        # own 과 victim 이 '서로 다른 객체'인지. 빈/유사 구조 객체는 유사도가 높아도
        # (id/소유자/타임스탬프만 달라) 실제로는 다른 레코드이므로, 유사도 임계값 대신
        # **바이트 불일치**로 판단한다. 공개/동일응답(누구에게나 같은 데이터)이면
        # own==victim 으로 완전히 같아 걸러진다.
        own_differs = r_own.text.strip() != r_victim.text.strip()

        # A 의 교차 응답이 B 의 정답과 거의 같고(= B 객체 획득), A 자기 것과 B 것이
        # 서로 다른 객체면(= 진짜 교차 접근, 공개/동일응답 아님) → IDOR
        vulnerable = sim_cross_victim >= 0.9 and own_differs
        if not vulnerable:
            return []

        # 공개 데이터 오탐 억제(미인증 베이스라인): 인증을 전혀 안 실어도 같은 200 응답이
        # 나오면 '바이패스할 접근제어가 없는' 공개 데이터다(공개 카탈로그·목록 등) → IDOR 아님.
        # 수평 IDOR 은 '인증된 남의 사적 객체'를 보는 것이라, 비인증으로도 열리면 성립 안 함.
        try:
            r_anon = self._get(url_victim, {}, {})
            if r_anon.status_code == 200 and SequenceMatcher(
                    None, r_anon.text[:4000], r_victim.text[:4000]).ratio() >= 0.9:
                return []
        except Exception:  # noqa: BLE001 - 베이스라인 실패는 판정에 영향 안 줌
            pass

        # 완성형 PoC: 공격자 자격으로 피해자 객체를 요청하는 '실제 재현 명령'.
        # 토큰/쿠키 값은 리포트에 그대로 싣지 않고 플레이스홀더로(자격증명 유출 방지).
        auth_flags = ""
        if a_hd:
            auth_flags = " " + " ".join(
                f'-H "{k}: Bearer <ATTACKER_TOKEN>"' if k.lower() == "authorization"
                else f'-H "{k}: <{k}>"' for k in a_hd)
        elif a_ck:
            auth_flags = " " + " ".join(f'-b "{k}=<ATTACKER_{k.upper()}>"' for k in a_ck)
        complete_poc = {
            "type": "idor",
            "curl": f"curl -s{auth_flags} \"{url_victim}\"",
            "note": (f"공격자(A) 자격으로 피해자(B) 객체(id={target.victim_id}) 요청 → "
                     f"HTTP {r_cross.status_code} + 피해자 데이터 반환"),
            "returned": r_cross.text[:200].replace("\n", " "),
        }

        return [
            Finding(
                vuln_type=self.vuln_type,
                location={"url": url_victim, "method": "GET", "param": target.param},
                signal="horizontal-idor",
                confidence=0.9,
                evidence=Evidence(
                    request=(
                        f"공격자(A) 세션으로 피해자(B) 객체 요청: "
                        f"{target.param}={target.victim_id}"
                    ),
                    response_excerpt=r_cross.text[:200].replace("\n", " "),
                    detail={
                        "cross_status": r_cross.status_code,
                        "sim_cross_victim": round(sim_cross_victim, 3),
                        "own_differs": own_differs,
                        "owner_id": target.owner_id,
                        "victim_id": target.victim_id,
                        "complete_poc": complete_poc,
                    },
                ),
                repro_steps=[
                    f"A 세션으로 자기 객체({target.owner_id}) 요청 → 기준 확보",
                    f"A 세션으로 B 객체({target.victim_id}) 요청 → 200 + B 데이터 수신",
                    "B 세션으로 같은 객체 요청한 결과와 일치 확인 (A가 B 데이터 접근)",
                ],
                preconditions={"accounts": ["A", "B"], "auth": "cookie token"},
            )
        ]
