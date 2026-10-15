"""Verifier — 탐지된 취약점을 재현해 성공 여부를 확정 (9-10주차).

탐지(Detector)는 "후보"를 낸다. Verifier 는 그 공격을 **다시 실행**해 신호가
재현되면 verified=True 로 확정한다. 우연/일시적 현상(특히 네트워크 지터)을 배제하기 위해
재현을 요구한다. 재현 실패 시 verified=False 와 사유를 남긴다.

재현 방법은 해당 탐지기를 재사용한다(탐지 로직과 동일 기준 → 일관성):
  - XSS  : 브라우저 세션에서 XSSDetector 재실행 (실행/파싱 신호)
  - SQLi : SQLiDetector 재실행 (오류/불리언/시간 신호)
  - IDOR : IDORDetector 재실행 (두 계정 교차 접근) — IDORTarget 제공 시에만

실패 시 "코드 수정 후 재실행"까지는 범위 밖(현재는 동일 재현 N회 확인). 확장 지점으로 남김.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS, Finding
from ..detectors.base import InjectionTarget
from ..detectors.sqli import SQLiDetector
from ..detectors.xss import XSSDetector

if TYPE_CHECKING:
    from ..browser.session import BrowserSession
    from ..detectors.idor import IDORTarget


class Verifier:
    def __init__(self, repeats: int = 2) -> None:
        # 재현을 몇 번 요구할지 (지터/우연 배제)
        self.repeats = max(1, repeats)
        self._xss = XSSDetector()
        self._sqli = SQLiDetector()

    def verify(
        self,
        finding: Finding,
        session: "BrowserSession | None" = None,
        idor_target: "IDORTarget | None" = None,
    ) -> Finding:
        if finding.vuln_type == VULN_XSS:
            ok, note = self._verify_xss(finding, session)
        elif finding.vuln_type == VULN_SQLI:
            ok, note = self._verify_sqli(finding)
        elif finding.vuln_type == VULN_IDOR:
            ok, note = self._verify_idor(finding, idor_target)
        else:
            ok, note = False, "지원하지 않는 유형"

        finding.verified = ok
        finding.verify_note = note
        return finding

    # --- 유형별 재현 -------------------------------------------------------

    def _target(self, finding: Finding) -> InjectionTarget:
        loc = finding.location
        return InjectionTarget(
            url=loc.get("url", ""), param=loc.get("param", ""),
            method=loc.get("method", "GET"), kind=loc.get("kind", "query"),
            body_template=loc.get("body_template"),
        )

    def _verify_xss(self, finding, session):
        if session is None:
            return False, "XSS 재현에는 브라우저 세션 필요(미제공)"
        target = self._target(finding)
        hits = 0
        for _ in range(self.repeats):
            fs = self._xss.run(session, target)
            if any(f.signal in ("reflected-executed", "reflected-parsed") for f in fs):
                hits += 1
        ok = hits == self.repeats
        return ok, f"XSS 재현 {hits}/{self.repeats}"

    def _verify_sqli(self, finding):
        target = self._target(finding)
        hits = 0
        for _ in range(self.repeats):
            fs = self._sqli.run(None, target)
            if fs:
                hits += 1
        ok = hits == self.repeats
        return ok, f"SQLi 재현 {hits}/{self.repeats}"

    def _verify_idor(self, finding, idor_target):
        if idor_target is None:
            return False, "IDOR 재현에는 두 계정 컨텍스트(IDORTarget) 필요(미제공)"
        from ..detectors.idor import IDORDetector

        det = IDORDetector()
        hits = 0
        for _ in range(self.repeats):
            fs = det.run(None, idor_target)
            if fs:
                hits += 1
        ok = hits == self.repeats
        return ok, f"IDOR 재현 {hits}/{self.repeats}"
