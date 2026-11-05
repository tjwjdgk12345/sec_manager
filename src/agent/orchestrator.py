"""스캔 오케스트레이터 (4주차: 판단 규칙 + 상태 관리 + 종료 조건).

정찰 결과(WebProfile 의 InputPoint 목록)를 읽고, 각 입력 지점의 vuln_hint 를 근거로
"어떤 탐지기를 돌릴지" 규칙적으로 선택해 실행한다. 실행 예산(시간/스캔 횟수)으로
종료 조건을 관리하고, 결과를 ScanReport(Finding 목록 + 통계)로 통합한다.

이 계층은 결정적(deterministic)이라 재현·검증이 쉽다. LLM 에이전트는 이 오케스트레이터를
하나의 고수준 도구로 호출하거나, 세부 도구(scan_xss 등)를 직접 호출할 수도 있다.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..core.finding import SIGNAL_NEAR_MISS, VULN_SQLI, Finding
from ..detectors.base import Detector, target_from_input_point

if TYPE_CHECKING:
    from ..browser.session import BrowserSession


@dataclass
class Budget:
    """종료 조건(무한 실행 방지)."""

    time_limit_s: float = 120.0   # 전체 스캔 벽시계 시간 상한
    max_scans: int = 100          # 최대 탐지기 실행 횟수


@dataclass
class ScanReport:
    findings: list[Finding] = field(default_factory=list)
    scans_run: int = 0
    skipped: list[dict[str, Any]] = field(default_factory=list)  # 건너뛴 대상+사유
    stopped_reason: str = "completed"   # completed | time_limit | scan_limit
    elapsed_s: float = 0.0
    # 라우팅 효율 측정용: 각 finding 이 '몇 번째 스캔'에 발견됐는지(= 우선순위 품질).
    # LLM 라우터 vs 결정론 순서를 '실 취약점 선점 속도'로 A/B 비교할 수 있게 한다.
    order_trace: list[dict[str, Any]] = field(default_factory=list)
    # near-miss: 탐지기가 '반응은 감지했으나 확정 게이트 미통과'한 입력점(확정 아님).
    # 확정 집합(findings)과 격리된 별도 티어. LLM 트리아지(선택)가 '검토 필요'로 승격 →
    # FN(놓친 취약점)을 줄이는 방향. 0 FP 는 findings 쪽이 결정론 전용이라 그대로 보존.
    near_misses: list[Finding] = field(default_factory=list)

    def vulnerable(self) -> list[Finding]:
        return [f for f in self.findings if f.confidence >= 0.5]

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "findings": len(self.findings),
                "vulnerable": len(self.vulnerable()),
                "scans_run": self.scans_run,
                "near_misses": len(self.near_misses),
                "skipped": len(self.skipped),
                "stopped_reason": self.stopped_reason,
                "elapsed_s": round(self.elapsed_s, 2),
            },
            "findings": [f.to_dict() for f in self.findings],
            "near_misses": [f.to_dict() for f in self.near_misses],
            "skipped": self.skipped,
        }


class ScanOrchestrator:
    def __init__(
        self,
        detectors: dict[str, Detector],
        budget: Budget | None = None,
        router: Any = None,
        idor_detector: Any = None,
        auth_contexts: list[Any] | None = None,
        run_exploit: bool = False,
        delay: float = 0.0,
        verbose: bool = True,
        combined: Any = None,
        stored_xss_detector: Any = None,
        body_idor_detector: Any = None,
        stored_xss_targets: list[Any] | None = None,
        body_idor_targets: list[Any] | None = None,
        login_as: list[str] | None = None,
    ) -> None:
        """detectors: vuln_type -> Detector (예: {"xss": XSSDetector()}).

        router: LLMScanRouter(선택). 있으면 스캔 우선순위·탐지기 선택을 LLM 이 제안하고
        결정론 게이트가 유효성을 보장한다. 없으면 vuln_hint 기반 결정론 순서.

        idor_detector + auth_contexts: 주어지면 오케스트레이터가 path_id 입력 지점에
        대해 IDOR 도 직접 관리한다(두 인증 컨텍스트로 IDORTarget 자동 구성). 전엔 별도
        실행이던 IDOR 를 통합한 것.
        run_exploit: 확인된 SQLi finding 에 완성형 UNION 익스플로잇을 실측해 붙인다.
        delay: 요청 간 간격(젠틀 모드, 익스플로잇에 전달).
        combined: CombinedScanner(선택). 주어지면 per-target 을 B(스킬 에이전트+검증
        게이트)→A(기법 레지스트리) 결합 경로로 돌린다(모든 타깃이 LLM 조사+결정론 확정+
        완성형). 없으면 기존 결정론 전용 경로(빠름). 7B 가 느리므로 '결합 모드'는 선택.
        """
        self.detectors = detectors
        self.budget = budget or Budget()
        self.router = router
        self.idor_detector = idor_detector
        self.auth_contexts = auth_contexts or []
        self.run_exploit = run_exploit
        self.delay = delay
        self.verbose = verbose
        self.combined = combined
        self.stored_xss_detector = stored_xss_detector
        self.body_idor_detector = body_idor_detector
        self.stored_xss_targets = stored_xss_targets or []
        self.body_idor_targets = body_idor_targets or []
        self.login_as = login_as or []

    def _idor_ready(self) -> bool:
        return self.idor_detector is not None and len(self.auth_contexts) >= 2

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    # --- 판단 규칙: 입력 지점 → 돌릴 탐지기들 -------------------------------

    def select_detectors(self, input_point: Any) -> list[str]:
        """입력 지점의 vuln_hint 중, 이 오케스트레이터에 등록된 탐지기가 있는 유형만 선택.

        등록되지 않은 유형은 선택되지 않고 skipped 로 기록된다. 예: IDOR 는 계정
        컨텍스트(IDORTarget)가 필요해 범용 루프에 등록하지 않고 별도 실행한다.
        """
        return [vt for vt in input_point.vuln_hint if vt in self.detectors]

    def _plan(self, profile: Any) -> list[tuple[Any, list[str]]]:
        """스캔 계획(입력지점, 탐지기들)을 우선순위 순서로 만든다.

        router 가 있으면 LLM 제안(+결정론 검증)을, 없으면 vuln_hint 기반 순서를 쓴다.
        """
        if self.router is not None:
            try:
                return self.router.plan(profile.input_points, list(self.detectors.keys()))
            except Exception:  # noqa: BLE001 - 라우터 실패는 결정론으로 폴백
                pass
        return [(ip, self.select_detectors(ip)) for ip in profile.input_points]

    # --- 실행 --------------------------------------------------------------

    def run(
        self, session: "BrowserSession", profile: Any, base_url: str
    ) -> ScanReport:
        report = ScanReport()
        start = time.monotonic()
        self._emails: set[str] = set()  # 익스플로잇이 덤프한 유저 이메일(타깃 로그인 체인용)

        for ip, chosen in self._plan(profile):
            elapsed = time.monotonic() - start
            if elapsed >= self.budget.time_limit_s:
                report.stopped_reason = "time_limit"
                self._log(f"[중단] 시간 상한 {self.budget.time_limit_s}s 도달")
                break
            if report.scans_run >= self.budget.max_scans:
                report.stopped_reason = "scan_limit"
                self._log(f"[중단] 스캔 횟수 상한 {self.budget.max_scans} 도달")
                break

            # IDOR: path_id 입력 지점 + 인증 컨텍스트 2개 → 오케스트레이터가 직접 관리
            if ip.kind == "path_id" and self._idor_ready():
                self._run_idor(ip, base_url, report, session)
                continue

            # 등록되지 않은 탐지기는 제외(유효성) — 라우터/힌트 공통 가드
            chosen = [vt for vt in chosen if vt in self.detectors]
            # hint 는 있는데 이 오케스트레이터에 등록되지 않은 유형 기록
            # (IDOR 등은 계정 컨텍스트가 필요해 범용 루프에 등록하지 않고 별도 실행)
            for vt in ip.vuln_hint:
                if vt not in self.detectors:
                    report.skipped.append(
                        {"input": ip.location, "param": ip.param,
                         "reason": f"{vt} 탐지기 오케스트레이터 미등록(별도 실행 대상)"}
                    )
            if not chosen:
                continue

            target = target_from_input_point(ip, base_url)
            if target is None:
                report.skipped.append(
                    {"input": ip.location, "param": ip.param,
                     "reason": f"{ip.kind} 종류는 일반 주입 대상 아님"}
                )
                continue

            for vt in chosen:
                self._log(
                    f"[스캔] {vt} ← [{ip.kind}] {ip.location} param={ip.param}"
                )
                report.scans_run += 1
                if self.combined is not None:
                    self._scan_combined(vt, target, session, report)
                    continue
                found = self.detectors[vt].run(session, target)
                for f in found:
                    if f.signal == SIGNAL_NEAR_MISS:
                        # 확정 아님 — 별도 티어로 격리(findings 에 안 넣음 → 0 FP 보존)
                        report.near_misses.append(f)
                        self._log(f"        ~ near-miss: {f.location.get('url','')} "
                                  f"param={ip.param} (반응했으나 확정 미달)")
                    elif f.signal != "error":
                        report.findings.append(f)
                        report.order_trace.append(
                            {"at_scan": report.scans_run, "vuln": f.vuln_type,
                             "signal": f.signal, "param": ip.param,
                             "where": f.location.get("url", ip.location)})
                        self._maybe_exploit(f, session)
                        self._log(f"        → {f.summary_line()}")

        # 쓰기 표면 단계: 저장형 XSS · 본문 IDOR (범용 주입 루프와 별개로 대상 목록 순회)
        self._run_write_phase(session, profile, base_url, report, start)

        # 사후 패스: 자율 추출 이메일(+운영자 login_as)로 로그인 SQLi 에 타깃 로그인 완성형
        self._targeted_login_pass(report)

        report.elapsed_s = time.monotonic() - start
        report.findings = _dedup(report.findings)
        # 확정된 입력점은 near-miss 에서 제거(같은 곳이 확정됐으면 near-miss 아님), 중복도 정리
        _confirmed = {(f.location.get("url"), f.location.get("param")) for f in report.findings}
        report.near_misses = [
            nm for nm in _dedup(report.near_misses)
            if (nm.location.get("url"), nm.location.get("param")) not in _confirmed]
        return report

    def _budget_hit(self, report: ScanReport, start: float) -> bool:
        if time.monotonic() - start >= self.budget.time_limit_s:
            report.stopped_reason = "time_limit"
            return True
        if report.scans_run >= self.budget.max_scans:
            report.stopped_reason = "scan_limit"
            return True
        return False

    def _run_write_phase(self, session: Any, profile: Any, base_url: str,
                         report: ScanReport, start: float) -> None:
        """저장형 XSS(write↔view) · 본문 IDOR(소유자/객체참조) 대상 목록을 순회 검사.

        대상 목록은 호출자가 recon/spec 으로 미리 구성해(write_surface) 넘긴다.
        각 탐지기의 결정론 게이트가 판정하므로 과대제안은 안전(느릴 뿐).
        """
        # 저장형 XSS (브라우저 세션 필요 — 조회 뷰 렌더 관찰)
        for t in self.stored_xss_targets:
            if self._budget_hit(report, start):
                return
            views = t.views() if hasattr(t, "views") else [getattr(t, "view_url", "")]
            self._log(f"[스캔] stored-xss ← write {getattr(t, 'write_url', '')} → {views}")
            report.scans_run += 1
            try:
                found = self.stored_xss_detector.run(session, t) if self.stored_xss_detector else []
            except Exception:  # noqa: BLE001
                found = []
            for f in found:
                if f.signal != "error":
                    report.findings.append(f)
                    self._log(f"        → {f.summary_line()}")

        # 본문 IDOR (requests 기반, 세션 불필요; 2계정 기반 대상)
        for t in self.body_idor_targets:
            if self._budget_hit(report, start):
                return
            self._log(f"[스캔] body-idor ← [{getattr(t, 'mode', 'create')}] "
                      f"{getattr(t, 'write_url', '')} field={getattr(t, 'owner_field', '')}")
            report.scans_run += 1
            try:
                found = self.body_idor_detector.run(None, t) if self.body_idor_detector else []
            except Exception:  # noqa: BLE001
                found = []
            for f in found:
                if f.signal != "error":
                    report.findings.append(f)
                    self._log(f"        → {f.summary_line()}")

    def _maybe_exploit(self, finding: Finding, session: Any) -> None:
        """확인된 SQLi finding 에 완성형 익스플로잇(UNION 추출/인증우회)을 실측해 붙이고,
        자격증명 덤프에서 유저 이메일을 수확해 타깃 로그인 체인(사후 패스)에 공급한다.
        """
        if not self.run_exploit or finding.vuln_type != VULN_SQLI:
            return
        try:
            from ..verify.exploit import attach_exploit, harvest_emails
            ex = attach_exploit(finding, session=session, delay=self.delay)
            if ex and ex.confirmed:
                self._log(f"          ⤷ 완성형 익스플로잇: {ex.summary()}")
            ge = finding.evidence.detail.get("grounded_exploit") or {}
            if ge.get("sample"):
                self._emails.update(harvest_emails(str(ge.get("sample"))))
        except Exception:  # noqa: BLE001 - 익스플로잇 실패가 스캔을 막지 않도록
            pass

    def _targeted_login_pass(self, report: ScanReport) -> None:
        """자율 추출 이메일 + 운영자 지정(login_as)으로 로그인 SQLi 에 '특정 유저 로그인'
        완성형(Login Bender/Jim 등)을 붙인다.

        A(자격증명 덤프)와 B(로그인 SQLi)의 체인: 덤프로 얻은 피해자 이메일을 로그인
        주입에 먹여 비밀번호 없이 그 신원으로 로그인되는지 실측 확정. 운영자가 login_as 를
        주면 합집합으로 함께 시도. 수확 표본이 소량(LIMIT 3)이라 요청 수도 바운디드.
        """
        emails = sorted(self._emails | set(self.login_as))
        if not emails:
            return
        from ..verify.exploit import attach_targeted_auth_bypass
        for f in report.findings:
            if f.vuln_type != VULN_SQLI or f.location.get("kind") != "json_body":
                continue
            try:
                hits = attach_targeted_auth_bypass(f, emails, delay=self.delay)
                if hits:
                    self._log(f"        ⤷ 타깃 로그인(자율 이메일 체인): {[e for e, _ in hits]}")
            except Exception:  # noqa: BLE001 - 타깃 로그인 실패가 스캔을 막지 않도록
                pass

    def _scan_combined(self, vt: str, target: Any, session: Any,
                       report: ScanReport) -> None:
        """결합 모드: B(스킬 에이전트+게이트)→A(완성형). confirmed 지점만 완성형 승격."""
        from ..skillagent.agent import build_task
        try:
            res = self.combined.scan(vt, target, build_task(vt, target),
                                     session=session, delay=self.delay)
        except ValueError as exc:  # 예: 지원 안 되는 스킬 / xss 세션 필요
            report.skipped.append({"input": getattr(target, "url", ""),
                                   "param": getattr(target, "param", ""),
                                   "reason": str(exc)[:120]})
            return
        if res.finding is not None:
            report.findings.append(res.finding)
            tag = res.verdict + (f"→{res.technique}" if res.exploited else "")
            self._log(f"        → [{tag}] {res.finding.summary_line()}")

    def _run_idor(self, ip: Any, base_url: str, report: ScanReport,
                  session: Any = None) -> None:
        """path_id 입력 지점 + 두 인증 컨텍스트로 IDORTarget 을 구성해 IDOR 검사.

        결합 모드(self.combined)면 scan_idor(B 조사 + 결정론 교차확인 + 완성형)로,
        아니면 결정론 IDORDetector 직접.
        """
        from ..detectors.idor import IDORTarget
        a, b = self.auth_contexts[0], self.auth_contexts[1]
        url_template = base_url.rstrip("/") + ip.location  # 예: .../rest/basket/{id}
        if "{id}" not in url_template:
            return
        target = IDORTarget(
            url_template=url_template, owner_id=a.owned_id, victim_id=b.owned_id,
            attacker_headers=getattr(a, "headers", {}),
            victim_headers=getattr(b, "headers", {}), param="id",
        )
        self._log(f"[스캔] idor ← [path_id] {ip.location} (A={a.owned_id}, B={b.owned_id})")
        report.scans_run += 1
        if self.combined is not None:
            task = f"공격자(A) 자격으로 피해자(B) 객체(id={b.owned_id}) 교차 접근 가능한지 조사"
            res = self.combined.scan_idor(target, task, session=session, delay=self.delay)
            if res.finding is not None:
                report.findings.append(res.finding)
                tag = res.verdict + (f"→{res.technique}" if res.exploited else "")
                self._log(f"        → [{tag}] {res.finding.summary_line()}")
            return
        found = self.idor_detector.run(None, target)
        for f in found:
            if f.signal != "error":
                report.findings.append(f)
                self._log(f"        → {f.summary_line()}")


def _dedup(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (
            f.vuln_type,
            f.location.get("url", ""),
            f.location.get("param", ""),
            f.signal,
        )
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
