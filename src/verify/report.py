"""ReportGenerator — 탐지·검증 결과를 Markdown 보고서로 자동 생성 (9-10주차).

triage 가 우선순위화한 PoC 후보(PoCCandidate)와 검증 결과(Finding.verified)를 받아
공격 결과 + 탐지 근거 + 재현 절차 + 조치 방안을 담은 보고서를 만든다.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from ..core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS
from .poc import PoCGenerator

# 유형별 조치 방안(요약)
_REMEDIATION = {
    VULN_XSS: "출력 컨텍스트에 맞는 이스케이프/인코딩, CSP 적용, 위험한 sink(innerHTML 등) 회피.",
    VULN_SQLI: "파라미터 바인딩(Prepared Statement) 사용, 입력 검증, 오류 메시지 비노출.",
    VULN_IDOR: "객체 접근마다 소유권/권한 검사, 추측 어려운 식별자, 서버측 인가 강제.",
}
_VULN_KO = {VULN_XSS: "XSS", VULN_SQLI: "SQL Injection", VULN_IDOR: "IDOR"}


class ReportGenerator:
    def __init__(self, title: str = "웹 취약점 탐지·검증 보고서", advisor: Any = None) -> None:
        self.title = title
        # ④ LLMReportAdvisor(선택). 확정 finding 위에 문맥 수정가이드·근본원인 그룹핑·요약을
        # 생성한다(판정 불변 — 글쓰기만). 없거나 LLM 불가 시 정적 조치안으로 폴백.
        self.advisor = advisor

    def generate(
        self,
        candidates: list[Any],          # list[PoCCandidate]
        target: str = "",
        extra_headers_by_url: dict[str, dict[str, str]] | None = None,
        near_misses: list[Any] | None = None,   # 게이트가 버린 미확정 반응(전건 노출)
        timings: list | None = None,             # [(단계명, 초)] — 실행 통계 표기용
        usage: dict | None = None,               # LLM 토큰 집계 {calls,prompt,completion,total}
        model: str = "",                         # 사용 LLM 모델명(헤더 표기)
    ) -> str:
        extra_headers_by_url = extra_headers_by_url or {}
        near_misses = near_misses or []
        timings = timings or []
        usage = usage or {}
        verified = [c for c in candidates if c.finding.verified]
        # ④ 확정 finding 위에서 수정가이드·그룹핑·요약(배치 1콜). 실패/불가 시 정적 폴백.
        adv: dict = {}
        if self.advisor is not None:
            try:
                adv = self.advisor.advise([c.finding for c in candidates]) or {}
            except Exception:  # noqa: BLE001
                adv = {}
        rem_map = adv.get("remediations", {})
        lines: list[str] = []

        lines.append(f"# {self.title}")
        lines.append("")
        lines.append(f"- 생성일: {date.today().isoformat()}")
        if target:
            lines.append(f"- 대상: {target}")
        if model:
            lines.append(f"- 모델: {model}")
        lines.append("- 파이프라인: 오케스트레이티드 멀티에이전트 "
                     "(정찰 → 인증 → 멀티에이전트[라우팅·SQLi·XSS·IDOR·익스플로잇] → 트리아지 → 검증 → 리포트)")
        lines.append(f"- 탐지 후보: {len(candidates)}건 (검증 확정 {len(verified)}건)")
        total_s = sum(s for _n, s in timings)
        if total_s:
            lines.append(f"- 총 소요: {total_s:.1f}s")
        if usage.get("calls"):
            lines.append(
                f"- LLM 토큰: 합계 {usage.get('total', 0):,} "
                f"(프롬프트 {usage.get('prompt', 0):,} + 생성 {usage.get('completion', 0):,}) · "
                f"{usage.get('calls', 0):,}회 호출"
                + (f" · 콜당 평균 {total_s / usage['calls']:.1f}s" if total_s else "")
            )
        lines.append("")

        # 실행 통계(단계별 소요) — 시간 병목 투명화
        if timings:
            lines.append("## 실행 통계")
            lines.append("")
            lines.append("| 단계 | 소요 | 비중 |")
            lines.append("|------|------|------|")
            for nm, secs in timings:
                pct = (secs / total_s * 100) if total_s else 0
                lines.append(f"| {nm} | {secs:.1f}s | {pct:.1f}% |")
            lines.append(f"| **합계** | **{total_s:.1f}s** | 100% |")
            lines.append("")

        # 요약 표
        lines.append("## 요약")
        lines.append("")
        lines.append("| # | 심각도 | 유형 | 신호 | 위치 | 검증 |")
        lines.append("|---|--------|------|------|------|------|")
        for i, c in enumerate(candidates, 1):
            f = c.finding
            loc = f.location
            where = f"{loc.get('method','')} {loc.get('url','')} ({loc.get('param','')})"
            v = "✅ 확정" if f.verified else "⚠️ 미확정"
            lines.append(
                f"| {i} | {c.severity.upper()} (p={c.priority}) | "
                f"{_VULN_KO.get(f.vuln_type, f.vuln_type)} | {f.signal} | {where} | {v} |"
            )
        lines.append("")

        # ④ LLM 분석: 근본 원인 그룹 + 요약 (확정 finding 위 글쓰기 — 판정 불변)
        if adv.get("groups") or adv.get("summary"):
            lines.append("## 근본 원인·요약 (LLM 분석)")
            lines.append("")
            if adv.get("summary"):
                lines.append(adv["summary"])
                lines.append("")
            for g in adv.get("groups", []):
                nums = ", ".join(f"#{m + 1}" for m in g.get("members", []))
                note = f" — {g['note']}" if g.get("note") else ""
                lines.append(f"- **{g.get('root', '')}** ({nums}){note}")
            lines.append("")

        # 상세
        lines.append("## 상세")
        lines.append("")
        for i, c in enumerate(candidates, 1):
            f = c.finding
            loc = f.location
            poc = PoCGenerator.build(f, extra_headers_by_url.get(loc.get("url", "")))
            lines.append(f"### {i}. {_VULN_KO.get(f.vuln_type, f.vuln_type)} — {f.signal}")
            lines.append("")
            lines.append(f"- 심각도: **{c.severity.upper()}** (우선순위 {c.priority})")
            lines.append(f"- 위치: `{loc.get('method','')} {loc.get('url','')}` 파라미터 `{loc.get('param','')}`")
            lines.append(f"- 신뢰도: {f.confidence}")
            lines.append(f"- 검증: {'✅ 확정 — ' if f.verified else '⚠️ 미확정 — '}{f.verify_note}")
            lines.append(f"- 우선순위 근거: {c.rationale}")
            lines.append("")
            detail = f.evidence.detail or {}
            ge = detail.get("grounded_exploit")
            cp = detail.get("complete_poc")
            if ge and ge.get("confirmed"):
                # SQLi 완성형 — 실제 타깃 탐침으로 검증된 UNION 익스플로잇
                lines.append("**완성형 PoC (실측 검증된 익스플로잇)**")
                lines.append("")
                if ge.get("via") == "llm-style":
                    lines.append("- 생성 경로: **LLM 이 차등 프로브 증거로 비표준 탈출 컨텍스트를 "
                                 "제안** → 센티넬 오라클(a*b 곱)로 실측 검증(결정론 고정 스타일 실패분). "
                                 "LLM 은 제안만, 확정은 결정론(0 FP).")
                lines.append(f"- 주입 컨텍스트: UNION `{ge.get('context')}`, "
                             f"컬럼 {ge.get('columns')}개, 반영 컬럼 #{ge.get('reflected_column')}")
                if ge.get("extracted"):
                    lines.append(f"- 실제 추출된 데이터(테이블 등): `{str(ge['extracted'])[:200]}`")
                # 민감 테이블 덤프(자격증명 등) — '다음 수'까지 실측으로 추출된 경우
                if ge.get("table") and ge.get("sample"):
                    col = ge.get("sampled_column")
                    lines.append(f"- 덤프 테이블 `{ge['table']}`"
                                 + (f" (컬럼: `{str(ge['table_columns'])[:160]}`)"
                                    if ge.get("table_columns") else ""))
                    lines.append(f"- 추출 표본 `{col}`: `{str(ge['sample'])[:200]}`")
                # ② 추가 민감 테이블 — LLM 이 선별(고정 키워드가 놓친 롱테일), 센티넬로 실측 확정
                add = ge.get("additional") or []
                if add:
                    lines.append(f"- **추가 민감 테이블 {len(add)}건 (LLM 선별 → 센티넬 실측 확정)**:")
                    for a in add:
                        lines.append(f"    - `{a.get('table')}` 표본 "
                                     f"`{a.get('sampled_column')}`: `{str(a.get('sample'))[:160]}`")
                lines.append("")
                lines.append("```bash")
                lines.append(ge.get("curl", poc.curl))
                lines.append("```")
                lines.append("")
                lines.append(f"> 탐지 프로브(최소 재현): `{poc.curl}`")
            elif cp and cp.get("type") == "idor":
                # IDOR 완성형 — 공격자 자격으로 피해자 객체 접근(실제 재현 명령)
                lines.append("**완성형 PoC (인증 교차 접근)**")
                lines.append("")
                lines.append(f"- {cp.get('note','')}")
                lines.append("")
                lines.append("```bash")
                lines.append(cp.get("curl", poc.curl))
                lines.append("```")
                if cp.get("returned"):
                    lines.append(f"- 반환된 피해자 데이터: `{cp['returned'][:180]}`")
            elif cp and cp.get("type") == "auth_bypass":
                # 로그인 SQLi 완성형 — 인증 우회(비밀번호 없이 로그인)
                lines.append("**완성형 PoC (인증 우회)**")
                lines.append("")
                lines.append(f"- {cp.get('note','')}")
                lines.append("")
                lines.append("```bash")
                lines.append(cp.get("curl", poc.curl))
                lines.append("```")
            elif cp and cp.get("type") == "xss":
                # XSS 완성형 — 브라우저 실행(curl 아님) + 무기화 페이로드
                lines.append("**완성형 PoC (브라우저 실행)**")
                lines.append("")
                lines.append(f"- {cp.get('note','')}")
                lines.append(f"- 브라우저에서 열기: `{cp.get('browser_url','')}`")
                lines.append("")
                lines.append("```html")
                lines.append(cp.get("weaponized", ""))
                lines.append("```")
            elif cp and cp.get("type") == "body-idor":
                # 본문 IDOR 완성형 — 소유자/객체참조 필드를 위조한 쓰기(create/update).
                # (제네릭 IDOR 의 GET 재현이 아니라 실제 위조 쓰기 명령)
                lines.append("**완성형 PoC (본문 소유자/객체참조 위조)**")
                lines.append("")
                lines.append(f"- {cp.get('note','')}")
                lines.append("")
                lines.append("```bash")
                lines.append(cp.get("curl", poc.curl))
                lines.append("```")
            else:
                lines.append("**재현(PoC)**")
                lines.append("")
                lines.append("```bash")
                lines.append(poc.curl)
                lines.append("```")
            if f.repro_steps:
                lines.append("")
                lines.append("**재현 절차**")
                for step in f.repro_steps:
                    lines.append(f"1. {step}")
            lines.append("")
            lines.append("**증거**")
            if f.evidence.request:
                lines.append(f"- 요청: `{f.evidence.request}`")
            if f.evidence.response_excerpt:
                lines.append(f"- 응답 근거: `{f.evidence.response_excerpt[:160]}`")
            if f.evidence.detail:
                # 완성형 PoC 키는 위에서 이미 표시하므로 상세 덤프에선 제외
                shown = {k: v for k, v in f.evidence.detail.items()
                         if k not in ("grounded_exploit", "complete_poc")}
                lines.append(f"- 상세: `{shown}`")
            lines.append("")
            rem = rem_map.get(i - 1) or _REMEDIATION.get(f.vuln_type, "-")
            lines.append(f"**조치 방안**: {rem}")
            lines.append("")
            if f.preconditions:
                lines.append(f"**사전 조건**: {f.preconditions}")
                lines.append("")

        # 검토 필요 티어 (near-miss) — 확정과 '명확히 분리'. 0 FP 티어가 아니다.
        # 게이팅: LLM 트리아지(다수결)가 '검토권장'한 것만 리포트에 싣는다('잡음'은 제외).
        # 안전밸브: 제외된 '잡음'을 포함한 near-miss 전건은 JSON 사이드카에 보존(감사용) →
        # 리포트는 깨끗하되 7b 가 혹시 실제 FN 을 '잡음' 처리해도 전체는 남는다.
        def _wr(nm: Any) -> bool:
            return bool(((nm.evidence.detail or {}) if nm.evidence else {}).get(
                "triage", {}).get("worth_review"))
        shown = [nm for nm in near_misses if _wr(nm)]
        dropped = len(near_misses) - len(shown)
        if shown:
            lines.append(f"## 검토 필요 (LLM 트리아지 · {len(shown)}건 · **미확정**)")
            lines.append("")
            note = ("> ⚠️ 아래는 **확정 취약점이 아니다.** 확정 판정(증거카드+N=3 다수결+수치 백스톱, 0 FP)이 "
                    "확정하지 못한 *near-miss*(반응은 있었으나 증거 미달) 중, LLM 트리아지(다수결)가 "
                    "'검토 가치 있음'으로 분류한 것이다. **사람이 직접 검증**해야 하며 자동 취약 "
                    "판정이 아니다. (FN 축소 보조 티어)")
            if dropped:
                note += (f" LLM 이 '잡음'으로 분류한 {dropped}건은 제외 — 전건은 JSON "
                         "사이드카(.nearmiss.json)에 보존.")
            lines.append(note)
            lines.append("")
            lines.append("| # | 투표 | 추정 유형 | 위치 | 반응 | 사유 |")
            lines.append("|---|------|-----------|------|------|------|")
            for j, nm in enumerate(shown, 1):
                loc = nm.location or {}
                detail = (getattr(nm.evidence, "detail", {}) or {}) if nm.evidence else {}
                nmd = detail.get("near_miss", {})
                tri = detail.get("triage", {})
                votes = tri.get("votes", "") or "-"
                where = f"{loc.get('method','')} {loc.get('url','')} ({loc.get('param','')})"
                reaction = f"{nmd.get('base_status','?')}→{nmd.get('status','?')}"
                guess = tri.get("guess") or _VULN_KO.get(nm.vuln_type, nm.vuln_type)
                reason = (tri.get("reason") or "").replace("|", "/")
                lines.append(f"| N{j} | {votes} | {guess} | {where} | "
                             f"{reaction} | {reason} |")
            lines.append("")

        lines.append("---")
        lines.append("> 본 보고서는 자동 생성되었으며, 모든 테스트는 허용된 환경에서만 수행되었습니다.")
        lines.append("")
        return "\n".join(lines)
