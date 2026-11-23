"""Orchestrated 멀티에이전트 (실험) — 진짜 멀티에이전트의 '줄기'를 가져오되 판정은 결정론.

기존 run_multiagent_scan 은 코드가 고정 for-loop 로 전문가를 순차 호출하고, 전문가끼리
통신하지 않는 '멀티-스페셜리스트 파이프라인'이다. 이 모듈은 교과서적 멀티에이전트의 세 축 중
**제어흐름·통신·(제한된)자율성**을 실제로 도입한다:

  1) 제어흐름 — LLM 오케스트레이터가 블랙보드 상태를 보고 **다음에 어떤 전문가·어떤 과제**를
     돌릴지 런타임에 고른다(고정 순서가 아님). 후속 과제를 우선할 수도, 일찍 끝낼 수도 있다.
  2) 통신     — 전문가가 확정한 발견을 공유 블랙보드에 쓰면, 같은 엔드포인트에 대한 **이웃
     취약점 후속**이 자동 제안되고, 디스패치 직전 다른 전문가 관측이 goal 에 힌트로 주입된다.
  3) 자율성   — 오케스트레이터는 '무엇을/언제'를 자율 결정. 단 **판정('취약/아님')은 절대 안 함**.

'리프'(판정)는 그대로 결정론: 각 전문가는 기존 _run_expert(탐지기/증거카드+N=3/atom)로 판정해
개별 finding 의 0-FP 를 유지한다. **단, 결정론 드레인(편법) 없음** — 오케스트레이터가 안 돌린
plan 과제는 미처리로 남긴다(사용자 결정). 그래야 'LLM 오케스트레이터가 스스로 커버리지를
달성하는가'를 정직하게 측정할 수 있다(드레인이 있으면 오케스트레이터가 뭘 하든 커버리지가
baseline 과 같아져 실력 측정이 불가능). 미처리 수는 커버리지 손실 지표로 보고한다.
흐름 기반 패스(저장형 XSS·body-IDOR·HPP·수직)는 입력면에 안 묶이는 **별도 결정론 디텍터**라
양 arm 공통 상수로 둔다(오케스트레이션 대상이 아니므로 per-endpoint 측정을 오염시키지 않음).
기본 OFF 플래그(--orchestrated)라 baseline 과 A/B 가능.
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any

from ..core.finding import Finding
from ..llm.client import OllamaClient
from . import multiagent as MA
from .blackboard import Blackboard, Task


_ORCH_SYS = (
    "너는 웹 취약점 스캔의 **오케스트레이터**다. 여러 취약점 전문가(sqli/xss/idor)가 각 입력면을 "
    "조사하도록 '무엇을 언제' 돌릴지 조율한다. **너는 취약/아님을 판정하지 않는다** — 판정은 "
    "전문가와 코드가 한다. 네 일은 순서 선택뿐.\n"
    "**반드시 한국어로만 응답하라. 중국어·영어 금지.**\n"
    "매 턴 현재 블랙보드 상태(대기 과제 목록 · 확정/의심 · 최근 이벤트)가 주어진다. 각 과제는 "
    "`t1`,`t2`… 같은 짧은 **핸들**로 표시된다(예: `t7: sqli @ /search?q=.. [q]`). 도구는 둘뿐이다:\n"
    "- dispatch(handle): 대기 목록의 **핸들 하나**(예: t7)를 담당 전문가에게 돌린다.\n"
    "- finish(note): **대기 과제가 0 일 때만** 호출해 끝낸다.\n"
    "규칙:\n"
    "1) 매 턴 대기 목록에서 과제 하나의 **핸들을 그대로 복사**해 **반드시 dispatch 를 호출**하라. url 을 "
    "지어내지 말고 목록에 적힌 `t<숫자>` 핸들만 써라. 설명 산문만 내고 도구를 안 부르면 안 된다.\n"
    "2) sqli·xss·idor 를 **고르게 섞어** 디스패치하라. 한 종류만 돌리지 마라. 같은 URL 이라도 sqli "
    "과제와 xss 과제는 **별개 핸들**이니 둘 다 돌려야 한다.\n"
    "3) 개별 과제가 '신호 없음'이어도 그건 그 과제 하나의 결과일 뿐 — 남은 대기 과제를 계속 dispatch 하라.\n"
    "4) 대기가 0 이 되기 전에는 끝나지 않는다. 추측하지 말고 **목록에 있는 핸들만** dispatch 하라."
)


@dataclass
class _Ctx:
    """전문가 디스패치에 필요한 런타임 컨텍스트(블랙보드 밖 외부 자원)."""
    session: Any
    model: str
    advisor: Any
    poc_fixed: bool
    run_exploit: bool
    use_detector: bool
    cookies: dict
    verbose: bool


def _goal_with_hints(bb: Blackboard, vuln: str, url: str, base_goal: str) -> str:
    """디스패치 직전, 같은 URL 에 대한 다른 전문가 관측을 goal 에 힌트로 주입(통신 수신측)."""
    hints = bb.hints_for(vuln, url)
    if hints:
        return base_goal + f"\n\n[다른 전문가 관측 @ 같은 URL: {', '.join(hints)}]"
    return base_goal


def _dispatch_task(task: Task, ctx: _Ctx, bb: Blackboard) -> list[Finding]:
    """한 과제를 알맞은 전문가에게 돌린다. 판정은 _run_expert(결정론 리프)가 한다.

    세 취약점 모두 _run_expert 를 거쳐 baseline 과 **동일한 판정 경로**(llm_probe/scaffold/
    탐지기 + near-miss 기록)를 탄다. SQLi 는 확정 시 완성형 PoC(exploit)를 추가 부착한다.
    """
    vuln = task.vuln
    t = task.payload
    fs: list[Finding] = []
    if vuln == "sqli":
        raw = MA.build_sqli_tools(target=t, cookies=ctx.cookies)
        goal = _goal_with_hints(bb, "sqli", t.url,
                                f"주입 지점 {t.url} [{t.param}] 이 SQL Injection 에 취약한지 판정하라.")
        fs = MA._run_expert(
            "sqli", lambda: MA.SQLiDetector().run(ctx.session, t), raw, MA._SQLI_DIG, goal,
            t.url, t.method, t.param, ctx.model, 8, [0], ctx.verbose,
            use_detector=ctx.use_detector, raw_prompt=MA._SQLI_RAW)
        if ctx.run_exploit:
            for f in fs:
                MA._attach_sqli_exploit(f, t, ctx.session, ctx.advisor, ctx.poc_fixed, ctx.verbose)
    elif vuln == "xss":
        if ctx.session is None:
            return []
        raw = MA.build_xss_tools(ctx.session, target=t)
        goal = _goal_with_hints(bb, "xss", t.url,
                                f"반영 지점 {t.url} [{t.param}] 이 XSS 에 취약한지 판정하라.")
        fs = MA._run_expert(
            "xss", lambda: MA.XSSDetector().run(ctx.session, t), raw, MA._XSS_DIG, goal,
            t.url, "GET", t.param, ctx.model, 6, [0], ctx.verbose,
            use_detector=ctx.use_detector, raw_prompt=MA._XSS_RAW)
    elif vuln == "idor":
        info = task.payload                      # dict: tpl/vurl/ourl/attacker/victim
        tpl, vurl, ourl = info["tpl"], info["vurl"], info["ourl"]
        attacker, victim = info["attacker"], info["victim"]
        raw = MA._idor_raw_tools(vurl, attacker, victim, owner_url=ourl)
        goal = _goal_with_hints(bb, "idor", vurl,
                                f"피해자 객체 {vurl} 의 접근통제(IDOR) 취약 여부를 판정하라.")
        fs = MA._run_expert(
            "idor",
            lambda: MA.IDORDetector().run(
                None, MA.build_idor_target(tpl, attacker, victim, param="id")),
            raw, MA._IDOR_DIG, goal, vurl, "GET", "id", ctx.model, 5, [0], ctx.verbose,
            use_detector=ctx.use_detector, raw_prompt=MA._IDOR_RAW)
    for f in fs:
        bb.post_finding(f, source_task=task)     # 통신: 발견 공유 + 교차 후속 제안
    bb.note_done(task)
    return fs


def _outcome_summary(task: Task, fs: list[Finding]) -> str:
    if fs:
        sigs = ", ".join(sorted({getattr(f, "signal", "") or "?" for f in fs}))
        return f"{task.vuln} @ {task.url}: 취약 ({sigs})"
    return f"{task.vuln} @ {task.url}: 신호 없음(또는 의심 티어)"


def _build_tasks(profile: Any, base_url: str, auth: list, bb: Blackboard,
                 verbose: bool) -> None:
    """baseline 과 동일한 계획으로 per-endpoint 전문가 과제(plan)를 블랙보드에 등록.

    이게 완결성 백스톱의 원천 — 오케스트레이터가 무엇을 하든 drain 이 이 집합을 보장한다.
    """
    struct = MA._infer_structure(profile, bb.facts["_model"], verbose)
    bb.post_facts(struct)
    route_param = struct.get("route_param")

    ips = [ip for ip in (getattr(profile, "input_points", []) or []) if not MA._is_noise(ip)]
    sqli_q: list = []
    xss_q: list = []
    for ip in ips:
        hint = getattr(ip, "vuln_hint", []) or []
        t = MA._target_with_context(ip, base_url)
        if t is None:
            continue
        if "sqli" in hint and t.kind in ("query", "json_body", "form_body"):
            sqli_q.append((MA._priority(ip, t), ip, t))
        if "xss" in hint and t.kind in ("query", "path_self", "header", "cookie"):
            xss_q.append((MA._priority(ip, t), ip, t))
    sqli_q = MA._dedup_by_endpoint(sqli_q, route_param)
    xss_q = MA._dedup_by_endpoint(xss_q, route_param)

    for pr, _ip, t in sqli_q:
        bb.add_plan_task(Task(vuln="sqli", url=t.url, param=t.param,
                              method=getattr(t, "method", "GET"), priority=pr, payload=t))
    for pr, _ip, t in xss_q:
        bb.add_plan_task(Task(vuln="xss", url=t.url, param=t.param, priority=pr, payload=t))

    # IDOR: path_id 엔드포인트 × 2계정 (baseline 과 동일 타게팅)
    if len(auth) >= 2:
        attacker, victim = auth[0], auth[1]
        seen: set = set()
        for ip in ips:
            if getattr(ip, "kind", "") != "path_id":
                continue
            loc = ip.location or ""
            if "{id}" not in loc or loc in seen:
                continue
            seen.add(loc)
            tpl = MA._abs(base_url, loc)
            vurl = tpl.replace("{id}", getattr(victim, "owned_id", "") or "")
            ourl = tpl.replace("{id}", getattr(attacker, "owned_id", "") or "")
            payload = {"tpl": tpl, "vurl": vurl, "ourl": ourl,
                       "attacker": attacker, "victim": victim}
            bb.add_plan_task(Task(vuln="idor", url=vurl, param="id", payload=payload))


def _flow_passes(profile: Any, base_url: str, auth: list, admin: Any,
                 allow_writes: bool, session: Any, bb: Blackboard,
                 verbose: bool) -> list[Finding]:
    """입력면에 안 묶이는 흐름 기반 결정론 패스 — baseline 과 동일(판정 전부 결정론)."""
    out: list[Finding] = []
    struct = bb.facts
    # 저장형 XSS
    if session is not None and allow_writes:
        sx = MA._stored_xss_pass(profile, base_url, session, auth, verbose,
                                 content_fields=struct.get("content_fields"))
        if sx:
            if verbose:
                print(f"    [저장형XSS 1패스] +{len(sx)}건")
            out.extend(sx)
    if len(auth) >= 2:
        attacker, victim = auth[0], auth[1]
        qf = MA._query_idor_pass(profile, attacker, victim,
                                 struct.get("idor_ref_params") or [],
                                 bb.facts["_model"], [0], verbose)
        if qf:
            if verbose:
                print(f"    [쿼리 IDOR] +{len(qf)}건")
            out.extend(qf)
        if allow_writes:
            bf = MA._body_idor_pass(profile, base_url, auth, verbose,
                                    spec_owners=struct.get("owner_fields"))
            if bf:
                if verbose:
                    print(f"    [body-IDOR 1패스] +{len(bf)}건")
                out.extend(bf)
            pp = MA._param_pollution_pass(profile, base_url, auth, verbose)
            if pp:
                if verbose:
                    print(f"    [HPP 쓰기IDOR 1패스] +{len(pp)}건")
                out.extend(pp)
    # 수직 IDOR(권한 오라클)
    if admin is not None and auth:
        admin_urls: list = []
        try:
            from ..recon.authed_recon import admin_recon_endpoints
            scope = getattr(profile, "scope_host", "") or None
            admin_urls = admin_recon_endpoints(base_url, admin, scope_host=scope, verbose=verbose)
        except Exception as exc:  # noqa: BLE001
            if verbose:
                print(f"    [수직IDOR] 관리자 recon 생략: {str(exc)[:80]}")
        vf = MA._vertical_idor_pass(profile, base_url, auth, admin, verbose, admin_urls=admin_urls)
        if vf:
            if verbose:
                print(f"    [수직 IDOR 1패스] +{len(vf)}건")
            out.extend(vf)
        if allow_writes:
            vw = MA._vertical_write_pass(profile, base_url, auth, admin, admin_urls, verbose)
            if vw:
                if verbose:
                    print(f"    [수직 쓰기IDOR 1패스] +{len(vw)}건")
                out.extend(vw)
    return out


def run_orchestrated_scan(profile: Any, base_url: str, model: str = "qwen2.5:7b",
                          session: Any = None, auth: list | None = None,
                          max_targets: int = 12, verbose: bool = True,
                          use_detector: bool = True, advisor: Any = None,
                          poc_fixed: bool = True, run_exploit: bool = True,
                          judge_mode: str = "llm_scaffold",
                          judge_positives: bool = False,
                          scaffold_only: bool = True,
                          atom_gate: bool = False,
                          llm_probe: bool = False,
                          admin: Any = None,
                          allow_writes: bool = True,
                          orch_steps: int | None = None) -> list[Finding]:
    """LLM 오케스트레이터 + 공유 블랙보드 위에서 전문가를 조율. Finding 목록 반환.

    판정은 결정론 리프(_run_expert)가 유지한다. **드레인 없음** — 오케스트레이터가 안 돌린
    plan 과제는 미처리로 남기고 그 수를 측정값으로 보고한다(LLM 조율 실력을 정직하게 잰다).
    """
    auth = auth or []
    MA.set_judge_mode(judge_mode, judge_positives, scaffold_only, atom_gate, llm_probe)
    MA._NEAR_MISSES = []                           # near-miss 티어 리셋(get_last_near_misses 로 회수)

    bb = Blackboard()
    bb.facts["_model"] = model                     # 구조추론·패스가 쓰는 모델
    ctx = _Ctx(session=session, model=model, advisor=advisor, poc_fixed=poc_fixed,
               run_exploit=run_exploit, use_detector=use_detector,
               cookies=MA._session_cookies(session), verbose=verbose)

    _build_tasks(profile, base_url, auth, bb, verbose)
    n_plan = len(bb.pending)
    if verbose:
        print(f"    [오케스트레이터] 계획 과제 {n_plan}개 — LLM 이 순서·후속을 조율 "
              f"(판정은 결정론 리프 · 드레인 없음 = LLM 커버리지 정직 측정)")

    # ── LLM 오케스트레이터(유계 히스토리): 매 사이클 [system + 현재 블랙보드 상태]만으로 재프롬프트 ──
    # 히스토리를 누적하지 않아 컨텍스트가 과제 수 N 과 무관하게 O(1) — 주스숍/bWAPP 처럼 큰 표면도
    # 2048/4096 창에 안 잘린다(블랙보드가 상태원본, 메시지 히스토리는 그와 중복이라 버린다).
    # 종료 경로 2개를 모두 막는다: ① finish(plan 남으면 거부) ② 도구 없이 산문 종료(넛지하고 계속).
    # 둘 다 코드 드레인이 아니다 — dispatch 는 여전히 LLM 이 id 를 골라 호출해야 커버리지가 는다.
    # 연속 무진전(산문종료·무효id·finish거부)이 상한을 넘으면 정직하게 포기(커버리지 손실로 측정).
    orch_ctx = int(os.environ.get("WVA_ORCH_NUM_CTX", "4096"))   # 유계라 4096 이면 충분(VRAM 여유)
    llm = OllamaClient(model=model, num_ctx=orch_ctx)
    tools_schema = [
        {"type": "function", "function": {
            "name": "dispatch",
            "description": "대기 목록의 핸들(t1,t2…) 하나를 담당 전문가에게 돌린다. 목록에 적힌 핸들을 그대로 복사하라.",
            "parameters": {"type": "object", "properties": {
                "handle": {"type": "string", "description": "대기 목록의 핸들, 예: t7"}},
                           "required": ["handle"]}}},
        {"type": "function", "function": {
            "name": "finish", "description": "대기 과제가 0 일 때만 호출해 조율을 끝낸다.",
            "parameters": {"type": "object", "properties": {"note": {"type": "string"}}}}},
    ]
    steps = orch_steps if orch_steps is not None else (n_plan * 3 + 10)
    budget_s = max(600, n_plan * MA._LLM_PROBE_TIME_S)   # 시간 상한(실제론 거의 안 닿음)
    max_steps = max(6, steps)
    max_noprog = max(8, n_plan // 3)      # 연속 무진전 허용 상한 → 넘으면 '7b 가 조율 못 함'으로 정직 포기
    if verbose:
        print(f"    [오케스트레이터] 유계 히스토리 모드 · num_ctx={orch_ctx} · max_steps={max_steps} "
              f"· 무진전상한={max_noprog} (컨텍스트 O(1) = N 무관)")

    start = time.monotonic()
    last_outcome = "아직 없음"
    no_progress = 0
    orch_end = "정상완료"
    for step in range(1, max_steps + 1):
        if time.monotonic() - start >= budget_s:
            orch_end = "시간상한 도달"; break
        remaining = bb.remaining_plan()
        if not remaining and not bb.followups:
            orch_end = "정상완료(대기 0)"; break
        if no_progress >= max_noprog:
            orch_end = f"무진전 {no_progress}연속 — 정직 포기(7b 조율실패)"; break
        # 유계 컨텍스트: 히스토리 없이 '현재 상태'만 담은 단일 user 메시지로 재프롬프트
        user = (f"현재 상태:\n{bb.render_state()}\n\n직전 결과: {last_outcome}\n\n"
                f"대기 중인 계획 과제 {len(remaining)}개가 남아 **아직 끝나지 않았다**. 위 대기 목록에서 "
                f"다음 과제 하나의 **핸들**(예: t7)을 그대로 골라 지금 dispatch 를 호출하라(sqli·xss·idor 고르게). "
                f"대기가 0 이 되면 그때만 finish.")
        messages = [{"role": "system", "content": _ORCH_SYS},
                    {"role": "user", "content": user}]
        try:
            res = llm.chat(messages, tools=tools_schema)
        except Exception as exc:  # noqa: BLE001 - 오케스트레이터 실패가 측정을 막지 않도록
            orch_end = f"예외:{str(exc)[:50]}"; break

        if not res.tool_calls:                      # ① 산문-중단 시도 → 막고 계속(넛지)
            no_progress += 1
            last_outcome = "(도구 없이 종료하려 함 — 거부, 계속 요구)"
            if verbose:
                print(f"    [산문-중단 거부] step{step}: 대기 {len(remaining)}개 남음 — 계속 요구")
            continue

        progressed = False
        done_finish = False
        for tc in res.tool_calls:
            if tc.name == "finish":                 # ② finish — 대기 남으면 거부
                if bb.remaining_plan():
                    no_progress += 1
                    last_outcome = f"finish 거부 — 대기 {len(bb.remaining_plan())}개 남음"
                    if verbose:
                        print(f"    [finish 거부] 대기 {len(bb.remaining_plan())}개 — 계속 dispatch 요구")
                else:
                    done_finish = True; progressed = True
            elif tc.name == "dispatch":
                tid = str(tc.arguments.get("handle", "")
                          or tc.arguments.get("task_id", "") or "")   # 하위호환: 둘 다 수용
                task = bb.get(tid)
                if task is None:
                    no_progress += 1
                    last_outcome = f"무효/이미완료 핸들: {tid} — 목록의 t<숫자> 를 그대로 복사하라"
                    if verbose:
                        print(f"    [무효 핸들] {tid} — 대기 목록의 t<숫자> 를 다시 고르도록 요구")
                else:
                    if verbose:
                        tag = "계획" if task.origin == "plan" else "후속"
                        print(f"\n=== [오케스트레이터→{tag} {task.vuln} 전문가] "
                              f"{task.url} [{task.param}] ===")
                    fs = _dispatch_task(task, ctx, bb)
                    last_outcome = _outcome_summary(task, fs)
                    progressed = True
            else:
                last_outcome = f"알 수 없는 도구: {tc.name}"
        if progressed:
            no_progress = 0
        if done_finish:
            orch_end = "정상완료(finish)"; break

    if verbose:
        print(f"    [오케스트레이터 종료] {orch_end}  (num_ctx={orch_ctx}, {step}스텝)")

    # ── 드레인 없음(사용자 결정): 오케스트레이터 미처리 plan 은 그대로 남겨 정직하게 측정 ──
    # 드레인(편법)이 있으면 오케스트레이터가 무엇을 하든 커버리지가 baseline 과 같아져 'LLM 이
    # 스스로 조율을 잘 했는가'를 잴 수 없다. 미처리 수 = 오케스트레이터 커버리지 손실 지표.
    skipped = bb.remaining_plan()
    findings = list(bb.findings)
    if verbose:
        n_follow = len([1 for ev in bb.log if ev.startswith("후속제안")])
        dispatched = n_plan - len(skipped)
        print(f"\n    [오케스트레이터] plan {dispatched}/{n_plan} 처리 · 확정 {len(findings)}건 "
              f"· 후속제안 {n_follow}건")
        if skipped:
            by_vuln: dict = {}
            for t in skipped:
                by_vuln[t.vuln] = by_vuln.get(t.vuln, 0) + 1
            print(f"    [측정] 미처리 plan {len(skipped)}개 {by_vuln} — 커버리지 손실(드레인 없음)")

    # ── 흐름 기반 결정론 패스(baseline 동일) ──
    findings.extend(_flow_passes(profile, base_url, auth, admin, allow_writes,
                                 session, bb, verbose))

    if verbose:
        print(f"\n[orchestrated 멀티에이전트] 취약 판정 {len(findings)}건")
    return findings
