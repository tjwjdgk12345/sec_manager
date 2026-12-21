"""Orchestrated 멀티에이전트 (실험) — 진짜 멀티에이전트의 '줄기'를 가져오되 판정 리프는 유지
(기본 llm_probe=True: SQLi/XSS=scaffold LLM N=3 투표+코드 수치가드, IDOR=atom 결정론).

기존 run_multiagent_scan 은 코드가 고정 for-loop 로 전문가를 순차 호출하고, 전문가끼리
통신하지 않는 '멀티-스페셜리스트 파이프라인'이다. 이 모듈은 교과서적 멀티에이전트의 세 축 중
**제어흐름·통신·(제한된)자율성**을 실제로 도입한다:

  1) 제어흐름 — LLM 오케스트레이터가 블랙보드 상태를 보고 **다음에 어떤 전문가·어떤 과제**를
     돌릴지 런타임에 고른다(고정 순서가 아님). 후속 과제를 우선할 수도, 일찍 끝낼 수도 있다.
  2) 통신     — 전문가가 확정한 발견을 공유 블랙보드에 쓰면, 같은 엔드포인트에 대한 **이웃
     취약점 후속**이 자동 제안되고, 디스패치 직전 다른 전문가 관측이 goal 에 힌트로 주입된다.
  3) 자율성   — 오케스트레이터는 '무엇을/언제'를 자율 결정. 단 **판정('취약/아님')은 절대 안 함**.

'리프'(판정)는 전문가가 한다. **기본 경로(full_scan 은 llm_probe=True)에서 SQLi/XSS 확정은
LLM 이 한다**: _run_expert→_dig_expert→_judge_verdict(llm_scaffold) — quote-break 만 코드가
선제 확정(구조측정), 나머지는 코드가 증거카드(정량수치)를 계산하고 **LLM N=3 자기일관성 투표가
판정**하며 코드는 time-delay·boolean·db_error 를 재현/신규성 **수치가드**로 검문(실패 시 기각)한다.
순수 결정론 탐지기-확정 분기는 이 기본에서 도달 안 함. **IDOR 만** 고정배터리+atom(결정론 교차접근).
0-FP 는 '증거(코드 정량계산+시드고정+N=3)와 수치 재확인 가드'에서 오지 단일 결정론 탐지기가 아니다.
**단, 결정론 드레인(편법) 없음** — 오케스트레이터가 안 돌린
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
from dataclasses import dataclass, field
from typing import Any

from ..core.finding import Finding
from ..llm.client import OllamaClient
from . import multiagent as MA
from .blackboard import Blackboard, Task, endpoint_id, _path_prefix, _short_url, _disp_url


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
    single_seen: set = field(default_factory=set)   # A-아블레이션: (url,param) 중복 디스패치 방지


def _goal_with_hints(bb: Blackboard, vuln: str, url: str, base_goal: str) -> str:
    """디스패치 직전, 같은 URL 에 대한 다른 전문가 관측을 goal 에 힌트로 주입(통신 수신측)."""
    hints = bb.hints_for(vuln, url)
    if hints:
        return base_goal + f"\n\n[다른 전문가 관측 @ 같은 URL: {', '.join(hints)}]"
    return base_goal


_REPROBE = os.environ.get("WVA_REPROBE", "1") != "0"   # 검증 단계 재프로브(기본 ON, 0=끔)


def _reprobe(fs: list, vuln: str, raw_factory, verbose: bool) -> None:
    """검증 단계: 확정 finding 을 **새로 만든** 바운드 도구로 다시 프로브(LLM 없음, 결정론 오라클만).
    결과는 evidence.detail['reprobe'] 에 남고 full_scan 의 검증 단계가 verified 를 그 값으로 정한다."""
    if not _REPROBE or not any(getattr(f, 'vuln_type', '') == vuln for f in fs):
        return
    from ..verify import reprobe as RP
    try:
        raw = raw_factory()
    except Exception:  # noqa: BLE001
        raw = None
    RP.attach(fs, vuln, raw, verbose)
    # ①-B: 재프로브가 실제로 돌았는데 미재현이면 확정에서 빼 near-miss(검토 필요)로 강등.
    #      도구 없음·오류(ran=False)는 판단 근거가 없으므로 확정을 유지한다(verified=False 로만 표시).
    kept = []
    for f in fs:
        rp = (getattr(f, "evidence", None) and f.evidence.detail or {}).get("reprobe") \
            if getattr(f, "vuln_type", "") == vuln else None
        if rp and rp.get("ran") and not rp.get("ok"):
            loc = f.location or {}
            MA._NEAR_MISSES.append(MA._near_miss_finding(
                vuln, loc.get("url", ""), loc.get("method", ""), loc.get("param", ""),
                "reprobe-unreproduced", rp.get("note", "재프로브 미재현")))
            if verbose:
                print(f"    [검증 강등] {vuln} {loc.get('url','')} [{loc.get('param','')}] → near-miss(재프로브 미재현)")
            continue
        kept.append(f)
    fs[:] = kept


def _dispatch_task(task: Task, ctx: _Ctx, bb: Blackboard) -> list[Finding]:
    """한 과제를 알맞은 전문가에게 돌린다. 판정은 _run_expert 가 한다.

    세 취약점 모두 _run_expert 를 거쳐 baseline 과 **동일한 판정 경로**를 탄다. 기본
    llm_probe=True: **SQLi/XSS 확정은 scaffold(LLM N=3 투표 + 코드 증거카드·수치가드)가, IDOR 는
    atom(결정론 교차접근)이** 한다(+near-miss 기록). SQLi 는 확정 시 완성형 PoC(exploit)를 추가 부착한다.
    """
    vuln = task.vuln
    t = task.payload
    if vuln in ("sqli", "xss") and t is not None:
        bb._seen_targets[task.id] = t           # B(near-miss 재조사)가 재구성 없이 재시도하도록 보관
    # A-아블레이션: 단일 제너럴리스트. sqli/xss 과제를 하나의 에이전트가 (sql_probe+xss_probe 병합툴로)
    # 한 세션에서 조사하고, 코드 오라클이 양 클래스 판정. 형제(같은 url+param)는 한 번만 처리(중복 방지).
    # IDOR 은 아래 기존 경로 그대로(양 아암 동일). 판정·recon·오라클 불변 — 유일 변수=역할분담 vs 제너럴리스트.
    if MA._SINGLE_AGENT and vuln in ("sqli", "xss") and t is not None:
        key = (t.url, t.param)
        if key in ctx.single_seen:
            bb.note_done(task)
            return []
        ctx.single_seen.add(key)
        raw = MA.build_sqli_tools(target=t, cookies=ctx.cookies)
        if ctx.session is not None:
            raw = raw.merge(MA.build_xss_tools(ctx.session, target=t))
        goal = _goal_with_hints(bb, vuln, t.url,
                                f"입력 지점 {t.url} [{t.param}] 의 SQL Injection·XSS 취약 여부를 판정하라.")
        fs = MA._run_single_agent_injection(t, raw, goal, ctx.model, ctx.verbose)
        if ctx.run_exploit:
            for f in fs:
                if getattr(f, "vuln_type", "") == "sqli":
                    MA._attach_sqli_exploit(f, t, ctx.session, ctx.advisor, ctx.poc_fixed, ctx.verbose)
        _reprobe(fs, "sqli", lambda: MA.build_sqli_tools(target=t, cookies=ctx.cookies), ctx.verbose)
        if ctx.session is not None:
            _reprobe(fs, "xss", lambda: MA.build_xss_tools(ctx.session, target=t), ctx.verbose)
        for f in fs:
            bb.post_finding(f, source_task=task)
        bb.note_done(task)
        return fs
    fs: list[Finding] = []
    if vuln == "sqli":
        raw = MA.build_sqli_tools(target=t, cookies=ctx.cookies)
        goal = _goal_with_hints(bb, "sqli", t.url,
                                f"주입 지점 {t.url} [{t.param}] 이 SQL Injection 에 취약한지 판정하라.")
        fs = MA._run_expert(
            "sqli", lambda: MA.SQLiDetector().run(ctx.session, t), raw, MA._SQLI_DIG, goal,
            t.url, MA._target_method(t), t.param, ctx.model, 8, [0], ctx.verbose,
            use_detector=ctx.use_detector, raw_prompt=MA._SQLI_RAW, kind=getattr(t, "kind", ""))
        if ctx.run_exploit:
            for f in fs:
                MA._attach_sqli_exploit(f, t, ctx.session, ctx.advisor, ctx.poc_fixed, ctx.verbose)
        _reprobe(fs, "sqli", lambda: MA.build_sqli_tools(target=t, cookies=ctx.cookies), ctx.verbose)
    elif vuln == "xss":
        if ctx.session is None:
            return []
        raw = MA.build_xss_tools(ctx.session, target=t)
        goal = _goal_with_hints(bb, "xss", t.url,
                                f"반영 지점 {t.url} [{t.param}] 이 XSS 에 취약한지 판정하라.")
        fs = MA._run_expert(
            "xss", lambda: MA.XSSDetector().run(ctx.session, t), raw, MA._XSS_DIG, goal,
            t.url, MA._target_method(t), t.param, ctx.model, 6, [0], ctx.verbose,
            use_detector=ctx.use_detector, raw_prompt=MA._XSS_RAW, kind=getattr(t, "kind", ""))
        _reprobe(fs, "xss", lambda: MA.build_xss_tools(ctx.session, target=t), ctx.verbose)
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
        _reprobe(fs, "idor", lambda: MA._idor_raw_tools(vurl, attacker, victim, owner_url=ourl), ctx.verbose)
    for f in fs:
        bb.post_finding(f, source_task=task)     # 통신: 발견 공유 + 교차 후속 제안
    bb.note_done(task)
    return fs


def _outcome_summary(task: Task, fs: list[Finding]) -> str:
    _u = _disp_url(task.url)   # WVA_MASK_URLS!=0 이면 가림(상태창·이벤트로그와 동일 범위)
    if fs:
        sigs = ", ".join(sorted({getattr(f, "signal", "") or "?" for f in fs}))
        return f"{task.vuln} @ {_u}: 취약 ({sigs})"
    return f"{task.vuln} @ {_u}: 신호 없음(또는 의심 티어)"


def _build_tasks(profile: Any, base_url: str, auth: list, bb: Blackboard,
                 verbose: bool) -> None:
    """baseline 과 동일한 계획으로 per-endpoint 전문가 과제(plan)를 블랙보드에 등록.

    이 집합이 '측정 대상 표면' 전체다. 단, **오케스트레이터 경로엔 결정론 drain 이 없다** —
    오케스트레이터가 디스패치하지 않은 과제는 미처리로 남아 커버리지 손실로 측정된다(그래서
    디스패치 순서/예산이 recall 에 직접 영향). classic for-loop(--no-orchestrated)만 전수 드레인한다.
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
        if "xss" in hint and (t.kind in ("query", "path_self", "header", "cookie")
                              or MA._form_xss_dispatch_ok(ip, t)):
            xss_q.append((MA._priority(ip, t), ip, t))
    sqli_q = MA._dedup_by_endpoint(sqli_q, route_param)
    xss_q = MA._dedup_by_endpoint(xss_q, route_param)

    def _ev(ip: Any, t: Any) -> dict:
        # evidence prior/bandit 셀 산정용 recon 무비용 구조증거(추가 요청 0).
        return {"vuln_hint": list(getattr(ip, "vuln_hint", []) or []),
                "input_type": getattr(ip, "input_type", "") or "",
                "channel": getattr(t, "kind", "") or ""}

    for pr, _ip, t in sqli_q:
        bb.add_plan_task(Task(vuln="sqli", url=t.url, param=t.param,
                              method=getattr(t, "method", "GET"), priority=pr,
                              payload=t, evidence=_ev(_ip, t)))
    for pr, _ip, t in xss_q:
        bb.add_plan_task(Task(vuln="xss", url=t.url, param=t.param, priority=pr,
                              payload=t, evidence=_ev(_ip, t)))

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

    # ── A(패턴추론) 후보 풀: 플랜에 '안 든' grounded (vuln, target) ─────────────────
    # 정적 _build_tasks 가 kind 필터로 떨군 입력면(api_param 등)·교차채널을 모아둔다. 확정 발견의
    # 패턴(같은 param 이름·같은 경로 prefix)에 걸리면 _infer_and_expand 가 동적 과제로 승격 →
    # 통신이 '정적 플랜 밖'을 건드려 non-redundant 해진다(recon 이 본 표면만 쓰므로 환각 아님).
    from .blackboard import endpoint_id as _eid
    planned = set(bb.pending)
    cands: list = []
    seen_c: set = set()
    for ip in ips:
        t = MA._target_with_context(ip, base_url)
        kind = getattr(t, "kind", "") if t is not None else ""
        if t is None:
            continue
        if kind == "form":                        # form=브라우저 제출 XSS 전용(POST·보이는 필드만)
            vulns = ("xss",) if MA._form_xss_dispatch_ok(ip, t) else ()
        elif kind in ("query", "json_body", "form_body"):
            vulns = ("sqli", "xss")               # 디스패치 가능한 주입 채널(sqli/xss _run_expert 호환)
        else:
            continue
        for v in vulns:
            cid = _eid(v, t.url, t.param)
            if cid in planned or cid in bb.done or cid in seen_c:
                continue
            seen_c.add(cid)
            cands.append((v, t))
    bb.set_candidates(cands)
    if verbose and cands:
        print(f"    [A 후보 풀] 플랜 밖 grounded 표적 {len(cands)}개(발견 패턴 걸리면 동적 승격)")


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


def _infer_and_expand(bb: Blackboard, verbose: bool, cap: int = 8) -> int:
    """A(교차-엔드포인트 패턴 추론): 확정 발견들을 **가로질러** 체계적 패턴(같은 param 이름·같은 경로
    prefix)을 뽑고, 그 패턴에 맞는 grounded 후보를 **동적 과제로 승격**한다.

    for-loop 는 전 엔드포인트 균일검사만 하지 '발견 A·B 를 보고 C 를 표적화'하는 일반화 추론을 못 한다
    — 이게 멀티에이전트 통신이 for-loop 를 이기는 지점. 판정은 그대로 리프(0-FP 불변); 여긴 표적만 넓힌다.
    """
    by_param, by_prefix = bb.confirmed_patterns()
    if not by_param and not by_prefix:
        return 0
    promoted = 0
    for v, t in list(bb._candidates):
        if promoted >= cap:
            break
        reason = ""
        if t.param in by_param:
            reason = (f"'{t.param}' 가 {'/'.join(sorted(by_param[t.param]))} 로 확정된 패턴 — "
                      f"같은 param 명 표적 확장")
        else:
            pref = _path_prefix(t.url)
            if pref in by_prefix:
                reason = (f"{_short_url(pref)} 영역에 {'/'.join(sorted(by_prefix[pref]))} 확정 — "
                          f"구조적 이웃 표적 확장")
        if reason and bb.promote_candidate(v, t, reason, origin="inferred"):
            promoted += 1
            if verbose:
                print(f"    [패턴추론→표적확장] {v} @ {_short_url(t.url)} [{t.param}] ← {reason}")
    return promoted


def _mine_surface(task: Task, ctx: "_Ctx", bb: Blackboard, verbose: bool, cap: int = 4) -> int:
    """채널2(응답 채굴): 디스패치한 엔드포인트를 1회 fetch 해 **같은 엔드포인트의 미검사 입력 필드**
    (폼 input/textarea/select name + 쿼리 param)를 추출, 플랜에 없는 param 을 동적 과제로 추가한다.

    정적 _build_tasks 가 엔드포인트당 보통 1개 param 만 테스트하는 공백을 메운다(grounded — 응답에
    실재하는 필드만, 환각 아님). 판정은 그대로 리프(0-FP 불변). 저노이즈: 같은 엔드포인트로 한정 + cap.
    """
    t = task.payload
    if task.vuln not in ("sqli", "xss") or t is None:
        return 0
    url = getattr(t, "url", "") or ""
    if not url:
        return 0
    import copy
    import re
    from urllib.parse import urlsplit, parse_qs
    try:
        sess = ctx.session
        if sess is not None and hasattr(sess, "get"):
            r = sess.get(url, timeout=6)
        else:
            import requests
            r = requests.get(url, cookies=ctx.cookies or {}, timeout=6)
        body = getattr(r, "text", "") or ""
    except Exception:  # noqa: BLE001 - 채굴 실패가 스캔을 막지 않도록
        return 0
    names = set(re.findall(r'<(?:input|textarea|select)[^>]*\bname=["\']?([\w\[\].\-]+)', body, re.I))
    names |= set(parse_qs(urlsplit(url).query).keys())
    added = 0
    for p in sorted(names):
        if added >= cap:
            break
        if not p or p == getattr(t, "param", ""):
            continue
        t2 = copy.copy(t)
        t2.param = p
        bt = getattr(t2, "body_template", None)
        if isinstance(bt, dict) and p not in bt:
            bt = dict(bt)
            bt[p] = "test"
            t2.body_template = bt
        hit = False
        for v in ("sqli", "xss"):
            if bb.promote_candidate(v, t2, f"응답 채굴: {_short_url(url)} 의 미검사 필드 '{p}'",
                                    origin="discovered"):
                hit = True
        if hit:
            added += 1
            if verbose:
                print(f"    [응답채굴→신규필드] {_short_url(url)} [{p}] (sqli+xss)")
    return added


def _reinvestigate_near_misses(bb: Blackboard, ctx: "_Ctx", verbose: bool, cap: int = 10) -> int:
    """B(near-miss 재조사 에이전트): 1차 llm-probe 가 '의심'만 남긴 입력점을 **다른 프리미티브**
    (결정론 탐지기 표준 배터리 — llm_probe 경로에선 스킵됨)로 2차 재조사한다.

    배터리가 LLM 자가프로빙이 놓친 걸 결정론으로 확정하면 리콜 순증. 탐지기는 0-FP 설계라 FP 위험
    없이 추가 발견만. (수동 near-miss 티어를 '능동 2차 조사'로 승격 — for-loop 엔 없는 역할.)
    """
    if not bb.near_misses:
        return 0
    confirmed = set()
    for f in bb.findings:
        loc = getattr(f, "location", {}) or {}
        confirmed.add((getattr(f, "vuln_type", ""), loc.get("url", ""), loc.get("param", "")))
    seen_nm: set = set()
    recovered = 0
    for nm in list(bb.near_misses):
        if recovered >= cap:
            break
        loc = getattr(nm, "location", {}) or {}
        vuln = getattr(nm, "vuln_type", "") or ""
        url = loc.get("url", "") or ""
        param = loc.get("param", "") or ""
        key = (vuln, url, param)
        if vuln not in ("sqli", "xss") or not url or key in confirmed or key in seen_nm:
            continue
        seen_nm.add(key)
        t = bb._seen_targets.get(endpoint_id(vuln, url, param))
        if t is None:
            continue
        det: list = []
        try:
            if vuln == "sqli":
                det = MA.SQLiDetector().run(ctx.session, t) or []
            else:
                det = MA.XSSDetector().run(ctx.session, t) or []
        except Exception:  # noqa: BLE001 - 재조사 실패가 스캔을 막지 않도록
            det = []
        if det:
            for f in det:
                bb.post_finding(f)
            confirmed.add(key)
            recovered += 1
            if verbose:
                print(f"    [near-miss 재조사→확정] {vuln} @ {_short_url(url)} [{param}] (결정론 배터리)")
    return recovered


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
                          agent_confirm: bool = False,
                          single_agent: bool = False,
                          single_agent_lead: str = "sqli",
                          admin: Any = None,
                          allow_writes: bool = True,
                          orch_steps: int | None = None) -> list[Finding]:
    """LLM 오케스트레이터 + 공유 블랙보드 위에서 전문가를 조율. Finding 목록 반환.

    판정은 _run_expert 가 유지한다(기본 llm_probe=True: SQLi/XSS=scaffold LLM N=3 투표+코드
    수치가드, IDOR=atom 결정론). **드레인 없음** — 오케스트레이터가 안 돌린
    plan 과제는 미처리로 남기고 그 수를 측정값으로 보고한다(LLM 조율 실력을 정직하게 잰다).
    """
    auth = auth or []
    MA.set_judge_mode(judge_mode, judge_positives, scaffold_only, atom_gate, llm_probe,
                      agent_confirm, single_agent, single_agent_lead)
    MA._NEAR_MISSES = []                           # near-miss 티어 리셋(get_last_near_misses 로 회수)

    bb = Blackboard()
    bb.facts["_model"] = model                     # 구조추론·패스가 쓰는 모델
    ctx = _Ctx(session=session, model=model, advisor=advisor, poc_fixed=poc_fixed,
               run_exploit=run_exploit, use_detector=use_detector,
               cookies=MA._session_cookies(session), verbose=verbose)

    _build_tasks(profile, base_url, auth, bb, verbose)
    n_plan = len(bb.pending)
    if (os.environ.get("WVA_ORCH_PRIORITIZE", "1") != "0"
            and os.environ.get("WVA_ORCH_PRIOR", "lexical").lower() == "probe"
            and os.environ.get("WVA_ORCH_BANDIT", "0") == "0"):
        # 무-LLM 사전프로브: **엔드포인트당 1회**(기준/변형 2요청) 관측을 캐시해, 같은 입력점의
        # sqli·xss 과제가 그 관측을 공유한다(과제마다 재요청 안 함). 점수는 취약점별로 다르게
        # 매겨(SQLi↔오류/상태/길이, XSS↔미이스케이프 반사) 점수순으로 LLM 디스패치 예산을 배분한다
        # — 순서만 바꿀 뿐 판정·0-FP 불변. 오케스트레이터 경로엔 drain 이 없어 순서가 recall@budget
        # 에 직접 영향(그래서 신호로 배분). IDOR 은 교차접근이라 단발 에코로 신호를 못 재 제외(0 유지).
        # 세션/파괴 엔드포인트(로그아웃·로그인·비밀번호 변경/리셋·CSRF 송금)는 사전프로브에서 제외한다.
        # 필터 끔으로 열거되면 이들도 과제가 되는데, 프로브(특히 본문 POST)가 로그아웃시키거나 값을
        # 바꿔 뒤 과제를 망칠 수 있다. 이는 라벨 기반 '탐지 스코프' 필터가 아니라 **안전 가드**이며
        # 점수만 0 으로 둘 뿐 과제 자체는 그대로 디스패치된다(완결성 영향 없음).
        import re as _re_ss
        _SESS = _re_ss.compile(r"(logout|login|passwo?rd|pw_change|reset|csrf)", _re_ss.I)
        _obs_cache: dict = {}
        _eps = 0; _skip = 0
        for _t in bb.pending.values():
            if _t.vuln == "idor":
                continue
            tgt = _t.payload
            if tgt is None or not getattr(tgt, "url", None):
                continue
            if _SESS.search(tgt.url):
                _skip += 1
                continue                          # 세션/파괴 위험 → 프로브 생략(점수 0 유지)
            _key = (tgt.url, getattr(tgt, "param", ""), getattr(tgt, "kind", ""))
            if _key not in _obs_cache:
                _obs_cache[_key] = MA._probe_observe(tgt, ctx.cookies)
                _eps += 1
            _t.probe_score = MA._probe_score_for(_t.vuln, _obs_cache[_key])
        if verbose:
            print(f"    [사전프로브] 입력점 {_eps}곳 무-LLM 관측(엔드포인트당 1회)·취약점별 점수화 "
                  f"완료 → 점수순 디스패치 (세션/파괴 {_skip}건 프로브 제외)")
    if verbose:
        print(f"    [오케스트레이터] 계획 과제 {n_plan}개 — LLM 이 순서·후속을 조율 "
              f"(판정 리프: SQLi/XSS=scaffold LLM N=3+코드 수치가드, IDOR=atom · 드레인 없음 = LLM 커버리지 정직 측정)")

    # ── LLM 오케스트레이터(유계 히스토리): 매 사이클 [system + 현재 블랙보드 상태]만으로 재프롬프트 ──
    # 히스토리를 누적하지 않아 컨텍스트가 과제 수 N 과 무관하게 O(1) — 주스숍/bWAPP 처럼 큰 표면도
    # 2048/4096 창에 안 잘린다(블랙보드가 상태원본, 메시지 히스토리는 그와 중복이라 버린다).
    # 종료 경로 2개를 모두 막는다: ① finish(plan 남으면 거부) ② 도구 없이 산문 종료(넛지하고 계속).
    # 둘 다 코드 드레인이 아니다 — dispatch 는 여전히 LLM 이 id 를 골라 호출해야 커버리지가 는다.
    # 연속 무진전(산문종료·무효id·finish거부)이 상한을 넘으면 정직하게 포기(커버리지 손실로 측정).
    orch_ctx = int(os.environ.get("WVA_ORCH_NUM_CTX", "4096"))   # 유계라 4096 이면 충분(VRAM 여유)
    # 오케스트레이터(디스패치 선택) LLM 도 temperature·seed 고정 → 재현성(판정과 동일 정책).
    llm = OllamaClient(model=model, num_ctx=orch_ctx,
                       temperature=float(os.environ.get("WVA_LLM_TEMP", "0.7")),
                       seed=int(os.environ.get("WVA_LLM_SEED", "0")) * 1000)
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
    # 기본 예산은 과제 수에 비례(n_plan*3+10). 필터 켬/끔처럼 **과제 수가 다른** 조건을 직접
    # 비교할 땐 예산을 고정해야 공정 → WVA_ORCH_STEPS 로 하드셋(동일 디스패치 예산). env 우선,
    # 그다음 호출인자 orch_steps, 없으면 비례식. (lexical vs probe 는 과제 수가 같아 비례식도 공정.)
    _env_steps = os.environ.get("WVA_ORCH_STEPS")
    if _env_steps and _env_steps.isdigit():
        steps = int(_env_steps)
    else:
        steps = orch_steps if orch_steps is not None else (n_plan * 3 + 10)
    max_steps = max(6, steps)
    max_noprog = max(8, n_plan // 3)      # 연속 무진전 허용 상한 → 넘으면 '7b 가 조율 못 함'으로 정직 포기
    # 주 제한 = **디스패치 수**(max_steps) + 무진전(max_noprog). budget_s 는 '진짜 안전퓨즈'(런어웨이
    # 방지)일 뿐이다. 과거 max(600, n_plan*60)은 qwen 느린 디그(~130s/건)보다 작아 ~46%에서
    # '시간상한'이 **주 제한**이 됐다 → 커버리지 손실이 조율신호가 아니라 **모델속도 아티팩트**였다
    # (같은 표면·설정에서 빠른 Haiku 는 35/35 완주·finish 도달, 느린 qwen 만 중도 컷). 이제 디스패치
    # 수가 바운드하고 budget_s 는 넉넉(기본 per-dig*전과제커버*여유), env WVA_ORCH_BUDGET_S 로 하드실링.
    _fuse_default = max(1800, n_plan * MA._LLM_PROBE_TIME_S * 4)   # 넉넉 — 디스패치 수가 먼저 바운드
    budget_s = int(os.environ.get("WVA_ORCH_BUDGET_S", str(_fuse_default)))
    _prioritize = os.environ.get("WVA_ORCH_PRIORITIZE", "1") != "0"
    _prior_mode = os.environ.get("WVA_ORCH_PRIOR", "lexical").lower()
    _bandit = _prioritize and os.environ.get("WVA_ORCH_BANDIT", "0") != "0"
    if verbose:
        print(f"    [오케스트레이터] 유계 히스토리 모드 · num_ctx={orch_ctx} · max_steps={max_steps} "
              f"· 무진전상한={max_noprog} · 안전퓨즈={budget_s}s (주제한=디스패치수, 시간은 퓨즈만)")
        if not _prioritize:
            _desc = "OFF — id 사전식(baseline ≈ 무작위)"
        else:
            _p = {"lexical": "lexical(라우트·param·채널 사전)",
                  "evidence": "evidence(recon 무비용 구조증거)",
                  "probe": "probe(무-LLM 사전프로브 신호점수)"}.get(_prior_mode, _prior_mode)
            _desc = (f"ON · prior={_p}"
                     + (f" · bandit=Thompson(cell=vuln×채널×param, 온라인 확정/미확정 갱신)"
                        if _bandit else " · bandit=OFF(정적)"))
        print(f"    [우선순위화] {_desc} · recall@budget 최적화 (순서만; 판정·완결성 불변)")

    start = time.monotonic()
    last_outcome = "아직 없음"
    no_progress = 0
    orch_end = "정상완료"
    for step in range(1, max_steps + 1):
        if time.monotonic() - start >= budget_s:
            orch_end = "안전퓨즈(시간) 도달 — 조율 아닌 런타임 상한(WVA_ORCH_BUDGET_S)"; break
        remaining = bb.remaining_plan()
        if not remaining and not bb.followups:
            orch_end = "정상완료(대기 0)"; break
        if no_progress >= max_noprog:
            orch_end = f"무진전 {no_progress}연속 — 정직 포기(7b 조율실패)"; break
        # 유계 컨텍스트: 히스토리 없이 '현재 상태'만 담은 단일 user 메시지로 재프롬프트
        _hint = ("목록은 **가능성(juiciness) 높은 순**으로 정렬돼 있으니 되도록 위쪽부터 골라라. "
                 if _prioritize else "")
        user = (f"현재 상태:\n{bb.render_state()}\n\n직전 결과: {last_outcome}\n\n"
                f"대기 중인 계획 과제 {len(remaining)}개가 남아 **아직 끝나지 않았다**. 위 대기 목록에서 "
                f"다음 과제 하나의 **핸들**(예: t7)을 그대로 골라 지금 dispatch 를 호출하라(sqli·xss·idor 고르게). "
                f"{_hint}대기가 0 이 되면 그때만 finish.")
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
                        tag = {"plan": "계획", "followup": "후속",
                               "discovered": "발견", "inferred": "추론"}.get(task.origin, task.origin)
                        print(f"\n=== [오케스트레이터→{tag} {task.vuln} 전문가] "
                              f"{task.url} [{task.param}] ===")
                    fs = _dispatch_task(task, ctx, bb)
                    last_outcome = _outcome_summary(task, fs)
                    progressed = True
                    _mine_surface(task, ctx, bb, verbose)   # 채널2: 미검사 필드 응답 채굴
                    if fs:                        # A: 새 확정 → 패턴 추론으로 표적 확장(동적 과제)
                        _infer_and_expand(bb, verbose)
            else:
                last_outcome = f"알 수 없는 도구: {tc.name}"
        if progressed:
            no_progress = 0
        if done_finish:
            orch_end = "정상완료(finish)"; break

    if verbose:
        print(f"    [오케스트레이터 종료] {orch_end}  (num_ctx={orch_ctx}, {step}스텝)")

    # ── B(near-miss 재조사): '의심'만 남은 입력점을 결정론 배터리로 2차 조사(리콜↑, 0-FP 유지) ──
    rec = _reinvestigate_near_misses(bb, ctx, verbose)
    if verbose and rec:
        print(f"    [near-miss 재조사] 결정론 배터리로 +{rec}건 확정 복구")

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
