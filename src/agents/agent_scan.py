"""agent_scan — '도구를 고르는' 펜테스트 에이전트(Phase 2).

loop.py 의 Agent(네이티브 function-calling)로 scan_toolbox 를 운전한다. LLM 이 list_targets
로 표면을 '클러스터'로 보고 **어디에 어떤 도구를 쓸지 선택**한다(운전 = LLM). 확정은 결정론(0 FP).

3단 구성:
  (1) 자유 탐색 — 에이전트가 클러스터 지도(list_targets)를 보고 scan_cluster/scan_* 를 골라 호출.
  (2) 커버리지 재계획 루프 — 아직 안 덮은 '클러스터'를 라운드마다 되먹여, LLM 이 다음 수를
      scan_cluster 로 고르게 한다(7b 의 짧은 지평을 짧은 라운드 체이닝으로 우회). 선택은 LLM,
      확정은 결정론 — 블라인드 스윕 의존을 줄이는 핵심 단계.
  (3) 스윕 — 기본은 '섀도 계측' 모드: 결정론 확정을 실행하되 결과엔 기여하지 않고, 지능층이
      놓친 '고유 구멍' 수만 로깅한다(블라인드 스윕 은퇴를 위한 측정). shadow=False 면 종전처럼
      안전망으로 findings 에 합류해 리콜 붕괴를 막는다.
에이전트가 운전을 잘할수록 (2)(3)은 거의 일하지 않는다 — 궁극 목표는 (3)의 고유 캐치=0.
"""

from __future__ import annotations

from typing import Any

from ..agent.loop import Agent
from .toolbox import _FAN_KINDS, _abs, build_scan_toolbox

_SYSTEM = (
    "너는 웹 취약점 펜테스트 에이전트다. 목표: 허용된 테스트 사이트에서 XSS·SQLi·IDOR 를 찾아 "
    "확정한다. 반드시 한국어로만 생각하고 말한다.\n"
    "작업 방식(한 번에 한 도구씩, ReAct):\n"
    "1) 먼저 list_targets 를 호출해 공격 표면을 '클러스터'(엔드포인트 패밀리)로 본다 — 각 cluster "
    "의 'tool' 이 권장 도구, 'hint' 가 의심 유형이다.\n"
    "2) **클러스터를 골라 scan_cluster(cluster_id, tool) 로 그 묶음 전체를 한 번에 검사하라.** "
    "한 수로 여러 입력점을 덮으니 이걸 우선 쓴다. 특정 한 입력점만 정밀히 보려면 "
    "scan_sqli/scan_xss(url,param)·check_idor(url) 를 쓴다.\n"
    "3) XSS·SQLi·IDOR **세 유형을 각각 최소 한 번은** 덮어야 한다 — 검색/상품/로그인 류 클러스터엔 "
    "SQLi, 브라우저 렌더 파라미터엔 XSS, 객체 id(path) 클러스터엔 IDOR. 본문 쓰기 IDOR 이 "
    "의심되면 check_body_idor() 를 한 번(인자 없음).\n"
    "4) 같은 대상은 반복하지 않는다. confirmed=true(또는 confirmed>0)면 결정론 측정으로 확정된 "
    "것이다(기록은 시스템이 하니 네가 따로 적지 않는다).\n"
    "5) 세 유형을 덮었고 유망한 클러스터를 다 봤을 때에만 한국어 한 문장으로 마친다(도구 호출 없이).\n"
    "중요: list_targets 만 호출하고 멈추지 마라 — 반드시 scan_cluster 나 scan_* 로 실제 검사하라."
)

_COVER_SYS = (
    "너는 '아직 검사하지 않은 클러스터 목록'을 받아 유망한 것을 골라 검사하는 펜테스트 "
    "에이전트다. 각 라운드에 scan_cluster(cluster_id, tool) 를 1~3번 호출해 그 클러스터들을 "
    "덮어라(각 항목의 권장 tool 사용). 본문 쓰기 IDOR 이 남았다 하면 check_body_idor() 도 한 번. "
    "설명은 짧게, 도구 호출 위주. 한국어."
)

_TOOL_BUCKET = {"scan_sqli": "sqli", "scan_xss": "xss", "check_idor": "idor"}


def run_agent_scan(profile: Any, base_url: str, client: Any, session: Any = None,
                   auth: list | None = None, max_steps: int = 24,
                   safety_sweep: bool = False, max_sweep: int = 40,
                   coverage: bool = True, max_rounds: int = 4, sweep_shadow: bool = True,
                   llm_poc: bool = True, poc_fixed: bool = True,
                   verbose: bool = True) -> list:
    """도구선택 에이전트로 스캔 → 확정 Finding(위치 기준 중복 제거) 목록.

    (1) 자유 탐색 → (2) 커버리지 재계획 루프(미검 클러스터를 되먹여 LLM 이 다음 수 선택).
    운전(선택)은 LLM, 확정은 결정론(0 FP).

    블라인드 스윕은 **잠정 은퇴**(기본 미동작): 측정 결과 ①② 가 진짜 구멍을 전부 덮고, 스윕의
    남은 '고유 캐치'는 오탐(비결정 엔드포인트)뿐이었다. 필요시 safety_sweep=True 로 재소환한다
    (sweep_shadow=True=계측 로깅, False=백스톱 합류).
    """
    auth = auth or []
    poc_advisor = None
    if llm_poc:
        try:
            from ..agent.poc_advisor import LLMPoCAdvisor
            poc_advisor = LLMPoCAdvisor(client=client, verbose=verbose)
        except Exception:  # noqa: BLE001
            poc_advisor = None
    reg, findings, tested, clusters = build_scan_toolbox(
        session, base_url, profile, auth=auth, poc_advisor=poc_advisor, poc_fixed=poc_fixed)
    agent = Agent(client, reg, system_prompt=_SYSTEM, max_steps=max_steps,
                  time_limit_s=600, verbose=verbose)
    try:
        agent.run("이 사이트의 XSS·SQLi·IDOR 를 찾아 확정해줘. 먼저 list_targets 를 호출하라.")
    except Exception as exc:  # noqa: BLE001 - 에이전트가 실패해도 루프/스윕은 돈다
        if verbose:
            print(f"[에이전트] 중단: {str(exc)[:100]}")
    if verbose:
        print(f"[에이전트] 자유탐색: 확정 {len(findings)}건, 호출 대상 {len(tested)}개")
    if coverage:
        cover_agent = Agent(client, reg, system_prompt=_COVER_SYS, max_steps=5,
                            time_limit_s=200, verbose=False)
        _cluster_coverage(cover_agent, clusters, tested, findings, auth, max_rounds, verbose)
    if safety_sweep:
        _sweep(reg, profile, base_url, auth, tested, findings, max_sweep, verbose,
               shadow=sweep_shadow)
    if verbose and getattr(reg, "_timing", None):
        tot = sum(v[1] for v in reg._timing.values())
        print(f"[시간] 도구 실행 합계 {tot:.1f}s (나머지는 LLM 추론·오버헤드)")
        for n, (c, s) in sorted(reg._timing.items(), key=lambda kv: -kv[1][1]):
            print(f"    {n}: {c}회 {s:.1f}s")
    return _dedup(findings)


def _cluster_covered(c: dict, tested: set) -> bool:
    """클러스터가 '권장 도구' 기준으로 다 검사됐는지 — fan 가능한 멤버가 모두 tested 면 True."""
    tool = c["tool"]
    bucket = _TOOL_BUCKET.get(tool)
    allowed = _FAN_KINDS.get(tool, set())
    fanable = [m for m in c["members"] if m["kind"] in allowed]
    if not fanable:
        return True                         # 이 도구로 칠 멤버 없음 → 커버리지 대상 아님
    for m in fanable:
        key = ("idor", m["url"]) if tool == "check_idor" else (bucket, m["url"], m["param"])
        if key not in tested:
            return False
    return True


def _uncovered(clusters: dict, tested: set) -> list:
    """아직 권장 도구로 안 덮인 testable·비노이즈 클러스터(IDOR/집중힌트 먼저)."""
    out = [c for c in clusters.values()
           if c["testable"] and not c["noise"] and not _cluster_covered(c, tested)]
    out.sort(key=lambda c: (0 if (c["is_idor"] or c["focused"]) else 1, c["label"]))
    return out


def _cluster_coverage(agent, clusters, tested, findings, auth, max_rounds, verbose):
    """②③: 미검 클러스터 목록을 에이전트에 되먹여(재계획) scan_cluster 로 덮게 한다.

    7b 의 짧은 지평을 '짧은 라운드 체이닝'으로 우회 — 라운드마다 남은 클러스터를 보여주고
    LLM 이 다음 수를 고른다(= 선택이 LLM, 확정은 결정론). 블라인드 스윕 의존을 줄이는 핵심 단계.
    """
    body_pending = len(auth) >= 2 and ("body-idor",) not in tested
    rounds = 0
    for rnd in range(max_rounds):
        uncovered = _uncovered(clusters, tested)
        if not uncovered and not body_pending:
            break
        lines = [f'- {c["id"]} {c["label"]} (권장 {c["tool"]}, 의심 {c["hint"] or "?"})'
                 for c in uncovered[:12]]
        if body_pending:
            lines.append("- 본문 쓰기 IDOR 미검 → check_body_idor() 한 번")
        goal = ("아직 검사하지 않은 클러스터다. 이 중 유망한 1~3개를 scan_cluster(cluster_id, "
                "tool) 로 덮어라(권장 tool 사용). XSS·SQLi·IDOR 를 골고루:\n" + "\n".join(lines))
        before = len(tested)
        if verbose:
            print(f"[커버리지] 라운드 {rnd + 1}: 미검 클러스터 {len(uncovered)}개 제시")
        try:
            agent.run(goal)
        except Exception as exc:  # noqa: BLE001
            if verbose:
                print(f"[커버리지] 라운드 {rnd + 1} 중단: {str(exc)[:80]}")
            break
        rounds = rnd + 1
        body_pending = len(auth) >= 2 and ("body-idor",) not in tested
        if len(tested) == before:           # 진전 없음 → 더 돌려도 소용없음
            if verbose:
                print(f"[커버리지] 라운드 {rnd + 1}: 진전 없음 — 중단")
            break
    if verbose:
        rem = len(_uncovered(clusters, tested))
        print(f"[커버리지] {rounds}라운드 — 미검 클러스터 {rem}개, 누적 확정 {len(findings)}건")


def _sweep(reg, profile, base_url, auth, tested, findings, max_sweep, verbose, shadow=True):
    """에이전트/넛지가 안 건드린 고가치 입력점을 결정론으로 훑는다.

    shadow=True(계측 모드): 결정론 확정을 **그대로 실행**하되 최종 findings 에는 **기여하지 않고**,
      '지능층(에이전트+넛지)이 놓쳐 블라인드 스윕만 잡았을 고유 구멍'을 로깅만 한다.
      → 스윕 은퇴(궁극 목표)를 위한 측정: 매 런 '스윕 고유 캐치' 수가 0 에 수렴하는지 본다.
    shadow=False(백스톱 모드): 종전처럼 확정을 findings 에 더해 리콜 붕괴를 막는다.
    """
    before, n = len(findings), 0
    for ip in getattr(profile, "input_points", []) or []:
        if n >= max_sweep:
            break
        url = _abs(base_url, ip.location)
        method = (ip.method or "GET").upper()
        # GET 쿼리/API 파라미터 → SQLi(쿼리 주입). 쿼리(브라우저 렌더)는 XSS 도.
        if ip.kind in ("query", "api_param") and method == "GET":
            if ("sqli", url, ip.param) not in tested and "scan_sqli" in reg:
                reg.call("scan_sqli", {"url": url, "param": ip.param}); n += 1
            if ip.kind == "query" and ("xss", url, ip.param) not in tested and "scan_xss" in reg:
                reg.call("scan_xss", {"url": url, "param": ip.param}); n += 1
        # json_body/form_body 쓰기 필드 → SQLi(로그인 등). scan_sqli 가 주입면을 복원한다.
        if ip.kind in ("json_body", "form_body") and method in ("POST", "PUT", "PATCH"):
            if ("sqli", url, ip.param) not in tested and "scan_sqli" in reg:
                reg.call("scan_sqli", {"url": url, "param": ip.param}); n += 1
        # path_id → IDOR(피해자 id 로 해석)
        if ip.kind == "path_id" and len(auth) >= 2 and "check_idor" in reg:
            vid = str(getattr(auth[1], "owned_id", "") or "1")
            iurl = _abs(base_url, (ip.location or "").replace("{id}", vid))
            if ("idor", iurl) not in tested:
                reg.call("check_idor", {"url": iurl}); n += 1
    if len(auth) >= 2 and ("body-idor",) not in tested and "check_body_idor" in reg:
        reg.call("check_body_idor", {}); n += 1
    added = findings[before:]                       # 스윕이 더한 확정(연속·말미)
    if not shadow:
        if verbose:
            print(f"[안전망 스윕] 미검 {n}개 훑음 → +{len(added)}건 확정")
        return []
    # 계측(섀도): 스윕 확정을 findings 에서 걷어내고, 지능층이 놓친 '고유' 구멍만 로깅
    del findings[before:]
    seen = {(f.vuln_type, (f.location or {}).get("url", ""), (f.location or {}).get("param", ""))
            for f in findings}
    uniq = [f for f in added
            if (f.vuln_type, (f.location or {}).get("url", ""),
                (f.location or {}).get("param", "")) not in seen]
    if verbose:
        print(f"[섀도 스윕] 훑음 {n}개 · 스윕이었다면 확정 {len(added)}건 · "
              f"지능층(에이전트+넛지)이 놓친 고유 구멍 {len(uniq)}건")
        for f in uniq:
            loc = f.location or {}
            print(f"    [섀도-고유] {f.vuln_type}/{getattr(f, 'signal', '')} "
                  f"{loc.get('url', '')} param={loc.get('param', '')}")
    return uniq


def _dedup(findings: list) -> list:
    """같은 (유형, url, param) 위치의 중복 finding 제거."""
    seen: set = set()
    out: list = []
    for f in findings:
        loc = f.location or {}
        key = (f.vuln_type, loc.get("url", ""), loc.get("param", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out
