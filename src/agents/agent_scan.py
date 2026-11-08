"""agent_scan — '도구를 고르는' 펜테스트 에이전트(Phase 2).

loop.py 의 Agent(네이티브 function-calling)로 scan_toolbox 를 운전한다. LLM 이 list_targets
로 표면을 보고 **어떤 도구를 어디에 쓸지 선택**한다(운전 = LLM). 각 도구의 확정은 결정론(0 FP).

3단 구성:
  (1) 자유 탐색 — 에이전트가 표면(list_targets)을 보고 스스로 도구를 골라 호출.
  (2) 커버리지 넛지 — 자유 탐색이 안 건드린 유형에 '유망 타깃 하나'를 쥐여주고 도구 호출을
      유도한다. 도구 호출·판정은 여전히 에이전트/결정론 — 블라인드 스윕 의존을 줄이는 단계.
  (3) 안전망 스윕 — 그래도 안 훑인 고가치 입력점을 결정론으로 마저 훑어 리콜 붕괴를 막는다.
에이전트가 운전을 잘할수록 (2)(3)은 거의 일하지 않는다.
"""

from __future__ import annotations

from typing import Any

from ..agent.loop import Agent
from .toolbox import _abs, build_scan_toolbox

_SYSTEM = (
    "너는 웹 취약점 펜테스트 에이전트다. 목표: 허용된 테스트 사이트에서 XSS·SQLi·IDOR 를 찾아 "
    "확정한다. 반드시 한국어로만 생각하고 말한다.\n"
    "작업 방식(한 번에 한 도구씩, ReAct):\n"
    "1) 먼저 list_targets 를 호출해 공격 표면을 본다 — 각 target 의 'tool' 필드가 권장 도구, "
    "'hint' 는 의심 유형이다.\n"
    "2) target 을 하나 골라 그 도구를 호출하고(scan_sqli/scan_xss/check_idor), 결과(confirmed)를 "
    "본 뒤 다음 target 으로 넘어간다. 표면을 한 턴에 몰아치지 말고 하나씩.\n"
    "3) XSS·SQLi·IDOR **세 유형을 각각 최소 한 번은** 시도해야 한다. 본문 쓰기 IDOR 이 의심되면 "
    "check_body_idor() 를 한 번 호출한다(인자 없음).\n"
    "4) 같은 (도구,대상)은 반복하지 않는다. confirmed=true(또는 confirmed>0)면 결정론 측정으로 "
    "확정된 것이다(기록은 시스템이 하니 네가 따로 적지 않는다).\n"
    "5) 세 유형을 모두 시도했고 더 볼 표면이 없을 때에만 한국어 한 문장 요약으로 마친다(도구 호출 없이).\n"
    "중요: list_targets 만 호출하고 멈추지 마라 — 반드시 스캔 도구를 호출해 실제로 검사하라."
)

_NUDGE_SYS = (
    "너는 지정된 도구 하나를 호출하는 에이전트다. 사용자가 말한 도구를 그 인자 그대로 **한 번** "
    "호출하라. 설명하지 말고 도구 호출만 한다. 한국어."
)


def run_agent_scan(profile: Any, base_url: str, client: Any, session: Any = None,
                   auth: list | None = None, max_steps: int = 24,
                   safety_sweep: bool = True, max_sweep: int = 40,
                   nudge: bool = True, verbose: bool = True) -> list:
    """도구선택 에이전트로 스캔 → 확정 Finding(위치 기준 중복 제거) 목록."""
    auth = auth or []
    reg, findings, tested = build_scan_toolbox(session, base_url, profile, auth=auth)
    agent = Agent(client, reg, system_prompt=_SYSTEM, max_steps=max_steps,
                  time_limit_s=600, verbose=verbose)
    try:
        agent.run("이 사이트의 XSS·SQLi·IDOR 를 찾아 확정해줘. 먼저 list_targets 를 호출하라.")
    except Exception as exc:  # noqa: BLE001 - 에이전트가 실패해도 넛지/안전망은 돈다
        if verbose:
            print(f"[에이전트] 중단: {str(exc)[:100]}")
    if verbose:
        print(f"[에이전트] 자유탐색: 확정 {len(findings)}건, 호출 대상 {len(tested)}개")
    if nudge:
        _nudge_coverage(client, reg, profile, base_url, auth, tested, findings, verbose)
    if safety_sweep:
        _sweep(reg, profile, base_url, auth, tested, findings, max_sweep, verbose)
    return _dedup(findings)


def _candidates(profile, base_url, auth) -> dict:
    """유형별 '유망 타깃 하나'(넛지용). 힌트 일치를 우선한다."""
    b = auth[1] if len(auth) > 1 else None
    best: dict = {}

    def consider(typ, cand, score):
        if typ not in best or score > best[typ][0]:
            best[typ] = (score, cand)

    for ip in getattr(profile, "input_points", []) or []:
        method = (ip.method or "GET").upper()
        url = _abs(base_url, ip.location)
        hint = ip.vuln_hint
        if ip.kind in ("query", "api_param", "json_body", "form_body"):
            consider("sqli", {"url": url, "param": ip.param}, 2 if hint == "sqli" else 1)
        if ip.kind == "query" and method == "GET":
            consider("xss", {"url": url, "param": ip.param}, 2 if hint == "xss" else 1)
        if ip.kind == "path_id" and b is not None:
            vid = str(getattr(b, "owned_id", "") or "1")
            iurl = _abs(base_url, (ip.location or "").replace("{id}", vid))
            consider("idor", {"url": iurl, "param": ip.param}, 2 if hint in ("idor", None) else 1)
    out = {k: v[1] for k, v in best.items()}
    if b is not None:
        out["body-idor"] = {"url": "", "param": ""}
    return out


def _nudge_coverage(client, reg, profile, base_url, auth, tested, findings, verbose):
    """에이전트가 안 건드린 유형을 유망 타깃 하나로 유도(도구 호출은 에이전트가 한다).

    블라인드 스윕에 넘기기 전에, '각 유형 최소 한 번'을 에이전트 손으로 치르게 하는 단계.
    """
    cands = _candidates(profile, base_url, auth)
    done = {t[0] for t in tested}
    plan = [("sqli", "scan_sqli"), ("xss", "scan_xss"),
            ("idor", "check_idor"), ("body-idor", "check_body_idor")]
    nudger = Agent(client, reg, system_prompt=_NUDGE_SYS, max_steps=3,
                   time_limit_s=150, verbose=False)
    tried = 0
    for typ, tool in plan:
        if typ in done or tool not in reg:
            continue
        c = cands.get(typ)
        if c is None:
            continue
        if typ == "body-idor":
            goal = "check_body_idor() 를 인자 없이 호출하라."
        elif typ == "idor":
            goal = f'check_idor(url="{c["url"]}") 를 호출하라.'
        else:
            goal = f'{tool}(url="{c["url"]}", param="{c["param"]}") 를 호출하라.'
        if verbose:
            print(f"[넛지] {typ} 미시도 → {tool} 유도")
        try:
            nudger.run(goal)
        except Exception as exc:  # noqa: BLE001
            if verbose:
                print(f"[넛지] {typ} 실패: {str(exc)[:80]}")
        tried += 1
    if verbose:
        print(f"[넛지] {tried}개 유형 유도, 누적 확정 {len(findings)}건")


def _sweep(reg, profile, base_url, auth, tested, findings, max_sweep, verbose):
    """에이전트/넛지가 안 건드린 고가치 입력점을 결정론으로 마저 훑는다(최종 백스톱)."""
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
    if verbose:
        print(f"[안전망 스윕] 미검 {n}개 훑음 → +{len(findings) - before}건 확정")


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
