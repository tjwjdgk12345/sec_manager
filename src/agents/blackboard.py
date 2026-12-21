"""공유 블랙보드 — 멀티에이전트 '통신' 축의 토대(실험: orchestrated 모드).

기존 run_multiagent_scan 은 전문가(sqli/xss/idor)가 서로 말을 섞지 않는다 — 끝에
findings 리스트만 합쳤다("멀티-스페셜리스트 파이프라인"). 이 블랙보드는 전문가들이
**발견·구조사실을 한 곳에 쓰고 서로 읽게** 해, 진짜 멀티에이전트의 '통신/공유기억' 줄기를
가져온다. 단 **판정은 전문가 리프가 한다**(블랙보드는 판정 안 함): 기본 경로(full_scan 은
llm_probe=True)에서 **SQLi/XSS 확정은 scaffold(코드 증거카드·정량수치 + LLM N=3 자기일관성
투표 + 코드 수치가드)가, IDOR 는 atom(결정론 교차접근)이** 한다. 0-FP 는 '증거(코드 정량계산
+시드고정+N=3)와 수치 재확인 가드'에서 오지 단일 결정론 탐지기가 아니다(완결성 불변식 보존).

핵심 객체:
- Task      : 한 전문가가 한 입력면을 조사하는 단위(vuln, url, param). 계획(plan) 또는
              교차전문가 후속(followup)으로 생김.
- Blackboard: 구조 사실(facts)·확정 finding·near-miss·완료 집합(done)·대기 과제(pending)·
              교차 후속(followups)을 담고, LLM 오케스트레이터에 **상태를 요약 렌더**한다.

오케스트레이터는 pending/followups 중 **무엇을 언제** 돌릴지만 고른다(제어흐름 축).
전문가가 돌고 나면 결과를 post_finding/post_near_miss 로 블랙보드에 남기고, 그때 같은
엔드포인트에 대한 **다른 취약점 후속**을 자동 제안한다(통신 축). 최종 비회귀 안전장치로
remaining() 가 남은 plan 과제를 돌려줘, 오케스트레이터가 무엇을 하든 결정론 드레인으로
완결성을 보장한다.
"""

from __future__ import annotations

import os
import random
from dataclasses import dataclass, field
from typing import Any


def endpoint_id(vuln: str, url: str, param: str) -> str:
    """전문가 과제의 안정 키 — (취약점, URL, param) 한 조합당 하나."""
    return f"{vuln}:{url}#{param}"


def _short_url(url: str) -> str:
    """렌더용 축약 — scheme+host 를 떼고 path(+query)만. 토큰 절약 + 사람 가독."""
    try:
        from urllib.parse import urlsplit
        p = urlsplit(url)
        s = p.path or "/"
        if p.query:
            s += "?" + p.query
        return s or url
    except Exception:  # noqa: BLE001
        return url


def _disp_url(url: str) -> str:
    """LLM 오케스트레이터에 보일 URL 표시형. WVA_MASK_URLS!=0 이면 페이지 파일명이 취약 클래스를
    암시하지 않도록 중립 토큰(ep<해시>)으로 가린다 — 상태창·이벤트로그·직전결과 전부 동일 적용.
    (전문가·구조추론 LLM 은 실 URL 로 조사하므로, 가림은 '오케스트레이터 순서결정' 범위에 한정됨.)"""
    if os.environ.get("WVA_MASK_URLS", "0") != "0":
        import hashlib as _hl
        return "ep" + _hl.sha1((url or "").encode()).hexdigest()[:6]
    return _short_url(url)


def _path_prefix(url: str, depth: int = 2) -> str:
    """패턴 그룹핑 키(A 용) — scheme://host + 앞 depth 개 경로 세그먼트. 예: /rest/user/x → host/rest/user.

    같은 prefix = 구조적으로 이웃(예: /rest/user/* 역할검사 결함이 몰리는 영역). 끝 세그먼트는
    보통 리소스명이라 떼고, 상위 묶음으로 '이 영역에 더 있을 법한가'를 본다.
    """
    try:
        from urllib.parse import urlsplit
        p = urlsplit(url)
        segs = [s for s in (p.path or "").split("/") if s]
        if not segs:
            return ""
        return f"{p.scheme}://{p.netloc}/" + "/".join(segs[:depth])
    except Exception:  # noqa: BLE001
        return ""


# ── 디스패치 우선순위(juiciness) 사전(static prior) ─────────────────────────
# 오케스트레이터가 '예산 안에서 더 일찍 확정'하도록 가능성 높은 표적을 앞세우는 **결정론 사전**.
# 신호는 전부 recon 이 이미 본 것(라우트 이름·param 이름·채널종류)뿐 — 환각 없음. 프로젝트 철학
# ('코드가 정량/구조 계산, LLM 은 판단')과 일치: 여기서 코드가 사전확률을 계산하고, LLM 은 그
# 정렬된 목록 위에서 순서를 고른다. 판정엔 전혀 개입 안 함(0-FP 불변). WVA_ORCH_PRIORITIZE=0 이면
# 꺼서 옛 동작(id 사전식)으로 — ablation 노브.
# 전형적 주입/반사 싱크 param 이름(쿼리·폼). 일반 스캐너(ZAP/Burp)의 param 휴리스틱과 같은 계열.
_SINK_PARAMS = {
    "q", "query", "search", "keyword", "term", "s",
    "movie", "title", "name", "firstname", "lastname", "fullname",
    "entry", "login", "email", "user", "username", "uid",
    "msg", "message", "comment", "body", "content", "text", "subject",
    "id", "item", "pid", "date", "year", "genre",
}
# 제어/네비/안티-CSRF 류 — 주입면이 아닌 경우가 압도적(late 로 밀어 예산 절약). bWAPP 의
# security_level 은 거의 모든 페이지에 붙는 대표적 '더미'라 앞세우면 예산을 통째로 먹는다.
_DUD_PARAMS = {
    "security_level", "csrf_token", "csrf", "token", "captcha", "captcha_user",
    "submit", "action", "level", "form", "bug", "phpsessid", "page_id",
}
# 라우트(파일/경로) 어휘 사전 — 취약 라우트가 이름에 단서를 남기는 경우(훈련앱은 노골적,
# 실앱도 /login·/search·/admin·/api/user 처럼 정보적). 일반적 lexical 사전이되 bWAPP 에선 강력.
_ROUTE_HINTS = (
    "sqli", "xss", "htmli", "inject", "search", "login", "ldap", "xml", "json",
    "eval", "href", "mail", "phpi", "ssii", "command", "iframe", "rce", "exec",
    "admin", "user", "account", "profile", "comment", "post", "query",
)


def _task_rank(task: "Task", by_param: dict | None = None,
               by_prefix: dict | None = None) -> int:
    """디스패치 사전확률(낮을수록 먼저). recon-가시 신호만 사용 → 환각 없음.

    - 동적(by_param/by_prefix): 이미 확정된 param 이름·경로 prefix 와 일치하면 강한 부스트
      (= 동적 재우선순위: '취약한 맥을 찾으면 그 맥을 먼저 캔다'). 매 렌더마다 findings 로 재계산.
    - 정적: 라우트 어휘 힌트 · param 싱크/더미 사전 · 채널 기저율.
    판정엔 개입하지 않는다(순서만). 0-FP 불변.
    """
    url = task.url or ""
    param = task.param or ""
    pl = param.lower()
    path = url.split("?", 1)[0].lower()
    r = 0
    # 동적 재우선순위 — 확정 패턴과 일치하는 미처리 표적을 앞으로
    if by_param and param in by_param:
        r -= 6
    if by_prefix:
        pref = _path_prefix(url)
        if pref and pref in by_prefix:
            r -= 4
    # 정적: 라우트 어휘 힌트
    if any(h in path for h in _ROUTE_HINTS):
        r -= 3
    # 정적: param 사전(싱크 vs 더미)
    if pl in _DUD_PARAMS:
        r += 4
    elif pl in _SINK_PARAMS:
        r -= 2
    # 정적: 채널 기저율(직접 주입 채널 > 롱테일)
    kind = getattr(getattr(task, "payload", None), "kind", "") or ""
    if kind in ("query", "form_body", "json_body"):
        r -= 1
    elif kind == "path_self" or param == "__PATH__":
        r += 1
    return r


# ── E+F: informed-prior Thompson sampling (증거기반 prior + 온라인 bandit) ────────
# E(prior)=recon 무비용 구조증거를 Beta pseudocount 로, F(posterior)=cell 별 확정/미확정
# 온라인 갱신. 매 render cell 별 θ~Beta 샘플 → 순서만 결정(판정·완결성 불변, 0-FP). lexical+
# bandit0 기본은 기존 _task_rank 경로 그대로(회귀 0). 노브: WVA_ORCH_PRIOR∈{lexical,evidence},
# WVA_ORCH_BANDIT∈{0,1}. [[comm-features-inert-on-flat-apps]] 의 '코드가 prior/posterior
# 계산, LLM 이 순서 선택' 철학 유지.
_TEXT_INPUT_TYPES = frozenset({"", "text", "search", "textarea", "url", "email", "tel"})
_CTRL_INPUT_TYPES = frozenset({"hidden", "submit", "button", "checkbox", "radio",
                               "select", "file", "image", "reset"})


def _task_channel(task: "Task") -> str:
    """bandit cell 의 채널 축 — evidence 에 박아둔 channel 우선, 없으면 payload.kind, 그다음 추론."""
    ch = (task.evidence or {}).get("channel") if getattr(task, "evidence", None) else ""
    if ch:
        return ch
    ch = getattr(getattr(task, "payload", None), "kind", "") or ""
    if ch:
        return ch
    if task.param == "__PATH__":
        return "path_self"
    return "path_id" if task.vuln == "idor" else "query"


def _param_bucket(param: str) -> str:
    """bandit cell 의 param 축. param 이름 소문자(훈련·실앱 모두 이름 재사용→단일런 내 밀도 확보).
    __PATH__ 류는 통째로 한 버킷."""
    return (param or "").lower()


def _cell_key(task: "Task") -> tuple[str, str, str]:
    """bandit arm 식별자 = (취약점, 채널, param 버킷). 같은 cell = 교환가능한 표적 집합."""
    return (task.vuln, _task_channel(task), _param_bucket(task.param))


def _prior_pseudocounts(task: "Task", mode: str) -> tuple[float, float]:
    """cell 초기 Beta(α0,β0) — '확정될 사전확률'. recon-가시 신호만(환각 없음).

    mode='evidence': recon 구조증거(vuln_hint 집중·input_type·채널·param 사전·라우트힌트).
    mode='lexical' : 기존 _task_rank 점수를 pseudocount 로 환산(lexical+bandit 조합용).
    둘 다 판정엔 개입 안 함 — 순서 사전확률일 뿐.
    """
    a0, b0 = 1.0, 1.0
    param = (task.param or "")
    pl = param.lower()
    path = (task.url or "").split("?", 1)[0].lower()
    ch = _task_channel(task)
    if mode == "lexical":
        r = _task_rank(task)                       # 낮을수록 juicy
        a0 += max(0.0, -r) * 0.5
        b0 += max(0.0, r) * 0.5
        return a0, b0
    # evidence (무비용 구조증거)
    ev = task.evidence or {}
    hints = ev.get("vuln_hint") or []
    if hints and set(hints) == {task.vuln}:         # recon 이 이 취약점을 집중 지목
        a0 += 2.0
    elif task.vuln in hints:
        a0 += 1.0
    itype = (ev.get("input_type") or "").lower()
    if task.vuln == "xss":
        if itype in _CTRL_INPUT_TYPES:
            b0 += 2.0                                # 컨트롤 타입 = 반사 싱크 아님
        elif itype in _TEXT_INPUT_TYPES:
            a0 += 1.0                                # 텍스트형 = 반사 가능
    if ch in ("query", "form_body", "json_body"):
        a0 += 0.5
    elif ch in ("header", "path_self", "cookie"):
        b0 += 0.5
    if pl in _DUD_PARAMS:
        b0 += 3.0
    elif pl in _SINK_PARAMS:
        a0 += 1.0
    if any(h in path for h in _ROUTE_HINTS):
        a0 += 0.5
    return a0, b0


@dataclass
class Task:
    """한 전문가가 한 입력면을 조사하는 단위."""
    vuln: str                       # "sqli" | "xss" | "idor"
    url: str
    param: str
    method: str = "GET"
    priority: int = 0               # 낮을수록 먼저(기존 _priority 규약과 동일)
    probe_score: float = 0.0        # WVA_ORCH_PRIOR=probe 전용: 무-LLM 사전프로브 신호점수(높을수록 먼저)
    origin: str = "plan"            # "plan"(결정론계획)|"followup"(교차후속)|"discovered"(응답채굴)|"inferred"(패턴추론)
    reason: str = ""                # followup 근거(오케스트레이터·사람이 읽음)
    payload: Any = None             # 전문가 디스패치에 필요한 추가 컨텍스트(타깃 객체 등)
    evidence: dict = field(default_factory=dict)  # recon 무비용 구조증거(vuln_hint/input_type/channel)
                                    # — evidence prior/bandit 셀 산정용. followup/dynamic/idor 는 비어있음(균등).
    handle: str = ""                # 짧은 안정 핸들(t1,t2…) — 오케스트레이터가 고를 때 쓰는 키.
                                    # id 는 url+param 이 붙은 긴 키라 LLM 이 recon 기억에서 재구성→불일치.
                                    # 핸들은 코드가 부여하므로 모델은 url 문자열을 아예 안 건드린다(선택만).

    @property
    def id(self) -> str:
        return endpoint_id(self.vuln, self.url, self.param)


# 한 취약점이 확정/의심되면, 같은 엔드포인트에서 추가로 볼 만한 '이웃 취약점'.
# (교차전문가 통신의 핵심 — SQLi 가 닿은 param 은 XSS/IDOR 도 재확인 가치가 있다.)
_CROSS_FOLLOWUP: dict[str, list[str]] = {
    "sqli": ["xss"],      # 주입 가능 param 은 반사 실행도 흔함
    "xss": ["sqli"],      # 반사 param 은 쿼리 주입도 가능
    "idor": [],           # 접근통제는 파라미터 주입과 축이 달라 자동 후속 없음
}


class Blackboard:
    """전문가들이 함께 읽고 쓰는 공유 상태."""

    def __init__(self) -> None:
        self.facts: dict[str, Any] = {}          # 구조 사실(route_param, owner_fields, ...)
        self.findings: list[Any] = []            # 확정 Finding
        self.near_misses: list[Any] = []         # 의심(검토 필요)
        self.done: set[str] = set()              # 완료된 endpoint_id
        self.pending: dict[str, Task] = {}       # 아직 안 돈 plan 과제(id→Task)
        self.followups: dict[str, Task] = {}      # 교차전문가 후속 제안(id→Task)
        self.dynamic: dict[str, Task] = {}        # 동적 발견 과제: 응답채굴(discovered)+패턴추론(inferred)
        self.by_handle: dict[str, Task] = {}      # 짧은 핸들(t1,t2…)→Task — 오케스트레이터 디스패치 키
        self._handle_ctr = 0                      # 핸들 발급 카운터(단조증가, 안정)
        self.log: list[str] = []                 # 사람이 읽는 이벤트 로그
        # 엔드포인트별 관측 메모(통신용): url → {vuln: signal}. 전문가 간 힌트 근거.
        self._endpoint_notes: dict[str, dict[str, str]] = {}
        # 확정 컨텍스트(채널1): "url#param" → {vuln, signal, detail}. 교차후속·힌트를 '작동 프리미티브'로
        # 농축해, 이웃 전문가 dig 가 cold-start 가 아니라 '이 param 은 ~로 주입/반사됨'에서 시작하게 한다.
        self._confirmed_ctx: dict[str, dict[str, str]] = {}
        # A(패턴추론) 후보 풀: 정적 플랜이 '안 담은' grounded (vuln,target) 들. 발견 패턴(같은 param
        # 이름·같은 경로 prefix)에 걸리면 동적 과제로 승격한다 — recon 이 본 표면만 쓰므로 환각 아님.
        self._candidates: list[tuple[str, Any]] = []
        # 디스패치된 과제의 target 보관(B: near-miss 재조사가 재구성 없이 다른 프리미티브로 재시도).
        self._seen_targets: dict[str, Any] = {}

    # ── 사실/계획 등록 ──────────────────────────────────────────────────
    def post_facts(self, facts: dict[str, Any]) -> None:
        """구조 추론 결과(공유 기억) 등록 — 모든 전문가가 읽는다."""
        self.facts.update(facts or {})

    def _assign_handle(self, task: Task) -> None:
        """코드가 짧은 안정 핸들(t1,t2…)을 부여 — 모델은 이 핸들만 고르고 url 은 안 건드린다."""
        if task.handle:
            return
        self._handle_ctr += 1
        task.handle = f"t{self._handle_ctr}"
        self.by_handle[task.handle] = task

    def add_plan_task(self, task: Task) -> None:
        """결정론 계획 과제 등록(완결성 백스톱의 원천)."""
        if task.id in self.done or task.id in self.pending:
            return
        self._assign_handle(task)
        self.pending[task.id] = task

    def add_dynamic_task(self, task: Task) -> bool:
        """동적 발견 과제(origin='discovered'=응답채굴 | 'inferred'=패턴추론) 등록 — 정적 plan 밖
        표면을 런타임에 추가한다(통신이 redundant 하지 않으려면 정적 플랜이 못 가진 걸 흘려야 함).

        중복(완료/계획/후속/동적) 제외. 반환 True = 새로 추가됨. **판정은 그대로 전문가 리프**
        (0-FP 불변) — 여긴 '무엇을 더 볼까'만 추가하지 판정엔 개입 안 한다.
        """
        tid = task.id
        if (tid in self.done or tid in self.pending
                or tid in self.followups or tid in self.dynamic):
            return False
        self._assign_handle(task)
        self.dynamic[tid] = task
        self.log.append(f"{task.origin} {task.vuln} @ {_disp_url(task.url)} [{task.param}]"
                        + (f" ← {task.reason}" if task.reason else ""))
        return True

    # ── 전문가 결과 수용(+교차 후속 제안) ──────────────────────────────
    def note_done(self, task: Task) -> None:
        self.done.add(task.id)
        self.pending.pop(task.id, None)
        self.followups.pop(task.id, None)
        self.dynamic.pop(task.id, None)

    def _note_endpoint(self, url: str, vuln: str, signal: str) -> None:
        self._endpoint_notes.setdefault(url, {})[vuln] = signal or "?"

    def post_finding(self, finding: Any, source_task: "Task | None" = None) -> None:
        """확정 Finding 수용 → 같은 엔드포인트에 대한 이웃 취약점 후속을 자동 제안.

        source_task 를 주면 그 payload(InjectionTarget)를 후속 과제가 물려받아 바로 디스패치
        가능해진다. 후속은 **원천 주입면이 query 채널일 때만** 만든다(XSS↔SQLi 가 같은 쿼리
        param 을 공유할 때만 의미 — json_body/header 등 비호환 채널로 환각 후속을 막는다).
        """
        self.findings.append(finding)
        loc = getattr(finding, "location", {}) or {}
        url = loc.get("url", "") or ""
        param = loc.get("param", "") or ""
        vuln = getattr(finding, "vuln_type", "") or ""
        sig = getattr(finding, "signal", "") or ""
        if url:
            self._note_endpoint(url, vuln, sig)
        # 채널1: 작동 프리미티브 기록(url#param). detail 은 finding 이 가진 근거를 짧게.
        if url and param:
            detail = (getattr(finding, "reason", "") or getattr(finding, "evidence", "")
                      or getattr(finding, "source", "") or "")
            self._confirmed_ctx[f"{url}#{param}"] = {
                "vuln": vuln, "signal": sig, "detail": str(detail)[:140]}
        self.log.append(f"확정 {vuln}({sig}) @ {_disp_url(url)} [{param}]")
        self._suggest_cross_followups(vuln, url, param, sig, source_task)

    def post_near_miss(self, nm: Any) -> None:
        self.near_misses.append(nm)
        loc = getattr(nm, "location", {}) or {}
        url = loc.get("url", "") or ""
        vuln = getattr(nm, "vuln_type", "") or ""
        if url:
            self._note_endpoint(url, vuln, "near-miss")
        self.log.append(f"의심 {vuln} @ {_disp_url(url)}")

    def _suggest_cross_followups(self, vuln: str, url: str, param: str, sig: str,
                                 source_task: "Task | None" = None) -> None:
        """한 전문가의 확정을 보고 **다른 전문가**가 같은 엔드포인트를 보도록 후속 제안.

        이게 '통신' 축의 실체 — 전문가 A 의 발견이 전문가 B 의 과제를 만든다.
        제안만 할 뿐 자동 디스패치하지 않는다(오케스트레이터가 선택; 완결성은 plan 이 보장).
        디스패치 가능하도록 원천 과제의 payload(쿼리 타깃)를 물려주며, 비query 채널은 건너뛴다.
        """
        if not url or source_task is None:
            return
        kind = getattr(getattr(source_task, "payload", None), "kind", "") or ""
        if kind != "query":            # 같은 쿼리 param 공유만 교차 후속(환각 방지)
            return
        for nb in _CROSS_FOLLOWUP.get(vuln, []):
            fid = endpoint_id(nb, url, param)
            if fid in self.done or fid in self.pending or fid in self.followups:
                continue
            # 채널1: 후속 근거를 '작동 프리미티브'로 농축 — 이웃 전문가가 이 param 이 이미
            # {vuln}({sig})로 주입/반사됨을 알고 dig 를 시작(cold-start 아님).
            reason = (f"{vuln}({sig}) 확정된 param — 이 입력점은 이미 주입/반사 가능하므로 "
                      f"{nb} 로도 재확인(확정 컨텍스트 활용)")
            ft = Task(
                vuln=nb, url=url, param=param, method=source_task.method,
                payload=source_task.payload, origin="followup", reason=reason)
            self._assign_handle(ft)
            self.followups[fid] = ft
            self.log.append(f"후속제안 {nb} @ {_disp_url(url)} [{param}] (근거: {vuln} {sig} 확정 컨텍스트)")

    # ── A(패턴추론)·채널2(응답채굴) 동적 확장 ─────────────────────────
    def set_candidates(self, cands: list) -> None:
        """A 후보 풀 등록 — 플랜에 안 든 grounded (vuln, target). 발견 패턴에 걸리면 승격."""
        self._candidates = list(cands or [])

    def promote_candidate(self, vuln: str, target: Any, reason: str,
                          origin: str = "inferred") -> bool:
        """후보/즉석 target 을 동적 과제(inferred|discovered)로 승격. 중복은 add_dynamic_task 가 거른다."""
        task = Task(vuln=vuln, url=getattr(target, "url", ""), param=getattr(target, "param", ""),
                    method=getattr(target, "method", "GET"), payload=target,
                    origin=origin, reason=reason)
        if not task.url or not task.param:
            return False
        return self.add_dynamic_task(task)

    def confirmed_patterns(self) -> tuple[dict[str, set], dict[str, set]]:
        """확정 finding 에서 (param 이름 → {vuln}) 와 (경로 prefix → {vuln}) 패턴 추출(A 용)."""
        by_param: dict[str, set] = {}
        by_prefix: dict[str, set] = {}
        for f in self.findings:
            loc = getattr(f, "location", {}) or {}
            v = getattr(f, "vuln_type", "") or ""
            p = loc.get("param", "") or ""
            u = loc.get("url", "") or ""
            if p:
                by_param.setdefault(p, set()).add(v)
            pref = _path_prefix(u)
            if pref:
                by_prefix.setdefault(pref, set()).add(v)
        return by_param, by_prefix

    def _bandit_counts(self) -> dict[tuple, tuple[int, int]]:
        """온라인 bandit 관측 — cell 별 (확정수 wins, 미확정수 losses)을 **상태에서 재계산**.

        by_handle 은 note_done 에서 pop 되지 않아 '이제껏 추가된 모든 과제'의 레지스트리다.
        그중 done 인 것만 보고, 같은 (vuln,path,param)이 findings 에 있으면 win·아니면 loss.
        stateless 재계산이라 증분 이중계수 버그가 없다(reward=확정; near-miss 는 미확정=loss).
        """
        confirmed: set[tuple[str, str, str]] = set()
        for f in self.findings:
            loc = getattr(f, "location", {}) or {}
            confirmed.add((getattr(f, "vuln_type", "") or "",
                           (loc.get("url", "") or "").split("?", 1)[0],
                           loc.get("param", "") or ""))
        counts: dict[tuple, tuple[int, int]] = {}
        seen_ids: set[str] = set()
        for t in self.by_handle.values():
            if t.id not in self.done or t.id in seen_ids:
                continue
            seen_ids.add(t.id)
            cell = _cell_key(t)
            win = (t.vuln, (t.url or "").split("?", 1)[0], t.param) in confirmed
            w, l = counts.get(cell, (0, 0))
            counts[cell] = (w + 1, l) if win else (w, l + 1)
        return counts

    # ── 전문가가 디스패치 직전 읽는 교차 힌트(통신 수신측) ─────────────
    def hints_for(self, vuln: str, url: str) -> list[str]:
        """같은 URL 에 대해 다른 전문가가 남긴 관측 + **확정 컨텍스트(채널1)**를 힌트 문장으로.

        확정 컨텍스트가 있으면 '작동 프리미티브'까지 실어, 받는 전문가의 dig 가 cold-start 가
        아니라 '이 입력점은 이미 ~로 주입/반사됨'에서 시작하게 한다(redundant 힌트 탈피).
        """
        out: list[str] = []
        notes = self._endpoint_notes.get(url, {})
        for v, s in notes.items():
            if v == vuln:
                continue
            ctxs = [c for key, c in self._confirmed_ctx.items()
                    if key.startswith(url + "#") and c.get("vuln") == v and c.get("signal")]
            if ctxs:
                out.append(f"{v} 확정({ctxs[0]['signal']}) — 이 입력점 주입/반사 가능, "
                           f"{vuln} 시도에 활용")
            else:
                out.append(f"{v}={s}")
        return out

    # ── 오케스트레이터용 상태 렌더/조회 ────────────────────────────────
    def open_tasks(self) -> list[Task]:
        """아직 안 돈 과제(plan + followup + dynamic). 계획 먼저, **취약점 라운드로빈**,
        그 안에서 **juiciness(디스패치 사전확률) 순**.

        라운드로빈이 핵심 — id 사전식 정렬이면 sqli:* 가 한 덩어리로 몰려, 상한·렌더 창에서
        오케스트레이터가 한 종류(sqli)만 보고 끝내버린다(실측 터널비전). 각 취약점별 등장 순번(rr)을
        1차 키로 두어 sqli/xss/idor 과제가 목록에서 번갈아 나오게 한다.

        rr 을 **juiciness 순으로 부여**해, 각 취약점의 '가장 유망한' 표적이 창 맨 앞에 오게 한다
        → 예산 안에서 더 일찍 확정(recall@budget↑). 순서 사전확률의 출처는 노브로 선택(ablation):

        - `WVA_ORCH_PRIORITIZE=0` : 끄고 옛 동작(id 사전식 ≈ 무작위). 최상위 오버라이드.
        - `WVA_ORCH_PRIOR=lexical`(기본)+`WVA_ORCH_BANDIT=0`(기본): 기존 _task_rank(+확정 동적부스트).
          **이 경로는 바이트 불변**(회귀 0).
        - `WVA_ORCH_PRIOR=evidence`: recon 무비용 구조증거 → Beta 사전평균 순(순수 E).
        - `WVA_ORCH_BANDIT=1`: cell(vuln×채널×param) 별 Beta 사후에서 **Thompson 샘플**(F). 확정/미확정
          온라인 갱신 → 뜨거운 cell(예: 헤더XSS 하나 터지면 그 셀) 급부상. evidence 와 조합 시 E+F.
          RNG 는 run-state 로 시드(동일런 재현). 순서만 바꿀 뿐 판정/완결성 불변(0-FP·drain).
        """
        tasks = (list(self.pending.values()) + list(self.followups.values())
                 + list(self.dynamic.values()))
        prioritize = os.environ.get("WVA_ORCH_PRIORITIZE", "1") != "0"
        prior_mode = os.environ.get("WVA_ORCH_PRIOR", "lexical").lower()
        bandit = prioritize and os.environ.get("WVA_ORCH_BANDIT", "0") != "0"
        use_posterior = prioritize and (bandit or prior_mode == "evidence")

        if prioritize and prior_mode == "probe" and not bandit:
            # ── probe 경로: 무-LLM 사전프로브 점수(높을수록 먼저)로 예산 배분(순서만) ──
            # probe_score 는 run_orchestrated_scan 이 엔드포인트당 1회 관측으로 미리 채운다.
            # 취약점별 라운드로빈은 유지(한 클래스가 창을 독점하지 않게) — score 는 클래스 내 순서.
            # 순서만 바꿀 뿐 판정·0-FP 불변. (오케스트레이터 경로엔 결정론 drain 이 없어 예산 밖
            # 과제는 미처리로 남으므로, 순서는 완결성이 아니라 recall@budget 에 영향을 준다.)
            base = sorted(tasks, key=lambda t: (t.origin != "plan", -t.probe_score,
                                                t.priority, t.id))
            seen = {}
            ranked = []
            for t in base:
                rr = seen.get(t.vuln, 0)
                seen[t.vuln] = rr + 1
                ranked.append(((t.origin != "plan"), rr, -t.probe_score, t.priority, t.id, t))
            ranked.sort(key=lambda x: x[:5])
            return [x[5] for x in ranked]

        if not use_posterior:
            # ── 기존 경로(회귀 0): lexical rankf(+동적부스트) 또는 PRIORITIZE=0 이면 0 ──
            if prioritize:
                by_param, by_prefix = self.confirmed_patterns()
                rankf = lambda t: _task_rank(t, by_param, by_prefix)   # noqa: E731
            else:
                rankf = lambda t: 0                                     # noqa: E731 (옛 동작)
            base = sorted(tasks, key=lambda t: (t.origin != "plan", t.priority, rankf(t), t.id))
            seen: dict[str, int] = {}
            ranked: list[tuple] = []
            for t in base:
                rr = seen.get(t.vuln, 0)
                seen[t.vuln] = rr + 1
                ranked.append(((t.origin != "plan"), rr, t.priority, rankf(t), t.vuln, t.id, t))
            ranked.sort(key=lambda x: x[:6])
            return [x[6] for x in ranked]

        # ── E/F 경로: cell posterior(evidence 사전평균 또는 Thompson 샘플) ──
        counts = self._bandit_counts() if bandit else {}
        cell_theta: dict[tuple, float] = {}
        if bandit:
            # 계층 백오프: 세밀 cell(vuln×채널×param)의 형제(같은 vuln×채널, 다른 param) 관측을
            # λ 가중으로 공유 → 확정이 **가족 전체로 일반화**(예: User-Agent XSS 확정 → Referer 도 상승).
            # 자기 관측은 full, 형제는 λ. 단일런 희소성 완화 + 실앱(param 이름 달라도 채널구조 유지) 일반화.
            lam = float(os.environ.get("WVA_ORCH_BANDIT_BACKOFF", "0.3"))
            coarse: dict[tuple, tuple[int, int]] = {}
            for (cv, cch, _cp), (w, l) in counts.items():
                cw, cl = coarse.get((cv, cch), (0, 0))
                coarse[(cv, cch)] = (cw + w, cl + l)
            # cell 별 θ 를 **정렬된 cell 키 순서로** 선샘플 → task 순회 순서와 무관하게 재현.
            rng = random.Random(int(os.environ.get("WVA_ORCH_SEED", "1337"))
                                + 1000 * len(self.done) + len(self.findings))
            reps: dict[tuple, Task] = {}
            for t in tasks:
                c = _cell_key(t)
                if c not in reps or t.id < reps[c].id:
                    reps[c] = t
            for c in sorted(reps):
                a0, b0 = _prior_pseudocounts(reps[c], prior_mode)
                w, l = counts.get(c, (0, 0))
                cv, cch, _cp = c
                cw, cl = coarse.get((cv, cch), (0, 0))
                sib_w, sib_l = cw - w, cl - l          # 형제(같은 채널 다른 param) 관측
                cell_theta[c] = rng.betavariate(a0 + w + lam * sib_w,
                                                b0 + l + lam * sib_l)

        def cell_score(t: "Task") -> float:
            c = _cell_key(t)
            if bandit:
                return -cell_theta[c]                 # 샘플된 확정확률 높을수록 먼저
            a0, b0 = _prior_pseudocounts(t, prior_mode)
            return -(a0 / (a0 + b0))                   # 사전평균(static evidence 순서)

        base = sorted(tasks, key=lambda t: (t.origin != "plan", cell_score(t), t.id))
        seen = {}
        ranked = []
        for t in base:
            rr = seen.get(t.vuln, 0)
            seen[t.vuln] = rr + 1
            ranked.append(((t.origin != "plan"), rr, cell_score(t), t.vuln, t.id, t))
        ranked.sort(key=lambda x: x[:5])
        return [x[5] for x in ranked]

    def remaining_plan(self) -> list[Task]:
        """결정론 드레인 대상 — 아직 안 돈 plan 과제만(비회귀 완결성 보장)."""
        return [t for t in self.pending.values() if t.id not in self.done]

    def get(self, task_id: str) -> Task | None:
        """핸들(t7) 우선, 그다음 긴 id 로도 해석(하위호환). 이미 완료된 과제는 None."""
        t = (self.by_handle.get(task_id)
             or self.pending.get(task_id)
             or self.followups.get(task_id)
             or self.dynamic.get(task_id))
        if t is not None and t.id in self.done:
            return None                            # 이미 완료 → 재디스패치 금지
        return t

    def render_state(self, max_tasks: int = 20) -> str:
        """LLM 오케스트레이터에 넘길 간결한 상태 요약(토큰 절약).

        **핸들(t1,t2…)을 키로 노출**한다 — 모델은 이 핸들만 dispatch 에 넘기면 되고, 긴
        url 문자열을 재구성할 필요가 없다(긴 id 재구성→불일치가 '무효 id' 실패의 원인이었음).
        """
        lines: list[str] = []
        lines.append(f"확정 {len(self.findings)}건 · 의심 {len(self.near_misses)}건 · "
                     f"완료 {len(self.done)}개 · 대기 {len(self.pending)}개 · "
                     f"후속제안 {len(self.followups)}개 · 동적발견 {len(self.dynamic)}개")
        _tagmap = {"plan": "계획", "followup": "후속", "discovered": "발견", "inferred": "추론"}
        # 라벨 유출 통제(실험): 페이지 파일명(sqli_1.php 등)이 오케스트레이터에 그 페이지의 취약
        # 클래스를 알려줄 수 있다. _disp_url 이 WVA_MASK_URLS!=0 일 때 중립 토큰으로 가린다 — 핸들은
        # 그대로라 디스패치(실 URL 복원)엔 영향 없음. reason(후속 근거)에도 URL 이 섞일 수 있어 가림 시 생략.
        _mask = os.environ.get("WVA_MASK_URLS", "0") != "0"
        for t in self.open_tasks()[:max_tasks]:
            tag = _tagmap.get(t.origin, t.origin)
            extra = "" if _mask else (f" ← {t.reason}" if t.reason else "")
            lines.append(f"  {t.handle}: {t.vuln} @ {_disp_url(t.url)} [{t.param}] "
                         f"({tag} prio={t.priority}){extra}")
        if self.log:
            lines.append("최근 이벤트:")
            for ev in self.log[-6:]:
                lines.append(f"  · {ev}")
        return "\n".join(lines)
