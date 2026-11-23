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


@dataclass
class Task:
    """한 전문가가 한 입력면을 조사하는 단위."""
    vuln: str                       # "sqli" | "xss" | "idor"
    url: str
    param: str
    method: str = "GET"
    priority: int = 0               # 낮을수록 먼저(기존 _priority 규약과 동일)
    origin: str = "plan"            # "plan"(결정론계획)|"followup"(교차후속)|"discovered"(응답채굴)|"inferred"(패턴추론)
    reason: str = ""                # followup 근거(오케스트레이터·사람이 읽음)
    payload: Any = None             # 전문가 디스패치에 필요한 추가 컨텍스트(타깃 객체 등)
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
        self.log.append(f"{task.origin} {task.vuln} @ {_short_url(task.url)} [{task.param}]"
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
        self.log.append(f"확정 {vuln}({sig}) @ {url} [{param}]")
        self._suggest_cross_followups(vuln, url, param, sig, source_task)

    def post_near_miss(self, nm: Any) -> None:
        self.near_misses.append(nm)
        loc = getattr(nm, "location", {}) or {}
        url = loc.get("url", "") or ""
        vuln = getattr(nm, "vuln_type", "") or ""
        if url:
            self._note_endpoint(url, vuln, "near-miss")
        self.log.append(f"의심 {vuln} @ {url}")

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
            self.log.append(f"후속제안 {nb} @ {url} [{param}] (근거: {vuln} {sig} 확정 컨텍스트)")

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
        """아직 안 돈 과제(plan + followup). 후속 우선, 그다음 **취약점 라운드로빈**.

        라운드로빈이 핵심 — id 사전식 정렬이면 sqli:* 가 한 덩어리로 몰려, 상한·렌더 창에서
        오케스트레이터가 한 종류(sqli)만 보고 끝내버린다(실측 터널비전). 각 취약점별 등장 순번(rr)을
        1차 키로 두어 sqli/xss/idor 과제가 목록에서 번갈아 나오게 한다.
        """
        tasks = (list(self.pending.values()) + list(self.followups.values())
                 + list(self.dynamic.values()))
        base = sorted(tasks, key=lambda t: (t.origin != "plan", t.priority, t.id))
        seen: dict[str, int] = {}
        ranked: list[tuple] = []
        for t in base:
            rr = seen.get(t.vuln, 0)
            seen[t.vuln] = rr + 1
            # 후속(followup) 먼저 → 라운드로빈 순번 → 우선순위 → 취약점 → id
            ranked.append(((t.origin != "plan"), rr, t.priority, t.vuln, t.id, t))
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
        for t in self.open_tasks()[:max_tasks]:
            tag = _tagmap.get(t.origin, t.origin)
            extra = f" ← {t.reason}" if t.reason else ""
            lines.append(f"  {t.handle}: {t.vuln} @ {_short_url(t.url)} [{t.param}] "
                         f"({tag} prio={t.priority}){extra}")
        if self.log:
            lines.append("최근 이벤트:")
            for ev in self.log[-6:]:
                lines.append(f"  · {ev}")
        return "\n".join(lines)
