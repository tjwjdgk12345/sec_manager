"""scan_toolbox — 스캔 능력을 '에이전트가 고르는 도구'로 체계화한 단일 카탈로그.

철학(불변): LLM 은 **어디에 어떤 도구를 쓸지** 고른다(운전). 각 도구 내부의 측정·확정은
**결정론**이다(0 FP). 그래서 에이전트가 자유롭게 도구를 선택해도 '진짜냐'는 결정론이 판정한다.
(= "LLM 이 도구를 고른다, 확정은 결정론" — 결정론 의존을 '운전'에서 덜고 '확정'엔 유지.)

도구 카탈로그:
  - list_targets        : 정찰이 찾은 공격 표면(입력점)을 유형별로 — 에이전트의 '지도'.
  - scan_sqli(url,param): SQLi 탐지기(+반영형 UNION 완성형). 확정 = 측정 신호(db_error/시간/UNION 추출).
  - scan_xss(url,param) : XSS 탐지기. 확정 = 브라우저 스크립트 실행 오라클.
  - check_idor(url)     : 2계정 교차접근. 확정 = 피해자 데이터 반환 + 비공개.
  - check_body_idor     : 객체참조 본문 IDOR(forge→readback). 확정 = 리드백 차등.

각 도구는 확정 Finding 을 공유 sink(list)에 적재하고, 에이전트에는 **요약 dict** 만 돌려준다
(판정은 결정론; 에이전트는 다음 수를 고르기 위한 요약만 본다).
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

from ..detectors.base import InjectionTarget, target_from_input_point
from ..detectors.idor import IDORDetector, IDORTarget
from ..detectors.sqli import SQLiDetector
from ..detectors.xss import XSSDetector
from ..agent.tools import ToolRegistry


def _abs(base_url: str, loc: str) -> str:
    if not loc:
        return base_url
    if loc.startswith("http"):
        return loc
    return urljoin(base_url.rstrip("/") + "/", loc.lstrip("/"))


def _real(found: list) -> list:
    """측정 실패(signal=='error')를 뺀 실제 신호 finding 만."""
    return [f for f in (found or []) if getattr(f, "signal", "") != "error"]


def _hint_has(hint, t: str) -> bool:
    """vuln_hint 가 문자열이든 리스트든 유형 t 를 담는지(힌트 혼재 대응)."""
    if hint is None:
        return False
    if isinstance(hint, (list, tuple, set)):
        return t in hint
    return hint == t


def _rec_tool(kind: str, hint) -> str:
    """입력점 종류/힌트 → 권장 도구 이름(에이전트가 다음 수를 고를 때의 기본값)."""
    if kind == "path_id":
        return "check_idor"
    if _hint_has(hint, "xss"):
        return "scan_xss"
    if _hint_has(hint, "sqli"):
        return "scan_sqli"
    if kind == "query":          # 브라우저 렌더면 → 기본 XSS(SQLi 도 가능)
        return "scan_xss"
    return "scan_sqli"           # api_param/json_body/form_body 등 → SQLi


_ID_SEG = re.compile(r"^(\d+|[0-9a-fA-F]{8,}|[0-9a-fA-F-]{16,})$")

# 도구별로 fan-out 가능한 입력점 종류(스코프 안전장치) + 커버리지 버킷 이름.
_FAN_KINDS = {
    "scan_sqli": {"query", "api_param", "json_body", "form_body", "form", "header", "cookie"},
    "scan_xss": {"query", "api_param", "form"},
    "check_idor": {"path_id"},
}
_FAN_BUCKET = {"scan_sqli": "sqli", "scan_xss": "xss", "check_idor": "idor"}


def _tmpl(loc: str) -> str:
    """경로를 템플릿화해 클러스터 키로 — 숫자/해시 id 세그먼트를 {id} 로 접는다.

    같은 엔드포인트 패밀리(/rest/basket/7, /rest/basket/9 …)를 하나로 묶어, 53개 api_param
    노이즈가 소수 클러스터로 접히게 한다. 정찰이 이미 {id} 로 템플릿한 path_id 는 그대로 유지.
    """
    loc = loc or "/"
    frag = ""
    if "#" in loc:                       # SPA 해시 라우트(#/search)는 라벨에 보존
        loc, _, frag = loc.partition("#")
    segs = [("{id}" if _ID_SEG.match(s) else s) for s in loc.split("/")]
    path = "/".join(segs) or "/"
    return (path + "#" + frag) if frag else path


def _cluster_tool(members: list) -> str:
    """클러스터 권장 도구: path_id 있으면 IDOR, 힌트에 sqli/xss 있으면 그쪽, 아니면 기본값."""
    if any(m["kind"] == "path_id" for m in members):
        return "check_idor"
    hints: set = set()
    for m in members:
        h = m["hint"]
        if isinstance(h, (list, tuple, set)):
            hints |= set(h)
        elif h:
            hints.add(h)
    if "sqli" in hints:
        return "scan_sqli"
    if "xss" in hints:
        return "scan_xss"
    return _rec_tool(members[0]["kind"], members[0]["hint"])


def build_scan_toolbox(session: Any, base_url: str, profile: Any,
                       auth: list | None = None, sink: list | None = None,
                       run_exploit: bool = True, poc_advisor: Any = None,
                       poc_fixed: bool = True) -> tuple[ToolRegistry, list, set, dict]:
    """스캔 도구 레지스트리 + 확정 Finding sink + 테스트한 (도구,대상) 집합 + 클러스터맵을 돌려준다.

    sink: 확정된 Finding 이 쌓이는 list(호출측이 스캔 후 수거). 안 주면 새로 만든다.
    tested: 에이전트/루프/스윕이 이미 호출한 (도구,대상) — 중복 회피·커버리지 판정에 쓴다.
    clusters: id -> 클러스터(엔드포인트 패밀리) dict. 커버리지 재계획 루프가 미검 클러스터를 안다.
    """
    auth = auth or []
    findings: list = sink if sink is not None else []
    tested: set = set()             # 에이전트가 이미 쓴 (도구,대상) — 안전망 스윕이 중복 회피
    reg = ToolRegistry()
    a = auth[0] if auth else None
    b = auth[1] if len(auth) > 1 else None

    # (abs_url, param) → InputPoint 색인: scan_sqli 가 json_body 등 올바른 주입면을 되찾는다.
    ip_index: dict = {}
    for ip in getattr(profile, "input_points", []) or []:
        ip_index.setdefault((_abs(base_url, ip.location), ip.param), ip)

    # ---- 공격 표면을 'resolved 행'으로 1회 구축(지도·클러스터·fan-out 이 공유) ----
    rows, seen, by_kind = [], set(), {}
    for ip in getattr(profile, "input_points", []) or []:
        url = _abs(base_url, ip.location)
        # path_id 는 피해자 소유 id 로 해석해 바로 check_idor 에 쓸 수 있게.
        if ip.kind == "path_id" and b is not None and "{id}" in (ip.location or ""):
            url = _abs(base_url, (ip.location or "").replace(
                "{id}", str(getattr(b, "owned_id", "") or "1")))
        key = (ip.kind, url, ip.param)
        if key in seen:
            continue
        seen.add(key)
        by_kind[ip.kind] = by_kind.get(ip.kind, 0) + 1
        rows.append({"kind": ip.kind, "method": ip.method, "url": url,
                     "param": ip.param, "hint": ip.vuln_hint,
                     "tool": _rec_tool(ip.kind, ip.vuln_hint), "loc": ip.location})

    # ---- 엔드포인트 패밀리로 클러스터링(에이전트가 '묶음 단위'로 전략 선택) ----
    clusters: dict = {}                 # id -> {label, members, kinds, params, hint, tool}
    _ckey_to_id: dict = {}
    for r in rows:
        ck = _tmpl(r["loc"])
        cid = _ckey_to_id.get(ck)
        if cid is None:
            cid = f"c{len(clusters) + 1}"
            _ckey_to_id[ck] = cid
            clusters[cid] = {"label": ck, "members": []}
        clusters[cid]["members"].append(r)
    for cid, c in clusters.items():
        kinds, params, hints = [], [], set()
        for m in c["members"]:
            if m["kind"] not in kinds:
                kinds.append(m["kind"])
            if m["param"] and m["param"] not in params:
                params.append(m["param"])
            h = m["hint"]
            hints |= set(h) if isinstance(h, (list, tuple, set)) else ({h} if h else set())
        c["id"], c["kinds"], c["params"], c["hint"] = cid, kinds, params, sorted(hints)
        c["tool"] = _cluster_tool(c["members"])
        is_idor = any(m["kind"] == "path_id" for m in c["members"])
        # 검사 가능한 클러스터만 지도에: 파라미터가 있거나 path_id(IDOR). 그 외(파라미터 없는
        # /api/* 열거)는 untestable 노이즈 → 숨긴다. socket.io/websocket 은 저신호로 뒤로.
        c["testable"] = bool(params) or is_idor
        c["noise"] = ("socket.io" in c["label"]) or ("websocket" in kinds)
        c["focused"] = bool(c["hint"]) and set(c["hint"]) != {"idor", "sqli", "xss"}
        c["is_idor"] = is_idor

    # ---- list_targets: 에이전트의 지도(검사 가능한 고신호 클러스터만, 짧게) --
    @reg.register(
        name="list_targets",
        description=("공격 표면을 '엔드포인트 패밀리' 클러스터로 접어 고신호 상위만 돌려준다. 각 "
                     "cluster: id, endpoint(경로), members(수), hint(의심 유형), tool(권장 도구). "
                     "먼저 이걸 보고 어느 클러스터에 scan_cluster 를 쓸지 계획하라."),
        parameters={"type": "object", "properties": {}},
    )
    def list_targets(cap: int = 20) -> dict:
        # 검사 가능 + 비노이즈만 지도에(노이즈=socket.io 는 숨김). 클러스터링이 표면을 이미
        # 소수로 줄였으니 전부 보여주되 cap 으로 7b 과부하만 막는다. IDOR/집중힌트 먼저.
        testable = [c for c in clusters.values() if c["testable"] and not c["noise"]]
        testable.sort(key=lambda c: (0 if (c["is_idor"] or c["focused"]) else 1, c["label"]))
        shown = testable[:cap]
        noise_hidden = sum(1 for c in clusters.values() if c["testable"] and c["noise"])
        view = [{"id": c["id"], "endpoint": c["label"], "members": len(c["members"]),
                 "hint": c["hint"], "tool": c["tool"]} for c in shown]
        return {"surface": {"input_points": len(rows), "clusters_total": len(clusters),
                            "clusters_testable": len(testable), "clusters_shown": len(view),
                            "noise_hidden": noise_hidden},
                "clusters": view,
                "note": ("클러스터 하나를 골라 scan_cluster(cluster_id, tool) 로 그 묶음 전체를 "
                         "한 번에 검사하라(tool=scan_sqli/scan_xss/check_idor; 권장은 각 cluster 의 "
                         "tool). 개별 정밀검사는 scan_sqli/scan_xss(url,param)·check_idor(url). "
                         "XSS·SQLi·IDOR 각각 최소 1회, 본문쓰기 의심시 check_body_idor().")}

    # ---- scan_cluster: 클러스터 단위 scoped fan-out -------------------------
    @reg.register(
        name="scan_cluster",
        description=("한 클러스터(엔드포인트 패밀리) 전체에 지정 도구를 한 번에 fan-out 한다. "
                     "tool=scan_sqli/scan_xss/check_idor. 결정론이 그 클러스터 멤버만 스코프로 "
                     "검사·확정한다(0 FP). 묶음을 폭넓게 덮을 땐 이걸 우선 써라 — 개별 호출보다 "
                     "한 수로 더 많이 덮는다. cluster_id·권장 tool 은 list_targets 참고."),
        parameters={"type": "object", "properties": {
            "cluster_id": {"type": "string"},
            "tool": {"type": "string", "enum": ["scan_sqli", "scan_xss", "check_idor"]}},
            "required": ["cluster_id", "tool"]},
    )
    def scan_cluster(cluster_id: str, tool: str) -> dict:
        c = clusters.get(cluster_id)
        if c is None:
            return {"error": "모르는 cluster_id", "known": list(clusters.keys())}
        if tool not in _FAN_KINDS:
            return {"error": "tool 은 scan_sqli/scan_xss/check_idor 중 하나"}
        if tool not in reg:
            return {"error": f"{tool} 사용 불가(계정 부족 등)"}
        bucket, allowed = _FAN_BUCKET[tool], _FAN_KINDS[tool]
        members = sorted((m for m in c["members"] if m["kind"] in allowed),
                         key=lambda m: 0 if _hint_has(m["hint"], bucket) else 1)
        fanned, confirmed, sigs = 0, 0, []
        for m in members:
            if fanned >= 12:            # scoped fan-out 상한(시간 보호)
                break
            if tool == "check_idor":
                if ("idor", m["url"]) in tested:
                    continue
                r = reg.call("check_idor", {"url": m["url"]})
            else:
                if (bucket, m["url"], m["param"]) in tested:
                    continue
                r = reg.call(tool, {"url": m["url"], "param": m["param"]})
            fanned += 1
            cf = r.get("confirmed") if isinstance(r, dict) else None
            if cf is True or (isinstance(cf, int) and cf > 0):
                confirmed += 1
                if isinstance(r, dict) and r.get("signal"):
                    sigs.append(r["signal"])
        if fanned == 0:
            return {"cluster": c["label"], "tool": tool, "fanned": 0,
                    "note": "이 도구로 검사할 멤버가 없거나 이미 다 검사됨"}
        return {"cluster": c["label"], "tool": tool, "fanned": fanned,
                "confirmed": confirmed, "signals": sigs[:5]}

    # ---- scan_sqli ----------------------------------------------------------
    @reg.register(
        name="scan_sqli",
        description=("지정 입력점(url+param)에 SQL Injection 이 있는지 결정론 탐지기로 검사한다. "
                     "오류/불리언/시간 신호로 판정하고 반영형이면 UNION 추출까지 실측. 쿼리뿐 "
                     "아니라 로그인 등 JSON 본문 필드도 지원. confirmed=true 면 측정 신호로 확정(0 FP)."),
        parameters={"type": "object", "properties": {
            "url": {"type": "string"}, "param": {"type": "string"}},
            "required": ["url", "param"]},
    )
    def scan_sqli(url: str, param: str) -> dict:
        tested.add(("sqli", url, param))
        # json_body/form_body/header/cookie 는 올바른 주입면으로 복원(로그인 SQLi 등).
        # query/api_param(또는 미등록)은 쿼리 주입으로 다룬다.
        ip = ip_index.get((url, param))
        tgt = None
        if ip is not None and ip.kind not in ("query", "api_param"):
            tgt = target_from_input_point(ip, base_url)
        if tgt is None:
            tgt = InjectionTarget(url=url, param=param, method="GET", kind="query")
        try:
            found = _real(SQLiDetector().run(session, tgt))
        except Exception as exc:  # noqa: BLE001
            return {"confirmed": False, "error": str(exc)[:120]}
        if not found:
            return {"confirmed": False, "note": "SQLi 신호 없음"}
        f = found[0]
        if run_exploit:
            try:
                from ..verify.exploit import attach_exploit
                # advisor: 결정론 UNION 이 컨텍스트를 못 깰 때만 LLM 이 비표준 스타일 제안
                # (확정은 센티넬 오라클 → 0 FP). 없으면 결정론만.
                attach_exploit(f, session=None, advisor=poc_advisor, poc_fixed=poc_fixed)
            except Exception:  # noqa: BLE001
                pass
        findings.append(f)
        ge = (f.evidence.detail or {}).get("grounded_exploit", {}) or {}
        return {"confirmed": True, "signal": f.signal,
                "extracted": (str(ge.get("extracted", ""))[:80] or None)}

    # ---- scan_xss -----------------------------------------------------------
    @reg.register(
        name="scan_xss",
        description=("지정 입력점(url+param)에 반사형 XSS 가 있는지 브라우저로 검사한다. "
                     "스크립트 실행/DOM 파싱 오라클로 판정. confirmed=true 면 실제 실행 확인(0 FP)."),
        parameters={"type": "object", "properties": {
            "url": {"type": "string"}, "param": {"type": "string"}},
            "required": ["url", "param"]},
    )
    def scan_xss(url: str, param: str) -> dict:
        tested.add(("xss", url, param))
        tgt = InjectionTarget(url=url, param=param, method="GET", kind="query")
        try:
            found = _real(XSSDetector().run(session, tgt))
        except Exception as exc:  # noqa: BLE001
            return {"confirmed": False, "error": str(exc)[:120]}
        if not found:
            return {"confirmed": False, "note": "XSS 실행 신호 없음"}
        findings.append(found[0])
        return {"confirmed": True, "signal": found[0].signal}

    # ---- check_idor (2계정 필요) --------------------------------------------
    if a is not None and b is not None:
        @reg.register(
            name="check_idor",
            description=("피해자 소유 객체 URL 에 공격자 계정으로 접근되는지 2계정 교차접근으로 "
                         "검사한다(비인증 기준으로 공개데이터 배제). confirmed=true 면 공격자가 "
                         "피해자 데이터에 닿음(0 FP). 예: /rest/basket/7"),
            parameters={"type": "object", "properties": {
                "url": {"type": "string", "description": "검사할 객체 URL(피해자 소유 추정)"}},
                "required": ["url"]},
        )
        def check_idor(url: str) -> dict:
            full = _abs(base_url, url)
            tested.add(("idor", full))
            oid = str(getattr(a, "owned_id", "") or "")
            vid = str(getattr(b, "owned_id", "") or "")
            # 피해자 id 가 url 에 있으면 {id} 로 템플릿화(공격자/피해자 id 치환 비교용).
            tmpl = full.replace(vid, "{id}") if (vid and vid in full) else full
            tgt = IDORTarget(url_template=tmpl, owner_id=oid, victim_id=vid,
                             attacker_headers=getattr(a, "headers", {}) or {},
                             victim_headers=getattr(b, "headers", {}) or {})
            try:
                found = _real(IDORDetector(timeout=6).run(None, tgt))
            except Exception as exc:  # noqa: BLE001
                return {"confirmed": False, "error": str(exc)[:120]}
            if not found:
                return {"confirmed": False, "note": "교차접근 없음(또는 공개데이터)"}
            findings.append(found[0])
            return {"confirmed": True, "signal": found[0].signal}

        @reg.register(
            name="check_body_idor",
            description=("본문 소유자-필드/객체참조 IDOR(Forged Review 류)를 자율 발견해 "
                         "seed→forge→readback 으로 검사한다. 인자 없음(정찰 표면에서 자동). "
                         "confirmed>0 이면 남의 객체를 권한검사 없이 수정 확인(0 FP)."),
            parameters={"type": "object", "properties": {}},
        )
        def check_body_idor() -> dict:
            tested.add(("body-idor",))
            from ..detectors.body_idor import BodyIDORDetector
            from ..recon.write_surface import build_body_idor_targets
            try:
                targets = build_body_idor_targets(profile, base_url, auth)
            except Exception as exc:  # noqa: BLE001
                return {"confirmed": 0, "error": str(exc)[:120]}
            det, n = BodyIDORDetector(timeout=10.0), 0
            for t in targets:
                try:
                    for f in _real(det.run(None, t)):
                        findings.append(f)
                        n += 1
                except Exception:  # noqa: BLE001
                    continue
            return {"confirmed": n, "targets_checked": len(targets)}

    return reg, findings, tested, clusters
