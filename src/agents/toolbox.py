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


def _rec_tool(kind: str, hint: str | None) -> str:
    """입력점 종류/힌트 → 권장 도구 이름(에이전트가 다음 수를 고를 때의 기본값)."""
    if kind == "path_id":
        return "check_idor"
    if hint == "xss":
        return "scan_xss"
    if hint == "idor":
        return "check_idor"
    if kind == "query":          # 브라우저 렌더면 → 반사형 XSS 우선(SQLi 도 가능)
        return "scan_xss" if hint in (None, "", "xss") else "scan_sqli"
    return "scan_sqli"           # api_param/json_body/form_body 등 → SQLi


def _diverse(rows: list, cap: int) -> list:
    """종류별 라운드로빈으로 유형 다양성을 살려 상위 cap 개만 추린다(힌트 있는 것 우선).

    60개를 통째로 덤프하면 7b 가 질려 멈추므로, 지도를 '짧고 고르게' 만든다.
    """
    from collections import defaultdict, deque
    buckets: dict = defaultdict(list)
    for r in rows:
        buckets[r["kind"]].append(r)
    for k in buckets:
        buckets[k].sort(key=lambda r: 0 if r.get("hint") else 1)
    qs = {k: deque(v) for k, v in buckets.items()}
    order = list(qs.keys())
    out: list = []
    while len(out) < cap and any(qs[k] for k in order):
        for k in order:
            if qs[k]:
                out.append(qs[k].popleft())
                if len(out) >= cap:
                    break
    return out


def build_scan_toolbox(session: Any, base_url: str, profile: Any,
                       auth: list | None = None, sink: list | None = None,
                       run_exploit: bool = True) -> tuple[ToolRegistry, list, set]:
    """스캔 도구 레지스트리 + 확정 Finding sink + 테스트한 (도구,대상) 집합을 돌려준다.

    sink: 확정된 Finding 이 쌓이는 list(호출측이 스캔 후 수거). 안 주면 새로 만든다.
    tested: 에이전트/스윕이 이미 호출한 (도구,대상) — 안전망 스윕이 중복을 피하는 데 쓴다.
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

    # ---- list_targets: 에이전트의 지도 --------------------------------------
    @reg.register(
        name="list_targets",
        description=("정찰이 찾은 공격 표면(입력점)을 유형별로 고르게 추려 돌려준다. 각 target: "
                     "kind(query/json_body/path_id/api_param 등), method, url, param, hint(의심 "
                     "유형), tool(권장 도구). by_kind 는 종류별 개수. 이걸 먼저 보고 계획하라."),
        parameters={"type": "object", "properties": {}},
    )
    def list_targets() -> dict:
        rows, seen, by_kind = [], set(), {}
        for ip in getattr(profile, "input_points", []) or []:
            url = _abs(base_url, ip.location)
            # path_id 는 피해자 소유 id 로 해석해 바로 check_idor 에 쓸 수 있게.
            if ip.kind == "path_id" and b is not None and "{id}" in (ip.location or ""):
                url = _abs(base_url, (ip.location or "").replace("{id}", str(getattr(b, "owned_id", "") or "1")))
            key = (ip.kind, url, ip.param)
            if key in seen:
                continue
            seen.add(key)
            by_kind[ip.kind] = by_kind.get(ip.kind, 0) + 1
            rows.append({"kind": ip.kind, "method": ip.method, "url": url,
                         "param": ip.param, "hint": ip.vuln_hint,
                         "tool": _rec_tool(ip.kind, ip.vuln_hint)})
        shown = _diverse(rows, 16)
        return {"count": len(rows), "shown": len(shown), "by_kind": by_kind,
                "targets": shown,
                "note": ("각 target 의 tool 필드가 권장 도구다. XSS·SQLi·IDOR 를 각각 최소 한 "
                         "번은 호출하라. 본문 쓰기 IDOR 이 의심되면 check_body_idor() 도.")}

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
                attach_exploit(f, session=None)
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
                found = _real(IDORDetector().run(None, tgt))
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

    return reg, findings, tested
