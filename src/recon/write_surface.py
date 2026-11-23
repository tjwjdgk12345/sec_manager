"""쓰기 표면 → 저장형 XSS · 본문 IDOR 탐지 대상 생성 (배선).

저장형 XSS 탐지기(StoredXSSDetector)와 본문 IDOR 탐지기(BodyIDORDetector)는
'쓰기 지점↔조회 뷰' 또는 '소유자/객체참조 필드' 같은 앱별 정보가 필요해 그동안
오케스트레이터에 자동 연결되지 않았다(실제 스캔에서 死코드). 여기서 정찰 프로파일
(+ 로그인 2계정 + 선택적 spec)으로 **탐지 대상 목록**을 만들어 그 간극을 메운다.

두 경로:
  - 자동(heuristic): json_body 입력 지점의 관찰 본문(body_example)에 소유자처럼 보이는
    필드가 있으면 BodyIDORTarget(create) 후보로. 조회 뷰를 모르면 echo 경로(약).
  - spec(권장): 앱별 쓰기↔조회·필드를 명시. Forged Review 같은 update 모드, 저장형
    XSS 의 쓰기↔렌더 뷰 짝은 자동으로 알기 어려워 spec 으로 정확히 준다.

생성만 하고 판정은 각 탐지기의 결정론 게이트가 한다(과대제안은 안전, 느릴 뿐).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..detectors.base import _base_of
from ..detectors.body_idor import BodyIDORTarget
from ..detectors.stored_xss import StoredXSSTarget

# 소유자/외래키처럼 보이는 필드명(대소문자 무시): UserId, userId, owner, author, BasketId ...
_OWNER_RE = re.compile(r"^(user|owner|account|basket|customer|seller|author)_?id$|^(author|owner)$",
                       re.IGNORECASE)

# 자유 텍스트처럼 보이는 필드명(저장형 XSS 쓰기 후보): 사용자가 HTML 을 실을 만한 본문 필드.
# 인증/숫자/토큰 필드에 페이로드를 뿌리지 않도록 '내용 필드'만 좁힌다(범용 관례명, 앱 무관).
_CONTENT_FIELD_RE = re.compile(
    r"(message|comment|text|body|content|desc|title|name|review|feedback|note|bio|"
    r"subject|caption|post|reply|answer|question|address|about|detail)",
    re.IGNORECASE)


# 추정적 owner 필드 주입용 관례명(범용) — 폼이 안 보내지만 서버가 신뢰할 수 있는 숨은 소유 필드.
# 흔한 표기 변형만(과대제안, 리드백이 확정). _MAX_SPEC 로 비용 상한.
_SPEC_OWNERS = ("UserId", "userId", "user_id", "ownerId", "owner", "AuthorId")
_MAX_SPEC = 8


def _is_owner_field(name: str) -> bool:
    return bool(_OWNER_RE.match(name or ""))


def _is_content_field(name: str) -> bool:
    return bool(_CONTENT_FIELD_RE.search(name or ""))


def _abs(base_url: str, path: str) -> str:
    base = _base_of(base_url)
    if path.startswith("http"):
        return path
    return base + (path if path.startswith("/") else "/" + path)


def _write_url_with_context(base_url: str, ip: Any) -> str:
    """쓰기 URL에 '라우팅 컨텍스트'(?page=add-to-your-blog.php 등)를 복원.

    쿼리라우팅 MPA(Mutillidae 류)에서 form_body 쓰기의 action 은 /index.php 뿐이라, 그대로
    POST 하면 라우터가 기본 핸들러로 보내 **저장이 안 일어난다**(저장형 XSS 가 통째로 미탐).
    ip.source('page:<발견 URL>')에 담긴 라우팅 쿼리(page=…)를 write_url 에 되살려 올바른
    핸들러에 도달시킨다. json_body(SPA/REST)는 source 가 'api-json:…'이라 컨텍스트 없음 → 무영향.
    """
    url = _abs(base_url, ip.location)
    src = getattr(ip, "source", "") or ""
    if not src.startswith("page:"):
        return url
    page = src[len("page:"):].split(" ")[0].strip()
    if not page:
        return url
    pq = urlsplit(page)
    ctx = [(k, v) for k, v in parse_qsl(pq.query, keep_blank_values=True)
           if k != getattr(ip, "param", "")]
    if not ctx:
        return url
    tp = urlsplit(url)
    tq = dict(parse_qsl(tp.query, keep_blank_values=True))
    for k, v in ctx:                 # 기존 target 값 우선, 라우팅 컨텍스트만 보충
        tq.setdefault(k, v)
    return urlunsplit((tp.scheme or pq.scheme, tp.netloc or pq.netloc, tp.path,
                       urlencode(tq), tp.fragment))


def _first_text_field(body: dict) -> str | None:
    """마커를 실을 만한 문자열 값 필드 하나(소유자 필드 제외)."""
    for k, v in body.items():
        if isinstance(v, str) and not _is_owner_field(k):
            return k
    return None


_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".json")


def victim_read_urls(profile: Any, base_url: str, max_urls: int = 20) -> list[str]:
    """피해자 세션이 **관측한 GET API 엔드포인트**(절대 URL) — 범용 리드백 후보 전수.

    쓴 레코드가 '어느' 조회에 나타나는지 모를 때(엔드포인트 쌍 미상), 이 후보들을 스윕해
    쓴 마커/센티넬의 출현으로 리드백을 역추적한다(id-출현 링킹 — 앱별 경로 매칭 불필요).
    정적 자원·소켓 제외, path 기준 중복 제거."""
    out: list[str] = []
    seen: set = set()
    try:
        eps = profile.network.api_endpoints()
    except Exception:  # noqa: BLE001
        eps = []
    for ep in eps:
        if (ep.get("method") or "GET").upper() != "GET":
            continue
        path = ep.get("path") or ""
        if not path or path.lower().endswith(_STATIC_EXT) or "socket.io" in path:
            continue
        url = _abs(base_url, path)
        key = urlsplit(url)._replace(query="", fragment="").geturl()
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out[:max_urls]


# ---------------- spec (앱별 명시) ----------------

@dataclass
class BodyIDORSpec:
    write_path: str
    owner_field: str
    mode: str = "create"               # create | update
    method: str = "POST"
    body_template: dict = field(default_factory=dict)
    owner_from: str = "owned_id"        # "owned_id" | "email" (소유자 식별값 출처)
    # create
    marker_field: str | None = None
    verify_path: str | None = None
    read_owner_field: str | None = None
    # update (객체참조)
    object_id_field: str | None = None
    content_field: str | None = None
    read_id_field: str | None = None
    victim_object_id: str | None = None  # 피해자 소유 객체 id(앱별로 미리 확보)


@dataclass
class StoredXSSSpec:
    write_path: str
    write_param: str                    # 필드/파라미터/헤더 이름
    view_paths: list[str]
    write_kind: str = "json_body"       # json_body | query | header
    method: str = "POST"
    body_template: dict = field(default_factory=dict)
    write_headers: dict = field(default_factory=dict)  # header 벡터: 함께 보낼 고정 헤더


def _owner_value(ctx: Any, owner_from: str) -> str:
    if ctx is None:
        return ""
    return ctx.email if owner_from == "email" else ctx.owned_id


def build_body_idor_targets(profile: Any, base_url: str, auth_contexts: list[Any] | None,
                            specs: list[BodyIDORSpec] | None = None,
                            max_auto: int = 12,
                            spec_owners: list[str] | None = None) -> list[BodyIDORTarget]:
    """정찰 프로파일(+2계정+spec) → BodyIDORTarget 목록.

    spec_owners: 추정 owner 주입에 쓸 후보 필드명(LLM 구조분석가 제안). None 이면 결정론 관례명
    (_SPEC_OWNERS)만. 주어지면 둘을 병합(LLM 적응 + 범용 베이스라인). 확정은 리드백(과대제안 안전)."""
    _spec_owners = list(dict.fromkeys(list(spec_owners or []) + list(_SPEC_OWNERS)))
    auth = auth_contexts or []
    out: list[BodyIDORTarget] = []

    # 1) spec (정확한 앱별 대상)
    a = auth[0] if auth else None
    b = auth[1] if len(auth) > 1 else None
    for s in specs or []:
        out.append(BodyIDORTarget(
            write_url=_abs(base_url, s.write_path), owner_field=s.owner_field,
            attacker_id=_owner_value(a, s.owner_from), victim_id=_owner_value(b, s.owner_from),
            body_template=dict(s.body_template), method=s.method, mode=s.mode,
            attacker_headers=(a.headers if a else {}),
            verify_url=_abs(base_url, s.verify_path) if s.verify_path else None,
            verify_headers=(b.headers if b else {}),
            marker_field=s.marker_field,
            read_owner_field=s.read_owner_field or s.owner_field,
            object_id_field=s.object_id_field, object_id=s.victim_object_id,
            content_field=s.content_field, read_id_field=s.read_id_field))

    # 2) 자동: json_body 쓰기 입력지점의 '소유자 필드' → create 위조 후보.
    #    소유자 필드 판정 2경로(둘 다 범용):
    #      (a) 이름 관례(_is_owner_field): user/owner/account/basket/…_id, author/owner.
    #      (b) 데이터 기반: **관측 본문의 값이 공격자 자신의 owned_id 와 같은 필드** → 그 필드가
    #          '호출자 신원/소유 참조'임을 값으로 입증(필드명 불문 → 이름 과적합 제거). 능동크롤이
    #          A 세션으로 그 쓰기를 관측했을 때 본문에 A 의 id 가 박혀 있음을 이용.
    #    리드백은 피해자 관측 GET 전수(verify_urls)로 역추적 → echo(0.6) 대신 verified(0.9) 가능.
    if a is not None and b is not None:
        seen: set[tuple[str, str]] = set()
        read_urls = victim_read_urls(profile, base_url)
        a_oid = str(getattr(a, "owned_id", "") or "")
        for ip in profile.input_points:
            if ip.kind != "json_body":
                continue
            if (ip.method or "POST").upper() not in ("POST", "PUT", "PATCH"):
                continue
            body = dict(ip.body_example or {})
            for key in list(body.keys()):
                name_owner = _is_owner_field(key)
                data_owner = bool(a_oid) and str(body.get(key)) == a_oid and not _is_content_field(key)
                if not (name_owner or data_owner):
                    continue
                k = (ip.location, key)
                if k in seen:
                    continue
                seen.add(k)
                out.append(BodyIDORTarget(
                    write_url=_abs(base_url, ip.location), owner_field=key,
                    attacker_id=a.owned_id, victim_id=b.owned_id,
                    body_template={kk: vv for kk, vv in body.items() if kk != key},
                    method=(ip.method or "POST").upper(), mode="create",
                    attacker_headers=a.headers,
                    marker_field=_first_text_field(body),
                    verify_url=None, verify_urls=read_urls, verify_headers=dict(b.headers or {}),
                    read_owner_field=key))
                if len(seen) >= max_auto:
                    break
            if len(seen) >= max_auto:
                break

        # 2b) 추정적 owner 필드 주입(과대제안): 폼이 안 보내는 '숨은 소유 파라미터'(서버는 신뢰)
        #     대응 — 관측 본문에 owner 필드가 **없어도** 흔한 관례명(_SPEC_OWNERS)을 speculatively
        #     추가해 위조 시도. 서버가 그 필드를 신뢰하면 리드백 귀속으로 확정, 무시하면 미탐(0-FP).
        #     필드명은 범용 관례 클래스(이름 과적합 아님), 확정은 행위(리드백). 비용 상한 max_spec.
        #     **리드백 소스(피해자 관측 GET)가 있을 때만** 추정 — 없으면 echo(0.6) 약확정으로
        #     떨어져 FP 위험 → 0-FP 보존 위해 생략(추정은 확정 가능할 때만).
        spec_n = 0
        for ip in (profile.input_points if read_urls else []):
            if spec_n >= _MAX_SPEC:
                break
            if ip.kind != "json_body" or (ip.method or "POST").upper() not in ("POST", "PUT", "PATCH"):
                continue
            body = dict(ip.body_example or {})
            if any(_is_owner_field(k) for k in body):
                continue                         # 관측 owner 이미 있음 → 2) 가 처리
            mf = _first_text_field(body)
            if not mf:
                continue                         # 마커 실을 텍스트 필드 없음 → 확정 불가
            for spec in _spec_owners:
                if any(k.lower() == spec.lower() for k in body):
                    continue
                k = (ip.location, "spec:" + spec)
                if k in seen:
                    continue
                seen.add(k)
                out.append(BodyIDORTarget(
                    write_url=_abs(base_url, ip.location), owner_field=spec,
                    attacker_id=a.owned_id, victim_id=b.owned_id,
                    body_template=dict(body),    # 관측 본문 전체(spec 필드는 탐지기가 victim 으로 추가)
                    method=(ip.method or "POST").upper(), mode="create",
                    attacker_headers=a.headers, marker_field=mf,
                    verify_url=None, verify_urls=read_urls, verify_headers=dict(b.headers or {}),
                    read_owner_field=spec))
                spec_n += 1
                if spec_n >= _MAX_SPEC:
                    break

    # 3) 자동(update, 객체참조): seed-then-forge 로 Forged Review 류 자율 발견.
    #    레코드 서브컬렉션을 정찰에서 짚어 B가 심고 A가 수정(쓰기는 탐지기). spec 으로 update
    #    를 이미 준 경우엔 중복 피하려고 생략.
    if a is not None and b is not None and not any(
            getattr(s, "mode", "create") == "update" for s in (specs or [])):
        from .object_write import discover_object_ref_idor_targets
        out.extend(discover_object_ref_idor_targets(profile, base_url, auth))
    return out


def _candidate_views(profile: Any, base_url: str, max_views: int = 25) -> list[str]:
    """저장된 값이 터질 수 있는 조회 뷰 후보 — 크롤된 페이지 URL(+SPA 라우트)."""
    views: list[str] = []
    seen: set[str] = set()

    def _add(u: str) -> None:
        if u and u not in seen and len(views) < max_views:
            seen.add(u)
            views.append(u)

    crawl = getattr(profile, "crawl", None)
    for u in list(getattr(crawl, "pages", {}) or {}):
        _add(u)
    # SPA 라우트도 뷰 후보(저장 데이터가 특정 해시 라우트에서 렌더될 수 있음)
    for ip in getattr(profile, "input_points", []) or []:
        loc = ip.location or ""
        if "#/" in loc:
            _add(_abs(base_url, loc))
    return views


def build_stored_xss_targets(profile: Any, base_url: str,
                             specs: list[StoredXSSSpec] | None = None,
                             max_auto: int = 8,
                             auth_headers: dict | None = None,
                             content_fields: list[str] | None = None) -> list[StoredXSSTarget]:
    """정찰 프로파일(+spec) → StoredXSSTarget 목록.

    두 경로:
      - spec(정확): 앱별 쓰기↔렌더 뷰·필드를 명시.
      - 자동(마커 짝맞춤): 자유 텍스트 쓰기 필드(message/comment/…)마다, 크롤된 모든 뷰를
        view_urls 로 묶은 대상을 만든다. 어느 뷰에서 터지는지는 탐지기의 실행/파싱 오라클
        (observe_urls)이 결정론으로 고른다 — 과대제안은 안전(escape 뷰는 미탐).

    확장:
      - json_body(SPA/REST) + form_body(전통 MPA urlencoded POST, 예: 블로그/댓글) 둘 다 저장
        후보로 본다(이전엔 json_body 만 → MPA 저장형 XSS 구조적 미탐).
      - auth_headers: 쓰기가 인증을 요구하는 앱에서 저장이 실제로 일어나게 Bearer 등을 실어줌.
      - content_fields: 구조분석층(LLM)이 추론한 '렌더되는 자유텍스트 필드' 이름들(코드가 검증한
        것). 정규식 관례명(_is_content_field)과 OR 로 합쳐 앱적응적으로 쓰기 필드를 넓힌다.
    """
    out: list[StoredXSSTarget] = []
    hdr = dict(auth_headers or {})
    cf = {c.lower() for c in (content_fields or [])}

    def _is_content(name: str) -> bool:
        return _is_content_field(name) or (name or "").lower() in cf

    for s in specs or []:
        out.append(StoredXSSTarget(
            write_url=_abs(base_url, s.write_path), write_param=s.write_param,
            view_url=_abs(base_url, s.view_paths[0]) if s.view_paths else _abs(base_url, s.write_path),
            view_urls=[_abs(base_url, v) for v in s.view_paths],
            write_kind=s.write_kind, method=s.method, body_template=dict(s.body_template),
            write_headers=dict(s.write_headers) or dict(hdr)))

    # 자동: 자유 텍스트 쓰기 필드 × 크롤된 뷰들 (spec 로 이미 준 쓰기는 중복 생략)
    views = _candidate_views(profile, base_url)
    if views:
        spec_writes = {(s.write_path, s.write_param) for s in (specs or [])}
        n = 0
        for ip in getattr(profile, "input_points", []) or []:
            # 저장 가능한 쓰기 종류: json_body(SPA) + form_body(MPA urlencoded POST)
            if ip.kind not in ("json_body", "form_body"):
                continue
            if (ip.method or "POST").upper() not in ("POST", "PUT", "PATCH"):
                continue
            if not _is_content(ip.param or ""):
                continue
            if (ip.location, ip.param) in spec_writes:
                continue
            out.append(StoredXSSTarget(
                write_url=_write_url_with_context(base_url, ip), write_param=ip.param,
                view_url=views[0], view_urls=list(views),
                write_kind=ip.kind, method=(ip.method or "POST").upper(),
                body_template=dict(ip.body_example or {}),
                write_headers=dict(hdr)))
            n += 1
            if n >= max_auto:
                break
    return out


# ---------------- 헤더 저장형 XSS (R6 류: True-Client-IP → lastLoginIp 렌더) ----------------

# 앱이 '로깅·표시'용으로 저장했다가 다른 화면에 렌더하기 쉬운 클라이언트 식별/포워딩 헤더.
# 저장형 XSS 가 흔히 실리는 자리(IP/포워딩 패밀리) — 범용 관례, 앱 하드코딩 아님.
_STORED_HEADER_CANDIDATES = (
    "True-Client-IP", "X-Forwarded-For", "X-Real-IP", "X-Client-IP",
    "Client-IP", "X-Originating-IP",
)
# 헤더를 '저장'할 법한 트리거 엔드포인트 우선순위 키워드(IP/로그인/추적/저장/분석).
_HDR_TRIGGER_KW = ("loginip", "login", "track", "ip", "log", "visit", "save",
                   "analytic", "whoami", "beacon", "event", "ping")


def _header_trigger_paths(profile: Any, max_paths: int = 3) -> list[tuple[str, str]]:
    """헤더를 '저장'할 법한 트리거 엔드포인트 (path, method) — 관측된 요청 중 **키워드 매칭**만.

    쓰기 엔드포인트가 뭔지 블랙박스로는 모른다. 모든 엔드포인트에 헤더를 뿌리면 비싸고
    (뷰 스윕 × 타깃) 수율도 낮아, IP/로그인/추적/저장/분석 키워드가 경로에 있는 것만 둔다
    (클라이언트 IP·식별 헤더를 로깅·표시용으로 저장하는 자리의 범용 신호). 키워드 매칭이
    전혀 없으면 '어디 저장되는지 모름' → 빈 리스트(정직한 미시도, 과적합·낭비 회피).
    확정은 뷰 스윕 실행 오라클(0-FP). 이름 힌트 없는 저장 엔드포인트는 미탐(정직한 한계)."""
    seen: set = set()
    cands: list[tuple[str, str]] = []

    def _consider(path: str, method: str) -> None:
        if not path or path.lower().endswith(_STATIC_EXT) or "socket.io" in path:
            return
        if not any(k in path.lower() for k in _HDR_TRIGGER_KW):
            return                       # 저장 가능성 키워드 없음 → 제외(비용·과적합 회피)
        key = (path, method)
        if key in seen:
            return
        seen.add(key)
        cands.append((path, method))

    try:
        for ep in profile.network.api_endpoints():
            _consider(ep.get("path") or "", (ep.get("method") or "GET").upper())
    except Exception:  # noqa: BLE001
        pass
    for ip in getattr(profile, "input_points", []) or []:
        if ip.kind in ("json_body", "form_body", "api_param", "query", "path_id"):
            _consider(ip.location or "", (ip.method or "GET").upper())

    cands.sort(key=lambda pm: len(pm[0] or ""))   # 짧은 경로 우선(핵심 엔드포인트 경향)
    return cands[:max_paths]


def build_header_stored_xss_targets(profile: Any, base_url: str,
                                    auth_headers: dict | None = None,
                                    max_targets: int = 12) -> list[StoredXSSTarget]:
    """헤더 저장형 XSS 타깃 자동 생성(R6 류) — spec 없이.

    후보 헤더(IP/포워딩 패밀리) × 트리거 엔드포인트(관측된 상태변경/식별 요청)마다,
    크롤된 모든 뷰를 view_urls 로 묶은 대상을 만든다. 쓰기(헤더 주입)→렌더(뷰 스윕) 가
    서로 다른 경로인 '크로스-서피스' 저장형을 자율 커버. 어느 뷰에서 터지는지·실제로 저장·
    렌더되는지는 탐지기(StoredXSSDetector header 벡터)의 실행 오라클이 결정론 확정(0-FP:
    sanitize/미도달이면 미탐). 과대제안은 안전(비싼 뿐). auth_headers 로 인증 저장 보장."""
    views = _candidate_views(profile, base_url)
    if not views:
        return []
    triggers = _header_trigger_paths(profile)
    if not triggers:
        return []
    hdr = dict(auth_headers or {})
    out: list[StoredXSSTarget] = []
    for path, method in triggers:
        # 헤더 저장 트리거는 관측 메서드 유지(예: Juice saveLoginIp=GET, /api/track=POST).
        m = method if method in ("POST", "PUT", "PATCH", "GET") else "GET"
        for h in _STORED_HEADER_CANDIDATES:
            out.append(StoredXSSTarget(
                write_url=_abs(base_url, path), write_param=h,
                view_url=views[0], view_urls=list(views),
                write_kind="header", method=m, write_headers=dict(hdr)))
            if len(out) >= max_targets:
                return out
    return out


# ---------------- 파라미터 오염(HPP) 쓰기 IDOR (Manipulate Basket 류) ----------------

def _resource_keyword(owner_field: str) -> str:
    """소유-참조 필드명 → 자원 키워드. 예: BasketId→basket, UserId→user."""
    k = owner_field or ""
    if k.lower().endswith("id") and len(k) > 2:
        k = k[:-2]
    return k.strip("_").lower()


def _match_field(body: dict) -> str | None:
    """리드백에서 '추가된 레코드'를 표시할 본문 필드 — product/*Id/첫 숫자 순 선호."""
    keys = [k for k in body if isinstance(k, str)]
    for k in keys:
        if "product" in k.lower():
            return k
    for k in keys:
        if k.lower().endswith("id"):
            return k
    for k in keys:
        v = body[k]
        if isinstance(v, (int, float)) or (isinstance(v, str) and v.isdigit()):
            return k
    return None


# ---------------- (C) 읽기-추론: 관측 요청 없이 기존 레코드에서 create 본문 복원 ----------------

# 서버가 관리하는(생성 본문에 넣지 않을) 필드 — PK·타임스탬프. 그 외 스칼라만 본문 후보.
_PP_SERVER_FIELD = re.compile(r"^(_?id|createdat|updatedat|deletedat)$", re.IGNORECASE)


def _default_get_json(url: str, headers: dict, timeout: float = 8.0):
    """주입 가능한 GET(오프라인 결정론 테스트용) — (status, json|None)."""
    import requests
    try:
        r = requests.get(url, headers=headers or {}, timeout=timeout)
        try:
            return r.status_code, r.json()
        except Exception:  # noqa: BLE001
            return r.status_code, None
    except Exception:  # noqa: BLE001
        return 0, None


def _records_of(js: Any) -> list[dict]:
    """응답에서 레코드(dict) 리스트 추출 — 배열 자체거나 {data:[...]}·{data:{...}} 등."""
    if isinstance(js, list):
        return [x for x in js if isinstance(x, dict)]
    if isinstance(js, dict):
        data = js.get("data")
        if isinstance(data, list):
            return [x for x in data if isinstance(x, dict)]
        if isinstance(data, dict):
            return [data]
        for v in js.values():
            if isinstance(v, list) and any(isinstance(x, dict) for x in v):
                return [x for x in v if isinstance(x, dict)]
    return []


def _collection_create_candidates(profile: Any, cap: int = 12) -> dict[str, set]:
    """정찰 관측에서 'create 가능 컬렉션' 후보 → {컬렉션경로: {관측된 구체 id,…}}.

    `/X/{id}`(path_id 템플릿)와 `/X/123`(구체 항목 URL) 둘 다에서 컬렉션 `/X` 를 역산한다.
    create POST 를 한 번도 관측 못 했어도(UI 상태로 수량 PUT 만 보임) 항목 조회 흔적만
    있으면 컬렉션을 짚어낸다 — 상태 의존 미탐 제거의 핵심. 과대제안은 탐지기 게이트가 거름."""
    cols: dict[str, set] = {}
    locs: list[str] = [ip.location or "" for ip in getattr(profile, "input_points", []) or []]
    try:
        locs += [ep.get("path") or "" for ep in profile.network.api_endpoints()]
    except Exception:  # noqa: BLE001
        pass
    for loc in locs:
        base = (loc or "").split("?")[0].rstrip("/")
        m = re.match(r"^(.*)/\{id\}$", base)      # 템플릿형 /X/{id}
        if m:
            cols.setdefault(m.group(1), set())
            continue
        m = re.match(r"^(.*?)/(\d+)$", base)       # 구체형 /X/123
        if m:
            cols.setdefault(m.group(1), set()).add(m.group(2))
    return {c: ids for c, ids in cols.items()
            if c and not c.lower().endswith(_STATIC_EXT)}


def _read_inferred_pp_target(col: str, ids: set, base_url: str, a: Any, b: Any,
                             read_tpls: list, sweep: list, seen_write: set,
                             get_fn: Any) -> Any:
    """컬렉션 `col` 의 기존 레코드 1건을 GET 으로 읽어 param-pollution create 타깃을 복원.

    소유-참조 필드(BasketId 등) + 필수 본문(ProductId·quantity 등)을 레코드 '형태'에서 뽑는다
    (앱 자신의 데이터 → 하드코딩 아님, UI 상태 무관). 값/필드가 틀리면 탐지기의 자기쓰기 2xx·
    대조군 401·리드백 차등이 0-FP 로 거른다. 소유값은 owned_id(관측경로와 동일 가정)."""
    from ..detectors.param_pollution_idor import ParamPollutionIDORTarget
    write_abs = _abs(base_url, col)
    if write_abs in seen_write:
        return None
    rec = None
    st, js = get_fn(write_abs, dict(a.headers or {}))     # 컬렉션 목록 시도
    if st == 200:
        rs = _records_of(js)
        rec = rs[0] if rs else None
    if rec is None:                                        # 구체 항목 폴백(관측 id + 1,2,3)
        for iid in list(ids) + ["1", "2", "3"]:
            st, js = get_fn(f"{write_abs}/{iid}", dict(a.headers or {}))
            if st == 200:
                rs = _records_of(js)
                if rs:
                    rec = rs[0]
                    break
    if not isinstance(rec, dict):
        return None
    owner_f = next((k for k in rec if isinstance(k, str) and _is_owner_field(k)), None)
    if not owner_f:
        return None
    body = {k: v for k, v in rec.items()
            if isinstance(k, str) and k != owner_f and not _PP_SERVER_FIELD.match(k)
            and isinstance(v, (str, int, float, bool))}
    match_field = _match_field(body)
    if not body or not match_field:
        return None
    kw = _resource_keyword(owner_f)
    verify_tpl = next((t for t in read_tpls if kw and kw in t.lower()), None)
    verify_single = (_abs(base_url, verify_tpl.replace("{id}", str(b.owned_id)))
                     if verify_tpl else None)
    if not verify_single and not sweep:
        return None
    return ParamPollutionIDORTarget(
        write_url=write_abs, pollute_param=owner_f,
        attacker_value=str(a.owned_id), victim_value=str(b.owned_id),
        body_fields=body, attacker_headers=dict(a.headers or {}),
        verify_url=verify_single, verify_urls=sweep,
        verify_headers=dict(b.headers or {}),
        match_value_field=match_field, item_id_field="id",
        delete_url_template=write_abs + "/{id}")


def build_param_pollution_targets(profile: Any, base_url: str,
                                  auth_contexts: list[Any] | None,
                                  max_targets: int = 3, get_fn: Any = None) -> list:
    """소유-참조 필드를 가진 create POST + 그 자원의 조회(/x/{id}) + 2계정(A/B) →
    ParamPollutionIDORTarget. '검사=첫값/사용=끝값' 서버에서 중복 파라미터로 피해자
    객체에 쓰는 HPP IDOR(Manipulate Basket). 확정은 탐지기의 리드백 차등 게이트(0-FP).

    본문 획득 2경로(둘 다 앱 하드코딩 없음):
      1) 관측 경로: 능동크롤이 create POST 를 관측했으면 그 본문(body_example) 사용.
      2) 읽기-추론 경로(C): create 를 관측 못 했어도(UI 상태로 수량 PUT 만 보이는 등) 같은
         컬렉션의 기존 레코드 1건을 GET 으로 읽어 소유-참조 필드+필수 본문을 '형태'에서 복원.
         상태 의존 미탐 제거 — 취약점은 엔드포인트에 있지 바스켓 상태에 있지 않다.
    조회 엔드포인트를 못 찾으면(리드백 불가) 만들지 않는다. 값/필드가 틀리면 탐지기의
    자기쓰기 2xx·대조군 401·리드백 차등이 0-FP 로 거른다(과대제안 안전).
    """
    from ..detectors.param_pollution_idor import ParamPollutionIDORTarget
    auth = auth_contexts or []
    if len(auth) < 2:
        return []
    a, b = auth[0], auth[1]
    if str(a.owned_id) == str(b.owned_id) or not a.owned_id or not b.owned_id:
        return []
    read_tpls = [ip.location for ip in getattr(profile, "input_points", []) or []
                 if ip.kind == "path_id" and re.match(r"^(.*)/\{id\}$", ip.location or "")]
    sweep = victim_read_urls(profile, base_url)   # 범용 리드백 후보 전수(관측 GET)
    out: list = []
    seen: set = set()
    seen_write: set = set()   # 생성한 write_url(절대) — 관측·읽기추론 경로 간 중복 방지
    # --- 1) 관측 경로: 관측된 create POST 본문 사용 ---
    for ip in getattr(profile, "input_points", []) or []:
        if ip.kind != "json_body" or (ip.method or "POST").upper() != "POST":
            continue
        if not _is_owner_field(ip.param or "") or ip.location in seen:
            continue
        # 관측된 본문만 사용(앱별 기본 본문 하드코딩 제거) — 없으면 리드백 대상값을 특정 못해
        # 0-FP 확정 불가 → 정직하게 스킵(과적합 대신 미발견).
        body = {k: v for k, v in dict(ip.body_example or {}).items() if k != ip.param}
        match_field = _match_field(body)
        if not body or not match_field:
            continue
        seen.add(ip.location)
        # 리드백: (빠른 경로) 필드명→자원 키워드로 path_id 템플릿을 피해자 id 로 채운 단일 조회 +
        #         (범용) 피해자 관측 GET 전수 스윕. 키워드 매칭은 '있으면 보너스'지 필수 아님
        #         (없다고 스킵하지 않음 → 이름 매칭 과적합 제거). 확정은 리드백 차등(0-FP).
        kw = _resource_keyword(ip.param)
        verify_tpl = next((t for t in read_tpls if kw and kw in t.lower()), None)
        verify_single = (_abs(base_url, verify_tpl.replace("{id}", str(b.owned_id)))
                         if verify_tpl else None)
        if not verify_single and not sweep:
            continue   # 리드백 소스 전무(단일도 스윕도) → 0-FP 확정 불가 → 정직하게 스킵
        write_abs = _abs(base_url, ip.location)
        out.append(ParamPollutionIDORTarget(
            write_url=write_abs, pollute_param=ip.param,
            attacker_value=str(a.owned_id), victim_value=str(b.owned_id),
            body_fields=body, attacker_headers=dict(a.headers or {}),
            verify_url=verify_single, verify_urls=sweep,
            verify_headers=dict(b.headers or {}),
            match_value_field=match_field, item_id_field="id",
            delete_url_template=write_abs + "/{id}"))
        seen_write.add(write_abs)
        if len(out) >= max_targets:
            return out
    # --- 2) 읽기-추론 경로(C): create 관측이 없어도 기존 레코드 형태에서 본문 복원 ---
    _get = get_fn or _default_get_json
    for col, ids in _collection_create_candidates(profile).items():
        if len(out) >= max_targets:
            break
        tgt = _read_inferred_pp_target(col, ids, base_url, a, b,
                                       read_tpls, sweep, seen_write, _get)
        if tgt is not None:
            out.append(tgt)
            seen_write.add(tgt.write_url)
    return out
