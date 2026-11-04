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


def _is_owner_field(name: str) -> bool:
    return bool(_OWNER_RE.match(name or ""))


def _is_content_field(name: str) -> bool:
    return bool(_CONTENT_FIELD_RE.search(name or ""))


def _abs(base_url: str, path: str) -> str:
    base = _base_of(base_url)
    if path.startswith("http"):
        return path
    return base + (path if path.startswith("/") else "/" + path)


def _first_text_field(body: dict) -> str | None:
    """마커를 실을 만한 문자열 값 필드 하나(소유자 필드 제외)."""
    for k, v in body.items():
        if isinstance(v, str) and not _is_owner_field(k):
            return k
    return None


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
                            max_auto: int = 12) -> list[BodyIDORTarget]:
    """정찰 프로파일(+2계정+spec) → BodyIDORTarget 목록."""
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

    # 2) 자동: json_body 쓰기 입력지점의 소유자처럼 보이는 필드 → create 후보(echo 경로)
    if a is not None and b is not None:
        seen: set[tuple[str, str]] = set()
        for ip in profile.input_points:
            if ip.kind != "json_body":
                continue
            if (ip.method or "POST").upper() not in ("POST", "PUT", "PATCH"):
                continue
            body = dict(ip.body_example or {})
            for key in list(body.keys()):
                if not _is_owner_field(key):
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
                    marker_field=_first_text_field(body), verify_url=None))
                if len(seen) >= max_auto:
                    break
            if len(seen) >= max_auto:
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
                             max_auto: int = 6) -> list[StoredXSSTarget]:
    """정찰 프로파일(+spec) → StoredXSSTarget 목록.

    두 경로:
      - spec(정확): 앱별 쓰기↔렌더 뷰·필드를 명시.
      - 자동(마커 짝맞춤): 자유 텍스트 json_body 쓰기 필드(message/comment/…)마다, 크롤된
        모든 뷰를 view_urls 로 묶은 대상을 만든다. 어느 뷰에서 터지는지는 탐지기의 실행/파싱
        오라클(observe_urls)이 결정론으로 고른다 — 과대제안은 안전(escape 뷰는 미탐).
        (인증/숫자 필드는 _is_content_field 로 걸러 페이로드 살포를 최소화한다.)
    """
    out: list[StoredXSSTarget] = []
    for s in specs or []:
        out.append(StoredXSSTarget(
            write_url=_abs(base_url, s.write_path), write_param=s.write_param,
            view_url=_abs(base_url, s.view_paths[0]) if s.view_paths else _abs(base_url, s.write_path),
            view_urls=[_abs(base_url, v) for v in s.view_paths],
            write_kind=s.write_kind, method=s.method, body_template=dict(s.body_template),
            write_headers=dict(s.write_headers)))

    # 자동: 자유 텍스트 json_body 쓰기 필드 × 크롤된 뷰들 (spec 로 이미 준 쓰기는 중복 생략)
    views = _candidate_views(profile, base_url)
    if views:
        spec_writes = {(s.write_path, s.write_param) for s in (specs or [])}
        n = 0
        for ip in getattr(profile, "input_points", []) or []:
            if ip.kind != "json_body":
                continue
            if (ip.method or "POST").upper() not in ("POST", "PUT", "PATCH"):
                continue
            if not _is_content_field(ip.param or ""):
                continue
            if (ip.location, ip.param) in spec_writes:
                continue
            out.append(StoredXSSTarget(
                write_url=_abs(base_url, ip.location), write_param=ip.param,
                view_url=views[0], view_urls=list(views),
                write_kind="json_body", method=(ip.method or "POST").upper(),
                body_template=dict(ip.body_example or {})))
            n += 1
            if n >= max_auto:
                break
    return out
