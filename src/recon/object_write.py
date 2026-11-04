"""객체참조 쓰기 IDOR(Forged Review 류) 자율 발견 — seed-then-forge 대상 생성.

BodyIDORDetector 의 update 모드는 '피해자의 기존 객체 id'가 있어야 확정할 수 있어
그동안 앱별 spec(--write-spec)으로 리뷰 _id 등을 손으로 줘야 했다. 이 모듈은 그 간극을
메운다 — 정찰 프로파일에서 **레코드 서브컬렉션**(`/x/{id}/name` 꼴: 리뷰/댓글/피드백 등)을
구조로 짚어, 피해자 B 가 레코드를 하나 심고(seed) 공격자 A 가 그 레코드를 id 로 수정하는
seed-then-forge 대상을 만든다. 남의 기존 데이터가 아니라 우리가 심은 B 소유 레코드만
건드려 공유 서버에 가장 안전하고, id·소유자가 결정론으로 확보된다.

범용 원칙(앱 하드코딩 없음):
  - 서브컬렉션: path_id 입력지점 중 `.../{id}/<세그먼트>` 꼴(리뷰 이름에 의존 안 함).
  - 레코드 필드: 기존 레코드 1건에서 구조로 추론 — id 필드(`_id|id`), 소유자 필드
    (author/owner/*Id 또는 이메일값), 내용 필드(그 외 문자열).
  - 수정 엔드포인트: 서브컬렉션의 평면 형제(`/x/name`, {id} 제거) — 흔한 REST 관례.
  - 수정 본문 객체참조 필드: `id`(관례) — 틀리면 탐지기 결정론 게이트가 걸러냄(과대제안 안전).

여기선 **읽기 전용 프로빙(GET)**만 한다(쓰기=seed/forge 는 탐지기가 수행). GET 은
주입 가능한 get_fn 으로 분리해 오프라인 결정론 테스트가 가능하다. 인가된 대상 전용.
"""

from __future__ import annotations

import re
from typing import Any, Callable
from urllib.parse import urlsplit

from ..detectors.base import _base_of
from ..detectors.body_idor import BodyIDORTarget
from .write_surface import _is_owner_field

_ID_KEY = re.compile(r"^_?id$", re.IGNORECASE)                   # _id, id
_EMAILISH = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_OWNER_NAMEISH = {"author", "owner", "email", "user", "username", "creator"}

GetFn = Callable[[str, dict], "tuple[int, Any]"]  # (url, headers) -> (status, json|None)


def _default_get(url: str, headers: dict) -> tuple[int, Any]:
    import requests
    try:
        r = requests.get(url, headers=headers or {}, timeout=8.0)
        try:
            return r.status_code, r.json()
        except Exception:  # noqa: BLE001
            return r.status_code, None
    except Exception:  # noqa: BLE001
        return 0, None


def _abs(base_url: str, path: str) -> str:
    base = _base_of(base_url)
    if path.startswith("http"):
        return path
    return base + (path if path.startswith("/") else "/" + path)


def _records(js: Any) -> list[dict]:
    """응답 JSON 에서 레코드(dict) 리스트를 꺼낸다 — 배열 자체거나 {data:[...]} 등."""
    if isinstance(js, list):
        return [x for x in js if isinstance(x, dict)]
    if isinstance(js, dict):
        for v in js.values():
            if isinstance(v, list) and any(isinstance(x, dict) for x in v):
                return [x for x in v if isinstance(x, dict)]
    return []


def _is_emailish(v: Any) -> bool:
    return isinstance(v, str) and bool(_EMAILISH.match(v))


def _infer_fields(rec: dict) -> tuple[str | None, str | None, bool, str | None]:
    """레코드 1건에서 (id필드, 소유자필드, 소유자가_이메일꼴, 내용필드) 추론."""
    id_f = None
    for k in rec:
        if isinstance(k, str) and _ID_KEY.match(k):
            if k.lower() == "_id" or id_f is None:   # _id 우선
                id_f = k
    owner_f = None
    owner_is_email = False
    for k, v in rec.items():
        if not isinstance(k, str):
            continue
        if _is_owner_field(k) or k.lower() in _OWNER_NAMEISH or _is_emailish(v):
            owner_f = k
            owner_is_email = _is_emailish(v)
            break
    content_f = None
    for k, v in rec.items():
        if not isinstance(k, str) or k in (id_f, owner_f):
            continue
        if isinstance(v, str):
            content_f = k
            break
    return id_f, owner_f, owner_is_email, content_f


def _parent_ids(base_url: str, base_path: str, headers: dict, get_fn: GetFn,
                limit: int = 2) -> list[str]:
    """부모 컬렉션에서 레코드 id 몇 개를 뽑는다(서브컬렉션 탐색용).

    GET base 로 목록을 얻되, 비표준/비공개라 목록이 안 되면(예: Juice Shop `/rest/products`
    는 500 — 목록은 search 전용) **작은 정수 id 로 폴백**한다. 정수키 컬렉션이 흔하고,
    존재하지 않는 부모는 서브컬렉션 프로빙이 레코드 0으로 걸러내므로 안전하다.
    """
    ids: list[str] = []
    st, js = get_fn(_abs(base_url, base_path), headers)
    if st == 200:
        for rec in _records(js):
            for k, v in rec.items():
                if isinstance(k, str) and _ID_KEY.match(k) and v is not None:
                    ids.append(str(v))
                    break
            if len(ids) >= limit:
                break
    for fb in ("1", "2", "3"):            # 정수키 폴백(목록 불가 컬렉션 대응)
        if len(ids) >= limit:
            break
        if fb not in ids:
            ids.append(fb)
    return ids[:limit]


def _subcollections(profile: Any) -> list[tuple[str, str, str]]:
    """path_id 입력지점에서 `.../{id}/name` 서브컬렉션을 (전체템플릿, 부모base, name)으로."""
    out: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    for ip in getattr(profile, "input_points", []) or []:
        if ip.kind != "path_id":
            continue
        loc = ip.location or ""
        m = re.match(r"^(.*)/\{id\}/([A-Za-z0-9_\-]+)$", loc)
        if not m:
            continue
        if loc in seen:
            continue
        seen.add(loc)
        out.append((loc, m.group(1), m.group(2)))
    return out


def discover_object_ref_idor_targets(
    profile: Any, base_url: str, auth_contexts: list[Any] | None,
    get_fn: GetFn | None = None, max_targets: int = 3, max_parents: int = 2,
) -> list[BodyIDORTarget]:
    """정찰 프로파일 → 객체참조 update IDOR(seed-then-forge) 대상 목록.

    2계정(A=공격자, B=피해자) 필요. 레코드 서브컬렉션을 GET 으로 확인하고 필드를 추론해,
    B 가 심고 A 가 수정하는 update 대상을 만든다(쓰기는 탐지기가 수행). 과대제안은 안전 —
    실제 판정은 BodyIDORDetector 의 결정론 게이트(내용 변경 + 소유자 유지)가 한다.
    """
    get_fn = get_fn or _default_get
    auth = auth_contexts or []
    if len(auth) < 2:
        return []
    a, b = auth[0], auth[1]
    out: list[BodyIDORTarget] = []
    for tpl, base_path, name in _subcollections(profile):
        if len(out) >= max_targets:
            break
        parents = _parent_ids(base_url, base_path, b.headers, get_fn, limit=max_parents)
        for pid in parents:
            list_path = f"{base_path}/{pid}/{name}"
            st, js = get_fn(_abs(base_url, list_path), b.headers)
            if st != 200:
                continue
            recs = _records(js)
            if not recs:
                continue
            id_f, owner_f, owner_is_email, content_f = _infer_fields(recs[0])
            if not (id_f and owner_f and content_f):
                continue
            victim_val = b.email if owner_is_email else b.owned_id
            attacker_val = a.email if owner_is_email else a.owned_id
            # 생성 본문 틀: 기존 레코드에서 id 제거, 소유자=B, 내용=빈값(탐지기가 마커 채움)
            seed_body = {k: v for k, v in recs[0].items()
                         if not (isinstance(k, str) and _ID_KEY.match(k))}
            seed_body[owner_f] = victim_val
            seed_body[content_f] = ""
            out.append(BodyIDORTarget(
                write_url=_abs(base_url, f"{base_path}/{name}"),  # 평면 형제 = 수정 엔드포인트
                owner_field=owner_f, mode="update", method="PATCH",
                attacker_id=str(attacker_val), victim_id=str(victim_val),
                attacker_headers=a.headers,
                object_id_field="id",            # 수정 본문 객체참조 필드(관례; 틀리면 게이트가 거름)
                read_id_field=id_f, content_field=content_f, read_owner_field=owner_f,
                verify_url=_abs(base_url, list_path), verify_headers=b.headers,
                seed_url=_abs(base_url, list_path), seed_method="POST",
                seed_body_template=seed_body, seed_headers=b.headers))
            break   # 서브컬렉션당 타깃 1개면 충분 — 중복 seed(공유서버 쓰기) 방지
    return out
