"""JS 번들 정적 분석 — 트리거 없이 공격 표면을 넓힌다.

PageExplorer/NetworkCollector 는 '크롤 중 실제로 발생한' 트래픽만 본다(passive). 그래서
안 눌러본 흐름의 API·라우트·파라미터는 발견되지 않는다. 이 모듈은 NetworkCollector 가
이미 수집한 **JS 스크립트(js_resources)** 의 본문을 받아, 정규식으로 다음을 **정적 추출**한다:

  - API 엔드포인트 경로 (/rest, /api, /graphql …)
  - id 템플릿 경로 (`/rest/basket/${id}`, `/api/Users/:id`) → IDOR 후보(path_id)
  - 경로별 쿼리 파라미터 이름 (`/x?key=`, 관찰된 쿼리스트링)
  - SPA 라우트 (`path: '...'`, `#/...`) → 표면 인식(재크롤 후보)

판정이 아니라 '표면 후보' 수집이다 — 후보는 결정론 탐지기가 실제로 검사·확정한다.
오탐(문자열이 우연히 경로처럼 보임)은 탐지 단계에서 자연 소거된다. 인가된 대상 전용.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import requests

# /rest, /api, /graphql 로 시작하는 경로 문자열(따옴표/백틱 안). 쿼리/템플릿 앞에서 끊음.
_API_PATH = re.compile(r"""['"`](/(?:rest|api|graphql)[A-Za-z0-9_\-/.]*)""")
# 경로 + 쿼리스트링 → 경로와 파라미터 키를 함께.
_URL_QS = re.compile(r"""['"`](/[A-Za-z0-9_\-/.]+)\?([A-Za-z0-9_\-=&%.]+)['"`]""")
# 템플릿 id: `'/rest/basket/${x}'`(따옴표 바로 뒤 경로)
_TMPL_ID = re.compile(r"""['"`](/[A-Za-z0-9_\-/.]*?/)\$\{[^}]+\}""")
# 템플릿 id(접두사 앞에 붙는 형태): `${this.hostServer}/rest/basket/${t}` 처럼 호스트
# 변수가 앞서는 흔한 Angular/React 패턴. API 접두(/rest|/api|/graphql)로 한정해 오탐 방지.
_TMPL_ID_API = re.compile(r"""(/(?:rest|api|graphql)[A-Za-z0-9_\-/.]*?/)\$\{[^}]+\}""")
# Express/Angular 스타일 `:id` 경로
_COLON_ID = re.compile(r"""['"`](/[A-Za-z0-9_\-/.]*?)/:(?:id|[A-Za-z]+Id)\b""")
# 서브컬렉션 템플릿: id 뒤에 또 경로 세그먼트가 붙는 형태(예: `/rest/products/${id}/reviews`).
# 부모 컬렉션(/rest/products) 아래 레코드 컬렉션(.../reviews)을 통째로 보존한다 —
# 이게 있어야 '객체참조 쓰기 IDOR(Forged Review 류)'의 레코드 컬렉션을 자율로 짚는다.
# ${} 형(프런트 번들)과 :id 형(둘 다) 모두 지원.
_TMPL_SUBCOLL = re.compile(r"""(/(?:rest|api|graphql)[A-Za-z0-9_\-/.]*?)/\$\{[^}]+\}(/[A-Za-z0-9_\-]+)""")
_COLON_SUBCOLL = re.compile(r"""['"`](/[A-Za-z0-9_\-/.]*?)/:(?:id|[A-Za-z]+Id)(/[A-Za-z0-9_\-]+)""")
# 변수-접두 서브컬렉션: `${host}/${id}/reviews` 처럼 리소스 base 가 리터럴이 아니라 변수에
# 담긴 꼴(Angular 서비스 `this.host=...+'/rest/products'` 미니파이 패턴). base 를 정적으로
# 이을 수 없으므로 '하위 세그먼트 이름'만 뽑아, 아래에서 리터럴 컬렉션 루트들과 교차곱한다.
_TMPL_VARBASE_SUBCOLL = re.compile(r"""\$\{[^}]+\}/\$\{[^}]+\}(/[A-Za-z0-9_\-]+)""")
# 컬렉션 루트: `/rest/<Name>` · `/api/<Name>`(세그먼트 2개, 하위 없음) — 교차곱의 base 후보
_COLLECTION_ROOT = re.compile(r"^/(?:rest|api|graphql)/[A-Za-z0-9_]+$")
# SPA 라우트 정의(Angular routes 배열): path: '...'
_SPA_ROUTE = re.compile(r"""\bpath\s*:\s*['"]([^'"]+)['"]""")

_MAX_FILES = 20
_MAX_BYTES = 2_000_000


def _is_internal_path(p: str) -> bool:
    """내부 경로인가 — 단일 '/'로 시작(앱 내부). '//host/...'(프로토콜-상대 외부 URL)는
    경로처럼 보여도 다른 호스트라 제외한다(외부 썸네일 CDN 등 오염 방지)."""
    return p.startswith("/") and not p.startswith("//")


@dataclass
class JSHarvest:
    """JS 정적 분석으로 발견한 표면 후보(순수 데이터 — 입력지점 변환은 호출측)."""

    endpoints: set[str] = field(default_factory=set)          # API 경로
    id_paths: set[str] = field(default_factory=set)           # {id} 템플릿 경로
    params: dict[str, set[str]] = field(default_factory=dict)  # 경로 → 쿼리 파라미터 이름
    routes: set[str] = field(default_factory=set)             # SPA 라우트

    def add_param(self, path: str, name: str) -> None:
        self.params.setdefault(path, set()).add(name)


def harvest_js(texts: list[str]) -> JSHarvest:
    """JS 본문들에서 엔드포인트/파라미터/id경로/라우트를 정적 추출."""
    h = JSHarvest()
    var_sub_names: set[str] = set()   # 변수-접두 서브컬렉션의 하위 세그먼트(예: '/reviews')
    for text in texts:
        if not text:
            continue
        for m in _TMPL_VARBASE_SUBCOLL.finditer(text):
            var_sub_names.add(m.group(1))
        for m in _API_PATH.finditer(text):
            p = m.group(1).rstrip("/") or "/"
            if _is_internal_path(p):
                h.endpoints.add(p)
        for m in _URL_QS.finditer(text):
            path = m.group(1).rstrip("/") or "/"
            if not _is_internal_path(path):
                continue
            h.endpoints.add(path)
            for kv in m.group(2).split("&"):
                key = kv.split("=", 1)[0].strip()
                if key and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_\-]*", key):
                    h.add_param(path, key)
        for m in _TMPL_ID.finditer(text):
            base = m.group(1).rstrip("/")
            if base and _is_internal_path(base):
                h.id_paths.add(base + "/{id}")
        for m in _TMPL_ID_API.finditer(text):
            base = m.group(1).rstrip("/")
            if base and _is_internal_path(base):
                h.id_paths.add(base + "/{id}")
        for m in _COLON_ID.finditer(text):
            base = m.group(1).rstrip("/")
            if base and _is_internal_path(base):
                h.id_paths.add(base + "/{id}")
        # 서브컬렉션(.../{id}/name): 부모 base + {id} + 하위 세그먼트를 통째로 보존
        for rx in (_TMPL_SUBCOLL, _COLON_SUBCOLL):
            for m in rx.finditer(text):
                base = m.group(1).rstrip("/")
                suffix = m.group(2)
                if base and _is_internal_path(base):
                    h.id_paths.add(base + "/{id}" + suffix)
        for m in _SPA_ROUTE.finditer(text):
            r = m.group(1).strip()
            if r and not r.startswith("http"):
                h.routes.add(r if r.startswith("/") else "/" + r)

    # 변수-접두 서브컬렉션 교차곱: base 가 변수라 정적으로 못 이으므로, 리터럴 컬렉션 루트
    # (`/rest/products` 등) × 서브컬렉션 이름(`/reviews`)을 모두 후보로 만든다. 존재하지 않는
    # 조합은 결정론 탐지기가 프로빙에서 거르므로(과대제안 안전), 실제 짝만 살아남는다.
    # (예: Angular `this.host=...+'/rest/products'` → `${this.host}/${id}/reviews`)
    if var_sub_names:
        roots = sorted(ep for ep in h.endpoints if _COLLECTION_ROOT.match(ep))
        count = 0
        for root in roots:
            for name in sorted(var_sub_names):
                h.id_paths.add(root + "/{id}" + name)
                count += 1
                if count >= 40:        # 교차곱 상한(부하·노이즈 보호)
                    break
            if count >= 40:
                break
    return h


def fetch_js(urls: list[str], cookies: dict | None = None,
             scope_host: str | None = None, timeout: float = 8.0,
             max_files: int = _MAX_FILES, max_bytes: int = _MAX_BYTES) -> list[str]:
    """동일 호스트 JS 스크립트 본문을 제한적으로 내려받는다(비파괴 GET, 읽기 전용).

    scope_host 밖, 과도한 개수/크기는 건너뛴다(부하·범위 보호).
    """
    out: list[str] = []
    seen = 0
    for url in urls:
        if seen >= max_files:
            break
        if scope_host and (urlsplit(url).hostname or "").lower() != scope_host:
            continue
        try:
            r = requests.get(url, cookies=cookies or {}, timeout=timeout,
                             stream=True)
            body = r.raw.read(max_bytes, decode_content=True)
            out.append(body.decode("utf-8", "ignore"))
            seen += 1
        except Exception:  # noqa: BLE001 - JS 하나 못 받아도 정찰을 막지 않음
            continue
    return out
