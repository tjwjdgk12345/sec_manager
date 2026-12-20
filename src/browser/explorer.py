"""PageExplorer — 동일 호스트 내 페이지 구조 탐색기 (2-3주차).

주어진 시작 URL에서 시작해 BFS로 같은 호스트의 페이지를 돌면서
각 페이지의 링크 / 폼 / 버튼 / 입력 필드를 구조화해 수집한다.

핵심 기능:
  - 동일 호스트 스코프 제한 (서브도메인 포함 여부 선택)
  - 중복 방문 방지 (URL 정규화 후 visited 집합)
  - 탐색 깊이(max_depth) · 페이지 수(max_pages) 상한
  - 엔드포인트당 변형 수 상한(max_per_endpoint)으로 파라미터 폭발 억제
  - SPA 해시 라우팅(#/...) 대응 옵션 (Juice Shop 대비)

주의: **허용된 테스트 사이트에만** 실행한다. 요청 간 delay로 부하를 억제한다.

출력(CrawlResult)은 이후 NetworkCollector 결과와 합쳐져
탐지기(Detector)가 쓰는 "웹 환경 프로파일"의 페이지 구조 부분이 된다.
"""

from __future__ import annotations

import heapq
import re
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit, urlunsplit

from ..core.urls import query_pairs
from .session import BrowserSession

# 기능면 우선 크롤(best-first) 어휘 — 앱 하드코딩이 아니라 '범용 웹 관례 토큰'이다.
# 얕은 예산(max_pages)에서 chrome(home/about/css…)보다 '주입 가능·상태변경' 기능면을
# 먼저 방문하게 해, 지원하는 취약점 클래스를 '도달 실패'로 놓치는 것을 막는다.
_FUNC_KEYWORDS = (
    "user", "account", "profile", "admin", "login", "signin", "register", "signup",
    "search", "view", "show", "detail", "edit", "update", "delete", "remove",
    "comment", "review", "feedback", "message", "post", "blog", "note", "reply",
    "order", "invoice", "cart", "basket", "checkout", "upload", "file", "doc",
    "item", "product", "report", "info", "data", "setting", "config", "add",
)
_CHROME_KEYWORDS = (
    "home", "about", "contact", "help", "faq", "credit", "logout", "signout",
    "privacy", "terms", "license", "favicon", "robots", "sitemap",
    ".css", ".js", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".pdf",
)

# 숫자/해시 id 값(?id=5, UUID, 긴 hex) — '같은 엔드포인트의 다른 객체'(max_per_endpoint 로 캡).
_ID_VALUE_RE = re.compile(r"^(\d+|[0-9a-fA-F]{16,}|[0-9a-fA-F-]{32,})$")

# 세션 파괴 링크(로그아웃/로그오프) — 인증 크롤이 따라가면 자기 세션을 날려 이후 모든
# 인증 페이지가 로그인으로 리다이렉트된다(authed 크롤 자기보호). URL 경로/링크텍스트로 매칭.
_LOGOUT_RE = re.compile(
    r"log[\s\-_]?out|sign[\s\-_]?out|log[\s\-_]?off|sign[\s\-_]?off|deauth|destroy[\s\-_]?session",
    re.I)


def _route_like_value(v: str) -> bool:
    """값이 '라우팅성 토큰'(다른 기능면)인가 — 글자를 포함하고 숫자/해시 id 가 아니면 True.

    예: 'user-info.php'·'login' → True(기능면 분리). '5'·UUID·긴 hex → False(객체 캡 유지).
    """
    if not v or _ID_VALUE_RE.match(v):
        return False
    return bool(re.search(r"[a-zA-Z]", v))

# 페이지에서 링크/폼/버튼/입력을 한 번에 뽑아오는 브라우저측 스크립트.
# JS 렌더링이 끝난 최종 DOM을 기준으로 하므로 SPA에도 어느 정도 대응된다.
_EXTRACT_JS = r"""
const abs = (u) => { try { return new URL(u, document.baseURI).href; } catch (e) { return null; } };
const cut = (s, n) => (s || '').replace(/\s+/g, ' ').trim().slice(0, n);

const linkNodes = Array.from(document.querySelectorAll('a[href], [routerLink]'));
const links = linkNodes.map(a => {
  const raw = a.getAttribute('href') || a.getAttribute('routerLink') || '';
  return { href: abs(raw), raw: raw, text: cut(a.textContent, 80) };
}).filter(l => l.href);

// <button> 은 type 속성이 없으면 HTML 기본값이 submit 이다(tagName 'button' 으로 두면
// 하류에서 비제출 버튼으로 오인해 제출값이 본문에서 빠짐). value 는 HTML 기본값 속성만
// (사용자 입력 아님) — hidden 토큰·제출 버튼 값처럼 서버 핸들러 분기에 필요한 동반 값.
const fieldOf = (i) => {
  const tag = (i.tagName || '').toLowerCase();
  const type = tag === 'button'
    ? (i.getAttribute('type') || 'submit').toLowerCase()
    : (i.getAttribute('type') || tag).toLowerCase();
  const v = i.getAttribute('value');
  return {
    name: i.getAttribute('name'),
    type: type,
    id: i.getAttribute('id') || null,
    placeholder: i.getAttribute('placeholder') || null,
    required: i.hasAttribute('required'),
    value: v === null ? null : v.slice(0, 200)
  };
};

const forms = Array.from(document.querySelectorAll('form')).map(f => ({
  action: abs(f.getAttribute('action') || '') || abs(document.baseURI),
  method: (f.getAttribute('method') || 'get').toLowerCase(),
  id: f.getAttribute('id') || null,
  name: f.getAttribute('name') || null,
  inputs: Array.from(f.querySelectorAll('input, textarea, select, button[name]')).map(fieldOf)
}));

const buttons = Array.from(
  document.querySelectorAll('button, input[type=submit], input[type=button], [role=button]')
).map(b => cut(b.textContent || b.value, 60)).filter(Boolean);

const standalone = Array.from(document.querySelectorAll('input, textarea, select'))
  .filter(i => !i.closest('form')).map(fieldOf);

return { title: document.title || '', links, forms, buttons, inputs: standalone };
"""


@dataclass
class InputField:
    name: str | None
    type: str | None
    id: str | None = None
    placeholder: str | None = None
    required: bool = False
    value: str | None = None    # HTML value 속성(hidden 토큰·제출 버튼 값 등 동반 파라미터)


@dataclass
class FormInfo:
    action: str
    method: str
    inputs: list[InputField] = field(default_factory=list)
    id: str | None = None
    name: str | None = None


@dataclass
class LinkInfo:
    url: str
    text: str
    in_scope: bool


@dataclass
class PageProfile:
    url: str                 # 정규화된 방문 URL
    final_url: str           # 리다이렉트 후 실제 URL
    title: str
    depth: int
    param_names: list[str] = field(default_factory=list)   # 이 URL의 쿼리 파라미터 이름
    param_values: dict[str, str] = field(default_factory=dict)  # 관찰된 파라미터 값(이름→값)
    links: list[LinkInfo] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    buttons: list[str] = field(default_factory=list)
    inputs: list[InputField] = field(default_factory=list)  # 폼 밖 단독 입력
    error: str | None = None


@dataclass
class CrawlResult:
    seed: str
    scope_host: str
    pages: dict[str, PageProfile] = field(default_factory=dict)

    # --- 파생 요약 -------------------------------------------------------
    def endpoints(self) -> list[dict[str, Any]]:
        """(경로, 파라미터 이름 집합) 단위로 유일한 엔드포인트 목록."""
        seen: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
        for prof in self.pages.values():
            key = (urlsplit(prof.url).path, tuple(sorted(prof.param_names)))
            if key not in seen:
                seen[key] = {"path": key[0], "params": list(key[1])}
        return list(seen.values())

    def all_forms(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for prof in self.pages.values():
            for fm in prof.forms:
                out.append({"page": prof.url, **asdict(fm)})
        return out

    def summary(self) -> dict[str, Any]:
        return {
            "seed": self.seed,
            "scope_host": self.scope_host,
            "pages_visited": len(self.pages),
            "unique_endpoints": len(self.endpoints()),
            "forms_total": sum(len(p.forms) for p in self.pages.values()),
            "inputs_total": sum(
                len(p.inputs) + sum(len(f.inputs) for f in p.forms)
                for p in self.pages.values()
            ),
            "errors": [p.url for p in self.pages.values() if p.error],
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": self.summary(),
            "endpoints": self.endpoints(),
            "pages": {u: asdict(p) for u, p in self.pages.items()},
        }


class PageExplorer:
    def __init__(
        self,
        session: BrowserSession,
        max_depth: int = 2,
        max_pages: int = 30,
        max_per_endpoint: int = 3,
        include_subdomains: bool = False,
        keep_fragment: bool | None = False,
        delay: float = 0.5,
        settle: float = 0.8,
        verbose: bool = True,
        after_visit: Callable[["PageProfile"], None] | None = None,
        prioritize: bool = True,
        adaptive: bool = False,
        patience: int = 10,
        min_pages: int = 12,
    ) -> None:
        """
        max_per_endpoint : 같은 (경로+파라미터이름) 조합을 몇 개까지 방문할지
                           (예: /product?id=1,2,3... 무한 크롤 방지)
        include_subdomains: True면 *.example.com 도 스코프로 인정
        keep_fragment    : True면 #/route 같은 SPA 해시 라우트를 서로 다른 페이지로 취급
                           (Juice Shop 등 Angular 앱 크롤 시 사용). **None 이면 자동감지** —
                           시드 로드 후 '#/' 라우트가 보이면 ON, 아니면 OFF(일반 사이트에서
                           앵커 프래그먼트를 별개 페이지로 오인해 크롤 예산을 낭비하지 않게).
        settle           : 페이지 로드 후 JS 렌더링을 기다리는 추가 대기(초)
        """
        self.session = session
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.max_per_endpoint = max_per_endpoint
        self.include_subdomains = include_subdomains
        # keep_fragment=None → 자동감지(시드 방문 후 결정). bool 이면 명시(기존 동작).
        self._spa_auto = keep_fragment is None
        self.keep_fragment = bool(keep_fragment)
        self.is_spa = self.keep_fragment          # 자동감지 결과 노출(호출측 하베스터 게이팅용)
        self.delay = delay
        self.settle = settle
        self.verbose = verbose
        # 각 페이지 방문 직후 호출되는 훅 (예: NetworkCollector.collect()).
        # 크롤과 네트워크 수집을 한 번의 정찰로 묶을 때 사용한다.
        self.after_visit = after_visit
        # 기능면 우선(best-first) 프론티어. True 면 주입 가능·기능성 링크를 먼저 방문
        # (얕은 예산에서 핵심 기능 도달 보장). False 면 기존 FIFO BFS(문서순).
        self.prioritize = prioritize
        # 적응형 예산: max_pages 를 '고정 상한'이 아니라 '안전 상한'으로 쓰고, 새 주입면이
        # patience 회 연속 안 나오면 조기 종료(best-first 라 가치면이 먼저 소진 → 꼬리 정체=안전).
        # 얕은 앱(SPA)은 프론티어가 금방 마르고, 메뉴 많은 MPA 는 신규 주입면이 있는 한 확장.
        self.adaptive = adaptive
        self.patience = patience
        self.min_pages = min_pages

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    # --- URL 처리 ----------------------------------------------------------

    def _normalize(self, url: str) -> str:
        p = urlsplit(url)
        host = (p.hostname or "").lower()
        netloc = host + (f":{p.port}" if p.port else "")
        path = p.path or "/"
        if len(path) > 1 and path.endswith("/"):
            path = path.rstrip("/")
        fragment = p.fragment if self.keep_fragment else ""
        return urlunsplit((p.scheme.lower(), netloc, path, p.query, fragment))

    @staticmethod
    def _looks_spa(profile: Any) -> bool:
        """시드 페이지가 SPA 해시 라우팅인가 — 최종 URL(리다이렉트) 또는 링크에 '#/' 라우트가 있나.

        '#/' 가 보이면 해시 라우트를 쓰는 SPA(Angular/React 등) — keep_fragment 가 필요한
        바로 그 경우다. pushState(경로형) SPA 는 '#/' 가 없고 라우트가 실경로라 불필요.
        """
        if "#/" in (getattr(profile, "final_url", "") or ""):
            return True
        for l in getattr(profile, "links", []) or []:
            if "#/" in (getattr(l, "url", "") or ""):
                return True
        return False

    def _in_scope(self, url: str) -> bool:
        p = urlsplit(url)
        if p.scheme not in ("http", "https"):
            return False
        host = (p.hostname or "").lower()
        if host == self.scope_host:
            return True
        if self.include_subdomains and host.endswith("." + self.scope_host):
            return True
        return False

    def _endpoint_key(self, url: str):
        """엔드포인트 식별 키 — path + 파라미터 이름 + '라우팅성 값'.

        쿼리라우팅 앱(…?page=user-info.php vs …?page=home.php)은 경로·파라미터 이름이
        같아 이름만으로 키를 잡으면 **서로 다른 기능면이 한 엔드포인트로 뭉쳐** max_per_endpoint
        로 몇 개만 크롤되고 나머지(예: user-info.php)를 통째로 놓친다(Mutillidae 누수의 실체).
        → 라우팅성 값(비숫자·비해시 토큰, 예: 'user-info.php')은 키에 포함해 분리하고,
        숫자/해시 id 값(?id=5, UUID)은 '같은 엔드포인트의 다른 객체'로 보고 캡을 유지한다.
        """
        p = urlsplit(url)
        pairs = query_pairs(url)
        names = tuple(sorted(k for k, _ in pairs))
        route_vals = tuple(sorted(f"{k}={v}" for k, v in pairs if _route_like_value(v)))
        route = p.fragment if self.keep_fragment else ""
        return (p.path or "/", names, route_vals, route)

    # --- best-first 우선순위 ------------------------------------------------

    @staticmethod
    def _route_sig(url: str) -> str:
        """커버리지 분산용 시그니처 — 경로 + 첫 쿼리 '값'(쿼리라우팅 앱의 페이지 구분).

        /index.php?page=user-info.php 와 ?page=home.php 는 경로가 같아도 서로 다른
        기능면이다. 첫 쿼리 값을 시그니처에 넣어, 같은 기능을 반복 방문하는 것만
        후순위로 누르고 서로 다른 page=* 는 각각 독립 기능으로 센다.
        """
        p = urlsplit(url)
        pairs = query_pairs(url)
        first_val = pairs[0][1] if pairs else ""
        return f"{p.path}|{first_val}" if first_val else (p.path or "/")

    def _score_link(self, url: str, text: str, depth: int, sig_counts: Counter) -> int:
        """기능면 우선 점수(높을수록 먼저). 범용 어휘·주입면·분산만 쓴다(앱 무관)."""
        p = urlsplit(url)
        has_params = bool(p.query)
        low = f"{p.path} {p.query} {text}".lower()
        has_func = any(k in low for k in _FUNC_KEYWORDS)
        has_chrome = any(k in low for k in _CHROME_KEYWORDS)
        seen = sig_counts.get(self._route_sig(url), 0)
        score = 0
        score += 4 if has_params else 0      # 쿼리 파라미터=직접 주입면
        score += 3 if has_func else 0        # 기능/상태변경 어휘
        score -= 3 if has_chrome else 0      # 네비 chrome(주입면 아님)
        score -= 2 * seen                    # 같은 기능면 반복 방문 억제(분산)
        score -= depth                       # 얕은 쪽 약한 선호(breadth 유지)
        return score

    # --- 탐색 --------------------------------------------------------------

    def crawl(self, seed_url: str) -> CrawlResult:
        seed_norm = self._normalize(seed_url)
        self.scope_host = (urlsplit(seed_norm).hostname or "").lower()

        result = CrawlResult(seed=seed_norm, scope_host=self.scope_host)
        visited: set[str] = set()
        endpoint_count: Counter[tuple[str, tuple[str, ...], str]] = Counter()
        sig_counts: Counter[str] = Counter()     # 방문한 기능면 시그니처 수(분산 점수용)
        surface: set = set()                     # 발견한 주입면(엔드포인트키+폼시그) — 적응종료 novelty
        stale = 0                                # 신규 주입면 없이 연속 방문한 횟수
        # 프론티어: best-first 면 (-score, seq, url, depth) 최소힙(=최고점 먼저),
        # 아니면 FIFO. seq 는 동점 안정 정렬(+url 비교 회피).
        seq = 0
        frontier: list = []
        fifo: deque[tuple[str, int]] = deque()
        if self.prioritize:
            heapq.heappush(frontier, (0, seq, seed_norm, 0))
        else:
            fifo.append((seed_norm, 0))

        def _pop() -> tuple[str, int] | None:
            if self.prioritize:
                if not frontier:
                    return None
                _s, _q, u, d = heapq.heappop(frontier)
                return (u, d)
            return fifo.popleft() if fifo else None

        while (frontier or fifo) and len(result.pages) < self.max_pages:
            popped = _pop()
            if popped is None:
                break
            url, depth = popped
            if url in visited:
                continue
            visited.add(url)
            sig_counts[self._route_sig(url)] += 1

            profile = self._visit(url, depth)
            result.pages[url] = profile
            if self._spa_auto:          # 시드 1회로 SPA 여부 결정(이후 링크 정규화/하베스터에 반영)
                self.keep_fragment = self.is_spa = self._looks_spa(profile)
                self._spa_auto = False
                self._log("    [SPA 자동감지] "
                          + ("SPA 해시 라우팅 감지 → keep_fragment ON"
                             if self.keep_fragment else "일반 사이트 → keep_fragment OFF"))
            if self.after_visit is not None:
                try:
                    self.after_visit(profile)
                except Exception:  # noqa: BLE001 - 훅 실패가 크롤을 막지 않도록
                    pass
            self._log(
                f"[{len(result.pages):>3}] depth={depth} "
                f"forms={len(profile.forms)} links={len(profile.links)} {url}"
                + (f"  ERROR: {profile.error}" if profile.error else "")
            )

            # 적응형 조기종료: 이 방문이 '새 **주입면**'을 더했나?
            #   주입면 = 폼 시그니처 / 파라미터 있는 엔드포인트 / 폼밖 단독입력.
            #   쿼리·폼·입력이 전혀 없는 페이지(chrome/정적)는 주입면 0 → 정체로 센다
            #   (단순 '새 경로'를 novelty 로 쓰면 about/credits 같은 정적 경로가 종료를 막음).
            if self.adaptive:
                new_surface = False
                for fm in profile.forms:
                    fsig = ("form", urlsplit(fm.action).path,
                            tuple(sorted(i.name for i in fm.inputs if i.name)))
                    if fsig not in surface:
                        surface.add(fsig); new_surface = True
                if urlsplit(url).query:                      # 파라미터 있는 엔드포인트
                    ek = ("q",) + tuple(self._endpoint_key(url))
                    if ek not in surface:
                        surface.add(ek); new_surface = True
                for inp in profile.inputs:                   # 폼 밖 단독 입력
                    if inp.name:
                        isig = ("input", urlsplit(url).path, inp.name)
                        if isig not in surface:
                            surface.add(isig); new_surface = True
                stale = 0 if new_surface else stale + 1
                # best-first 라 가치면이 먼저 소진 — 최소 방문 후 patience 회 정체면 종료.
                if len(result.pages) >= self.min_pages and stale >= self.patience:
                    self._log(f"    [적응종료] 신규 주입면 {self.patience}회 정체 "
                              f"→ {len(result.pages)}페이지에서 중단(상한 {self.max_pages})")
                    break

            if profile.error or depth >= self.max_depth:
                time.sleep(self.delay)
                continue

            for link in profile.links:
                if not link.in_scope:
                    continue
                nurl = self._normalize(link.url)
                if nurl in visited:
                    continue
                # 로그아웃 링크는 절대 크롤하지 않음 — 따라가면 인증 세션이 파괴돼
                # 이후 보호 페이지가 전부 로그인으로 리다이렉트(주입면 전멸). 범용 자기보호.
                if _LOGOUT_RE.search(urlsplit(nurl).path) or _LOGOUT_RE.search(link.text or ""):
                    if self.verbose:
                        self._log(f"    [로그아웃 가드] 세션보호 위해 건너뜀: {nurl}")
                    continue
                key = self._endpoint_key(nurl)
                if endpoint_count[key] >= self.max_per_endpoint:
                    continue
                endpoint_count[key] += 1
                if self.prioritize:
                    seq += 1
                    score = self._score_link(nurl, link.text, depth + 1, sig_counts)
                    heapq.heappush(frontier, (-score, seq, nurl, depth + 1))
                else:
                    fifo.append((nurl, depth + 1))

            time.sleep(self.delay)

        return result

    def _visit(self, url: str, depth: int) -> PageProfile:
        try:
            self.session.get(url)
            if self.settle:
                time.sleep(self.settle)
            data = self.session.driver.execute_script(_EXTRACT_JS)
        except Exception as exc:  # noqa: BLE001 - 개별 페이지 실패는 기록만
            return PageProfile(
                url=url, final_url=url, title="", depth=depth, error=str(exc)[:200]
            )

        return profile_from_extract(
            url, depth, data,
            final_url=self.session.current_url(),
            in_scope=self._in_scope,
        )


# --- 작은 유틸 -------------------------------------------------------------

def profile_from_extract(
    url: str,
    depth: int,
    data: dict[str, Any],
    final_url: str | None = None,
    in_scope: Any = None,
) -> PageProfile:
    """_EXTRACT_JS 결과 dict → **완전한** PageProfile(폼/단독입력/링크 포함).

    링크 크롤 경로(_visit)와 시드/내비 방문 경로(ReconRunner._visit_urls·_nav_visit)가
    **같은 추출**을 공유하게 하는 단일 지점 — 시드/드롭다운 열거로 밟은 페이지도
    폼 주입면이 표면화된다(이게 빠지면 쿼리 파라미터만 올라가 폼기반 취약점 미탐).
    """
    scope_fn = in_scope if callable(in_scope) else (lambda _u: False)
    links = [
        LinkInfo(url=l["href"], text=l.get("text", ""), in_scope=scope_fn(l["href"]))
        for l in data.get("links", []) if l.get("href")
    ]
    forms = [
        FormInfo(
            action=_s(f.get("action")) or url,
            method=_s(f.get("method")) or "get",
            id=_s(f.get("id")),
            name=_s(f.get("name")),
            inputs=[InputField(**_field(i)) for i in f.get("inputs", [])],
        )
        for f in data.get("forms", [])
    ]
    inputs = [InputField(**_field(i)) for i in data.get("inputs", [])]
    return PageProfile(
        url=url,
        final_url=final_url or url,
        title=data.get("title", ""),
        depth=depth,
        param_names=[k for k, _ in query_pairs(url)],
        param_values={k: v for k, v in query_pairs(url)},
        links=links,
        forms=forms,
        buttons=data.get("buttons", []),
        inputs=inputs,
    )


def _s(v: Any) -> str | None:
    """JS 추출값을 안전한 문자열로 강제 — 비문자열(예: name='id' 컨트롤이 form.id 를
    clobbering 해 돌아온 WebElement)은 None 으로. 한 필드가 recon 전체(asdict/직렬화)를
    죽이는 것을 막는 범용 방어. 앱 비특정."""
    return v if isinstance(v, str) else None


def _field(raw: dict[str, Any]) -> dict[str, Any]:
    """JS에서 온 필드 dict를 InputField 인자로 정리."""
    return {
        "name": _s(raw.get("name")),
        "type": _s(raw.get("type")),
        "id": _s(raw.get("id")),
        "placeholder": _s(raw.get("placeholder")),
        "required": bool(raw.get("required")),
        "value": _s(raw.get("value")),
    }
