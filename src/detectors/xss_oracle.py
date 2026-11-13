"""XSS 실행 오라클 — '이 렌더된 페이지에서 내 페이로드가 실제로 실행/파싱됐나'를
브라우저(DOM/window)로 결정론 판정하는 재사용 primitive.

반사형(단일 요청)·저장형(주입지점 ≠ 실행지점)·헤더 벡터가 모두 이 오라클을 공유한다.
차이는 '어디에 주입하고 어느 페이지(들)를 관찰하느냐'일 뿐, **성공 판정 로직은 동일**하다.
이전에는 xss.py 와 stored_xss.py 가 같은 확정 코드를 각자 복붙하고 있었다(오라클 2벌) —
여기로 단일화해 중복을 없애고, 저장형은 '여러 조회 뷰'를 순회 관찰할 수 있게 한다.

핵심 불변식: 성공 여부는 LLM 이 아니라 여기의 DOM/window 관찰이 정한다(환각·오탐 차단).
alert() 대신 window 전역 마커를 쓰는 이유: 다이얼로그가 자동화를 멈추기 때문.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass
class XssProbe:
    """1회 주입에 쓰는 고유 프로브. 주입→(이동)→관찰 전 구간에서 동일 객체를 들고 다닌다."""

    marker: str      # 응답에 원문 반영됐는지 확인할 고유 문자열
    tag: str         # DOM 요소로 파싱됐는지 확인할 고유 태그명
    exec_prop: str   # 스크립트 실행 시 설정될 window 속성명
    payload: str     # 실제 주입 문자열


@dataclass
class OracleResult:
    """관찰 사실만 담는다(신호 이름은 호출한 탐지기가 reflected-/stored- 로 붙인다)."""

    executed: bool        # 주입 스크립트가 실제로 실행됨(window 마커 HIT) → 강력
    parsed_count: int     # 주입 태그가 DOM 요소로 파싱된 개수(실행 전이지만 주입 성립)
    reflected_raw: bool   # 마커 문자열이 응답에 원문으로 보임(이스케이프 판단 보조)
    excerpt: str          # 근거 발췌(마커 주변)

    @property
    def parsed(self) -> bool:
        return self.parsed_count > 0

    @property
    def hit(self) -> bool:
        """취약 신호(실행 또는 파싱)가 하나라도 있나."""
        return self.executed or self.parsed


def make_probe() -> XssProbe:
    """고유 마커·태그·실행프로브가 담긴 프로브 1개 생성."""
    marker = "xss" + uuid.uuid4().hex[:8]
    tag = "xp" + marker            # 예: xpxss1a2b3c4d
    exec_prop = "__" + marker      # 예: __xss1a2b3c4d
    # 다양한 컨텍스트를 깨고 나오기 위한 접두( "'> ) + 고유 태그 + 실행 프로브(img onerror)
    payload = (
        f"\"'><{tag}></{tag}>"
        f"<img src=x onerror=\"window.{exec_prop}='HIT'\">"
    )
    return XssProbe(marker=marker, tag=tag, exec_prop=exec_prop, payload=payload)


def observe(driver, probe: XssProbe, span: int = 80) -> OracleResult:
    """지금 로드돼 있는 페이지에서 probe 의 파싱/실행 여부를 판정(이동은 하지 않음)."""
    try:
        parsed = driver.execute_script(
            f"return document.getElementsByTagName('{probe.tag}').length;") or 0
        executed = driver.execute_script(f"return window.{probe.exec_prop} || null;")
    except Exception:  # noqa: BLE001 - 브라우저 측 실패는 '신호 없음'으로 처리
        parsed, executed = 0, None

    src = ""
    try:
        src = driver.page_source or ""
    except Exception:  # noqa: BLE001
        pass

    return OracleResult(
        executed=(executed == "HIT"),
        parsed_count=int(parsed or 0),
        reflected_raw=(probe.marker in src),
        excerpt=_excerpt(src, probe.marker, span),
    )


def _is_spa_route(url: str) -> bool:
    """URL 이 Angular/React 류 해시 라우트(#/...)인가 — 순수 구조 판정(앱 무관, 과적합 아님)."""
    return urlsplit(url).fragment.startswith("/")


def drive_and_observe(driver, url: str, probe: XssProbe, settle: float = 0.6,
                      spa_settle: float = 2.0, spa_polls: int = 4) -> "OracleResult":
    """조회 뷰 하나를 열어 관찰 — SPA 해시라우트면 라우터 구동+비동기 렌더 폴링, 아니면 단발.

    반사형·저장형이 공유하는 '뷰 관찰' primitive. 저장형이 그동안 단발 driver.get 만 써서
    **SPA 가 라우트로 비동기 렌더하는 저장 콘텐츠를 못 봤다**(정적 page_source 는 쉘만 보임).
    해시라우트 구동은 구조(‘#/’)로만 트리거하므로 특정 앱에 과적합되지 않는다.
    """
    if _is_spa_route(url):
        return _drive_spa_route(driver, url, probe, settle, spa_settle, spa_polls)
    try:
        driver.get(url)
    except Exception:  # noqa: BLE001 - 못 여는 뷰는 '신호 없음'
        return OracleResult(executed=False, parsed_count=0, reflected_raw=False, excerpt="")
    if settle:
        time.sleep(settle)
    return observe(driver, probe)


def _drive_spa_route(driver, url: str, probe: XssProbe, settle: float,
                     spa_settle: float, spa_polls: int) -> "OracleResult":
    """SPA 해시 라우트 뷰를 구동하고 비동기 렌더를 폴링하며 관찰(반사형 _drive_spa 와 동일 로직).

    1) 앱 문서(해시 제거 URL) 로드 → 라우터/번들 초기화. 2) location.href 로 해시 라우트 설정
    (hashchange 가 라우팅 트리거). 3) 총 spa_settle 초를 나눠 폴링: 실행 즉시 확정, 없으면 파싱 보관.
    """
    base_doc = url.split("#", 1)[0]
    try:
        driver.get(base_doc)
    except Exception:  # noqa: BLE001
        pass
    if settle:
        time.sleep(settle)
    try:
        driver.execute_script("window.location.href = arguments[0];", url)
    except Exception:  # noqa: BLE001 - JS 불가 시 일반 내비게이트로 폴백
        try:
            driver.get(url)
        except Exception:  # noqa: BLE001
            pass
    step = max(0.2, spa_settle / max(1, spa_polls))
    best = None
    for _ in range(spa_polls):
        time.sleep(step)
        r = observe(driver, probe)
        if r.executed:
            return r
        if r.hit and best is None:
            best = r
    return best or observe(driver, probe)


def observe_urls(driver, probe: XssProbe, urls, settle: float = 0.6,
                 spa_settle: float = 2.0, spa_polls: int = 4):
    """여러 조회 뷰를 차례로 열어 관찰하고, 최선의 결과와 그 URL 을 돌려준다.

    저장형 XSS: 주입지점과 다른 여러 화면 중 어디서 실행되는지 모를 때 쓴다.
    각 뷰는 drive_and_observe 로 열어 **SPA 해시라우트면 라우터 구동+폴링**(정적 뷰는 단발).
    실행(executed) 이 보이면 즉시 그 URL 로 확정, 없으면 파싱(parsed) 최초 발견을
    보관했다가 반환. 아무 데서도 안 뜨면 (None, 마지막 관찰) 반환.
    반환: (hit_url | None, OracleResult)
    """
    best = None       # 최초 parsed 결과 보관
    last = None
    for url in urls:
        res = drive_and_observe(driver, url, probe, settle, spa_settle, spa_polls)
        last = (url, res)
        if res.executed:
            return url, res            # 실행 확인 → 최우선 확정
        if res.parsed and best is None:
            best = (url, res)
    if best is not None:
        return best
    if last is not None:
        return None, last[1]
    return None, OracleResult(executed=False, parsed_count=0, reflected_raw=False, excerpt="")


def _excerpt(src: str, marker: str, span: int = 80) -> str:
    idx = src.find(marker)
    if idx < 0:
        return ""
    start = max(0, idx - span)
    end = min(len(src), idx + len(marker) + span)
    return src[start:end].replace("\n", " ")
