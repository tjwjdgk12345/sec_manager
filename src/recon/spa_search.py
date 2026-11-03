"""SPA 검색 라우트 하베스터 — '검색을 해야 생기는' 해시 라우트를 자율로 발견한다.

Angular 류 SPA 의 DOM XSS 는 보통 검색 라우트(`#/search?q=...`)에서 터지는데, 이
라우트는 정적 링크가 아니라 **검색창에 입력하고 Enter** 를 쳐야 URL 로 나타난다.
passive 크롤(앵커/routerLink 추적)만으로는 영영 안 보여, 자율 스캔의 사각지대였다.

여기서는 현재 로드된 페이지의 '검색류 입력'을 범용 휴리스틱으로 찾아(앱 특화 셀렉터
없음) 고유 **양성 마커** 한 번만 제출하고, 그 결과 URL 이 마커를 쿼리 값으로 담은
인스코프 해시 라우트가 되면 그 라우트를 발견으로 기록한다. 이후 recon 이 이를 query
입력 지점으로 올리면 XSS 탐지기가 `#/search?q=<payload>` 를 구동해 DOM XSS 를 확정한다.

안전: 양성 마커 1회 제출(파괴적 아님) — 능동 크롤(FormExerciser)과 같은 수준의 상호작용.
인가된 대상에만 쓴다(ReconRunner 의 active-crawl 게이트 뒤에서 호출).
"""

from __future__ import annotations

import time
import uuid
from urllib.parse import urlsplit

from ..core.urls import query_pairs

# 검색창으로 보이는 입력(범용): type=search, role=searchbox, 또는 이름/플레이스홀더/
# aria-label/id 에 'search' 가 든 입력. 특정 앱(#searchQuery 등) 하드코딩 금지.
_SEARCH_INPUT_CSS = (
    "input[type=search], [role=searchbox], "
    "input[aria-label*='search' i], input[placeholder*='search' i], "
    "input[name*='search' i], input[id*='search' i]"
)
# 검색창이 아이콘 뒤에 숨어있는 경우(토글형 UI) 펼치기 위한 버튼류(범용).
_SEARCH_TOGGLE_CSS = (
    "button[aria-label*='search' i], a[aria-label*='search' i], "
    "[title*='search' i], [role=button][aria-label*='search' i]"
)
# 상호작용을 가리는 모달(환영/안내 다이얼로그 등)의 '닫기/해제' 컨트롤(범용).
_DISMISS_CSS = (
    "mat-dialog-container button, [role=dialog] button, "
    "button[aria-label*='close' i], button[aria-label*='dismiss' i]"
)


def dismiss_overlays(driver) -> int:
    """검색 상호작용을 가로막는 모달(환영/안내 다이얼로그 등)을 범용으로 닫는다.

    - 닫기/해제(close/dismiss) 컨트롤만 클릭하고 동의·수락·쿠키 버튼은 건드리지 않는다
      (프라이버시: 동의 배너를 수락하지 않음). 검색 토글(Close search 등)도 제외.
    - 아무것도 못 닫으면 ESC 로 폴백. 반환: 클릭한 수.
    """
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    clicked = 0
    for el in driver.find_elements(By.CSS_SELECTOR, _DISMISS_CSS):
        try:
            label = ((el.get_attribute("aria-label") or "") + " "
                     + (el.text or "")).lower()
        except Exception:  # noqa: BLE001 - stale 원소
            continue
        if not any(w in label for w in ("close", "dismiss")):
            continue
        # 동의/수락/쿠키/검색토글은 제외(쿠키 수락이 aria-label 에 dismiss 를 쓰는 경우 포함)
        if any(w in label for w in ("cookie", "accept", "agree", "allow", "want", "search")):
            continue
        try:
            if el.is_displayed():
                el.click()
                clicked += 1
                time.sleep(0.3)
        except Exception:  # noqa: BLE001 - 클릭 가로채임/비표시는 건너뜀
            continue
    if clicked == 0:
        try:
            driver.find_element(By.TAG_NAME, "body").send_keys(Keys.ESCAPE)
        except Exception:  # noqa: BLE001
            pass
    return clicked


def _first_displayed(driver, css: str):
    from selenium.webdriver.common.by import By
    for el in driver.find_elements(By.CSS_SELECTOR, css):
        try:
            if el.is_displayed() and el.is_enabled():
                return el
        except Exception:  # noqa: BLE001 - stale/비표시 원소는 건너뜀
            continue
    return None


def _focused_text_input(driver):
    """현재 포커스된 원소가 보이는 텍스트 입력이면 반환(아니면 None).

    검색창이 id/name/aria/placeholder 없이 맨 <input type=text> 인 경우가 많다
    (예: Angular mat-search-bar). '검색 토글을 누르면 입력이 포커스된다'는 범용 UX 를
    신호로 삼아, 속성 기반 셀렉터로 못 찾는 검색창을 잡는다.
    """
    try:
        el = driver.switch_to.active_element
        if el is None or (el.tag_name or "").lower() != "input":
            return None
        if (el.get_attribute("type") or "text").lower() not in ("text", "search", ""):
            return None
        return el if el.is_displayed() and el.is_enabled() else None
    except Exception:  # noqa: BLE001
        return None


def _in_scope_route_with_marker(url: str, scope_host: str, marker: str) -> bool:
    """url 이 인스코프 해시 라우트(#/...)이고 marker 가 쿼리 '값'으로 들어있나."""
    p = urlsplit(url)
    if (p.hostname or "").lower() != scope_host:
        return False
    if not p.fragment.startswith("/"):
        return False
    return any(marker == v for _, v in query_pairs(url))


def harvest_search_routes(driver, scope_host: str, marker: str | None = None,
                          settle: float = 1.2) -> list[str]:
    """현재 로드된 페이지에서 검색 입력을 찾아 마커를 제출하고, 발견한 SPA 검색 라우트
    URL 목록을 돌려준다(각 URL 은 `?param=marker` 를 포함). 못 찾으면 빈 목록.

    driver      : 활성 Selenium 드라이버(이미 대상 페이지가 로드돼 있음)
    scope_host  : 스코프 호스트(결과 라우트가 같은 호스트일 때만 인정)
    marker      : 제출할 고유 양성 토큰(없으면 생성)
    """
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys

    marker = marker or ("sq" + uuid.uuid4().hex[:8])
    found: list[str] = []
    try:
        # 모달 오버레이(환영/안내)를 먼저 치워 토글 클릭이 가로채이지 않게 한다
        dismiss_overlays(driver)
        box = _first_displayed(driver, _SEARCH_INPUT_CSS)
        if box is None:
            # 토글형: 검색 아이콘/버튼을 눌러 숨은 입력을 펼친 뒤 재탐색(범용 best-effort).
            # 'Close search' 류(여는 토글 아님)는 건너뛴다.
            for tog in driver.find_elements(By.CSS_SELECTOR, _SEARCH_TOGGLE_CSS)[:4]:
                try:
                    lbl = ((tog.get_attribute("aria-label") or "") + " "
                           + (tog.text or "")).lower()
                    if "close" in lbl:
                        continue
                    if not (tog.is_displayed() and tog.is_enabled()):
                        continue
                    tog.click()
                    time.sleep(0.5)
                except Exception:  # noqa: BLE001
                    continue
                # 토글이 드러낸 입력: 속성 기반으로 먼저, 없으면 '포커스된 입력'으로
                box = _first_displayed(driver, _SEARCH_INPUT_CSS) or _focused_text_input(driver)
                if box is not None:
                    break
        if box is None:
            return found

        before = driver.current_url
        try:
            box.clear()
        except Exception:  # noqa: BLE001 - 일부 입력은 clear 거부
            pass
        box.send_keys(marker)
        box.send_keys(Keys.ENTER)
        time.sleep(settle)
        after = driver.current_url
        if after != before and _in_scope_route_with_marker(after, scope_host, marker):
            found.append(after)
    except Exception:  # noqa: BLE001 - 검색 탐침 실패가 정찰을 막지 않도록
        return found
    return found
