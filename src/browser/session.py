"""Selenium 기반 브라우저 세션.

1주차 목표인 "접속 / 로그인 / 쿠키 유지"를 담당한다.
Selenium 4의 내장 Selenium Manager가 ChromeDriver를 자동 관리하므로
드라이버를 수동으로 내려받을 필요가 없다.

쿠키를 파일로 저장/복원해 로그인 세션을 재사용할 수 있게 한다.
이후 PageExplorer / NetworkCollector가 이 세션 위에서 동작한다.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from selenium import webdriver
from selenium.webdriver.chrome.options import Options
from selenium.webdriver.common.by import By
from selenium.webdriver.support import expected_conditions as EC
from selenium.webdriver.support.ui import WebDriverWait


class BrowserSession:
    def __init__(
        self,
        headless: bool = True,
        window_size: tuple[int, int] = (1280, 900),
        page_load_timeout: int = 30,
        enable_cdp_logging: bool = True,
    ) -> None:
        options = Options()
        if headless:
            options.add_argument("--headless=new")
            # 일부 Chrome/driver 조합에서 --headless=new 가 순간적으로 창을 띄우는 버그가 있다.
            # 창이 생기더라도 화면 밖(off-screen)에 두고 GPU 를 끄면 사용자에게 보이지 않는다
            # (크롤/렌더 동작은 불변 — 순전히 '창이 안 뜨게' 하는 방어막).
            options.add_argument("--window-position=-32000,-32000")
            options.add_argument("--disable-gpu")
        options.add_argument(f"--window-size={window_size[0]},{window_size[1]}")
        options.add_argument("--no-sandbox")
        options.add_argument("--disable-dev-shm-usage")
        # Chrome 159(2026-12 자동업데이트)부터 --headless=new 에서도 로그인 폼 상호작용 시
        # 네이티브 Windows 패스키(WebAuthn/WinHello) 피커가 데스크톱에 뜬다. 이 OS 모달은
        # 브라우저 밖이라 unhandledPromptBehavior 로 못 막고, ① 사용자를 방해하며 ② 페이지 JS 를
        # 블로킹해 오라클 관측을 막는다(alert 문제와 동형). 네이티브 WinHello 경로를 끈다
        # (버전에 따라 무시될 수 있어 아래 가상 인증기로 이중 방어).
        options.add_argument("--disable-features=WebAuthenticationUseNativeWinApi")
        # 예기치 않은 JS 다이얼로그(alert/confirm/prompt)는 자동 해제 — 타깃 페이지에 기존
        # alert 기반 XSS 가 저장돼 있으면 다이얼로그가 자동화를 통째로 막아(UnexpectedAlert)
        # 이후 오라클 관측이 전부 실패한다. 우리 프로브는 window 마커(다이얼로그 안 씀)라
        # dismiss 가 탐지에 무해하고, 남의 alert XSS 가 깔린 페이지에서도 견고해진다(범용).
        options.set_capability("unhandledPromptBehavior", "dismiss")

        if enable_cdp_logging:
            # CDP performance 로그(네트워크 요청 메타데이터) 수집용.
            # NetworkCollector(2-3주차)에서 driver.get_log("performance") 로 읽는다.
            options.set_capability(
                "goog:loggingPrefs", {"performance": "ALL", "browser": "ALL"}
            )

        self.driver = webdriver.Chrome(options=options)
        # 빈 가상 인증기를 붙이면 Chrome 이 WebAuthn 요청(조건부 UI 포함)을 소프트웨어 인증기로
        # 라우팅해 네이티브 OS 패스키 다이얼로그를 띄우지 않는다. 등록된 자격증명이 없어 get() 은
        # UI 없이 실패하고, 이는 취약점 스캐닝에 무해하다. best-effort — 실패해도 스캔을 막지 않는다.
        try:
            from selenium.webdriver.common.virtual_authenticator import (
                VirtualAuthenticatorOptions,
            )

            self.driver.add_virtual_authenticator(VirtualAuthenticatorOptions())
        except Exception:
            pass
        self.driver.set_page_load_timeout(page_load_timeout)

    # --- 기본 탐색 ---------------------------------------------------------

    def get(self, url: str) -> None:
        self.driver.get(url)

    def current_url(self) -> str:
        return self.driver.current_url

    def wait_for(self, css_selector: str, timeout: int = 15):
        return WebDriverWait(self.driver, timeout).until(
            EC.presence_of_element_located((By.CSS_SELECTOR, css_selector))
        )

    # --- 로그인 (폼 기반 범용 헬퍼) ---------------------------------------

    def login_form(
        self,
        url: str,
        username: str,
        password: str,
        user_selector: str,
        pass_selector: str,
        submit_selector: str,
        settle_seconds: float = 1.5,
    ) -> None:
        """CSS 셀렉터로 지정한 폼에 자격증명을 입력하고 제출한다.

        대상별로 셀렉터만 바꾸면 재사용 가능(Juice Shop 포함).
        """
        self.driver.get(url)
        self.wait_for(user_selector).send_keys(username)
        self.driver.find_element(By.CSS_SELECTOR, pass_selector).send_keys(password)
        self.driver.find_element(By.CSS_SELECTOR, submit_selector).click()
        time.sleep(settle_seconds)  # 리다이렉트/토큰 저장 정착 대기

    # --- 쿠키 저장/복원으로 세션 유지 -------------------------------------

    def save_cookies(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(self.driver.get_cookies(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def load_cookies(self, path: str | Path, base_url: str | None = None) -> int:
        """저장한 쿠키를 현재 세션에 주입한다.

        쿠키는 같은 도메인에서만 설정되므로, base_url이 주어지면 먼저 방문한다.
        반환값은 주입에 성공한 쿠키 수.
        """
        path = Path(path)
        cookies: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8"))
        if base_url:
            self.driver.get(base_url)

        added = 0
        for cookie in cookies:
            cookie.pop("sameSite", None)  # 일부 값은 add_cookie가 거부함
            try:
                self.driver.add_cookie(cookie)
                added += 1
            except Exception:  # noqa: BLE001 - 개별 쿠키 실패는 건너뜀
                continue
        return added

    def screenshot(self, path: str | Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.driver.save_screenshot(str(path))

    # --- 정리 --------------------------------------------------------------

    def quit(self) -> None:
        try:
            self.driver.quit()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "BrowserSession":
        return self

    def __exit__(self, *exc: object) -> None:
        self.quit()
