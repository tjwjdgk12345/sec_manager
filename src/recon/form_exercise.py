"""FormExerciser — 능동 크롤: 폼을 안전하게 제출해 숨은 쓰기 API(POST/JSON)를 드러낸다.

정찰(크롤)은 기본적으로 **수동적**이라, 사용자가 제출해야만 발생하는 요청
(로그인 POST /rest/user/login 등)은 관찰되지 않는다. FormExerciser 는 현재
로드된 페이지의 폼을 **테스트값으로 채워 제출**해 그 XHR 를 유발하고,
NetworkCollector(CDP)가 본문을 관찰해 json_body 입력 지점으로 수집하게 한다.

안전 원칙(결정론적 게이트 — LLM 판단보다 우선하는 하드 규칙):
  1. **양성 식별된 폼만** 제출한다 — 로그인(비밀번호/이메일 필드) 또는 검색.
     (댓글/주문/삭제/결제 등 그 외 폼은 건드리지 않는다.)
  2. 제출 버튼/주변 텍스트에 **파괴적 키워드**가 있으면 무조건 중단.
  3. **테스트값만** 입력한다(실제 자격증명·개인정보 아님).
  4. 페이지당 **한 번만** 상호작용(제출 후 페이지가 바뀔 수 있으므로).

이 모듈은 결정론적이다. (LLM 조언 층은 실험 브랜치에서 이 위에 얹는다.)
**인가된 테스트 대상에만** 사용한다.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys

# 제출 시 부작용이 우려되는 액션 — 이 키워드가 보이면 폼을 제출하지 않는다.
_DESTRUCTIVE = [
    "delete", "remove", "pay", "checkout", "order", "purchase", "buy",
    "transfer", "withdraw", "deposit", "confirm", "cancel", "unsubscribe",
    "logout", "log out", "sign out", "reset", "wipe", "destroy", "send",
    "삭제", "제거", "결제", "주문", "구매", "송금", "출금", "입금",
    "취소", "탈퇴", "확정", "전송", "보내기",
]

# 안전한 테스트값 (입력 type 별)
_PROBE_VALUES = {
    "email": "probe@example.com",
    "password": "Probe123!",
    "tel": "01000000000",
    "number": "1",
    "url": "https://example.com",
    "date": "2020-01-01",
    "search": "probe",
    "text": "probe",
}
_FILLABLE_TYPES = {"", "text", "email", "password", "search", "tel", "url", "number", "date"}


@dataclass
class ExerciseAction:
    """한 페이지에서 수행(또는 건너뜀)한 폼 상호작용 기록 (증거/디버그용)."""

    page: str
    intent: str                 # login | search | (skipped 사유)
    submitted: bool
    filled_fields: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "page": self.page, "intent": self.intent, "submitted": self.submitted,
            "filled_fields": self.filled_fields, "reason": self.reason,
        }


def _probe_for(field_type: str) -> str:
    return _PROBE_VALUES.get((field_type or "text").lower(), "probe")


def _has_destructive(text: str) -> bool:
    low = (text or "").lower()
    return any(kw in low for kw in _DESTRUCTIVE)


class FormExerciser:
    def __init__(self, verbose: bool = False) -> None:
        self.verbose = verbose

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    # --- 공개 API ----------------------------------------------------------

    def exercise_current_page(self, driver, page_url: str) -> list[ExerciseAction]:
        """현재 로드된 페이지에서 안전한 폼 하나를 식별·제출한다. 수행 기록 반환."""
        try:
            fields = self._fillable_fields(driver)
        except Exception as exc:  # noqa: BLE001 - DOM 접근 실패는 건너뜀
            return [ExerciseAction(page_url, "skipped", False, reason=f"DOM 접근 실패: {exc}")]

        if not fields:
            return []

        intent = self._classify(fields)
        if intent is None:
            return [ExerciseAction(page_url, "skipped-non-auth-search", False,
                                   reason="로그인/검색으로 식별되지 않음 → 제출 안 함")]

        # 안전한 제출 컨트롤 탐색 (파괴적 키워드면 제외)
        submit_el, submit_label = self._find_safe_submit(driver, fields)
        if submit_el is None and not self._enter_submittable(intent, fields):
            return [ExerciseAction(page_url, f"skipped-{intent}", False,
                                   reason="안전한 제출 수단 없음(파괴적 버튼만 존재)")]

        # 테스트값 입력
        filled: list[str] = []
        for el, ftype, label in fields:
            try:
                el.clear()
                el.send_keys(_probe_for(ftype))
                filled.append(label or ftype)
            except Exception:  # noqa: BLE001 - 개별 필드 실패는 건너뜀
                continue

        # 제출 (버튼 클릭 우선, 오버레이 등으로 막히면 Enter 로 폴백)
        try:
            if submit_el is not None:
                try:
                    submit_el.click()
                except Exception:  # noqa: BLE001 - 배너/오버레이가 클릭을 가로막는 경우
                    fields[-1][0].send_keys(Keys.RETURN)
            else:
                fields[-1][0].send_keys(Keys.RETURN)
        except Exception as exc:  # noqa: BLE001
            return [ExerciseAction(page_url, intent, False, filled, f"제출 실패: {exc}")]

        self._log(f"      [능동] {intent} 폼 제출 (필드 {len(filled)}개) @ {page_url}")
        return [ExerciseAction(page_url, intent, True, filled,
                               f"제출: {submit_label or 'Enter'}")]

    # --- 내부: 필드 수집/분류 ---------------------------------------------

    def _fillable_fields(self, driver) -> list[tuple[Any, str, str]]:
        """(요소, type, 라벨) — 보이고 활성화된 채울 수 있는 입력들."""
        out: list[tuple[Any, str, str]] = []
        for el in driver.find_elements(By.CSS_SELECTOR, "input, textarea"):
            try:
                if not el.is_displayed() or not el.is_enabled():
                    continue
                tag = el.tag_name.lower()
                ftype = "text" if tag == "textarea" else (el.get_attribute("type") or "text").lower()
                if tag == "input" and ftype not in _FILLABLE_TYPES:
                    continue  # submit/button/checkbox/radio/file/hidden 제외
                label = (el.get_attribute("name") or el.get_attribute("id")
                         or el.get_attribute("placeholder") or "")
                out.append((el, ftype, label))
            except Exception:  # noqa: BLE001 - stale 등
                continue
        return out

    def _classify(self, fields: list[tuple[Any, str, str]]) -> str | None:
        """폼 의도를 로그인/검색으로만 양성 식별. 그 외는 None(제출 안 함)."""
        types = {ftype for _, ftype, _ in fields}
        labels = " ".join(label.lower() for _, _, label in fields)
        if "password" in types or "email" in types:
            return "login"
        if "search" in types:
            return "search"
        if any(k in labels for k in ("search", "query", "q", "검색")):
            return "search"
        return None

    # --- 내부: 제출 수단 ---------------------------------------------------

    def _find_safe_submit(self, driver, fields):
        """제출 버튼을 찾되, 파괴적 라벨이면 제외. (요소, 라벨) 또는 (None, '')."""
        candidates = driver.find_elements(
            By.CSS_SELECTOR,
            "button[type=submit], input[type=submit], button, "
            "[role=button], input[type=button]",
        )
        safe = None
        for el in candidates:
            try:
                if not el.is_displayed() or not el.is_enabled():
                    continue
                label = (el.text or el.get_attribute("value")
                         or el.get_attribute("aria-label") or "").strip()
                if _has_destructive(label):
                    continue  # 파괴적 버튼은 건드리지 않음
                # 로그인/검색/제출 성격의 버튼을 우선
                low = label.lower()
                if any(k in low for k in ("login", "log in", "sign in", "signin",
                                          "search", "submit", "go", "로그인", "검색")):
                    return el, label
                if safe is None and label:
                    safe = (el, label)
            except Exception:  # noqa: BLE001
                continue
        return safe if safe is not None else (None, "")

    def _enter_submittable(self, intent: str, fields) -> bool:
        """버튼이 없을 때 Enter 제출을 허용할지 — 로그인/검색만 허용."""
        return intent in ("login", "search") and bool(fields)
