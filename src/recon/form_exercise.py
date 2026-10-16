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

하이브리드: LLMFormAdvisor(advisor)를 주입하면 LLM 이 "제출 여부·값·버튼"을
**제안**한다. 그러나 위 2번(파괴적 액션 차단)은 LLM 판단과 무관하게 적용되는
**최종 거부권**이다 — LLM 이 제출하라 해도 파괴적 버튼이면 실행되지 않는다.
advisor 가 없거나 조언 실패 시 결정론 규칙(1번)으로 동작한다.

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

# 제출 버튼으로 선호하는(안전한) 라벨 키워드
_SUBMIT_HINTS = ("login", "log in", "sign in", "signin", "search", "submit",
                 "go", "apply", "filter", "로그인", "검색", "적용")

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
    intent: str                 # login | search | other | skipped-* 사유
    submitted: bool
    filled_fields: list[str] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "page": self.page, "intent": self.intent, "submitted": self.submitted,
            "filled_fields": self.filled_fields, "reason": self.reason,
        }


@dataclass
class _Decision:
    """제출 결정(결정론 규칙 또는 LLM 조언+거부권의 결과)."""

    intent: str
    submit_el: Any = None            # 클릭할 버튼 요소 (None 이면 Enter 제출)
    submit_label: str = "Enter"
    values: dict[str, str] = field(default_factory=dict)  # 라벨→값 오버라이드(LLM)
    skip: bool = False
    reason: str = ""
    source: str = "규칙"             # 규칙 | LLM


def _probe_for(field_type: str) -> str:
    return _PROBE_VALUES.get((field_type or "text").lower(), "probe")


def _has_destructive(text: str) -> bool:
    low = (text or "").lower()
    return any(kw in low for kw in _DESTRUCTIVE)


class FormExerciser:
    def __init__(self, advisor: Any = None, verbose: bool = False) -> None:
        # advisor: LLMFormAdvisor 또는 None(결정론 규칙만)
        self.advisor = advisor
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
        buttons = self._candidate_buttons(driver)

        # 결정: LLM 조언(있으면) → 결정론 거부권 적용 / 없으면 결정론 규칙
        advice = None
        if self.advisor is not None:
            try:
                advice = self.advisor.advise(
                    page_url, [(t, l) for _, t, l in fields], [lbl for _, lbl in buttons]
                )
            except Exception:  # noqa: BLE001
                advice = None
        decision = (self._decide_with_advice(advice, buttons) if advice is not None
                    else self._decide_deterministic(fields, buttons))

        if decision.skip:
            return [ExerciseAction(page_url, decision.intent, False, reason=decision.reason)]

        # 테스트값 입력 (LLM 제안값 우선, 없으면 type 기본 프로브값)
        filled: list[str] = []
        for el, ftype, label in fields:
            val = decision.values.get(label) or _probe_for(ftype)
            try:
                el.clear()
                el.send_keys(val[:100])  # 과도한 길이 방지
                filled.append(label or ftype)
            except Exception:  # noqa: BLE001 - 개별 필드 실패는 건너뜀
                continue

        # 제출 (버튼 클릭 우선, 오버레이 등으로 막히면 Enter 로 폴백)
        try:
            if decision.submit_el is not None:
                try:
                    decision.submit_el.click()
                except Exception:  # noqa: BLE001 - 배너/오버레이가 클릭을 가로막는 경우
                    fields[-1][0].send_keys(Keys.RETURN)
            else:
                fields[-1][0].send_keys(Keys.RETURN)
        except Exception as exc:  # noqa: BLE001
            return [ExerciseAction(page_url, decision.intent, False, filled, f"제출 실패: {exc}")]

        self._log(f"      [능동/{decision.source}] {decision.intent} 폼 제출 "
                  f"(필드 {len(filled)}개) @ {page_url}")
        return [ExerciseAction(page_url, decision.intent, True, filled,
                               f"[{decision.source}] 제출: {decision.submit_label}")]

    # --- 결정: 결정론 규칙 -------------------------------------------------

    def _decide_deterministic(self, fields, buttons) -> _Decision:
        """로그인/검색으로 양성 식별된 폼만 제출."""
        intent = self._classify(fields)
        if intent is None:
            return _Decision("skipped-non-auth-search", skip=True,
                             reason="로그인/검색으로 식별되지 않음 → 제출 안 함")
        el, label = self._pick_safe_submit(buttons)
        if el is None and any(_has_destructive(l) for _, l in buttons):
            return _Decision(f"skipped-{intent}", skip=True,
                             reason="안전한 제출 수단 없음(파괴적 버튼만 존재)")
        return _Decision(intent, el, label or "Enter", source="규칙")

    # --- 결정: LLM 조언 + 결정론 거부권 ------------------------------------

    def _decide_with_advice(self, advice, buttons) -> _Decision:
        """LLM 제안을 수용하되, 파괴적 액션은 결정론 게이트가 무조건 거부."""
        if not advice.submit:
            return _Decision(advice.intent, skip=True, source="LLM",
                             reason=f"LLM 판단: 제출 안 함 ({advice.reason})")
        # LLM 이 지목한 버튼이 파괴적이면 거부
        if advice.button and _has_destructive(advice.button):
            return _Decision(advice.intent, skip=True, source="LLM",
                             reason=f"거부: LLM 제안 버튼 '{advice.button}' 파괴적")
        # 지목한 버튼을 안전한 후보 중에서 매칭
        chosen_el, chosen_label = None, ""
        if advice.button:
            for el, label in buttons:
                if advice.button.lower() in label.lower() and not _has_destructive(label):
                    chosen_el, chosen_label = el, label
                    break
        if chosen_el is None:
            chosen_el, chosen_label = self._pick_safe_submit(buttons)
        # 안전 버튼이 없으면: 파괴적 버튼이 하나라도 있으면 Enter 제출도 거부
        if chosen_el is None and any(_has_destructive(l) for _, l in buttons):
            return _Decision(advice.intent, skip=True, source="LLM",
                             reason="거부: 안전한 제출 버튼 없음(파괴적 버튼 존재)")
        return _Decision(advice.intent, chosen_el, chosen_label or "Enter",
                         values=advice.values, source="LLM")

    # --- DOM 수집/분류 -----------------------------------------------------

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

    def _candidate_buttons(self, driver) -> list[tuple[Any, str]]:
        """(요소, 라벨) — 보이고 활성화된 제출/버튼 후보들."""
        out: list[tuple[Any, str]] = []
        sel = ("button[type=submit], input[type=submit], button, "
               "[role=button], input[type=button]")
        for el in driver.find_elements(By.CSS_SELECTOR, sel):
            try:
                if not el.is_displayed() or not el.is_enabled():
                    continue
                label = (el.text or el.get_attribute("value")
                         or el.get_attribute("aria-label") or "").strip()
                out.append((el, label))
            except Exception:  # noqa: BLE001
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

    def _pick_safe_submit(self, buttons) -> tuple[Any, str]:
        """파괴적이지 않은 제출 버튼을 고른다. 로그인/검색/제출 성격 우선."""
        fallback = (None, "")
        for el, label in buttons:
            if _has_destructive(label):
                continue  # 파괴적 버튼은 건드리지 않음
            if any(k in label.lower() for k in _SUBMIT_HINTS):
                return el, label
            if fallback[0] is None and label:
                fallback = (el, label)
        return fallback
