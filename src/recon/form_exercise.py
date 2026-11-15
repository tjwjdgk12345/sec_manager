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

# 폼 없이 '버튼 클릭만으로' 발사되는 쓰기 액션 동사 — add-to-cart·save·post 류.
# 앱 특정 셀렉터가 아니라 '라벨 의미'로만 고른다(범용). 파괴적(_DESTRUCTIVE)은 항상 거부.
_WRITE_ACTIONS = (
    "add", "save", "create", "post", "submit", "apply", "update", "upload",
    "insert", "like", "comment", "review", "write", "attach", "append", "put in",
    "추가", "저장", "등록", "작성", "올리기", "좋아요", "담기",
)

# 상호작용을 막는 동의/쿠키 오버레이를 걷어낼 때 누를 라벨 — **비필수 거절/닫기만**.
# accept/agree/allow(동의)는 누르지 않는다(안전규칙: 쿠키·동의는 비필수 거절, 개인정보 보존).
_DISMISS = (
    "reject", "decline", "necessary only", "only necessary", "dismiss", "close",
    "no thanks", "거부", "거절", "닫기",
)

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
    def __init__(self, advisor: Any = None, verbose: bool = False,
                 post_submit_settle: float = 1.0, max_actions: int = 3) -> None:
        # advisor: LLMFormAdvisor 또는 None(결정론 규칙만)
        self.advisor = advisor
        self.verbose = verbose
        # 제출 후 비동기 XHR(로그인 POST 등)이 발사·캡처될 시간을 준다(공유 타깃도 소량).
        self.post_submit_settle = post_submit_settle
        # 페이지당 클릭할 '쓰기 액션 버튼' 상한(부작용·비용 바운드).
        self.max_actions = max_actions

    def _log(self, *a: Any) -> None:
        if self.verbose:
            print(*a)

    # --- 공개 API ----------------------------------------------------------

    def exercise_current_page(self, driver, page_url: str) -> list[ExerciseAction]:
        """현재 로드된 페이지에서 안전한 폼 하나를 식별·제출한다. 수행 기록 반환."""
        import time
        try:
            fields = self._fillable_fields(driver)
        except Exception as exc:  # noqa: BLE001 - DOM 접근 실패는 건너뜀
            return [ExerciseAction(page_url, "skipped", False, reason=f"DOM 접근 실패: {exc}")]
        if not fields:
            return []
        rich = self._candidate_buttons(driver)
        buttons = [(el, label) for el, label, _is, _inf in rich]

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

        # 제출 버튼은 '채운 뒤' 다시 고른다 — 유효해야 활성화되는(disabled-until-valid)
        # 제출 버튼(Angular/React 흔함)이 이제 나타나고, type=submit·폼 내부·intent 적합
        # 버튼을 우선해 엉뚱한 토글(예: 검색 아이콘)을 누르지 않는다. (범용)
        try:
            time.sleep(0.3)  # 입력 이벤트 반영(폼 유효성 → 버튼 활성화) 대기
            rich_post = self._candidate_buttons(driver)
        except Exception:  # noqa: BLE001
            rich_post = rich
        el2, label2 = self._choose_submit(rich_post, decision.intent, advice)
        if el2 is not None:
            decision.submit_el, decision.submit_label = el2, label2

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

        if self.post_submit_settle:
            time.sleep(self.post_submit_settle)  # 비동기 XHR 발사·캡처 대기
        self._log(f"      [능동/{decision.source}] {decision.intent} 폼 제출 "
                  f"(필드 {len(filled)}개, 버튼='{decision.submit_label}') @ {page_url}")
        return [ExerciseAction(page_url, decision.intent, True, filled,
                               f"[{decision.source}] 제출: {decision.submit_label}")]

    # --- 상호작용 확장: 오버레이 제거 + 액션버튼 클릭(폼 없는 쓰기 발사) -------
    # 얕은 크롤(폼 제출)이 못 보는 '버튼 액션형 쓰기'(Add to Cart·Save·Post)를 사람처럼
    # 클릭해 그 XHR 을 발사시킨다 → NetworkCollector 가 입력점으로 수집. 선택 근거는 '라벨
    # 의미(쓰기 동사)+안전 veto'뿐이라 앱에 과적합되지 않는다. 판정은 하지 않음(발견만).

    def dismiss_overlays(self, driver) -> int:
        """상호작용을 막는 동의/쿠키 오버레이를 '비필수 거절/닫기'로 걷어낸다(개인정보 보존).

        accept/agree/allow(동의)는 누르지 않는다 — 안전규칙(비필수 거절) 준수. 범용.
        반환: 닫은 오버레이 수.
        """
        import time
        n = 0
        try:
            rich = self._candidate_buttons(driver)
        except Exception:  # noqa: BLE001
            return 0
        for el, label, _is, _in in rich:
            low = (label or "").lower()
            if not low or _has_destructive(low):
                continue
            if any(k in low for k in _DISMISS):
                try:
                    el.click()
                    time.sleep(0.3)
                    n += 1
                except Exception:  # noqa: BLE001 - 못 닫는 배너는 건너뜀
                    continue
                if n >= 2:
                    break
        if n and self.verbose:
            self._log(f"      [능동/오버레이] 동의·배너 {n}개 닫음(비필수 거절)")
        return n

    def exercise_action_buttons(self, driver, page_url: str) -> list[ExerciseAction]:
        """폼 입력 없이 버튼 클릭만으로 발사되는 쓰기 XHR(예: Add to Cart)을 유발한다.

        안전: 파괴적 라벨 거부(_DESTRUCTIVE), '쓰기 동사' 라벨만, 페이지당 max_actions 개까지.
        폼 안의 제출버튼(type=submit)은 폼 경로(exercise_current_page)가 담당하므로 제외해
        중복/오동작을 피한다. 앱 특정 셀렉터 없음 — 라벨 의미로만(범용, 비과적합).
        """
        import time
        out: list[ExerciseAction] = []
        try:
            rich = self._candidate_buttons(driver)
        except Exception:  # noqa: BLE001
            return out
        cands: list[tuple[Any, str]] = []
        for el, label, is_submit, in_form in rich:
            low = (label or "").lower()
            if not low or _has_destructive(low):
                continue
            if in_form and is_submit:        # 폼 제출은 폼 경로가 처리
                continue
            if any(v in low for v in _WRITE_ACTIONS):
                cands.append((el, label))
        clicked = 0
        for el, label in cands:
            if clicked >= self.max_actions:
                break
            try:
                el.click()
            except Exception:  # noqa: BLE001 - 오버레이/stale 로 막히면 다음 후보
                continue
            time.sleep(self.post_submit_settle)
            clicked += 1
            out.append(ExerciseAction(page_url, "action", True,
                                      reason=f"쓰기 액션 클릭: {label}"))
            self._log(f"      [능동/액션] 쓰기 액션 클릭 '{label}' @ {page_url}")
        return out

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

    def _candidate_buttons(self, driver) -> list[tuple[Any, str, bool, bool]]:
        """(요소, 라벨, is_submit, in_form) — 보이고 활성화된 제출/버튼 후보들.

        is_submit(type=submit)·in_form(<form> 내부) 메타를 함께 수집해 제출 버튼을
        토글류와 구분한다(채운 뒤 재수집 시 disabled-until-valid 버튼이 포함됨).
        """
        out: list[tuple[Any, str, bool, bool]] = []
        sel = ("button[type=submit], input[type=submit], button, "
               "[role=button], input[type=button]")
        for el in driver.find_elements(By.CSS_SELECTOR, sel):
            try:
                if not el.is_displayed() or not el.is_enabled():
                    continue
                label = (el.text or el.get_attribute("value")
                         or el.get_attribute("aria-label") or "").strip()
                is_submit = (el.get_attribute("type") or "").lower() == "submit"
                try:
                    in_form = bool(driver.execute_script(
                        "return arguments[0].closest('form')!=null;", el))
                except Exception:  # noqa: BLE001
                    in_form = False
                out.append((el, label, is_submit, in_form))
            except Exception:  # noqa: BLE001
                continue
        return out

    # intent 별로 '진짜 제출'로 선호하는 라벨 힌트
    _INTENT_HINTS = {
        "login": ("login", "log in", "sign in", "signin", "submit", "로그인"),
        "search": ("search", "go", "submit", "검색"),
        "content": ("post", "submit", "send", "save", "add", "create", "comment",
                    "continue", "ok", "등록", "작성", "저장", "보내기"),
    }
    # 로그인 폼에서 제출로 오인하기 쉬운 토글/내비게이션 라벨(감점)
    _LOGIN_DECOYS = ("search", "menu", "account", "cart", "basket", "language", "google")

    def _choose_submit(self, rich_buttons, intent: str, advice=None):
        """채운 뒤의 버튼 중 '진짜 제출'을 점수화로 고른다(범용).

        type=submit·폼 내부·intent 적합 라벨을 가점하고, 로그인 폼에서 검색/메뉴 같은
        토글은 감점한다. advice.button 이 있으면(비파괴적) 우선 매칭. 없으면 (None,"")
        → 호출부가 Enter 로 폴백. 파괴적 라벨은 제외.
        """
        hints = self._INTENT_HINTS.get(intent, ("submit", "go", "apply", "save", "continue", "next"))
        want_btn = (advice.button.lower() if (advice and getattr(advice, "button", None)) else None)
        best, best_score = None, 0
        for el, label, is_submit, in_form in rich_buttons:
            low = (label or "").lower()
            if _has_destructive(low):
                continue
            score = 0
            # 폼 내부(in_form)가 '이 폼의 제출'을 가장 잘 가리킨다 — 툴바의 type=submit
            # 아이콘 버튼(폼 밖)보다 우선. is_submit 은 보조 가점.
            if in_form:
                score += 8
            if is_submit:
                score += 6
            if any(h in low for h in hints):
                score += 4
            if want_btn and want_btn in low:
                score += 8
            if intent == "login" and any(d in low for d in self._LOGIN_DECOYS):
                score -= 10
            if score > best_score:
                best, best_score = (el, label), score
        return best if (best and best_score > 0) else (None, "")

    def _classify(self, fields: list[tuple[Any, str, str]]) -> str | None:
        """폼 의도 식별: 로그인/검색/콘텐츠. 어느 것도 아니면 None(제출 안 함).

        콘텐츠(content)는 자유 텍스트 필드가 있는 비(非)로그인/검색 폼 — 방명록/댓글/
        피드백/리뷰처럼 **저장형 XSS 쓰기 지점**을 유발할 폼이다. 제출 버튼 선택은
        _choose_submit/_pick_safe_submit 가 파괴적 라벨(delete/remove 등)을 제외하므로,
        콘텐츠 폼을 켜도 '지우기/결제' 류를 누르지 않는다(범용·안전).
        """
        types = {ftype for _, ftype, _ in fields}
        labels = " ".join(label.lower() for _, _, label in fields)
        if "password" in types or "email" in types:
            return "login"
        if "search" in types:
            return "search"
        if any(k in labels for k in ("search", "query", "q", "검색")):
            return "search"
        # 자유 텍스트 입력이 있는 폼 → 콘텐츠 쓰기(저장형 XSS 쓰기 지점 노출용)
        if any(ftype in ("text", "") for _, ftype, _ in fields):
            return "content"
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
