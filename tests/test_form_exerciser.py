"""FormExerciser 결정 로직 테스트 (브라우저 불필요, 결정론적).

핵심 검증: 하이브리드 안전 모델 — LLM 이 "제출하라"고 해도 파괴적 액션은
결정론 게이트가 **무조건 거부**한다. 결정론 규칙(로그인/검색만) 동작도 확인.

단독 실행:  python tests/test_form_exerciser.py
pytest:     pytest tests/test_form_exerciser.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.recon.form_advisor import FormAdvice  # noqa: E402
from src.recon.form_exercise import FormExerciser  # noqa: E402

_EL = object()  # DOM 요소 대역(결정 로직은 요소 내용을 보지 않음)


def _fields(*types: str):
    return [(_EL, t, t) for t in types]


# --- 결정론 규칙 -----------------------------------------------------------

def test_deterministic_login_submits():
    fx = FormExerciser()
    d = fx._decide_deterministic(_fields("email", "password"), [(_EL, "Log in")])
    assert not d.skip and d.intent == "login" and d.submit_label == "Log in"


def test_deterministic_content_submits():
    # 자유 텍스트 폼(방명록/댓글류)은 이제 'content'로 제출 — 저장형 XSS 쓰기 지점 노출용
    fx = FormExerciser()
    d = fx._decide_deterministic(_fields("text"), [(_EL, "Post")])
    assert not d.skip and d.intent == "content" and d.submit_label == "Post"


def test_deterministic_content_skips_when_only_destructive():
    # 콘텐츠로 분류돼도 제출 버튼이 파괴적(삭제 등)뿐이면 안전상 건너뜀
    fx = FormExerciser()
    d = fx._decide_deterministic(_fields("text"), [(_EL, "Delete account")])
    assert d.skip and d.intent.startswith("skipped")


def test_deterministic_skips_when_no_text_field():
    # 자유 텍스트 필드가 없으면(체크박스 등) 콘텐츠도 아니라 제출 안 함
    fx = FormExerciser()
    d = fx._decide_deterministic(_fields("checkbox"), [(_EL, "Submit")])
    assert d.skip and d.intent == "skipped-non-auth-search"


def test_pick_safe_submit_skips_destructive():
    fx = FormExerciser()
    el, label = fx._pick_safe_submit([(_EL, "Delete account"), (_EL, "Search")])
    assert label == "Search"  # 파괴적 'Delete' 건너뜀


# --- 제출 버튼 재선택(_choose_submit): 채운 뒤 type=submit/폼내부/intent 점수화 ----

def _rich(*b):
    # (라벨, is_submit, in_form) → (_EL, 라벨, is_submit, in_form)
    return [(_EL, lbl, sub, inf) for lbl, sub, inf in b]


def test_choose_submit_prefers_real_submit_over_search_toggle():
    """로그인 폼: 검색 토글('search')이 아니라 type=submit 'Log in' 버튼을 고른다."""
    fx = FormExerciser()
    el, label = fx._choose_submit(
        _rich(("search", False, False), ("Log in", True, True),
              ("Log in with Google", False, False)), "login")
    assert label == "Log in", label


def test_choose_submit_login_skips_lone_search_toggle():
    """로그인 폼에 '진짜 제출'이 없고 검색 토글뿐이면 (None) → Enter 폴백."""
    fx = FormExerciser()
    el, label = fx._choose_submit(_rich(("search", False, False),
                                        ("account", False, False)), "login")
    assert el is None, label


def test_choose_submit_skips_destructive():
    fx = FormExerciser()
    el, label = fx._choose_submit(_rich(("Delete", True, True),
                                        ("Search", False, True)), "search")
    assert label == "Search", label


def test_choose_submit_matches_advice_button():
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=True, intent="other", button="Apply filter")
    el, label = fx._choose_submit(_rich(("Apply filter", False, True),
                                        ("Reset", False, True)), "other", adv)
    assert label == "Apply filter", label


# --- LLM 조언 + 결정론 거부권 (하이브리드) --------------------------------

def test_llm_submit_but_destructive_button_vetoed():
    """LLM 이 제출하라 해도 지목 버튼이 파괴적이면 거부."""
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=True, intent="other", button="Confirm order")
    d = fx._decide_with_advice(adv, [(_EL, "Confirm order")])
    assert d.skip and "거부" in d.reason


def test_llm_submit_with_only_destructive_buttons_vetoed():
    """안전 버튼이 없고 파괴적 버튼만 있으면 Enter 제출도 거부."""
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=True, intent="other", button=None)
    d = fx._decide_with_advice(adv, [(_EL, "Pay now"), (_EL, "Checkout")])
    assert d.skip and "거부" in d.reason


def test_llm_submit_false_skips():
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=False, intent="other", reason="부작용 우려")
    d = fx._decide_with_advice(adv, [(_EL, "Log in")])
    assert d.skip


def test_llm_submit_safe_button_accepted():
    """LLM 이 안전한 로그인 폼을 제출 승인 → 수용."""
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=True, intent="login", button="Log in",
                     values={"email": "probe@example.com"})
    d = fx._decide_with_advice(adv, [(_EL, "Log in")])
    assert not d.skip and d.submit_label == "Log in" and d.values["email"]


def test_llm_can_expand_coverage_beyond_login():
    """결정론은 건너뛸 non-login/search 폼도, 안전하면 LLM 승인으로 제출 가능."""
    fx = FormExerciser(advisor=object())
    adv = FormAdvice(submit=True, intent="other", button="Apply filter")
    d = fx._decide_with_advice(adv, [(_EL, "Apply filter")])
    assert not d.skip and d.intent == "other"


# --- 단독 실행 러너 --------------------------------------------------------

def main() -> int:
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn()
            print(f"  [PASS] {fn.__name__}")
            passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
