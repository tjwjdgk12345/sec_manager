"""문자열 컨텍스트 break/repair 프리미티브 테스트 — 오프라인(가짜 레지스트리, HTTP 없음).

근본책: 홑따옴표 하나만 보던 quote-break 를 '컨텍스트 발견형 break/repair 대칭'으로 일반화했다
(_reconfirm_context_break). 비균형 따옴표(' 또는 ")가 쿼리를 깨고(길이 급변 또는 신규 db_error),
균형 이스케이프('' 또는 "")로 기준 복구되면 그 컨텍스트로 확정. 복구 대칭이 0-FP 핵심.

검증:
  - 홑따옴표 문자열 컨텍스트: '가 깨고 ''로 복구 → 확정(breaker=홑따옴표)
  - 겹따옴표 문자열 컨텍스트: "가 깨고 ""로 복구(홑따옴표는 안 깨짐) → 확정  ← 옛 버전이 놓치던 케이스
  - 오류 채널: '가 신규 db_error 내고 ''로 소멸 → 확정(길이 불변이어도)
  - 입력거부/WAF: 따옴표면 균형이든 아니든 차단(복구 안 됨) → 기각(0-FP)
  - 상수 응답(security_level 류): 깨짐 자체 없음 → 기각
  - bool 래퍼 _reconfirm_quotebreak 가 context_break 와 일치

단독 실행:  python tests/test_context_break.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.multiagent import (  # noqa: E402
    _atom_check,
    _reconfirm_context_break,
    _reconfirm_quotebreak,
)

BASE_LEN = 10000


class FakeReg:
    """sql_probe(value) 를 behavior(value)->(length, db_error) 로 흉내내는 가짜 레지스트리."""

    def __init__(self, behavior):
        self._b = behavior

    def call(self, name, args):
        length, err = self._b(str(args.get("value", "")))
        return {"length": length, "db_error": err, "elapsed_ms": 10, "status": 200}


def _unbalanced(v, ch):
    return v.count(ch) % 2 == 1


def test_single_quote_context_confirmed():
    # WHERE x='$' : 홑따옴표 비균형이면 깨짐, 균형이면 복구. 겹따옴표는 무관.
    def beh(v):
        return (500, None) if _unbalanced(v, "'") else (BASE_LEN, None)
    res = _reconfirm_context_break(FakeReg(beh), verbose=False)
    assert res is not None and res["breaker"] == "홑따옴표", res


def test_double_quote_context_confirmed():
    # WHERE x="$" : 겹따옴표 비균형만 깨짐. 홑따옴표 전용이던 옛 버전은 이걸 못 잡았다(일반화 증명).
    def beh(v):
        return (500, None) if _unbalanced(v, '"') else (BASE_LEN, None)
    res = _reconfirm_context_break(FakeReg(beh), verbose=False)
    assert res is not None and res["breaker"] == "겹따옴표", res


def test_error_channel_confirmed():
    # 길이는 불변인데 비균형 홑따옴표에서만 신규 db_error → 균형에서 소멸 → 확정(다채널).
    def beh(v):
        if _unbalanced(v, "'"):
            return (BASE_LEN, "sql syntax")
        return (BASE_LEN, None)
    res = _reconfirm_context_break(FakeReg(beh), verbose=False)
    assert res is not None and res["breaker"] == "홑따옴표", res


def test_widebyte_context_confirmed():
    # addslashes+GBK: 평문 ' 는 이스케이프돼 안 깨짐(옛 홑따옴표 전용은 여기서 완전 미탐). 와이드바이트
    # %BF%27 만 깨지고 %BF%27%BF%27 로 복구 → 인코딩 채널까지 발견해 확정.
    def beh(v):
        return (500, None) if (v.count("%BF%27") % 2 == 1) else (BASE_LEN, None)
    res = _reconfirm_context_break(FakeReg(beh), verbose=False)
    assert res is not None and res["breaker"] == "와이드바이트", res


def test_double_encoding_context_confirmed():
    # 디코드-2회 앱: 평문 ' 는 필터에 눌려 안 깨짐. 이중인코딩 %2527 만 깨지고 %2527%2527 로 복구.
    def beh(v):
        return (500, None) if (v.count("%2527") % 2 == 1) else (BASE_LEN, None)
    res = _reconfirm_context_break(FakeReg(beh), verbose=False)
    assert res is not None and res["breaker"] == "이중인코딩", res


def test_input_rejection_rejected():
    # WAF/입력거부: 따옴표가 하나라도 있으면 균형이든 아니든 차단 → 복구 대칭 없음 → 기각(0-FP).
    def beh(v):
        return (500, None) if ("'" in v or '"' in v) else (BASE_LEN, None)
    assert _reconfirm_context_break(FakeReg(beh), verbose=False) is None


def test_constant_response_rejected():
    # security_level 류: 무엇을 넣어도 응답 상수 → 깨짐 없음 → 기각.
    def beh(v):
        return (BASE_LEN, None)
    assert _reconfirm_context_break(FakeReg(beh), verbose=False) is None


def test_natural_jitter_rejected():
    # 자연 변동(작은 난수성 길이차)은 big 임계 미만 → 기각.
    import itertools
    ctr = itertools.count()

    def beh(v):
        return (BASE_LEN + (next(ctr) % 30), None)  # ±30 변동, big=3000 미만
    assert _reconfirm_context_break(FakeReg(beh), verbose=False) is None


def test_bool_wrapper_matches():
    def beh_pos(v):
        return (500, None) if _unbalanced(v, "'") else (BASE_LEN, None)

    def beh_neg(v):
        return (BASE_LEN, None)
    assert _reconfirm_quotebreak(FakeReg(beh_pos), verbose=False) is True
    assert _reconfirm_quotebreak(FakeReg(beh_neg), verbose=False) is False


def test_atom_proposes_double_quote_candidate():
    # sink 에 겹따옴표 깨짐(1") 이 있으면 atom4 가 quote-break 후보를 제안(겹따옴표 컨텍스트 명시).
    sink = [
        {"value": "1", "db_error": None, "length": BASE_LEN},
        {"value": "1", "db_error": None, "length": BASE_LEN},
        {"value": '1"', "db_error": None, "length": 500},  # 겹따옴표 깨짐
    ]
    sig, reason = _atom_check("sqli", sink)
    assert sig == "quote-break" and "겹따옴표" in reason, (sig, reason)


if __name__ == "__main__":
    import traceback
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    ok = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
            ok += 1
        except Exception:  # noqa: BLE001
            print(f"FAIL {fn.__name__}")
            traceback.print_exc()
    print(f"\n{ok}/{len(fns)} passed")
