"""① 적응형 페이로드 변이 테스트 — 오프라인(가짜 LLM/서버).

핵심 불변식: LLM 은 페이로드만 제안, 확정은 SQLiDetector 의 결정론 게이트(_error_hits).
  - 변이가 실제 SQL 오류를 유발할 때만 finding(LLM 이 오탐 못 만듦)
  - 표준이 '반응'하지 않으면 advisor 호출조차 안 함(비용·오탐 방지)
  - 파괴적 구문은 advisor 가 거부

단독 실행:  python tests/test_payload_advisor.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.payload_advisor import LLMPayloadAdvisor  # noqa: E402
from src.core.finding import SIGNAL_NEAR_MISS  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402


class _LLM:
    def __init__(self, content, avail=True):
        self._c, self._a = content, avail

    def is_available(self):
        return self._a

    def chat(self, messages):
        return type("R", (), {"content": self._c})()


# ---- advisor 모듈 ----
def test_mutate_parses_and_caps():
    c = '{"payloads":["\') OR 1=1-- ","\')) OR (\'1\'=\'1"]}'
    out = LLMPayloadAdvisor(client=_LLM(c)).mutate({"base_status": 200, "probe_status": 500})
    assert "') OR 1=1-- " in out and len(out) == 2, out


def test_mutate_rejects_destructive():
    c = '{"payloads":["\'; DROP TABLE users-- ","\') OR 1=1-- "]}'
    out = LLMPayloadAdvisor(client=_LLM(c)).mutate({})
    assert out == ["') OR 1=1-- "], out   # DROP 거부


def test_mutate_unavailable():
    assert LLMPayloadAdvisor(client=_LLM("x", avail=False)).mutate({}) == []


# ---- 탐지기 훅: 표준 미확정 → 변이로 확정(게이트) ----
class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text = status, text


class _FakeSQLi(SQLiDetector):
    """base=200 clean; base+"'"=500 에러(반응, SQL시그니처 아님);
    변이 "')) OR 1=1-- "=SQL 오류(sqlite) → 게이트가 확정; 그 외 clean."""
    def _probe(self, target, value, cookies):
        if value.endswith("')) OR 1=1-- "):
            return _Resp(200, 'SQLITE_ERROR: near "))": syntax error'), 0.0
        if value.endswith("'"):
            return _Resp(500, "Internal server error"), 0.0
        return _Resp(200, "ok clean result"), 0.0


class _Advisor:
    def available(self):
        return True

    def mutate(self, ctx):
        return ["')) OR 1=1-- "]


def _target():
    return InjectionTarget(url="http://x/search", param="q", kind="query")


def test_adaptive_confirms_via_mutation():
    out = _FakeSQLi(try_time_based=False, payload_advisor=_Advisor()).run(None, _target())
    assert out and out[0].signal == "error-based", out
    assert out[0].evidence.detail["signals"]["error-based"].get("via") == "llm-mutated"


def test_no_advisor_no_confirmed_but_near_miss():
    # advisor 없으면 표준 미확정 → '확정' finding 은 없다(0 FP 불변). 단, 과거엔 조용히 버리던
    # '반응(500)'을 이제 near-miss 로 포획한다(FN 티어로 넘기기 위함 — 확정 아님).
    out = _FakeSQLi(try_time_based=False).run(None, _target())
    assert len(out) == 1 and out[0].signal == SIGNAL_NEAR_MISS, out
    assert out[0].confidence < 0.5                          # 확정 아님(낮은 신뢰)
    assert out[0].evidence.detail.get("near_miss")          # near-miss 사유 기록됨


class _BaseErroringSQLi(_FakeSQLi):
    """base 도 probe 도 동일한 에러 페이지(인증 401 등), 상태변화 없음 → 반응 아님."""
    def _probe(self, target, value, cookies):
        return _Resp(401, "UnauthorizedError: No Authorization header was found"), 0.0


def test_no_near_miss_when_base_already_erroring():
    # base 가 이미 에러성이고 probe 도 같으면(상태 무변화) 반응이 아님 → 가짜 near-miss 제거
    out = _BaseErroringSQLi(try_time_based=False).run(None, _target())
    assert out == [], f"base 도 에러성인데 near-miss 로 잡힘: {out}"


class _NewErrorSQLi(_FakeSQLi):
    """base clean(200), probe 는 상태 그대로나 'base 엔 없던' 새 에러성 → 반응(near-miss)."""
    def _probe(self, target, value, cookies):
        if value.endswith("'"):
            return _Resp(200, "Unexpected error in request handler"), 0.0
        return _Resp(200, "ok clean result"), 0.0


def test_near_miss_on_new_error_text_same_status():
    # 상태는 200으로 같아도 base 에 없던 에러성이 새로 뜨면 near-miss(차등)
    out = _NewErrorSQLi(try_time_based=False).run(None, _target())
    assert len(out) == 1 and out[0].signal == SIGNAL_NEAR_MISS, out


def test_no_reaction_skips_advisor():
    # 따옴표에 '반응' 없으면 advisor 호출 안 함(비용·오탐 방지)
    called = {"n": 0}

    class _NoReact(_FakeSQLi):
        def _probe(self, target, value, cookies):
            return _Resp(200, "ok clean result"), 0.0   # 항상 clean(반응 없음)

    class _A:
        def available(self):
            return True

        def mutate(self, ctx):
            called["n"] += 1
            return ["')) OR 1=1-- "]

    _NoReact(try_time_based=False, payload_advisor=_A()).run(None, _target())
    assert called["n"] == 0, "반응 없는데 advisor 를 호출함"


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn(); print(f"  [PASS] {fn.__name__}"); passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
