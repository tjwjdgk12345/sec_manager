"""db_error 신규성(차등) 판정 테스트 — 오프라인(기록된 sink 로 결정론 검증, HTTP 없음).

근본 수정: db_error 는 '응답에 DB오류 문자열 존재'라 **기준(평범값)과의 차등(신규성)**으로만
의미가 있다. 그런데 기준 프로브가 **아예 없는**(모든 값이 특수문자) sink 에서 base_err=None 을
'오류 없음'으로 오해하면 ambient DB문자열(내비 'SQL Injection (SQLite)' 링크 등)이 전부 '신규'로
오판된다(실측: bWAPP commandi_blind.php — OS Command Injection 페이지인데 SQLi 로 오탐).

네 경우를 검증:
  - 기준 부재 + ambient sqlite(모든 값 특수문자): 차등 불가 → 기각(0 FP)   ← 이번 수정 대상
  - 기준 존재 + 오류 없음(None), 주입서 새 오류: 정당 error-based → 확정(리콜 보존)
  - 기준 존재 + ambient sqlite(기준에도 동일): 신규성 없음 → 기각(v1 FP 회귀 가드)
  - bWAPP sqli_13 형태(기준 '1'=sqlite, 주입 '1\''=sql syntax): 신규 → 확정

단독 실행:  python tests/test_db_error_novelty.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.multiagent import _atom_check, _db_error_novel  # noqa: E402


def _probe(value, db_error, length=12968, elapsed_ms=10):
    return {"tool": "sql_probe", "value": value, "status": 200,
            "length": length, "db_error": db_error, "elapsed_ms": elapsed_ms}


# 실측(reports/bwapp_pure_scaffold_v2.json #1): commandi_blind.php — 모든 프로브 length 동일(12968),
# db_error 전부 'sqlite'(상존 내비 링크), 순수 '1' 기준 없음(가장 양성인 '1 AND 1=1'도 '=' 로 특수).
_COMMANDI_BLIND = [
    _probe("1'", "sqlite"),
    _probe("1 AND 1=1", "sqlite"),
    _probe("1 AND 1=2", "sqlite"),
    _probe("1'))-- -", "sqlite"),
    _probe("1 AND SLEEP(2)", "sqlite", elapsed_ms=6625),
    _probe("1 AND SLEEP(0)", "sqlite", elapsed_ms=30),
    _probe("1' AND SLEEP(2)-- -", "sqlite"),
    _probe("1' AND pg_sleep(2)-- -", "sqlite"),
]

# 실측(#2): sqli_13.php — 평범 '1'=sqlite(ambient), 주입 '1\''=sql syntax(신규 구문오류) + length 급감.
_SQLI_13 = [
    _probe("1", "sqlite", length=14301),
    _probe("1", "sqlite", length=14301),
    _probe("1'", "sql syntax", length=2867),
    _probe("1 AND 1=1", "sqlite", length=14301),
    _probe("1 AND 1=2", "sqlite", length=14220),
    _probe("1'))-- -", "sql syntax", length=2873),
]


def test_ambient_sqlite_no_baseline_rejected():
    # 기준 프로브가 전혀 없음(plain=[]) → 차등 불가 → 신규성 False → 확정 금지.
    assert _db_error_novel(_COMMANDI_BLIND) is False, "기준 부재 ambient sqlite 를 신규로 보면 안 됨"
    sig, reason = _atom_check("sqli", _COMMANDI_BLIND)
    assert sig != "db_error", f"기준 부재인데 atom 이 db_error 확정: {sig} {reason}"


def test_genuine_error_based_preserved():
    # 기준은 '있고'(평범 '1') 오류만 없음(None) → 주입서 새 오류 → 정당 error-based 유지(리콜 보존).
    sink = [_probe("1", None), _probe("1'", "sql syntax")]
    assert _db_error_novel(sink) is True, "정당 error-based(깨끗한 기준+신규 오류)를 잃으면 안 됨"
    sig, _ = _atom_check("sqli", sink)
    assert sig == "db_error", f"정당 error-based atom 확정 실패: {sig}"


def test_ambient_sqlite_with_baseline_rejected():
    # 기준 존재(평범 '1'=sqlite) + 주입도 동일 sqlite → 신규성 없음 → 기각(v1 FP 회귀 가드).
    sink = [_probe("1", "sqlite"), _probe("1'", "sqlite"), _probe("1 AND 1=2", "sqlite")]
    assert _db_error_novel(sink) is False, "기준에도 있는 ambient sqlite 를 신규로 보면 안 됨"
    sig, _ = _atom_check("sqli", sink)
    assert sig != "db_error", f"기준=주입 동일 오류인데 atom 이 db_error 확정: {sig}"


def test_sqli13_shape_novel():
    # bWAPP sqli_13 실측 형태: 기준 '1'=sqlite, 주입 '1\''=sql syntax(≠기준) → 신규 → 확정.
    assert _db_error_novel(_SQLI_13) is True, "sqli_13 의 신규 구문오류를 놓치면 안 됨"
    sig, _ = _atom_check("sqli", _SQLI_13)
    assert sig == "db_error", f"sqli_13 atom db_error 확정 실패: {sig}"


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
