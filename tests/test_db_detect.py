"""DB 엔진 판별 테스트 — 탐지 증거의 오류 시그니처로 DBMS 를 추정(검색 불필요, LLM 불필요).

PoC 초안이 올바른 DB 방언을 쓰도록, 증거에서 DB 엔진을 결정론적으로 뽑아낸다.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.finding import VULN_SQLI, Evidence, Finding  # noqa: E402
from src.verify.llm_poc import detect_db_engine  # noqa: E402


def _finding(errors):
    return Finding(
        vuln_type=VULN_SQLI, location={"url": "http://x/p", "param": "id"},
        signal="error-based", confidence=0.9,
        evidence=Evidence(request="GET", detail={"signals": {"error-based": {"errors": errors}}}),
    )


def test_detect_sqlite():
    assert detect_db_engine(_finding(["unrecognized token"])) == "SQLite"


def test_detect_mysql():
    assert detect_db_engine(_finding(["You have an error in your SQL syntax"])) == "MySQL"


def test_detect_postgres():
    assert detect_db_engine(_finding(["pg::SyntaxError"])) == "PostgreSQL"


def test_unknown_when_no_signature():
    assert detect_db_engine(_finding(["generic 500 error"])) == "불명"


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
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
