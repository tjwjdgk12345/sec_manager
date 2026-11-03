"""URL 헬퍼 — SPA 해시 라우트 쿼리 처리 테스트 (오프라인).

set_query_param 이 `#/route` 형태의 라우트에도 파라미터를 얹고(DOM XSS 를 라우트
뷰에서 구동하려면 `#/search?q=<payload>` 가 필요), 일반 앵커(`#section`)는 건드리지
않음을 검증한다.

단독 실행:  python tests/test_urls_spa.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.urls import get_query_param, query_pairs, set_query_param  # noqa: E402


def test_set_param_on_bare_spa_route():
    # 쿼리가 아직 없는 SPA 라우트에 param 을 얹으면 프래그먼트 안으로 들어간다
    out = set_query_param("http://h/#/search", "q", "X")
    assert out == "http://h/#/search?q=X", out


def test_set_param_on_spa_route_with_existing_query():
    out = set_query_param("http://h/#/search?q=old", "q", "new")
    assert out == "http://h/#/search?q=new", out


def test_set_param_keeps_base_path():
    out = set_query_param("http://h/app#/search", "q", "Y")
    assert out == "http://h/app#/search?q=Y", out


def test_bare_route_param_roundtrip():
    out = set_query_param("http://h/#/search", "q", "payload123")
    assert get_query_param(out, "q") == "payload123"
    assert query_pairs(out) == [("q", "payload123")]


def test_plain_anchor_not_treated_as_route():
    # `#section` 은 라우트가 아니므로 param 은 진짜 쿼리스트링으로 간다(앵커 보존)
    out = set_query_param("http://h/page#section", "q", "Z")
    assert out == "http://h/page?q=Z#section", out


def test_traditional_query_unchanged():
    out = set_query_param("http://h/page?a=1", "b", "2")
    assert out == "http://h/page?a=1&b=2", out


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
