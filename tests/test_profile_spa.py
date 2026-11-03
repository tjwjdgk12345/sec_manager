"""recon — SPA 해시 라우트 입력 지점 승격 테스트 (오프라인, build_web_profile 직접).

크롤이 본 SPA 라우트 페이지(#/search?q=)가 '라우트를 보존한' query 입력 지점이 되고,
그 입력 지점으로 만든 InjectionTarget 의 URL 이 `#/search?q=` 를 담는지 검증한다.
(서버 쿼리 `/?q=` 로 뭉개지면 DOM XSS 를 놓침)

단독 실행:  python tests/test_profile_spa.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.browser.explorer import CrawlResult, PageProfile  # noqa: E402
from src.browser.network import NetworkProfile  # noqa: E402
from src.detectors.base import target_from_input_point  # noqa: E402
from src.recon.profile import build_web_profile  # noqa: E402


def _profile():
    page = PageProfile(
        url="http://h/#/search?q=apple", final_url="http://h/#/search?q=apple",
        title="", depth=1, param_names=["q"], param_values={"q": "apple"},
    )
    crawl = CrawlResult(seed="http://h/", scope_host="h",
                        pages={"http://h/#/search?q=apple": page})
    net = NetworkProfile(scope_host="h", requests=[])
    return build_web_profile("http://h/", crawl, net)


def _spa_point(prof):
    return next((ip for ip in prof.input_points
                 if ip.kind == "query" and "#/" in ip.location), None)


def test_spa_route_preserved_in_location():
    ip = _spa_point(_profile())
    assert ip is not None, "SPA 라우트 query 입력 지점 미발견"
    assert ip.location == "/#/search", ip.location
    assert ip.param == "q"
    assert ip.example_value == "apple"


def test_spa_route_hint_is_xss_only():
    # 클라이언트 라우트 파라미터는 DOM XSS 공격면 — 서버 sqli/idor 힌트는 붙이지 않음
    ip = _spa_point(_profile())
    assert ip.vuln_hint == ["xss"], ip.vuln_hint


def test_target_url_carries_spa_route():
    ip = _spa_point(_profile())
    target = target_from_input_point(ip, "http://h/")
    assert target is not None
    assert target.url == "http://h/#/search?q=apple", target.url
    assert target.kind == "query" and target.param == "q"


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
