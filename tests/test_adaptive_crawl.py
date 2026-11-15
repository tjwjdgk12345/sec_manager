"""적응형 크롤 예산(auto max_pages) 조기종료 — 브라우저 불필요(_visit 오버라이드).

고정 max_pages 대신 '새 주입면(폼/파라미터/입력)이 patience 회 정체되면 조기종료,
안전 상한까지 적응 확장'. best-first 라 가치면이 먼저 소진 → 꼬리 정체=안전 종료.

단독 실행:  python tests/test_adaptive_crawl.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.browser.explorer import (  # noqa: E402
    FormInfo, InputField, LinkInfo, PageExplorer, PageProfile,
)

_H = "http://h"


def _form_page(url: str, links: list[str]) -> PageProfile:
    return PageProfile(
        url=url, final_url=url, title="t", depth=0,
        forms=[FormInfo(action=url, method="post",
                        inputs=[InputField(name="q", type="text"),
                                InputField(name="go", type="submit")])],
        links=[LinkInfo(url=u, text="", in_scope=True) for u in links],
    )


def _static_page(url: str, links: list[str]) -> PageProfile:
    # 폼·쿼리·입력 전혀 없는 정적/chrome 페이지 — 주입면 0 → 정체로 센다.
    return PageProfile(
        url=url, final_url=url, title="t", depth=0,
        links=[LinkInfo(url=u, text="", in_scope=True) for u in links],
    )


def _explorer(adaptive: bool, **kw) -> PageExplorer:
    ex = PageExplorer(object(), max_depth=3, max_per_endpoint=3,
                      prioritize=False, verbose=False, adaptive=adaptive,
                      patience=3, min_pages=2, max_pages=100, keep_fragment=False, **kw)
    return ex


def _wire(ex: PageExplorer, pages: dict[str, PageProfile]) -> None:
    ex._visit = lambda url, depth: pages.get(  # type: ignore[assignment]
        url, _static_page(url, []))


def _scenario():
    """시드가 폼페이지 3개(신규 주입면) + 정적페이지 10개를 링크. 정적 꼬리에서 정체."""
    forms = [f"{_H}/a", f"{_H}/b", f"{_H}/c"]
    statics = [f"{_H}/d{i}" for i in range(1, 11)]
    seed = _static_page(f"{_H}/", forms + statics)   # 시드 자체는 주입면 0
    pages = {f"{_H}/": seed}
    for u in forms:
        pages[u] = _form_page(u, [])
    for u in statics:
        pages[u] = _static_page(u, [])
    return pages


def test_adaptive_stops_early_on_stale():
    ex = _explorer(adaptive=True)
    _wire(ex, _scenario())
    res = ex.crawl(f"{_H}/")
    n = len(res.pages)
    # 시드(정체1) → a,b,c(신규, 정체0) → d1,d2,d3(정체 3회) 에서 종료.
    # 전체 14페이지지만 조기종료로 그 미만이어야(정적 꼬리 d4..d10 미방문).
    assert 2 <= n < 14, n
    assert f"{_H}/a" in res.pages and f"{_H}/c" in res.pages, "가치면(폼)은 방문해야"
    assert f"{_H}/d10" not in res.pages, "정체 꼬리 끝까지 안 감"


def test_nonadaptive_visits_all_within_budget():
    # 적응 OFF: 고정 예산(여기선 상한 100) 안에서 프론티어가 마를 때까지 전부 방문.
    ex = _explorer(adaptive=False)
    _wire(ex, _scenario())
    res = ex.crawl(f"{_H}/")
    assert len(res.pages) == 14, len(res.pages)   # 시드+3폼+10정적
    assert f"{_H}/d10" in res.pages


def test_adaptive_keeps_going_while_novel():
    # 신규 주입면이 계속 나오면(폼페이지 연쇄) 정체가 안 쌓여 끝까지 간다.
    chain = {f"{_H}/": _form_page(f"{_H}/", [f"{_H}/p{i}" for i in range(1, 9)])}
    for i in range(1, 9):
        chain[f"{_H}/p{i}"] = _form_page(f"{_H}/p{i}", [])   # 각자 새 폼 경로=신규
    ex = _explorer(adaptive=True)
    _wire(ex, chain)
    res = ex.crawl(f"{_H}/")
    assert len(res.pages) == 9, len(res.pages)   # 전부 신규 → 조기종료 없음


def test_crawl_skips_logout_links():
    """로그아웃 링크는 크롤하지 않아야(따라가면 인증 세션 파괴 → 이후 보호페이지 전멸).

    회귀 방지: bWAPP 포털의 logout 링크를 크롤이 따라가 세션이 날아가고, 시드한 sqli_N.php
    가 전부 login.php 로 리다이렉트돼 주입면이 1개로 붕괴하던 실제 버그."""
    seed = _static_page(f"{_H}/", [f"{_H}/logout.php", f"{_H}/a", f"{_H}/b",
                                   f"{_H}/sign-out", f"{_H}/user/logoff"])
    pages = {f"{_H}/": seed, f"{_H}/a": _form_page(f"{_H}/a", []),
             f"{_H}/b": _form_page(f"{_H}/b", [])}
    ex = _explorer(adaptive=False)
    _wire(ex, pages)
    res = ex.crawl(f"{_H}/")
    assert f"{_H}/logout.php" not in res.pages, "logout 방문됨(세션파괴)"
    assert f"{_H}/sign-out" not in res.pages and f"{_H}/user/logoff" not in res.pages, res.pages.keys()
    assert f"{_H}/a" in res.pages and f"{_H}/b" in res.pages, "정상 폼페이지는 방문해야"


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
