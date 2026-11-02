"""XSS 실행 오라클 테스트 (오프라인 — 브라우저 없이 가짜 드라이버).

make_probe/observe/observe_urls 의 판정이 결정론적으로 맞는지 검증한다:
- 실행(window 마커 HIT) > 파싱(고유 태그) > 없음 순 우선
- observe_urls 는 여러 뷰 중 실행이 보이는 뷰를 최우선 확정, 없으면 파싱 뷰로 폴백,
  아무 데도 없으면 (None, 마지막관찰), 못 여는 뷰는 건너뜀
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detectors.xss_oracle import (  # noqa: E402
    make_probe, observe, observe_urls)


class _FakePage:
    def __init__(self, parsed: int = 0, executed: bool = False, source: str = ""):
        self.parsed = parsed
        self.executed = executed
        self.source = source


class _FakeDriver:
    """URL→_FakePage 매핑을 들고, 오라클이 쓰는 execute_script 2종에만 응답한다."""

    def __init__(self, pages: dict[str, _FakePage], current: str | None = None):
        self.pages = pages
        self.current = current

    def get(self, url: str) -> None:
        if url not in self.pages:
            raise RuntimeError(f"cannot load {url}")
        self.current = url

    @property
    def page_source(self) -> str:
        p = self.pages.get(self.current or "")
        return p.source if p else ""

    def execute_script(self, script: str):
        p = self.pages.get(self.current or "")
        if p is None:
            return None
        if "getElementsByTagName" in script:
            return p.parsed
        if "window." in script:
            return "HIT" if p.executed else None
        return None


def test_observe_executed():
    probe = make_probe()
    drv = _FakeDriver({"u": _FakePage(parsed=1, executed=True,
                                      source=f"<div>{probe.marker}</div>")}, current="u")
    res = observe(drv, probe)
    assert res.executed and res.hit
    assert res.parsed_count == 1
    assert res.reflected_raw and res.excerpt


def test_observe_parsed_only():
    probe = make_probe()
    drv = _FakeDriver({"u": _FakePage(parsed=2, executed=False,
                                      source=probe.marker)}, current="u")
    res = observe(drv, probe)
    assert not res.executed
    assert res.parsed and res.hit and res.parsed_count == 2


def test_observe_none():
    probe = make_probe()
    drv = _FakeDriver({"u": _FakePage(parsed=0, executed=False, source="safe")}, current="u")
    res = observe(drv, probe)
    assert not res.hit and not res.executed and not res.parsed
    assert not res.reflected_raw


def test_observe_urls_prefers_executed():
    probe = make_probe()
    drv = _FakeDriver({
        "a": _FakePage(parsed=1, executed=False, source=probe.marker),   # 파싱만
        "b": _FakePage(parsed=1, executed=True, source=probe.marker),    # 실행
    })
    url, res = observe_urls(drv, probe, ["a", "b"], settle=0)
    assert url == "b" and res.executed


def test_observe_urls_parsed_fallback():
    probe = make_probe()
    drv = _FakeDriver({
        "a": _FakePage(parsed=0, executed=False, source="safe"),   # 없음
        "b": _FakePage(parsed=3, executed=False, source=probe.marker),  # 파싱
    })
    url, res = observe_urls(drv, probe, ["a", "b"], settle=0)
    assert url == "b" and res.parsed and not res.executed


def test_observe_urls_none_returns_last():
    probe = make_probe()
    drv = _FakeDriver({"a": _FakePage(source="safe"), "b": _FakePage(source="safe")})
    url, res = observe_urls(drv, probe, ["a", "b"], settle=0)
    assert url is None and not res.hit


def test_observe_urls_skips_unloadable():
    probe = make_probe()
    drv = _FakeDriver({"good": _FakePage(parsed=1, executed=True, source=probe.marker)})
    url, res = observe_urls(drv, probe, ["missing", "good"], settle=0)
    assert url == "good" and res.executed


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
