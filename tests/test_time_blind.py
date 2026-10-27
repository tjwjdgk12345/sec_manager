"""시간 기반 블라인드 추출 알고리즘 테스트 (오프라인 — HTTP/sleep 없음).

SQLite 는 sleep 미지원이라 실서버 실측이 불가 → '지연 오라클이 올바르다면 이진탐색이
비밀값을 복원하는가'를 결정론적으로 검증한다(오라클을 비밀값 기반으로 주입).
방언 지연식(MySQL/PostgreSQL)과 opt-in 레지스트리 등록도 확인.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.core.finding import VULN_SQLI  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.techniques.registry import TechniqueRegistry  # noqa: E402
from src.verify.exploit import _TIME_DELAY, TimeBlindExtractor  # noqa: E402


class _FakeTimeExtractor(TimeBlindExtractor):
    """지연 오라클을 비밀값 기반 진리함수로 대체(HTTP/sleep 제거)."""
    SECRET = "ab3"

    def _latency(self, target, value, cookies):  # HTTP 제거
        return 0.0

    def _calibrate(self, target, base_val, cookies):  # 보정 성공 가정
        self._mk = lambda c: c
        self._base_fast = 0.0
        return True

    def _oracle(self, target, cond, cookies):
        m = re.search(r"length\(.*\)=(\d+)", cond)          # length((EXPR))=N
        if m:
            return int(m.group(1)) == len(self.SECRET)
        m = re.search(r",(\d+),1\)\)>(\d+)", cond)            # substr((EXPR),I,1))>MID
        if m:
            i, mid = int(m.group(1)), int(m.group(2))
            return ord(self.SECRET[i - 1]) > mid
        return False


def test_time_oracle_recovers_secret():
    ex = _FakeTimeExtractor(max_length=10)
    tgt = InjectionTarget(url="http://x/?id=1", param="id", kind="query")
    assert ex.extract(None, tgt, "(SELECT secret)") == _FakeTimeExtractor.SECRET


def test_dialect_delay_expressions():
    assert "SLEEP(2)" in _TIME_DELAY["MySQL"]("1=1", 2)
    assert "pg_sleep(2)" in _TIME_DELAY["PostgreSQL"]("1=1", 2)
    assert "randomblob" in _TIME_DELAY["SQLite"]("1=1", 2)  # SQLite best-effort


def test_time_blind_is_optin():
    base = {t.name for t in TechniqueRegistry().techniques}
    assert "blind_time" not in base, "기본 레지스트리엔 time blind 없어야(opt-in)"
    opt = {t.name for t in TechniqueRegistry(include_time_blind=True).techniques}
    assert "blind_time" in opt


def test_time_blind_applies_only_sqli_query():
    reg = TechniqueRegistry(include_time_blind=True)
    t = reg.by_name("blind_time")
    from src.core.finding import Evidence, Finding
    sqli = Finding(VULN_SQLI, {"url": "http://x", "param": "id", "kind": "query"},
                   "boolean-based", 0.8, Evidence())
    assert t.applies(sqli)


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
