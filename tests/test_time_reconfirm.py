"""time-based 재확인 테스트 — 오프라인(가짜 타이밍, HTTP/sleep 없음).

근본 수정: time-based 는 '타이밍 한 번'으로 확정하면 안 된다(네트워크 스파이크·엔드포인트
자체 지연에 속음). 재확인 = ① 반복 재현 + ② SLEEP(0) 대조군 차등. 세 경우를 검증:
  - 진짜 SQLi: SLEEP(3) 반복 지연 + SLEEP(0) 빠름 → 확정
  - 일회성 스파이크: SLEEP(3) 첫 번만 느림, 재현 실패 → 기각(0 FP)
  - 엔드포인트 자체 지연(리다이렉트 추적 등): SLEEP(3)·SLEEP(0) 똑같이 느림 → 기각(0 FP)

단독 실행:  python tests/test_time_reconfirm.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector, _summarize_response  # noqa: E402


class _Resp:
    def __init__(self, status, text):
        self.status_code, self.text = status, text


class _TimedSQLi(SQLiDetector):
    """_probe 를 가짜 타이밍으로 대체 — 응답 본문은 깔끔(에러/불리언 신호 없음),
    dt 만 페이로드에 따라 달라지게 해서 time-based 경로만 본다."""
    def __init__(self, dt_fn, **kw):
        super().__init__(**kw)
        self._dt_fn = dt_fn

    def _probe(self, target, value, cookies):
        return _Resp(200, "ok clean body"), self._dt_fn(value)


def _tgt():
    return InjectionTarget(url="http://x/e?id=1", param="id", kind="query")


def _is3(v):   # SLEEP(3)/pg_sleep(3)
    return "sleep(3)" in v.lower()


def _is0(v):   # SLEEP(0)/pg_sleep(0) 대조군
    return "sleep(0)" in v.lower()


def test_real_sqli_confirmed():
    # SLEEP(3)=3.0s(반복 일관) / SLEEP(0)=0.05s / 그 외=0 → 확정
    def dt(v):
        if _is3(v):
            return 3.0
        if _is0(v):
            return 0.05
        return 0.0
    out = _TimedSQLi(dt).run(None, _tgt())
    assert out and out[0].signal == "time-based", out
    d = out[0].evidence.detail["signals"]["time-based"]
    assert "대조군" in d.get("verified", "") and d["control_s"] < 1.0


def test_oneoff_spike_rejected():
    # SLEEP(3) 첫 측정만 6.0s(스파이크), 이후 0.1s → 재현 실패 → 기각
    st = {"n": 0}
    def dt(v):
        if _is3(v):
            st["n"] += 1
            return 6.0 if st["n"] == 1 else 0.1
        if _is0(v):
            return 0.05
        return 0.0
    out = _TimedSQLi(dt).run(None, _tgt())
    assert out == [], f"스파이크를 확정하면 안 됨: {out}"


def test_endpoint_latency_rejected():
    # SLEEP(3)·SLEEP(0) 모두 3.0s(엔드포인트 자체 지연, 리다이렉트 추적 등) → 차등 없음 → 기각
    def dt(v):
        if _is3(v) or _is0(v):
            return 3.0
        return 0.0
    out = _TimedSQLi(dt).run(None, _tgt())
    assert out == [], f"엔드포인트 자체 지연을 SQL 로 확정하면 안 됨: {out}"


def test_redirect_style_fp_rejected():
    # /redirect 재현: base 빠름, SLEEP 유무와 무관하게 '어떤 주입이든' 가끔 튀지만
    # 재현 안 됨 + 대조군도 같이 느림 → 확정 불가. (실측과 동일 구조)
    st = {"n": 0}
    def dt(v):
        if _is3(v):
            st["n"] += 1
            return 6.64 if st["n"] == 1 else 0.1   # 첫 스파이크 후 정상
        return 0.05
    out = _TimedSQLi(dt).run(None, _tgt())
    assert out == [], f"/redirect 류 스파이크 FP: {out}"


def test_summarize_response_extracts_core_signal():
    # 증거 정제: 7b 가 핵심 신호를 바로 보게. (실측된 3가지 near-miss 응답 형태)
    # ① JSON message
    assert _summarize_response('{"code":5,"message":"Unsupported protocol version"}') \
        == "Unsupported protocol version"
    # ② HTML <title> (인증 오류가 태그 속에 묻힌 실제 케이스)
    html = ('<html><head><meta charset="utf-8">'
            '<title>UnauthorizedError: No Authorization header was found</title>'
            '<style>* {margin:0}</style></head><body>...</body></html>')
    assert _summarize_response(html) == "UnauthorizedError: No Authorization header was found"
    # ③ 평문/태그제거
    assert _summarize_response("Not Found") == "Not Found"
    assert "borderline" in _summarize_response("<p>  borderline   text </p>")
    assert _summarize_response("") == ""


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
