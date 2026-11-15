"""R12 무단/수직 쓰기 IDOR — persistence 기반 판정 + 객체 후보 열거 (오프라인).

_writeback_verdict: anon persist → unauth-write(critical) / anon막힘+저권한 persist → vertical-write-idor.
_vertical_write_candidates: 구체 객체 URL(관측 GET 끝세그=id) + path_id 템플릿(프로브 id) 선별.
판정은 상태코드가 아니라 '센티넬 쓰기→리드백 반영(persist)'으로 — no-op 200 오탐 배제.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.multiagent import (  # noqa: E402
    _endpoint_template, _vertical_write_candidates, _writeback_verdict)


def test_endpoint_template_collapses_object_id():
    # 같은 쓰기 엔드포인트의 다른 객체 → 같은 템플릿(=같은 근본 결함)
    assert _endpoint_template("http://h/api/Products/1") == "http://h/api/Products/{id}"
    assert _endpoint_template("http://h/api/Products/52") == "http://h/api/Products/{id}"
    # 컬렉션(끝이 id 아님)은 그대로
    assert _endpoint_template("http://h/api/Users") == "http://h/api/Users"


def test_verdict_anon_write_is_unauth():
    # anon 이 실제로 persist → 가장 심각(unauth-write)
    assert _writeback_verdict(True, False) == "unauth-write"
    assert _writeback_verdict(True, True) == "unauth-write"   # anon 우선


def test_verdict_low_priv_only_is_vertical():
    # anon 막힘 + 저권한 persist → 권한상승 쓰기
    assert _writeback_verdict(False, True) == "vertical-write-idor"


def test_verdict_no_persist_no_finding():
    # 둘 다 반영 안 됨(no-op 200 등) → 음성(0-FP)
    assert _writeback_verdict(False, False) == ""


class _Net:
    def __init__(self, eps): self._eps = eps
    def api_endpoints(self): return self._eps


class _Prof:
    def __init__(self, eps, ips): self.network = _Net(eps); self.input_points = ips


class _IP:
    def __init__(self, kind, location): self.kind = kind; self.location = location


def test_candidates_picks_object_urls():
    prof = _Prof(
        eps=[
            {"method": "GET", "path": "/api/Users"},        # 컬렉션 → 제외
            {"method": "GET", "path": "/rest/basket/7"},    # 객체(끝=숫자) → 포함
        ],
        ips=[_IP("path_id", "/api/Products/{id}")],         # 템플릿 → id=1 채움
    )
    cands = _vertical_write_candidates(prof, "http://h", admin_urls=[
        "http://h/api/Feedbacks/3"])                        # admin 관측 객체 → 포함
    assert "http://h/rest/basket/7" in cands
    assert "http://h/api/Products/1" in cands
    assert "http://h/api/Feedbacks/3" in cands
    assert not any(c.endswith("/api/Users") for c in cands)  # 컬렉션 제외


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
