"""자율 자격증명 덤프 테스트 (브라우저 불필요, HTTP 실측).

이미 확정된 UNION SQLi 에서 '다음 수'까지 이어 민감 테이블(users)의 식별자+비밀번호를
쌍으로 추출하는지, 그리고 자율 경로(attach_exploit)가 그 결과를 grounded_exploit 에
싣는지 검증한다. 컬럼명 휴리스틱만 사용 — 앱 하드코딩 없음(범용).

단독 실행:  python tests/test_credential_dump.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.core.finding import VULN_SQLI, Evidence, Finding  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.verify.exploit import UnionExploitBuilder, attach_exploit  # noqa: E402

PORT = 8794
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ensure():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()


def _sqli_finding():
    return Finding(
        VULN_SQLI,
        {"url": f"{_BASE}/search?q=apple", "method": "GET", "param": "q", "kind": "query"},
        "error-based", 0.9,
        Evidence(request="GET /search [q]",
                 detail={"signals": {"error-based": {"errors": ["sqlite", "syntax error"]}}}))


def test_dump_table_extracts_credential_pairs():
    _ensure()
    t = InjectionTarget(url=f"{_BASE}/search?q=apple", param="q", kind="query")
    dumped = UnionExploitBuilder().dump_table(None, t, "SQLite")
    assert dumped and dumped.get("confirmed"), dumped
    assert (dumped.get("table") or "").lower() == "users", dumped.get("table")
    sample = dumped.get("sample") or ""
    # 식별자+비밀번호 쌍(이메일:비번)으로 실제 자격증명이 추출됨
    assert "alice@example.com:pw-alice" in sample, sample
    assert "bob@example.com:pw-bob" in sample, sample


def test_attach_exploit_surfaces_credentials():
    _ensure()
    f = _sqli_finding()
    ex = attach_exploit(f, session=None)
    assert ex and ex.confirmed, ex
    ge = f.evidence.detail.get("grounded_exploit")
    assert ge and ge.get("confirmed"), ge
    assert (ge.get("table") or "").lower() == "users", ge
    assert "pw-alice" in (ge.get("sample") or ""), ge.get("sample")
    assert ge.get("curl"), "완성형 PoC curl 누락"


def test_safe_endpoint_no_dump():
    _ensure()
    t = InjectionTarget(url=f"{_BASE}/product_safe?id=1", param="id", kind="query")
    assert UnionExploitBuilder().dump_table(None, t, "SQLite") is None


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
