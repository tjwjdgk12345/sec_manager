"""교차공유 테스트 — SQLi 전문가 발견(이메일) → 로그인 전문가가 소비(그 유저로 로그인).

dump_fn/login_fn 주입으로 오프라인. (실제론 attach_exploit + attach_targeted_auth_bypass)
단독 실행:  python tests/test_cross_share.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.coordinator import SharedState  # noqa: E402
from src.agents.guided_runner import cross_share  # noqa: E402
from src.core.finding import VULN_SQLI, VULN_XSS, Evidence, Finding  # noqa: E402


def _sqli(url, param, kind):
    return Finding(VULN_SQLI, {"url": url, "param": param, "kind": kind},
                   "error-based", 0.9, Evidence())


def test_extract_and_consume():
    search = _sqli("/rest/products/search", "q", "query")
    login = _sqli("/rest/user/login", "email", "json_body")
    shared = SharedState()
    dump = (lambda f: {"emails": ["admin@juice-sh.op", "jim@juice-sh.op"]}
            if f.location["param"] == "q" else {"emails": []})
    calls = []
    def login_fn(f, emails):
        calls.append((f.location["param"], tuple(emails)))
        return [("admin@juice-sh.op", "payload")]
    cross_share([search, login], shared, dump_fn=dump, login_fn=login_fn)
    assert {"admin@juice-sh.op", "jim@juice-sh.op"} <= shared.emails, shared.emails
    # 로그인 SQLi(json_body)에만 소비 시도
    assert calls == [("email", ("admin@juice-sh.op", "jim@juice-sh.op"))], calls
    assert any("로그인 확정" in n for n in shared.notes), shared.notes


def test_no_sqli_noop():
    xss = Finding(VULN_XSS, {"url": "/x", "param": "q", "kind": "query"},
                  "reflected-executed", 0.9, Evidence())
    shared = SharedState()
    cross_share([xss], shared, dump_fn=lambda f: {"emails": ["x@y"]},
                login_fn=lambda f, e: None)
    assert shared.emails == set() and shared.notes == []   # SQLi 없으면 아무것도


def test_emails_but_no_login_target():
    # 이메일은 발견됐지만 로그인 SQLi(json_body)가 없으면 소비 없음
    search = _sqli("/search", "q", "query")
    shared = SharedState()
    cross_share([search], shared, dump_fn=lambda f: {"emails": ["a@b"]},
                login_fn=lambda f, e: [("a@b", "p")])
    assert shared.emails == {"a@b"} and not any("로그인 확정" in n for n in shared.notes)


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
