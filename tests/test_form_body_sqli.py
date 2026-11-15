"""urlencoded 폼 본문(form_body) SQLi 탐지 + 배선 테스트 (브라우저 불필요).

고전적 폼 POST(application/x-www-form-urlencoded) 본문 필드가 SQL 에 결합되는 취약점을
HTTP 로 직접 본문을 실어 탐지한다. 입력 지점 종류를 query/json_body/header/cookie 너머
form_body 로 확장 — json_body 의 urlencoded 짝.

단독 실행:  python tests/test_form_body_sqli.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.browser.explorer import CrawlResult, FormInfo, InputField, PageProfile  # noqa: E402
from src.browser.network import NetworkProfile  # noqa: E402
from src.detectors.base import InjectionTarget, target_from_input_point  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.recon.profile import InputPoint, build_web_profile  # noqa: E402

PORT = 8789
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ensure():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()


def _target(path: str) -> InjectionTarget:
    return InjectionTarget(
        url=f"{_BASE}{path}", param="username", method="POST", kind="form_body",
        body_template={"username": "test@example.com", "password": "Passw0rd!"},
    )


def test_form_body_sqli_detected():
    _ensure()
    # 취약: urlencoded 본문 username 을 SQL 에 그대로 결합 → 오류/불리언 신호
    f = SQLiDetector(try_time_based=False).run(None, _target("/api/form_login"))
    assert f and f[0].signal in ("error-based", "boolean-based"), f
    assert f[0].location.get("kind") == "form_body", f[0].location


def test_form_body_safe_no_signal():
    _ensure()
    # 안전: 파라미터 바인딩 → 신호 없어야 함(오탐 0)
    assert not SQLiDetector(try_time_based=False).run(None, _target("/api/form_login_safe"))


def _profile_with_post_form():
    page = PageProfile(
        url="http://h/login", final_url="http://h/login", title="", depth=0,
        forms=[FormInfo(action="/api/form_login", method="POST",
                        inputs=[InputField(name="username", type="text"),
                                InputField(name="password", type="password"),
                                InputField(name="go", type="submit")])],
    )
    crawl = CrawlResult(seed="http://h/", scope_host="h",
                        pages={"http://h/login": page})
    return build_web_profile("http://h/", crawl, NetworkProfile(scope_host="h", requests=[]))


def test_profile_emits_form_body_for_post_form():
    prof = _profile_with_post_form()
    fb = [ip for ip in prof.input_points if ip.kind == "form_body"]
    names = {ip.param for ip in fb}
    assert names == {"username", "password"}, names  # 주입 대상은 값 필드만(submit은 타깃 아님)
    # 본문 틀엔 형제 필드 + **submit 버튼**(핸들러 게이트 통과용)이 담겨야. go(submit)=value.
    for ip in fb:
        assert set((ip.body_example or {})) == {"username", "password", "go"}, ip.body_example
        assert (ip.body_example or {}).get("go") == "submit"   # 버튼 value(없으면 'submit')
        assert ip.vuln_hint == ["sqli"], ip.vuln_hint


def test_form_points_are_xss_only():
    # form(브라우저 제출)은 이제 xss 전용 — 죽은 sqli 힌트 제거
    prof = _profile_with_post_form()
    forms = [ip for ip in prof.input_points if ip.kind == "form"]
    assert forms and all(ip.vuln_hint == ["xss"] for ip in forms), forms


def test_target_from_form_body_input_point():
    ip = InputPoint(kind="form_body", method="POST", location="/api/form_login",
                    param="username", vuln_hint=["sqli"],
                    body_example={"username": "a", "password": "b"})
    t = target_from_input_point(ip, "http://h/")
    assert t is not None and t.kind == "form_body" and t.method == "POST"
    assert t.body_template == {"username": "a", "password": "b"}, t.body_template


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
