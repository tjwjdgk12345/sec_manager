"""오케스트레이터 통합 관리 테스트 — IDOR + 완성형 익스플로잇을 오케스트레이터가 직접 관리.

기존엔 XSS/SQLi 만 오케스트레이터가 돌리고 IDOR·익스플로잇은 별도였다. 이제:
  - path_id 입력 지점 + 인증 컨텍스트 2개 → 오케스트레이터가 IDOR 수행
  - 확인된 SQLi → 완성형 UNION 익스플로잇 자동 부착(run_exploit)

브라우저 불필요(HTTP). 단독 실행:  python tests/test_orchestrator_integrated.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.detectors.idor import IDORDetector  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.recon.auth import login_http  # noqa: E402
from src.recon.profile import InputPoint  # noqa: E402

PORT = 8786
_BASE = f"http://127.0.0.1:{PORT}"
_SERVER = None


def _ensure():
    global _SERVER
    if _SERVER is None:
        _SERVER = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SERVER.serve_forever, daemon=True).start()


class _Profile:
    def __init__(self, points):
        self.input_points = points


def test_orchestrator_manages_idor():
    _ensure()
    a = login_http(f"{_BASE}/api/login", "alice@example.com", "pw-alice")
    b = login_http(f"{_BASE}/api/login", "bob@example.com", "pw-bob")
    prof = _Profile([InputPoint(kind="path_id", method="GET",
                                location="/api/profile/{id}", param="seg[2]=1",
                                vuln_hint=["idor"])])
    orch = ScanOrchestrator(detectors={}, idor_detector=IDORDetector(),
                            auth_contexts=[a, b], verbose=False)
    rep = orch.run(None, prof, _BASE)
    assert any(f.vuln_type == "idor" for f in rep.findings), rep.findings


def test_orchestrator_attaches_exploit_to_sqli():
    _ensure()
    prof = _Profile([InputPoint(kind="query", method="GET", location="/product",
                                param="id", vuln_hint=["sqli"])])
    orch = ScanOrchestrator(detectors={"sqli": SQLiDetector(try_time_based=False)},
                            run_exploit=True, verbose=False)
    rep = orch.run(None, prof, _BASE)
    sqli = [f for f in rep.findings if f.vuln_type == "sqli"]
    assert sqli, "SQLi 미탐지"
    ge = (sqli[0].evidence.detail or {}).get("grounded_exploit")
    assert ge and ge.get("confirmed") and "products" in (ge.get("extracted") or ""), ge


def test_credential_to_targeted_login_chain():
    """자율 체인: 검색 SQLi 덤프로 얻은 유저 이메일을 로그인 SQLi 타깃 로그인에 자동
    공급(login_as 미지정) → 특정 유저(alice/bob)로 비밀번호 없이 로그인 확정."""
    _ensure()
    prof = _Profile([
        InputPoint(kind="query", method="GET", location="/search", param="q",
                   vuln_hint=["sqli"]),
        InputPoint(kind="json_body", method="POST", location="/api/login",
                   param="email", vuln_hint=["sqli"],
                   body_example={"email": "probe@example.com", "password": "x"}),
    ])
    orch = ScanOrchestrator(detectors={"sqli": SQLiDetector(try_time_based=False)},
                            run_exploit=True, verbose=False)  # login_as 없음 — 자율
    rep = orch.run(None, prof, _BASE)
    login = next((f for f in rep.findings
                  if f.vuln_type == "sqli" and f.location.get("kind") == "json_body"), None)
    assert login is not None, "로그인 SQLi 미탐지"
    victims = {e.get("victim")
               for e in (login.evidence.detail or {}).get("targeted_auth_bypass", [])}
    assert "alice@example.com" in victims and "bob@example.com" in victims, victims


def test_no_idor_without_auth_contexts():
    _ensure()
    # 인증 컨텍스트 없으면 path_id 는 IDOR 수행 안 함(기존 동작 유지)
    prof = _Profile([InputPoint(kind="path_id", method="GET",
                                location="/api/profile/{id}", param="seg", vuln_hint=["idor"])])
    orch = ScanOrchestrator(detectors={}, idor_detector=IDORDetector(), verbose=False)
    rep = orch.run(None, prof, _BASE)
    assert not rep.findings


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
