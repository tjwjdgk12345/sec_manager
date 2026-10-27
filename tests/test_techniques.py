"""기법 레지스트리 + 선택기 테스트 (하이브리드). 브라우저/LLM 불필요.

- 레지스트리가 상황에 맞는 기법만 '적용 가능'으로 고르는가
- 선택기가 (LLM 없이도) 기법을 시도해 결정론 검증으로 성공 판정하는가
- 성공 시 finding 에 완성형 PoC 가 기록되는가
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.techniques.registry import TechniqueRegistry  # noqa: E402
from src.techniques.selector import TechniqueSelector  # noqa: E402

PORT = 8782
_BASE = f"http://127.0.0.1:{PORT}"
_SRV = None


def _ensure():
    global _SRV
    if _SRV is None:
        _SRV = QuietServer(("127.0.0.1", PORT), Handler)
        threading.Thread(target=_SRV.serve_forever, daemon=True).start()


def _sqli_finding(url, param, kind="query", method="GET", body=None):
    t = InjectionTarget(url=url, param=param, kind=kind, method=method, body_template=body)
    f = SQLiDetector(try_time_based=False).run(None, t)
    return f[0] if f else None


def test_registry_applicable_login_vs_search():
    _ensure()
    login = _sqli_finding(f"{_BASE}/api/login", "email", "json_body", "POST",
                          {"email": "t@t.com", "password": "x"})
    reg = TechniqueRegistry()
    names = {t.name for t in reg.applicable(login)}
    assert "auth_bypass" in names, names          # 로그인류엔 인증우회 적용
    search = _sqli_finding(f"{_BASE}/product?id=1", "id")
    names2 = {t.name for t in reg.applicable(search)}
    assert "auth_bypass" not in names2 and "union_extract" in names2, names2


def test_selector_exploits_search_union():
    _ensure()
    f = _sqli_finding(f"{_BASE}/product?id=1", "id")
    res = TechniqueSelector().exploit(f)   # client=None → 결정론 순서
    # union_dump(체이닝) 또는 union_extract 로 데이터 추출 성공
    assert res.success and res.technique in ("union_dump", "union_extract"), res
    cp = f.evidence.detail.get("complete_poc") or {}
    blob = f"{cp.get('tables','')}{cp.get('extracted','')}"
    assert "users" in blob or "products" in blob, cp


def test_chaining_dumps_credentials():
    """체이닝: /product 주입으로 users 테이블 컬럼·행까지 단계적으로 덤프."""
    _ensure()
    from src.techniques.registry import TechniqueRegistry
    f = _sqli_finding(f"{_BASE}/product?id=1", "id")
    t = TechniqueRegistry().by_name("union_dump")
    res = t.attempt(f)
    assert res.success and res.poc.get("table") == "users", res
    assert "email" in (res.poc.get("columns") or ""), res.poc
    assert "@example.com" in (res.poc.get("sample") or ""), res.poc


def test_selector_exploits_login_authbypass():
    _ensure()
    f = _sqli_finding(f"{_BASE}/api/login", "email", "json_body", "POST",
                      {"email": "t@t.com", "password": "x"})
    res = TechniqueSelector().exploit(f)
    assert res.success and res.technique == "auth_bypass", res


def test_blind_succeeds_where_union_fails_on_hidden_errors():
    """에러 숨김·결과 미반영 타깃(/product_blind): UNION 은 실패, 블라인드가 성공.

    블라인드 기법 등록이 '하드닝 타깃' 커버리지를 실제로 넓힘을 보인다.
    (결정론 성공 판정: 글자가 실제 복원돼야 success)
    """
    _ensure()
    from src.core.finding import Evidence, Finding, VULN_SQLI
    from src.verify.exploit import UnionExploitBuilder, detect_db_engine

    def mkf():
        return Finding(VULN_SQLI, {"url": f"{_BASE}/product_blind", "param": "id",
                                   "kind": "query", "method": "GET"},
                       "boolean-based", 0.8, Evidence())

    # UNION 단독은 실패(에러 경계·반영 둘 다 없음)
    ub = UnionExploitBuilder().build(
        None, InjectionTarget(url=f"{_BASE}/product_blind", param="id", kind="query"),
        detect_db_engine(mkf()))
    assert not ub.confirmed, "에러 숨김 타깃에서 UNION 이 confirmed 되면 안 됨"

    # 레지스트리(블라인드 포함)는 성공 — 실제 값 복원까지
    f = mkf()
    res = TechniqueSelector().exploit(f)
    assert res.success and res.technique == "blind_boolean", res
    poc = f.evidence.detail.get("complete_poc") or {}
    assert "users" in (poc.get("tables") or ""), poc
    assert "@example.com" in (poc.get("sample_user") or ""), poc


def test_xss_weaponize_surfaces_complete_poc():
    """#2: 브라우저 실행 확인된 XSS Finding → xss_weaponize 로 완성형 표면화.
    실행 미확인(reflected-parsed)은 적용 제외(완성형 불가)."""
    from src.core.finding import Evidence, Finding, VULN_XSS

    executed = Finding(
        VULN_XSS, {"url": "http://x/reflect", "method": "GET", "param": "q"},
        "reflected-executed", 0.95,
        Evidence(detail={"complete_poc": {"type": "xss", "browser_url": "http://x/reflect?q=...",
                                          "weaponized": "<img src=x onerror=...>"}}))
    res = TechniqueSelector().exploit(executed)
    assert res.success and res.technique == "xss_weaponize", res
    assert executed.evidence.detail["complete_poc"].get("weaponized"), res

    parsed = Finding(
        VULN_XSS, {"url": "http://x/reflect", "method": "GET", "param": "q"},
        "reflected-parsed", 0.8, Evidence(detail={}))
    res2 = TechniqueSelector().exploit(parsed)
    assert not res2.success, res2   # 실행 미확인 → 완성형 기법 없음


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
