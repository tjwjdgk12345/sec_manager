"""LLM 스캔 라우터 테스트 — Ollama/브라우저 불필요(가짜 LLM 클라이언트).

검증:
  - LLM 불가 시 결정론(hint 기반) 순서로 폴백
  - LLM 제안을 등록 탐지기로 검증(미등록 탐지기 제외)
  - LLM 이 누락한 지점은 뒤에 덧붙여 커버리지 유지
  - 오케스트레이터가 계획 순서를 따르고 budget 이 실제 컷 (우선순위 실행)

단독 실행:  python tests/test_scan_router.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.agent.scan_router import LLMScanRouter  # noqa: E402
from src.core.finding import VULN_SQLI  # noqa: E402
from src.recon.profile import InputPoint  # noqa: E402


class _FakeClient:
    """OllamaClient 흉내: chat() 이 고정 content 를 돌려준다."""
    def __init__(self, content: str, available: bool = True) -> None:
        self._content = content
        self._available = available

    def is_available(self) -> bool:
        return self._available

    def chat(self, messages):
        return type("R", (), {"content": self._content})()


def _points():
    return [
        InputPoint(kind="query", method="GET", location="/a", param="q",
                   vuln_hint=["sqli"]),
        InputPoint(kind="query", method="GET", location="/b", param="q",
                   vuln_hint=["xss", "sqli"]),
    ]


def test_fallback_when_unavailable():
    r = LLMScanRouter(client=_FakeClient("", available=False))
    plan = r.plan(_points(), ["xss", "sqli"])
    assert [ip.location for ip, _ in plan] == ["/a", "/b"]        # 원래 순서
    assert plan[1][1] == ["xss", "sqli"]                          # hint 기반


def test_llm_reorders_and_drops_unregistered():
    content = '{"plan":[{"index":1,"detectors":["xss","idor"]},{"index":0,"detectors":["sqli"]}]}'
    r = LLMScanRouter(client=_FakeClient(content))
    plan = r.plan(_points(), ["xss", "sqli"])
    assert [ip.location for ip, _ in plan] == ["/b", "/a"]        # LLM 우선순위
    assert plan[0][1] == ["xss"]                                  # idor(미등록) 제외


def test_missing_index_appended_for_coverage():
    content = '{"plan":[{"index":1,"detectors":["xss"]}]}'       # index 0 누락
    r = LLMScanRouter(client=_FakeClient(content))
    plan = r.plan(_points(), ["xss", "sqli"])
    locs = [ip.location for ip, _ in plan]
    assert locs == ["/b", "/a"]                                  # 누락분 뒤에 덧붙음
    assert plan[1][1] == ["sqli"]                                # /a 는 hint 기반


class _CapturingClient:
    """chat() 에 들어온 메시지를 저장 — 라우팅 프롬프트에 어떤 신호가 실리는지 검증용."""
    def __init__(self) -> None:
        self.seen = ""

    def is_available(self) -> bool:
        return True

    def chat(self, messages):
        self.seen = "\n".join(m.get("content", "") for m in messages)
        return type("R", (), {"content": '{"plan":[]}'})()


def test_router_context_includes_rich_signal():
    # 라우터는 단순 kind/param 을 넘어 method/관찰값/본문필드를 LLM 에 줘야(상황 인지)
    c = _CapturingClient()
    pts = [InputPoint(kind="json_body", method="POST", location="/login", param="email",
                      vuln_hint=["sqli"], example_value="a@b.com",
                      body_example={"email": "a@b.com", "password": "pw"})]
    LLMScanRouter(client=c).plan(pts, ["sqli"])
    assert "method=POST" in c.seen, c.seen
    assert "observed=" in c.seen and "a@b.com" in c.seen, c.seen
    assert "body_fields=" in c.seen and "password" in c.seen, c.seen


def test_bounding_excludes_dead_points_from_llm():
    # 죽은 빈-param 엔드포인트(hint 없음)는 LLM 프롬프트에서 제외(오케스트레이터가 어차피 스킵)
    c = _CapturingClient()
    pts = [InputPoint(kind="api_param", method="GET", location="/dead", param="",
                      vuln_hint=[]),
           InputPoint(kind="query", method="GET", location="/live", param="q",
                      vuln_hint=["sqli"])]
    LLMScanRouter(client=c).plan(pts, ["sqli"])
    assert "/live" in c.seen and "/dead" not in c.seen, c.seen


def test_bounding_caps_but_keeps_coverage():
    # 상한을 넘는 스캔가능 점: LLM 에는 상한만, 나머지는 결정론 꼬리로 붙어 커버리지 유지
    c = _CapturingClient()  # chat → '{"plan":[]}' (LLM 이 아무 것도 정렬 안 함)
    pts = [InputPoint(kind="query", method="GET", location=f"/p{i}", param="q",
                      vuln_hint=["sqli"]) for i in range(10)]
    plan = LLMScanRouter(client=c, max_llm_points=3).plan(pts, ["sqli"])
    assert "/p0" in c.seen and "/p2" in c.seen and "/p9" not in c.seen, c.seen  # 프롬프트는 3개만
    locs = {ip.location for ip, _ in plan}
    assert locs == {f"/p{i}" for i in range(10)}, locs       # 그래도 10개 전부 스캔(커버리지)


def test_order_trace_records_scan_index():
    # order_trace: 각 finding 이 '몇 번째 스캔'에 발견됐는지(라우팅 효율 측정 기반)
    from src.core.finding import Evidence, Finding

    class _Det:
        vuln_type = VULN_SQLI
        def run(self, session, target):
            return [Finding(vuln_type=VULN_SQLI, location={"url": target.url, "param": "q"},
                            signal="error-based", confidence=0.9, evidence=Evidence())]

    orch = ScanOrchestrator(detectors={"sqli": _Det()}, budget=Budget(max_scans=5), verbose=False)
    profile = type("P", (), {"input_points": _points()})()
    rep = orch.run(session=None, profile=profile, base_url="http://x")
    assert rep.order_trace, "order_trace 가 비어있음"
    assert all("at_scan" in t and "vuln" in t for t in rep.order_trace)
    assert rep.order_trace[0]["at_scan"] >= 1


# --- 오케스트레이터가 계획 순서를 따르는지 (예산 내 우선순위 실행) ----------

class _RecordingDetector:
    vuln_type = VULN_SQLI

    def __init__(self) -> None:
        self.scanned: list[str] = []

    def run(self, session, target):
        self.scanned.append(target.url)
        return []


class _FixedRouter:
    def plan(self, input_points, detector_names):
        # /b 를 먼저 스캔하도록 우선순위 지정
        order = sorted(input_points, key=lambda ip: ip.location, reverse=True)
        return [(ip, ["sqli"]) for ip in order]


def test_orchestrator_follows_plan_under_budget():
    det = _RecordingDetector()
    orch = ScanOrchestrator(detectors={"sqli": det},
                            budget=Budget(max_scans=1), router=_FixedRouter(),
                            verbose=False)
    profile = type("P", (), {"input_points": _points()})()
    orch.run(session=None, profile=profile, base_url="http://x")
    assert det.scanned == ["http://x/b"]                         # 우선순위 1건만 (예산 컷)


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
