"""무-LLM 사전프로브 우선순위(WVA_ORCH_PRIOR=probe) — 순수 채점·정렬만 검사(네트워크 없음).

- _probe_score_for: 취약점별 신호 가중(SQLi↔오류/상태/길이, XSS↔미이스케이프 반사) 분리 확인.
- Blackboard.open_tasks: prior=probe 에서 같은 취약점 안 probe_score 높은 과제가 먼저 오는지.
"""
import os

from src.agents import multiagent as MA
from src.agents.blackboard import Blackboard, Task


def test_probe_score_sqli_signals():
    # SQLi 는 오류/상태/길이만 가중, 반사는 무시.
    assert MA._probe_score_for("sqli", {"db_error_new": True}) == 4.0
    assert MA._probe_score_for("sqli", {"status_changed": True}) == 2.0
    assert MA._probe_score_for("sqli", {"len_delta": 0.5}) == 1.0
    assert MA._probe_score_for("sqli", {"len_delta": 0.01}) == 0.0
    # 반사 신호는 SQLi 점수에 영향 없음(신호 혼선 제거).
    assert MA._probe_score_for("sqli", {"reflected_raw": True, "reflected": True}) == 0.0
    # 합산.
    assert MA._probe_score_for(
        "sqli", {"db_error_new": True, "status_changed": True, "len_delta": 0.9}) == 7.0


def test_probe_score_xss_signals():
    # XSS 는 반사만 가중, 오류/상태는 무시.
    assert MA._probe_score_for("xss", {"reflected_raw": True}) == 4.0
    assert MA._probe_score_for("xss", {"reflected": True}) == 1.0          # 이스케이프 반사=약
    assert MA._probe_score_for("xss", {"reflected_raw": True, "reflected": True}) == 4.0  # raw 우선
    assert MA._probe_score_for("xss", {"db_error_new": True, "status_changed": True}) == 0.0


def test_probe_score_idor_and_empty():
    assert MA._probe_score_for("idor", {"db_error_new": True, "reflected_raw": True}) == 0.0
    assert MA._probe_score_for("sqli", {}) == 0.0
    assert MA._probe_score_for("xss", {}) == 0.0


class _T:
    def __init__(self, url="http://t/x", param="p", kind="query", method="GET"):
        self.url, self.param, self.kind, self.method = url, param, kind, method


def test_probe_observe_signals_no_network(monkeypatch):
    # _probe_send 를 가짜로 대체(네트워크 없음). 변형값에만 DB오류+미이스케이프 반사가 나오게.
    base_mark = MA._PROBE_MARK
    bracket = f"<x{MA._PROBE_SALT}>"

    def fake_send(t, value, cookies):
        if bracket in value:                      # 변형값
            return 500, f"ok {base_mark} {bracket} you have an error in your sql syntax"
        return 200, f"ok {base_mark}"             # 기준값(반사만, 오류 없음)
    monkeypatch.setattr(MA, "_probe_send", fake_send)
    obs = MA._probe_observe(_T(), None)
    assert obs["db_error_new"] is True            # 변형에만 오류
    assert obs["status_changed"] is True          # 200→500
    assert obs["reflected"] is True               # 마커 반사
    assert obs["reflected_raw"] is True           # 꺾쇠 미이스케이프
    # 이 관측으로 SQLi 는 높게(오류+상태), XSS 도 높게(raw 반사).
    assert MA._probe_score_for("sqli", obs) >= 6.0
    assert MA._probe_score_for("xss", obs) == 4.0


def test_probe_observe_escaped_reflection(monkeypatch):
    # 반사는 되나 꺾쇠가 HTML 인코딩됨 → reflected_raw=False(XSS 약신호).
    base_mark = MA._PROBE_MARK

    def fake_send(t, value, cookies):
        return 200, f"ok {base_mark} &lt;x&gt;"   # 인코딩된 반사
    monkeypatch.setattr(MA, "_probe_send", fake_send)
    obs = MA._probe_observe(_T(), None)
    assert obs["reflected"] is True
    assert obs["reflected_raw"] is False
    assert MA._probe_score_for("xss", obs) == 1.0
    assert MA._probe_score_for("sqli", obs) == 0.0


def test_probe_observe_dead_endpoint(monkeypatch):
    monkeypatch.setattr(MA, "_probe_send", lambda t, v, c: (None, ""))
    assert MA._probe_observe(_T(), None) == {}


def test_disp_url_masking():
    from src.agents import blackboard as BB
    prev = dict(os.environ)
    try:
        os.environ.pop("WVA_MASK_URLS", None)
        assert BB._disp_url("http://h/sqli_1.php?title=x") == "/sqli_1.php?title=x"  # 비마스킹
        os.environ["WVA_MASK_URLS"] = "1"
        m = BB._disp_url("http://h/sqli_1.php?title=x")
        assert m.startswith("ep") and "sqli_1" not in m                              # 파일명 숨김
        # 결정론: 같은 URL → 같은 토큰, 다른 URL → 다른 토큰.
        assert m == BB._disp_url("http://h/sqli_1.php?title=x")
        assert m != BB._disp_url("http://h/xss_2.php?name=y")
        os.environ["WVA_MASK_URLS"] = "0"
        assert BB._disp_url("http://h/sqli_1.php?title=x") == "/sqli_1.php?title=x"  # 0=끔
    finally:
        os.environ.clear(); os.environ.update(prev)


def _task(vuln, url, score):
    t = Task(vuln=vuln, url=url, param="p")
    t.probe_score = score
    return t


def test_open_tasks_probe_orders_by_score_within_vuln():
    bb = Blackboard()
    # 같은 취약점(sqli) 세 과제: 점수 1 < 5 < 9.
    bb.add_plan_task(_task("sqli", "http://t/a", 1.0))
    bb.add_plan_task(_task("sqli", "http://t/b", 9.0))
    bb.add_plan_task(_task("sqli", "http://t/c", 5.0))
    prev = dict(os.environ)
    os.environ["WVA_ORCH_PRIORITIZE"] = "1"
    os.environ["WVA_ORCH_PRIOR"] = "probe"
    os.environ.pop("WVA_ORCH_BANDIT", None)
    try:
        order = [t.url for t in bb.open_tasks()]
    finally:
        os.environ.clear(); os.environ.update(prev)
    # 높은 점수(b=9)가 먼저, 낮은 점수(a=1)가 마지막.
    assert order.index("http://t/b") < order.index("http://t/c") < order.index("http://t/a")


def test_open_tasks_probe_round_robins_across_vulns():
    bb = Blackboard()
    bb.add_plan_task(_task("sqli", "http://t/s1", 9.0))
    bb.add_plan_task(_task("sqli", "http://t/s2", 8.0))
    bb.add_plan_task(_task("xss", "http://t/x1", 1.0))
    prev = dict(os.environ)
    os.environ["WVA_ORCH_PRIORITIZE"] = "1"
    os.environ["WVA_ORCH_PRIOR"] = "probe"
    os.environ.pop("WVA_ORCH_BANDIT", None)
    try:
        order = [t.url for t in bb.open_tasks()]
    finally:
        os.environ.clear(); os.environ.update(prev)
    # 라운드로빈: 낮은 점수 xss(x1)라도 두 번째 sqli(s2)보다 앞(한 클래스 독점 방지).
    assert order[0] == "http://t/s1"
    assert order.index("http://t/x1") < order.index("http://t/s2")
