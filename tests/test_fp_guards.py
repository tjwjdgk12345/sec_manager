"""2026-12-20 재실험 FP 대책 회귀 테스트.

- IDOR longtail 코드 거부권: 공개 데이터(미인증도 200+피해자와 유사)·자기객체 동일이면 투표 없이 기각.
- 흐름 게이트: 읽기-확인 없는 응답 에코(body-idor-echo)는 확정하지 않고 near-miss 로 내린다.
"""
from src.agents import multiagent as MA
from src.core.finding import Evidence, Finding


def _o(acc, status, length, body="x"):
    return {"account": acc, "status": status, "length": length, "body_excerpt": body}


def test_veto_public_data():
    sink = [_o("attacker", 200, 500, "a"), _o("victim", 200, 505, "v"),
            _o("anon", 200, 500, "a"), _o("owner", 200, 300, "o")]
    assert "공개" in MA._idor_hard_veto(sink)


def test_veto_own_same():
    sink = [_o("attacker", 200, 500, "v"), _o("victim", 200, 500, "v"),
            _o("anon", 401, 20, "-"), _o("owner", 200, 500, "v")]
    assert "own" in MA._idor_hard_veto(sink)


def test_no_veto_when_guards_hold():
    sink = [_o("attacker", 200, 500, "v"), _o("victim", 200, 505, "v"),
            _o("anon", 401, 20, "-"), _o("owner", 200, 480, "o")]
    assert MA._idor_hard_veto(sink) == ""


def test_judge_verdict_veto_skips_vote(monkeypatch):
    called = {"n": 0}

    def fake_vote(*a, **k):
        called["n"] += 1
        return {"vulnerable": True, "signal": "cross-access", "reason": "llm"}

    monkeypatch.setattr(MA, "_llm_vote", fake_vote)
    monkeypatch.setattr(MA, "_JUDGE_MODE", "llm_scaffold")
    # 공개 데이터 + atom 음성(own 동일 아님·anon 200 유사) → 거부권으로 투표 자체가 없어야 함
    sink = [_o("attacker", 200, 500, "a"), _o("victim", 200, 505, "v"),
            _o("anon", 200, 500, "a"), _o("owner", 200, 300, "o")]
    v = MA._judge_verdict("idor", sink, None, "m", {}, False)
    assert v["vulnerable"] is False and called["n"] == 0


def _flow(sig):
    return Finding(vuln_type="idor",
                   location={"url": "http://t/api/BasketItems/9", "method": "PUT", "param": "quantity"},
                   signal=sig, confidence=0.6, evidence=Evidence(request="PUT", response_excerpt=""))


def test_echo_goes_to_near_miss(monkeypatch):
    monkeypatch.setattr(MA, "_NEAR_MISSES", [])
    out = MA._gate_flow_findings("idor", [_flow("body-idor-echo"), _flow("body-idor-verified")], False)
    assert [f.signal for f in out] == ["body-idor-verified"]
    assert [nm.signal for nm in MA._NEAR_MISSES] == ["echo-unverified"]


def test_reprobe_unreproduced_demoted(monkeypatch):
    from src.agents import orchestrated as OR
    from src.verify import reprobe as RP
    monkeypatch.setattr(MA, "_NEAR_MISSES", [])
    monkeypatch.setattr(OR, "_REPROBE", True)
    a, b, c = _flow("x"), _flow("y"), _flow("z")
    res = {id(a): RP._res(True, "o", "ok"), id(b): RP._res(False, "", "미재현"),
           id(c): RP._res(False, "", "오류", ran=False)}

    def fake_attach(fs, vuln, raw, verbose):
        for f in fs:
            f.evidence.detail["reprobe"] = res[id(f)]
    monkeypatch.setattr(RP, "attach", fake_attach)
    fs = [a, b, c]
    OR._reprobe(fs, "idor", lambda: object(), False)
    assert fs == [a, c]                                  # 미재현만 강등, 오류는 유지
    assert [nm.signal for nm in MA._NEAR_MISSES] == ["reprobe-unreproduced"]
