"""검증 단계 재프로브(src/verify/reprobe.py) — 가짜 바운드 도구로 결정론 재현 규칙만 검사(네트워크 없음)."""
from src.agent.tools import ToolRegistry
from src.agents import multiagent as MA
from src.core.finding import Evidence, Finding
from src.verify import reprobe as RP


def _finding(vuln, signal="", verdict=None):
    return Finding(vuln_type=vuln, location={"url": "http://t/x", "method": "GET", "param": "q"},
                   signal=signal, confidence=0.5,
                   evidence=Evidence(detail={"llm_verdict": verdict or {}}))


def _sql_reg(fn):
    reg = ToolRegistry()

    @reg.register(name="sql_probe", description="", parameters={
        "type": "object", "properties": {"value": {"type": "string"},
                                          "raw_encoded": {"type": "boolean"}}})
    def sql_probe(value, raw_encoded=False):
        return fn(value)
    return reg


def _xss_reg(fn):
    reg = ToolRegistry()

    @reg.register(name="xss_probe", description="", parameters={
        "type": "object", "properties": {"prefix": {"type": "string"}}})
    def xss_probe(prefix):
        return fn(prefix)
    return reg


def _idor_reg(rows):
    reg = ToolRegistry()

    @reg.register(name="http_as", description="", parameters={
        "type": "object", "properties": {"account": {"type": "string"}}})
    def http_as(account):
        return {"account": account, **rows[account]}
    return reg


def test_sqli_db_error_reproduces():
    def probe(v):
        err = "you have an error in your sql syntax" if "'" in v else None
        return {"value": v, "status": 200, "length": 1000, "db_error": err, "elapsed_ms": 5}
    res = RP.reprobe_sqli(_sql_reg(probe), _finding("sqli", "db_error", {"signal": "db_error"}))
    assert res["ok"] and res["oracle"] == "db_error"


def test_sqli_not_reproduced_when_every_oracle_negative():
    def probe(v):
        return {"value": v, "status": 200, "length": 1000, "db_error": None, "elapsed_ms": 5}
    res = RP.reprobe_sqli(_sql_reg(probe), _finding("sqli", "db_error", {"signal": "db_error"}))
    assert not res["ok"] and "미재현" in res["note"]


def test_sqli_boolean_uses_pair_recorded_at_detection():
    tp, fp = "x') OR ('a'='a", "x') OR ('a'='b"
    def probe(v):
        n = 5000 if v == tp else 300       # 참(OR 항진)만 전체 반환, 거짓·기준은 빈 결과
        return {"value": v, "status": 200, "length": n, "db_error": None, "elapsed_ms": 5}
    res = RP.reprobe_sqli(_sql_reg(probe), _finding(
        "sqli", "boolean-diff", {"signal": "boolean-diff", "bool_pair": [tp, fp]}))
    assert res["ok"] and res["oracle"] == "boolean"


def test_boolean_pair_rescue_reports_pair():
    tp, fp = MA._OR_PAIRS[0][1], MA._OR_PAIRS[0][2]
    def probe(v):
        return {"value": v, "status": 200, "length": 5000 if v == tp else 300,
                "db_error": None, "elapsed_ms": 5}
    found: dict = {}
    sig, _ = MA._boolean_pair_rescue(_sql_reg(probe), "", False, use_llm=False, found=found)
    assert sig == "boolean-diff" and found["pair"] == [tp, fp]


def test_xss_reprobe_retries_winning_prefix_first():
    calls = []
    def probe(p):
        calls.append(p)
        return {"prefix": p, "reflected": True, "dom_parsed": True, "executed": p == "</b>"}
    f = _finding("xss", "executed", {"_sink": [{"prefix": "</b>", "executed": True}]})
    res = RP.reprobe_xss(_xss_reg(probe), f)
    assert res["ok"] and calls == ["</b>"]


def test_xss_reprobe_fails_without_execution():
    def probe(p):
        return {"prefix": p, "reflected": True, "dom_parsed": False, "executed": False}
    res = RP.reprobe_xss(_xss_reg(probe), _finding("xss", "executed"))
    assert not res["ok"]


def test_idor_reprobe_requires_atom_cross_access():
    ok_rows = {"attacker": {"status": 200, "length": 500, "body_excerpt": "victim-data"},
               "victim": {"status": 200, "length": 505, "body_excerpt": "victim-data"},
               "anon": {"status": 401, "length": 20, "body_excerpt": "no"},
               "owner": {"status": 200, "length": 480, "body_excerpt": "attacker-data"}}
    assert RP.reprobe_idor(_idor_reg(ok_rows), _finding("idor"))["ok"]
    public = dict(ok_rows, anon={"status": 200, "length": 505, "body_excerpt": "victim-data"})
    assert not RP.reprobe_idor(_idor_reg(public), _finding("idor"))["ok"]


def test_attach_writes_detail_and_handles_missing_tools():
    f = _finding("xss", "executed")
    RP.attach([f], "xss", None)
    assert f.evidence.detail["reprobe"]["ok"] is False
