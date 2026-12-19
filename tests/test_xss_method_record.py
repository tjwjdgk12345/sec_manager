"""XSS/SQLi finding 이 주입 대상의 실제 HTTP 메서드·kind 를 기록하는지(과거 "GET" 하드코딩 버그)."""
from src.agents import multiagent as MA
from src.detectors.base import InjectionTarget

_VERDICT = {"vulnerable": True, "signal": "executed", "source": "atom", "reason": "r"}


def test_target_method_uses_explicit_method():
    t = InjectionTarget(url="http://h/sqli_6.php", param="title", method="post", kind="form")
    assert MA._target_method(t) == "POST"


def test_target_method_form_kinds_default_post():
    for kind in ("form", "form_body"):
        t = InjectionTarget(url="http://h/x.php", param="p", method="", kind=kind)
        assert MA._target_method(t) == "POST"


def test_target_method_query_defaults_get():
    t = InjectionTarget(url="http://h/x.php?p=1", param="p", method="", kind="query")
    assert MA._target_method(t) == "GET"
    t2 = InjectionTarget(url="http://h/x.php", param="User-Agent", method="GET", kind="header")
    assert MA._target_method(t2) == "GET"


def test_llm_finding_records_post_and_kind():
    t = InjectionTarget(url="http://h/sqli_6.php", param="title", method="POST", kind="form")
    f = MA._llm_finding("xss", t.url, MA._target_method(t), t.param, _VERDICT, t.kind)
    assert f.location["method"] == "POST"
    assert f.location["kind"] == "form"
    assert f.evidence.request.startswith("POST ")


def test_llm_finding_without_kind_is_unchanged():
    f = MA._llm_finding("xss", "http://h/x.php", "GET", "p", _VERDICT)
    assert f.location == {"url": "http://h/x.php", "method": "GET", "param": "p"}
