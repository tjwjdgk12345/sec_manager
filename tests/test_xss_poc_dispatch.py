# -*- coding: utf-8 -*-
"""멀티에이전트 XSS executed finding 완성형 PoC 부착 회귀 테스트.

갭: scaffold/llm-probe 판정으로 생성된 XSS executed finding 이 complete_poc 를 안 실어
report 가 빈-param 제네릭 curl(`?entry=`)로 떨어졌다. _attach_xss_poc 가 실제 페이로드가 든
browser_url + 무기화 예시를 complete_poc(type=xss)로 부착해, report/html_report 의 XSS 전용
분기가 발화하도록 한다.
"""
from types import SimpleNamespace

from src.agents.multiagent import _attach_xss_poc, _xss_complete_poc
from src.core.finding import Evidence, Finding

URL = "http://localhost:8888/sqli_7.php"


def _mk(signal="executed", detail=None, vuln="xss"):
    return Finding(
        vuln_type=vuln,
        location={"url": URL, "method": "GET", "param": "entry"},
        signal=signal, confidence=0.5,
        evidence=Evidence(request=f"GET {URL} [entry]",
                          detail=detail if detail is not None else {}),
    )


def _t(kind="query", param="entry", url=URL):
    return SimpleNamespace(kind=kind, param=param, url=url, method="GET")


# --- _xss_complete_poc: 채널별 모양 ---------------------------------------

def test_query_poc_carries_payload_in_url():
    cp = _xss_complete_poc(_t(), "\"'>")
    assert cp["type"] == "xss"
    assert "entry=" in cp["browser_url"]
    # 핵심 회귀: param 이 빈 값이 아니라 실제 페이로드를 실어야 한다.
    assert cp["browser_url"].split("entry=", 1)[1] != ""
    assert "onerror" in cp["weaponized"]
    assert cp["note"]


def test_header_channel_describes_payload_not_url():
    cp = _xss_complete_poc(_t(kind="header", param="User-Agent"), "")
    assert cp["type"] == "xss"
    # 헤더 채널은 클릭 URL 로 재현 불가 → 채널·페이로드를 주석에 명시
    assert ("헤더" in cp["note"]) or ("User-Agent" in cp["note"])
    assert "onerror" in cp["weaponized"]


def test_path_self_uses_path_injection():
    cp = _xss_complete_poc(_t(kind="path_self", param=""), "\"'>")
    assert cp["type"] == "xss" and cp["browser_url"]


# --- _attach_xss_poc: 부착 규칙 -------------------------------------------

def test_attach_fills_executed_finding_from_sink():
    f = _mk(signal="executed",
            detail={"llm_verdict": {"_sink": [{"prefix": "\"'>", "executed": True},
                                              {"prefix": "x", "executed": False}]},
                    "judged_by": "scaffold"})
    _attach_xss_poc([f], _t())
    cp = f.evidence.detail.get("complete_poc")
    assert cp and cp["type"] == "xss"
    assert "entry=" in cp["browser_url"]
    assert not cp["browser_url"].rstrip().endswith("entry=")   # 빈 param 아님


def test_attach_falls_back_without_winning_prefix():
    f = _mk(signal="reflected-executed", detail={"llm_verdict": {"_sink": []}})
    _attach_xss_poc([f], _t())
    assert f.evidence.detail["complete_poc"]["type"] == "xss"


def test_attach_preserves_existing_complete_poc():
    pre = {"type": "xss", "browser_url": "KEEP", "weaponized": "w", "note": "n"}
    f = _mk(detail={"complete_poc": pre})
    _attach_xss_poc([f], _t())
    assert f.evidence.detail["complete_poc"]["browser_url"] == "KEEP"


def test_attach_skips_non_executed_signal():
    f = _mk(signal="reflected-parsed", detail={"llm_verdict": {"_sink": []}})
    _attach_xss_poc([f], _t())
    assert "complete_poc" not in f.evidence.detail


def test_attach_skips_non_xss_finding():
    f = _mk(signal="executed", vuln="sqli", detail={})
    _attach_xss_poc([f], _t())
    assert "complete_poc" not in f.evidence.detail
