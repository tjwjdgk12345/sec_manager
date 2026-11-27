# -*- coding: utf-8 -*-
"""PoC 충실도 회귀 — 멀티에이전트 경로가 complete_poc 없이 generic PoC 로 떨어져
IDOR(write=GET·세션 없음)·SQLi(generic ')로 재현이 깨지거나 오도되던 문제의 수정 검증.
(저장형 XSS 는 브라우저 세션 필요라 여기선 제외 — stored_xss.py 로직은 res.executed 가드.)
"""
from types import SimpleNamespace

from src.agents.multiagent import _idor_complete_poc, _idor_finding
from src.core.finding import VULN_SQLI, Evidence, Finding
from src.verify.poc import PoCRetriever

BEARER = SimpleNamespace(headers={"Authorization": "Bearer secret.jwt.token"})
COOKIE = SimpleNamespace(headers={"Cookie": "PHPSESSID=deadbeef; security=low"})


# --- _idor_complete_poc: method·본문·세션 플래그 ----------------------------

def test_write_idor_poc_carries_method_and_forged_body():
    cp = _idor_complete_poc("http://h/api/users/7", "PUT", BEARER, "권한검사 누락",
                            forged_field="role")
    assert cp["type"] == "body-idor"
    assert "-X PUT" in cp["curl"]                      # GET 아님(회귀 핵심)
    assert "role" in cp["curl"] and "FORGED_VALUE" in cp["curl"]
    assert "-d" in cp["curl"]


def test_idor_poc_never_leaks_real_session():
    cp = _idor_complete_poc("http://h/api/7", "GET", BEARER, "r")
    assert "secret.jwt.token" not in cp["curl"]        # 실토큰 미노출
    assert "<ATTACKER_TOKEN>" in cp["curl"]


def test_idor_get_poc_cookie_placeholder():
    cp = _idor_complete_poc("http://h/profile?user=victim", "GET", COOKIE, "r")
    assert cp["type"] == "idor"
    assert "-X" not in cp["curl"]
    assert '-b "<ATTACKER_SESSION_COOKIE>"' in cp["curl"]
    assert "deadbeef" not in cp["curl"]


def test_unauth_write_poc_has_no_auth_flags():
    cp = _idor_complete_poc("http://h/x", "PUT", BEARER, "무단쓰기",
                            forged_field="f", anon=True)
    assert "-X PUT" in cp["curl"]
    assert "ATTACKER" not in cp["curl"]                # 미인증 재현 → 세션 플래그 없음


def test_idor_finding_attaches_complete_poc():
    f = _idor_finding("http://h/api/7", "GET", "id",
                      {"vulnerable": True, "signal": "horizontal-idor",
                       "reason": "교차접근", "source": "atom"}, BEARER, "교차접근")
    cp = f.evidence.detail.get("complete_poc")
    assert cp and cp["type"] == "idor" and "<ATTACKER_TOKEN>" in cp["curl"]


# --- Fix 4: SQLi poc_payload 충실도(직접치환 kind 한정) ----------------------

def _sqli(kind, detail):
    return Finding(vuln_type=VULN_SQLI,
                   location={"url": "http://h/s", "method": "GET", "param": "q", "kind": kind},
                   signal="error-based", confidence=0.5,
                   evidence=Evidence(detail=detail))


def test_sqli_poc_payload_used_for_query_kind():
    f = _sqli("query", {"poc_payload": "1' OR '1'='1"})
    assert PoCRetriever.payload_for(f) == "1' OR '1'='1"


def test_sqli_poc_payload_ignored_for_json_body():
    # json_body 는 base+payload 로 합쳐지므로 poc_payload 직접사용 제외(이중화 방지) → 폴백 '
    f = _sqli("json_body", {"poc_payload": "SHOULD_NOT_USE", "signals": {}})
    assert PoCRetriever.payload_for(f) != "SHOULD_NOT_USE"
