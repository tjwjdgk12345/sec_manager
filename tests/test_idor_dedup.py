# -*- coding: utf-8 -*-
"""IDOR 엔드포인트-템플릿 dedup 회귀 — 같은 객체 엔드포인트의 다른 인스턴스를 한 root 로 접고,
서로 다른 싱크는 유지. SQLi/XSS 는 영향 없음. (juice_noflag 에서 R8 이 5 finding 으로 쪼개지던 문제)
"""
from src.core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS, Evidence, Finding
from src.core.triage import _dedup, _endpoint_template


def _f(vt, url, param, signal, conf):
    return Finding(vuln_type=vt, location={"url": url, "param": param, "method": "GET"},
                   signal=signal, confidence=conf, evidence=Evidence(detail={}))


def test_endpoint_template_folds_object_ids():
    assert _endpoint_template("http://h/api/BasketItems/9") == "http://h/api/BasketItems/{id}"
    assert _endpoint_template("http://h/api/BasketItems/") == "http://h/api/BasketItems"
    assert _endpoint_template("http://h/api/BasketItems") == "http://h/api/BasketItems"
    assert _endpoint_template("http://h/rest/user/authentication-details/") == \
        "http://h/rest/user/authentication-details"


def test_idor_instances_fold_to_one_root():
    fs = [_f(VULN_IDOR, "http://h/api/BasketItems/9", "quantity", "body-idor-echo", 0.6),
          _f(VULN_IDOR, "http://h/api/BasketItems/10", "quantity", "body-idor-echo", 0.6),
          _f(VULN_IDOR, "http://h/api/BasketItems/11", "quantity", "body-idor-echo", 0.6)]
    out = _dedup(fs)
    assert len(out) == 1
    assert out[0].evidence.detail.get("folded_instances")   # 접힘 주석 보존


def test_different_sinks_kept_separate():
    # basket vs BasketItems(collection) vs BasketItems/{id}(item) = 서로 다른 엔드포인트 → 유지
    fs = [_f(VULN_IDOR, "http://h/rest/basket/3", "id", "horizontal-idor", 0.9),
          _f(VULN_IDOR, "http://h/api/BasketItems", "BasketId", "param-pollution-idor", 0.92),
          _f(VULN_IDOR, "http://h/api/BasketItems/9", "quantity", "body-idor-echo", 0.6)]
    assert len(_dedup(fs)) == 3


def test_idor_fold_keeps_highest_confidence():
    fs = [_f(VULN_IDOR, "http://h/api/BasketItems/", "BasketId", "param-pollution-idor", 0.92),
          _f(VULN_IDOR, "http://h/api/BasketItems", "BasketId", "param-pollution-idor", 0.92)]
    out = _dedup(fs)
    assert len(out) == 1 and out[0].confidence == 0.92


def test_sqli_xss_not_endpoint_folded():
    # 같은 엔드포인트라도 다른 param/signal 의 SQLi 는 기존대로 구분 유지
    fs = [_f(VULN_SQLI, "http://h/login", "email", "quote-break", 0.9),
          _f(VULN_SQLI, "http://h/login", "password", "db_error", 0.9),
          _f(VULN_XSS, "http://h/s", "q", "executed", 0.95)]
    assert len(_dedup(fs)) == 3


def test_juice_noflag_12_folds_to_9():
    """juice_noflag 실측 12 findings → dedup 후 9(IDOR 9→6, SQLi 2, XSS 1)."""
    fs = [
        _f(VULN_IDOR, "http://h/rest/basket/3", "id", "horizontal-idor", 0.9),
        _f(VULN_IDOR, "http://h/api/BasketItems/", "BasketId", "param-pollution-idor", 0.92),
        _f(VULN_IDOR, "http://h/api/BasketItems", "BasketId", "param-pollution-idor", 0.92),
        _f(VULN_IDOR, "http://h/rest/products/reviews", "id", "body-idor-verified", 0.9),
        _f(VULN_IDOR, "http://h/rest/user/authentication-details/", "", "vertical-idor", 0.9),
        _f(VULN_IDOR, "http://h/api/Products/1", "name", "unauth-write", 0.9),
        _f(VULN_IDOR, "http://h/api/BasketItems/9", "quantity", "body-idor-echo", 0.6),
        _f(VULN_IDOR, "http://h/api/BasketItems/10", "quantity", "body-idor-echo", 0.6),
        _f(VULN_IDOR, "http://h/api/BasketItems/11", "quantity", "body-idor-echo", 0.6),
        _f(VULN_SQLI, "http://h/rest/user/login", "email", "quote-break", 0.9),
        _f(VULN_SQLI, "http://h/rest/products/search", "q", "db_error", 0.9),
        _f(VULN_XSS, "http://h/#/search", "q", "executed", 0.95),
    ]
    out = _dedup(fs)
    assert len(out) == 9
    assert sum(1 for f in out if f.vuln_type == VULN_IDOR) == 6
