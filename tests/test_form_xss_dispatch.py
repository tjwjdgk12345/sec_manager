# -*- coding: utf-8 -*-
"""POST 폼 반사 XSS 디스패치 배선 회귀 테스트.

갭: recon 이 POST 폼을 `form`(브라우저 제출=반사 XSS) 입력점으로 만들지만, 오케스트레이터/베이스라인
디스패치가 `form` kind 을 XSS 전문가에 안 돌려(필터 누락) POST 폼 반사 XSS 를 통째로 놓쳤다.
수정: POST·텍스트형 필드만 XSS 로 디스패치(_form_xss_dispatch_ok), form 타깃이 body_template 을 지님.
"""
from src.agents.multiagent import _form_xss_dispatch_ok
from src.detectors.base import InjectionTarget, target_from_input_point
from src.recon.profile import InputPoint


def _ip(method="POST", itype="text", kind="form", param="firstname"):
    return InputPoint(kind=kind, method=method, location="/xss_post.php", param=param,
                      input_type=itype, source="page:http://h/xss_post.php",
                      vuln_hint=["xss"], body_example={"firstname": "x", "form": "submit"})


def _tgt(method="POST", kind="form"):
    return InjectionTarget(url="http://h/xss_post.php", param="firstname",
                           method=method, kind=kind)


def test_post_text_form_dispatched_to_xss():
    assert _form_xss_dispatch_ok(_ip(method="POST", itype="text"), _tgt()) is True
    assert _form_xss_dispatch_ok(_ip(method="POST", itype="textarea"), _tgt()) is True
    assert _form_xss_dispatch_ok(_ip(method="POST", itype=""), _tgt()) is True


def test_get_form_not_dispatched_query_covers_it():
    # GET 폼 필드는 같은 이름의 query 입력점이 URL 주입 XSS 를 담당 → form 중복 디스패치 금지
    assert _form_xss_dispatch_ok(_ip(method="GET"), _tgt(method="GET")) is False


def test_control_type_fields_excluded():
    # select/checkbox/hidden 등 상태·컨트롤 필드는 반사 싱크 아님 → 예산 낭비 방지로 제외
    for itype in ("select", "checkbox", "radio", "hidden", "file", "number"):
        assert _form_xss_dispatch_ok(_ip(method="POST", itype=itype), _tgt()) is False


def test_non_form_kinds_not_affected():
    for kind in ("query", "header", "cookie", "form_body", "path_self"):
        t = _tgt(kind=kind)
        assert _form_xss_dispatch_ok(_ip(kind=kind), t) is False


def test_form_target_carries_body_template():
    ip = _ip(method="POST")
    t = target_from_input_point(ip, "http://h")
    assert t is not None and t.kind == "form"
    # 스캐폴드 백스톱이 POST 본문(형제필드+제출버튼)에 페이로드를 실을 수 있게 틀을 보존
    assert t.body_template == {"firstname": "x", "form": "submit"}
    assert t.page_url == "http://h/xss_post.php"
