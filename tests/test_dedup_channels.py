"""_dedup_by_endpoint 채널 분리 테스트 — 오프라인(순수 로직).

근본 FN 수정: 같은 (path, param) 이라도 **주입 채널(kind)이 다르면** 서버에 닿는 경로가 달라
서로를 대체할 수 없다. query(GET 쿼리) 와 json_body(JSON 본문) 를 한 엔드포인트로 병합하면,
표면자문이 GET 파라미터를 json_body 로 과대제안한 경우 SQLi 전문가가 JSON 본문만 쏘고 진짜
GET 쿼리 SQLi 를 통째로 놓친다(DVWA /vulnerabilities/sqli/?id 실측 FN).

단독 실행:  python tests/test_dedup_channels.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agents.multiagent import _dedup_by_endpoint  # noqa: E402
from src.detectors.base import InjectionTarget  # noqa: E402


def _item(pr, url, kind, param="id"):
    t = InjectionTarget(url=url, param=param, method="GET", kind=kind)
    return (pr, object(), t)   # (priority, input_point, target) — ip 는 안 쓰임


def _kinds(out):
    return sorted(t.kind for _pr, _ip, t in out)


def test_query_and_json_body_both_kept():
    # 같은 (path,param) 이지만 채널이 달라 둘 다 유지돼야 한다(SQLi 전문가가 양쪽 다 쏨).
    U = "http://h/vulnerabilities/sqli/?id=test"
    out = _dedup_by_endpoint([_item(0.5, U, "query"), _item(0.5, U, "json_body")])
    assert _kinds(out) == ["json_body", "query"], _kinds(out)


def test_duplicate_query_collapses():
    # 같은 채널(query)·같은 엔드포인트 중복은 하나로(가장 유망한 pr).
    U = "http://h/vulnerabilities/sqli/?id=test"
    out = _dedup_by_endpoint([_item(0.9, U, "query"), _item(0.3, U, "query")])
    assert len(out) == 1 and out[0][0] == 0.3, out


def test_query_and_api_param_share_channel():
    # query 와 api_param 은 둘 다 GET 쿼리 채널 → 병합(하나만).
    U = "http://h/api/x?id=test"
    out = _dedup_by_endpoint([_item(0.5, U, "query"), _item(0.6, U, "api_param")])
    assert len(out) == 1, _kinds(out)


def test_form_body_and_header_separated():
    # form_body·header·cookie 등 비-GET 채널은 각각 별개.
    U = "http://h/login.php?id=test"
    out = _dedup_by_endpoint([
        _item(0.5, U, "query"), _item(0.5, U, "form_body"),
        _item(0.5, U, "header"), _item(0.5, U, "cookie")])
    assert _kinds(out) == ["cookie", "form_body", "header", "query"], _kinds(out)


def test_path_self_still_separated():
    # 기존 path_self 분리 동작 보존(일반 규칙으로 흡수).
    U = "http://h/xss_php_self.php"
    out = _dedup_by_endpoint([_item(0.5, U, "query", param="q"),
                              _item(0.5, U, "path_self", param="__PATH__")])
    assert _kinds(out) == ["path_self", "query"], _kinds(out)


def test_different_headers_same_page_not_collapsed():
    # 같은 페이지의 서로 다른 헤더(User-Agent vs Referer)는 **다른 반사 채널** → 뭉치면 안 된다.
    # (실측 FN: 뭉쳐서 페이지당 헤더 1개만 프로빙 → xss_referer 미탐.)
    U = "http://h/xss_referer.php"
    out = _dedup_by_endpoint([_item(0.5, U, "header", param=h)
                              for h in ("User-Agent", "Referer", "X-Forwarded-For")])
    params = sorted(t.param for _pr, _ip, t in out)
    assert params == ["Referer", "User-Agent", "X-Forwarded-For"], params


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
