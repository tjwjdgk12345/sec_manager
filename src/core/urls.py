"""URL 쿼리 파라미터 헬퍼 — 전통적 쿼리스트링과 SPA 해시 라우트를 모두 다룬다.

가정 수정: 쿼리 파라미터가 항상 '?' 뒤 진짜 쿼리스트링에 있다고 보면
SPA(예: Juice Shop의 `#/search?q=...`)에서 파라미터가 fragment 안에 있어 놓친다.
이 모듈은 쿼리가 fragment 안에 있으면 그쪽을, 아니면 진짜 쿼리를 대상으로 처리한다.

이전에 xss/sqli/poc 에 중복돼 있던 _url_with_param 을 하나로 통합한다.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def _target_query(url: str):
    """(위치, split결과, 해시라우트경로, 대상쿼리문자열) 반환.

    위치가 'fragment' 면 쿼리가 `#route?query` 형태의 fragment 안에 있다.
    """
    p = urlsplit(url)
    if p.fragment and "?" in p.fragment:
        route, _, fq = p.fragment.partition("?")
        return "fragment", p, route, fq
    return "query", p, None, p.query


def query_pairs(url: str) -> list[tuple[str, str]]:
    """URL의 쿼리 파라미터 (이름, 값) 목록. 해시 라우트 안의 쿼리도 포함."""
    _, _, _, q = _target_query(url)
    return parse_qsl(q, keep_blank_values=True)


def get_query_param(url: str, param: str, default: str | None = None) -> str | None:
    for k, v in query_pairs(url):
        if k == param:
            return v
    return default


def set_query_param(url: str, param: str, value: str) -> str:
    """쿼리 파라미터를 설정한 URL 반환. 쿼리가 fragment 안에 있으면 그쪽에 설정."""
    where, p, route, q = _target_query(url)
    d = dict(parse_qsl(q, keep_blank_values=True))
    d[param] = value
    new_q = urlencode(d)
    if where == "fragment":
        return urlunsplit((p.scheme, p.netloc, p.path, p.query, f"{route}?{new_q}"))
    return urlunsplit((p.scheme, p.netloc, p.path, new_q, p.fragment))
