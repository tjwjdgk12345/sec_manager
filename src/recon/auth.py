"""AuthHarness — 제공된 테스트 계정으로 로그인해 인증 컨텍스트를 수집 (IDOR 자동화).

IDOR 은 **두 개의 인증된 신원**이 필요해 그동안 토큰을 수동으로 넣어야 했다.
능동 크롤(FormExerciser)이 로그인 엔드포인트를 찾아내므로, 이제 그 엔드포인트로
각 테스트 계정을 HTTP 로그인하고 응답에서 **베어러 토큰과 소유 객체 id** 를 뽑아
IDORTarget 을 자동으로 구성한다. (OT 7주: "제공된 테스트 계정" 기반)

범용: 로그인 응답의 중첩 구조에서 토큰/ID 키를 재귀 탐색한다.
  - Juice Shop: {"authentication": {"token": "<JWT>", "bid": 1, ...}} → token, bid
  - 로컬 서버:  {"token": "tok-...", "id": 1}                        → token, id

**인가된 테스트 대상에만** 사용한다. 자격증명은 호출자가 제공한다(계정 생성 안 함).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests

from ..core.finding import Finding
from ..detectors.idor import IDORDetector, IDORTarget


@dataclass
class AuthContext:
    """로그인으로 확보한 한 계정의 인증 자료."""

    email: str
    token: str
    owned_id: str                         # 이 계정이 소유한 객체 id (응답에서 추출)
    headers: dict = field(default_factory=dict)   # {"Authorization": "Bearer <token>"}
    raw: dict = field(default_factory=dict)        # 로그인 응답 원본(디버그)
    role: str = "user"                    # 권한 등급: "user"(저권한) | "admin"(수직 IDOR 오라클)

    @property
    def ok(self) -> bool:
        return bool(self.token)


def _search_key(obj: Any, keys: tuple[str, ...]) -> Any:
    """중첩 dict/list 에서 keys 중 하나와 일치하는 첫 값을 깊이우선 탐색."""
    if isinstance(obj, dict):
        for k in keys:
            if k in obj and not isinstance(obj[k], (dict, list)):
                return obj[k]
        for v in obj.values():
            found = _search_key(v, keys)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for v in obj:
            found = _search_key(v, keys)
            if found is not None:
                return found
    return None


def login_http(
    login_url: str,
    email: str,
    password: str,
    timeout: float = 10.0,
    token_keys: tuple[str, ...] = ("token", "access_token", "jwt"),
    id_keys: tuple[str, ...] = ("bid", "id", "userId"),
) -> AuthContext | None:
    """로그인 엔드포인트에 JSON 자격증명을 POST 하고 토큰/소유 id 를 추출.

    실패(네트워크/토큰 없음) 시 None → 호출자가 건너뛴다.
    """
    try:
        r = requests.post(login_url, json={"email": email, "password": password},
                          timeout=timeout)
        data = r.json()
    except Exception:  # noqa: BLE001 - 네트워크/JSON 실패
        return None
    if not isinstance(data, dict):
        return None
    token = _search_key(data, token_keys)
    if not token:
        return None
    owned = _search_key(data, id_keys)
    return AuthContext(
        email=email,
        token=str(token),
        owned_id="" if owned is None else str(owned),
        headers={"Authorization": f"Bearer {token}"},
        raw=data,
    )


import re as _re


def _form_fields(html: str) -> dict:
    """로그인 폼의 input/button 필드(name→value) 추출 — 히든/서브밋 보존용(범용 폼 POST)."""
    out: dict = {}
    for m in _re.finditer(r"<(?:input|button)\b[^>]*>", html or "", _re.I):
        tag = m.group(0)
        nm = _re.search(r'name\s*=\s*["\']([^"\']+)["\']', tag, _re.I)
        if not nm:
            continue
        val = _re.search(r'value\s*=\s*["\']([^"\']*)["\']', tag, _re.I)
        out[nm.group(1)] = val.group(1) if val else ""
    return out


def form_login_http(
    login_url: str,
    user: str,
    password: str,
    timeout: float = 10.0,
    id_cookie_keys: tuple[str, ...] = ("uid", "id", "userid", "user_id", "userId"),
) -> AuthContext | None:
    """폼(application/x-www-form-urlencoded) 로그인 → **세션쿠키 기반** AuthContext.

    로그인 페이지의 폼 필드(히든·서브밋 포함)를 그대로 보존하고 user/pass 류 필드만 채워 POST,
    세션 쿠키를 얻는다(bWAPP/Mutillidae 류 쿠키-세션 MPA). owned_id 는 흔한 id 쿠키(uid 등)에서.
    IDOR 탐지기들은 headers(Cookie) 로 각 계정 세션을 싣는다. 범용(앱별 하드코딩 없음). 실패 시 None."""
    s = requests.Session()
    try:
        pg = s.get(login_url, timeout=timeout).text
    except Exception:  # noqa: BLE001
        pg = ""
    fields = _form_fields(pg)
    # user/pass 류 필드 채우기(없으면 관례명 추가)
    uset = pset = False
    for k in list(fields):
        kl = k.lower()
        if not pset and ("pass" in kl or "pwd" in kl):
            fields[k] = password; pset = True
        elif not uset and ("user" in kl or "email" in kl or kl == "login" or "name" in kl):
            fields[k] = user; uset = True
    if not uset:
        fields.setdefault("username", user); fields["username"] = user
    if not pset:
        fields.setdefault("password", password); fields["password"] = password
    try:
        s.post(login_url, data=fields, timeout=timeout, allow_redirects=True)
    except Exception:  # noqa: BLE001
        return None
    jar = {c.name: c.value for c in s.cookies}
    if not jar:
        return None
    owned = next((jar[k] for k in id_cookie_keys if k in jar and jar[k]), "")
    cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar.items())
    sid = jar.get("PHPSESSID") or next((v for k, v in jar.items() if "sess" in k.lower()), "")
    return AuthContext(
        email=user,
        token=str(sid or cookie_hdr),
        owned_id=str(owned or ""),
        headers={"Cookie": cookie_hdr},
        raw=jar,
    )


def build_idor_target(
    url_template: str, attacker: AuthContext, victim: AuthContext, param: str = "id"
) -> IDORTarget:
    """두 인증 컨텍스트로 IDORTarget 자동 구성 (헤더 기반 베어러 인증)."""
    return IDORTarget(
        url_template=url_template,
        owner_id=attacker.owned_id,
        victim_id=victim.owned_id,
        attacker_headers=attacker.headers,
        victim_headers=victim.headers,
        param=param,
    )


def auto_idor_findings(
    url_templates: list[str],
    attacker: AuthContext,
    victim: AuthContext,
    param: str = "id",
    detector: IDORDetector | None = None,
) -> list[Finding]:
    """path_id 엔드포인트 템플릿들에 대해 IDOR 를 자동 검사. (수동 토큰/ID 불필요)"""
    det = detector or IDORDetector()
    findings: list[Finding] = []
    for tpl in url_templates:
        if "{id}" not in tpl:
            continue
        findings.extend(det.run(None, build_idor_target(tpl, attacker, victim, param)))
    return findings
