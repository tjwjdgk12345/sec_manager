"""저장형(Stored) XSS 탐지기 (OT 5주 요구: 반사형·저장형·DOM 구분).

반사형과 달리 저장형은 **쓰기 지점**(댓글/후기 등)에 주입한 페이로드가 서버에
보관됐다가 **다른 조회 페이지**에서 출력·실행된다. 따라서 2단계가 필요하다:

  1. 쓰기: 고유 마커 페이로드를 쓰기 엔드포인트(POST JSON / 쿼리)로 전송해 저장
  2. 읽기: 조회 페이지를 브라우저로 로드해, 그 마커가 DOM 으로 파싱/실행됐는지 확인

실행 판정은 반사형과 동일하게 window 마커 + 고유 태그(getElementsByTagName)로 한다.
(alert 대신 window 마커 — 다이얼로그가 자동화를 멈추므로)
"""

from __future__ import annotations

from dataclasses import dataclass, field

import requests

from ..core.finding import VULN_XSS, Evidence, Finding
from .base import Detector
from . import xss_oracle
from .xss_oracle import build_probe_stored, observe_urls


@dataclass
class StoredXSSTarget:
    """저장형 XSS 검사 대상: 쓰기 지점 + 조회 페이지(들)."""

    write_url: str                 # 페이로드를 저장할 엔드포인트
    write_param: str               # 저장할 필드/파라미터/헤더 이름
    view_url: str                  # 저장된 내용이 출력되는 (대표) 조회 페이지
    write_kind: str = "json_body"  # json_body | query | header
    method: str = "POST"
    body_template: dict = field(default_factory=dict)  # json_body: 유지할 본문 틀
    write_headers: dict = field(default_factory=dict)  # header: 함께 보낼 고정 헤더(인증 등)
    # 저장된 값이 어느 화면에서 터질지 모를 때 여러 뷰를 순회 관찰(없으면 view_url 하나).
    view_urls: list[str] | None = None

    def views(self) -> list[str]:
        if self.view_urls:
            # view_url 을 선두에 두되 중복 제거
            seen, out = set(), []
            for u in [self.view_url, *self.view_urls]:
                if u and u not in seen:
                    seen.add(u)
                    out.append(u)
            return out
        return [self.view_url]


class StoredXSSDetector(Detector):
    vuln_type = VULN_XSS

    def __init__(self, timeout: float = 10.0, settle: float = 0.6,
                 spa_settle: float = 2.0, spa_polls: int = 4) -> None:
        self.timeout = timeout
        self.settle = settle
        # SPA 해시라우트 조회 뷰(#/about 등)는 라우팅→비동기 렌더라 단발 관찰로는 저장 콘텐츠를
        # 놓친다. 공용 오라클(observe_urls)이 구조(‘#/’)로 이런 뷰만 구동·폴링한다(앱 무관).
        self.spa_settle = spa_settle
        self.spa_polls = spa_polls

    def _cookies(self, session) -> dict:
        try:
            return {c["name"]: c["value"] for c in session.driver.get_cookies()}
        except Exception:  # noqa: BLE001
            return {}

    def _write(self, target: StoredXSSTarget, payload: str, cookies: dict) -> None:
        # 인증 헤더(Bearer 등)는 모든 쓰기 종류에 함께 실어, 쓰기가 인증을 요구하는
        # 앱(주스숍 등)에서도 '저장'이 실제로 일어나게 한다(미인증이면 저장 실패→미탐).
        auth_headers = {k: v for k, v in dict(target.write_headers or {}).items()}
        if target.write_kind == "header":
            # 헤더 벡터: 지정 헤더(write_param)에 페이로드 주입(True-Client-IP 류).
            # 저장 트리거가 본문/인증을 요구할 수 있어 body_template·고정 헤더도 함께 보낸다.
            headers = {target.write_param: payload, **auth_headers}
            kwargs: dict = {"headers": headers, "cookies": cookies, "timeout": self.timeout}
            if target.body_template:
                kwargs["json"] = dict(target.body_template)
            requests.request((target.method or "GET").upper(), target.write_url, **kwargs)
        elif target.write_kind == "json_body":
            body = dict(target.body_template)
            body[target.write_param] = payload
            requests.request((target.method or "POST").upper(), target.write_url,
                            json=body, cookies=cookies, headers=auth_headers,
                            timeout=self.timeout)
        elif target.write_kind == "form_body":
            # urlencoded 폼 POST(전통 MPA: 블로그/댓글 등). body_template 로 형제 필드 유지.
            body = dict(target.body_template)
            body[target.write_param] = payload
            requests.request((target.method or "POST").upper(), target.write_url,
                            data=body, cookies=cookies, headers=auth_headers,
                            timeout=self.timeout)
        else:  # query
            from ..core.urls import set_query_param
            requests.get(set_query_param(target.write_url, target.write_param, payload),
                        cookies=cookies, headers=auth_headers, timeout=self.timeout)

    def run(self, session, target: StoredXSSTarget) -> list[Finding]:  # type: ignore[override]
        # 저장형 전용 프로브: 본문 컨텍스트 + 단일따옴표 없는 벡터(인젝터블 저장 백엔드 호환).
        probe = build_probe_stored()

        # 1) 쓰기: 페이로드 저장
        try:
            self._write(target, probe.payload, self._cookies(session) if session else {})
        except Exception as exc:  # noqa: BLE001
            return [Finding(
                vuln_type=self.vuln_type,
                location={"url": target.view_url, "method": "GET", "param": target.write_param},
                signal="error", confidence=0.0,
                evidence=Evidence(request=f"WRITE {target.write_url}",
                                  detail={"error": str(exc)[:200]}),
            )]

        # 2) 읽기: 조회 뷰(들)를 순회 로드해 공용 오라클로 실행/파싱 확인
        #    (저장된 값이 어느 화면에서 터질지 모를 수 있어 여러 뷰를 본다 — 실행>파싱 우선)
        hit_url, res = observe_urls(session.driver, probe, target.views(), settle=self.settle,
                                    spa_settle=self.spa_settle, spa_polls=self.spa_polls)
        if res.executed:
            signal, confidence = "stored-executed", 0.95
        elif res.parsed:
            signal, confidence = "stored-parsed", 0.8
        else:
            return []  # 저장은 됐으나 어느 조회 뷰에서도 실행/파싱 안 됨 → 취약 아님

        view = hit_url or target.view_url
        return [Finding(
            vuln_type=self.vuln_type,
            location={"url": view, "method": "GET", "param": target.write_param},
            signal=signal,
            confidence=confidence,
            evidence=Evidence(
                request=f"WRITE {target.method} {target.write_url} [{target.write_param}] "
                        f"→ VIEW GET {view}",
                response_excerpt=res.excerpt,
                detail={"payload": probe.payload, "dom_parsed_count": res.parsed_count,
                        "script_executed": res.executed,
                        "write_url": target.write_url, "view_url": view,
                        "views_checked": target.views()},
            ),
            repro_steps=[
                f"쓰기: {target.write_param} 에 페이로드 저장 → {target.write_url}",
                f"읽기: 조회 페이지 로드 → {view}",
                "조회 페이지에서 저장된 스크립트의 DOM 파싱/실행 확인",
            ],
            preconditions={"type": "stored", "write": target.write_url, "view": view},
        )]

    @staticmethod
    def _excerpt(src: str, marker: str, span: int = 80) -> str:
        return xss_oracle._excerpt(src, marker, span)
