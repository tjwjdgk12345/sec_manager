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

    def _write(self, target: StoredXSSTarget, payload: str, cookies: dict):
        """페이로드를 저장하고 **쓰기 응답을 반환**한다(생성 레코드 정리에 사용).

        인증 헤더(Bearer 등)는 모든 쓰기 종류에 함께 실어, 쓰기가 인증을 요구하는
        앱(주스숍 등)에서도 '저장'이 실제로 일어나게 한다(미인증이면 저장 실패→미탐).
        """
        auth_headers = {k: v for k, v in dict(target.write_headers or {}).items()}
        if target.write_kind == "header":
            # 헤더 벡터: 지정 헤더(write_param)에 페이로드 주입(True-Client-IP 류).
            # 저장 트리거가 본문/인증을 요구할 수 있어 body_template·고정 헤더도 함께 보낸다.
            headers = {target.write_param: payload, **auth_headers}
            kwargs: dict = {"headers": headers, "cookies": cookies, "timeout": self.timeout}
            if target.body_template:
                kwargs["json"] = dict(target.body_template)
            return requests.request((target.method or "GET").upper(), target.write_url, **kwargs)
        elif target.write_kind == "json_body":
            body = dict(target.body_template)
            body[target.write_param] = payload
            return requests.request((target.method or "POST").upper(), target.write_url,
                                    json=body, cookies=cookies, headers=auth_headers,
                                    timeout=self.timeout)
        elif target.write_kind == "form_body":
            # urlencoded 폼 POST(전통 MPA: 블로그/댓글 등). body_template 로 형제 필드 유지.
            body = dict(target.body_template)
            body[target.write_param] = payload
            return requests.request((target.method or "POST").upper(), target.write_url,
                                    data=body, cookies=cookies, headers=auth_headers,
                                    timeout=self.timeout)
        else:  # query
            from ..core.urls import set_query_param
            return requests.get(set_query_param(target.write_url, target.write_param, payload),
                                cookies=cookies, headers=auth_headers, timeout=self.timeout)

    def _cleanup_created(self, target: StoredXSSTarget, resp, cookies: dict) -> str:
        """프로브가 **생성한(POST) 레코드**를 관측 후 best-effort 로 삭제한다.

        저장형 XSS 쓰기가 자원을 생성(예: 주스숍 `POST /api/Products`)하면, 정리하지 않을 때
        payload 레코드가 **영구 잔존·누적**해 앱 상태를 오염/파괴한다(실제 사고: 필수 필드가
        null 인 제품 생성 → `/api/Products` listing 500 → 제품 그리드·DOM XSS 싱크 렌더 불능).
        따라서 생성형(POST) 쓰기는 **쓰기 응답의 식별자**로 `DELETE write_url/{id}` 를 시도한다.

        PATCH/PUT(기존 레코드 수정)·GET/헤더 쓰기는 **삭제하지 않는다** — 실데이터 파괴 방지.
        삭제 권한이 없거나 식별자를 못 찾으면 조용히 스킵(탐지에는 영향 없음, 상태만 기록).
        """
        if resp is None or (target.method or "POST").upper() != "POST":
            return "skip(비생성)"
        try:
            data = resp.json()
        except Exception:  # noqa: BLE001 - JSON 아니면 식별자 추출 불가
            return "skip(비JSON응답)"
        rid = None
        if isinstance(data, dict):
            d = data.get("data", data)
            if isinstance(d, dict):
                rid = d.get("id", d.get("_id"))
        if rid in (None, ""):
            return "skip(식별자없음)"
        del_url = target.write_url.rstrip("/") + f"/{rid}"
        try:
            r = requests.delete(del_url, cookies=cookies,
                                headers=dict(target.write_headers or {}), timeout=self.timeout)
            return f"삭제시도({rid}):HTTP {r.status_code}"
        except Exception as exc:  # noqa: BLE001 - 정리 실패는 탐지를 막지 않음
            return f"삭제실패({rid}):{str(exc)[:40]}"

    def run(self, session, target: StoredXSSTarget) -> list[Finding]:  # type: ignore[override]
        # 저장형 전용 프로브: 본문 컨텍스트 + 단일따옴표 없는 벡터(인젝터블 저장 백엔드 호환).
        probe = build_probe_stored()
        cookies = self._cookies(session) if session else {}

        # 1) 쓰기: 페이로드 저장(응답을 받아 생성 레코드 정리에 쓴다)
        try:
            resp = self._write(target, probe.payload, cookies)
        except Exception as exc:  # noqa: BLE001
            return [Finding(
                vuln_type=self.vuln_type,
                location={"url": target.view_url, "method": "GET", "param": target.write_param},
                signal="error", confidence=0.0,
                evidence=Evidence(request=f"WRITE {target.write_url}",
                                  detail={"error": str(exc)[:200]}),
            )]

        # 2) 읽기 → 3) 정리: 조회로 실행/파싱 확인한 **뒤** 생성 레코드를 삭제한다(순서 중요 —
        #    관측 전에 지우면 저장 콘텐츠가 사라져 미탐). finally 로 미탐·예외 경로에서도 반드시 정리.
        #    cleanup 딕셔너리는 참조로 finding detail 에 실어, finally 의 갱신이 그대로 반영된다.
        cleanup = {"status": "미시도"}
        try:
            hit_url, res = observe_urls(session.driver, probe, target.views(), settle=self.settle,
                                        spa_settle=self.spa_settle, spa_polls=self.spa_polls)
            if res.executed:
                signal, confidence = "stored-executed", 0.95
            elif res.parsed:
                signal, confidence = "stored-parsed", 0.8
            else:
                return []  # 저장은 됐으나 어느 조회 뷰에서도 실행/파싱 안 됨 → 취약 아님

            view = hit_url or target.view_url
            # 완성형 PoC: 저장형은 쓰기(write_url)→조회(view) 흐름이라 GET-반사 curl 로는 재현되지 않는다.
            # 실행 확정(stored-executed)만 '브라우저 실행' PoC 를 싣는다(제네릭 GET-반사 PoC 오도 방지).
            stored_cp = None
            if res.executed:
                stored_cp = {
                    "type": "xss",
                    "browser_url": view,
                    "weaponized": probe.payload,
                    "note": (f"저장형 XSS: '{target.write_param}' 에 페이로드를 "
                             f"{target.method} {target.write_url} 로 저장한 뒤 {view} 를 브라우저로 열면 "
                             f"실행됨(실측: window 마커 HIT). curl 반사(GET)로는 재현되지 않는다."),
                }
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
                            "views_checked": target.views(), "cleanup": cleanup,
                            **({"complete_poc": stored_cp} if stored_cp else {})},
                ),
                repro_steps=[
                    f"쓰기: {target.write_param} 에 페이로드 저장 → {target.write_url}",
                    f"읽기: 조회 페이지 로드 → {view}",
                    "조회 페이지에서 저장된 스크립트의 DOM 파싱/실행 확인",
                ],
                preconditions={"type": "stored", "write": target.write_url, "view": view},
            )]
        finally:
            # 미탐·예외·정상 모든 경로에서 생성 레코드 정리(cleanup 참조가 위 detail 에 반영됨).
            cleanup["status"] = self._cleanup_created(target, resp, cookies)

    @staticmethod
    def _excerpt(src: str, marker: str, span: int = 80) -> str:
        return xss_oracle._excerpt(src, marker, span)
