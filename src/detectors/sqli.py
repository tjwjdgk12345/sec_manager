"""SQL Injection 탐지기 (6주차).

원본(정상) 요청과 변형 요청의 응답을 비교해 SQLi 신호를 찾는다
(docs/vuln-scenarios.md 기준). 세 가지 신호를 본다:

  - error-based   : 변형 요청에서 DB 오류 문자열이 새로 등장
  - boolean-based : 참 조건(AND 1=1)은 원본과 비슷, 거짓 조건(AND 1=2)은 다름
  - time-based    : 지연 페이로드(SLEEP/pg_sleep)에서만 응답이 임계치 이상 지연
                    (MySQL/PostgreSQL 대상용; SQLite 는 sleep 미지원 → 보통 오류로 잡힘)

측정의 정확성(상태코드/본문/시간)을 위해 브라우저 대신 HTTP 요청(requests)을 쓴다.
인증이 필요한 대상이면 세션의 쿠키를 가져와 함께 보낸다.
"""

from __future__ import annotations

import time
from difflib import SequenceMatcher
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from ..core.finding import VULN_SQLI, Evidence, Finding
from .base import Detector, InjectionTarget
from .sqli_payloads import ERROR_PROBES, OBFUSCATIONS, boolean_pairs, obfuscate

# DB 오류 시그니처 (여러 DBMS)
_DB_ERRORS = [
    "sql syntax", "sqlite", "unrecognized token", "syntax error", "near \"",
    "unterminated", "ora-", "pg::", "psql", "mysql", "sqlstate",
    "odbc", "operationalerror", "you have an error in your sql",
    "quoted string not properly terminated",
]

# 지연 기반 페이로드 (대상 DBMS 미상일 때 여러 개 시도)
_TIME_PAYLOADS = [
    "{v} AND SLEEP(3)",              # MySQL (numeric)
    "{v}' AND SLEEP(3)-- ",          # MySQL (string)
    "{v}'||pg_sleep(3)-- ",          # PostgreSQL
]
_TIME_THRESHOLD = 2.5  # 초


class SQLiDetector(Detector):
    vuln_type = VULN_SQLI

    def __init__(self, timeout: float = 10.0, try_time_based: bool = True) -> None:
        self.timeout = timeout
        self.try_time_based = try_time_based

    # --- HTTP 헬퍼 ---------------------------------------------------------

    @staticmethod
    def _url_with_param(url: str, param: str, value: str) -> str:
        p = urlsplit(url)
        q = dict(parse_qsl(p.query, keep_blank_values=True))
        q[param] = value
        return urlunsplit((p.scheme, p.netloc, p.path, urlencode(q), ""))

    @staticmethod
    def _base_value(url: str, param: str) -> str:
        """원본 요청에 쓸 기준값 (기존 값이 있으면 사용, 없으면 1)."""
        q = dict(parse_qsl(urlsplit(url).query, keep_blank_values=True))
        return q.get(param) or "1"

    def _cookies(self, session) -> dict:
        try:
            return {c["name"]: c["value"] for c in session.driver.get_cookies()}
        except Exception:  # noqa: BLE001
            return {}

    def _get(self, url: str, cookies: dict):
        t0 = time.monotonic()
        r = requests.get(url, cookies=cookies, timeout=self.timeout)
        return r, time.monotonic() - t0

    # --- 탐지 --------------------------------------------------------------

    def run(self, session, target: InjectionTarget) -> list[Finding]:
        if target.kind != "query":
            return []  # 폼/기타는 이번 버전 범위 밖

        cookies = self._cookies(session) if session is not None else {}
        base_val = self._base_value(target.url, target.param)

        try:
            base_url = self._url_with_param(target.url, target.param, base_val)
            base_resp, _ = self._get(base_url, cookies)
        except Exception as exc:  # noqa: BLE001
            return []

        base_text = base_resp.text
        base_errs = self._error_hits(base_text)
        signals: dict[str, object] = {}

        # 1) 오류 기반 (여러 컨텍스트의 구조 깨는 문자 시도)
        for probe in ERROR_PROBES:
            try:
                r, _ = self._get(
                    self._url_with_param(target.url, target.param, base_val + probe),
                    cookies,
                )
            except Exception:  # noqa: BLE001
                continue
            new_errs = self._error_hits(r.text) - base_errs
            if new_errs:
                signals["error-based"] = {"errors": sorted(new_errs), "probe": probe}
                break

        # 2) 불리언 기반 — 컨텍스트(숫자/문자열/LIKE) × 표현변형(원형//**/·대소문자)
        signals_bool = self._boolean_scan(target, base_val, base_text, cookies)
        if signals_bool:
            signals["boolean-based"] = signals_bool

        # 3) 시간 기반 (best-effort)
        if self.try_time_based:
            try:
                _, base_dt = self._get(base_url, cookies)
                for tmpl in _TIME_PAYLOADS:
                    payload = tmpl.format(v=base_val)
                    _, dt = self._get(
                        self._url_with_param(target.url, target.param, payload), cookies
                    )
                    if dt >= _TIME_THRESHOLD and dt - base_dt >= _TIME_THRESHOLD - 0.5:
                        signals["time-based"] = {"delay_s": round(dt, 2),
                                                 "payload": payload}
                        break
            except Exception:  # noqa: BLE001
                pass

        if not signals:
            return []

        # 신호 우선순위로 대표 신호/신뢰도 결정
        order = [("error-based", 0.9), ("boolean-based", 0.8), ("time-based", 0.85)]
        signal, confidence = next((s, c) for s, c in order if s in signals)

        return [
            Finding(
                vuln_type=self.vuln_type,
                location={"url": target.url, "method": "GET", "param": target.param},
                signal=signal,
                confidence=confidence,
                evidence=Evidence(
                    request=f"GET {target.url} [{target.param}] base={base_val!r}",
                    response_excerpt=self._error_excerpt(base_text, signals),
                    detail={"signals": signals, "base_status": base_resp.status_code},
                ),
                repro_steps=[
                    f"기준 요청: {target.param}={base_val}",
                    "변형 요청과 비교: 오류 문자열 / 참·거짓 응답 차이 / 지연",
                    f"탐지 신호: {', '.join(signals.keys())}",
                ],
            )
        ]

    # --- 불리언 스캔 (컨텍스트 × 표현변형) ---------------------------------

    def _boolean_scan(
        self, target: InjectionTarget, base_val: str, base_text: str, cookies: dict
    ) -> dict | None:
        """컨텍스트(숫자/문자열/LIKE)와 표현변형(원형//**/·대소문자)을 조합해 시도.

        참 응답은 기준과 거의 같고(주입 성립·참), 참과 거짓 응답이 뚜렷이 다르면 취약.
        어떤 (컨텍스트, 표현) 조합에서 뚫렸는지 기록한다 — 필터 우회 여부를 보여줌.
        """
        for pair in boolean_pairs(base_val):
            for obf_name in OBFUSCATIONS:
                true_p = obfuscate(pair.true_payload, obf_name)
                false_p = obfuscate(pair.false_payload, obf_name)
                try:
                    true_resp, _ = self._get(
                        self._url_with_param(target.url, target.param, true_p), cookies
                    )
                    false_resp, _ = self._get(
                        self._url_with_param(target.url, target.param, false_p), cookies
                    )
                except Exception:  # noqa: BLE001
                    continue
                sim_bt = self._similar(base_text, true_resp.text)
                sim_tf = self._similar(true_resp.text, false_resp.text)
                if sim_bt >= 0.9 and sim_tf <= 0.9:
                    return {
                        "context": pair.context,
                        "obfuscation": obf_name,
                        "sim_base_true": round(sim_bt, 3),
                        "sim_true_false": round(sim_tf, 3),
                        "true_payload": true_p,
                    }
        return None

    # --- 판정 유틸 ---------------------------------------------------------

    @staticmethod
    def _error_hits(text: str) -> set[str]:
        low = text.lower()
        return {sig for sig in _DB_ERRORS if sig in low}

    @staticmethod
    def _similar(a: str, b: str) -> float:
        # 긴 응답은 앞부분만 비교(속도)
        return SequenceMatcher(None, a[:4000], b[:4000]).ratio()

    @staticmethod
    def _error_excerpt(base_text: str, signals: dict) -> str:
        if "error-based" in signals:
            return f"DB 오류 시그니처 감지: {signals['error-based']}"
        if "boolean-based" in signals:
            return f"참/거짓 응답 차이: {signals['boolean-based']}"
        if "time-based" in signals:
            return f"지연 응답: {signals['time-based']}"
        return ""
