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

import re
import time
from difflib import SequenceMatcher
from typing import Any

import requests

from ..core.finding import SIGNAL_NEAR_MISS, VULN_SQLI, Evidence, Finding
from ..core.urls import get_query_param, set_query_param
from .base import Detector, InjectionTarget
from .sqli_payloads import (
    ERROR_PROBES,
    boolean_pairs,
    classic_boolean_pairs,
    obfuscate,
)

# DB 오류 시그니처 (여러 DBMS)
_DB_ERRORS = [
    "sql syntax", "sqlite", "unrecognized token", "syntax error", "near \"",
    "unterminated", "ora-", "pg::", "psql", "mysql", "sqlstate",
    "odbc", "operationalerror", "you have an error in your sql",
    "quoted string not properly terminated",
]

# 지연 기반 페이로드 — 재울 초를 {s} 로 파라미터화(재확인·대조군 생성용).
# 같은 템플릿으로 SLEEP(n)(주입)과 SLEEP(0)(대조군)을 만들어 차등을 본다.
_TIME_TEMPLATES = [
    "{v} AND SLEEP({s})",              # MySQL (numeric)
    "{v}' AND SLEEP({s})-- ",          # MySQL (string)
    "{v}'||pg_sleep({s})-- ",          # PostgreSQL
]
_SLEEP_SECS = 3          # 주입 시 재울 초
_TIME_THRESHOLD = 2.5    # 지연 '있음' 판정 임계(초)


def _looks_erroring(text: str) -> bool:
    """응답이 '에러성'으로 보이나(①의 재시도 가치 판단 보조 — 확정 아님)."""
    t = (text or "").lower()
    return any(k in t for k in ("error", "exception", "syntax", "unexpected", "stack", "traceback"))


def _summarize_response(text: str) -> str:
    """near-miss 응답에서 LLM 트리아지가 판단하기 좋은 '핵심 한 줄'을 뽑는다(증거 정제).

    7b 에 raw HTML/본문을 통째로 주면 핵심 신호('UnauthorizedError' 등)가 묻혀 오판한다.
    우선순위: ① JSON 의 message/error 필드 ② HTML <title> ③ 태그 제거·공백 압축한 선두 텍스트.
    예) '{\"message\":\"Unsupported protocol version\"}' → 'Unsupported protocol version',
        '<title>UnauthorizedError: ...</title>' → 'UnauthorizedError: ...'.
    """
    import json as _json
    t = (text or "").strip()
    if not t:
        return ""
    m = re.search(r"\{.*\}", t, re.DOTALL)
    if m:
        try:
            obj = _json.loads(m.group(0))
            if isinstance(obj, dict):
                for k in ("message", "error", "msg", "detail", "title", "reason"):
                    v = obj.get(k)
                    if isinstance(v, str) and v.strip():
                        return v.strip()[:160]
        except (ValueError, TypeError):
            pass
    mt = re.search(r"<title[^>]*>(.*?)</title>", t, re.IGNORECASE | re.DOTALL)
    if mt and mt.group(1).strip():
        return re.sub(r"\s+", " ", mt.group(1)).strip()[:160]
    plain = re.sub(r"<[^>]+>", " ", t)
    plain = re.sub(r"\s+", " ", plain).strip()
    return plain[:160]


class SQLiDetector(Detector):
    vuln_type = VULN_SQLI

    def __init__(self, timeout: float = 10.0, try_time_based: bool = True,
                 delay: float = 0.0, payload_advisor: Any = None) -> None:
        self.timeout = timeout
        self.try_time_based = try_time_based
        # 요청 간 간격(초) — 연약한/공유 대상(Juice Shop 등)을 과부하로 죽이지 않도록.
        # 지연은 경과시간 측정 밖에서 적용해 시간 기반 탐지에 영향 없음.
        self.delay = delay
        # ① 적응형 페이로드 변이(LLMPayloadAdvisor, 선택). 표준 페이로드가 '반응은 있는데
        # 미확정'일 때만 호출해 대안 페이로드를 받는다. 확정은 결정론 게이트(_error_hits)가
        # 그대로 하므로 LLM 이 오탐을 못 만든다(0 FP 보존).
        self.payload_advisor = payload_advisor

    # --- HTTP 헬퍼 ---------------------------------------------------------

    @staticmethod
    def _url_with_param(url: str, param: str, value: str) -> str:
        return set_query_param(url, param, value)

    @staticmethod
    def _base_value(target: InjectionTarget) -> str:
        """원본 요청에 쓸 기준값 (기존 값이 있으면 사용, 없으면 1)."""
        if target.kind in ("json_body", "form_body"):
            v = (target.body_template or {}).get(target.param)
            return "1" if v is None else str(v)
        if target.kind in ("header", "cookie"):
            return "1"
        return get_query_param(target.url, target.param) or "1"

    def _cookies(self, session) -> dict:
        try:
            return {c["name"]: c["value"] for c in session.driver.get_cookies()}
        except Exception:  # noqa: BLE001
            return {}

    def _probe(self, target: InjectionTarget, value: str, cookies: dict):
        """주입 값을 대상 방식(쿼리/JSON 본문)에 맞게 실어 보낸다. (resp, 경과초) 반환.

        - query     : GET, 쿼리 파라미터에 value 를 얹음
        - json_body : POST/PUT/PATCH, 본문 틀의 `param` 필드만 value 로 치환
        - form_body : POST urlencoded, 본문 틀의 `param` 필드만 value 로 치환
        """
        t0 = time.monotonic()
        if target.kind == "json_body":
            body = dict(target.body_template or {})
            body[target.param] = value
            r = requests.request(
                (target.method or "POST").upper(), target.url,
                json=body, cookies=cookies, timeout=self.timeout,
            )
        elif target.kind == "form_body":
            body = dict(target.body_template or {})
            body[target.param] = value
            r = requests.request(
                (target.method or "POST").upper(), target.url,
                data=body, cookies=cookies, timeout=self.timeout,
            )
        elif target.kind == "header":
            r = requests.get(target.url, headers={target.param: value},
                            cookies=cookies, timeout=self.timeout)
        elif target.kind == "cookie":
            r = requests.get(target.url, cookies={**cookies, target.param: value},
                            timeout=self.timeout)
        else:
            r = requests.get(
                self._url_with_param(target.url, target.param, value),
                cookies=cookies, timeout=self.timeout,
            )
        dt = time.monotonic() - t0
        if self.delay:                 # 경과시간 측정 후 지연 (시간 기반 탐지 보존)
            time.sleep(self.delay)
        return r, dt

    def _adaptive_retry(self, target: InjectionTarget, base_val: str,
                        base_resp: Any, base_errs: set, cookies: dict) -> dict:
        """① 표준 미확정 시, '따옴표에 반응했는가'를 보고 LLM 변이로 재시도.

        LLM 은 페이로드만 제안하고, 확정은 _error_hits(SQL 오류 시그니처)가 한다 →
        변이가 실제 SQL 오류를 새로 유발할 때만 신호(0 FP 보존). 반응(상태변화/에러성)이
        없으면 호출조차 안 해 비용·오탐을 막는다(바운드).
        """
        adv = self.payload_advisor
        if adv is None:
            return {}
        try:
            if not adv.available():
                return {}
        except Exception:  # noqa: BLE001
            return {}
        try:
            r, _ = self._probe(target, base_val + "'", cookies)
        except Exception:  # noqa: BLE001
            return {}
        reacted = (r.status_code != base_resp.status_code) or _looks_erroring(r.text)
        if not reacted:
            return {}
        try:
            payloads = adv.mutate({"base_status": base_resp.status_code,
                                   "probe_status": r.status_code,
                                   "snippet": (r.text or "")[:200]})
        except Exception:  # noqa: BLE001
            return {}
        for p in (payloads or [])[:6]:
            try:
                rr, _ = self._probe(target, base_val + p, cookies)
            except Exception:  # noqa: BLE001
                continue
            new = self._error_hits(rr.text) - base_errs
            if new:
                return {"error-based": {"errors": sorted(new), "probe": p,
                                        "via": "llm-mutated"}}
        return {}

    # --- 탐지 --------------------------------------------------------------

    def run(self, session, target: InjectionTarget) -> list[Finding]:
        if target.kind not in ("query", "json_body", "form_body", "header", "cookie"):
            return []  # 브라우저 제출 form/기타는 이번 버전 범위 밖

        cookies = self._cookies(session) if session is not None else {}
        base_val = self._base_value(target)
        method = (target.method or "GET").upper()

        try:
            base_resp, base_dt = self._probe(target, base_val, cookies)
        except Exception:  # noqa: BLE001
            return []

        base_text = base_resp.text
        base_errs = self._error_hits(base_text)
        signals: dict[str, object] = {}

        # 1) 오류 기반 (여러 컨텍스트의 구조 깨는 문자 시도)
        reacted_probe: dict | None = None   # 확정은 아니나 '반응'한 프로브(near-miss 원재료)
        for probe in ERROR_PROBES:
            try:
                r, _ = self._probe(target, base_val + probe, cookies)
            except Exception:  # noqa: BLE001
                continue
            new_errs = self._error_hits(r.text) - base_errs
            if new_errs:
                signals["error-based"] = {"errors": sorted(new_errs), "probe": probe}
                break
            # SQL 시그니처(확정)엔 못 미쳤지만 '실제 반응'이면 near-miss 후보로 기억.
            # 반응 = 상태변화 OR 'base 엔 없던' 에러성(error-based 가 NEW 오류만 보듯 차등).
            # base 도 똑같이 에러성이면(예: 인증 401 페이지) 반응이 아니다 → 가짜 near-miss 제거.
            if reacted_probe is None and (
                r.status_code != base_resp.status_code or
                (_looks_erroring(r.text) and not _looks_erroring(base_text))):
                reacted_probe = {"probe": probe, "status": r.status_code,
                                 "base_status": base_resp.status_code,
                                 "snippet": (r.text or "")[:600]}

        # 2) 불리언 기반 — 컨텍스트(숫자/문자열/LIKE) × 표현변형(원형//**/·대소문자)
        signals_bool = self._boolean_scan(target, base_val, base_text, cookies)
        if signals_bool:
            signals["boolean-based"] = signals_bool

        # 3) 시간 기반 — 타이밍은 노이즈가 커서 단일 측정은 못 믿는다. 지연 후보가 뜨면
        #    반드시 재확인한다(아래 _confirm_time_based): 반복 재현 + SLEEP(0) 대조군 차등.
        #    일회성 스파이크·엔드포인트 자체 지연(리다이렉트 추적 등) FP 를 제거(0 FP 보존).
        if self.try_time_based:
            try:
                for tmpl in _TIME_TEMPLATES:
                    conf = self._confirm_time_based(target, base_val, base_dt, tmpl, cookies)
                    if conf:
                        signals["time-based"] = conf
                        break
            except Exception:  # noqa: BLE001
                pass

        if not signals:
            # ① 적응형: 표준이 '반응은 있으나 미확정'이면 LLM 변이로 재시도(확정은 게이트)
            adaptive = self._adaptive_retry(target, base_val, base_resp, base_errs, cookies)
            if adaptive:
                signals.update(adaptive)
            elif reacted_probe is not None:
                # 변이로도 확정 못 함 — 하지만 '반응'은 있었다. 조용히 버리지 않고
                # near-miss 로 격리해 LLM 트리아지/사람 검토로 넘긴다(FN 축소, 확정 아님).
                return [self._near_miss(target, method, base_val, reacted_probe)]
            else:
                return []

        # 신호 우선순위로 대표 신호/신뢰도 결정
        order = [("error-based", 0.9), ("boolean-based", 0.8), ("time-based", 0.85)]
        signal, confidence = next((s, c) for s, c in order if s in signals)

        return [
            Finding(
                vuln_type=self.vuln_type,
                location={"url": target.url, "method": method, "param": target.param,
                          "kind": target.kind, "body_template": target.body_template},
                signal=signal,
                confidence=confidence,
                evidence=Evidence(
                    request=f"{method} {target.url} [{target.param}] base={base_val!r}",
                    response_excerpt=self._error_excerpt(base_text, signals),
                    detail={"signals": signals, "base_status": base_resp.status_code,
                            "kind": target.kind},
                ),
                repro_steps=[
                    f"기준 요청: {target.param}={base_val}"
                    + {"json_body": " (JSON 본문)",
                       "form_body": " (폼 본문)"}.get(target.kind, ""),
                    "변형 요청과 비교: 오류 문자열 / 참·거짓 응답 차이 / 지연",
                    f"탐지 신호: {', '.join(signals.keys())}",
                ],
            )
        ]

    def _confirm_time_based(self, target: InjectionTarget, base_val: str,
                            base_dt: float, tmpl: str, cookies: dict) -> dict | None:
        """지연 후보를 재확인해 time-based 를 확정한다(단일 측정 FP 제거).

        타이밍은 네트워크·부하로 한 번쯤 튄다. 그래서 한 번의 지연으로 확정하지 않고:
          ① SLEEP(n) 주입이 지연되나(기준 대비) → ② 같은 SLEEP(n) 을 '다시' 쏴 재현되나
             (일회성 스파이크면 여기서 탈락) → ③ 대조군 SLEEP(0) 과의 '차등'이 충분한가
             (엔드포인트 자체가 느린 경우 — 리다이렉트 추적 등 — 여기서 탈락).
        셋 다 만족해야 확정. 측정을 여러 번 교차하는 것뿐, 여전히 100% 결정론이다.
        """
        margin = _TIME_THRESHOLD - 0.5                        # 지연 '있음' 여유(초)

        def _delayed(dt: float) -> bool:                     # 기준 대비 유의 지연?
            return dt >= _TIME_THRESHOLD and dt - base_dt >= margin

        payload = tmpl.format(v=base_val, s=_SLEEP_SECS)
        _, dt1 = self._probe(target, payload, cookies)
        if not _delayed(dt1):
            return None
        # ② 재현: 같은 SLEEP 를 다시 — 일회성 스파이크면 재현 안 돼 탈락
        _, dt2 = self._probe(target, payload, cookies)
        if not _delayed(dt2):
            self._log(f"        (time-based 후보 {round(dt1,2)}s 재현 실패 "
                      f"{round(dt2,2)}s → 스파이크 FP 기각)")
            return None
        # ③ 대조군 SLEEP(0): 주입 지연이 SLEEP 때문인지 확인(엔드포인트 자체 지연 배제).
        #    SLEEP(n) 이 SLEEP(0) 보다 margin 이상 느려야 '실제로 재운' 것.
        _, dt0 = self._probe(target, tmpl.format(v=base_val, s=0), cookies)
        if (min(dt1, dt2) - dt0) < margin:
            self._log(f"        (time-based 대조군 SLEEP(0)={round(dt0,2)}s 와 "
                      f"차등 부족 → 엔드포인트 자체 지연 FP 기각)")
            return None
        return {"delay_s": round(dt1, 2), "confirm_s": round(dt2, 2),
                "control_s": round(dt0, 2), "payload": payload,
                "verified": "반복 재현 + SLEEP(0) 대조군 차등"}

    def _near_miss(self, target: InjectionTarget, method: str, base_val: str,
                   reacted: dict) -> Finding:
        """반응했으나 확정 못 한 입력점을 near-miss Finding 으로 만든다(확정 아님).

        signal=SIGNAL_NEAR_MISS, 낮은 신뢰도. 오케스트레이터가 report.near_misses 로
        격리하므로 확정 집합(0 FP)에는 절대 섞이지 않는다. LLM 트리아지가 '검토 필요'로
        승격 가능(사유만 — 확정 권한 없음).
        """
        return Finding(
            vuln_type=VULN_SQLI,
            location={"url": target.url, "method": method, "param": target.param,
                      "kind": target.kind, "body_template": target.body_template},
            signal=SIGNAL_NEAR_MISS,
            confidence=0.3,
            evidence=Evidence(
                request=f"{method} {target.url} [{target.param}] probe={reacted.get('probe')!r}",
                # 증거 정제: raw 본문 대신 핵심 한 줄(JSON message/HTML title/압축 텍스트).
                response_excerpt=_summarize_response(reacted.get("snippet", "")) or
                                 str(reacted.get("snippet", ""))[:160],
                detail={"near_miss": {
                    "why": "따옴표/구조 프로브에 반응(상태변화 또는 에러성)했으나 SQL 오류 "
                           "시그니처·불리언 차등 미확인 → 확정 게이트 미통과",
                    "probe": reacted.get("probe"),
                    "status": reacted.get("status"),
                    "base_status": reacted.get("base_status"),
                    "summary": _summarize_response(reacted.get("snippet", "")),
                    "kind": target.kind}},
            ),
            repro_steps=[
                f"프로브 주입: {target.param}={base_val}{reacted.get('probe','')}",
                f"관찰: 상태 {reacted.get('base_status')}→{reacted.get('status')} / 에러성 응답",
                "확정 실패 사유: SQL 오류 시그니처 미검출(결정론 게이트 미통과)",
            ],
        )

    # --- 특정 페이로드 재시도 (검색 기반 재시도 루프용) --------------------

    def try_payload(self, session, target: InjectionTarget, payload: str) -> dict | None:
        """advisor 가 제안한 페이로드 하나를 주입해 오류 기반 신호를 확인.

        기본 스캔이 실패했을 때, 검색/휴리스틱이 제안한 대체 페이로드로 재시도하는
        용도(OT 9-10주: 실패 시 수정해 재실행). 새 DB 오류가 나타나면 신호로 본다.
        """
        cookies = self._cookies(session) if session is not None else {}
        base_val = self._base_value(target)
        try:
            base_resp, _ = self._probe(target, base_val, cookies)
            inj_resp, _ = self._probe(target, payload, cookies)
        except Exception:  # noqa: BLE001
            return None
        new_errs = self._error_hits(inj_resp.text) - self._error_hits(base_resp.text)
        if new_errs:
            return {"signal": "error-based", "errors": sorted(new_errs), "payload": payload}
        return None

    # --- 불리언 스캔 (컨텍스트 × 표현변형) ---------------------------------

    def _boolean_scan(
        self, target: InjectionTarget, base_val: str, base_text: str, cookies: dict
    ) -> dict | None:
        """불리언 기반 탐지 — 2단계로 요청 수를 억제한다.

        1단계: 컨텍스트 × **여러 조건 표현**(=, 부등호, LIKE, BETWEEN, IN)을 원형으로 시도.
               '1=1' 같은 특정 패턴을 막는 필터는 다른 조건으로 우회된다.
        2단계: 1단계가 다 실패하면, 고전형 쌍에 **표현 변형**(/**/·대소문자·이중인코딩)을
               적용해 공백/따옴표 필터 우회를 시도.

        0단계(안정성 가드): 무해 요청이 재현되는가? 비결정(랜덤/논스/타임스탬프) 엔드포인트는
            true/false 응답 차등이 주입과 무관하게 생겨 오탐한다. 동일 무해 요청 2회의 유사도가
            문턱 미만이면 boolean-based 를 기권한다(0 FP 보존; error/time 경로는 그대로 돈다).
            예: /rest/captcha 는 매 요청 랜덤 → 동일요청 유사도 0.83~0.89 로 노이즈가 문턱급.
        """
        # 0단계: 비결정 엔드포인트면 기권 — 무해 요청 2회가 안 닮으면 퍼지 오라클을 믿지 않는다.
        stable_min = 0.95
        try:
            recheck, _ = self._probe(target, base_val, cookies)
        except Exception:  # noqa: BLE001
            return None
        if self._similar(base_text, recheck.text) < stable_min:
            return None
        # 1단계: 조건 다양화 (표현 변형 없음)
        for pair in boolean_pairs(base_val):
            hit = self._try_pair(target, base_text, cookies, pair, "none")
            if hit:
                return hit
        # 2단계: 표현 변형 (필터 우회) — 고전형 쌍에만
        for pair in classic_boolean_pairs(base_val):
            for obf_name in ("comment_space", "case", "double_url_encode"):
                hit = self._try_pair(target, base_text, cookies, pair, obf_name)
                if hit:
                    return hit
        return None

    def _try_pair(self, target, base_text, cookies, pair, obf_name) -> dict | None:
        true_p = obfuscate(pair.true_payload, obf_name)
        false_p = obfuscate(pair.false_payload, obf_name)
        try:
            true_resp, _ = self._probe(target, true_p, cookies)
            false_resp, _ = self._probe(target, false_p, cookies)
        except Exception:  # noqa: BLE001
            return None
        sim_bt = self._similar(base_text, true_resp.text)
        sim_tf = self._similar(true_resp.text, false_resp.text)
        if sim_bt >= 0.9 and sim_tf <= 0.9:
            return {
                "context": pair.context,
                "obfuscation": obf_name,
                "condition": pair.true_payload,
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
