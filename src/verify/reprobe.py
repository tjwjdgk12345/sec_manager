"""검증(verify) 단계 — 확정 finding 을 **새 요청으로 다시 프로브**해 재현되는지 확인한다.

탐지 단계의 판정(증거 카드 + N=3 투표 + 수치 가드)과 독립적으로, 결정론 오라클만으로 같은
입력점을 다시 찔러 본다. LLM 은 부르지 않는다. 재현되면 verified=True, 아니면 False 와 사유를
남긴다(finding 자체는 지우지 않는다 — 탐지 집합은 불변, 검증 플래그만 실측값이 된다).

클래스별 재현 규칙:
  SQLi : 확정 신호에 맞는 결정론 오라클을 먼저(그다음 나머지 오라클) 새로 실행.
         db_error 신규성(2회) · context-break 깨짐/복구 · boolean(AND 지터 가드 / 탐지 때 쓴 참·거짓 쌍 /
         기본 OR 쌍) · time-delay SLEEP(5)×2. 하나라도 재현되면 성공.
  XSS  : 탐지 때 실행된 접두(prefix)와 기본 접두로 새 고유 마커 프로브를 다시 주입 → 브라우저에서
         window 마커가 실행(executed=true)되면 성공.
  IDOR : 4계정(attacker/victim/anon/owner) 교차접근을 새로 요청 → 결정론 atom(교차 200 + 길이 유사
         + 익명 비공개 + 소유자 상이)이 다시 cross-access 를 내면 성공.
"""
from __future__ import annotations

from typing import Any

# 각 함수는 {"ok": bool, "note": str, "oracle": str} 를 돌려준다.


def _res(ok: bool, oracle: str, note: str, ran: bool = True) -> dict:
    # ran=False: 재프로브 자체를 못 함(도구 없음·오류) → 미재현과 구분(강등 근거 아님)
    return {"ok": bool(ok), "oracle": oracle, "note": note, "ran": bool(ran)}


def _verdict_of(finding: Any) -> dict:
    det = getattr(getattr(finding, "evidence", None), "detail", None) or {}
    v = det.get("llm_verdict") or {}
    return v if isinstance(v, dict) else {}


def _db_error_repro(raw: Any) -> bool:
    """기준값(1)에는 없던 DB 오류가 특수문자 변형에서 **2회 연속** 새로 나타나는가."""
    def err(v: str):
        try:
            r = raw.call("sql_probe", {"value": v})
        except Exception:  # noqa: BLE001
            return "__fail__"
        if not isinstance(r, dict) or "error" in r:
            return "__fail__"
        return r.get("db_error")
    base = err("1")
    if base == "__fail__":
        return False
    for v in ("1'", "1\"", "1'))-- -"):
        e1, e2 = err(v), err(v)
        if e1 not in (None, "__fail__") and e1 != base and e2 not in (None, "__fail__") and e2 != base:
            return True
    return False


def reprobe_sqli(raw: Any, finding: Any, verbose: bool = False) -> dict:
    """SQLi 재현. raw = 그 입력점에 바인딩된 **새** sql_probe 레지스트리(build_sqli_tools)."""
    from ..agents import multiagent as MA
    v = _verdict_of(finding)
    sig = (v.get("signal") or getattr(finding, "signal", "") or "").lower()
    pair = v.get("bool_pair")

    def ctx_break():
        return MA._reconfirm_context_break(raw, verbose) is not None

    def boolean():
        if MA._reconfirm_boolean(raw, verbose):
            return True
        if pair and len(pair) == 2 and MA._reconfirm_boolean_pair(raw, pair[0], pair[1], verbose, "탐지쌍"):
            return True
        s, _ = MA._boolean_pair_rescue(raw, "", verbose, use_llm=False)
        return bool(s)

    oracles = [("db_error", lambda: _db_error_repro(raw)),
               ("context-break", ctx_break),
               ("boolean", boolean),
               ("time-delay", lambda: MA._reconfirm_time_delay(raw, verbose))]
    first = {"db_error": "db_error", "error-based": "db_error", "quote-break": "context-break",
             "boolean-diff": "boolean", "boolean-based": "boolean",
             "time-delay": "time-delay", "time-based": "time-delay"}.get(sig)
    if first:
        oracles.sort(key=lambda o: o[0] != first)
    for name, fn in oracles:
        try:
            if fn():
                return _res(True, name, f"재프로브 재현: SQLi {name} 오라클이 새 요청에서 다시 확정")
        except Exception as exc:  # noqa: BLE001
            if verbose:
                print(f"    [재프로브 {name} 오류] {str(exc)[:80]}")
    return _res(False, "", "재프로브 미재현: 새 요청에서 SQLi 결정론 오라클(db_error·context-break·boolean·time) 전부 음성")


def reprobe_xss(raw: Any, finding: Any, verbose: bool = False) -> dict:
    """XSS 재현. raw = 그 입력점에 바인딩된 **새** xss_probe 레지스트리(build_xss_tools, 브라우저 세션)."""
    from ..agents import multiagent as MA
    v = _verdict_of(finding)
    won = [o.get("prefix") for o in (v.get("_sink") or [])
           if isinstance(o, dict) and o.get("executed") and o.get("prefix") is not None]
    seeds = [a.get("prefix") for _t, a in MA._SEED_PROBES.get("xss", [])]
    tried: list = []
    for p in won + seeds:
        if p in tried:
            continue
        tried.append(p)
        try:
            r = raw.call("xss_probe", {"prefix": p})
        except Exception:  # noqa: BLE001
            continue
        if isinstance(r, dict) and r.get("executed"):
            return _res(True, "execution-marker",
                        f"재프로브 재현: 새 고유 마커 프로브(prefix={p!r})가 브라우저에서 실행")
    return _res(False, "", f"재프로브 미재현: 접두 {len(tried)}개 재주입, 실행 마커 없음")


def reprobe_idor(raw: Any, finding: Any, verbose: bool = False) -> dict:
    """IDOR 재현. raw = 그 피해자 객체에 바인딩된 **새** http_as 레지스트리(_idor_raw_tools)."""
    from ..agents import multiagent as MA
    sink: list = []
    for acc in ("attacker", "victim", "anon", "owner"):
        try:
            r = raw.call("http_as", {"account": acc})
        except Exception:  # noqa: BLE001
            continue
        if isinstance(r, dict) and "error" not in r:
            sink.append(r)
    sig, reason = MA._atom_check("idor", sink)
    if sig:
        return _res(True, "cross-access", f"재프로브 재현: 4계정 교차접근 atom 재확정 ({reason})")
    return _res(False, "", "재프로브 미재현: 4계정 재요청에서 결정론 교차접근 조건 불충족")


def attach(findings: list, vuln: str, raw: Any, verbose: bool = False) -> None:
    """finding 마다 재프로브를 돌려 evidence.detail['reprobe'] 에 결과를 붙인다."""
    fn = {"sqli": reprobe_sqli, "xss": reprobe_xss, "idor": reprobe_idor}.get(vuln)
    for f in findings or []:
        if getattr(f, "vuln_type", vuln) != vuln:
            continue
        if fn is None or raw is None:
            res = _res(False, "", "재프로브 미지원(대상 도구 없음)", ran=False)
        else:
            try:
                res = fn(raw, f, verbose)
            except Exception as exc:  # noqa: BLE001
                res = _res(False, "", f"재프로브 오류: {str(exc)[:80]}", ran=False)
        f.evidence.detail["reprobe"] = res
        if verbose:
            print(f"    [검증 재프로브] {vuln} {f.location.get('url','')} [{f.location.get('param','')}] → "
                  f"{'재현' if res['ok'] else '미재현'} ({res['oracle'] or '-'})")
