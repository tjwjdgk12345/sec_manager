"""VulnSpec 사양 — GuidedAgent(범용 하이브리드 오케스트레이터)에 주입하는 종류별 정의.

각 spec: 행동(action) 핸들러 + 결정론 신호 탐지 + 최소증거 규칙 + 프롬프트.
핸들러는 '측정'만 하고, 측정에서 진짜 신호가 나오면 관측 dict 에 signal 플래그를 단다
(드라이버의 detect_signal 이 그걸 보고 확정 — LLM 상상 불가 = 0 FP).
"""

from __future__ import annotations

from difflib import SequenceMatcher
from typing import Any, Callable

from .guided import VulnSpec, _signal_scan

MeasureFn = Callable[[str], dict]

# ================= SQLi =================
_SQLI_SYS = (
    "너는 SQL injection 조사 오케스트레이터다. 지금까지의 '관측'을 보고 **다음 한 가지 행동만** "
    "JSON 으로 정하라(한 번에 하나). 가능한 행동:\n"
    "- {\"action\":\"probe\",\"value\":\"<주입할 값>\"} : 그 값을 파라미터에 넣어 측정.\n"
    "- {\"action\":\"timing\"} : 시간 기반 점검(드라이버가 SLEEP 재측정+대조군을 알아서 처리).\n"
    "- {\"action\":\"union\"} : 검색·목록처럼 **응답에 입력/결과가 되비치는** 엔드포인트에서 "
    "UNION 으로 실제 데이터를 추출해 확정(드라이버가 컬럼수·반영컬럼·추출을 실측).\n"
    "- {\"action\":\"conclude\",\"vulnerable\":true/false,\"reason\":\"<근거>\"} : 판정.\n"
    "지침:\n"
    "- 먼저 기준값 뒤에 ' 를 붙여(예: \"1'\") **기준엔 없던 db_error 가 새로 뜨는지** 보라(SQLi 강신호).\n"
    "- 애매하면 불리언(\"<기준> AND 1=1\" vs \"<기준> AND 1=2\")으로 length 차이를 보라.\n"
    "- **응답에 주입값/검색결과가 반영되는 엔드포인트인데 db_error 가 안 뜨면 union 을 시도하라** "
    "— 추출이 실증되면 그걸로 확정이다.\n"
    "- **이미 시도한 값은 다시 고르지 마라**. 진전이 없으면 다른 컨텍스트를 시도하라.\n"
    "- db_error 가 새로 떴으면 conclude(vulnerable=true). 여러 시도에도 신호가 전혀 없으면 "
    "conclude(vulnerable=false).\n"
    "**출력 규칙(엄수): JSON 객체 하나만 출력한다. 앞뒤에 설명·코드블록(```)·다른 언어 금지. "
    "reason 등 모든 문자열은 한국어로 쓴다.** 예: {\"action\":\"probe\",\"value\":\"1'\"}"
)
_TIME_MS = 2500
_CTRL_MARGIN_MS = 2000


def sqli_spec(measure_fn: MeasureFn, base_value: str = "1",
              union_fn: Callable[[Any], dict] | None = None) -> VulnSpec:
    st: dict = {"err": None, "last_err": None}

    def base_fn() -> dict:
        o = dict(measure_fn(base_value))
        st["err"] = o.get("db_error")
        o["value"] = base_value
        o["_role"] = "base"
        return o

    def probe(d: dict) -> dict:
        v = str(d.get("value", ""))
        o = dict(measure_fn(v))
        o["value"] = v
        e = o.get("db_error")
        if e:
            st["last_err"] = e                       # 엔진 추정 힌트(union 에 전달)
        if e and e != st["err"]:
            o["signal"] = "error-based"
        return o

    def union(_d: dict) -> dict:
        # 결정론 UNION 추출(attach_exploit)을 한 '행동'으로. 실제 추출/반영 실증이 있을 때만
        # signal 을 달아 확정(0 FP). 엔진은 그간 관측한 db_error 로 추정.
        o = dict(union_fn(st["last_err"] or st["err"]))   # type: ignore[misc]
        o["check"] = "union"
        return o

    def timing(_d: dict) -> dict:
        p3 = f"{base_value}' AND SLEEP(3)-- "
        t1 = measure_fn(p3).get("elapsed_ms", 0)
        if t1 < _TIME_MS:
            return {"check": "timing", "verdict": "no_delay", "t1_ms": t1}
        t2 = measure_fn(p3).get("elapsed_ms", 0)                 # 재현
        c = measure_fn(f"{base_value}' AND SLEEP(0)-- ").get("elapsed_ms", 0)  # 대조군
        ok = t1 >= _TIME_MS and t2 >= _TIME_MS and (min(t1, t2) - c) >= _CTRL_MARGIN_MS
        o = {"check": "timing", "verdict": "confirmed" if ok else "rejected",
             "t1_ms": t1, "t2_ms": t2, "control_ms": c}
        if ok:
            o["signal"] = "time-based"
        return o

    def min_ev(tried: set) -> bool:
        return any("'" in v for v in tried)

    def fmt(obs: list) -> str:
        lines = []
        for o in obs:
            if o.get("_role") == "base":
                lines.append(f"기준값 {o.get('value')!r}: status={o.get('status')} "
                             f"length={o.get('length')} db_error={o.get('db_error')!r}")
            elif o.get("check") == "union":
                if o.get("confirmed"):
                    ge = o.get("grounded_exploit", {})
                    lines.append(f"  UNION 추출 성공 → 확정: 컬럼 {ge.get('columns')} "
                                 f"반영#{ge.get('reflected_column')} "
                                 f"추출={str(ge.get('extracted', ''))[:40]!r}")
                else:
                    lines.append(f"  UNION 시도 실패: {o.get('note', '')}")
            elif "check" in o:
                lines.append(f"  timing점검: {o}")
            elif "note" in o:
                lines.append(f"  (가드: {o['note']})")
            else:
                flag = " **새 SQL오류!**" if o.get("signal") == "error-based" else ""
                lines.append(f"  value={o.get('value')!r}: status={o.get('status')} "
                             f"length={o.get('length')} db_error={o.get('db_error')!r}{flag} "
                             f"summary={str(o.get('summary', ''))[:70]!r}")
        return "관측:\n" + "\n".join(lines)

    actions: dict = {"probe": probe, "timing": timing}
    dedup = {"probe": "value"}
    if union_fn is not None:                 # 반영형 UNION 확정 행동(배선된 경우만)
        actions["union"] = union
        dedup["union"] = "action"            # 1회만(과도한 UNION 요청 방지)
    return VulnSpec("sqli", _SQLI_SYS, actions, _signal_scan, min_ev, fmt, dedup, base_fn)


# ================= XSS =================
_XSS_SYS = (
    "너는 반사형 XSS 조사 오케스트레이터다. 지금까지의 '관측'을 보고 **다음 한 가지 행동만** "
    "JSON 으로 정하라. 가능한 행동:\n"
    "- {\"action\":\"probe\",\"prefix\":\"<컨텍스트 탈출 접두>\"} : 그 접두 뒤에 고유 태그+실행 "
    "프로브를 붙여 주입하고 reflected/dom_parsed/executed 를 관측.\n"
    "- {\"action\":\"conclude\",\"vulnerable\":true/false,\"reason\":\"<근거>\"} : 판정.\n"
    "지침:\n"
    "- 다양한 prefix(빈 문자열, \", ', \"'>, </title>, </script>)를 시도해 **executed=true** 를 "
    "유도하라. executed=true 면 스크립트 실행 성공 = 취약 확정.\n"
    "- dom_parsed 만 true 면 주입은 됐으나 실행 전 단계 — 다른 prefix 로 컨텍스트를 더 깨라.\n"
    "- **이미 시도한 prefix 는 다시 고르지 마라.** 여러 prefix 에도 executed 가 안 나오면 "
    "conclude(vulnerable=false).\n"
    "**출력 규칙(엄수): JSON 객체 하나만 출력한다. 반드시 \"action\" 키가 있어야 하고 값은 "
    "\"probe\" 또는 \"conclude\". 앞뒤에 설명·코드블록(```)·다른 언어 금지. reason 등 모든 "
    "문자열은 한국어로 쓴다.** 첫 예: {\"action\":\"probe\",\"prefix\":\"\"}  "
    "다음 예: {\"action\":\"probe\",\"prefix\":\"</title>\"}"
)


def xss_spec(probe_fn: Callable[[str], dict]) -> VulnSpec:
    def probe(d: dict) -> dict:
        pre = str(d.get("prefix", ""))
        o = dict(probe_fn(pre))
        o["prefix"] = pre
        if o.get("executed"):
            o["signal"] = "reflected-executed"
        return o

    def min_ev(tried: set) -> bool:
        return len(tried) >= 2        # 최소 2개 컨텍스트는 시도 후에만 '정상' 결론

    def fmt(obs: list) -> str:
        lines = []
        for o in obs:
            if "note" in o:
                lines.append(f"  (가드: {o['note']})")
            else:
                flag = " **실행됨!**" if o.get("executed") else ""
                lines.append(f"  prefix={o.get('prefix')!r}: reflected={o.get('reflected')} "
                             f"dom_parsed={o.get('dom_parsed')} executed={o.get('executed')}{flag}")
        return "관측(아직 없음 — probe 로 시작)" if not lines else "관측:\n" + "\n".join(lines)

    return VulnSpec("xss", _XSS_SYS, {"probe": probe}, _signal_scan, min_ev, fmt,
                    {"probe": "prefix"})


# ================= IDOR =================
_IDOR_SYS = (
    "너는 IDOR(접근통제) 조사 오케스트레이터다. 객체 식별자를 바꿔 **다른 사용자의 객체**에 "
    "접근되는지 본다. 지금까지의 '관측'을 보고 **다음 한 가지 행동만** JSON 으로 정하라:\n"
    "- {\"action\":\"access\",\"url\":\"<검사할 객체 URL>\"} : 드라이버가 그 URL 을 공격자/피해자/"
    "비인증 토큰으로 각각 요청해 비교(공격자가 피해자 데이터에 닿는지 + 공개데이터 아닌지).\n"
    "- {\"action\":\"conclude\",\"vulnerable\":true/false,\"reason\":\"<근거>\"} : 판정.\n"
    "지침:\n"
    "- **먼저 위에 주어진 '대상 객체' URL 을 그대로 access 하라**(그게 피해자 소유 객체다). "
    "그 뒤 필요하면 끝 숫자 ±1 인접 id 도 시도.\n"
    "- 관측에서 attacker_status=200 & same_as_victim=true & public=false 면 **IDOR 확정**.\n"
    "- public=true(비인증으로도 같은 데이터)면 공개데이터라 IDOR 아님.\n"
    "- **이미 시도한 URL 은 다시 고르지 마라.** 여러 객체에도 교차접근이 없으면 "
    "conclude(vulnerable=false).\n"
    "**출력 규칙(엄수): JSON 객체 하나만 출력한다. 앞뒤에 설명·코드블록(```)·다른 언어 금지. "
    "reason 등 모든 문자열은 한국어로 쓴다.** 예: {\"action\":\"access\",\"url\":\"/rest/basket/7\"}"
)

# access_fn(url, token|None) -> {"status": int, "body": str}
AccessFn = Callable[[str, Any], dict]


def _similar(a: str, b: str) -> bool:
    a, b = a or "", b or ""
    if not a and not b:
        return False
    return SequenceMatcher(None, a[:2000], b[:2000]).ratio() >= 0.9


def idor_spec(access_fn: AccessFn, attacker_token: Any, victim_token: Any,
              object_hint: str = "") -> VulnSpec:
    def access(d: dict) -> dict:
        url = str(d.get("url", ""))
        a = access_fn(url, attacker_token)
        v = access_fn(url, victim_token)
        u = access_fn(url, None)                      # 비인증 기준(공개데이터 배제)
        same_victim = (a.get("status") == 200 and _similar(a.get("body", ""), v.get("body", "")))
        public = _similar(v.get("body", ""), u.get("body", ""))
        o = {"url": url, "attacker_status": a.get("status"), "victim_status": v.get("status"),
             "same_as_victim": same_victim, "public": public}
        # 공격자가 피해자 데이터에 닿고(200+동일), 공개데이터가 아닐 때만 신호
        if same_victim and not public:
            o["signal"] = "horizontal-idor"
        return o

    def min_ev(tried: set) -> bool:
        return len(tried) >= 1                         # 최소 한 객체는 교차접근 시도 후 '정상'

    def fmt(obs: list) -> str:
        lines = []
        for o in obs:
            if "note" in o:
                lines.append(f"  (가드: {o['note']})")
            else:
                flag = " **교차접근!**" if o.get("signal") else ""
                lines.append(f"  url={o.get('url')!r}: attacker={o.get('attacker_status')} "
                             f"victim={o.get('victim_status')} same_as_victim={o.get('same_as_victim')} "
                             f"public={o.get('public')}{flag}")
        head = f"대상 객체(피해자 소유 추정): {object_hint}\n" if object_hint else ""
        return head + ("관측(아직 없음 — access 로 시작)" if not lines
                       else "관측:\n" + "\n".join(lines))

    return VulnSpec("idor", _IDOR_SYS, {"access": access}, _signal_scan, min_ev, fmt,
                    {"access": "url"})
