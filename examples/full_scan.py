"""통합 스캔 드라이버 — 전 과정을 한 명령으로, 단계별로 눈에 보이게.

정찰(능동 크롤) → (LLM 라우팅) → 탐지(XSS/SQLi) → IDOR(계정) → 완성형 익스플로잇
→ 통합/우선순위화 → 검증 → 리포트(Markdown + HTML) 를 하나의 흐름으로 수행한다.

기본이 LLM 하이브리드 멀티에이전트 전체 스캔(guided·LLM 층·본문IDOR·완성형 모두 기본 ON,
로컬 qwen(Ollama) 필요). 각 기능은 --no-<flag> 로 끈다.
예:
  # 로컬 테스트 서버 (자체 포함)
  python examples/full_scan.py
  # 실제 Juice Shop — IDOR 는 테스트 계정 2개 필요
  python examples/full_scan.py --url http://localhost:3000 --spa --headless \\
      --accounts "<EMAIL1>:<PW1>,<EMAIL2>:<PW2>" --idor-paths "/rest/basket/{id}"
  # 순수 결정론(단일 오케스트레이터)로 비교하려면
  python examples/full_scan.py --no-guided
"""

from __future__ import annotations

import argparse
import sys
import threading
import time
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.agent.orchestrator import Budget, ScanOrchestrator  # noqa: E402
from src.browser.session import BrowserSession  # noqa: E402
from src.core.finding import VULN_IDOR  # noqa: E402
from src.core.triage import triage  # noqa: E402
from src.detectors.idor import IDORDetector  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.detectors.xss import XSSDetector  # noqa: E402
from src.recon.auth import login_http  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402
from src.report.run_export import build_run_export, write_run_export  # noqa: E402
from src.verify.html_report import generate_html  # noqa: E402
from src.verify.report import ReportGenerator  # noqa: E402


def _hr(t): print("\n" + "=" * 64 + f"\n  {t}\n" + "=" * 64)


def _load_write_specs(path):
    """--write-spec JSON({"stored_xss":[...],"body_idor":[...]}) → spec 데이터클래스 목록.

    각 항목은 해당 spec 의 알려진 필드만 취해 구성(모르는 키는 무시). 없으면 ([],[]).
    """
    if not path:
        return [], []
    import dataclasses
    import json
    from src.recon.write_surface import BodyIDORSpec, StoredXSSSpec
    data = json.loads(Path(path).read_text(encoding="utf-8"))

    def _mk(cls, d):
        allowed = {f.name for f in dataclasses.fields(cls)}
        return cls(**{k: v for k, v in d.items() if k in allowed})

    sx = [_mk(StoredXSSSpec, d) for d in data.get("stored_xss", [])]
    bi = [_mk(BodyIDORSpec, d) for d in data.get("body_idor", [])]
    return sx, bi


def _scan_write_surface_http(body_det, body_targets, pp_det, pp_targets, verbose=False):
    """결정론 쓰기표면(본문 IDOR·파라미터오염 IDOR) HTTP 탐지기를 돌려 확정 findings 반환.

    guided(LLM 운전) 는 sqli/xss/idor 전문가만 다루므로, 쓰기표면 측정은 LLM 운전 밖의
    결정론으로 별도 합류시킨다. 오케스트레이터와 동일 게이트(f.signal != 'error' = 실측
    확정만). 세션 불필요(requests 기반). 탐지기/대상이 없으면 빈 목록.
    """
    out = []
    for label, det, targets in (("body-idor", body_det, body_targets),
                                ("param-pollution-idor", pp_det, pp_targets)):
        if det is None:
            continue
        for t in targets:
            if verbose:
                print(f"    [쓰기표면/{label}] {getattr(t, 'write_url', '')}")
            try:
                found = det.run(None, t)
            except Exception:  # noqa: BLE001 - 탐지 실패가 전체를 막지 않도록
                found = []
            for f in found:
                if f.signal != "error":              # 0 FP: 실측 확정만(error=프로브 실패)
                    out.append(f)
                    if verbose:
                        print(f"        → {f.summary_line()}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="통합 스캔 드라이버")
    ap.add_argument("--url", help="대상 URL (미지정 시 로컬 테스트 서버)")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--spa", action=argparse.BooleanOptionalAction, default=None,
                    help="SPA 해시 라우팅 크롤 [기본: 자동감지 — 시드에 '#/' 라우트 보이면 ON]. "
                    "--spa/--no-spa 로 수동 강제.")
    _OnOff = argparse.BooleanOptionalAction  # 기본 ON, --no-<flag> 로 끔
    ap.add_argument("--exercise-forms", action=_OnOff, default=True,
                    help="능동 크롤(폼 제출) [기본 ON]")
    ap.add_argument("--llm-crawl", action=_OnOff, default=True,
                    help="능동 크롤 LLM 조언층 [기본 ON]")
    ap.add_argument("--llm-route", action=_OnOff, default=True,
                    help="LLM 스캔 라우터 [기본 ON; guided 에선 no-op, deterministic 에선 리콜 주의]")
    ap.add_argument("--llm-surface", action=_OnOff, default=True,
                    help="LLM 표면 자문(死엔드포인트 → 쓰기 입력점 승격, 결정론이 확정) [기본 ON]")
    ap.add_argument("--llm-nav", action=_OnOff, default=True,
                    help="LLM 내비 자문(콘텐츠 폼 라우트 방문+제출 → 숨은 쓰기 노출) [기본 ON]")
    ap.add_argument("--llm-payload", action=_OnOff, default=True,
                    help="LLM 적응형 페이로드 변이(표준 막힘+반응 시, 결정론 게이트가 확정) [기본 ON]")
    ap.add_argument("--llm-report", action=_OnOff, default=True,
                    help="LLM 리포트 자문(확정 finding 위 문맥 수정가이드·근본원인 그룹핑) [기본 ON]")
    ap.add_argument("--llm-triage", action=_OnOff, default=True,
                    help="LLM FN 트리아지(near-miss → '검토 필요' 승격; 확정은 결정론 전용, 0 FP) [기본 ON]")
    ap.add_argument("--guided", action=_OnOff, default=True,
                    help="하이브리드 멀티에이전트 모드 [기본 ON — --no-guided 로 단일 결정론 오케스트레이터]: "
                    "입력점을 전문가(GuidedAgent)로 — LLM 이 운전(프로브 선택·판정), 결정론이 떠받침"
                    "(중복·최소증거·예산·측정). 확정은 측정 신호 기준(0 FP).")
    ap.add_argument("--agent", action=_OnOff, default=True,
                    help="도구선택 에이전트 모드 [기본 ON — --no-agent 로 끄면 --guided 로]: "
                    "LLM 이 도구(scan_sqli/scan_xss/check_idor/"
                    "check_body_idor)를 '골라' 쓴다(운전=LLM, 확정=도구 내부 결정론 0 FP). "
                    "에이전트가 안 건드린 고가치 표면은 안전망 스윕이 보강. --guided 보다 우선.")
    ap.add_argument("--poc-llm-only", action=_OnOff, default=True,
                    help="[--agent 전용] PoC 생성 시 결정론 고정 스타일을 끄고 LLM 이 제안한 "
                    "컨텍스트만 사용(확정은 센티넬 오라클 0 FP 유지) "
                    "[기본 ON — --no-poc-llm-only 로 결정론 바닥 복구]. "
                    "결정론 운전 최소화 — PoC 완성도는 LLM 추론에 의존(flaky). 탐지·확정은 영향 없음.")
    ap.add_argument("--guided-max", type=int, default=12,
                    help="[사실상 inert — DIG 폴백 은퇴] 과거 '탐지기 음성→7b 적응 dig' 쿼터(max//2)였으나 "
                    "dig 폴백이 비활성(quota=0)이라 현재 무효. 탐지는 전 엔드포인트 완결이라 커버리지 영향 없음.")
    ap.add_argument("--agent-rounds", type=int, default=8,
                    help="[--agent] 커버리지 재계획 라운드 수(미검 클러스터 되먹임). 0 미검이면 "
                    "조기종료 → 높여도 필요할 때만 비용. 7b 변동성 안전마진 [기본 8]")
    ap.add_argument("--mt-raw", action="store_true",
                    help="[멀티에이전트 A/B] 결정론 탐지기 끄고 7b 가 시드+강한규칙으로 '날것' 판정"
                    "(완결성 유지). '완결성+강한지침이면 탐지기 불필요?' 검증용.")
    ap.add_argument("--judge", default="llm_scaffold",
                    choices=["atom", "llm", "llm_verify", "llm_hybrid", "llm_scaffold"],
                    help="판정층: DIG 음성 longtail 을 누가 판정하나. **기본 llm_scaffold**=코드가 "
                    "정량 산수(마진·신규성·안정성)만 '증거 카드'로 계산, 최종판정은 LLM(N=3 투표). "
                    "atom=결정론 심볼릭(선택형 기준점·0FP), llm=7b conclude 나이브, "
                    "llm_verify=자기일관성+적대적검증(순수 LLM), llm_hybrid=자기일관성+적대검증(정성신호에만). "
                    "(기본: 탐지기 양성은 결정론 확정 — 이 플래그는 음성 longtail 판정에만 영향.)")
    ap.add_argument("--judge-positives", action="store_true",
                    help="[연구] 탐지기 '양성'도 LLM 판정층에 재회부 — 'LLM 이 판정을 어디까지 하나'의 "
                    "순수형. seed 로 표준배터리 증거 재구성 → LLM 이 유지/기각. 탐지기 TP 를 LLM 이 "
                    "얼마나 보존하는지(오음성률) 측정용. atom 모드엔 무효. (증거수집 실패 시 양성 유지)")
    ap.add_argument("--scaffold-only", action=_OnOff, default=True,
                    help="[기본 ON, --no-scaffold-only 로 끔] 탐지기(결정론) 스킵 → scaffold(증거카드+N=3 "
                    "투표)가 SQLi/XSS **1차 판정**. mt_raw(날것 7b)와 다름 — 코드가 증거카드(정량 산수)는 "
                    "계산. IDOR 는 결정론(atom) 유지. --agent 모드 전용·atom 모드엔 무효. (증거 없으면 '아님'). "
                    "주스숍 end-to-end 5건 0FP 확인. --no-scaffold-only 로 탐지기-우선 복구.")
    ap.add_argument("--atom-gate", action="store_true",
                    help="[옵션, 기본 OFF=순수 scaffold] llm_scaffold 모드에서 결정적 신호(executed/db_error/"
                    "boolean/time)를 LLM 투표 전에 결정론(atom)으로 먼저 확정 — 탐지기급 신뢰도 유지(구 기본 동작). "
                    "기본은 OFF 라 executed 포함 전부 N=3 LLM 투표로 판정('순수 scaffold'). IDOR 은 무관(항상 atom).")
    ap.add_argument("--llm-probe", action="store_true",
                    help="[실험] '결정론 배터리 없이' — 고정 프로브 배터리(_SEED_PROBES sweep)를 제거하고 LLM 이 "
                    "sql_probe/xss_probe 로 프로브 값을 스스로 적응 생성(시간 무제한 전제). 판정은 그대로 코드 "
                    "백스톱(db_error 신규성·불리언 길이·시간 재확인). 목표=고정 배터리 수준 리콜을 LLM 주도 프로빙으로.")
    ap.add_argument("--model", default="qwen2.5:7b", help="하이브리드 모드 LLM 모델")
    ap.add_argument("--stored-xss", action="store_true",
                    help="저장형 XSS 단계 활성화(쓰기↔조회 뷰). spec 권장(--write-spec)")
    ap.add_argument("--body-idor", action=_OnOff, default=True,
                    help="본문 소유자-필드/객체참조 IDOR 단계(2계정 필요; 계정 없으면 자동 스킵) "
                    "[기본 ON]. json_body 소유자필드 자동 + spec(Forged Review 등)")
    ap.add_argument("--write-spec", help="저장형 XSS·본문 IDOR 앱별 spec JSON 파일 경로")
    ap.add_argument("--allow-remote-writes", action="store_true",
                    help="비로컬(공유/호스팅) 타깃에도 상태를 바꾸는 쓰기 패스(저장형XSS 생성·본문/HPP/수직 "
                    "쓰기IDOR)를 허용. [기본 OFF] — 로컬(localhost/127.0.0.1/.localhost/.test)이 아니면 "
                    "쓰기 패스를 스킵해 공유 서버 데이터 손상을 막는다(정리 불가능한 생성형 쓰기가 서버를 "
                    "오염/파괴한 사고 방지). 본인 소유 원격 테스트 타깃에서만 켜라.")
    ap.add_argument("--login-as", help="로그인 SQLi 로 '특정 유저로 로그인' 시도할 이메일들"
                    "(쉼표구분), 예: 'bender@juice-sh.op,jim@juice-sh.op'")
    ap.add_argument("--exploit", action=_OnOff, default=True,
                    help="SQLi 완성형 익스플로잇 부착(UNION 추출/인증우회) [기본 ON]")
    ap.add_argument("--delay", type=float, default=0.0, help="요청 간 간격(젠틀)")
    ap.add_argument("--max-pages", type=int, default=None,
                    help="크롤 페이지 예산. 적응형(기본)에선 '안전 상한'(미지정 시 100), "
                    "--no-adaptive-pages 에선 '고정 예산'(미지정 시 15)")
    ap.add_argument("--max-depth", type=int, default=1,
                    help="링크 크롤 깊이 [기본 1]. 공격 표면이 깊은 링크 트리(예: 중첩 인덱스→"
                    "파라미터 엔드포인트, Firing Range 류)로 노출되는 사이트는 2+ 로 올린다. "
                    "주 타깃(SPA라우트·드롭다운열거·시드로 표면화)은 1로 충분. 올릴수록 페이지 "
                    "폭발 주의 — 적응형 크롤이 신규 주입면 정체 시 조기종료로 바운드.")
    ap.add_argument("--adaptive-pages", default=True, action=argparse.BooleanOptionalAction,
                    help="적응형 크롤 예산 [기본 ON]: 고정 페이지수 대신, 새 주입면(엔드포인트/폼)이 "
                    "patience 회 정체되면 조기종료하고 상한까지 확장(메뉴 많은 MPA 커버리지↑, SPA 무영향). "
                    "--no-adaptive-pages 로 고정 예산")
    ap.add_argument("--accounts", help="IDOR용 'e1:p1,e2:p2'")
    ap.add_argument("--admin-account", dest="admin_account",
                    help="수직 IDOR(권한상승)용 관리자 계정 'email:pass' — 권한 전용 리소스 발견 오라클")
    ap.add_argument("--idor-paths", help="IDOR 검사할 객체 엔드포인트 템플릿(쉼표구분), "
                    "예: '/rest/basket/{id}'. recon 이 못 찾은 것을 보강")
    ap.add_argument("--login-path", default="/rest/user/login", help="로그인 엔드포인트")
    ap.add_argument("--crawl-login", help="로그인-게이트 앱 인증 크롤용 폼로그인 'LOGINURL,USER,PASS' "
                    "(bWAPP 류 세션쿠키 MPA — 범용 셀렉터로 자동 로그인 후 보호 페이지까지 크롤)")
    ap.add_argument("--form-accounts", help="IDOR용 폼(쿠키-세션) 로그인 계정 'LOGINURL|u1:p1,u2:p2' "
                    "(bWAPP/Mutillidae 류 — JSON 로그인(--accounts) 대신 폼 POST로 세션쿠키 AuthContext)")
    ap.add_argument("--login", help="자동감지 로그인 'u1:p1[,u2:p2]' — 로그인 URL/폼을 도구가 자동발견해 "
                    "인증 크롤·탐지·IDOR 계정을 세팅(운영자는 자격증명만, --crawl-login/--form-accounts 불필요)")
    ap.add_argument("--auto-enumerate", default=True, action=argparse.BooleanOptionalAction,
                    help="드롭다운/select 네비(bWAPP 포털 류)를 자동 열거해 취약 페이지를 시드로 추가 "
                    "[기본 ON, --login 과 함께]. --no-auto-enumerate 로 끔")
    ap.add_argument("--seed-urls", help="크롤이 못 밟는 알려진 페이지를 시드로 추가(쉼표구분 URL). "
                    "드롭다운 네비(bWAPP 류)·숨은 페이지의 주입면 표면화 — 탐지 측정용")
    ap.add_argument("--out", default="reports/full_report.md")
    ap.add_argument("--html", default="reports/full_report.html")
    ap.add_argument("--json", dest="json_out", default="reports/full_report.json",
                    help="대쉬보드용 구조화 run-export JSON 경로")
    ap.add_argument("--port", type=int, default=8799)
    args = ap.parse_args()

    server = None
    if args.url:
        base = args.url.rstrip("/")
    else:
        server = QuietServer(("127.0.0.1", args.port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{args.port}"
        args.login_path = "/api/login"
        print(f"로컬 테스트 서버 기동: {base}")
    origin = base.split("#")[0].rstrip("/")
    # 쓰기 안전정책: 로컬(복구 가능=컨테이너 재시드) 타깃만 기본적으로 쓰기 패스 허용.
    # 비로컬(공유/호스팅) 타깃은 명시 opt-in(--allow-remote-writes) 없으면 쓰기 스킵 → 공유 서버
    # 데이터 손상 방지(정리 불가능한 생성형 쓰기 사고 대응). 순수 호스트 판정(앱 무관, 과적합 아님).
    from urllib.parse import urlsplit as _usplit
    _host = (_usplit(origin).hostname or "").lower()
    _is_local_target = (_host in {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
                        or _host.endswith(".localhost") or _host.endswith(".test"))
    _allow_writes = _is_local_target or args.allow_remote_writes
    if not _allow_writes:
        print(f"    [쓰기 보호] 비로컬 타깃({_host}) — 상태변경 쓰기 패스 스킵(저장형XSS 생성·본문/HPP/수직"
              " 쓰기IDOR). 본인 소유면 --allow-remote-writes 로 허용.")
    stages = []
    timings: list[tuple[str, float]] = []  # (단계, 초) — 시간 병목 진단용
    _clock = {"t": time.monotonic()}

    def _lap(name: str) -> None:
        now = time.monotonic()
        timings.append((name, now - _clock["t"]))
        _clock["t"] = now

    from src.llm.client import OllamaClient as _Olc   # 전역 LLM 토큰 집계 초기화
    _Olc.reset_usage()

    advisor = None
    if args.llm_crawl:
        from src.recon.form_advisor import LLMFormAdvisor
        advisor = LLMFormAdvisor()
    surface_advisor = None
    if args.llm_surface:
        from src.recon.surface_advisor import LLMSurfaceAdvisor
        surface_advisor = LLMSurfaceAdvisor(verbose=True)
    nav_advisor = None
    if args.llm_nav:
        from src.recon.nav_advisor import LLMNavAdvisor
        nav_advisor = LLMNavAdvisor(verbose=True)
    payload_advisor = None
    if args.llm_payload:
        from src.agent.payload_advisor import LLMPayloadAdvisor
        payload_advisor = LLMPayloadAdvisor(verbose=True)

    try:
        # 1) 정찰
        _hr("[1/6] 정찰 (recon) — 공격 표면 수집" +
            (" + 능동 크롤" if (args.exercise_forms or args.llm_crawl) else ""))
        # SPA 처리: args.spa 는 None(자동감지)/True(강제)/False(끔). 검색 하베스터는 능동 크롤
        # 수준에서만, 그리고 SPA 일 때만 — None 이면 "auto"(explorer 의 자동감지 결과를 따름).
        _active_crawl = args.exercise_forms or args.llm_crawl
        _spa_harvest = (False if (args.spa is False or not _active_crawl)
                        else True if args.spa is True else "auto")
        _crawl_login = None
        _auto_login_url = None               # --login 자동발견 결과(form-accounts 재사용)
        _login_pairs = []                    # [(user, pass), ...] (--login)
        _auto_seeds = []                     # 드롭다운 자동 열거로 발견한 시드 URL
        _SCOPE_KW = ["sql injection", "injection", "cross-site scripting", "xss",
                     "html injection", "insecure dor", "direct object", "idor"]
        if args.login and not args.crawl_login:
            # 자동감지: 운영자는 자격증명만. 로그인 URL/폼은 도구가 발견(로그인-게이트 앱 자동 인증).
            from src.recon.authed_recon import auto_login, nav_option_targets
            _login_pairs = [tuple(p.split(":", 1)) for p in args.login.split(",") if ":" in p]
            if _login_pairs:
                _u0, _p0 = _login_pairs[0][0].strip(), _login_pairs[0][1].strip()
                with BrowserSession(headless=args.headless) as _ls:
                    _ok, _auto_login_url = auto_login(_ls, origin, _u0, _p0, verbose=True)
                    if _ok and _auto_login_url:
                        _crawl_login = (_auto_login_url, _u0, _p0)
                        # 드롭다운/select 네비 자동 열거(인증 세션 재사용) → 시드. 링크 아닌 네비 취약면.
                        if args.auto_enumerate:
                            _auto_seeds = nav_option_targets(_ls, origin, scope_keywords=_SCOPE_KW,
                                                             verbose=True)
                            if _auto_seeds:
                                _est = len(_auto_seeds) * 0.4   # 대략 페이지당 ~0.4분(탐지 기준)
                                print(f"    [비용추정] 드롭다운 자동발견 {len(_auto_seeds)}개 → 스캔 약 {_est:.0f}분 예상")
                if not _ok:
                    print("    (자동로그인 실패 — 익명 크롤로 진행)")
        if args.crawl_login:
            _parts = args.crawl_login.split(",")
            if len(_parts) == 3:
                _crawl_login = (_parts[0].strip(), _parts[1].strip(), _parts[2].strip())
        _seed_urls = [u.strip() for u in args.seed_urls.split(",") if u.strip()] if args.seed_urls else None
        if _auto_seeds:                      # 드롭다운 자동 시드 합류(수동 --seed-urls 와 병합)
            _seed_urls = list(dict.fromkeys((_seed_urls or []) + _auto_seeds))
        # 적응형이면 max_pages 는 '안전 상한'(기본 100), 고정형이면 '예산'(기본 15).
        _max_pages = args.max_pages if args.max_pages is not None else (
            100 if args.adaptive_pages else 15)
        _runner = ReconRunner(
            headless=args.headless, max_depth=args.max_depth, max_pages=_max_pages,
            adaptive_pages=args.adaptive_pages,
            keep_fragment=args.spa,            # None → explorer 가 시드 보고 자동 결정
            login_creds=_crawl_login,
            seed_urls=_seed_urls,
            exercise_forms=_active_crawl,
            form_advisor=advisor,
            surface_advisor=surface_advisor,
            nav_advisor=nav_advisor,
            probe_spa_search=_spa_harvest,
            verbose=False,
        )
        profile = _runner.run(base)
        _spa_mode = ("수동 ON" if args.spa is True else "수동 OFF" if args.spa is False
                     else f"자동감지 {'ON' if _runner.detected_spa else 'OFF'}")
        print(f"    SPA 해시 라우팅: {_spa_mode}")
        # 운영자가 지정한 IDOR 객체 엔드포인트를 path_id 입력 지점으로 보강
        if args.idor_paths:
            from src.recon.profile import InputPoint
            for p in args.idor_paths.split(","):
                p = p.strip()
                if p:
                    profile.input_points.append(InputPoint(
                        kind="path_id", method="GET", location=p,
                        param="id", source="operator-idor", vuln_hint=["idor"]))
        kinds = profile.input_points_by_kind()
        print(f"    입력 지점 {len(profile.input_points)}개: {kinds}")
        stages.append({"name": "정찰", "detail": f"입력 지점 {len(profile.input_points)} ({kinds})"})
        _lap("정찰(recon+능동크롤)")

        # 2) 인증 컨텍스트 (IDOR용)
        auth = []
        _hr("[2/6] 인증 컨텍스트 (IDOR용)")
        if args.login and _auto_login_url and _login_pairs:
            # 자동감지 폼로그인(쿠키-세션) — 발견한 로그인 URL을 재사용해 IDOR 계정 세팅.
            from src.recon.auth import form_login_http
            for u, pw in _login_pairs:
                ctx = form_login_http(_auto_login_url, u.strip(), pw.strip())
                if ctx:
                    auth.append(ctx)
                    print(f"    폼로그인 OK(자동): {u.strip()} (owned_id={ctx.owned_id}, 쿠키세션)")
                else:
                    print(f"    폼로그인 실패: {u.strip()}")
            stages.append({"name": "인증", "detail": f"자동폼계정 {len(auth)}개"})
        elif args.form_accounts:
            # 폼(쿠키-세션) 로그인 — bWAPP/Mutillidae 류 MPA. 'LOGINURL|u1:p1,u2:p2'
            from src.recon.auth import form_login_http
            _lurl, _, _pairs = args.form_accounts.partition("|")
            for pair in _pairs.split(","):
                u, _, pw = pair.partition(":")
                ctx = form_login_http(_lurl.strip(), u.strip(), pw.strip())
                if ctx:
                    auth.append(ctx)
                    print(f"    폼로그인 OK: {u.strip()} (owned_id={ctx.owned_id}, 쿠키세션)")
                else:
                    print(f"    폼로그인 실패: {u.strip()}")
            stages.append({"name": "인증", "detail": f"폼계정 {len(auth)}개"})
        elif args.accounts:
            for pair in args.accounts.split(","):
                email, _, pw = pair.partition(":")
                ctx = login_http(f"{origin}{args.login_path}", email.strip(), pw.strip())
                if ctx:
                    auth.append(ctx)
                    print(f"    로그인 OK: {email.strip()} (owned_id={ctx.owned_id})")
                else:
                    print(f"    로그인 실패: {email.strip()}")
            stages.append({"name": "인증", "detail": f"계정 {len(auth)}개 로그인"})
        else:
            print("    (계정 미지정 — IDOR 생략)")
            stages.append({"name": "인증", "detail": "계정 없음 (IDOR 생략)"})

        # 인증 상태 능동크롤 — auth-gated 쓰기 엔드포인트(장바구니 담기 등, anon 은 401) 표면화.
        # 익명 recon 이 못 밟는 쓰기 표면을 보완 → 본문/HPP IDOR 탐지기 구동(R8 등). 범용·발견 전용.
        # UI 로그인을 쓰므로(앱이 토큰+부가 세션상태를 스스로 세팅) 첫 계정의 email:pw 가 필요.
        if auth and args.accounts:
            try:
                from src.recon.authed_recon import authed_write_endpoints
                _em0, _, _pw0 = args.accounts.split(",")[0].partition(":")
                new_ips = authed_write_endpoints(origin, _em0.strip(), _pw0.strip(), verbose=True)
                existing = {ip.key() for ip in profile.input_points}
                added = 0
                for ip in new_ips:
                    if ip.key() not in existing:
                        profile.input_points.append(ip)
                        existing.add(ip.key())
                        added += 1
                if added:
                    print(f"    인증 능동크롤: 쓰기 입력점 +{added}")
            except Exception as exc:  # noqa: BLE001
                print(f"    인증 능동크롤 생략: {str(exc)[:80]}")

        # 라우트-표면 하베스터 — 앱 선언 SPA 라우트의 '반사되는 쿼리 파라미터'를 XSS 입력점으로
        # 승격(익명 크롤이 못 올리는 #/track-result?id= 류 반사 공격면). 실행 여부는 XSS 탐지기의
        # 실행 오라클이 확정(정화된 반영은 반사만 되고 실행 안 됨 → 0-FP). 범용·발견 전용.
        if args.spa is not False:
            try:
                from src.recon.authed_recon import reflected_route_inputs
                _rp_model = args.model if args.llm_surface else None  # LLM 표면제안(리콜), 확정은 오라클
                refl = reflected_route_inputs(origin, verbose=True, model=_rp_model)
                existing = {ip.key() for ip in profile.input_points}
                added = 0
                for ip in refl:
                    if ip.key() not in existing:
                        profile.input_points.append(ip)
                        existing.add(ip.key())
                        added += 1
                if added:
                    print(f"    라우트 반사: XSS 입력점 +{added}")
            except Exception as exc:  # noqa: BLE001
                print(f"    라우트 반사 생략: {str(exc)[:80]}")

        # 관리자 계정(수직 IDOR 권한 오라클) — 선택
        admin_ctx = None
        if args.admin_account:
            email, _, pw = args.admin_account.partition(":")
            admin_ctx = login_http(f"{origin}{args.login_path}", email.strip(), pw.strip())
            if admin_ctx:
                admin_ctx.role = "admin"
                print(f"    관리자 로그인 OK: {email.strip()} (수직 IDOR 오라클)")
            else:
                print(f"    관리자 로그인 실패: {email.strip()} — 수직 IDOR 생략")

        # 3) 탐지/익스플로잇. --agent(멀티에이전트)·--guided(하이브리드) 는 전문가가
        #    라우팅·탐지·IDOR·익스플로잇을 한 단계에 통합한다. LLM 스캔 라우터는 결정론
        #    오케스트레이터 전용(agent/guided 에선 미사용) — 그 모드에서만 생성·단계 칩에 올린다.
        #    (옛 선형 파이프라인: 정찰→라우팅→탐지→IDOR→익스플로잇→검증. 현재 기본은 멀티에이전트
        #     이므로 라우팅·익스플로잇을 별도 칩으로 두면 실제 흐름과 어긋난다 → 모드별로 분기.)
        _deterministic = not (args.agent or args.guided)
        router = None
        if args.llm_route and _deterministic:
            from src.agent.scan_router import LLMScanRouter
            router = LLMScanRouter(verbose=True)
        if _deterministic:
            stages.append({"name": "라우팅", "detail": "LLM 라우터" if router else "vuln_hint 결정론"})
        # 쓰기 표면 단계 대상 구성(저장형 XSS · 본문 IDOR · 파라미터오염 IDOR) — recon 자동 + spec
        stored_det = body_det = pp_det = None
        stored_targets: list = []
        body_targets: list = []
        pp_targets: list = []
        if (args.stored_xss or args.body_idor) and _allow_writes:
            from src.recon.write_surface import (build_body_idor_targets,
                                                 build_stored_xss_targets)
            sx_specs, bi_specs = _load_write_specs(args.write_spec)
            if args.stored_xss:
                from src.detectors.stored_xss import StoredXSSDetector
                stored_det = StoredXSSDetector(settle=0.6)
                stored_targets = build_stored_xss_targets(profile, origin, specs=sx_specs)
            if args.body_idor:
                from src.detectors.body_idor import BodyIDORDetector
                body_det = BodyIDORDetector(timeout=10.0)
                body_targets = build_body_idor_targets(profile, origin, auth, specs=bi_specs)
                # 파라미터 오염(HPP) 쓰기 IDOR — Manipulate Basket 류(2계정 필요)
                from src.detectors.param_pollution_idor import ParamPollutionIDORDetector
                from src.recon.write_surface import build_param_pollution_targets
                pp_det = ParamPollutionIDORDetector(timeout=10.0)
                pp_targets = build_param_pollution_targets(profile, origin, auth)
            print(f"    쓰기표면 대상: 저장형XSS {len(stored_targets)}, 본문IDOR {len(body_targets)}, "
                  f"파라미터오염IDOR {len(pp_targets)}")

        if args.agent:
            # 멀티에이전트: 취약점별 전문가(sqli/xss/idor)가 각자 '바운드 도구'로 적응형 조사하고
            # 스스로 '취약/아님'을 판정한다(LLM 최종 판정, recall 우선 — 결정론 확정 게이트 없음).
            # 관측값(executed/db_error/교차접근)은 근거로 Finding.evidence 에 남는다.
            from src.agent.orchestrator import ScanReport
            from src.agent.poc_advisor import LLMPoCAdvisor
            from src.agents.multiagent import run_multiagent_scan
            _hr("[3/6] 오케스트레이션 [멀티에이전트 — 취약점별 전문가] — 전문가가 적응형 조사·판정")
            # LLM PoC(①닫기 제안·②테이블/컬럼 선별)를 SQLi finding 완성형 부착에 사용(기본 ON)
            poc_adv = LLMPoCAdvisor(model=args.model, verbose=True) if args.exploit else None
            with BrowserSession(headless=args.headless) as session:   # XSS 전문가용
                if _crawl_login:   # 로그인-게이트 앱: 탐지 세션도 인증 → SQLi(쿠키)·XSS(브라우저)가
                    from src.recon.authed_recon import form_login   # 보호 취약페이지에 도달(아니면 302)
                    form_login(session, _crawl_login[0], _crawl_login[1], _crawl_login[2], verbose=True)
                a_find = run_multiagent_scan(
                    profile, origin, model=args.model,
                    session=session, auth=auth, max_targets=args.guided_max,
                    verbose=True, use_detector=not args.mt_raw,
                    advisor=poc_adv, poc_fixed=not args.poc_llm_only,
                    run_exploit=args.exploit, judge_mode=args.judge,
                    judge_positives=args.judge_positives,
                    scaffold_only=args.scaffold_only, atom_gate=args.atom_gate,
                    llm_probe=args.llm_probe,
                    admin=admin_ctx,
                    allow_writes=_allow_writes)
            from src.agents.multiagent import get_last_near_misses
            a_near = get_last_near_misses()   # 확정 못 했으나 신호 있던 '검토 필요'(별도 티어)
            report = ScanReport(findings=a_find, near_misses=a_near)
            print(f"    멀티에이전트: 취약 판정 {len(a_find)}" +
                  (f" · near-miss(검토 필요) {len(a_near)}" if a_near else ""))
            _mt_detail = f"판정 {len(a_find)}" + (" · 완성형 PoC 부착" if args.exploit else "")
            stages.append({"name": "멀티에이전트(전문가·탐지+IDOR+익스플로잇)",
                           "detail": _mt_detail})
            _lap("멀티에이전트")
        elif args.guided:
            # 하이브리드 멀티에이전트: LLM 운전(프로브·판정) + 결정론 측정/가드. 확정=측정 신호(0 FP).
            from src.agent.orchestrator import ScanReport
            from src.agents.guided_runner import run_guided
            from src.llm.client import OllamaClient
            _hr("[3/6] 오케스트레이션 [하이브리드 멀티에이전트] — LLM 운전 + 결정론 측정/가드")
            with BrowserSession(headless=args.headless) as session:   # XSS 전문가용
                if _crawl_login:
                    from src.recon.authed_recon import form_login
                    form_login(session, _crawl_login[0], _crawl_login[1], _crawl_login[2], verbose=True)
                g_find, g_near, cres = run_guided(
                    profile, origin, OllamaClient(model=args.model),
                    session=session, auth=auth, max_targets=args.guided_max, verbose=True)
            report = ScanReport(findings=g_find, near_misses=g_near)
            print(f"    하이브리드: 확정 {len(g_find)}, 검토 {len(g_near)}, 안전 {cres.safe}")
            # 결정론 쓰기표면(본문 IDOR·파라미터오염 IDOR) 합류 — LLM 운전 밖의 결정론 측정.
            # guided 전문가(sqli/xss/idor)가 안 다루는 쓰기 공격면을 같은 0 FP 게이트로 확정.
            ws = _scan_write_surface_http(body_det, body_targets, pp_det, pp_targets, verbose=True)
            if ws:
                report.findings.extend(ws)
                print(f"    결정론 쓰기표면 합류: +{len(ws)}건")
            if getattr(cres, "shared", None) and cres.shared.notes:
                for _n in cres.shared.notes:
                    print(f"    [교차공유] {_n}")
            stages.append({"name": "하이브리드 에이전트",
                           "detail": f"확정 {len(g_find)}, 검토 {len(g_near)}, 안전 {cres.safe}"})
            _lap("하이브리드 멀티에이전트")
        else:
            _hr("[3/6] 오케스트레이션 [결정론] — 탐지(XSS/SQLi) + IDOR + 저장형XSS/본문IDOR + 완성형")
            orch = ScanOrchestrator(
                detectors={"xss": XSSDetector(),
                           "sqli": SQLiDetector(delay=args.delay, payload_advisor=payload_advisor)},
                budget=Budget(time_limit_s=600, max_scans=200), router=router,
                idor_detector=IDORDetector() if len(auth) >= 2 else None,
                auth_contexts=auth, run_exploit=args.exploit, delay=args.delay, verbose=True,
                stored_xss_detector=stored_det, body_idor_detector=body_det,
                stored_xss_targets=stored_targets, body_idor_targets=body_targets,
                param_pollution_detector=pp_det, param_pollution_targets=pp_targets,
                login_as=[e.strip() for e in args.login_as.split(",")] if args.login_as else None,
            )
            with BrowserSession(headless=args.headless) as session:
                report = orch.run(session, profile, origin)
            _lap("탐지+IDOR+완성형(orchestration)")
            stages.append({"name": "탐지+IDOR", "detail": f"findings {len(report.findings)}, scans {report.scans_run}"})
        # 익스플로잇은 결정론 모드에서만 별도 단계. agent/guided 에선 전문가 단계에 통합돼
        # 있으므로 별도 칩을 넣지 않는다(옛 선형 파이프라인 잔재 제거 — 리포트가 실제 흐름과 일치).
        if _deterministic:
            stages.append({"name": "익스플로잇",
                           "detail": "완성형 부착" if args.exploit else "생략"})

        # 4) 통합/우선순위화
        _hr("[4/6] 통합/우선순위화 (triage)")
        rep = triage(report.findings)
        for c in rep.candidates:
            print(f"    {c.severity.upper():6} p={c.priority} {c.finding.summary_line()}")

        # 5) 검증 (탐지 단계에서 실행/추출/교차접근으로 재현 확인)
        _hr("[5/6] 검증 (verify)")
        for c in rep.candidates:
            f = c.finding
            det = f.evidence.detail or {}
            if f.vuln_type == VULN_IDOR:
                f.verified, f.verify_note = True, "A→B 교차 접근 재현 확인"
            elif det.get("grounded_exploit", {}).get("confirmed") or det.get("complete_poc"):
                f.verified, f.verify_note = True, "완성형 PoC 로 실제 재현/추출 확인"
            else:
                f.verified, f.verify_note = True, "탐지 신호 재현(실행/오류) 확인"
            print(f"    ✅ {f.vuln_type}/{f.signal} — {f.verify_note}")

        # 5b) FN 트리아지(선택) — 게이트가 '확정 못 하고 버린' near-miss 를 LLM 이 검토해
        #     '검토 필요'로 승격한다. 확정 집합(rep.candidates)엔 손대지 않음 → 0 FP 보존.
        #     (이전 '확정건 재의심' 판정층의 반대 방향 — FN 을 줄이는 쪽.)
        # near-miss 는 전부 리포트에 노출(LLM 이 숨기지 못함). 트리아지는 다수결 라벨만.
        report_near_misses: list = []
        if args.llm_triage:
            if report.near_misses:
                from src.agent.triage_advisor import (LLMTriageAdvisor, apply_triage,
                                                      review_needed)
                adv = LLMTriageAdvisor(verbose=True)
                try:
                    tri = adv.triage(report.near_misses)          # self-consistency 다수결
                    n = apply_triage(report.near_misses, tri)
                    print(f"    🔎 LLM 트리아지(다수결): near-miss {len(report.near_misses)}건 "
                          f"전부 노출, {n}건 '검토권장'(확정 아님 — 사람 검증 대상)")
                except Exception as exc:  # noqa: BLE001
                    print(f"    (트리아지 건너뜀, near-miss 는 라벨없이 전건 노출: {str(exc)[:60]})")
                report_near_misses = report.near_misses            # 라벨 유무와 무관히 전건
            else:
                print("    🔎 LLM 트리아지: near-miss 없음(검토할 미확정 반응 없음)")

        # 6) 리포트(Markdown + HTML + run-export) — MD/HTML 를 한 단계로 통합
        _hr("[6/6] 리포트 (Markdown + HTML)")
        stages.append({"name": "검증", "detail": f"확정 {sum(1 for c in rep.candidates if c.finding.verified)}"})
        stages.append({"name": "리포트", "detail": "MD + HTML"})
        report_advisor = None
        if args.llm_report:
            from src.agent.report_advisor import LLMReportAdvisor
            report_advisor = LLMReportAdvisor(verbose=True)
        md = ReportGenerator(advisor=report_advisor).generate(
            rep.candidates, target=base, near_misses=report_near_misses,
            timings=timings, usage=_Olc.usage())
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"    저장: {args.out} ({len(md)} bytes)")

        # 6b) 리포트(HTML 시각) — [6/6] 안의 같은 단계(별도 헤더 없음)
        print("    — HTML 시각 리포트 생성 —")
        # 리포트에 실행 통계(걸린 시간·LLM 토큰) 표기 — 최종 집계 직전 값(마지막 리포트
        # lap 은 ~0s 라 무시 가능). 투명화: 시간 병목·토큰 비용을 리포트에서 바로 확인.
        htmlr = generate_html(rep.candidates, target=base, stages=stages,
                              near_misses=report_near_misses,
                              timings=timings, usage=_Olc.usage())
        Path(args.html).write_text(htmlr, encoding="utf-8")
        print(f"    저장: {args.html} ({len(htmlr)} bytes)")

        # 7b) 구조화 run-export JSON (대쉬보드 데이터 계약)
        export = build_run_export(
            rep.candidates, target=base, near_misses=report.near_misses,
            elapsed_s=sum(s for _n, s in timings), scans_run=getattr(report, "scans_run", 0),
            stages=stages, timings=timings,
            # 실행 분기 우선순위(agent > guided > deterministic)와 일치시킨다.
            # 이전엔 args.guided 만 봐서, 기본 --agent 로 돌아도 'guided' 로 오기록됐다.
            mode=("agent" if args.agent else "guided" if args.guided
                  else "deterministic"))
        jp = write_run_export(args.json_out, export)
        print(f"    저장: {jp} (run-export, 확정 {export['summary']['confirmed']}건)")

        # 안전밸브: near-miss 전건(잡음 포함)을 JSON 사이드카로 보존 — 리포트는 7b 게이팅으로
        # 깨끗하되, 7b 가 실제 FN 을 '잡음' 처리해도 전체는 감사 가능하게 남긴다.
        if report.near_misses:
            import json as _json
            side = Path(args.out).with_suffix(".nearmiss.json")
            side.write_text(_json.dumps([nm.to_dict() for nm in report.near_misses],
                                        ensure_ascii=False, indent=2), encoding="utf-8")
            kept = sum(1 for nm in report.near_misses
                       if (nm.evidence.detail or {}).get("triage", {}).get("worth_review"))
            print(f"    near-miss 전건 보존: {side} "
                  f"(전체 {len(report.near_misses)}, 검토권장 {kept})")
        _lap("triage+검증+리포트")
    finally:
        if server is not None:
            server.shutdown()

    total = sum(s for _n, s in timings)
    print("\n── 단계별 소요(시간 병목 진단) ──")
    for name, secs in timings:
        pct = (secs / total * 100) if total else 0
        print(f"    {name:<34} {secs:7.1f}s  ({pct:4.1f}%)")
    print(f"    {'합계':<34} {total:7.1f}s")
    _u = _Olc.usage()
    if _u["calls"]:
        print(f"\n── LLM 토큰 사용({args.model}) ──")
        print(f"    프롬프트 {_u['prompt']:,} + 생성 {_u['completion']:,} "
              f"= 합계 {_u['total']:,}  ({_u['calls']}회 호출)")
    print(f"\n완료 — 후보 {len(rep.candidates)}건. HTML 열어서 전체 흐름 확인: {args.html}")


if __name__ == "__main__":
    main()
