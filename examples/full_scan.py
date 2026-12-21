"""통합 스캔 드라이버 — 전 과정을 한 명령으로, 단계별로 눈에 보이게.

정찰(능동 크롤) → 멀티에이전트 탐지(XSS/SQLi/IDOR, LLM 자가프로빙) → 완성형 익스플로잇
→ 통합/우선순위화 → 검증 → 리포트(Markdown + HTML) 를 하나의 흐름으로 수행한다.

판정 철학(고정): **LLM 주도 프로빙 + 코드 판정(scaffold/atom)**.
취약점별 전문가(sqli/xss/idor)가 바운드 도구로 적응형 조사한다. SQLi/XSS 는 7b 가
'오케스트레이터'로 프로브를 스스로 생성하고, IDOR 은 교차접근이 정형비교라 고정 4계정
배터리(seed=True)로 완전한 증거를 모은다. 최종 판정은 코드가 떠받친다 — SQLi/XSS=증거카드
+N=3 투표+결정론 백스톱, IDOR=atom(양성 확정) · atom-음성 longtail 은 scaffold N=3 투표.
확정은 측정 신호 기준(0 FP).
로컬 qwen(Ollama) 필요. 각 LLM 보조층은 --no-<flag> 로 끈다.
예:
  # 로컬 테스트 서버 (자체 포함)
  python examples/full_scan.py
  # 실제 Juice Shop — IDOR 는 테스트 계정 2개(+선택 admin). 객체 경로는 recon 이 자동발견(--idor-paths 불필요).
  python examples/full_scan.py --url http://localhost:3000 --spa --headless \\
      --login "<EMAIL1>:<PW1>,<EMAIL2>:<PW2>" --admin-account "admin@juice-sh.op:admin123"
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
from src.browser.session import BrowserSession  # noqa: E402
from src.core.finding import VULN_IDOR  # noqa: E402
from src.core.triage import triage  # noqa: E402
from src.recon.auth import login_http  # noqa: E402
from src.recon.profile import ReconRunner  # noqa: E402
from src.report.run_export import build_run_export, write_run_export  # noqa: E402
from src.verify.html_report import generate_html  # noqa: E402
from src.verify.report import ReportGenerator  # noqa: E402


def _hr(t): print("\n" + "=" * 64 + f"\n  {t}\n" + "=" * 64)


def main() -> None:
    ap = argparse.ArgumentParser(description="통합 스캔 드라이버 (멀티에이전트 · LLM 자가프로빙)")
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
    ap.add_argument("--llm-surface", action=_OnOff, default=True,
                    help="LLM 표면 자문(死엔드포인트 → 쓰기 입력점 승격, 결정론이 확정) [기본 ON]")
    ap.add_argument("--llm-nav", action=_OnOff, default=True,
                    help="LLM 내비 자문(콘텐츠 폼 라우트 방문+제출 → 숨은 쓰기 노출) [기본 ON]")
    ap.add_argument("--llm-report", action=_OnOff, default=True,
                    help="LLM 리포트 자문(확정 finding 위 문맥 수정가이드·근본원인 그룹핑) [기본 ON]")
    ap.add_argument("--llm-triage", action=_OnOff, default=True,
                    help="LLM FN 트리아지(near-miss → '검토 필요' 승격; 확정은 scaffold N=3+수치 백스톱, 0 FP) [기본 ON]")
    ap.add_argument("--poc-llm-only", action=_OnOff, default=True,
                    help="PoC 생성 시 결정론 고정 스타일을 끄고 LLM 이 제안한 컨텍스트만 사용"
                    "(확정은 센티넬 오라클 0 FP 유지) [기본 ON — --no-poc-llm-only 로 결정론 바닥 복구]. "
                    "결정론 운전 최소화 — PoC 완성도는 LLM 추론에 의존(flaky). 탐지·확정은 영향 없음.")
    ap.add_argument("--max-targets", type=int, default=12,
                    help="전문가별 최대 조사 대상 수(엔드포인트 예산) [기본 12]")
    ap.add_argument("--model", default="qwen2.5:7b", help="LLM 모델")
    ap.add_argument("--allow-remote-writes", action="store_true",
                    help="비로컬(공유/호스팅) 타깃에도 상태를 바꾸는 쓰기 패스(저장형XSS 생성·본문/HPP/수직 "
                    "쓰기IDOR)를 허용. [기본 OFF] — 로컬(localhost/127.0.0.1/.localhost/.test)이 아니면 "
                    "쓰기 패스를 스킵해 공유 서버 데이터 손상을 막는다(정리 불가능한 생성형 쓰기가 서버를 "
                    "오염/파괴한 사고 방지). 본인 소유 원격 테스트 타깃에서만 켜라.")
    ap.add_argument("--exploit", action=_OnOff, default=True,
                    help="SQLi 완성형 익스플로잇 부착(UNION 추출/인증우회) [기본 ON]")
    ap.add_argument("--orchestrated", action=argparse.BooleanOptionalAction, default=True,
                    help="멀티에이전트 줄기(기본 ON): 고정 for-loop 대신 LLM 오케스트레이터 + 공유 "
                    "블랙보드가 전문가 디스패치 순서·교차후속을 조율. 판정은 그대로 결정론 리프. "
                    "드레인(편법) 없음 — 오케스트레이터 미처리 과제는 커버리지 손실로 측정. "
                    "--no-orchestrated 로 고정 for-loop(classic baseline)로 전환(A/B용) [기본 ON]")
    ap.add_argument("--judge", choices=["atom", "llm", "llm_verify", "llm_hybrid", "llm_scaffold"],
                    default="llm_scaffold",
                    help="판정 arm(ablation E2) [기본 llm_scaffold]: atom=결정론 심볼릭 / llm=나이브 7b / "
                    "llm_verify=자기일관성+적대검증 / llm_hybrid=정성신호 투표 / "
                    "llm_scaffold=코드 증거카드+LLM N투표(기본). IDOR 은 항상 atom 고정.")
    ap.add_argument("--self-consistency-n", dest="self_consistency_n", type=int, default=3,
                    help="자기일관성 투표 샘플 수 N [기본 3] — ablation(N∈{1,3,5})·재현용")
    ap.add_argument("--agent-confirm", dest="agent_confirm", action="store_true",
                    help="A(에이전트-확정): 전문가 _dig_expert 루프에 결정론 confirm 툴을 얹어 LLM 이 "
                    "probe→confirm(ground-truth)→반복→done 으로 판정을 호출·운전. confirm·최종 emit 둘 다 "
                    "_judge_verdict(선구제+N=3 투표+후필터 / IDOR 오라클+음성투표)라 0-FP 불변. [기본 off]")
    ap.add_argument("--single-agent", dest="single_agent", action="store_true",
                    help="A-아블레이션: orchestrated 에서 SQLi/XSS 를 역할분담 전문가 2개 대신 **제너럴리스트 "
                    "1개**가 한 세션에서 조사(판정·오라클·recon 동일). 멀티에이전트 역할분담 이점 분리 측정. [기본 off]")
    ap.add_argument("--single-agent-lead", dest="single_agent_lead", choices=["sqli", "xss"],
                    default="sqli",
                    help="A-아블레이션 대칭성(SQLi-bias caveat): 제너럴리스트 전담 궤적을 어느 클래스에 "
                    "앵커링할지. sqli(기본)=현행, xss=거울상(floor 없는 XSS 를 전담 궤적에). --single-agent 와 함께.")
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
    ap.add_argument("--accounts", help="IDOR용 'e1:p1,e2:p2' — bearer 강제(프로브 생략·폼 폴백 없음) "
                    "오버라이드. 일반적으론 --login(전송 자동감지) 권장.")
    ap.add_argument("--admin-account", dest="admin_account",
                    help="수직 IDOR(권한상승)용 관리자 계정 'email:pass' — 권한 전용 리소스 발견 오라클")
    ap.add_argument("--idor-paths", help="(선택) IDOR 객체 엔드포인트 템플릿(쉼표구분) 강제 추가, "
                    "예: '/rest/basket/{id}'. recon(JS정적분석+관측)이 자동발견하므로 보통 불필요 — "
                    "특정 엔드포인트를 반드시 검사하도록 못 박는 보증용")
    ap.add_argument("--login-path", default="/rest/user/login", help="로그인 엔드포인트")
    ap.add_argument("--crawl-login", help="로그인-게이트 앱 인증 크롤용 폼로그인 'LOGINURL,USER,PASS' "
                    "(bWAPP 류 세션쿠키 MPA — 범용 셀렉터로 자동 로그인 후 보호 페이지까지 크롤)")
    ap.add_argument("--form-accounts", help="IDOR용 폼(쿠키-세션) 로그인 계정 'LOGINURL|u1:p1,u2:p2' "
                    "(bWAPP/Mutillidae 류 — JSON 로그인(--accounts) 대신 폼 POST로 세션쿠키 AuthContext)")
    ap.add_argument("--login", help="자동감지 로그인 'u1:p1[,u2:p2]' — 전송방식(JSON/bearer vs 폼/쿠키)과 "
                    "로그인 URL/폼을 도구가 자동발견해 인증 크롤·탐지·IDOR 계정을 세팅(운영자는 자격증명만). "
                    "bearer 앱은 --login-path 로 POST, 폼 앱은 브라우저로 URL 자동발견. "
                    "--accounts/--form-accounts/--crawl-login 은 전송방식을 강제하는 명시적 오버라이드")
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
        advisor = LLMFormAdvisor(model=args.model)
    surface_advisor = None
    if args.llm_surface:
        from src.recon.surface_advisor import LLMSurfaceAdvisor
        surface_advisor = LLMSurfaceAdvisor(model=args.model, verbose=True)
    nav_advisor = None
    if args.llm_nav:
        from src.recon.nav_advisor import LLMNavAdvisor
        nav_advisor = LLMNavAdvisor(model=args.model, verbose=True)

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
        _login_mode = None                   # --login 전송 자동감지: 'bearer'(JSON) / 'form'(쿠키)
        _auto_login_url = None               # 폼 자동감지 로그인 URL(관리자·추가계정 재사용)
        _auto_seeds = []                     # 드롭다운 자동 열거로 발견한 시드 URL
        _SCOPE_KW = ["sql injection", "injection", "cross-site scripting", "xss",
                     "html injection", "insecure dor", "direct object", "idor"]
        import os as _os
        # 실험용(라벨 유출 통제): 드롭다운 전 옵션 열거. 다른 WVA_* 노브와 같은 규칙(!="0").
        if _os.environ.get("WVA_NO_SCOPE_KW", "0") != "0":
            _SCOPE_KW = None
        if args.login and not args.crawl_login:
            # 자동감지: 운영자는 자격증명만. 전송방식(bearer/form)과 로그인 URL/폼을 도구가 발견.
            _login_pairs = [tuple(p.split(":", 1)) for p in args.login.split(",") if ":" in p]
            if _login_pairs:
                _u0, _p0 = _login_pairs[0][0].strip(), _login_pairs[0][1].strip()
                # 전송 자동감지: 먼저 JSON/bearer 로그인(--login-path) 시도 → 토큰 나오면 bearer 앱(Juice 류).
                # 토큰 없으면 폼(쿠키-세션) 앱(bWAPP 류)으로 간주하고 브라우저로 로그인 URL 자동발견.
                _probe = login_http(f"{origin}{args.login_path}", _u0, _p0)
                if _probe and getattr(_probe, "token", None):
                    _login_mode = "bearer"
                    print(f"    로그인 전송 자동감지: JSON/bearer ({args.login_path})")
                else:
                    _login_mode = "form"
                    from src.recon.authed_recon import auto_login, nav_option_targets
                    with BrowserSession(headless=args.headless) as _ls:
                        _ok, _auto_login_url = auto_login(_ls, origin, _u0, _p0, verbose=True)
                        if _ok and _auto_login_url:
                            print("    로그인 전송 자동감지: 폼/쿠키-세션 (자동발견 URL)")
                            _crawl_login = (_auto_login_url, _u0, _p0)
                            # 드롭다운/select 네비 자동 열거(인증 세션 재사용) → 시드. 링크 아닌 네비 취약면.
                            if args.auto_enumerate:
                                # 키워드 필터를 끄면(_SCOPE_KW=None) 기본 상한 80 이 사실상
                                # '앞쪽 옵션만' 남기는 필터로 작동 → 필터 off 일 땐 상한을 올려
                                # 전 옵션을 열거(WVA_ENUM_MAX 로 조정, off 기본 300/on 기본 80).
                                try:
                                    _enum_max = int(_os.environ.get(
                                        "WVA_ENUM_MAX", "80" if _SCOPE_KW else "300"))
                                except ValueError:
                                    _enum_max = 80 if _SCOPE_KW else 300
                                _auto_seeds = nav_option_targets(_ls, origin, scope_keywords=_SCOPE_KW,
                                                                 max_targets=_enum_max, verbose=True)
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
        if args.login and _login_mode == "bearer" and _login_pairs:
            # 자동감지 JSON/bearer 로그인 — login_path 로 직접 POST해 토큰 AuthContext 세팅(Juice 류).
            for u, pw in _login_pairs:
                ctx = login_http(f"{origin}{args.login_path}", u.strip(), pw.strip())
                if ctx:
                    auth.append(ctx)
                    print(f"    로그인 OK(자동 bearer): {u.strip()} (owned_id={ctx.owned_id})")
                else:
                    print(f"    로그인 실패: {u.strip()}")
            stages.append({"name": "인증", "detail": f"자동 bearer 계정 {len(auth)}개"})
        elif args.login and _auto_login_url and _login_pairs:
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
        if auth and (args.accounts or _login_mode == "bearer"):
            try:
                from src.recon.authed_recon import authed_write_endpoints
                _acct_src = args.accounts if args.accounts else args.login
                _em0, _, _pw0 = _acct_src.split(",")[0].partition(":")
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

        # 관리자 계정(수직 IDOR 권한 오라클) — 선택. 메인 로그인과 같은 전송방식 자동감지:
        # 폼앱(DVWA/Mutillidae 류)은 발견한 로그인 URL로 폼로그인, bearer앱(Juice)은 JSON/bearer.
        admin_ctx = None
        if args.admin_account:
            email, _, pw = args.admin_account.partition(":")
            email, pw = email.strip(), pw.strip()
            _admin_tr = "bearer"
            if args.login and _login_mode == "form" and _auto_login_url:
                from src.recon.auth import form_login_http
                admin_ctx = form_login_http(_auto_login_url, email, pw)
                _admin_tr = "폼"
            elif args.form_accounts:
                from src.recon.auth import form_login_http
                admin_ctx = form_login_http(args.form_accounts.partition("|")[0].strip(), email, pw)
                _admin_tr = "폼"
            else:
                admin_ctx = login_http(f"{origin}{args.login_path}", email, pw)
            if admin_ctx:
                admin_ctx.role = "admin"
                print(f"    관리자 로그인 OK({_admin_tr}): {email} (수직 IDOR 오라클)")
            else:
                print(f"    관리자 로그인 실패: {email} — 수직 IDOR 생략")

        # 3) 멀티에이전트 탐지/익스플로잇 — 취약점별 전문가(sqli/xss/idor)가 각자 '바운드 도구'로
        #    적응형 조사하고(LLM 이 프로브 자가생성 — 고정배터리 없음), 판정은 코드가 떠받친다
        #    (SQLi/XSS=증거카드+N=3 투표+결정론 백스톱, IDOR=교차접근 atom). 라우팅·IDOR·익스플로잇을
        #    한 단계에 통합. 관측값(executed/db_error/교차접근)은 근거로 Finding.evidence 에 남는다.
        from src.agent.orchestrator import ScanReport
        from src.agent.poc_advisor import LLMPoCAdvisor
        from src.agents.multiagent import run_multiagent_scan
        _hr("[3/6] 오케스트레이션 [멀티에이전트 — 취약점별 전문가] — LLM 자가프로빙 + 코드 판정")
        if (_os.environ.get("WVA_ORCH_PRIOR", "lexical").lower() == "probe"
                and not args.orchestrated):
            print("    [경고] WVA_ORCH_PRIOR=probe 는 오케스트레이터 경로 전용 — "
                  "--no-orchestrated 에선 무시됨(classic for-loop 는 전수 드레인이라 순서 무의미).")
        # LLM PoC(①닫기 제안·②테이블/컬럼 선별)를 SQLi finding 완성형 부착에 사용(기본 ON)
        poc_adv = LLMPoCAdvisor(model=args.model, verbose=True) if args.exploit else None
        with BrowserSession(headless=args.headless) as session:   # XSS 전문가용
            if _crawl_login:   # 로그인-게이트 앱: 탐지 세션도 인증 → SQLi(쿠키)·XSS(브라우저)가
                from src.recon.authed_recon import form_login   # 보호 취약페이지에 도달(아니면 302)
                form_login(session, _crawl_login[0], _crawl_login[1], _crawl_login[2], verbose=True)
            a_find = run_multiagent_scan(
                profile, origin, model=args.model,
                session=session, auth=auth, max_targets=args.max_targets,
                verbose=True, advisor=poc_adv, poc_fixed=not args.poc_llm_only,
                run_exploit=args.exploit, llm_probe=True,   # 유일 프로빙 경로(고정배터리 없음)
                agent_confirm=args.agent_confirm,   # A: confirm 툴로 LLM 이 판정 호출·운전(기본 off=현행)
                single_agent=args.single_agent,   # A-아블레이션: 단일 제너럴리스트 vs 역할분담 전문가(기본 off)
                single_agent_lead=args.single_agent_lead,   # 대칭성: 전담 궤적 앵커 클래스(기본 sqli=현행)
                admin=admin_ctx, allow_writes=_allow_writes,
                orchestrated=args.orchestrated,   # [기본 ON] LLM 오케스트레이터+블랙보드 줄기 (--no-orchestrated=classic for-loop)
                judge_mode=args.judge, self_consistency_n=args.self_consistency_n)   # ablation(E2)
        from src.agents.multiagent import get_last_near_misses
        a_near = get_last_near_misses()   # 확정 못 했으나 신호 있던 '검토 필요'(별도 티어)
        report = ScanReport(findings=a_find, near_misses=a_near)
        print(f"    멀티에이전트: 취약 판정 {len(a_find)}" +
              (f" · near-miss(검토 필요) {len(a_near)}" if a_near else ""))
        _mt_detail = f"판정 {len(a_find)}" + (" · 완성형 PoC 부착" if args.exploit else "")
        stages.append({"name": "멀티에이전트(전문가·탐지+IDOR+익스플로잇)",
                       "detail": _mt_detail})
        _lap("멀티에이전트")

        # 4) 통합/우선순위화
        _hr("[4/6] 통합/우선순위화 (triage)")
        rep = triage(report.findings)
        for c in rep.candidates:
            print(f"    {c.severity.upper():6} p={c.priority} {c.finding.summary_line()}")

        # 5) 검증 (verify) — 탐지와 독립적인 **재프로브** 결과로 verified 를 정한다(src/verify/reprobe.py).
        #    입력점 finding 은 디스패치 직후 새 바운드 도구로 결정론 오라클만 다시 돌렸다(LLM 없음).
        #    흐름형 finding(쓰기·되읽기 오라클: body/수직/HPP IDOR·저장형 XSS)은 재실행이 앱 상태를
        #    바꾸므로 재프로브하지 않고 '미검증'으로 정직하게 남긴다. finding 집합은 바뀌지 않는다.
        _hr("[5/6] 검증 (verify) — 재프로브")
        _n_ok = 0
        for c in rep.candidates:
            f = c.finding
            det = f.evidence.detail or {}
            rp = det.get("reprobe")
            if rp is None:
                f.verified = False
                f.verify_note = ("재프로브 미실행 — 흐름형(쓰기·되읽기) 오라클 확정이라 재실행 시 앱 상태 변경"
                                 if det.get("llm_verdict") is None else "재프로브 미실행(WVA_REPROBE=0 또는 비오케스트레이션 경로)")
            else:
                f.verified, f.verify_note = bool(rp.get("ok")), rp.get("note", "")
                if f.verified and (det.get("grounded_exploit", {}).get("confirmed") or det.get("complete_poc")):
                    f.verify_note += " + 완성형 PoC 추출 확인"
            _n_ok += int(f.verified)
            print(f"    {'✅' if f.verified else '⚠️'} {f.vuln_type}/{f.signal} — {f.verify_note}")
        print(f"    재프로브 재현 {_n_ok}/{len(rep.candidates)}")

        # 5b) FN 트리아지(선택) — 게이트가 '확정 못 하고 버린' near-miss 를 LLM 이 검토해
        #     '검토 필요'로 승격한다. 확정 집합(rep.candidates)엔 손대지 않음 → 0 FP 보존.
        # near-miss 는 전부 리포트에 노출(LLM 이 숨기지 못함). 트리아지는 다수결 라벨만.
        report_near_misses: list = []
        if args.llm_triage:
            if report.near_misses:
                from src.agent.triage_advisor import LLMTriageAdvisor, apply_triage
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
        # 트리아지 칩([4/6] 에서 수행·[6/6]서 stages 에 담아 순서상 멀티에이전트→트리아지→검증 유지).
        _worth = sum(1 for nm in report_near_misses
                     if (nm.evidence.detail or {}).get("triage", {}).get("worth_review"))
        stages.append({"name": "트리아지",
                       "detail": (f"near-miss {len(report_near_misses)}건 · 검토권장 {_worth}건"
                                  if report_near_misses else "검토 대상 없음")})
        stages.append({"name": "검증", "detail": f"재프로브 재현 {sum(1 for c in rep.candidates if c.finding.verified)}/{len(rep.candidates)}"})
        stages.append({"name": "리포트", "detail": "MD + HTML"})
        report_advisor = None
        if args.llm_report:
            from src.agent.report_advisor import LLMReportAdvisor
            report_advisor = LLMReportAdvisor(verbose=True)
        md = ReportGenerator(advisor=report_advisor).generate(
            rep.candidates, target=base, near_misses=report_near_misses,
            timings=timings, usage=_Olc.usage(), model=args.model)
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(md, encoding="utf-8")
        print(f"    저장: {args.out} ({len(md)} bytes)")

        # 6b) 리포트(HTML 시각) — [6/6] 안의 같은 단계(별도 헤더 없음)
        print("    — HTML 시각 리포트 생성 —")
        # 리포트에 실행 통계(걸린 시간·LLM 토큰) 표기 — 최종 집계 직전 값(마지막 리포트
        # lap 은 ~0s 라 무시 가능). 투명화: 시간 병목·토큰 비용을 리포트에서 바로 확인.
        htmlr = generate_html(rep.candidates, target=base, stages=stages,
                              near_misses=report_near_misses,
                              timings=timings, usage=_Olc.usage(), model=args.model)
        Path(args.html).write_text(htmlr, encoding="utf-8")
        print(f"    저장: {args.html} ({len(htmlr)} bytes)")

        # 7b) 구조화 run-export JSON (대쉬보드 데이터 계약)
        export = build_run_export(
            rep.candidates, target=base, near_misses=report.near_misses,
            elapsed_s=sum(s for _n, s in timings), scans_run=getattr(report, "scans_run", 0),
            stages=stages, timings=timings, mode="agent", model=args.model,
            judged_endpoints=len(getattr(profile, "input_points", []) or []),  # E1: 0-FP 분모
            judge_mode=args.judge, self_consistency_n=args.self_consistency_n)  # E2: 재현용 메타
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
