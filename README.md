# 웹취약점 탐지 AI Agent (CS40008)

웹사이트를 대상으로 AI Agent가 화면·요청 경로를 탐색해 **XSS / SQLi / IDOR** 후보를 찾고,
허용된 실습 환경에서 PoC로 재현·검증한 뒤 보고서로 정리하는 자동화 파이프라인.

> 취약점 판단 기준은 [docs/vuln-scenarios.md](docs/vuln-scenarios.md) 참고.
> **모든 자동 요청/브라우저 조작·로그인·폼 제출은 인가된 테스트 사이트에만 수행한다.**

## 핵심 설계 — "LLM 은 탐색·판단, 결정론은 측정·확정"
- **결정론(백본)**: 정찰·탐지·재측정·확정·리포트의 뼈대. 기계적 루프 관리와 "확정"은 전부 결정론.
- **LLM(초점 판정)**: 어떤 입력점을 공략할지·다음 프로브·멈출 시점을 단발(single-shot) 판단.
- **0 오탐 불변**: '확정(CONFIRMED)'은 **실측 신호**가 있을 때만 — 기준엔 없던 db_error,
  재현된 SLEEP, 브라우저에서 실제 실행(executed), 교차 접근 성공. LLM 은 신호를 상상할 수 없다.
  LLM 이 취약을 주장해도 신호가 없으면 확정이 아니라 **near-miss(검토 필요)** 로 격리한다.

## 파이프라인 개요
```
정찰(recon) ──► 탐지(detect) ──► 통합/우선순위(triage) ──► 검증(verify) ──► 보고서(report)
   │                │                                          │
   │                ├─ XSS(반사형/저장형) · SQLi · IDOR         └─ 재현 실패 시 near-miss 로
   │                │                                             격리(확정 아님, 0 FP 보존)
   ├─ PageExplorer(링크/폼/입력)
   ├─ NetworkCollector(CDP: API 경로·JSON 본문 파라미터)
   ├─ 능동 크롤(FormExerciser): 로그인/검색 폼을 테스트값으로 제출해 숨은 POST API 발견
   └─ 입력 지점 10종: query · form · api_param · json_body · form_body ·
                      path_id · header · cookie · file_upload · websocket
```

### 스캔 모드 (판정 = 코드 증거카드 + LLM N=3, 기본 `llm_scaffold`)
- **멀티에이전트(기본, `--agent`)**: 취약점별 전문가(SQLi·XSS·IDOR)가 적응 조사·판정.
  판정은 **scaffold**(코드가 정량 산수만 '증거 카드'로, 최종 판정은 LLM N=3 자기일관성 — "수치비교는
  코드, 판단은 LLM"). SQLi/XSS 는 탐지기 없이 scaffold 가 1차 판정(`--scaffold-only`, **기본 ON** —
  `--no-scaffold-only` 로 탐지기-우선 복구) · **IDOR 판정은 결정론 atom 고정**(수평-read verdict 가
  완전 결정론이라 LLM 무득; novel IDOR 은 후속). 판정층 선택: `--judge atom|llm|llm_verify|llm_hybrid|llm_scaffold`.
- **하이브리드(`--guided`)**: 입력점을 전문가 에이전트(GuidedAgent)로. LLM 운전 + 결정론 측정/가드.
  전문가끼리 교차공유(예: SQLi UNION 덤프로 얻은 이메일 → 타깃 로그인 우회).
- **순수 결정론(`--no-agent --no-guided`)**: 정찰→탐지기(XSS/SQLi/IDOR)→완성형 익스플로잇→검증→리포트. 빠름.
  LLM 조언층(표면 발견·내비·페이로드 변이·리포트 자문)은 확정을 결정론으로 유지한 채 덧댄다.

## 요구 사항
- Windows 네이티브, Python 3.11+
- Google Chrome (ChromeDriver는 Selenium Manager가 자동 관리)
- (선택) 로컬 LLM [Ollama](https://ollama.com) + `qwen2.5:7b` — LLM 조언층 / 하이브리드 멀티에이전트용

## 설치
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```
(선택) Ollama 준비:
```bash
ollama pull qwen2.5:7b      # 도구 호출(tool calling) 지원 모델
```

## 데스크톱 앱 (껍데기 — 더블클릭 실행)
CLI 플래그를 외우지 않고도 체크박스로 스캔을 돌리고, 진행 과정을 실시간으로 보고,
끝나면 확정 취약점·근거·심각도를 창 안에서 바로 보는 **사용자용 껍데기**(`src/app`).
스캔 로직은 그대로 — `full_scan.py` 를 서브프로세스로 돌리는 얇은 래퍼라 결과는 CLI 와 동일.
```bash
# 더블클릭 또는 명령으로. pywebview 네이티브 창(없으면 기본 브라우저로 자동 폴백)
run_gui.bat
# 또는 직접:
.venv\Scripts\python -m src.app.gui            # 네이티브 창
.venv\Scripts\python -m src.app.gui --browser  # 창 대신 브라우저 탭
```
- 좌측에서 대상 URL + 옵션(헤드리스·저장형 XSS·IDOR 계정/경로)만 고르고 → **스캔 시작**.
  스캔은 **도구선택(에이전트)** 모드 고정이고, 완성형 익스플로잇·능동 크롤·본문 IDOR·LLM 조언층이
  기본 적용되며 SPA 는 자동 감지된다(이 항목들은 UI 에서 숨김 — full_scan 플래그로는 계속 조정 가능).
  URL 을 비우면 내장 데모 취약 서버로 시연.
- **Ollama 필요**: 도구선택 모드와 LLM 조언층이 로컬 `qwen2.5:7b`(Ollama)를 사용하므로 스캔 전에
  Ollama 가 떠 있어야 한다.
- 7단계 진행이 터미널 로그 + 진행 레일로 실시간 표시되고, 끝나면 **히어로 평결 밴드**(위험도·오탐 0 씰)·
  KPI·유형 도넛/심각도 바·파이프라인 타임라인과 **확정 취약점 카드**(펼치면 요청 PoC·응답 발췌·검증·근거·
  조치)가 창 안에 네이티브로 렌더된다(라이트/다크 토글). "원본 상세 리포트"(per-scan HTML)·"전체 run
  대시보드"는 임베드로 열림. 과거 스캔은 "지난 스캔" 목록에서 다시 열람.
- 모든 산출물은 `reports/runs/<run-id>.{md,html,json}` 로 타임스탬프별 저장(히스토리·대시보드 소스).
- 로컬 전용(127.0.0.1 바인딩) · 외부 의존성은 네이티브 창용 `pywebview` 하나(폴백 가능).

## 통합 스캔 (한 명령 — `examples/full_scan.py`)
정찰→(LLM 라우팅)→탐지→IDOR→완성형 익스플로잇→통합→검증→리포트(Markdown+HTML)를 한 흐름으로.
```bash
# 로컬 테스트 서버 (자체 포함) — 기본(멀티에이전트 + scaffold 판정) + 완성형 익스플로잇, Ollama 필요
.venv\Scripts\python examples\full_scan.py --exploit

# 순수 결정론(빠름, LLM 없이 탐지기만)
.venv\Scripts\python examples\full_scan.py --exploit --no-agent --no-guided

# 하이브리드 멀티에이전트(LLM 운전 + 결정론 측정) — Ollama 필요
.venv\Scripts\python examples\full_scan.py --guided

# 실제 OWASP Juice Shop (localhost:3000, 젠틀) — IDOR 는 테스트 계정 2개 필요
.venv\Scripts\python examples\full_scan.py --url http://localhost:3000 --spa --headless ^
    --exercise-forms --exploit ^
    --accounts "<EMAIL1>:<PW1>,<EMAIL2>:<PW2>" --idor-paths "/rest/basket/{id}"
```
주요 플래그: `--agent`(멀티에이전트, 기본)/`--guided`(하이브리드)/`--no-agent --no-guided`(순수 결정론) ·
`--judge`(판정층, 기본 llm_scaffold) · `--scaffold-only`(SQLi/XSS 탐지기 스킵→scaffold 1차판정, 기본 ON) ·
`--exploit`(완성형 UNION 익스플로잇 실측 부착) · `--exercise-forms`(능동 크롤) ·
`--llm-route`/`--llm-report`/`--llm-triage`(LLM 조언층) · `--accounts`/`--idor-paths`(IDOR) ·
`--spa`(해시 라우팅) · `--delay`(젠틀).

## 테스트 (가장 빠른 검증 — 준비물 없이 오프라인)
각 테스트는 로컬 취약/안전 서버(`examples/vuln_test_server.py`)를 자동으로 띄워
**실제 탐지까지 수행**하고, 취약은 탐지·안전은 오탐 없음을 검사한다.
```bash
.venv\Scripts\python tests\test_pipeline.py        # 정찰→탐지→통합→검증→보고서 (4)
.venv\Scripts\python tests\test_form_exerciser.py  # 능동 크롤 하이브리드 안전 결정 (14)
.venv\Scripts\python tests\test_idor_auto.py       # 자동 로그인→토큰→IDOR 자동 (4)
.venv\Scripts\python tests\test_guided_sqli.py     # 하이브리드 전문가(SQLi) 0 FP (7)
.venv\Scripts\python tests\test_cross_share.py     # 전문가 교차공유 체인 (3)
.venv\Scripts\python tests\test_time_reconfirm.py  # time-based 재확인(스파이크 오판 차단) (5)
```
전체 스위트(32개 파일)는 `for %f in (tests\test_*.py) do .venv\Scripts\python %f` 또는
pytest 가 있으면 `.venv\Scripts\python -m pytest tests/`.

## 개별 데모 (탐지 과정 보기 — 로컬 서버 자동 기동)
```bash
.venv\Scripts\python examples\scan_orchestrator_demo.py --headless  # 정찰→탐지기 자동선택→스캔→리포트
.venv\Scripts\python examples\idor_auto_demo.py                     # 자동 로그인→토큰→IDOR
.venv\Scripts\python examples\stored_xss_demo.py --headless         # 저장형 XSS(쓰기→조회 실행)
.venv\Scripts\python examples\exploit_demo.py                       # 근거 있는 UNION 익스플로잇(실측 추출)
.venv\Scripts\python examples\verify_report_demo.py --headless      # 탐지→검증→Markdown 보고서
.venv\Scripts\python examples\multiagent_demo.py                    # 멀티에이전트 전문가(Ollama 필요)
# 개별 탐지기: xss_detect_demo.py · sqli_detect_demo.py · idor_detect_demo.py
```

## OWASP Juice Shop (v20.3.0) 실측 커버리지
우리 스코프(SQLi·XSS·IDOR)에서 Juice Shop 공식 챌린지는 **20개**(SQLi 7 · XSS 9 · IDOR 4).
이를 소스 코드의 **실제 취약 sink(근본 결함)** 로 접어 보면 — 아래는 v20.3.0 소스 + 라이브 실측
교차확인 결과다. "챌린지로 판단"은 Juice Shop 코드의 `vuln-code-snippet` 주석이 sink↔챌린지를
명시하기 때문.

| 클래스 | 근본 sink (코드 위치) | 매핑 챌린지(key) | 실제 실행? | 우리 |
|---|---|---|---|---|
| SQLi | `routes/login.ts` 생SQL(email) | loginAdmin · loginBender · loginJim · ephemeralAccountant | 실행됨 | ✅ 3/4 |
| SQLi | `routes/search.ts` 생SQL(q) | dbSchema · unionSqlInjection · christmasSpecial | 실행됨 | ✅ 2/3 |
| XSS | `search-result.component.ts:146` bypassST(쿼리파라미터) | localXss(DOM) · xssBonus | **실행됨**(클라이언트 전용, 서버 새니타이즈 없음) | ✅ |
| XSS | `models/product.ts` description 세터 | restfulXss | ❌ **실행 안 됨** — solveIf 는 날것 매직스트링, 저장 전 `sanitizeSecure`(라이브 실측: iframe/img/svg→제거) | ✅ 거부=정답(0FP) |
| XSS | `routes/saveLoginIp.ts` lastLoginIp | httpHeaderXss | ❌ **실행 안 됨** — 동일 패턴(solveIf 날것 매직 + 저장 전 `sanitizeSecure`) | ✅ 거부=정답(0FP) |
| XSS | `routes/trackOrder.ts` orderId | reflectedXss | ❌ **실행 안 됨** — solveIf 날것 매직, 렌더 이스케이프 | ✅ 거부=정답(0FP) |
| XSS | feedback comment `sanitizeSecure` | Server/Client-side XSS Protection | ⚠️ 진짜지만 **새니타이저 우회 + 캡차** (고난도) | ❌ |
| IDOR | `routes/basket.ts:18` 소유자 검사 없음 | basketAccess(View Basket) | 접근됨 | ✅ |
| IDOR | `routes/updateProductReviews.ts:16` 본문 author | forgedReview | 접근됨 | ✅ |
| IDOR | `routes/basketItems.ts:42` 첫/끝 BasketId 우회 | basketManipulate | 접근됨(중복 파라미터) | ❌ |
| IDOR | feedback POST 본문 UserId | forgedFeedback | 게이트(캡차) | ❌ |

**정확한 숫자** (핵심: "실행/접근되는 진짜 취약점"만 분모에 넣는다 — 0 오탐 규율)
- restful·header·reflected XSS 는 v20.3.0 에선 **실제 실행되는 취약점이 아니다.** 서버가 저장 전
  `sanitizeSecure`(재귀 sanitize-html)로 페이로드를 제거하고, "챌린지 배지"만 날것 매직스트링
  제출로 켜진다(라이브 교차확인: 상품 description 에 iframe/img/svg → 빈 문자열로 저장). 우리
  executed 오라클이 이를 **확정 거부하는 것이 정확한 0-FP 동작**(reflected 거부와 동일 이유).
- 그래서 **쉽게 도달 가능한 "진짜" 근본 결함 ≈ 6개**: SQLi 2(login·search) · XSS 1(DOM) ·
  IDOR 3(basket read·review forge·basket manipulate).
- **우리가 실증한 것 = 5개**: login SQLi · search SQLi · DOM XSS · 바스켓 IDOR · Forged Review.
  (챌린지 단위로는 9개: loginAdmin/Bender/Jim · dbSchema · unionSqlInjection · localXss · xssBonus ·
  basketAccess · forgedReview — 전부 오탐 0.)
- **쉬운 미탐 = 1개뿐**: Manipulate Basket(중복 BasketId 파라미터 오염 쓰기 IDOR). XSS 쪽 "미탐"은
  대부분 **애초에 실행 안 되는 배지**(위 참고)라 우리 거부가 맞고, 유일한 진짜 XSS 미탐(Server-side
  XSS Protection)은 **sanitizeSecure 우회 + 캡차**라 설계상 고난도.
- **게이트/범위 밖(제외)**: Forged Feedback(캡차), persisted/Client-side XSS(새니타이저 우회·검증 우회),
  CSP/Video XSS(특수·체이닝), NoSQL·SSTi·Admin·CSRF·SSRF 등.

## 디렉터리 구조
```
src/
  llm/client.py          LLM 추상화(OllamaClient, qwen) + 도구 호출
  agent/loop.py          LLM 도구 호출 루프(호출·시간 상한, --trace)
  agent/orchestrator.py  스캔 오케스트레이터(vuln_hint로 탐지기 선택 + budget + near-miss 격리)
  agent/scan_router.py   LLM 스캔 라우터(우선순위 제안, 결정론 게이트가 유효성 보장) — opt-in
  agent/surface·nav·payload·report_advisor, triage_advisor
                         LLM 조언층(표면 발견·내비·페이로드 변이·리포트·FN 트리아지) — 전부 opt-in
  agents/guided.py       GuidedAgent: 범용 하이브리드 드라이버(결정론 루프 + 초점 LLM 판정)
  agents/guided_specs.py vuln 별 스펙(sqli/xss/idor: 측정 액션 + 확정 신호 + 가드)
  agents/guided_runner.py full_scan 배선(profile→전문가→Finding) + 교차공유(cross_share)
  agents/coordinator.py  멀티에이전트 코디네이터(입력점→전문가 라우팅 + 티어 집계 + SharedState)
  agents/experts.py, expert_tools.py, supervisor.py  전문가 프롬프트·도구·슈퍼바이저(실험)
  browser/session.py     Selenium 세션: 접속/로그인/쿠키, CDP 로그 활성화
  browser/explorer.py    PageExplorer: 동일 호스트 링크/폼/입력 탐색(중복방지·깊이제어)
  browser/network.py     NetworkCollector: CDP 로그→API 경로/쿼리·JSON 본문 파라미터
  recon/profile.py       WebProfile 결합 + InputPoint(공격 표면 10종) + ReconRunner
  recon/form_exercise.py 능동 크롤 FormExerciser(로그인/검색 폼 제출, 결정론 안전 게이트)
  recon/form_advisor.py  능동 크롤 LLM 조언층(제안, 파괴적 액션은 결정론이 거부)
  recon/js_analyzer.py   JS 번들 정적 분석(트리거 없이 공격 표면 확장)
  recon/write_surface.py, object_write.py, spa_search.py  쓰기 표면·객체 쓰기·SPA 검색 하베스터
  recon/auth.py          AuthHarness: 테스트 계정 로그인→토큰/소유 id 추출→IDOR 자동 구성
  core/finding.py        Finding/Evidence — 탐지·검증 공유 결과 스키마(near-miss 신호 포함)
  core/triage.py         결과 통합·중복제거 + PoC 우선순위화
  core/urls.py           fragment-aware URL 헬퍼(SPA 해시 라우트 쿼리)
  detectors/xss.py, xss_oracle.py, stored_xss.py  반사·저장형 XSS + 실행 오라클(executed 확정)
  detectors/sqli.py, sqli_payloads.py  SQLi(오류/불리언/time-based 재확인, 조건 다양화·우회, 10종 입력)
  detectors/idor.py, body_idor.py  IDOR(두 계정 교차 접근) + 본문 소유자-필드 IDOR
  verify/exploit.py      근거 있는 익스플로잇 빌더(UNION 컬럼수/테이블 실측 추출, 블라인드, 교차공유)
  verify/verifier.py     Verifier — 공격 재현해 성공 확정
  verify/poc.py          결정적 PoC 구성·실행(PoCRetriever/Generator/Runner)
  verify/report.py, html_report.py  Markdown + 시각 HTML 보고서 자동생성
examples/                실행 데모 + 통합 드라이버(full_scan.py) + 로컬 취약 서버(vuln_test_server.py)
tests/                   통합/단위 테스트(로컬 서버 자동 기동) — 32개 파일
docs/                    취약점 시나리오·판단 기준
```

## 안전 원칙
- 모든 능동 동작(브라우저 조작·로그인·폼 제출·주입)은 **인가된 테스트 대상에만**.
- 능동 크롤은 **로그인/검색 등 비파괴 폼만** 제출하고, 결제/삭제/주문 등 파괴적 액션은
  결정론 게이트가 **무조건 거부**한다(LLM 판단보다 우선).
- PoC/재시도는 탐지 때와 동일한 비파괴 페이로드만 사용한다.
- '확정'은 실측 신호가 있을 때만 — LLM 은 취약을 **주장**할 수 있어도 **확정**할 수 없다(0 오탐 보존).
