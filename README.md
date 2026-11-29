# 웹취약점 탐지 AI Agent (CS40008)

웹사이트를 대상으로 AI Agent가 화면·요청 경로를 탐색해 **XSS / SQLi / IDOR** 후보를 찾고,
허용된 실습 환경에서 PoC로 재현·검증한 뒤 보고서로 정리하는 자동화 파이프라인.

> 취약점 판단 기준은 [docs/vuln-scenarios.md](docs/vuln-scenarios.md) 참고.
> **모든 자동 요청/브라우저 조작·로그인·폼 제출은 인가된 테스트 사이트에만 수행한다.**

## 핵심 설계 — "LLM 은 탐색·판단, 코드는 측정·확정"
- **코드(백본)**: 정찰·탐지·재측정·확정·리포트의 뼈대. 기계적 루프 관리와 "정량 산수"(타이밍
  마진·신규성·길이 안정성·교차접근 비교)는 전부 코드.
- **LLM(적응·판정)**: 어떤 입력점을 어떻게 공략할지(프로브 자가생성)·다음 수·멈출 시점을 판단하고,
  **최종 취약 판정도 LLM(N=3 자기일관성)** 이 하되 코드가 계산한 '증거 카드' 위에서 한다.
- **0 오탐 불변**: '확정(CONFIRMED)'은 **실측 신호**가 있을 때만 — db_error, 재현된 SLEEP,
  브라우저에서 실제 실행(executed), 교차 접근 성공. LLM 은 신호를 상상할 수 없다. LLM 이 취약을
  주장해도 신호가 없으면 확정이 아니라 **near-miss(검토 필요)** 로 격리한다.

## 파이프라인 개요
```
정찰(recon) ──► 멀티에이전트 탐지 ──► 통합/우선순위(triage) ──► 검증(verify) ──► 보고서(report)
   │                   │                                           │
   │                   ├─ 전문가: SQLi · XSS(반사형/저장형) · IDOR   └─ 재현 실패 시 near-miss 로
   │                   │                                              격리(확정 아님, 0 FP 보존)
   ├─ PageExplorer(링크/폼/입력)
   ├─ NetworkCollector(CDP: API 경로·JSON 본문 파라미터)
   ├─ 능동 크롤(FormExerciser): 로그인/검색 폼을 테스트값으로 제출해 숨은 POST API 발견
   └─ 입력 지점 10종: query · form · api_param · json_body · form_body ·
                      path_id · header · cookie · file_upload · websocket
```

### 판정 = 코드 증거카드 + LLM N=3 (`llm_scaffold`, 고정)
`full_scan.py` 는 **멀티에이전트(취약점별 전문가) 단일 모드**로 동작한다.
- **SQLi·XSS 전문가**: 7b 가 '오케스트레이터'로 프로브를 스스로 생성(적응 탐색). 판정은
  **scaffold** — 코드가 정량 산수만 '증거 카드'로 계산(db_error 신규성·boolean 길이마진·time-delay
  대조군 마진·executed 오라클), **최종 취약 판정은 LLM N=3 자기일관성**. "수치비교는 코드, 판단은 LLM".
  (기본 `llm_probe=True` 에선 표준 탐지기를 SQLi/XSS 판정에 쓰지 않는다 — scaffold 가 확정하고
  quote-break 만 코드 선제확정. "탐지기 양성=결정론 확정"은 비기본 `use_detector` 모드.)
- **IDOR 전문가**: 교차접근은 정형 비교라 프로브 창의성이 무의미 → 고정 4계정 배터리(seed=True)로
  완전한 증거 수집. 판정은 **atom(수평-read 교차접근 verdict가 완전 결정론)=양성 확정**, 그리고
  **atom-음성 longtail 은 scaffold N=3 투표**로 승격(0 FP 유지한 채 리콜 보강).
- **LLM 조언층**(표면 발견·내비·능동크롤·PoC·리포트·FN 트리아지)은 확정을 코드로 유지한 채 덧댄다.
  전부 `--no-<flag>` 로 끌 수 있다(기본 ON).

### 오케스트레이티드 멀티에이전트 — `--orchestrated` (기본 ON)
고정 for-loop 대신 **LLM 오케스트레이터 + 공유 블랙보드**가 전문가 디스패치 순서·교차통신을 조율하는
**기본 스캔 줄기**(교과서 멀티에이전트 3축: 제어흐름·통신·자율성). `--no-orchestrated` 로 고정
for-loop(classic baseline) 로 전환(A/B·대조용). **판정 리프는 동일**(SQLi/XSS=scaffold,
IDOR=atom · 0-FP 불변). 측정용으로 **결정론 드레인 없음** — 오케스트레이터가 안 돌린 과제를 커버리지
손실로 정직하게 잰다. 유계 히스토리(매 턴 [system+현재 블랙보드 상태]만 재프롬프트)로 컨텍스트가 과제
수 N 과 무관하게 O(1) → 큰 표면도 안 잘림. 디스패치 키는 짧은 안정 핸들(`t1`,`t2`…).
**스케일 실증(2앱×2모델)**: Juice Shop·bWAPP × Haiku·qwen2.5:7b 4셀 전부 정상완료(finish),
정밀 모델독립(동일 앱에서 qwen=Haiku·0 FP) — qwen 7b 가 bWAPP 616 입력면·167 과제를 num_ctx=4096
으로 완주. **단, 통신 서브층(채널1/2·A·B)은 현 벤치마크에서 무증분**(발화·0 FP 유지하나 새 발견 0 —
recon 완전열거 앱에선 열 공간 없음; 동적 표면/상관 취약점 앱에서만 이득): 골격은 입증, 통신층은 미입증.
- **제어흐름**: 오케스트레이터가 블랙보드 상태 보고 핸들로 다음 과제 선택(주 제한=디스패치 수, 시간은 안전퓨즈).
- **통신(동적·non-redundant)** — 정적 플랜이 못 가진 정보를 런타임에 흘려야 for-loop 를 이긴다:
  - *확정-컨텍스트 전파(채널1)*: A 가 확정하면 '작동 프리미티브'가 이웃 전문가 dig goal 에 주입 → cold-start 제거.
  - *응답 채굴(채널2)*: 디스패치한 엔드포인트 응답에서 **미검사 필드**(폼 input·쿼리 param) 추출 → 동적 과제.
  - *교차-엔드포인트 패턴 추론(A)*: 확정들을 가로질러 패턴(같은 param 명·경로 prefix) 추론 → grounded 후보 표적 확장.
  - *near-miss 재조사(B)*: '의심'만 남은 입력점을 결정론 배터리로 2차 조사(리콜↑, 0-FP 유지).
- **미래작업(후보)**: ⒞ 적응형 오케스트레이터(발견으로 prior 갱신→유망 영역에 예산 집중),
  ⒟ 익스플로잇 체이닝 에이전트(발견을 체인으로 조합 — SQLi→creds→권한 IDOR 등 상위 추론).

## 요구 사항
- Windows 네이티브, Python 3.11+
- Google Chrome (ChromeDriver는 Selenium Manager가 자동 관리)
- 로컬 LLM [Ollama](https://ollama.com) + `qwen2.5:7b` (멀티에이전트·LLM 조언층 필수)

## 설치
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
ollama pull qwen2.5:7b      # 도구 호출(tool calling) 지원 모델
```

## 통합 스캔 (한 명령 — `examples/full_scan.py`)
정찰(능동 크롤)→멀티에이전트 탐지(XSS/SQLi/IDOR, LLM 자가프로빙)→완성형 익스플로잇→통합→검증→
리포트(Markdown+HTML)를 한 흐름으로. **Ollama 필요.**
```bash
# 로컬 테스트 서버 (자체 포함) — 멀티에이전트 + scaffold 판정 + 완성형 익스플로잇
.venv\Scripts\python examples\full_scan.py

# 실제 OWASP Juice Shop — IDOR 는 테스트 계정 2개(+선택 admin). 객체 경로는 recon 이 자동발견.
.venv\Scripts\python examples\full_scan.py --url http://localhost:3000 --spa --headless ^
    --login "<EMAIL1>:<PW1>,<EMAIL2>:<PW2>" ^
    --admin-account "admin@juice-sh.op:admin123"
```
주요 플래그:
- `--url`/`--spa`(해시 라우팅, 미지정 시 자동감지)/`--headless`
- `--login "e1:p1,e2:p2"`(로그인 자동감지 — 전송방식·URL 발견, IDOR 2계정 세팅; **권장 기본**) · `--admin-account "e:p"`(수직 IDOR·권한상승 오라클) ·
  `--accounts "e1:p1,e2:p2"`(bearer 강제·폼 폴백 없는 오버라이드) · `--idor-paths "/rest/basket/{id}"`(선택 — recon 이 자동발견, 특정 엔드포인트 보증용)
- `--exploit`(완성형 UNION 익스플로잇 실측 부착, 기본 ON) · `--exercise-forms`(능동 크롤, 기본 ON)
- `--llm-crawl`/`--llm-surface`/`--llm-nav`/`--llm-report`/`--llm-triage`(LLM 조언층, 전부 기본 ON) ·
  `--poc-llm-only`(기본 ON) · `--max-targets N`(전문가별 예산, 기본 12) · `--model`(기본 qwen2.5:7b)
- `--allow-remote-writes`(비로컬 타깃에 상태변경 쓰기 패스 허용, 기본 OFF — 공유 서버 오염 방지)
- 출력: `--out`(md) · `--html` · `--json`(run-export 구조화 JSON)

## 테스트 (가장 빠른 검증 — 준비물 없이 오프라인)
각 테스트는 로컬 취약/안전 서버(`examples/vuln_test_server.py`)를 자동으로 띄워 **실제 탐지까지
수행**하고, 취약은 탐지·안전은 오탐 없음을 검사한다. 스크립트로 직접 실행(exit 0 = 통과).
```bash
.venv\Scripts\python tests\test_orchestrator_integrated.py  # 정찰→탐지→통합→검증 통합
.venv\Scripts\python tests\test_form_exerciser.py           # 능동 크롤 하이브리드 안전 결정
.venv\Scripts\python tests\test_idor_auto.py                # 자동 로그인→토큰→IDOR 자동
.venv\Scripts\python tests\test_vertical_idor.py            # 수직(권한상승) IDOR
.venv\Scripts\python tests\test_param_pollution_idor.py     # HPP 쓰기 IDOR
.venv\Scripts\python tests\test_db_error_novelty.py         # SQLi db_error 신규성 판정
.venv\Scripts\python tests\test_stored_xss.py               # 저장형 XSS(쓰기→조회 실행)
.venv\Scripts\python tests\test_time_reconfirm.py           # time-based 재확인(스파이크 오판 차단)
```
전체 스위트(34개 파일): `for %f in (tests\test_*.py) do .venv\Scripts\python %f`

## OWASP Juice Shop (v20.3.0) 실측 커버리지
우리 스코프(SQLi·XSS·IDOR)에서 Juice Shop 공식 챌린지는 **20개**(SQLi 7 · XSS 9 · IDOR 4).
이를 소스 코드의 **실제 취약 sink(근본 결함)** 로 접어 보면 — 아래는 v20.3.0 소스 + 라이브 실측
교차확인 결과다("챌린지로 판단"은 `vuln-code-snippet` 주석이 sink↔챌린지를 명시하기 때문).
상세 근본취약점 맵은 [docs/juice-shop-root-vulns.md](docs/juice-shop-root-vulns.md).

| 클래스 | 근본 sink (코드 위치) | 매핑 챌린지(key) | 실제 실행? | 우리 |
|---|---|---|---|---|
| SQLi | `routes/login.ts` 생SQL(email) | loginAdmin · loginBender · loginJim | 실행됨 | ✅ |
| SQLi | `routes/search.ts` 생SQL(q) | dbSchema · unionSqlInjection | 실행됨 | ✅ |
| XSS | `search-result.component.ts:146` bypassST(쿼리) | localXss(DOM) · xssBonus | **실행됨**(클라 전용) | ✅ |
| XSS | `models/product.ts` description 세터 | restfulXss | ❌ 저장 전 `sanitizeSecure` 제거 | ✅ 거부=정답(0FP) |
| XSS | `routes/saveLoginIp.ts` lastLoginIp | httpHeaderXss | ❌ 동일 패턴 | ✅ 거부=정답(0FP) |
| IDOR | `routes/basket.ts:18` 소유자 검사 없음 | basketAccess(View Basket) | 접근됨 | ✅ |
| IDOR | `routes/updateProductReviews.ts:16` 본문 author | forgedReview | 접근됨 | ✅ |
| IDOR | `routes/basketItems.ts:42` 첫/끝 BasketId 우회 | basketManipulate | 중복 파라미터 | ✅ (HPP) |

**규율**: "실행/접근되는 진짜 취약점"만 분모에 넣는다(0 오탐). restful·header·reflected XSS 는
v20.3.0 에선 서버가 저장 전 `sanitizeSecure`(재귀 sanitize-html)로 페이로드를 제거하므로 **실제
실행되는 취약점이 아니다** — 우리 executed 오라클이 이를 확정 거부하는 것이 정확한 0-FP 동작이다.

## 디렉터리 구조
```
src/
  llm/client.py            LLM 추상화(OllamaClient, qwen) + 도구 호출 + 전역 토큰 집계
  agent/loop.py            LLM 도구 호출 루프(호출·시간 상한, --trace)
  agent/orchestrator.py    스캔 오케스트레이터(탐지기 선택 + budget + near-miss 격리)
  agent/tools.py           에이전트 바운드 도구
  agent/report·triage·poc_advisor
                           LLM 조언층(리포트 수정가이드·FN 트리아지·PoC 컨텍스트) — opt-in, 기본 ON
  agents/multiagent.py     멀티에이전트 전문가(SQLi·XSS·IDOR) 루프 + scaffold 판정(증거카드+LLM N=3)
  agents/expert_tools.py   전문가 바운드 도구
  browser/session.py       Selenium 세션: 접속/로그인/쿠키, CDP 로그 활성화
  browser/explorer.py      PageExplorer: 동일 호스트 링크/폼/입력 탐색(중복방지·깊이제어)
  browser/network.py       NetworkCollector: CDP 로그→API 경로/쿼리·JSON 본문 파라미터
  recon/profile.py         WebProfile 결합 + InputPoint(공격 표면 10종) + ReconRunner
  recon/auth.py            AuthHarness: 테스트 계정 로그인→토큰/소유 id 추출→IDOR 자동 구성
  recon/authed_recon.py    인증 능동 크롤(로그인 후 보호 페이지 쓰기 엔드포인트 관측)
  recon/form_exercise.py   능동 크롤 FormExerciser(폼 제출, 결정론 안전 게이트)
  recon/surface·nav·form_advisor.py  LLM 조언층(쓰기 표면 발견·내비 라우트·능동크롤 제안 — 코드가 확정/게이트)
  recon/js_analyzer.py     JS 번들 정적 분석(트리거 없이 공격 표면 확장)
  recon/write_surface.py, object_write.py, spa_search.py  쓰기 표면·객체 쓰기·SPA 검색 하베스터
  core/finding.py          Finding/Evidence — 탐지·검증 공유 결과 스키마(near-miss 신호 포함)
  core/triage.py           결과 통합·중복제거 + PoC 우선순위화
  core/urls.py             fragment-aware URL 헬퍼(SPA 해시 라우트 쿼리)
  detectors/xss.py, xss_oracle.py, stored_xss.py  반사·저장형 XSS + 실행 오라클(executed 확정)
  detectors/sqli.py, sqli_payloads.py  SQLi(오류/불리언/time-based 재확인, 우회, 10종 입력)
  detectors/idor.py, body_idor.py, param_pollution_idor.py  IDOR(교차접근)+본문·HPP 쓰기 IDOR
  verify/exploit.py        근거 있는 익스플로잇 빌더(UNION 컬럼수/테이블 실측 추출, 블라인드, 교차공유)
  verify/poc.py, poc_safety.py  결정적 PoC 구성·실행 + read-only 안전 필터
  verify/report.py, html_report.py  Markdown + 시각 HTML 보고서 자동생성
  report/run_export.py     스캔 1회 결과 → 구조화 JSON(리포트·후속 집계 데이터 계약)
examples/                  통합 드라이버(full_scan.py) + 로컬 취약 서버(vuln_test_server.py)
tests/                     통합/단위 테스트(로컬 서버 자동 기동) — 34개 파일
docs/                      취약점 시나리오·판단 기준·Juice Shop 근본취약점 맵·프로젝트 상태
skills/                    탐지 전략 노트(xss/sqli/idor)
```

## 안전 원칙
- 모든 능동 동작(브라우저 조작·로그인·폼 제출·주입)은 **인가된 테스트 대상에만**.
- 능동 크롤은 **로그인/검색 등 비파괴 폼만** 제출하고, 결제/삭제/주문 등 파괴적 액션은
  코드 게이트가 **무조건 거부**한다(LLM 판단보다 우선).
- 비로컬(공유/호스팅) 타깃에는 상태를 바꾸는 쓰기 패스를 기본 스킵한다(`--allow-remote-writes` 로만 허용).
- PoC/재시도는 탐지 때와 동일한 비파괴 페이로드만 사용한다.
- '확정'은 **코드가 계산한 실측 증거** 위에서만 — SQLi/XSS 는 LLM N=3 투표가 판정하되 db_error
  신규성·boolean/time 재현 같은 **수치 가드를 통과해야** 유지된다(날것 주장만으론 확정 안 됨). IDOR 는
  결정론 atom. 0 오탐은 "LLM 이 확정 못 함"이 아니라 **증거·시드·N=3·수치가드**에서 온다.
