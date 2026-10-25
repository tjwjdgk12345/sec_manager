# 웹취약점 탐지 AI Agent (CS40008)

웹사이트를 대상으로 AI Agent가 화면·요청 경로를 탐색해 **XSS / SQLi / IDOR** 후보를 찾고,
허용된 실습 환경에서 PoC로 재현·검증한 뒤 보고서로 정리하는 자동화 파이프라인.

> 취약점 판단 기준은 [docs/vuln-scenarios.md](docs/vuln-scenarios.md) 참고.
> **모든 자동 요청/브라우저 조작·로그인·폼 제출은 인가된 테스트 사이트에만 수행한다.**

## 파이프라인 개요
```
정찰(recon) ──► 탐지(detect) ──► 통합/우선순위(triage) ──► 검증(verify) ──► 보고서(report)
   │                │                                          │
   │                ├─ XSS(반사형/저장형) · SQLi · IDOR         └─ 재현 실패 시 검색/휴리스틱
   │                │                                             으로 대체 페이로드 재시도
   ├─ PageExplorer(링크/폼/입력)
   ├─ NetworkCollector(CDP: API 경로·JSON 본문 파라미터)
   ├─ 능동 크롤(FormExerciser): 로그인/검색 폼을 테스트값으로 제출해 숨은 POST API 발견
   └─ 입력 지점 9종: query · form · api_param · json_body · path_id ·
                      header · cookie · file_upload · websocket
```

## 요구 사항
- Windows 네이티브, Python 3.11+
- Google Chrome (ChromeDriver는 Selenium Manager가 자동 관리)
- (선택) 로컬 LLM [Ollama](https://ollama.com) — 능동 크롤 LLM 조언층 / 멀티에이전트용
- (선택) Gemini API 키 — 검색 기반 PoC/재시도용 (env `GEMINI_API_KEY` 또는 루트 `.gemini_key`, **커밋 금지**)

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

## 테스트 (가장 빠른 검증 — 준비물 없이 오프라인)
각 테스트는 로컬 취약/안전 서버(`examples/vuln_test_server.py`)를 자동으로 띄워
**실제 탐지까지 수행**하고, 취약은 탐지·안전은 오탐 없음을 검사한다.
```bash
.venv\Scripts\python tests\test_pipeline.py        # 정찰→탐지→통합→검증→보고서 (4)
.venv\Scripts\python tests\test_form_exerciser.py  # 능동 크롤 하이브리드 안전 결정 (8)
.venv\Scripts\python tests\test_idor_auto.py       # 자동 로그인→토큰→IDOR 자동 (3)
.venv\Scripts\python tests\test_stored_xss.py      # 저장형 XSS 쓰기→조회 실행 (2)
.venv\Scripts\python tests\test_remediation.py     # 검색/휴리스틱 재시도 복구 (4)
```
pytest 가 있으면: `.venv\Scripts\python -m pytest tests/`

## 데모 (탐지 과정 보기 — 로컬 서버 자동 기동)
```bash
# 정찰→탐지기 자동 선택(XSS+SQLi)→스캔→리포트
.venv\Scripts\python examples\scan_orchestrator_demo.py --headless
#   --exercise-forms : 능동 크롤(로그인/검색 폼 제출로 숨은 POST API 발견)
#   --llm-crawl      : 능동 크롤에 LLM 조언층(제출 판단=LLM, 파괴적 액션 거부=결정론)

.venv\Scripts\python examples\idor_auto_demo.py          # 자동 로그인→토큰 추출→IDOR 자동 검사
.venv\Scripts\python examples\stored_xss_demo.py --headless  # 저장형 XSS (쓰기→조회 실행)
.venv\Scripts\python examples\remediation_demo.py        # 재현 실패→검색/휴리스틱 재시도 복구
.venv\Scripts\python examples\exploit_demo.py            # 근거 있는 UNION 익스플로잇(테이블 실측 추출)
#   exploit_demo --url <대상> --delay 0.3 : 외부 대상(Juice Shop 등) 젠틀하게 겨냥
.venv\Scripts\python examples\verify_report_demo.py --headless  # 탐지→검증→Markdown 보고서

# 개별 탐지기
.venv\Scripts\python examples\xss_detect_demo.py --headless
.venv\Scripts\python examples\sqli_detect_demo.py
.venv\Scripts\python examples\idor_detect_demo.py

# (선택) Gemini PoC — 키 필요
.venv\Scripts\python examples\llm_poc_demo.py
# (선택) 멀티에이전트 전문가(실험) — Ollama 필요
.venv\Scripts\python examples\multiagent_demo.py
```

## 실제 대상 (OWASP Juice Shop, localhost:3000 기동 상태)
```bash
# GET 공격면(검색 SQLi 등) — SPA 해시 라우팅 크롤
.venv\Scripts\python examples\scan_orchestrator_demo.py --url http://localhost:3000 --spa --headless

# 로그인 SQLi(JSON 본문) 자동 발견까지 — 능동 크롤 LLM 조언층
.venv\Scripts\python examples\scan_orchestrator_demo.py --url "http://localhost:3000/#/login" --spa --headless --llm-crawl
```
IDOR(예: `/rest/basket/{id}`)은 테스트 계정 2개로 `src/recon/auth.py`의 로그인→토큰 추출을
거쳐 자동 구성한다(계정은 사용자가 제공).

## 디렉터리 구조
```
src/
  llm/client.py        LLM 추상화(OllamaClient) + 도구 호출
  llm/gemini.py        Gemini 클라이언트(+Google Search 그라운딩) — PoC/재시도용
  agent/loop.py        LLM 도구 호출 루프(호출·시간 상한, --trace)
  agent/orchestrator.py 스캔 오케스트레이터(vuln_hint로 탐지기 선택 + budget)
  agents/              멀티에이전트 전문가(실험): XSS/SQLi/IDOR 전문가 + supervisor
  browser/session.py   Selenium 세션: 접속/로그인/쿠키, CDP 로그 활성화
  browser/explorer.py  PageExplorer: 동일 호스트 링크/폼/입력 탐색(중복방지·깊이제어)
  browser/network.py   NetworkCollector: CDP 로그→API 경로/쿼리·JSON 본문 파라미터
  recon/profile.py     WebProfile 결합 + InputPoint(공격 표면 5종) + ReconRunner
  recon/form_exercise.py 능동 크롤 FormExerciser(로그인/검색 폼 제출, 결정론 안전 게이트)
  recon/form_advisor.py  능동 크롤 LLM 조언층(제안, 파괴적 액션은 결정론이 거부)
  recon/auth.py        AuthHarness: 테스트 계정 로그인→토큰/소유 id 추출→IDOR 자동 구성
  core/finding.py      Finding/Evidence — 탐지·검증 공유 결과 스키마
  core/triage.py       결과 통합·중복제거 + PoC 우선순위화
  core/urls.py         fragment-aware URL 헬퍼(SPA 해시 라우트 쿼리)
  detectors/base.py    Detector 인터페이스 + InjectionTarget(query/form/json_body)
  detectors/xss.py     반사형 XSS(DOM 파싱/스크립트 실행 판정)
  detectors/stored_xss.py 저장형 XSS(쓰기 저장→별도 조회 페이지 실행 확인)
  detectors/sqli.py    SQLi(오류/불리언/시간 + 조건 다양화·우회, JSON 본문 주입)
  detectors/idor.py    IDOR(두 계정 교차 접근 비교, 쿠키/베어러 헤더)
  verify/verifier.py   Verifier — 공격 재현해 성공 확정
  verify/remediation.py 검색/휴리스틱 재시도(재현 실패 시 대체 페이로드로 재실행)
  verify/exploit.py    근거 있는 익스플로잇 빌더(UNION 컬럼수/테이블 실측 추출,
                       컨텍스트 자동탐색, json_body, 블라인드 불리언 추출, delay)
  verify/poc.py        결정적 PoC 구성·실행(PoCRetriever/Generator/Runner)
  verify/llm_poc.py    Gemini 기반 풍부한 PoC 초안(증거 기반, 사람 검토용)
  verify/report.py     ReportGenerator — Markdown 보고서 자동생성
examples/              실행 데모 + 로컬 취약 테스트 서버(vuln_test_server.py)
tests/                 통합/단위 테스트(로컬 서버 자동 기동)
docs/                  취약점 시나리오·판단 기준
```

## 안전 원칙
- 모든 능동 동작(브라우저 조작·로그인·폼 제출·주입)은 **인가된 테스트 대상에만**.
- 능동 크롤은 **로그인/검색 등 비파괴 폼만** 제출하고, 결제/삭제/주문 등 파괴적 액션은
  결정론 게이트가 **무조건 거부**한다(LLM 판단보다 우선).
- PoC/재시도는 탐지 때와 동일한 비파괴 페이로드만 사용하며, Gemini 생성물은 사람 검토용 초안이다.
