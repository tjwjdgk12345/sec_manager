# 웹취약점 탐지 AI Agent (CS40008)

웹사이트를 대상으로 AI Agent가 화면·요청 경로를 탐색해 **XSS / SQLi / IDOR** 후보를 찾고,
허용된 실습 환경에서 PoC로 재현·검증한 뒤 보고서로 정리하는 자동화 파이프라인.

> 자세한 범위/주차 계획은 [PROJECT_PLAN.md](PROJECT_PLAN.md), 취약점 판단 기준은 [docs/vuln-scenarios.md](docs/vuln-scenarios.md) 참고.
> **모든 자동 요청/브라우저 조작은 허용된 테스트 사이트에만 수행한다.**

## 요구 사항
- Windows 네이티브, Python 3.11+
- Google Chrome (설치되어 있어야 함 — ChromeDriver는 Selenium Manager가 자동 관리)
- (선택) 도구 호출 지원 로컬 LLM: [Ollama](https://ollama.com)

## 설치
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Ollama 준비 (Agent용 로컬 LLM)
```bash
# 1) https://ollama.com 에서 설치 후
ollama pull qwen2.5:7b      # 도구 호출(tool calling) 지원 모델
```
Agent 는 로컬 Ollama 모델을 사용한다 (Ollama 실행 + 모델 pull 필요).

## 실행 예제 (1주차)
```bash
# 최소 Agent 루프 — Ollama 로컬 모델 (LLM이 도구 호출)
python examples/minimal_agent_loop.py --model qwen2.5:7b

# Selenium 접속/로그인/쿠키 데모 (공개 연습 사이트)
python examples/selenium_login_demo.py --headless
```

## 정찰 도구 예제 (2-3주차)
```bash
# PageExplorer — 사이트 구조(링크/폼/입력) 탐색
python examples/pageexplorer_demo.py --headless --depth 1 --max-pages 12

# NetworkCollector — CDP 로그에서 API 경로/파라미터/JS 리소스 수집
python examples/networkcollector_demo.py --headless

# 웹 환경 프로파일 결합 — 위 둘을 묶어 입력 지점(공격 표면) 목록 생성
python examples/webprofile_demo.py --headless --depth 1 --max-pages 25

# 에이전트가 스스로 로그인+탐색 — LLM이 login→explore_site 도구를 순서대로 호출
python examples/agent_recon_demo.py --headless
```

## 탐지기 예제 (5주차)
```bash
# 반사형 XSS 탐지 — 로컬 취약/안전 서버로 자체 검증 (취약=탐지, 안전=오탐없음)
python examples/xss_detect_demo.py --headless

# SQLi 탐지 — 오류/블라인드/안전 3종 검증
python examples/sqli_detect_demo.py

# IDOR 탐지 — A 세션으로 B 객체 접근 시도 (취약/안전 비교)
python examples/idor_detect_demo.py

# 오케스트레이션 — 정찰→탐지기 자동 선택(XSS+SQLi)→스캔→리포트 (한 번에)
python examples/scan_orchestrator_demo.py --headless

# 통합/우선순위화 — 세 탐지기 결과를 모아 PoC 대상 랭킹
python examples/triage_demo.py --headless

# 전체 파이프라인 — 탐지→통합→검증(재현)→Markdown 보고서 자동생성
python examples/verify_report_demo.py --headless
```

## 디렉터리 구조
```
src/
  llm/client.py       LLM 추상화 (OllamaClient) + 도구 호출
  agent/tools.py      도구 레지스트리 + JSON Schema 스키마
  agent/loop.py       LLM 도구 호출 루프 (호출 횟수·시간 상한, --trace)
  agent/orchestrator.py 스캔 오케스트레이터 (vuln_hint로 탐지기 자동 선택+budget)
  browser/session.py  Selenium 세션: 접속/로그인/쿠키 저장·복원, CDP 로그 활성화
  browser/explorer.py PageExplorer: 동일 호스트 링크/폼/입력 탐색(중복방지·깊이제어)
  browser/network.py  NetworkCollector: CDP 로그→API 경로/파라미터/JS 리소스
  recon/profile.py    WebProfile 결합 + InputPoint(공격 표면) + ReconRunner
  core/finding.py     Finding/Evidence — 탐지·검증 공유 결과 스키마
  core/triage.py      결과 통합·중복제거 + PoC 우선순위화
  detectors/base.py   Detector 인터페이스 + InjectionTarget
  detectors/xss.py    반사형 XSS 탐지기 (DOM 파싱/스크립트 실행 판정)
  detectors/sqli.py   SQLi 탐지기 (오류/불리언/시간 기반 신호)
  detectors/idor.py   IDOR 탐지기 (두 계정 교차 접근 비교)
  verify/poc.py       PoC 구성·실행 (PoCRetriever/Generator/Runner)
  verify/verifier.py  Verifier — 공격 재현해 성공 확정
  verify/report.py    ReportGenerator — Markdown 보고서 자동생성
examples/             1주차 실행 데모
docs/                 취약점 시나리오·판단 기준
reports/              주간 보고서 (week-XX-report.md)
```

## 진행 상황 (1주차)
- [x] XSS/SQLi/IDOR 시나리오·판단 기준 정리 (`docs/vuln-scenarios.md`)
- [x] 최소 Agent 루프 (LLM이 도구 1개 호출 → 결과 되먹임)
- [x] Selenium 접속/로그인/쿠키 유지 예제
- [ ] Ollama 로컬 모델로 실 루프 검증 (모델 pull 후)
