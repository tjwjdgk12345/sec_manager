# 프로젝트 상태 (STATUS)

> 웹 취약점 탐지 AI 에이전트 — 로컬 LLM(qwen2.5:7b / Ollama) 기반. 스코프 = XSS·SQLi·IDOR.
> 타겟 앱: OWASP Juice Shop(경로라우팅 SPA) · OWASP Mutillidae II(쿼리라우팅 MPA).
> 최종 갱신: 2026-11-12

## 1. 핵심 설계 원칙

**LLM = 적응·구조이해·창의탐색 / 코드 = 결정론 판정·측정·검증**

- overfit 근본원인: 판정·탐색 외에 "구조 이해"(라우팅 path/query·엔드포인트 정체·객체참조 위치)를
  고정 휴리스틱에 박으면 새 앱 구조에 못 휘어 깨진다. → 구조 이해도 LLM로 올리고 **코드가 검증**.
- 7b는 약한 "판정자"가 아니라 강한 "오케스트레이터". 판정은 결정론(탐지기/atom)에 위임.

## 2. 파이프라인 (5단계)

1. **정찰(recon)** — 브라우저 크롤 + LLM 자문(nav/surface/form) → 입력점 10종.
   GET폼 서버 주입면 포착(제출형 URL = 라우팅 + 형제 benign + 제출버튼).
2. **구조 이해(structure)** — `_infer_structure` LLM 추론(routing·route_param·idor_ref_params)
   + `_verify_route_param` 코드 검증 게이트(REST 경로계층 신호로 7b 오분류 교정).
3. **멀티에이전트** — 취약점별 전문가(SQLi·XSS·IDOR). 탐지기-우선 + 7b DIG longtail + atom 판정.
   라우팅 컨텍스트 복원으로 쿼리라우팅 앱 핸들러 도달. (인증 2계정 → IDOR)
4. **완성형 익스플로잇** — LLM PoC(닫기 제안·테이블/컬럼 선별) + 센티넬 오라클(0FP) → UNION 덤프.
5. **트리아지·검증·리포트** — 우선순위화 → 재현 확인 → MD/HTML/JSON.

## 3. 멀티에이전트 내부 (전문가 공통 루프)

```
입력점 → 결정론 탐지기 → [양성: 확정(7b 생략)] / [음성: 7b DIG → atom 판정]
```

- **탐지기**(SQLiDetector/XSSDetector/IDORDetector): 표준 배터리 + 판정. 양성이면 7b 생략(비용↓).
- **7b DIG**: 음성 longtail만 비표준 컨텍스트(특이닫기·필터우회) 적응 탐색 → 증거(sink) 생성.
- **atom**(`_atom_check`): sink를 코드가 원자 규칙으로 판정 — db_error·boolean-diff(안정성가드)·
  time-delay(대조군)·executed·cross-access(anon·own 가드). LLM `conclude`는 덮어씀(FP 차단).
- **enum 제약**: 전문가별 허용 signal 제한 → cross-signal 환각 차단.
- **SQLi 전용**: 완결성(전 엔드포인트 탐지기) + `_family` 클러스터링(음성만, 7b 비용제어) + 교차전파.

## 4. 브랜치 맵

| 브랜치 | 리모트 | 내용 | 비고 |
|---|---|---|---|
| `experiment/multiagent-experts` | (로컬, 미push) | **현재 작업** — 멀티에이전트 + 구조분석기 + 컨텍스트복원 + GET폼 주입면 | 주스숍 5/5·0FP, Mutillidae SQLi 0→1 |
| `experiment/multi-agent-experts` | mentor | 멀티에이전트 베이스 + 완성형 PoC(로그인 SQLi 인증우회) | 하이픈 주의(다른 브랜치) |
| `experiment/combined` | mentor | agent-rounds 4→8 등 통합 | ahead 8 |
| `experiment/hybrid-registry` | mentor | 블라인드(불리언) 기법 등록 + 보정기 일반화 | ahead 2 |
| `experiment/skill-agent` | mentor | 스킬 에이전트 + 결정론 검증 게이트 | ahead 1 |
| `main` | mentor | json_body 입력점 + 능동 크롤 | ahead 1 |
| `report/week-02` | origin | 인증 정찰 + 에이전트 배선(LLM 자율 로그인→탐색) | ahead 1 |
| `claude/loving-cohen-6a3244` | (로컬) | json_body 입력점 | |

리모트: `mentor` = github.com/toparang/webvuln-agent(멘토 공유), `origin` = github.com/tjwjdgk12345/sec_manager(개인).

## 5. 실측 결과

| 앱 | 모드 | 결과 |
|---|---|---|
| Juice Shop(경로라우팅) | 탐지기 | **5/5 · 0FP** (login·search SQLi·DOM XSS·basket IDOR·Forged Review), ~11분 |
| Juice Shop | raw(`--mt-raw`, 계정없음) | 2/2 TP · **0FP** (login SQLi·DOM XSS), search SQLi 놓침(dig_quota 소진), ~15분 |
| Mutillidae(쿼리라우팅) | 탐지기 | SQLi **0→1**(error-based TP, hints-page) · XSS 2→3 · 무회귀 |

### 판정층 arm A/B (주스숍 raw, `--judge`, 각 1런·7b 비결정)
| arm | 판정 주체 | TP/FP | login SQLi | Feedbacks | DOM XSS |
|---|---|---|---|---|---|
| atom | 코드가 판정 | **2/0** | ✓TP | — | ✓ |
| llm(나이브) | 7b conclude 신뢰 | 1/0* | ✗놓침 | — | ✓ |
| llm_verify(순수) | LLM 계산+판정 | **1/1** | ✗적대검증이 죽임 | ✗33ms→FP | ✓ |
| llm_scaffold | **코드 계산·LLM 판정** | **2/0** | ✓**복구** | — | ✓ |

<sub>*llm 나이브는 과거 A/B에서 3~4 FP(고분산); 이 표는 1표본.</sub>

**결론**: 소형모델 병목은 "증거 읽기"도 "최종 판단"도 아닌 **정량 산수**(33ms vs 2000ms 마진). A2(순수 LLM 검증)는 그 산수에서 실패(TP 죽이고 FP 통과 — 적대검증=분산만 추가). **A3(scaffold)=코드가 수치비교만 대신, 판정은 LLM → atom급 2/0·login 복구.** ⟹ 테제 정교화: (구) LLM 탐색/코드 판정 → (신) **LLM 탐색+최종판단 / 코드는 정량 산수만**. "atom=치트" 우려의 정직한 타협점.

### A/B 반증 기록
- 날것 7b 판정(완결성+강한규칙+시드, atom 이전) = 3~4/5 · 3~4 FP(DOM XSS 놓침, db_error 보고도 "아님").
  → 교훈: 7b 판정 천장은 증거 부족이 아니라 판정 능력 자체 → 판정은 결정론으로.
- atom 도입 후 raw = **FP 3~4 → 0**, DOM XSS는 SPA URL 수정으로 복구(잡음). 남은 raw 갭 = search SQLi(예산).

## 6. 열린 과제 / 다음 실험

- **LLM 판정 재도전 (검증을 LLM이)** — [DONE·§5 arm A/B] 구현·측정 완료(`experiment/llm-self-verify`).
  judge_mode 4종(`--judge atom|llm|llm_verify|llm_scaffold`, 같은 sink→다른 판정자). 결과:
  순수 LLM 검증(llm_verify)은 정량신호에서 atom보다 나쁨; **llm_scaffold(코드 계산+LLM 판정)=atom급**.
  다음: ①arm별 N회 반복(분산 확립) ②scaffold 기본 승격 ③적대검증을 정량신호엔 비적용하는 하이브리드.
- 크롤 커버리지 longtail(Mutillidae user-info.php 미도달 등).
- 쿼리-IDOR 라이브 검증(Mutillidae 폼로그인 2계정 배선 필요).

## 7. 운영 메모

- 커밋에 Co-Authored-By / "Generated with Claude" 트레일러 안 붙임.
- 커밋·푸시 전 메시지 보여주고 승인받기.
- 스캔에 `--delay` 넣지 않음.
