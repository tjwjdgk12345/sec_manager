# 프로젝트 상태 (STATUS)

> 웹 취약점 탐지 AI 에이전트 — 로컬 LLM(qwen2.5:7b / Ollama) 기반. 스코프 = XSS·SQLi·IDOR.
> 타겟 앱: OWASP Juice Shop(경로라우팅 SPA) · OWASP Mutillidae II(쿼리라우팅 MPA).
> 최종 갱신: 2026-11-13

## 1. 핵심 설계 원칙

**LLM = 적응·구조이해·창의탐색·최종판정 / 코드 = 정량 산수·측정·탐지기 배터리**

- overfit 근본원인: 판정·탐색 외에 "구조 이해"(라우팅 path/query·엔드포인트 정체·객체참조 위치)를
  고정 휴리스틱에 박으면 새 앱 구조에 못 휘어 깨진다. → 구조 이해도 LLM로 올리고 **코드가 검증**.
- 7b는 약한 "판정자"가 아니라 강한 "오케스트레이터". **판정도 LLM이 하되(기본 llm_scaffold),
  코드는 7b가 못 하는 정량 산수(타이밍 마진·신규성·길이 안정성)만 '증거 카드'로 대신 계산**한다.
  3런 반복측정으로 확증: 수치비교만 코드가 해주면 LLM 판정이 결정론(atom) 급(2안정TP·0FP)[§5].
- **기본(full_scan llm_probe=True)에선 SQLi/XSS 확정을 LLM이 한다**: scaffold(코드 증거카드·수치가드 + LLM N=3 투표), quote-break만 코드 선제확정. IDOR만 atom(결정론). "표준 탐지기 양성=결정론 확정"은 비기본(use_detector) 모드로, 기본에선 탐지기가 SQLi/XSS 판정에 쓰이지 않는다.

## 2. 파이프라인 (5단계)

1. **정찰(recon)** — 브라우저 크롤 + LLM 자문(nav/surface/form) → 입력점 10종.
   GET폼 서버 주입면 포착(제출형 URL = 라우팅 + 형제 benign + 제출버튼).
2. **구조 이해(structure)** — `_infer_structure` LLM 추론(routing·route_param·idor_ref_params)
   + `_verify_route_param` 코드 검증 게이트(REST 경로계층 신호로 7b 오분류 교정).
3. **멀티에이전트** — 취약점별 전문가(SQLi·XSS·IDOR). 탐지기-우선 + 7b DIG longtail +
   **scaffold 판정**(코드 증거카드 → LLM N=3). 라우팅 컨텍스트 복원으로 쿼리라우팅 핸들러 도달.
4. **완성형 익스플로잇** — LLM PoC(닫기 제안·테이블/컬럼 선별) + 센티넬 오라클(0FP) → UNION 덤프.
5. **트리아지·검증·리포트** — 우선순위화 → 재현 확인 → MD/HTML/JSON.

## 3. 멀티에이전트 내부 (전문가 공통 루프)

```
기본(llm_probe=True):
  입력점 → SQLi/XSS: _dig_expert(LLM 프로브) → scaffold 판정(코드 증거카드·수치가드 + LLM N=3 투표)
                     (quote-break만 코드 선제확정)
           IDOR:     고정배터리 → atom(결정론 교차접근)
비기본(use_detector, llm_probe/scaffold_only OFF):
  입력점 → 결정론 탐지기 → [양성: 확정(7b 생략)] / [음성: 7b DIG → scaffold 판정]
```

- **scaffold 판정(기본)**: 코드가 증거카드·정량수치·재확인 가드를 계산, LLM N=3 자기일관성 투표가 SQLi/XSS 확정. 0 FP는 증거+시드+N=3+수치가드에서.
- **탐지기**(SQLiDetector/XSSDetector/IDORDetector): 비기본 use_detector 모드의 판정자. 기본(llm_probe)에선 SQLi/XSS에 쓰이지 않는다.
- **7b DIG(_dig_expert)**: 기본에서 SQLi/XSS 프로브·판정 엔진. 비표준 컨텍스트(특이닫기·필터우회) 적응 탐색 → 증거(sink) → scaffold 판정.
- **판정 = scaffold(기본)**: 코드가 정량 산수만 '증거 카드'로 계산(db_error 신규성·boolean 길이마진/
  안정성·time-delay 대조군 마진), **최종 취약 판정은 LLM**(N=3 자기일관성 과반). "수치비교는 코드, 판단은 LLM".
  선택형 arm: `atom`(순수 결정론 `_atom_check`·0FP 기준점) / `llm`·`llm_verify`·`llm_hybrid`(실험)[§5].
- **enum 제약**: 전문가별 허용 signal 제한 → cross-signal 환각 차단.
- **SQLi 전용**: 완결성(전 엔드포인트 탐지기) + `_family` 클러스터링(음성만, 7b 비용제어) + 교차전파.
- **IDOR 판정 = 모드 무관 atom**: 수평-read verdict가 완전 결정론(status=200·anon공개·own동일 가드로 100% 닫힘)
  이라 LLM이 재현만 하고 비용·분산만 추가 → `_judge_verdict`에서 idor 은 atom 고정. (SQLi/XSS 는 규칙이
  불완전=롱테일 있어 scaffold가 리콜↑.) novel IDOR(수직/다단계/내용기반)은 미구현 갭 → LLM은 후속[§6].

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

### 판정층 arm 반복측정 (주스숍 raw, `--judge`, 각 **3런** · Ollama 기본 temp)
| arm | 판정자 | login SQLi | search SQLi | DOM XSS | Feedbacks | 안정 TP/FP |
|---|---|---|---|---|---|---|
| atom | 코드 | ✓ 3/3 | 1/3(예산) | ✓ 3/3 | — | **2 안정TP·0FP** |
| llm_verify | LLM 투표+적대검증(전신호) | ✗ 0/3 적대기각 | ✗ 0/3 적대기각 | ✓ 3/3 | — | 1 TP·0FP |
| llm_hybrid | LLM 투표만(적대검증=cross-access만→여기선 미발동) | ✓ 3/3 | 1/3 | ✓ 3/3 | **✗ 3/3** | 2 TP·**1 안정FP** |
| llm_scaffold | **코드 증거카드 + LLM 투표** | ✓ 3/3 | 0/3 | ✓ 3/3 | ✓ 0/3 거부 | **2 안정TP·0FP** |

**Mutillidae(쿼리라우팅) 일반성(각 2런)**: atom = scaffold = reflected XSS(executed) 2/2·0 FP, **무회귀**.

**기전 격리 — 같은 sink, 다른 판정자(로그 확증)**:
- **verify**: login(db_error 3/3)·search(boolean-diff 3/3) 투표로 **탐지됐으나 적대검증이 전부 "반증성공→기각"**; executed XSS만 "반증실패→유지"(브라우저 재실행 오라클은 7b가 반박 불가). ⟹ 적대검증 = TP 무차별 파괴.
- **hybrid(투표만)**: 같은 Feedbacks sink에서 **날것 7b가 응답 에러를 db_error로 오독 → 3/3 취약 = FP**. 투표만으론 정량 반증 불가.
- **scaffold(증거카드)**: 같은 Feedbacks에서 코드가 신규성·마진을 카드로 계산 → 같은 7b가 **0/3 거부**. login은 유지.

**결론(강화)**: 순수 LLM 판정의 두 실패모드가 scaffold를 양쪽에서 감싼다 — 적대검증 추가(verify)=정밀↑·**리콜 붕괴**, 투표만(hybrid)=리콜 복구·**정밀 붕괴(FP)**. **코드가 정량 산수만 대신(scaffold)할 때만 atom급 정밀+리콜 동시 달성**, 3런 전부 재현. ⟹ 7b 병목 = 정량 산수(마진/신규성 비교), 판단력 아님. "atom=치트" 우려의 정직한 해소책 = scaffold.

### A/B 반증 기록
- 날것 7b 판정(완결성+강한규칙+시드, atom 이전) = 3~4/5 · 3~4 FP(DOM XSS 놓침, db_error 보고도 "아님").
  → 교훈: 7b 판정 천장은 증거 부족이 아니라 판정 능력 자체 → 판정은 결정론으로.
- atom 도입 후 raw = **FP 3~4 → 0**, DOM XSS는 SPA URL 수정으로 복구(잡음). 남은 raw 갭 = search SQLi(예산).

## 6. 열린 과제 / 다음 실험

- **LLM 판정 재도전 (검증을 LLM이)** — [DONE·§5 반복측정] 구현·3런 반복측정 완료(`experiment/llm-self-verify`).
  judge_mode 5종(`--judge atom|llm|llm_verify|llm_hybrid|llm_scaffold`, 같은 sink→다른 판정자).
  ①분산: 안정 finding은 전부 3/3 또는 0/3 — **자기일관성 N=3 판정 분산 낮음**(유일 변동=search, 예산성).
  ②scaffold-N3: 3런 전부 2 안정TP·0FP = atom급, 승격 후보. ③하이브리드로 TP사망 원인 격리=적대검증(verify는 죽이고 hybrid는 살림).
  ④일반성: Mutillidae scaffold==atom(무회귀).
- **scaffold 기본 승격** — [DONE] 사용자 결정("수치비교는 코드, 나머지는 LLM"). 기본 판정 경로를
  atom→llm_scaffold 로 전환(`_JUDGE_MODE`·`run_multiagent_scan(judge_mode=)`·`full_scan --judge`·빈값 폴백,
  GUI 는 서브프로세스라 자동 전파). atom 은 `--judge atom` 선택형 기준점으로 유지. **CLI 기본
  (llm_probe=True)에선 표준 탐지기를 SQLi/XSS 판정에 쓰지 않는다** — scaffold(코드 수치가드 + LLM
  N=3 투표)가 확정, IDOR만 atom('탐지기 양성=확정'은 비기본 use_detector 모드). 테스트 9/9 green·무회귀.
  남은 선택: 적대검증 완전 폐기 or cross-access 전용 유지 / 2번째앱 scaffold SQLi 실측.
- **scaffold-only(`--scaffold-only`)** — [DONE] 탐지기(결정론) 아예 스킵 → scaffold(증거카드+N=3)가
  SQLi/XSS **1차 판정**. mt_raw(날것 7b)와 달리 코드가 증거카드는 계산. 주스숍 end-to-end **5건 0FP**
  (login·search SQLi + DOM XSS 3 TP[scaffold] + basket/7·Forged Review 2 IDOR TP[atom]). IDOR 제외(위 §3).
- **IDOR 판정 스캐폴딩 교훈** — [DONE] scaffold-only 첫 IDOR 런에서 checkout·coupon·products/7/reviews
  cross-access FP 3건(7b DIG→판정). 원인 추적 3단 반전: ①"7b 못함"❌ → ②증거카드 미완성(공개·own 가드
  미계산) 완성해도 FP❌ → ③판정 지침 약함(양성 먼저·500 누락·anti앵커링 없음) **가드-우선 체크리스트로
  강화 → 7b 4/4 정답**. ⟹ 진짜 원인 = 스캐폴딩 부실(카드+지침), 7b 능력 아님("증거기아"와 동일 패턴).
  단 engineering 선택은 atom(verdict 완전 결정론이라 LLM 무득) — 강화 지침·완성 카드는 유지(0FP 보장).
- **novel IDOR LLM 확장(후속)** — 수직/권한상승·다단계·내용기반 길이상이 IDOR은 현재 어느 경로도 미구현.
  LLM 자리(SQLi 롱테일처럼): IDOR DIG 도구 확장(write/content/multi-step/vertical) + 그 경로만 scaffold.
- 크롤 커버리지 longtail(Mutillidae user-info.php 미도달 등).
- 쿼리-IDOR 라이브 검증(Mutillidae 폼로그인 2계정 배선 필요).

## 7. 운영 메모

- 커밋에 Co-Authored-By / "Generated with Claude" 트레일러 안 붙임.
- 커밋·푸시 전 메시지 보여주고 승인받기.
- 스캔에 `--delay` 넣지 않음.
