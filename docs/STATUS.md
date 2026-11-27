# 프로젝트 상태 (STATUS)

> 웹 취약점 탐지 AI 에이전트 — 로컬 LLM(qwen2.5:7b / Ollama) 기반. 스코프 = XSS·SQLi·IDOR.
> 타겟 앱: OWASP Juice Shop(경로라우팅 SPA) · Mutillidae II · DVWA · bWAPP(쿼리라우팅 MPA).
> 최종 갱신: 2026-11-27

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
3. **멀티에이전트 (기본 = LLM 오케스트레이터 줄기)** — 취약점별 전문가(SQLi·XSS·IDOR).
   탐지기-우선 + 7b DIG longtail + **scaffold 판정**(코드 증거카드 → LLM N=3).
   전문가 **디스패치 순서·후속은 LLM 오케스트레이터가 공유 블랙보드 위에서 조율**(기본 `--orchestrated`,
   `--no-orchestrated`=classic 고정 for-loop 베이스라인[A/B]). 라우팅 컨텍스트 복원으로 쿼리라우팅 핸들러 도달.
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

### 3.1 오케스트레이터 줄기 (기본)

`run_orchestrated_scan` — LLM 오케스트레이터가 공유 **블랙보드**(상태 원본) 위에서 전문가를 조율.

- **유계 히스토리**: 매 사이클 `[system + 현재 블랙보드 상태]`만으로 재프롬프트 → 컨텍스트가 과제 수 N 과
  무관하게 **O(1)**. 주스숍/bWAPP 같은 큰 표면도 `num_ctx`(기본 4096·`WVA_ORCH_NUM_CTX`) 창에 안 잘린다.
  (교란변수였던 Ollama 기본 2048 창 함정 해소 — client.py `num_ctx` 노출.)
- **드레인 없음 = 정직 커버리지 측정**: 오케스트레이터가 안 돌린 plan 과제는 미처리로 남기고 그 수를 보고
  (코드가 몰래 for-loop 으로 떠먹이지 않음 → 7b 조율 실력을 정량으로 잰다).
- **짧은 핸들 디스패치**: 긴 URL 대신 `t1..tN` 핸들로 과제 지시 → 7b 가 id 를 재구성 못 해 포기하던 결함 해소.
- **통신 4기능**(채널1/2·요청A·브로드캐스트B): 전문가 간 단서 공유. 2앱×2모델 전 셀에서 발화·0FP 유지하나,
  recon 이 표면을 완전 열거하는 평탄 앱에선 새 발견 0 — 동적표면/상관취약점 앱에서만 이득 기대(미입증)[§6].

## 4. 브랜치 맵

| 브랜치 | 리모트 | 내용 | 비고 |
|---|---|---|---|
| `main` | mentor | **현재 기본** — 오케스트레이티드 멀티에이전트 승격 + Gap1(POST-폼 반사 XSS 디스패치) + C-mode 쿠키 패스스루 | 1e0b9af · mentor/main 대비 ahead 2(미push) |
| `experiment/orchestrated-multiagent` | (로컬) | LLM 오케스트레이터 + 공유 블랙보드 arm (→ main 병합됨) | 043e624 |
| `fix/post-form-xss-dispatch` | (로컬) | Gap1 수정 (→ main 에 fast-forward 병합 완료, 동일) | 1e0b9af · 삭제 가능 |
| `cleanup/collapse-to-agent` | (로컬) | 멀티에이전트 단일경로 collapse(옛 베이스) | 0d00196 |
| `report/week-02` | origin | 인증 정찰 + 에이전트 배선(옛) | |

리모트 `mentor` 에 실험 브랜치 보존: `multi-agent-experts`·`combined`·`hybrid-registry`·`skill-agent`·`recall-expansion`.
리모트: `mentor` = github.com/toparang/webvuln-agent(멘토 공유), `origin` = github.com/tjwjdgk12345/sec_manager(개인).

## 5. 실측 결과

### 5.1 오케스트레이티드(기본) × 모델 × 앱 — 전 셀 0 FP
| 앱 | Haiku (claude-haiku-5-5) | qwen (qwen2.5:7b) |
|---|---|---|
| Juice Shop | **8 · 0FP** (IDOR5+SQLi2+XSS1, R7+R8 동시 최초) | **8 · 0FP** (R7+R8) |
| bWAPP | **29 · 0FP** (XSS24·SQLi5) | **27 · 0FP** (XSS22·SQLi5) |

- 정밀도 **모델독립**(네 셀 전부 0 FP). Gap1 로 bWAPP 19→29/27, 신규 10 전부 POST-폼 반사 XSS = **모델독립**(두 모델 모두 리콜).
- qwen 27 = Haiku 29 의 **엄격 부분집합**: 차이는 eval 싱크·JSON 컨텍스트 2건(비반사 하드싱크, 7b 프로브 한계)뿐.
- Juice Haiku=qwen 8 동일(인증 IDOR R7·R8 포함; R8 은 읽기-추론으로 상태의존 미탐 해소 ee0e024).

### 5.2 하이브리드 full_scan × 모델 — DVWA·Mutillidae (모델 강건성 2앱 교차검증)
| 앱 | Haiku | qwen |
|---|---|---|
| Mutillidae | **16 · 0FP** (XSS11·SQLi5) | **15 · 0FP** (XSS10·SQLi5) |
| DVWA | **7 · 0FP** (XSS5·SQLi2) | **7 · 0FP** (XSS5·SQLi2) |

- qwen 리콜 = Haiku 의 **DVWA 100%·Mutillidae 94%**, 신호 프로필 일치, 0 FP. 유일 갭 1건 = recon json_body 표면
  미열거(판정 실패 아님). IDOR 0 = 두 앱 다 path_id `{id}` 표면 없음(수직 IDOR admin 폼로그인은 발화 확인).

### 5.3 순수-LLM ablation (C-full, 코드 5층 제거) — 대조군
| 앱 | Haiku | qwen |
|---|---|---|
| Juice Shop | 3 TP · **0FP** (리콜 3/8) | 3 TP · 🔴 **23 FP** |
| bWAPP | 8 TP · 🔴 **5 FP** (prec 62%) | 9 TP · 🔴 **11 FP** (prec 45%·중국어 누출) |

- 순수-LLM 정밀은 **모델·앱 둘 다 의존**(Haiku Juice 0FP 는 암기효과 — bWAPP 로 옮기자 5 FP). orch 는 전 셀 0 FP
  → **코드 스캐폴딩이 정밀 보증**. (상세 = `reports/pure-vs-orchestrated-2x2.md`)

### 5.4 판정층 arm 반복측정 (주스숍 raw, `--judge`, 각 **3런** · Ollama 기본 temp)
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

### 완료(DONE) — 핵심 이정표
- **scaffold 판정 기본 승격 + scaffold-only** — SQLi/XSS 확정을 코드 증거카드 + LLM N=3 투표로(§3·§5.4).
  atom 은 `--judge atom` 선택형 0FP 기준점으로 유지. (3런 반복측정으로 scaffold==atom 급 확증.)
- **오케스트레이티드 멀티에이전트 기본 승격**(043e624) — LLM 오케스트레이터 + 공유 블랙보드가 디스패치 조율(§3.1).
- **num_ctx 2048 함정 해소 + 짧은 핸들 디스패치** — "7b 조율불가" 결론을 오염시킨 두 교란변수 제거
  → orch 조율 성공(22/29 디스패치)·0FP·중국어 0.
- **Gap1(POST-폼 반사 XSS 디스패치, 1e0b9af)** — bWAPP 커버리지 +10(모델독립), Juice 무회귀 검증·회귀테스트 동봉.
- **순수-LLM 2×2 ablation** — 코드 스캐폴딩이 정밀 보증·리콜 확장임을 양방향 실증(§5.3).

### 열린 과제
- **통신 4기능의 실익 입증** — 2앱×2모델 전 셀에서 발화·0FP 유지하나 평탄(완전열거) 앱에선 **새 발견 0**.
  동적 표면/상관 취약점이 있는 앱에서만 추론 디스패치가 열 공간이 생김 → 그런 타깃으로 실익 측정 필요(미입증).
- **novel IDOR LLM 확장** — 수직/권한상승·다단계·내용기반 IDOR 미구현 갭. admin 폼로그인 배선은 됨(수직),
  단 path_id `{id}` 표면 있는 앱 필요(DVWA·Mutillidae 는 param 기반이라 0). IDOR DIG 도구 확장 + 그 경로만 scaffold.
- **크롤 커버리지 longtail** — Mutillidae user-info.php 등 미도달 라우트.
- **캡스톤 발표물** — 포스터·대본(`reports/capstone_poster*`) 유지·갱신. 루브릭상 해결책(20)+평가검증(20)=40% 에
  §5 실측(2×2·0FP·모델강건성)이 정확히 겹침 → 그 배점에 맞춰 최적화.

## 7. 운영 메모

- 커밋에 Co-Authored-By / "Generated with Claude" 트레일러 안 붙임.
- 커밋·푸시 전 메시지 보여주고 승인받기.
- 스캔에 `--delay` 넣지 않음.
