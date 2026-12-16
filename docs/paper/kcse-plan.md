# KCSE 2027 일반논문 제출 계획 (한국어) — 작성 2026-12-14

> 대상: **KCSE 2027 (제29회 한국 소프트웨어공학 학술대회)** · 일반(Regular) 논문 트랙.
> **논문 제출 마감 2026-12-28(월)** · 심사결과 통보 2027-01-15 · 개최 2027-01-27~29(평창).
> 형식: **8–10쪽 · KIISE 양식(Word/LaTeX, LaTeX은 XeLaTeX)** · PDF 온라인 접수 · **한국어**.
> 성격: 국내 학회 · **비더블블라인드 추정**(저자명 표기) · 우수 일반논문 → **KIISE 논문지(KCI 등재) 게재 추천**.
> 결정(2026-12-14): 언어=**한국어**, **LAST-X 미제출**(KCSE 단독 집중 → 동시투고/익명화 제약 없음).
> 결정(2026-12-14): **오케스트레이터 기여 틀 = `recall@budget`**(예산내 도달률). 멀티시드 실측상 평탄앱서 완결 union은 불변(표면확장 아님)이므로, "같은 0FP 집합을 더 적은 디스패치로 front-load"로 정직하게 세운다. [exp_orchestrator_prioritization.md, exp_ef_prior.md, exp_ef_juice.md]

---

## 0. 핵심 프레이밍 (LAST-X 계획에서 계승 + KCSE 조정)

- **메인 2×2는 `--no-orchestrated` 아암**: 전 입력점 결정론 순회 + 판정 `llm_scaffold`(증거카드+N=3). 변동성 원천 1개(디스패치 순서) 제거 → "0 FP + 안정 리콜" 품질을 깨끗이 계측. (헤드라인이 아니라 **대조를 위한 통제 아암**.)
- **중심 설계원리 = "코드가 정량신호 계산, LLM이 판단/선택" — 2개 층에서 동일하게**: ① **판정 층**(증거카드 정량특징 → N=3 투표), ② **오케스트레이션 층**(recon-가시 juiciness prior + 온라인 bandit → LLM이 정렬된 목록서 디스패치 순서 선택). **두 층 모두 0-FP 불변량을 보존**. 이 통일이 논문의 뼈대.
- **오케스트레이터 기여 = `recall@budget`(front-loading)**: 같은 0FP 확정집합을 flat보다 훨씬 적은 디스패치로 수거(코어 50% 수거를 예산 55%→11~20%). **완결 union은 불변**(평탄앱, 5시드)이므로 "표면확장"이 아니라 "예산내 도달 효율"로 정직하게 세움.
- **지표 = recall@0FP**(0 FP 유지 하 재현율), 반드시 **분모(benign 입력점 N) 동반**.
- **KCSE 조정 — SE 청중 프레이밍**: "보안 도구"보다 **"SE4AI/AI4SE: 코드 스캐폴딩으로 소형 LLM을 신뢰 가능한 SW 검증에 활용"**으로 포지셔닝(KCSE 주제 "AI-Native 지능사회를 위한 SW공학 기술"에 정렬).
- **신규 자산(2026-12-14) — 프롬프트 설계가 소형 LLM recall을 좌우**: boolean 제안기 `_BOOL_SYSTEM`의 두 버그(① 구체 예시 템플릿 앵커 → qwen 1쌍으로 붕괴, ② `{base_val!r}` 따옴표 누출) 수정으로 qwen 제안 recall 1→12쌍. "스캐폴딩이 약한 모델 성능을 좌우한다(모델 탓 아님)"는 중심 주장을 **코드 레벨에서 직접 입증**하는 사례 → Method/Discussion에 삽입.

---

## 1. 논문 구조 (8–10쪽 · KIISE 2단 지도)

| § | 제목 | 분량(목표) | 내용 |
|---|---|---|---|
| — | **요약 + 키워드** | 0.3p | 문제·기여·결과 1문단 + 국문/영문 키워드 |
| 1 | **서론** | 1p | 문제(로컬 LLM 웹취약점 탐지; 7B는 정량·확률 판단 약함)·기여 4개 |
| 2 | **관련 연구** | 1p | `related-work.md` 기반(Gladkikh·14B SAST·García-Carrasco 대비) |
| 3 | **설계/방법** | 2.5–3p | 파이프라인(정찰 10입력종류→전문가→판정→오라클) · 증거카드 정식정의 · 결정론 오라클 · scaffold 판정(N=3 자기일관성+수치가드) · **프롬프트 스캐폴딩(약한모델 recall 사례)** |
| 4 | **구현** | 0.5p | qwen2.5:7b(배포·VRAM4GB) + Claude Haiku 어댑터(강모델 대조) · 도구/오라클 요약 |
| 5 | **평가** | 2.5–3p | 앱·GT(root 단위) · recall@0FP · **메인 2×2** · **judge ablation** · **변동성(mean±std)** · **qwen 교차검증(정밀붕괴)** · **오케스트레이션 recall@budget(front-loading 곡선·5시드 순서효과)** · (가능시 외부 baseline) |
| 6 | **논의·한계** | 0.5–1p | W1 리콜⊆recon표면 · W2 IDOR좁음 · W8 오라클사각 · **오케스트레이터 이득은 recall@budget 한정(평탄앱 완결 union 불변=표면확장 아님; 우리 멀티시드로 자가반증)** |
| 7 | **결론·향후** | 0.3p | **불완전-recon 앱서 완결 표면확장 검증**·novel IDOR·recon 확장 |
| — | 참고문헌 | — | KIISE 양식 |

기여 4개(서론): (i) **증거카드 스캐폴드**(판정 층: 코드가 정량특징 계산→LLM N=3 투표→0 FP), (ii) **recall@0FP가 모델-독립**(qwen≈Haiku, 정밀은 코드가 보증), (iii) 소형 LLM 판정 **두 실패모드 격리**(적대검증=리콜붕괴 / 투표만=정밀붕괴) + **프롬프트 스캐폴딩이 recall 좌우**, (iv) **동일 설계원리의 오케스트레이션 층 적용 = recall@budget**(결정론 juiciness prior+online bandit로 디스패치 front-load; 0-FP·완결 union 불변, 코어 50% 수거 예산 55%→11~20%, 5시드·2앱 견고). → 중심 주장: **"코드 계산·LLM 판단/선택"이 판정·오케스트레이션 두 층에서 0-FP 불변량을 깨지 않고 작동**.

---

## 2. Method 자료 (검토로 확정 — 바로 집필 가능, LAST-X plan §2 계승)

### 2.1 증거카드 (`_evidence_card` multiagent.py) — "코드가 계산, LLM은 판단"
| 클래스 | 코드가 계산하는 정량특징 | 결정론 가드(override) |
|---|---|---|
| **SQLi** | ① db_error 신규성 ② boolean 응답길이차 ③ baseline 안정성 ④ time-delay 마진 | `_atom_check`: db_error novel·time≥1500/1800ms·boolean>50(안정게이트)·context-break 대칭 |
| **XSS** | executed=true prefix 목록(window 마커 HIT) | 실행 오라클(마커)만 확정 |
| **IDOR** | 4계정 status+length·[cross]Δlen·[public]anon가드·[own-differs]본문가드 | `_atom_check` idor: 교차200+유사≥0.9+anon비공개+own상이 |

### 2.2 결정론 오라클 (확정 권한)
executed 마커 · quote/context-break 대칭복원(×2) · db_error 신규성 · boolean 지터가드(×2) · **boolean 참/거짓 XOR 오라클**(`_reconfirm_boolean_pair`: 재현적 차등+비대칭) · time-delay SLEEP(5)×2 vs 0(≥3000ms) · UNION 센티넬 a×b 곱 · IDOR 교차접근.

### 2.3 판정 = llm_scaffold (기본)
증거카드 → `_llm_vote` N=3 과반 → 수치 가드 override. IDOR은 atom 고정. 온도=Ollama 기본(N=3 다양성 원천).

### 2.4 (신규) 프롬프트 스캐폴딩 — 약한 모델 recall 사례
boolean 제안기 `propose_boolean_probes`/`_BOOL_SYSTEM`: ① 끝 구체 예시 2쌍이 약한 모델을 앵커링(qwen 지시 무시·예시만 복사=1쌍) → **빈칸 틀 추상화 + 컨텍스트 4유형 개념 지시**로 1→12쌍, ② `{base_val!r}`가 `1`→`'1'` 따옴표 누출 → **평문화**로 올바른 접두. 교훈: **recall은 모델 능력이 아니라 프롬프트/코드 스캐폴딩에 묶여 있었다**(정밀은 오라클이 보증, 0 FP 불변).

### 2.5 (신규) 오케스트레이션 층 — 동일 원리의 디스패치 적용 (recall@budget)
`blackboard.open_tasks()`가 LLM에 보여주는 대기목록을 **결정론 코드가 계산한 사전확률로 정렬**하고, LLM은 그 목록에서 순서를 선택 — §2.1~2.3의 "코드 계산·LLM 판단"을 디스패치 층으로 옮긴 것(`orchestrated.py`/`blackboard.py`).
- **E (prior, 추가요청 0)**: recon-가시 구조증거를 Beta pseudocount로 — vuln_hint·입력타입(텍스트형→xss)·채널 기저율(query/form_body > header/path_self)·param∈SINK/DUD 사전·라우트 힌트.
- **F (online bandit, Thompson)**: cell=(vuln,channel,param)별 확정/미확정을 매 렌더 재계산(stateless) + 계층 백오프(λ=0.3, 형제 param 관측 공유).
- **불변량**: **순서만** 변경 — 판정·오라클·완결성(no-drain)·**0 FP 전부 불변** → 완주 시 확정 **집합 동일**.
- **실측(5시드×4셀×2앱, 20런 0FP)**: 순서 AUC L0(lexical·off) 0.659 → **E0/L1/E1 ~0.79–0.81 고원**(둘 중 하나면 충분=대체재; prior@bandit0 **+0.133**·bandit@lexical **+0.156**, 둘 다 5/5 부호일치). **완결 union 불변(ON-only=0)** → 이득은 recall@budget이지 표면확장 아님(N=1의 "+7 fringe"는 시드 아티팩트로 반증). **권장 구성 = E0 단독**(저비용·고원 동률).

---

## 3. 평가 계획 (LAST-X 실험 자산 재집계)

| ID | 실험 | 상태 | KCSE 표 |
|---|---|---|---|
| E1 | FP 분모 계측(judged_endpoints·clean_negatives) | 완료 | "0 FP / N benign" 각주 |
| E2 | judge ablation(`--judge`·`--self-consistency-n`) | 완료 | **T2 ablation**(atom=scaffold 바이트동일·verify 리콜붕괴·raw 정밀붕괴) |
| E7 | 온도/시드 노브 | 완료 | 재현성 부록 |
| 2×2 | pure vs no-orch × Haiku/qwen × Juice/bWAPP | 데이터有 | **T1 메인 recall@0FP** |
| qwen 교차 | 배포모델 정밀붕괴 직접실측(날것72·≥47FP vs scaffold27·0FP) | 완료 | **T3/본문** 중심증거 |
| **프롬프트수정 확인런** | Haiku+qwen full bWAPP scaffold(수정 프롬프트) | **완료(2026-12-14)** | Haiku 29=29·qwen 27=27·둘다 0FP·무회귀; Haiku는 sqli_2·13 db_error→boolean-diff 전파, qwen 제안 1→89쌍이나 결과불변(miss=상류 surfacing) |
| **ORCH-1** | flat vs orch head-to-head(recall@budget) | 완료(Dec 7·bWAPP·Haiku) | **T4 front-loading**: flat 28/29·orch 29/29·전부 0FP; 코어 50%수거 예산 55%→11%. (+1=xss_referer는 N=1→ORCH-2서 노이즈 판명) |
| **ORCH-2** | E+F 2×2 멀티시드(5시드×4셀×2앱=20런+Juice) | 완료(Dec 12) | 순서효과 견고(E0/L1/E1 고원·5/5)·**완결 union 불변(ON-only=0)=표면확장 자가반증**·20런 0FP |

**그림/표**: F1 아키텍처(판정·오케스트레이션 2층) · F2 증거카드 예시(SQLi boolean 또는 XSS executed) · **F3 recall@budget 곡선(flat vs E0/E1, `ef_recall_curves.svg`/`efj_recall_curves.svg` 재사용)** · T1 메인 2×2 · T2 ablation · T3 변동성/교차모델 · **T4 오케스트레이션 순서효과(5시드 AUC·mean±std)** · (T5 프롬프트수정 전후 recall).

---

## 4. 집필 일정 (2026-12-14 → 12-28, 약 2주)

| 구간 | 작업 |
|---|---|
| ~12/16 | KIISE 템플릿 확보 · 본 계획 확정 · **Method(§3)·Related(§2) 한국어 초안**(수치 비의존) |
| ~12/19 | 서론·구현 초안 · 그림 F1/F2 · 확인런 결과 집계 → **Evaluation 표 골조** |
| ~12/23 | Evaluation 본문·논의/한계 · 전체 통합·수치 확정(recall@0FP) |
| ~12/26 | 교정·분량(8–10쪽) 맞춤·참고문헌·용어 일관 |
| 12/27 | 최종 점검·PDF |
| **12/28** | **온라인 접수 제출** |

---

## 5. 용어(한국어 집필 일관성)
- recall@0FP = **"무오탐(0 FP) 조건 재현율"** (첫 등장 시 영문 병기)
- evidence card = **증거 카드**, scaffold = **스캐폴딩**, oracle = **(결정론) 오라클**, self-consistency N=3 = **자기일관성 N=3 투표**, precision collapse = **정밀도 붕괴**

## 6. 열린 항목 (사용자/멘토 결정)
- **저자 구성**: 서정하 단독 vs 멘토 공저 — 멘토와 확정(비블라인드라 저자명 표기 가능).
- **코드 공개**: 비블라인드이므로 실명 GitHub 링크 가능. 단 멘토 repo(toparang) 노출은 멘토 동의 필요; origin(tjwjdgk12345)은 본인 판단.
- **외부 baseline(sqlmap/ZAP)**: 시간 되면 T 추가(SHOULD). 없어도 본문 성립.
- **KIISE 템플릿**: Word vs LaTeX(XeLaTeX) 선택 → 다운로드 승인 필요.
