# LAST-X 2027 제출 계획 (종합) — 작성 2026-12-07

> 목표 워크숍: **LAST-X 2027** (LLM Assisted Security and Trust Exploration) @ NDSS 2027.
> **마감 2026-12-15** · 통지 1/20(사이트엔 1/15 표기, 확인) · 카메라레디 1/30 · 워크숍 **서울 3/26(금)**.
> 형식: **10p·더블컬럼 IEEE·더블블라인드(익명)** · HotCRP · 동시투고 금지.
> 제약: 채택 시 **서울 현장 발표(오럴 추정) 예상**(원격 미광고) · 스코프 핏 "유력하나 미명시"(필요시 조직위 메일).

---

## 0. 핵심 프레이밍 결정 (먼저 확정할 것)

**결정 ①(중요) — 헤드라인은 `--no-orchestrated`로 간다.**
- 현재 기본(`--orchestrated`)은 LLM이 디스패치 순서를 정함 → (a) **런간 변동성↑**(dispatch 비결정), (b) **평탄앱 새발견 0**(우리 메모리), (c) 미처리 plan = "커버리지 손실"(비결정).
- `--no-orchestrated`는 **전 입력점을 결정론 순회**(sqli 완결성+xss 전수+idor 전수) + 판정은 동일 **llm_scaffold(증거카드+N=3)**. → **"0 FP + 안정 리콜"** 주장에 가장 깨끗하고 변동성 원천 1개 제거.
- **오케스트레이터는 논문에서 "추가 구축한 선택 층; 완전열거 앱에선 커버리지 동률·새발견 0 → 동적표면 앱 이득은 future work"**로 1문단 정직 처리. (과장 금지 = 리뷰어 신뢰↑)
- ⇒ 승인 필요: 헤드라인을 no-orchestrated로 잡아도 될지. (기존 "오케스트레이티드 승격"과 상충하지만, 논문엔 이게 방어적으로 옳음.)

**결정 ② — 핵심 기여는 "증거카드 스캐폴드 + N=3 투표"**(오케스트레이터 아님). 제목/기여문도 여기 정렬.

**결정 ③ — 지표는 `recall@0FP`**(0 FP 유지 하의 리콜). 0 FP 단독 금지, 반드시 **분모(benign 입력점 N) 동반**.

---

## 1. 논문 구조 (10p 섹션 지도)

1. **Intro** — 문제(로컬 LLM로 웹취약점 탐지, 7B는 정량·확률 판단 약함)·기여 3개: (i) 증거카드 스캐폴드(코드가 정량특징 계산→LLM 투표), (ii) recall@0FP가 **모델-독립**(qwen≈Haiku), (iii) 소형 LLM 판정 **두 실패모드** 격리(적대검증=리콜붕괴 / 투표만=정밀붕괴).
2. **Background & Related** — docs/paper/related-work.md 그대로(§1 포지셔닝·§2 지도). 핵심 대비: Gladkikh(투표=FN↓,FP 무관)·14B SAST 파이프라인(결정론선행+불확실투표, 그러나 증거카드·오라클·FP 없음)·García-Carrasco(raw 로컬은 27B 필요=스캐폴드가 크기 대체).
3. **Method** — (a) 파이프라인(정찰 10입력종류 → 전문가 → 판정 → 오라클 확정), (b) **증거카드 정식 정의**(아래 표), (c) **결정론 오라클**(아래 표), (d) **scaffold 판정**(증거카드+N=3 자기일관성+수치 가드).
4. **Evaluation** — 앱·GT(root 단위)·지표(recall@0FP)·메인표(2×2)·**ablation 표**·**변동성(mean±std)**·**외부 베이스라인**.
5. **Discussion / Limitations / Threats** — 아래 §3.
6. **Conclusion + future work**(오케스트레이터·novel IDOR·recon 확장).

---

## 2. Method 자료 — 검토로 확정된 정식 정의 (바로 집필 가능)

### 2.1 증거카드 (`_evidence_card` multiagent.py:880-939) — "코드가 계산, LLM은 판단"
| 클래스 | 코드가 계산하는 정량특징 | 결정론 가드(override) |
|---|---|---|
| **SQLi** | ① db_error **신규성**(baseline엔 없던 오류 등장) ② boolean 응답길이차 `|len(1=1)−len(1=2)|` ③ baseline 길이 **안정성** ④ time-delay **마진**(SLEEP vs 대조) | `_atom_check`: db_error novel·time≥1500/1800ms·boolean>50(안정게이트 후)·context-break 대칭 |
| **XSS** | executed=true 를 낸 prefix 목록(window 마커 HIT) | 실행 오라클(마커)만 확정 |
| **IDOR** | 4계정(공격자/피해자/anon/owner) status+length · [cross]Δlen · [public]anon공개 가드 · [own-differs] 본문동일 가드 | `_atom_check` idor: 교차200+유사≥0.9+anon비공개+own상이 전부 충족 |

### 2.2 결정론 오라클 (확정 권한)
executed 마커(xss_oracle.py:55-92) · quote/context-break 대칭복원(×2) · db_error 신규성(특수문자+clean baseline 가드) · boolean 지터-가드(×2) · time-delay SLEEP(5)×2 vs SLEEP(0)(≥3000ms) · **UNION 센티넬 a×b 곱**(exploit.py:197-261) · IDOR 교차접근(200+유사0.9+anon/own 가드) · 수직/HPP/body(리드백)/unauth-write(persist+원복).

### 2.3 판정 = llm_scaffold (기본)
`_judge_verdict`(multiagent.py:1087-1206): 증거카드 → `_llm_vote` N=3 과반(`_SELF_CONSISTENCY_N=3`), 수치 가드가 vote를 override(실패시 기각). IDOR은 atom 고정. 온도=Ollama 기본(=N=3 다양성 원천, client.py:820 주석).

---

## 3. 구조 약점 → "고칠 것 vs 정직하게 범위" (검토 근거 포함)

| # | 약점 (file:line 근거) | 심각도 | 결정 |
|---|---|---|---|
| W1 | **리콜 ⊆ recon 표면**: 탐지는 recon이 올린 입력점만(multiagent.py:2254-2275, 2322). 미발견=하류 못잡음 | 최상 | **정직 범위**: "recall@도달가능표면"으로. 쫓지 않음 |
| W2 | **IDOR 좁음**: 정책/관계 의존 IDOR은 어느 모드로도 미확정(multiagent.py:1282-1283); 수직·다단계·내용기반 제한 | 상 | **정직 한계 기술** |
| W3 | **오케스트레이터 변동성+미입증**: no-drain 커버리지손실(orchestrated.py:556-570), 평탄앱 새발견 0 | 중 | **헤드라인 no-orchestrated(결정①)**; 오케스트레이터는 선택/future |
| W4 | **증거카드 신호별 수작업**(multiagent.py:880-939) | 중 | **원리 정식화 + 3클래스 커버·확장비용 명시**(일반성 위협 선제) |
| W5 | **ablation CLI 없음 · N=3 하드코딩**(multiagent.py:637; `--judge` 없음) | 상(쉬움) | **고침(E2)**: `--judge`·`--self-consistency-n` 노브 배선 — ablation·재현성 필수 |
| W6 | **FP 하드코딩 0 · 분모 미기록**(run_export.py:181; clean negative 미기록) | 상(쉬움) | **고침(E1)**: 판정 입력점수·clean negative 계측 → "N개 중 0 FP" |
| W7 | **온도/시드 미설정**(client.py:97-107, seed 없음) | 상 | **고침(소)**: OllamaClient에 temperature/seed 선택 노출 → 재현성 + 변동성 스터디(E3). 기본온도는 다양성 주장 위해 유지 |
| W8 | **오라클 사각**: 반사없는 블라인드·저장형 write→view·env-disabled 챌린지(R4/5/6) | 중 | **도달가능 범위표로 정직 기술** |
| W9 | **GT=트레이닝앱 + 암기 교란**(Haiku Juice 0FP=암기) | 상 | **held-out 앱 1개(E6) + 위협타당성**; 암기-반증을 자산으로(로컬 7b는 암기 적음) |

**보완 요약:** 지금 고침=**E1(FP분모)·E2(ablation노브)·E7(온도/시드)** — 전부 작고 효과 큼, 내가 코드 작성. 정직범위=W1·W2·W8·W3. 선택=E4(baseline)·E6(held-out).

---

## 4. 실험 계획 (설정·효과·컴퓨트)

| ID | 실험 | 우선 | 내용 / 설정 | 컴퓨트 |
|---|---|---|---|---|
| **E1** | FP 분모 계측 | MUST | run_export에 `judged_endpoints`·`clean_negatives` 추가 → "0 FP / N benign" | 코드+재런 |
| **E2** | ablation 노브+표 | MUST | `--judge{atom,llm,llm_scaffold,llm_verify}`+`--self-consistency-n{1,3,5}` 배선 후 표: 오라클만 / raw투표(카드X) / 카드+N3 / 적대검증 / N=1·3·5 | Haiku 위주 다수런 |
| **E3** | 변동성 | MUST | 헤드라인 설정 **Haiku×{Juice,bWAPP} 각 ≥5런** → recall mean±std, 0 FP 전런 확인. qwen은 1~2런으로 일치 확인(런당 수시간) | Haiku 빠름/qwen 느림 |
| **E4** | 외부 베이스라인 | SHOULD | **sqlmap**(SQLi, 빠름) ≥1앱 + 가능시 **ZAP** active scan ≥1앱 → FP·root 커버 대비표 | 셋업+런 |
| **E5** | 메인 2×2 재집계 | 데이터有 | pure vs (no-orch) × Haiku/qwen × Juice/bWAPP(+DVWA/Mutillidae) → recall@0FP+분모 | 재집계(일부 재런) |
| **E6** | held-out 앱 | NICE | 개발 미사용 앱 1개 1런(과적합 반증) | 1런 |

**컴퓨트 주의:** qwen 런당 수시간 → 변동성은 Haiku로, qwen은 "1런에서 Haiku와 일치"로 대역. 전부 **no-orchestrated**로(변동성·시간↓).

---

## 5. 집필·그림·재현·일정

**그림/표:** (F1)아키텍처 다이어그램 (F2)증거카드 예시 1개(SQLi boolean 또는 XSS executed) (T1)메인 recall@0FP 표 (T2)ablation 표 (T3)변동성 mean±std (T4)베이스라인 대비.

**재현 부록:** 모델(qwen2.5:7b·claude-haiku-5-5)·앱+버전(Juice/bWAPP/DVWA/Mutillidae)·플래그·프롬프트·하드웨어(VRAM 4GB 천장)·시드.

**⚠️ 더블블라인드:** mentor(github.com/toparang)·origin(tjwjdgk12345) **repo 링크 금지**(신원노출). **익명 아티팩트**(anonymous.4open.science 등)로 코드 공개. 저자·소속·감사문 제거.

**일정(8일, 병렬 — 나=집필/계측코드, 당신=실험런):**
| 일 | 나 | 당신 |
|---|---|---|
| D1(오늘) | E1·E2·E7 계측코드 작성 + Method/Related 초안 | 계측 반영본으로 E3 Haiku 변동성 런 시작 |
| D2-3 | Intro·Method 완성 + 그림 F1/F2 | E3 계속 + E2 ablation 런 + E4 sqlmap |
| D4-5 | Evaluation(표 골조)·Limitations 초안 | E5 재집계·E6 held-out·qwen 확인런 |
| D6 | 전체 통합·수치 삽입·recall@0FP 확정 | 부족분 재런 |
| D7 | 교정·분량(10p)·더블블라인드 점검·익명 아티팩트 | 리뷰 |
| D8(12/15) | 제출(HotCRP) | — |

---

## 6. 열린 리스크
- **스코프 핏**: LAST-X가 "LLM으로 웹앱 테스트"를 받는지 미명시 → 조직위 메일 1통 권장(병렬).
- **참석**: 채택 시 서울 3/26 현장 발표 예상(원격 미광고). 제출=참석 각오.
- **8일+10p**: 빡빡 → E4(baseline)·E6(held-out)는 "시간되면"; MUST(E1·E2·E3)·집필 우선.
- **헤드라인 no-orchestrated 결정**: 당신 승인 필요(§0 결정①).
