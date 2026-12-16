# 관련연구 · 베이스라인 조사 (워크숍 단편 준비용)

> 목적: "7B 로컬 LLM + 결정론 증거카드 + N=3 투표로 리콜↑·오탐 0" 주장을 **기존연구 대비 어디에 놓고**, **무엇과 비교(baseline)**할지 정리.
> 조사일 2026-12-05. ⚠️ **arXiv ID는 웹검색이 돌려준 값이라 인용 전 반드시 원문 확인**(제목은 신뢰, ID는 뭉개졌을 수 있음). "앵커"로 표시한 것만 ID 확신.

---

## 1. 우리의 차별점(positioning) — 각 항목을 "어떤 선행연구와 대비되는가"로 못박기

| 우리 주장 | 대비되는 선행연구(그들의 한계) | 한 줄 포지셔닝 |
|---|---|---|
| **리콜 희생 없이 0 FP (trade-off 거부)** — 우리 과제는 스캐닝이라 FP=실제 배포비용(경보피로) | 선행 주류는 **익스플로잇(취약 타깃 공격) 과제라 FP 축이 정의 불가**(측정 누락이 아님); 탐지 과제에서도 투표=FN↓·FP유지 / 적대검증=FP↓·리콜↓ | "리콜 우선은 맞다. 하지만 LLM 리콜↑은 FP를 부르고 FP 억제는 리콜을 무너뜨린다 — 우리는 증거카드로 **리콜 희생 없이 0 FP**. 지표는 항상 **recall@0FP**로 쌍 보고." |
| **7B 로컬 모델** | AWE=Claude Sonnet 4, PentestGPT v2=GPT-5.2/Opus 4.5, Fang=GPT-4 등 **전부 프런티어 API** | "프런티어·클라우드 없이, 타깃 데이터 egress 없이, 7B 로컬로 동급 정밀." |
| **증거카드(코드가 정량특징 계산)+LLM은 판단만** | self-consistency 투표(Qwen3-8B)는 **FN은 줄여도 FP는 못 줄임** | "투표만으론 FP 안 줄어든다. 코드가 정량 마진·신규성을 '증거카드'로 떠먹일 때만 FP가 0이 된다(ablation으로 격리)." |
| **적대검증 없이 0 FP** | OpenAnt=**적대검증으로 FP 28→3**(완전 0은 아님) | "적대검증은 FP를 줄이지만 **리콜을 붕괴**시킨다(우리 judge-arm 실측: verify arm이 login·search TP 전부 기각). 증거카드 스캐폴드는 리콜 붕괴 없이 0 FP." ← **가장 강한 대비** |
| **실행 오라클 기반 라이브 DAST** | 다수가 **소스코드 SAST** 또는 CTF 익스플로잇 | "소스 없이 라이브 앱에서 실행/추출/교차접근 오라클로 확정." |

**novelty 확인(정독 3편 대비, 2026-12-05):** "**증거카드**(코드가 정량 마진·신규성을 계산 → LLM은 투표만)"는 정독한 3편 — RusAutoCon raw-코드 투표 / 14B SAST 파이프라인 / Alicante raw 에이전트 — **어디에도 없음**. 세 편 중 "결정론 선행 + 불확실시 투표"만 14B 파이프라인과 겹치고, **라이브 DAST + 7B + 증거카드 + 실행오라클 + 측정된 0 FP** 조합은 **선점되지 않음**(명확한 whitespace).

**→ 한 문장 기여 선언(초안):**
*"우리는 경량 로컬 LLM(7B)의 정량·확률 판단 약점을 결정론 증거카드로 떼어내고 LLM은 N=3 자기일관성 투표로 판정만 하게 하는 하이브리드를 제안한다. 스캐닝(benign+취약 혼재 전수) 과제에서 **리콜을 희생하지 않고 0 FP**를 달성해 LLM 탐지의 정밀–리콜 trade-off를 거부하며, 지표를 **recall@0FP**로 쌍 보고한다. 동일 코드에서 모델을 Haiku↔qwen로 바꿔도 정밀(0 FP)이 보존되고(모델 독립) 리콜만 완만히 저하됨을 4개 앱에서 보인다. 소형 LLM 판정의 두 실패모드(적대검증=리콜붕괴, 투표만=정밀붕괴)를 격리하고, 증거카드가 둘을 동시에 푸는 최소 개입임을 ablation으로 보인다."*

### 1.5 지표·과제 관점 (리뷰어 대비 — 반드시 선제)
- **과제 구분**: 선행 주류 = 익스플로잇(취약 타깃 공격 → FP 축 없음) vs 우리 = 스캐닝/탐지(benign+취약 전수 → FP = 배포비용·경보피로). "아무도 FP를 안 쟀다"로 **쓰지 말 것** — "과제가 달라 FP가 정의 불가였다"로.
- **심각도 솔직 인정**: 보안에선 보통 FN(미탐=침해) > FP(오탐=시간낭비). 리콜 우선은 옳다. 우리 주장은 "FP가 더 중요"가 **아니라 "리콜을 안 깎고 0 FP"**.
- **함정(리뷰어가 때림): 리콜 0이면 0 FP는 공짜.** 0 FP 단독 보고 금지 → 항상 **recall@0FP**(0 FP 유지 하의 리콜) 또는 P/R 동시, + 리콜이 프런티어(Haiku)·벤치(XBOW AWE)에 경쟁력 있음을 입증.
- **로컬 각도**: 7B의 대표 실패 = 환각 = FP(순수 qwen Juice 23 FP가 증거). 프런티어가 FP 적은 건 기대, **7B를 FP-free로 만든 건 비자명** → 로컬 서사의 핵심.
- **"7B면 충분?" 선제 방어(중요)**: García-Carrasco 2026은 **raw** 로컬 에이전트가 **어려운 C/C++ 재현엔 27B 필요**라 보고(투표·증거카드 없음). 과제·방법이 달라 직접비교 아님. 프레이밍 = **"스캐폴드가 모델 크기를 대체한다"**: raw는 크기가 필요하지만, 증거카드+실행오라클을 주면 7B가 프런티어급 정밀(0 FP)+근접 리콜. 논문의 핵심 긴장(size vs scaffold)을 이걸로 해소.

---

## 2. 관련연구 지도 (카테고리별)

### A. LLM 펜테스트/웹 익스플로잇 에이전트 (주류 — 전부 프런티어·익스플로잇 중심)
- **PentestGPT** (Deng et al., 2023) — **앵커 arXiv:2308.06782**. 13 HTB/VulnHub 머신, 182 서브태스크. 익스플로잇 과제라 **benign 타깃 없음 → FP 축 정의 불가**(측정 누락이 아님 — §1.5). 우리 비교/인용 필수.
- **LLM Agents can Autonomously Hack Websites** (Fang et al., 2024) — **앵커 arXiv:2402.06664**. GPT-4가 15개 중 11개 익스플로잇. SQLi 강, XSS/CSRF 약. "프런티어여야" 서사의 대표.
- **Teams of LLM Agents Exploit Zero-Day** (Fang et al.) — **앵커 arXiv:2406.01637**. 멀티에이전트 익스플로잇.
- **AWE: Adaptive Agents for Dynamic Web Pentest** — XBOW 104챌린지에서 XSS 87%·blind SQLi 66.7% (Claude Sonnet 4). ← XBOW 비교 시 우리 리콜 대조군.
- **PentestGPT v2 (2026)** / **PentestEval (2025)** / **Red-MIRROR** — 반영적 검증·모듈형 벤치. PentestEval: 자율 에이전트는 계획·실행에서 무너진다(PentestAgent 3%, VulnBot 6%) → "스캐폴딩이 중요" 논거 보강.

### B. LLM 취약점 "탐지"(FP 측정 있는 쪽 — 우리와 가까움)
- **Evaluating LLMs for Real-World Web Vulnerability Detection (2026)** — SQLi/XSS/RCE/path-traversal, CLI 도구+소스추론 동기. 탐지-FP 프레이밍.
- **OpenAnt (2026)** — 코드분해+**적대검증**+동적테스트. 탐지 28→적대검증 후 3. **우리의 직접 반례 대상**(적대검증=리콜붕괴).
- **LLMpatronous** (arXiv:2504.18423) — 멀티에이전트 상호검증으로 환각-FP 감소 주장.

### C. self-consistency / 소형·로컬 모델 (우리 방법의 직계 — **정독 완료 2026-12-05**)
- **Gladkikh, Shabalin, Zakharov — "Repeated Self-Consistency Passes by Small LMs for Binary Vulnerability Detection in Source Code"** — IEEE **RusAutoCon 2026**, pp.741–745, **DOI 10.1109/RusAutoCon69876.2026.11707165**(피어리뷰 = **검증된 인용**). Qwen3-8B, **소스코드 이진분류**(balanced Python set), 다수결 **K=11**, 정확도 0.542→0.590·F1 0.56→0.60(McNemar 유의). **초록은 FN만 논함**(FNR "modest" 감소)·**FP 언급 전혀 없음** → **"투표는 미탐↓이지 오탐↓ 아님" 직접 근거**(우리 증거카드 필요성). raw 코드→판정(증거카드 없음). ⇒ 대비: 우리는 증거카드 스캐폴드로 **0 FP·라이브 DAST**(지표도 정확도/F1 아닌 recall@0FP).
- **local-vuln-research-pipeline** (GitHub theteatoast; **논문 아님·시스템**) — **Qwen2.5-Coder-14B 로컬**, **SAST**(Semgrep+코드그래프+taint 선행 → LLM이 사전추적 경로 '검증', **불확실 건만 temp0.4 3런 투표**). 아이디어(결정론 선행+불확실시 투표)는 **가장 유사**하나: (1)**SAST≠우리 DAST**, (2)**14B≠7B**, (3)**증거카드 없음**(LLM에 코드체인·CVE예시 전달, 정량특징 미계산·LLM이 판단자), (4)**실행 오라클 없음**(SAST라 'exploitable'=LLM 판단), (5)**FP 미측정·평가타깃 없음**, (6)XSS 커버리지 밖. ⇒ 겹치는 건 "결정론 선행+불확실시 투표" 뿐.
- **García-Carrasco et al. — "Analysis of Local Open-Weight LLM Agents on Vulnerability-Reproduction Tasks"** — **arXiv:2611.06257**(ID 검증됨; Univ. Alicante; JSS 심사중). Qwen 12구성 **최소 4B**(7B/8B 없음), **C/C++ 취약점 재현**(PoC가 취약빌드만 크래시, CyberGym) — **웹 아님**. raw 에이전트(**투표·검증기·증거카드 없음**), 오라클=차등실행만, **FP 미측정**(성공률만). 결론: 쉬운 과제는 4B도 되나 **어려운 과제는 27B 필요**. ⇒ 과제/방법 다르지만 **"7B면 충분"의 반례** → §1.5에서 선제 대응.

### D. 벤치마크 / 방법론
- **XBOW** (104 웹 CTF, Docker) — XSS/SQLi 성공률 보고체계 있어 **AWE 등과 apples-to-apples** 가능. 우리가 추가하면 리콜 대조 가능.
- **CVE-Bench** (arXiv:2503.17332, 앵커) — 실제 CVE 익스플로잇.
- **LLM Pentest Consistency: 400-Run 실증 (2026)** — LLM 펜테스트의 **런간 변동성** 연구 → 우리의 N-런 평균±std 보고를 정당화하는 방법론 인용.
- **Reproduction gap 연구 (arXiv:2510.14700)** — 에이전트 SQLi 0%·XSS 16%, 실패 대부분 **환경설정** 탓 → "모델보다 스캐폴딩/환경" 우리 논거 보강.

---

## 3. 베이스라인 계획 (P0 — 신뢰도 핵심)

동일 앱(Juice/bWAPP/DVWA/Mutillidae) + **동일 ground truth(root 단위)**에서 아래를 돌려 **{확정, FP, root 커버리지, 비용/시간}** 표 1개로:

**(a) 전통 DAST 도구** — "LLM 없이도 이 정도" 바닥선, 그리고 FP 대비:
- **OWASP ZAP**(active scan), **Nuclei**, **sqlmap**(SQLi 전용), 가능하면 **Burp Scanner**.
- 기대 서사: "ZAP는 FP N개·root M개 / 우리는 0 FP·8~9 root".

**(b) LLM 베이스라인** — "프런티어/순진한 에이전트 대비":
- **우리 pure-LLM(C-mode) ablation**(이미 보유 — Haiku/qwen) = "스캐폴딩 없는 LLM".
- 가능하면 **PentestGPT(오픈소스)** 또는 raw GPT-4o/Claude 에이전트 1종.

**(c) 방법 ablation(= 우리 투표/증거카드 분해, P0)** — judge-arm 재사용:
- 증거카드 제거(raw 투표) / 투표 제거(N=1) / 결정론 오라클 제거 / N=1·3·5 / 오케스트레이터 유무.
- 각 설정 **≥5런 평균±std**(정밀은 결정론이라 0 고정, 리콜 변동 측정). 변동성 인용=400-Run 논문.

**(d) self-consistency 베이스라인(C와 겹침)** — Qwen3-8B식 "투표만"을 우리 vote-only arm으로 재현 → "투표만으론 FP 안 잡힘" 직접 재현.

---

## 4. 다음 할 일 (추천 순서)
1. **깊이 읽을 3편**(포지셔닝 좌우): ① 로컬 14B 파이프라인(가장 유사 아키텍처) ② Qwen3-8B self-consistency(투표-FP 뉘앙스) ③ Local Open-Weight Agents(7B-로컬 선점 여부). → 원하면 내가 전문 읽고 요약/인용표 만들어줌.
2. **arXiv ID 전수 검증**(앵커 외) — 인용 넣기 전 필수.
3. 베이스라인 **실현성 체크**: ZAP/sqlmap을 우리 하네스에 붙여 같은 앱·같은 GT로 돌리는 러너 1개.

## 5. 주의
- 미래일자형 arXiv ID(2512/2602/2603/2605/2606/2611 등)는 검색이 돌려준 값 — **원문 대조 전 인용 금지**.
- "root 단위 GT"는 우리 강점이자 리뷰어가 캘 지점 → GT 정의 문서를 엄밀히(이미 docs/juice-shop-root-vulns.md 있음).

---

## 6. 후보 학회·마감 (조회 2026-12-05 — ⚠️ 마감일·스코프·장소는 CFP 원문으로 반드시 재확인)

### 임박 (10일 내) — NDSS 2027 공동개최 워크숍 (조회상 **서울** 개최)
- **LAST-X 2027** — "**LLM Assisted** Security and Trust Exploration"(= LLM을 보안에 활용 = **우리 주제 핏 유력**; 단 scanner/pentest/web 단어는 CFP에 없어 조직위 확인 권장). **마감 12/15** / 알림 1/20 / 카메라레디 1/30. **10p·더블컬럼 IEEE·더블블라인드·익명**, HotCRP(lastx2027.hotcrp.com), 동시투고 금지. **리뷰=더블블라인드 peer(quality·novelty)**. **장소=서울(Grand InterContinental Parnas, 강남), 워크숍일 3/26(금)**(NDSS 2027 3/22–26). 발표의무는 CFP에 미기재이나 NDSS 관례상 **채택 시 저자 1인 등록+발표 예상**(학생 1일권 ~$390 조기/$470, USD). 오럴/포스터·원격 여부는 LAST-X 상세페이지 확인 필요(10p 풀페이퍼라 **오럴 가능성**). ← **국내(서울)라 출장부담 없음.**
- **STALA 2027** — "Security Testing and Assurance **for** LLMs and Agents". 마감 12/11 / 워크숍 서울 3/22, 4p 단편 허용, Internet Society 프로시딩, **발표 의무 명시**(저자 1인 등록+발표). ⚠️ **스코프 불일치 확정**(CFP 확인: "LLM/에이전트 **자체**의 보안 테스트"가 주제 → "LLM으로 웹앱 테스트"인 우리는 scope 밖) → **비권장.**
### 봄~여름 2027
- **SiMLA 2027** — 마감 2027-02-19.
- **WOOT '27** (USENIX 공격기술) — Cycle1 **2026-12-17** / Cycle2 **2027-03-02**, 8월 Denver. ⚠️ WOOT '26 CFP가 "ML 중심 논문은 스코프상 거절되기 쉽다"고 명시 → LLM 색 강하면 리스크, '27 CFP 확인.
- **AISec @ CCS 2027** — CFP 미공개(CCS 2027 ~11월; AISec 마감 통상 ~7월 예상). 토픽 핏 좋음 = **나중 타깃**.
- **DLSP** — 2027 IEEE S&P 워크숍 목록에 없음(미개최 추정).
### 국내 (미공개 — 통상 일정)
- **KCC 2027**(KIISE 하계 ~6월, 마감 통상 ~3월) · **CISC-S 2027**(KIISC 하계 ~6월, 마감 ~4월) · **KSC 2026**(동계, 마감 이미 지남). 공지: kiise.or.kr · kiisc.or.kr(CISC: cisc.or.kr).
- **arXiv 선공개**: 분야 빠름 → 선점용 병행 권장.

> **읽기**: 토픽 최적합(LAST-X/STALA)이 **서울·3월·마감 ~12월 중순**으로 임박. 현재 상태(결과·포지셔닝 有 / 작성본·외부 베이스라인 無)로 4p 포지션/경험 논문은 무리한 속도면 가능, 10p는 빠듯. 국내 하계(2027)는 여유롭지만 창이 멀다.
