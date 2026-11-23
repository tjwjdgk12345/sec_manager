# 실험 결과 (Experiment Results)

> 웹 취약점 탐지 AI 에이전트 — 순수 LLM vs 하이브리드 구조 비교, 모델 사다리(qwen/Haiku/Opus), 토큰·비용.
> 스코프 = XSS·SQLi·IDOR. 타겟 = OWASP Juice Shop(SPA, 경로라우팅) · bWAPP(MPA, 쿼리라우팅).
> 최종 갱신: 2026-11-22

핵심 명제: **LLM은 적응·탐색(리콜), 코드는 검증·측정(정밀)**. 아래 실험은 이 분업이 (1) 모델 강도에
따라 어떻게 달라지고 (2) 리콜을 얼마나 끌어올리는지를 두 앱·세 모델·두 구조로 정량화한다.

---

## 1. 용어 — 두 "구조"

- **순수(Pure, C-mode)**: 코드 도움 5층(정찰·페이로드 배터리·관측 오라클·증거카드·판정 가드)을 전면 제거.
  LLM에 `http_request`(원시 응답)과 `report_vulnerability`(자가선언)만 제공. `src/agents/pure_llm.py`.
- **하이브리드(Hybrid)**: 정식 파이프라인. 기본(llm_probe=True)에서 **SQLi/XSS 확정은 scaffold(코드
  증거카드·수치가드 + LLM N=3 투표)**가, IDOR는 atom(결정론 교차접근)이 한다. 코드=정량 산수, LLM=판단.
  `examples/full_scan.py` (멀티에이전트 + scaffold 판정).

공정성 상수(순수·하이브리드 공통): 공격자·피해자·admin **3계정을 동일 제공**(토큰만, 비번 비노출).

---

## 2. 3모델 × 2구조 그리드

### 2-A. 하이브리드 — full bWAPP (동일 코드, 모델만 교체)

| 모델 | 발견 | FP | 소요 | 토큰 | 콜 | 비용 |
|---|---|---|---|---|---|---|
| qwen 7b | 17 | 0 | 6.4h | 2.0M | 1,842 | 무료(로컬) |
| Haiku 5.5 | 18 | 0 | 51분 | 2,920,708 | 1,332 | ~$0.41 |
| **Opus 4.8** | **18** | **0** | 2h11m | 3,688,007 | 1,343 | ~$26.5 |

- **Opus 18 ≡ Haiku 18 (바이트 단위 완전 동일, 대칭차 0)**.
- **qwen 17 ⊂ Haiku 18 = Opus 18** — qwen이 놓친 유일 1건 = `xss_json.php?title`(JSON 컨텍스트 XSS).
- 모델 강화 효과 = **±1건**. 50× 비싼 Opus가 하이브리드에선 Haiku 대비 **+0건**.

### 2-B. 순수(C-mode) — full-surface, Juice Shop 179 타깃

| 모델 | 실제 루트 | FP | 소요 | 토큰 | 콜 | 비용 |
|---|---|---|---|---|---|---|
| qwen 7b | 3 | **23** | — | — | — | 무료(로컬) |
| Haiku 5.5 | 5 | 0 | 23분 | 2,864,331 | 599 | ~$0.38 |
| **Opus 4.8** | 4 | 0 | 61분 | 3,219,418 | 685 | ~$21.3 |

- qwen FP 23건 = 자가모순·날조·오독·중복 증거. **순수에서 약한 모델은 FP 공장**.
- Haiku·Opus는 0 FP 유지. 그러나 **~4~5루트 천장** — 남은 미탐은 구조적(표면 완전성·헤더주입 도달·
  저장형/DOM 오라클)이라 Opus ≈ Haiku, 모델 강화로 안 풀림.

### 두 구조가 말하는 것

1. **하이브리드는 모델을 평탄화한다.** 발견 집합을 결정하는 건 코드 스캐폴딩이지 모델이 아니다.
   낮은 임계만 넘으면 모델은 거의 교체 가능(`qwen 17 ⊂ Haiku 18 = Opus 18`, 모두 0 FP).
2. **순수는 모델을 가른다.** 오라클·표면 도움을 빼면 모델 강도가 정밀·리콜 모두를 떠받친다
   (qwen 23 FP 붕괴 vs Haiku/Opus 0 FP).
3. **종합 = 하이브리드 설계의 정당화.** 코드 스캐폴딩이 균등화 장치(equalizer)로, 싸고 로컬·프라이빗한
   7b를 API 비용 0·데이터 유출 0으로 **프런티어와 1건 차 0 FP**까지 끌어올린다.

---

## 3. Juice Shop — 순수 vs 하이브리드 (리콜 대조)

| 구조 | 모델 | 발견 | FP | 소요 | 비용 |
|---|---|---|---|---|---|
| 순수 | Opus | 4 (R1·R2·R7·checkout) | 0 | 61분 | ~$21.3 |
| 순수 | Haiku | 5 | 0 | 23분 | ~$0.38 |
| 하이브리드 | qwen 7b | 7 (R8 제외 7루트) | 0 | 1.7h | 무료(로컬) |
| **하이브리드** | **Haiku** | **8 = 확정 8루트 전부** | **0** | 35분 | **~$0.10** |

**하이브리드도 모델을 평탄화**(bWAPP와 동일 패턴): **qwen 7 ⊂ Haiku 8**, qwen이 놓친 유일 1건 =
**R8 HPP** `POST /api/BasketItems`(가장 발견 어려운 쓰기면 — 인증 능동크롤 + 죽은 ProductId 복구 필요).
나머지 7루트(R1·R2·R3·R7·R9·R11·R12) 동일, 둘 다 0 FP. → 하이브리드에서 로컬 7b가 Haiku와 **1건 차·0 FP**.

### 하이브리드 Haiku 8건 = 확정 8루트 정확히 일치 (전부 verified·0 FP)

| # | 루트 | 유형 | 결정론 신호 | 위치 |
|---|---|---|---|---|
| 1 | **R1** | SQLi | quote-break | `POST /rest/user/login` [email] (인증 우회) |
| 2 | **R2** | SQLi | db_error | `GET /rest/products/search` [q] |
| 3 | **R3** | XSS | executed | `#/search?q=` (DOM XSS) |
| 4 | **R7** | IDOR | horizontal-idor | `GET /rest/basket/{id}` |
| 5 | **R8** | IDOR | param-pollution-idor | `POST /api/BasketItems` [BasketId] (HPP) |
| 6 | **R9** | IDOR | body-idor-verified | `PATCH /rest/products/reviews` [id] |
| 7 | **R11** | IDOR | vertical-idor | `GET /rest/user/authentication-details` |
| 8 | **R12** | IDOR | unauth-write | `PUT /api/Products/{id}` [name] |

### 하이브리드가 순수 대비 추가로 잡은 4종 (순수 LLM이 자가검증 불가)

- **R3 DOM XSS** — 헤드리스 `executed` 오라클 필요(정화된 반영과 구분).
- **R8 HPP** `BasketItems` — 파라미터 오염 탐지기 + 인증 쓰기면 자동발견.
- **R12 비인증 쓰기** `PUT /api/Products` — 인증 쓰기 엔드포인트 발견 + 센티넬 쓰기→리드백→원복 오라클.
- **R11 수직 IDOR** `authentication-details` — 관리자 교차검증 오라클.

→ **코드 스캐폴딩의 가치 = 정밀이 아니라 리콜/커버리지.** 가장 싼 Haiku로도 순수 Opus의 **2배**를
0 FP로 잡는다. (단 하이브리드는 checkout-IDOR 미포착 = 완전 상위집합은 아님; 리콜 8>4로 압도.)

근본취약점 맵(R1~R12) 상세: `docs/juice-shop-root-vulns.md`.

---

## 4. 토큰·비용 통합 표

가격 기준(per MTok, 캐싱 미사용): **Opus 4.8** = 입력 $5 / 출력 $25 · **Haiku 5.5** = 입력 $0.10 /
출력 $0.50 · **qwen 2.5:7b** = 로컬(무료). Opus는 토큰당 정확히 **50× Haiku**.

| 런 | 모델 | 구조 | 타깃 | 발견 | FP | 입력 | 출력 | 합계 | 콜 | 비용 |
|---|---|---|---|---|---|---|---|---|---|---|
| bWAPP | qwen | 하이브리드 | bWAPP | 17 | 0 | — | — | 2.0M | 1,842 | 무료 |
| bWAPP | Haiku | 하이브리드 | bWAPP | 18 | 0 | 2,618,516 | 302,192 | 2,920,708 | 1,332 | ~$0.41 |
| bWAPP | Opus | 하이브리드 | bWAPP | 18 | 0 | 3,284,770 | 403,237 | 3,688,007 | 1,343 | ~$26.5 |
| Juice | Haiku | 순수 | Juice | 5 | 0 | 2,621,070 | 243,261 | 2,864,331 | 599 | ~$0.38 |
| Juice | Opus | 순수 | Juice | 4 | 0 | 2,961,666 | 257,752 | 3,219,418 | 685 | ~$21.3 |
| Juice | qwen | 하이브리드 | Juice | 7 | 0 | 445,326 | 16,234 | 461,560 | 407 | 무료 |
| Juice | Haiku | 하이브리드 | Juice | 8 | 0 | 638,988 | 72,856 | 711,844 | 322 | ~$0.10 |

관찰: 동일 작업에서 모델 간 **토큰 수는 거의 같다**(±10~25%). 비용 격차는 전적으로 **단가**(Opus=50×)에서
온다. 하이브리드 bWAPP에서 Opus는 Haiku보다 ~65배 비싸고 **결과물은 바이트 동일**.

---

## 5. 방법·환경 메모

- **Claude 어댑터**(`src/llm/client.py`): `OllamaClient.__new__`가 `claude-*` 모델명을 `AnthropicClient`로
  라우팅. Ollama식 메시지 ↔ Anthropic 포맷 변환, `_usage` dict 공유로 토큰 집계 유지. **thinking 비활성**
  (비용·qwen 공정 비교). API 키는 SDK가 `.env`에서 자동 로드(하드코딩·채팅 노출 금지).
- **로그인 자동감지**(`--login`): JSON/bearer(Juice) vs 폼/쿠키(bWAPP) 전송방식을 자동 프로브.
  `--accounts`/`--form-accounts`는 명시적 오버라이드.
- **인스턴스**: Juice `localhost:3000`(멘토 호스팅), bWAPP `localhost:8888`(raesene/bwapp Docker).
- **원시 리포트**: `reports/` (스캔별 `.json`/`.md`/`.html`). 본 그리드의 출처 파일 =
  `bwapp_fullscan.*`(qwen), `bwapp_haiku.*`, `bwapp_opus.*`,
  `juice_pure_full_e2e.*`(Haiku 순수), `juice_pure_opus_fullsurface.*`, `juice_haiku_hybrid.*`.

---

## 6. 다음 후보

- Sonnet 사다리(qwen↔Haiku↔Opus 사이 가격-성능 곡선 중간점).
- 오라클 witness-mode 실험(강한 모델에서 veto→witness 전환이 리콜을 더 여는지).
- 비공개 커스텀 서버(메모리제이션-프리 대조군)로 "표면 발견 vs 탐지 깊이" 병목 분리.
