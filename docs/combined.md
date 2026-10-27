# A+B 결합 파이프라인 — 두 실험을 하나로

## 동기
두 접근을 따로 깊게 판 뒤 같은 타깃에 비교해보니 상보적이었다:
- **A(기법 레지스트리)**: 완성형 PoC·재현성↑, 그러나 '등록된 기법'(분포의 **머리**)만.
- **B(스킬 에이전트+검증 게이트)**: 자유 조사·설명력↑(분포의 **꼬리**), 그러나 7B 편차·
  도구 범위 한계 — 단, 검증 게이트가 신뢰를 결정론 수준으로 보정.

→ "B 로 넓게 탐색·확정 → A 로 완성형 익스플로잇"을 **한 파이프라인**으로 배선한다.

## 구조
```
CombinedScanner.scan(skill, target, task)
  └─ 1) B: VerifiedSkillScan  (스킬 플레이북 LLM 조사 + 결정론 교차확인)
  │        → verdict, confirmed, finding
  └─ 2) A: TechniqueSelector.exploit(finding)   ← vr.confirmed 인 경우에만
           → 완성형 PoC(UNION/덤프/인증우회/블라인드), 성공 판정은 결정론
```

## 핵심 불변식 (두 브랜치가 공유하던 것을 한 줄로)
- **탐색·전략 = LLM** (B 자유 조사, A 기법 순서)
- **판정·완성형 = 결정론** (B 검증 게이트, A 성공 판정)
- **A 로 넘기는 건 `confirmed` 지점뿐** — LLM 환각(`LLM_CLAIM_UNCONFIRMED`)은 절대
  익스플로잇하지 않는다. 누락(`MISSED_BY_LLM`)은 게이트가 구제했으니 완성형으로 승격.

## verdict → 결합 동작
| B verdict | 의미 | A 완성형? |
|---|---|---|
| CONFIRMED | LLM 주장 + 결정론 확인 | **예** |
| MISSED_BY_LLM | LLM 놓침, 결정론 확인 | **예** (7B 가 놓쳐도 PoC 산출) |
| LLM_CLAIM_UNCONFIRMED | LLM 주장, 결정론 미확인(환각) | **아니오** (안전) |
| AGREES_SAFE | 둘 다 안전 | 아니오 |

## 검증
- `tests/test_combined.py` — 4 verdict 경로 전부 4/4 (가짜 에이전트, Ollama 불필요).
  특히 `test_hallucination_not_exploited`: 안전점에 LLM 이 취약 주장해도 A 로 안 넘김.
- 라이브(실제 qwen2.5:7b, 로컬 테스트서버):
  - `/product`: B 가 error-based 로 CONFIRMED → A 가 `union_dump` 체인으로
    `users(id,email,password)` 표본 `alice@example.com,bob@example.com` 추출 (~93s).
  - `/product_safe`: B 가 `'`·boolean 시도 후 안전 결론 → AGREES_SAFE → A 미호출,
    오탐 0 (~117s).

## 위치
- `src/combined/pipeline.py` — `CombinedScanner`, `CombinedResult`
- B: `src/skillagent/`, A: `src/techniques/` (각 브랜치에서 병합)
