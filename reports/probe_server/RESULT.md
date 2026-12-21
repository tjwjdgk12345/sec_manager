# 키워드 끔 + 무-LLM 사전프로브 예산배분 — 실측 결과 (2026-12-21)

서버: Vast.ai RTX 3090 (instance 66977648, EPYC 7532). 브랜치 claude/project-thread-kib6in(미커밋).
공통 조건: **키워드 끔**(`WVA_NO_SCOPE_KW=1`, 드롭다운 전 옵션 열거 → bWAPP 349 과제/≈302 입력점),
**파일명 마스킹**(`WVA_MASK_URLS=1`, 오케스트레이터가 sqli_1.php 같은 라벨 못 봄), **고정 디스패치 예산**
(`WVA_ORCH_STEPS=60`, recall@budget), **LLM seed·temperature 고정**(qwen; Haiku는 API라 seed 불가).
세션/파괴 페이지(logout·login·password·reset·csrf) 24건은 프로브에서 제외(안전 가드).

## 1. bWAPP — 사전프로브 리콜 회복 (GT 독립 채점, core 기준 SQLi/18·XSS/19)

| 모델 | 순서 | SQLi | XSS(core) | XSS(+추가) | HTMLi | FP(라벨) |
|---|---|---|---|---|---|---|
| qwen | lexical | **0** | **0** | 0 | 0 | 0 |
| qwen | **probe** | **8** | **10** | 16 | 3 | **0** |
| Haiku | lexical | 5 | 3 | 8 | 2 | 0 |
| Haiku | **probe** | **8** | **12** | 18 | 3 | **0** |

- **핵심**: 키워드를 끄면(라벨 유출 차단) 표면이 349 과제로 폭증해 같은 예산(60)으로는 리콜이 붕괴한다
  (qwen lexical = **0건**, Haiku lexical = 8건). 무-LLM 사전프로브로 신호 높은 입력점부터 예산을 배분하면
  **qwen 0 → 18(SQLi8+XSS10)**, **Haiku 8 → 23(SQLi8+XSS12+HTMLi3)**로 회복.
- **FP는 전 조건 0 유지**(GT 독립 대조) — 순서만 바꿀 뿐 판정·완결성 불변이라는 설계가 실측으로 확인됨.
- **키워드 켬 상한 근접**: 이전 키워드 켬 qwen(SQLi 8~9·XSS 12~13)에 키워드 끔+probe qwen(8·10)이 근접 —
  **메뉴 이름 라벨 없이도 리콜 대부분 회복**.
- 약한 모델일수록 효과가 큼(qwen 0→18 vs Haiku 8→23): 사전프로브가 약한 오케스트레이터의 순서 결정을 대신 떠받침.

## 2. Juice Shop — 무회귀 (SPA 소표면, 예산 미구속=전수)

| 모델 | 순서 | 총 | 내역 |
|---|---|---|---|
| qwen | probe / lexical | 6 / 6 | IDOR 3 · SQLi 2 · XSS 1 |
| Haiku | probe / lexical | 6 / 6 | IDOR 3 · SQLi 2 · XSS 1 |

- 네 런 모두 **6/6 동일**(알려진 root 집합 R1·R2·R3·R7·R8·R9, admin 없음) → 사전프로브가 Juice 탐지를
  전혀 깨지 않음. 소표면이라 순서 가치가 없어 probe=lexical(예상대로).

## 3. 외부 도구 대조 — OWASP ZAP (bWAPP, active scan)

| 조건 | 확정 injection(SQLi/XSS) |
|---|---|
| ZAP 무시드(스파이더만) | **0** (위생/정보 경고만: CSP·CSRF·X-Powered-By 등) |
| ZAP 시드(버그 URL 직접 공급) | 103 raw 알림(SQLi·XSS·OS/PHP/XPath injection 등) |

- ZAP는 bWAPP의 **드롭다운 내비게이션을 못 넘어** 무시드에선 취약 페이지 자체를 발견 못 함(injection 0).
- URL을 손으로 넣어주면(시드) 찾지만 **raw 알림 103건**으로 과다·수동 트리아지 부담(FP 미채점).
- 대비되는 우리 강점: **자동 발견(드롭다운 열거) + 0 FP**.

## 한계 / 다음
- **N=1 시드**(각 셀 1런). 신호가 크지만(qwen 0→18) 논문 강건성엔 멀티시드 권장.
- Haiku는 Anthropic API에 seed가 없어 완전 재현 불가(temperature도 핀한 SDK가 thinking과 동시 거부) —
  재현성 고정은 qwen 경로에만 적용. 리포트/논문엔 그대로 명시.
- 미판정 2건(hpp-2.php=목록외, sqli_17.php의 XSS=타버그페이지)은 사람 라벨 필요(FP로 세지 않음).
- 코드 전부 미커밋(승인 대기).

데이터: `reports/probe_server/` (14 JSON + 로그), 채점표 `SCORE_probe_vs_lexical.md`,
ZAP `reports/ext_pc/bw_zap.json`(0)·`bw_zapseed.json`(103).
