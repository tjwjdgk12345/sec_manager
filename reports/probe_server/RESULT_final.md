# 최종 결과 — 멀티시드 + Juice 관리자계정 재실험 (2026-12-21)

서버#1 Vast RTX 3090(EPYC 7532). 전 조건 공통: 키워드 끔(WVA_NO_SCOPE_KW) · 파일명 마스킹(WVA_MASK_URLS)
· bWAPP 고정 디스패치 예산 60 · LLM seed·temperature 고정(qwen). **FP는 모든 런에서 0**(GT 독립 대조).

## 1. bWAPP — 사전프로브 리콜 회복, 3시드 (GT core: SQLi/18, XSS/19)

| 모델 | 순서 | SQLi (s1·s2·s3) | XSS core (s1·s2·s3) | 요약 |
|---|---|---|---|---|
| Haiku | lexical | 5·5·4 | 3·3·3 | ~5 / 3 |
| Haiku | **probe** | **8·8·8** | **12·12·12** | **8 / 12 (3시드 완전 동일)** |
| qwen | lexical | 0·5·0 | 0·3·0 | 대부분 0 (고분산) |
| qwen | **probe** | 8·0·8 | 10·0·10 | 2시드 8/10, 1시드 0 (고분산) |

- **Haiku: 사전프로브가 리콜을 견고하게 회복** — 3시드 모두 SQLi 8·XSS 12로 **동일**, lexical(5·3) 대비 확실히 높음. 키워드 켬 상한에 라벨 없이 근접.
- **qwen: 방향은 같으나(평균 probe > lexical) 시드 분산이 큼** — 약한 7b가 349개로 폭증한 표면에서 오케스트레이션이 불안정(한 시드는 60 디스패치 전부 미확정=0). 정밀(FP)은 분산과 무관하게 **항상 0**(코드 오라클 속성).
- 교훈: 사전프로브(순서 최적화)의 이득은 **모델 안정성에 의존** — 강모델(Haiku)에서 깨끗이, 약모델(qwen)에서 평균적으로.

## 2. Juice Shop — 관리자계정으로 수직 IDOR 추가 (docker juice, 6→8)

| 판정 | Haiku | qwen |
|---|---|---|
| **scaffold(기본)·probe** | **8 (IDOR5·SQLi2·XSS1)** | **8 (IDOR5·SQLi2·XSS1)** |
| lexical | 8 | 8 |
| atom | 8 | 8 |
| llm (나이브) | 8 | **18 (SQLi13 — 정밀 붕괴/FP)** |
| llm_verify (적대검증) | 8 | **5 (IDOR만 — 리콜 붕괴)** |
| llm_scaffold | 8 | 8 |

- **관리자계정 → 6→8 확정**: 수직 IDOR 2건(R11 authentication-details, R12)이 추가돼 IDOR 3→5. 양 모델·전 판정모드에서 재현(수직 IDOR는 결정론 atom 오라클이라 안정).
- **판정 ablation 재현(qwen)**: 나이브 llm=18(SQLi 13=대량 FP, 정밀 붕괴) / 적대검증=5(SQLi·XSS 전멸, 리콜 붕괴) / **scaffold·atom=8(정답, 0 FP)** — "코드가 정량검증을 떠받칠 때만 정밀+리콜 동시 확보" 논지 재확인.
- (2번째 서버의 node-juice 런은 비동기 DB 시딩 레이스로 불안정해 폐기; 위 수치는 전부 신뢰 가능한 docker juice.)

## 3. 외부 도구 대조 — OWASP ZAP (bWAPP)

| 조건 | 확정 injection(SQLi/XSS) |
|---|---|
| 무시드(스파이더만) | **0** (드롭다운 내비 미돌파 → 취약 페이지 발견 실패, 위생 경고만) |
| 시드(버그 URL 직접 공급) | 103 raw 알림(과다·수동 트리아지 부담) |

→ 우리 강점 = **자동 발견(드롭다운 열거) + 0 FP**.

## 한계
- bWAPP IDOR은 단일 계정(bee:bug)이라 미실행(0/3은 미제공, 못 찾음 아님).
- qwen bWAPP는 고분산(멀티시드로 가시화). Haiku는 안정.
- Juice는 1시드(IDOR 결정론이라 충분); 판정 ablation도 1시드.
- 코드·결과 전부 미커밋.

## 서버
- 서버#1: **정지(stop)** 보존(디스크 유지, GPU 요금 중단). 재시작 시 드라이버·qwen·앱 재사용.
- 서버#2(한국): node-juice 불안정으로 폐기·**삭제(destroy)** 완료. 크레딧 잔액 ~$16.7.

데이터: reports/probe_server/(bWAPP 3시드·채점표 SCORE_ms.md), reports/probe_server/ja/(Juice+admin), reports/ext_pc/(ZAP).
