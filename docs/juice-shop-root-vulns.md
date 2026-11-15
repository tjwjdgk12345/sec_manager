# OWASP Juice Shop — 근본 취약점(root-cause) 단위 정리

> 챌린지(118개)는 **게임화된 목표**지 취약점이 아니다. "Login Admin / Login Bender / Login Jim"은
> 전부 **같은 근본 결함**(로그인 엔드포인트의 raw SQL 문자열 결합) 하나를 다른 계정으로 터뜨리는 것.
> 스캐너 관점에선 **"`/rest/user/login`의 `email`이 SQL-injectable" 1건**이다.
>
> **원리**: `근본 결함 = (엔드포인트/싱크 1곳) × (누락된 통제 1종)`. 같은 싱크를 다른 입력·목표로 터뜨리면 같은 root.
> 같은 결함 클래스라도 **엔드포인트/쿼리가 다르면 별개 싱크**(스캐너가 각각 보고).

대상: `http://localhost:3001` (Docker, v16 rolldown 빌드). 스코프: SQLi · XSS · IDOR/BAC.
알려진 챌린지 118개 / 16개 카테고리 → 스코프 내 근본 결함 **~12곳**, 그중 **6곳 0 FP 확정**.

---

## SQL Injection — 근본 2곳

| # | 근본 결함 (싱크) | 누락 통제 | 낳는 챌린지 | 상태 |
|---|---|---|---|---|
| R1 | `POST /rest/user/login` — `email`을 raw SQL에 결합 | 파라미터화 없음 | Login Admin·Bender·Jim, Ephemeral Accountant, User Credentials(UNION) | ✅ 확정 (error-based, conf 0.90) |
| R2 | `GET /rest/products/search` — `q`를 raw SQL에 결합 | 파라미터화 없음 | Christmas Special, Database Schema, User Credentials | ✅ 확정 (error-based, conf 0.90) |

## XSS — 근본 ~4곳

| # | 근본 결함 (싱크) | 낳는 챌린지 | 상태 |
|---|---|---|---|
| R3 | **검색 결과 DOM 렌더** — `q`를 trusted-HTML bypass(클라이언트) | DOM XSS, Client-side XSS Protection | ✅ 확정 (reflected-executed, conf 0.95) |
| R4 | **주문추적 반사** — `#/track-result?id=` 등 미인코딩 반사 | Reflected XSS, Bonus Payload | ○ 미발견 |
| R5 | **제품 필드 저장형** — REST로 심은 제품명/설명을 미정화 렌더 | API-only XSS, Server-side XSS Protection | ○ 미발견 |
| R6 | **헤더 기반 저장형** — `True-Client-IP` 저장→last-login-ip 렌더 | HTTP-Header XSS | ○ 미발견 |

> "…XSS Protection" 챌린지들은 새 싱크가 아니라 **같은 싱크의 약한 정화기 우회** = 같은 root.

## Broken Access Control / IDOR — 근본 ~6곳

| # | 근본 결함 | 누락 통제 | 낳는 챌린지 | 상태 |
|---|---|---|---|---|
| R7 | `GET /rest/basket/{id}` 소유권 미검사 | 객체 인가(수평) | View Basket | ✅ 확정 (horizontal-idor, conf 0.90) |
| R8 | `POST /api/BasketItems` 클라 `BasketId` 신뢰 | 쓰기 객체 인가 | Manipulate Basket | ○ 미발견 |
| R9 | `PATCH /rest/products/reviews` 작성자 미검사 | 쓰기 인가 | Forged Review | ✅ 확정 (body-idor-verified, conf 0.90) |
| R10 | `POST /api/Feedbacks` 작성자/별점 신뢰 | 쓰기 인가 | Forged Feedback, Five-Star Feedback | ○ 미발견 |
| R11 | **관리자 전용 REST 역할검사 누락** (`/rest/user/authentication-details/`, `/api/Users`, admin section) | 역할 인가(수직) | Admin Section 등 | ✅ 확정 (vertical-idor, conf 0.90) |
| R12 | `PUT /api/Products/{id}` 비관리자 쓰기 | 역할 인가(수직 쓰기) | Product Tampering | ○ 미발견 |

---

## 확정 요약

- **확정 6건 = 서로 다른 근본 결함 6곳** (R1·R2·R3·R7·R9·R11). 중복 없음.
- 스코프 내 근본 ~12곳 중 **절반을 0 FP로 확정**. 미발견 6곳 = R4·R5·R6(XSS) · R8·R10·R12(쓰기/수직).
- 최종 스캔: `reports/juice3001d.json` — 6/6 HIGH, FP 0, near-miss 0.

## 스코프 밖 근본 결함 (웹앱 자체, 요약)

JWT 약한 검증(Forged/Unsigned JWT), 경로 탈출/임의파일 읽기(`/ftp`+널바이트), 파일 업로드 검증 부재
(타입/크기/XXE/zip slip), SSRF(프로필 이미지 URL), 민감파일 노출(백업·metrics·access log),
오픈 리다이렉트(allowlist 우회), 취약 패스워드 리셋(보안질문), 약한 암호(MD5·예측가능 쿠폰),
역직렬화 RCE/DoS. — 챌린지 82개가 ~15곳 안팎의 근본 결함으로 접힘.

---

## 다음 목표: 미발견 6곳 공략 계획 (현재 코드 도달성 순)

> 공통 원칙: **범용(엔드포인트/셀렉터 하드코딩 금지)**, **결정론 오라클로만 확정(0 FP 보존)** — LLM은 제안/증거확대, 코드가 확정.

### 1순위 — R10 Forged Feedback (가장 쉬움)
- **왜 쉬운가**: 확정한 R9(Forged Review)와 **동일 메커니즘**(쓰기 본문에 피해자 식별자 주입 → 리드백 author==피해자).
- **갭**: `POST /api/Feedbacks`를 "작성자 위조 쓰기 타깃"으로 배선(현재 reviews만).
- **오라클**: 공격자(A) 세션으로 `UserId`=피해자(B) 넣어 생성 → 생성 리소스 author/UserId==B면 확정(결정론). anon 가드 + 자기값 대조로 FP 차단.
- **작업**: `recon/write_surface`에 author-forge 타깃 일반화(관측된 json_body 중 `UserId`/`author` 류 필드 보유 POST) + `multiagent`의 body-IDOR 패스가 reviews 외 Feedbacks도 커버.

### 2순위 — R8 Manipulate Basket
- **왜**: HPP 쓰기 IDOR 머신(`ParamPollutionIDORDetector`, `_param_pollution_pass`)과 body-IDOR 보유.
- **갭**: `POST /api/BasketItems`의 `BasketId`를 교차테넌트 쓰기 타깃으로 surface. JSON 본문형(피해자 BasketId)과 중복파라미터형 둘 다.
- **오라클**: A가 B의 `BasketId`로 아이템 추가 → **B의 바스켓 리드백**에 그 아이템이 보이면 확정. 안전: 추가만(삭제 금지), 추가분 식별 가능.
- **작업**: write_surface가 `BasketItems` 쓰기 타깃 생성, 리드백 소스=피해자 `GET /rest/basket/{Bid}`.

### 3순위 — R4 Reflected XSS (track-result)
- **왜**: 실행 오라클 + (admin recon에서 추가한) **JS 선언 라우트 수확** 보유.
- **갭**: `#/track-result?id=`처럼 **파라미터를 받는 선언 라우트**가 XSS query 입력점으로 안 올라옴(검색 하베스터는 검색창 중심).
- **작업(범용)**: `authed_recon._declared_routes`를 공유 "라우트 표면" 하베스터로 승격 → 파라미터 선언 라우트를 benign 값으로 구동, 반사되는 param을 **query 입력점으로 승격** → 기존 XSS 배터리/실행 오라클이 그대로 확정.
- **오라클**: 변경 없음(reflected-executed). 라우트 파라미터는 DOM 공격면이라 힌트 xss 중심.

### 4순위 — R6 HTTP-Header XSS (True-Client-IP, 저장형)
- **왜**: 헤더 입력점 시딩(User-Agent/Referer/X-Forwarded-For) + SPA 저장형 오라클 보유.
- **갭**: (a) 헤더 후보에 `True-Client-IP` 추가, (b) **저장-via-헤더** 2단계 오라클(헤더로 주입한 요청 → 다른 렌더 페이지에서 실행 관측). 현재 헤더 XSS는 반사(동일 응답) 전제.
- **작업**: 헤더 후보 확장 + 인증 상태에서 "헤더 주입 요청 → 렌더 표면 재방문 실행 관측" 저장 오라클. 렌더 표면은 라우트 수확으로 범용 탐색.

### 5순위 — R12 Product Tampering (수직 쓰기 IDOR)
- **왜**: 수직 읽기(R11) 확정 자산. 수직 **쓰기** 변형.
- **갭**: 저권한 attacker가 관리자 전용 쓰기(`PUT /api/Products/{id}`)에 성공하는지. 변이가 필요해 안전장치 요함.
- **오라클(안전)**: attacker로 **되돌릴 수 있는 무해 필드**만 PUT(예: 기존값에 공백/센티넬) → 리드백 반영 확인 → **즉시 원복**. anon/정상계정 대조로 "권한 없는 쓰기 성공"만 확정.
- **작업**: `_vertical_idor_pass`에 수직-쓰기 변형 추가(PUT/PATCH 후보 중 admin-only write). 변이·원복 때문에 신중(마지막 중 하나).

### 6순위 — R5 Stored XSS via Product (API-only, 가장 어려움)
- **왜 어려움**: 쓰기 엔드포인트(제품 생성/수정)가 권한/표면 게이트 뒤일 수 있고, **쓰기 싱크 ↔ 렌더 표면 연결**이 필요.
- **갭**: (a) 제품 필드 쓰기 엔드포인트를 json_body로 surface(관측 안 되면 admin recon/LLM 표면자문 활용), (b) 저장형 오라클이 주입 마커를 **제품 목록/상세 렌더**에서 실행 관측.
- **오라클**: 저장형 실행(write → 렌더 표면 스윕 → 실행 마커). 렌더 표면은 라우트 수확으로 범용화.
- **작업**: write→render 링크 일반화(주입 위치 토큰을 여러 렌더 라우트에서 폴링). R4/R6 저장 오라클 작업과 공유.

### 교차 인에이블러(여러 root 동시 해금)
- **라우트 표면 하베스터 공용화**(authed_recon의 선언-라우트 구동을 recon 본류로) → R4·R5·R6 렌더 표면 공급.
- **"쓰기 + 리드백" 오라클 추상화**(위조/변조 공통) → R8·R10·R12.
- **저장형 실행 오라클 싱크-링크 확장**(write→render) → R5·R6.
