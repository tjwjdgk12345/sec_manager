# OWASP Juice Shop — 근본 취약점(root-cause) 단위 정리

> 챌린지(118개)는 **게임화된 목표**지 취약점이 아니다. "Login Admin / Login Bender / Login Jim"은
> 전부 **같은 근본 결함**(로그인 엔드포인트의 raw SQL 문자열 결합) 하나를 다른 계정으로 터뜨리는 것.
> 스캐너 관점에선 **"`/rest/user/login`의 `email`이 SQL-injectable" 1건**이다.
>
> **원리**: `근본 결함 = (엔드포인트/싱크 1곳) × (누락된 통제 1종)`. 같은 싱크를 다른 입력·목표로 터뜨리면 같은 root.
> 같은 결함 클래스라도 **엔드포인트/쿼리가 다르면 별개 싱크**(스캐너가 각각 보고).

대상: `http://localhost:3001` (Docker, v16 rolldown 빌드). 스코프: SQLi · XSS · IDOR/BAC.
알려진 챌린지 118개 / 16개 카테고리 → 스코프 내 근본 결함 **~12곳**, 그중 **8곳 0 FP 확정**
(R1·R2·R3·R7·R8·R9·R11·R12). 미발견 3곳 = R4·R5·R6(저장형/반사형 XSS). R10 은 취약 실재하나 캡차 한계.

> 최종 측정일 2026-11-15 · 리포트 `reports/juice3001g.json`(+R8 복구 후).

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
| R4 | **주문추적 반사** — `#/track-result?id=` 등 미인코딩 반사 | Reflected XSS, Bonus Payload | ⛔ **disabledEnv=Docker**(재현불가) |
| R5 | **제품 필드 저장형** — REST로 심은 제품명/설명을 미정화 렌더 | API-only XSS, Server-side XSS Protection | ⛔ **disabledEnv=Docker**(재현불가) |
| R6 | **헤더 기반 저장형** — `GET /rest/saveLoginIp`+`True-Client-IP` 저장→last-login-ip 렌더 | HTTP-Header XSS | ⛔ **disabledEnv=Docker**(재현불가) |

> "…XSS Protection" 챌린지들은 새 싱크가 아니라 **같은 싱크의 약한 정화기 우회** = 같은 root.
>
> ⛔ **중대(2026-11-16 실측):** R4·R5·R6 챌린지는 전부 `/api/Challenges` 에서 **`disabledEnv: 'Docker'`** —
> 이 Docker 인스턴스(v20.4.0)에선 `security.sanitizeSecure` 경로가 활성이라 **탐지기 성능과 무관하게
> 재현 불가**(앱이 취약코드를 환경으로 끔). 실측: True-Client-IP 로 `9.9.9.9`·`<b>X</b>`는 저장되나
> `<img onerror>`·`<iframe>`은 빈 문자열로 제거. R6 쓰기지점은 로그인이 아니라 **별도 `GET /rest/saveLoginIp`**
> (인증 세션 필요, 소스 `routes/saveLoginIp.ts` 확인). → 이 루트들은 npm(비Docker) 주스숍에서만 실재.
> 우리 **크로스-서피스 저장형 XSS 오라클**(content 필드 + **헤더 자동배선**, `build_header_stored_xss_targets`)은
> 결정론 테스트서버로 검증 완료(0-FP); Docker 인스턴스에선 "실행 안 됨→취약 아님" 정확 판정. [[juiceshop-xss-docker-disabled]]

## Broken Access Control / IDOR — 근본 ~6곳

| # | 근본 결함 | 누락 통제 | 낳는 챌린지 | 상태 |
|---|---|---|---|---|
| R7 | `GET /rest/basket/{id}` 소유권 미검사 | 객체 인가(수평) | View Basket | ✅ 확정 (horizontal-idor, conf 0.90) |
| R8 | `POST /api/BasketItems` 클라 `BasketId` 신뢰(HPP) | 쓰기 객체 인가 | Manipulate Basket | ✅ 확정 (param-pollution-idor, conf 0.92) — **인증 능동크롤** 표면화 + **참조값 복구** |
| R9 | `PATCH /rest/products/reviews` 작성자 미검사 | 쓰기 인가 | Forged Review | ✅ 확정 (body-idor-verified, conf 0.90) |
| R10 | `POST /api/Feedbacks` 주입 `UserId` 신뢰 | 쓰기 인가 | Forged Feedback, Five-Star Feedback | ⚠️ **취약 실재**(주입 UserId 신뢰 실증) + 엔진 작동, 단 **캡차 게이트**로 자동확정 미달 |
| R11 | **관리자 전용 REST 역할검사 누락** (`/rest/user/authentication-details/`, `/api/Users`, admin section) | 역할 인가(수직) | Admin Section 등 | ✅ 확정 (vertical-idor, conf 0.90) |
| R12 | `PUT /api/Products/{id}` **anon 쓰기까지 가능** | 쓰기 인증/인가 누락 | Product Tampering | ✅ 확정 (unauth-write, conf 0.90) — persistence 오라클·템플릿 dedup |

---

## 확정 요약 (2026-11-15 갱신)

- **확정 8건 = 서로 다른 근본 결함 8곳** (R1·R2·R3·R7·R8·R9·R11·R12). 중복 없음, 0 FP.
- 스코프 내 근본 ~12곳 중 **8곳(2/3) 확정**. 남은 **R4·R5·R6 = disabledEnv=Docker** → 이 인스턴스 재현 불가(탐지갭 아님, 환경이 취약코드 off). 비Docker 주스숍에서만 실재.
- **R10**: 취약 실재(주입 UserId 신뢰)·엔진 작동하나 Feedbacks **캡차 게이트** → 자동확정 미달(캡차 자동해결은 `/rest/captcha` 하드코딩=과적합이라 안 함).
- 2차 배치로 추가된 근본(2026-11-15):
  - **R8**: 익명 크롤이 못 밟던 `POST /api/BasketItems`(anon 401)를 **인증 능동크롤**(UI 로그인→add-to-basket)로 표면화 + **참조값 복구**(죽은 상품 id 관측 시 유효값으로 교체) → HPP 리드백 차등 확정.
  - **R12**: 당초 "수직 쓰기" 가설이었으나 실측 결과 `PUT /api/Products/{id}` 는 **anon 까지 쓰기 persist** → `unauth-write`(수직보다 심각). **persistence 오라클**(센티넬 쓰기→리드백 반영→원복) + **엔드포인트 템플릿 dedup**(`/x/{id}` 같은 결함 1건).

## 스코프 밖 근본 결함 (웹앱 자체, 요약)

JWT 약한 검증(Forged/Unsigned JWT), 경로 탈출/임의파일 읽기(`/ftp`+널바이트), 파일 업로드 검증 부재
(타입/크기/XXE/zip slip), SSRF(프로필 이미지 URL), 민감파일 노출(백업·metrics·access log),
오픈 리다이렉트(allowlist 우회), 취약 패스워드 리셋(보안질문), 약한 암호(MD5·예측가능 쿠폰),
역직렬화 RCE/DoS. — 챌린지 82개가 ~15곳 안팎의 근본 결함으로 접힘.

---

## 완료된 2차 배치 (2026-11-15) — R8·R10·R12 + 공용 enabler + 과적합 제거

> 공통 원칙: **범용(엔드포인트/셀렉터 하드코딩 금지)**, **결정론 오라클로만 확정(0 FP 보존)**.

- **공용 enabler — id/마커 출현 리드백 스윕**(`write_surface.victim_read_urls` → `verify_urls`): 엔드포인트 쌍 하드코딩 없이 "쓴 레코드가 어느 피해자 조회에 나타나나"로 역추적. body_idor·param_pollution 공유.
- **인증 능동크롤**(`authed_recon.authed_write_endpoints`): **UI 로그인**(앱 자신의 로그인 폼, 범용 셀렉터)으로 완전한 세션상태 세팅 후 add-to-basket 등 쓰기 액션 발사 → auth-gated 쓰기 엔드포인트 표면화. *(토큰만 주입하면 `bid` 같은 앱별 상태가 없어 실패 → UI 로그인이 범용 정답. `bid` 주입은 과적합이라 안 함.)*
- **참조값 복구**(`param_pollution_idor._repair_reference`): 관측 본문의 참조값이 죽은 상품 등으로 서버오류면 자기 쓰기로 유효값 탐색·교체.
- **추정 owner 주입**(`write_surface` 2b): 폼이 안 보내는 숨은 소유 필드(`UserId` 등 관례명)를 과대제안, 리드백 귀속으로 확정(리드백 소스 있을 때만 — 0FP).
- **persistence 오라클 + 템플릿 dedup**(R12, `multiagent._vertical_write_pass`·`_endpoint_template`).
- **제거한 과적합**: HPP 하드코딩 바스켓 본문·필수 키워드매칭 삭제, 이름-only owner→데이터기반 보강, R12 자기소유 FP 가드.

## 남은 미발견: R4·R6·R5 (현재 코드 도달성 순)

### 1순위 — R4 Reflected XSS (`#/track-result?id=`)
- **왜 쉬운가**: 실행 오라클 + JS 선언 라우트 수확(`authed_recon._declared_routes`) 보유.
- **갭**: 파라미터 받는 선언 라우트가 XSS query 입력점으로 안 올라옴(검색 하베스터는 검색창 중심).
- **작업(범용)**: `_declared_routes`를 **공유 "라우트 표면" 하베스터**로 승격 → 파라미터 라우트를 benign 값으로 구동, 반사 param을 query 입력점으로 승격 → 기존 XSS 배터리/실행 오라클이 확정.

### 2순위 — R6 HTTP-Header XSS (`True-Client-IP`, 저장형)
- **갭**: (a) 헤더 후보에 `True-Client-IP` 추가, (b) **저장-via-헤더** 2단계 오라클(헤더 주입 → 다른 렌더 페이지 실행 관측).
- **작업**: 헤더 후보 확장 + 렌더 표면 전수 스윕(특정 페이지 하드코딩 금지). **정직한 한계**: 싱크 페이지 미도달 시 미탐(범용이나 저수율).

### 3순위 — R5 Stored XSS via Product (API-only, 가장 어려움)
- **작업**: 인증 능동크롤로 쓰기 엔드포인트 표면화(이미 가능) + 저장형 오라클이 마커를 렌더 라우트 스윕에서 실행 관측.
- **근본 한계**: 어디에도 참조 안 되는 **순수 숨은 write API**는 블랙박스+비브루트포스로 발견 불가(브루트포스 워드리스트는 과적합/저리콜).

### 교차 인에이블러(R4·R5·R6 동시 해금)
- **라우트 표면 하베스터 공용화**(선언-라우트 구동을 recon 본류로) → 반사 공격면(R4) + 렌더 표면(R5·R6) 공급.
- **저장형 실행 오라클 싱크-링크**(write/header inject → 렌더 라우트 스윕 실행 마커) → R5·R6.
