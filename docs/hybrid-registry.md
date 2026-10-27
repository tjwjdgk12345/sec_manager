# 하이브리드 접근 — 기법 레지스트리 + LLM 선택기 (실험 브랜치)

## 동기
지금까지 익스플로잇 기법은 `exploit.py`/`orchestrator.py`에 **하드코딩·분산 라우팅**이었다.
새 기법 추가·선택·체이닝이 어렵고, "정해진 것만" 한다는 한계가 있었다.

## 구조
```
TechniqueRegistry  ─ 기법 선언형 모음 (applies / attempt)
TechniqueSelector  ─ 적용 가능 기법 중 LLM 이 '순서' 제안
                     → 그 순서대로 시도, 각 기법의 '결정론 검증'으로 성공 판정(첫 성공 멈춤)
                     → LLM 없거나 실패 시 레지스트리 기본 순서로 폴백
```

## 핵심 불변식 (ARTEX 류와의 차이)
- **LLM 은 '무엇을/어떤 순서로' 시도할지만 제안**한다.
- **성공 여부는 각 기법 내부의 결정론 검증**이 정한다 → 환각·오탐 차단.
- ARTEX(완전 LLM 에이전트)는 성공 판정도 LLM/도구 출력에 의존 → 강력하나 비결정·위험.
  우리는 적응력(기법 선택/순서/확장)은 얻되, 판정의 신뢰성은 결정론으로 지킨다.

## 현재 등록된 기법 (`registry.py`)
- `auth_bypass` : 로그인류 SQLi — 자격증명 필드에 `' OR 1=1-- ` 주입해 인증 우회(토큰 발급)
- `union_extract` : UNION 으로 컬럼 수 맞춰 시스템 테이블/데이터 추출(응답 반영 필요)

## 확장 방법
`Technique(name, vuln_type, description, applies, attempt)` 를 만들어 레지스트리에 등록.
`attempt` 은 실제 타깃에 시도하고 **성공을 결정론으로 확인**해 `TechniqueResult(success=...)` 반환.
새 기법(블라인드 추출, 시간기반, 2차 주입, 특정 WAF 우회 등)을 항목으로 추가하면
선택기가 자동으로 후보에 넣는다.

## 검증
`tests/test_techniques.py` — 레지스트리 적용성 판정, 선택기가 /product→UNION 추출,
/api/login→인증 우회로 성공(결정론 검증). LLM 없이도 통과(결정론 폴백).

## SQLi 추출 3단 폴백 (커버리지)
타깃이 하나씩 전제를 깨도 다음 단으로 폴백:
1. **UNION**(union_dump/extract) — 결과 반영 + 에러 경계 필요. 완성형 스키마 덤프.
2. **blind_boolean** — 참/거짓 응답 차이만 있으면 OK(반영·에러 불필요).
3. **blind_time** (opt-in) — 응답차·에러·불리언차 **모두 없을 때**. '참이면 지연'을
   오라클로 추출. 느리고 지터 민감 → `TechniqueRegistry(include_time_blind=True)` 로 명시
   활성화. 방언 지연식 MySQL(SLEEP)/PostgreSQL(pg_sleep)은 신뢰도 높고, **SQLite 는 sleep
   미지원이라 실효 낮음**(heavy-op best-effort). 로그인류는 auth_bypass 가 우선.

## 다음 단계(실험)
- 기법 수를 늘려 LLM 순서 선택의 실익 측정(기법↑일수록 가치↑)
- 추출 문자열 함수 방언 일반화(지금 length/substr/unicode = SQLite식; MySQL/PG용 분기)
- 2차 주입·특정 WAF 우회 기법 추가
