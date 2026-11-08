"""PoC 안전 게이트 — LLM 이 제안한 주입 payload 를 '실행하기 전에' 읽기전용인지 검사한다.

결정론 빌더는 SELECT/UNION 만 쓰지만, LLM 제안자는 파괴적 구문(쓰기/DDL/스택쿼리/파일접근)을
만들 수 있다. PoC-효과 오라클은 payload 를 **실제로 대상에 실행**하므로, 파괴적 payload 가
새어 실행되면 인가된 테스트 대상이라도 데이터가 손상된다. 이 필터는 그 실행을 원천 차단한다.
(0 FP 와는 별개의 '대상 보호' 안전장치. 읽기전용 여부가 모호하면 보수적으로 거부.)
"""

from __future__ import annotations

import re

# 인라인 주석(/* */)으로 키워드를 쪼개는 회피를 막기 위해 먼저 제거하고 검사.
_INLINE_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)

# 쓰기/DDL/저장프로시저/파일·OS 접근 — 읽기전용 PoC 에서 금지.
# 주의: 문자열함수 REPLACE()·SELECT..INTO 변수 등 읽기전용과 충돌하지 않도록 구문형만 좁게 매칭.
_DANGER = re.compile(
    r"\b(insert|update|delete|drop|alter|truncate|create|rename|grant|revoke|"
    r"attach|detach|reindex|vacuum|exec|execute|call|handler|"
    r"xp_cmdshell|sp_executesql|pg_read_file|pg_ls_dir|lo_import|lo_export|copy|"
    r"load_file|benchmark)\b"
    r"|\b(replace|merge)\s+into\b"
    r"|\binto\s+(out|dump)file\b",
    re.IGNORECASE,
)
# 세미콜론 뒤에 또 다른 구문 = 스택 쿼리(두 번째 statement 실행 위험).
_STACKED = re.compile(r";\s*\S")


def is_read_only(payload: str | None) -> tuple[bool, str]:
    """payload 가 읽기전용(SELECT/UNION 류)인지 판정. (ok, 사유) 반환.

    보수적: 쓰기/DDL/스택쿼리/파일·OS 접근이 '의심'되면 거부(False). 거부돼도 손해는
    'LLM 제안 PoC 하나 기각 → 결정론 결과로 폴백'뿐이라, 과차단이 과소차단보다 안전하다.
    """
    if not payload:
        return True, ""
    # 주석을 '공백 없이' 제거 → ins/**/ert 같은 키워드 쪼개기 우회를 insert 로 재조립해 잡는다.
    s = _INLINE_COMMENT.sub("", str(payload))
    m = _DANGER.search(s)
    if m:
        return False, f"쓰기/파괴성 구문 '{m.group(0).strip()}'"
    if _STACKED.search(s):
        return False, "스택 쿼리(;) 금지"
    return True, ""
