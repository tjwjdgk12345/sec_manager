"""스킬 주도 에이전트 테스트 (LLM 불필요 부분만 결정론 검증).

스킬 로딩·목록·도구셋 매핑·능력 제한을 검사한다. 실제 LLM 루프는 Ollama 필요라
여기선 제외(데모 examples/skill_agent_demo.py 에서 수동 확인).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.skillagent.agent import SkillAgent, list_skills, load_skill  # noqa: E402


def test_skills_present():
    skills = list_skills()
    for s in ("sqli", "xss", "idor"):
        assert s in skills, skills


def test_load_skill_content():
    txt = load_skill("sqli")
    assert "sql_probe" in txt and "인가된" in txt  # 플레이북 + 안전 문구


def test_load_unknown_skill_raises():
    try:
        load_skill("nope")
    except FileNotFoundError:
        return
    raise AssertionError("없는 스킬인데 예외 안 남")


def test_run_rejects_unsupported_skill():
    # 능력 제한: 도구셋에 없는 스킬은 실행 거부(임의 능력 차단)
    try:
        SkillAgent().run("rce", "x")
    except ValueError:
        return
    raise AssertionError("미지원 스킬인데 거부 안 함")


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    passed = 0
    for fn in tests:
        try:
            fn(); print(f"  [PASS] {fn.__name__}"); passed += 1
        except AssertionError as e:
            print(f"  [FAIL] {fn.__name__}: {e}")
        except Exception as e:  # noqa: BLE001
            print(f"  [ERROR] {fn.__name__}: {e}")
    print(f"결과: {passed}/{len(tests)} 통과")
    return 0 if passed == len(tests) else 1


if __name__ == "__main__":
    raise SystemExit(main())
