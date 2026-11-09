"""데스크톱 앱 서버 헬퍼 테스트 — 오프라인(스캔/브라우저/네트워크 불필요).

핵심은 두 순수 로직: (1) UI 옵션 dict → full_scan CLI 인자 매핑(build_argv),
(2) reports/runs/*.json → 히스토리 요약(list_run_exports). 메모리 규칙상 --delay 는
절대 들어가면 안 된다는 것도 고정한다.

단독 실행:  python tests/test_app_server.py
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.app.server import build_argv, list_run_exports  # noqa: E402
from src.report.run_export import build_run_export, write_run_export  # noqa: E402


# ---- build_argv: 옵션 → 플래그 (full_scan 기본이 하이브리드+LLM 전체 ON) ----

def test_argv_minimal_is_hybrid_full_default():
    # 빈 옵션 = 엔진 기본(하이브리드 + 코어/LLM 전체 ON). out 3종 전개.
    base = Path("reports/runs/r1")
    argv = build_argv({}, base)
    assert argv[0].endswith("full_scan.py")
    assert "--guided" in argv                      # hybrid 기본
    for f in ("--exercise-forms", "--exploit", "--body-idor"):
        assert f in argv, f                        # 코어 기본 ON
    for f in ("--llm-crawl", "--llm-route", "--llm-payload", "--llm-triage"):
        assert f in argv, f                        # LLM 조언층 기본 ON
    # 경로 구분자는 OS 네이티브(Windows=\\) — Path 로 기대값 구성
    assert f"{base}.md" in argv and f"{base}.html" in argv and f"{base}.json" in argv
    # 기본 OFF 들은 없어야
    assert "--headless" not in argv and "--spa" not in argv


def test_argv_mode_maps_to_flag():
    for m, expect, absent in (("hybrid", "--guided", "--agent"),
                              ("agent", "--agent", "--no-guided"),
                              ("deterministic", "--no-guided", "--agent")):
        argv = build_argv({"mode": m}, Path("reports/runs/rm"))
        assert expect in argv, (m, expect)
        assert absent not in argv, (m, absent)


def test_argv_default_on_flags_emit_no_when_off():
    # 기본 ON 코어를 UI 에서 끄면 --no-<flag> 로 명시되어야(그냥 생략이면 안 꺼짐)
    argv = build_argv({"exploit": False, "exercise_forms": False, "body_idor": False},
                      Path("reports/runs/r2"))
    for f in ("--no-exploit", "--no-exercise-forms", "--no-body-idor"):
        assert f in argv, f
    assert "--exploit" not in argv and "--exercise-forms" not in argv


def test_argv_llm_master_toggle():
    on = build_argv({"llm_layers": True}, Path("reports/runs/r3a"))
    off = build_argv({"llm_layers": False}, Path("reports/runs/r3b"))
    for base in ("llm-crawl", "llm-route", "llm-surface", "llm-nav",
                 "llm-payload", "llm-report", "llm-triage"):
        assert f"--{base}" in on and f"--no-{base}" not in on, base
        assert f"--no-{base}" in off and f"--{base}" not in off, base


def test_argv_store_true_only_when_on():
    argv = build_argv({"headless": True, "spa": False, "stored_xss": True},
                      Path("reports/runs/r4"))
    assert "--headless" in argv and "--stored-xss" in argv
    assert "--spa" not in argv


def test_argv_value_and_int_flags():
    argv = build_argv({"url": "http://localhost:3000", "accounts": "a@x:1,b@x:2",
                       "idor_paths": "/rest/basket/{id}", "model": "qwen2.5:7b",
                       "max_pages": 30, "guided_max": 20}, Path("reports/runs/r5"))
    i = argv.index("--url"); assert argv[i + 1] == "http://localhost:3000"
    i = argv.index("--accounts"); assert argv[i + 1] == "a@x:1,b@x:2"
    i = argv.index("--idor-paths"); assert argv[i + 1] == "/rest/basket/{id}"
    i = argv.index("--model"); assert argv[i + 1] == "qwen2.5:7b"
    i = argv.index("--max-pages"); assert argv[i + 1] == "30"
    i = argv.index("--guided-max"); assert argv[i + 1] == "20"


def test_argv_never_adds_delay():
    # 메모리 규칙: --delay 금지(공유 서버 젠틀 사유 해제). 어떤 조합에서도.
    for opts in ({}, {"mode": "deterministic"}, {"mode": "agent", "exploit": False}):
        assert "--delay" not in build_argv(opts, Path("reports/runs/rd"))


def test_argv_skips_empty_values():
    argv = build_argv({"url": "", "accounts": "   ", "model": "qwen2.5:7b"},
                      Path("reports/runs/r6"))
    assert "--url" not in argv and "--accounts" not in argv
    i = argv.index("--model"); assert argv[i + 1] == "qwen2.5:7b"


# ---- list_run_exports: 히스토리 요약 ----

def test_list_run_exports_filters_and_sorts():
    d = Path(tempfile.mkdtemp())
    # 스키마 일치 2건 + 불일치 1건
    ex1 = build_run_export([], target="http://a")
    ex2 = build_run_export([], target="http://b")
    write_run_export(d / "run-1.json", ex1)
    write_run_export(d / "run-2.json", ex2)
    (d / "bad.json").write_text(json.dumps({"schema": "other"}), encoding="utf-8")

    rows = list_run_exports(d)
    assert len(rows) == 2                         # bad.json 제외
    targets = {r["target"] for r in rows}
    assert targets == {"http://a", "http://b"}
    for r in rows:
        assert "run_id" in r and r["report_url"].endswith(".html")
        assert "confirmed" in r and "by_type" in r


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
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
