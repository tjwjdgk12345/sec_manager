"""로컬 제어판 서버 — full_scan.py 를 서브프로세스로 돌리고 진행/결과를 UI 에 중계.

설계: 스캔 로직은 건드리지 않는다. 이 서버는 체크박스 설정을 full_scan 의 CLI 플래그로
바꿔(subprocess) 실행하고, 표준출력(단계 배너 포함)을 실시간으로 모아 폴링 API 로 내보내며,
끝나면 run-export JSON 을 읽어 결과를 돌려준다. 오직 127.0.0.1 바인딩(로컬 전용).

엔드포인트
  GET  /                      제어판 HTML(index.html)
  POST /api/scan              {옵션...} → 스캔 시작, {"run_id": ...}
  GET  /api/progress?run_id&since  진행 로그 증분 + 상태(+ 끝나면 result)
  POST /api/cancel            {"run_id": ...} → 실행 중단
  GET  /api/runs              지난 run-export 목록(reports/runs/*.json)
  POST /api/dashboard         전체 run 집계 대시보드 생성 → {"path": "/reports/dashboard.html"}
  GET  /reports/<경로>        생성된 리포트 파일(iframe 임베드용, reports/ 하위만)
"""

from __future__ import annotations

import json
import mimetypes
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[2]          # 저장소 루트
APP_DIR = Path(__file__).resolve().parent
REPORTS_DIR = ROOT / "reports"
RUNS_DIR = REPORTS_DIR / "runs"                      # 앱이 만든 스캔 산출물(타임스탬프별)
FULL_SCAN = ROOT / "examples" / "full_scan.py"

# ── 옵션 → CLI 플래그 매핑 ────────────────────────────────────────────────
# full_scan.py 는 기본값이 "LLM 하이브리드 전체 스캔"으로 바뀌었다(2026-11):
# --guided / --exercise-forms / --exploit / --body-idor / --llm-* 7종이 전부 기본 ON
# (argparse BooleanOptionalAction) — 끄려면 --no-<flag>. 또 --agent(도구선택) 모드가
# --guided 보다 우선. 아래 매핑은 이 ON/OFF 의미에 정확히 맞춘다.

# 스캔 모드(UI 라디오) → 플래그. hybrid=기본, agent=우선, deterministic=단일 결정론.
_MODE_FLAG = {"hybrid": "--guided", "agent": "--agent", "deterministic": "--no-guided"}

# 기본 ON 코어 불리언 — 켜짐=--flag, 꺼짐=--no-flag 로 둘 다 명시(엔진 기본이 바뀌어도
# UI 의도가 그대로 전달되도록).
_DEFAULT_ON = {
    "exercise_forms": "exercise-forms",
    "exploit": "exploit",
    "body_idor": "body-idor",
}
# LLM 조언층 7종 — UI 마스터 토글(llm_layers) 하나로 일괄 ON/OFF(Ollama 필요).
_LLM_LAYERS = ("llm-crawl", "llm-route", "llm-surface", "llm-nav",
               "llm-payload", "llm-report", "llm-triage")
# 기본 OFF 불리언(store_true) — 켜졌을 때만 --flag.
_DEFAULT_OFF = {"headless": "--headless", "spa": "--spa", "stored_xss": "--stored-xss"}
# 값 플래그(빈 값이면 생략). UI key → full_scan 플래그.
_VALUE_FLAGS = {
    "url": "--url", "accounts": "--accounts", "idor_paths": "--idor-paths",
    "login_as": "--login-as", "login_path": "--login-path", "model": "--model",
}


def build_argv(options: dict[str, Any], out_base: Path) -> list[str]:
    """UI 옵션 dict → full_scan.py 인자 리스트(순수 함수, 테스트 대상).

    full_scan 기본이 하이브리드+LLM 전체 ON 이라, 기본 ON 플래그는 켜짐/꺼짐을
    --flag/--no-flag 로 명시한다. out_base 는 확장자 없는 산출물 경로 → .md/.html/.json.
    메모리 규칙상 --delay 는 넣지 않는다(공유 서버 젠틀 사유 해제).
    """
    argv = [str(FULL_SCAN)]
    # 스캔 모드
    argv.append(_MODE_FLAG.get(str(options.get("mode") or "hybrid"), "--guided"))
    # 값 플래그
    for key, flag in _VALUE_FLAGS.items():
        val = str(options.get(key, "") or "").strip()
        if val:
            argv += [flag, val]
    # 기본 ON 코어 — 명시적 both-way
    for key, flag in _DEFAULT_ON.items():
        argv.append(f"--{flag}" if options.get(key, True) else f"--no-{flag}")
    # LLM 조언층 마스터(기본 ON) — 7종 일괄
    llm_on = bool(options.get("llm_layers", True))
    for flag in _LLM_LAYERS:
        argv.append(f"--{flag}" if llm_on else f"--no-{flag}")
    # 기본 OFF
    for key, flag in _DEFAULT_OFF.items():
        if options.get(key):
            argv.append(flag)
    # max_pages / guided_max 는 정수
    for key, flag in (("max_pages", "--max-pages"), ("guided_max", "--guided-max"),
                      ("agent_rounds", "--agent-rounds")):
        v = options.get(key)
        if v not in (None, "", 0):
            try:
                argv += [flag, str(int(v))]
            except (TypeError, ValueError):
                pass
    argv += ["--out", f"{out_base}.md",
             "--html", f"{out_base}.html",
             "--json", f"{out_base}.json"]
    return argv


def list_run_exports(runs_dir: Path = RUNS_DIR) -> list[dict[str, Any]]:
    """reports/runs/*.json 의 run-export 를 최신순 메타 요약으로(히스토리용)."""
    out: list[dict[str, Any]] = []
    if not runs_dir.exists():
        return out
    for fp in sorted(runs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime,
                     reverse=True):
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(d, dict) or d.get("schema") != "webvulnagent.run/1":
            continue
        meta, summ = d.get("meta", {}), d.get("summary", {})
        rid = fp.stem
        out.append({
            "run_id": rid,
            "target": meta.get("target", ""),
            "mode": meta.get("mode", ""),
            "generated_at": meta.get("generated_at", ""),
            "elapsed_s": meta.get("elapsed_s", 0),
            "confirmed": summ.get("confirmed", 0),
            "near_review": summ.get("near_miss_worth_review", 0),
            "by_type": summ.get("by_type", {}),
            "report_url": f"/reports/runs/{rid}.html",
            "json_url": f"/reports/runs/{rid}.json",
        })
    return out


# ── LLM 토큰 사용량 파싱(full_scan stdout 의 요약 줄에서) ──────────────────
# full_scan 끝에 출력: "── LLM 토큰 사용(qwen2.5:7b) ──" / "프롬프트 1,234 + 생성 567
# = 합계 1,801  (12회 호출)". 코어(run_export)를 안 건드리고 앱이 이 줄만 파싱해 결과에 부착.
_USAGE_BODY_RE = re.compile(
    r"프롬프트\s+([\d,]+)\s*\+\s*생성\s+([\d,]+)\s*=\s*합계\s+([\d,]+)\s*\(\s*(\d+)\s*회")
_USAGE_MODEL_RE = re.compile(r"LLM 토큰 사용\(([^)]+)\)")


def parse_usage(lines: list[str]) -> dict[str, Any] | None:
    """스캔 로그 줄 목록에서 LLM 토큰 사용 요약을 추출(없으면 None)."""
    model = ""
    for ln in lines:
        m = _USAGE_MODEL_RE.search(ln)
        if m:
            model = m.group(1).strip()
    for ln in reversed(lines):                       # 마지막 요약 줄 사용
        m = _USAGE_BODY_RE.search(ln)
        if m:
            def _i(s: str) -> int:
                return int(s.replace(",", ""))
            return {"prompt": _i(m.group(1)), "completion": _i(m.group(2)),
                    "total": _i(m.group(3)), "calls": int(m.group(4)), "model": model}
    return None


# ── 실행 중인 스캔 상태(메모리) ──────────────────────────────────────────
class _Run:
    def __init__(self, run_id: str, argv: list[str]):
        self.run_id = run_id
        self.argv = argv
        self.lines: list[str] = []
        self.status = "running"            # running | done | error | canceled
        self.returncode: int | None = None
        self.result: dict[str, Any] | None = None
        self.report_url: str | None = None
        self.started = time.time()
        self.proc: subprocess.Popen | None = None
        self._lock = threading.Lock()

    def add(self, line: str) -> None:
        with self._lock:
            self.lines.append(line)

    def snapshot(self, since: int) -> dict[str, Any]:
        with self._lock:
            new = self.lines[since:]
            return {
                "run_id": self.run_id,
                "status": self.status,
                "next": len(self.lines),
                "lines": new,
                "returncode": self.returncode,
                "result": self.result,
                "report_url": self.report_url,
            }


class ScanManager:
    """run_id → _Run 관리 + 서브프로세스 스트리밍."""

    def __init__(self) -> None:
        self._runs: dict[str, _Run] = {}
        self._seq = 0
        self._lock = threading.Lock()

    def start(self, options: dict[str, Any]) -> str:
        with self._lock:
            self._seq += 1
            run_id = f"run-{datetime.now():%Y%m%d-%H%M%S}-{self._seq:02d}"
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        out_base = RUNS_DIR / run_id
        argv = build_argv(options, out_base)
        run = _Run(run_id, argv)
        with self._lock:
            self._runs[run_id] = run
        threading.Thread(target=self._worker, args=(run, out_base),
                         daemon=True).start()
        return run_id

    def _worker(self, run: _Run, out_base: Path) -> None:
        env = dict(os.environ)
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        cmd = [sys.executable, "-X", "utf8", "-u", *run.argv]
        run.add(f"$ {' '.join(run.argv)}")
        try:
            run.proc = subprocess.Popen(
                cmd, cwd=str(ROOT), stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                errors="replace", bufsize=1, env=env)
        except Exception as exc:  # noqa: BLE001
            run.add(f"[실행 실패] {exc}")
            run.status = "error"
            return
        assert run.proc.stdout is not None
        for line in run.proc.stdout:
            run.add(line.rstrip("\n"))
        run.proc.wait()
        run.returncode = run.proc.returncode
        if run.status == "canceled":
            run.add("[중단됨]")
            return
        # run-export JSON 읽기 → 결과
        jp = Path(f"{out_base}.json")
        if jp.exists():
            try:
                run.result = json.loads(jp.read_text(encoding="utf-8"))
                usage = parse_usage(run.lines)       # stdout 토큰 요약 → 결과에 부착(코어 불변)
                if usage:
                    run.result["usage"] = usage
            except Exception as exc:  # noqa: BLE001
                run.add(f"[결과 JSON 파싱 실패] {exc}")
        hp = Path(f"{out_base}.html")
        if hp.exists():
            run.report_url = f"/reports/runs/{run.run_id}.html"
        if run.returncode == 0 and run.result is not None:
            run.status = "done"
        else:
            run.status = "error" if run.result is None else "done"

    def progress(self, run_id: str, since: int) -> dict[str, Any] | None:
        run = self._runs.get(run_id)
        return run.snapshot(since) if run else None

    def cancel(self, run_id: str) -> bool:
        run = self._runs.get(run_id)
        if run and run.proc and run.status == "running":
            run.status = "canceled"
            try:
                run.proc.terminate()
            except Exception:  # noqa: BLE001
                pass
            return True
        return False


MANAGER = ScanManager()


def build_dashboard() -> str:
    """reports/runs/*.json + reports/*.json 전체 집계 → dashboard.html 생성, 경로 반환."""
    from src.report.dashboard import generate_dashboard, load_runs
    runs = load_runs([str(RUNS_DIR / "*.json"), str(REPORTS_DIR / "*.json")])
    out = REPORTS_DIR / "dashboard.html"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(generate_dashboard(runs) if runs
                   else _empty_dashboard(), encoding="utf-8")
    return "/reports/dashboard.html"


def _empty_dashboard() -> str:
    return ("<!doctype html><meta charset='utf-8'>"
            "<body style='font:15px sans-serif;padding:40px;color:#555'>"
            "아직 집계할 스캔 결과가 없습니다. 먼저 스캔을 한 번 실행하세요.</body>")


# ── HTTP 핸들러 ──────────────────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    server_version = "WebVulnAgentApp"

    def log_message(self, *a):  # 콘솔 조용히
        return

    # --- 응답 헬퍼 ---
    def _json(self, obj: Any, code: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _bytes(self, body: bytes, ctype: str, code: int = 200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            return {}

    # --- 라우팅 ---
    def do_GET(self) -> None:
        u = urlparse(self.path)
        path, qs = u.path, parse_qs(u.query)
        if path in ("/", "/index.html"):
            self._serve_index()
        elif path == "/api/progress":
            rid = (qs.get("run_id") or [""])[0]
            since = int((qs.get("since") or ["0"])[0] or 0)
            snap = MANAGER.progress(rid, since)
            self._json(snap or {"error": "unknown run_id"}, 200 if snap else 404)
        elif path == "/api/runs":
            self._json({"runs": list_run_exports()})
        elif path.startswith("/reports/"):
            self._serve_report(path[len("/reports/"):])
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self) -> None:
        u = urlparse(self.path)
        if u.path == "/api/scan":
            opts = self._read_json()
            rid = MANAGER.start(opts)
            self._json({"run_id": rid})
        elif u.path == "/api/cancel":
            rid = self._read_json().get("run_id", "")
            self._json({"canceled": MANAGER.cancel(rid)})
        elif u.path == "/api/dashboard":
            try:
                self._json({"path": build_dashboard()})
            except Exception as exc:  # noqa: BLE001
                self._json({"error": str(exc)}, 500)
        else:
            self._json({"error": "not found"}, 404)

    # --- 정적 ---
    def _serve_index(self) -> None:
        fp = APP_DIR / "index.html"
        try:
            self._bytes(fp.read_bytes(), "text/html; charset=utf-8")
        except OSError:
            self._bytes(b"index.html missing", "text/plain; charset=utf-8", 500)

    def _serve_report(self, rel: str) -> None:
        # reports/ 하위만 — 경로 탈출 차단
        target = (REPORTS_DIR / rel).resolve()
        try:
            target.relative_to(REPORTS_DIR.resolve())
        except ValueError:
            self._json({"error": "forbidden"}, 403)
            return
        if not target.is_file():
            self._json({"error": "not found"}, 404)
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/json",):
            ctype += "; charset=utf-8"
        self._bytes(target.read_bytes(), ctype)


def make_server(port: int = 8780) -> ThreadingHTTPServer:
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(port: int = 8780) -> None:
    srv = make_server(port)
    print(f"제어판 서버: http://127.0.0.1:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    serve(int(sys.argv[1]) if len(sys.argv) > 1 else 8780)
