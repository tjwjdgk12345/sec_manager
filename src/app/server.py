"""로컬 제어판 서버 — full_scan.py 를 서브프로세스로 돌리고 진행/결과를 UI 에 중계.

설계: 스캔 로직은 건드리지 않는다. 이 서버는 UI 설정을 full_scan 의 CLI 플래그로
바꿔(subprocess) 실행하고, 표준출력(단계 배너 포함)을 실시간으로 모아 폴링 API 로 내보내며,
끝나면 run-export JSON 을 읽어 결과를 돌려준다. 오직 127.0.0.1 바인딩(로컬 전용).

full_scan 은 collapse 이후 **멀티에이전트+scaffold 단일 모드**다(모드/판정 선택 플래그 없음).

엔드포인트
  GET  /                      제어판 HTML(index.html)
  POST /api/scan              {옵션...} → 스캔 시작, {"run_id": ...}
  GET  /api/progress?run_id&since  진행 로그 증분 + 상태(+ 끝나면 result)
  POST /api/cancel            {"run_id": ...} → 실행 중단
  GET  /api/runs              지난 run-export 목록(reports/runs/*.json)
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

# ── 옵션 → CLI 플래그 매핑 (collapse 후 full_scan 플래그 기준) ────────────────
# 값 플래그(빈 값이면 생략). UI key → full_scan 플래그.
_VALUE_FLAGS = {
    "url": "--url",
    # 계정은 GUI 에서 --login 단일 필드로 통합(전송방식 자동감지) → accounts 매핑 제거.
    # --accounts(폼 폴백 없는 bearer 강제)는 엔진에 오버라이드로 잔존하나 GUI 는 쓰지 않음.
    "admin_account": "--admin-account",
    "idor_paths": "--idor-paths",
    "login": "--login",
    "login_path": "--login-path",
    "crawl_login": "--crawl-login",
    "form_accounts": "--form-accounts",
    "seed_urls": "--seed-urls",
    "model": "--model",
}
# 기본 ON 코어 불리언(BooleanOptionalAction) — 켜짐=--flag, 꺼짐=--no-flag 로 명시.
_DEFAULT_ON = {
    "exercise_forms": "exercise-forms",
    "exploit": "exploit",
    "poc_llm_only": "poc-llm-only",
}
# LLM 조언층 — UI 마스터 토글(llm_layers) 하나로 일괄 ON/OFF(Ollama 필요).
_LLM_LAYERS = ("llm-crawl", "llm-surface", "llm-nav", "llm-report", "llm-triage")
# 기본 OFF 불리언(store_true) — 켜졌을 때만 --flag.
_DEFAULT_OFF = {"headless": "--headless", "allow_remote_writes": "--allow-remote-writes"}
# 정수 플래그.
_INT_FLAGS = {"max_targets": "--max-targets", "max_pages": "--max-pages",
              "max_depth": "--max-depth"}


def build_argv(options: dict[str, Any], out_base: Path) -> list[str]:
    """UI 옵션 dict → full_scan.py 인자 리스트(순수 함수, 테스트 대상).

    멀티에이전트+scaffold 단일 모드라 모드 플래그는 없다. 기본 ON 플래그는 켜짐/꺼짐을
    --flag/--no-flag 로 명시한다. out_base 는 확장자 없는 산출물 경로 → .md/.html/.json.
    메모리 규칙상 --delay 는 넣지 않는다(공유 서버 젠틀 사유 해제).
    """
    argv = [str(FULL_SCAN)]
    # 값 플래그
    for key, flag in _VALUE_FLAGS.items():
        val = str(options.get(key, "") or "").strip()
        if val:
            argv += [flag, val]
    # SPA: 삼상태 — "auto"(생략, 자동감지) / "on"(--spa) / "off"(--no-spa)
    spa = str(options.get("spa", "auto") or "auto").lower()
    if spa == "on":
        argv.append("--spa")
    elif spa == "off":
        argv.append("--no-spa")
    # 기본 ON 코어 — 명시적 both-way
    for key, flag in _DEFAULT_ON.items():
        argv.append(f"--{flag}" if options.get(key, True) else f"--no-{flag}")
    # LLM 조언층 마스터(기본 ON)
    llm_on = bool(options.get("llm_layers", True))
    for flag in _LLM_LAYERS:
        argv.append(f"--{flag}" if llm_on else f"--no-{flag}")
    # 기본 OFF
    for key, flag in _DEFAULT_OFF.items():
        if options.get(key):
            argv.append(flag)
    # 정수
    for key, flag in _INT_FLAGS.items():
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


def list_run_exports(reports_dir: Path = REPORTS_DIR) -> list[dict[str, Any]]:
    """reports/ 전체(루트 + runs/ 등 하위)의 run-export(schema webvulnagent.run/1)를
    최신순 메타 요약으로. 앱 스캔(reports/runs/)뿐 아니라 CLI 로 만든 지난 리포트도 모두
    노출해 브라우징 가능하게 한다. 리포트 링크는 .html 이 있으면 그걸, 없으면 .json 을 가리킨다."""
    out: list[dict[str, Any]] = []
    if not reports_dir.exists():
        return out
    for fp in sorted(reports_dir.rglob("*.json"), key=lambda p: p.stat().st_mtime,
                     reverse=True):
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if not isinstance(d, dict) or d.get("schema") != "webvulnagent.run/1":
            continue
        meta, summ = d.get("meta", {}), d.get("summary", {})
        rel = fp.relative_to(reports_dir).as_posix()   # "runs/run-...json" | "bwapp_haiku.json"
        rel_base = rel[:-5]                             # .json 제거
        has_html = fp.with_suffix(".html").exists()
        out.append({
            "run_id": rel_base,
            "name": fp.stem,
            "target": meta.get("target", ""),
            "model": meta.get("model", ""),
            "mode": meta.get("mode", ""),
            "generated_at": meta.get("generated_at", ""),
            "elapsed_s": meta.get("elapsed_s", 0),
            "confirmed": summ.get("confirmed", 0),
            "near_review": summ.get("near_miss_worth_review", 0),
            "by_type": summ.get("by_type", {}),
            "report_url": f"/reports/{rel_base}.html" if has_html else f"/reports/{rel}",
            "json_url": f"/reports/{rel}",
            "mtime": fp.stat().st_mtime,
        })
    return out


# ── LLM 토큰 사용량 파싱(full_scan stdout 의 요약 줄에서) ──────────────────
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
                "elapsed_s": round(time.time() - self.started, 1),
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
        env["PYTHONUNBUFFERED"] = "1"
        cmd = [sys.executable, "-X", "utf8", "-u", *run.argv]
        run.add(f"$ full_scan {' '.join(run.argv[1:])}")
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
            # 중단돼도 그때까지 생성된 리포트가 있으면 결과·링크를 세팅(볼 수 있게)
            jp = Path(f"{out_base}.json")
            if jp.exists():
                try:
                    run.result = json.loads(jp.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001
                    pass
            if Path(f"{out_base}.html").exists():
                run.report_url = f"/reports/runs/{run.run_id}.html"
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
