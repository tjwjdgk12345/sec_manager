"""dashboard — run-export JSON 하나 이상을 집계·지표 단일 HTML 로 렌더.

per-scan 상세 서사(html_report)의 위층. 한눈 지표 + 유형/심각도 분포 +
"확정 근거(0 FP)" 표 + near-miss(검토 필요) 분리 표 + run 목록을 담는다.
외부 의존 없음(자체완결), 라이트/다크 대응. 발표/시연·제출용.

CLI:
  python -m src.report.dashboard reports/full_report.json -o reports/dashboard.html
  python -m src.report.dashboard "reports/*.json" -o reports/dashboard.html   # 여러 run 집계
"""

from __future__ import annotations

import argparse
import glob
import html
import json
from datetime import date
from pathlib import Path
from typing import Any

from .run_export import SCHEMA

_VULN_KO = {"xss": "XSS", "sqli": "SQL Injection", "idor": "IDOR"}
_VULN_CLS = {"xss": "t-xss", "sqli": "t-sqli", "idor": "t-idor"}
_SEV_KO = {"high": "높음", "medium": "중간", "low": "낮음"}


def _esc(s: Any) -> str:
    return html.escape(str(s))


def _barrow(label: str, value: int, total: int, cls: str) -> str:
    pct = (value / total * 100) if total else 0
    return (f'<div class="bar"><span class="bl">{_esc(label)}</span>'
            f'<span class="btrack"><span class="bfill {cls}" style="width:{pct:.0f}%"></span></span>'
            f'<span class="bv">{value}</span></div>')


def _where(loc: dict) -> str:
    base = f'{loc.get("method", "")} {loc.get("url", "")}'.strip()
    p = loc.get("param")
    return base + (f'  ({p})' if p else "")


def generate_dashboard(runs: list[dict[str, Any]],
                       title: str = "웹취약점 AI Agent — 대쉬보드") -> str:
    """run-export dict 목록 → 집계 HTML 문자열."""
    runs = [r for r in runs if isinstance(r, dict)]

    # 집계
    confirmed = verified = near_total = near_review = scans = 0
    elapsed = 0.0
    by_type = {"xss": 0, "sqli": 0, "idor": 0}
    by_sev = {"high": 0, "medium": 0, "low": 0}
    targets: list[str] = []
    notes: list[str] = []
    all_findings: list[tuple[dict, dict]] = []   # (run, finding)
    all_near: list[tuple[dict, dict]] = []
    for r in runs:
        s = r.get("summary", {})
        m = r.get("meta", {})
        confirmed += s.get("confirmed", 0)
        verified += s.get("verified", 0)
        near_total += s.get("near_miss_total", 0)
        near_review += s.get("near_miss_worth_review", 0)
        scans += m.get("scans_run", 0)
        elapsed += float(m.get("elapsed_s", 0) or 0)
        for k in by_type:
            by_type[k] += s.get("by_type", {}).get(k, 0)
        for k in by_sev:
            by_sev[k] += s.get("by_severity", {}).get(k, 0)
        tgt = m.get("target", "")
        if tgt and tgt not in targets:
            targets.append(tgt)
        if m.get("note") and m["note"] not in notes:
            notes.append(m["note"])
        for f in r.get("findings", []):
            all_findings.append((r, f))
        for nm in r.get("near_misses", []):
            all_near.append((r, nm))

    # KPI 알약 (스캔 횟수 0 = 미기록 → "—")
    kpis = [
        ("confirmed", confirmed, "확정 취약점"),
        ("verified", verified, "검증 확정"),
        ("fp", 0, "오탐 (설계상 0)"),
        ("near", near_review, "검토 필요 (미확정)"),
        ("scans", scans if scans else "—", "스캔 횟수"),
    ]
    kpi_html = "".join(
        f'<div class="pill p-{k}"><b>{v}</b><span>{_esc(lbl)}</span></div>'
        for k, v, lbl in kpis
    )

    # 유형 분포
    tmax = max(by_type.values()) or 1
    type_bars = "".join(
        _barrow(_VULN_KO[k], by_type[k], tmax, _VULN_CLS[k])
        for k in ("xss", "sqli", "idor")
    )
    # 심각도 분포
    smax = max(by_sev.values()) or 1
    sev_bars = "".join(
        _barrow(_SEV_KO[k], by_sev[k], smax, f"s-{k}")
        for k in ("high", "medium", "low")
    )

    # 확정 근거(0 FP) 표
    frows = []
    for i, (r, f) in enumerate(all_findings, 1):
        proof = f.get("proof", {})
        vt = f.get("vuln_type", "")
        sev = f.get("severity", "")
        frows.append(
            f'<tr>'
            f'<td>{i}</td>'
            f'<td><span class="tag {_VULN_CLS.get(vt, "")}">{_esc(_VULN_KO.get(vt, vt))}</span></td>'
            f'<td><code>{_esc(f.get("signal", ""))}</code></td>'
            f'<td><code>{_esc(_where(f.get("location", {})))}</code></td>'
            f'<td><span class="proof">{_esc(proof.get("label", ""))}</span>'
            f'<span class="pd">{_esc(proof.get("detail", ""))}</span></td>'
            f'<td><span class="sev s-{sev}">{_esc(_SEV_KO.get(sev, sev))}</span></td>'
            f'</tr>'
        )
    findings_tbl = (
        '<table class="tbl"><thead><tr><th>#</th><th>유형</th><th>신호</th>'
        '<th>위치</th><th>확정 근거 (측정 신호)</th><th>심각도</th></tr></thead>'
        f'<tbody>{"".join(frows)}</tbody></table>'
        if frows else '<div class="empty">확정된 취약점이 없습니다.</div>'
    )

    # 검토 필요(near-miss) — 분리, 경고
    nm_html = ""
    if all_near:
        nrows = []
        for j, (r, nm) in enumerate(all_near, 1):
            nrows.append(
                f'<tr><td>N{j}</td><td>{_esc(nm.get("votes", "") or "-")}</td>'
                f'<td>{_esc(_VULN_KO.get(nm.get("guess", ""), nm.get("guess", "")))}</td>'
                f'<td><code>{_esc(_where(nm.get("location", {})))}</code></td>'
                f'<td>{_esc(nm.get("reaction", ""))}</td>'
                f'<td>{_esc(nm.get("reason", ""))}</td></tr>'
            )
        nm_html = (
            '<h2>검토 필요 <span class="muted">(near-miss · 미확정)</span></h2>'
            '<div class="note">⚠️ <b>확정 취약점이 아닙니다.</b> 결정론 게이트(0 FP)가 확정하지 '
            '못한 반응 중 LLM 트리아지가 "검토 가치 있음"으로 분류한 것 — 사람이 직접 검증해야 '
            '합니다. (FN 축소 보조 티어, 확정 집합과 분리)</div>'
            '<table class="tbl nm"><thead><tr><th>#</th><th>투표</th><th>추정</th>'
            '<th>위치</th><th>반응</th><th>사유</th></tr></thead>'
            f'<tbody>{"".join(nrows)}</tbody></table>'
        )

    # run 목록 (여러 run 집계 시)
    runs_html = ""
    if len(runs) > 1:
        rrows = []
        for r in runs:
            m, s = r.get("meta", {}), r.get("summary", {})
            rrows.append(
                f'<tr><td><code>{_esc(m.get("target", ""))}</code></td>'
                f'<td>{s.get("confirmed", 0)}</td>'
                f'<td>{s.get("near_miss_worth_review", 0)}</td>'
                f'<td>{m.get("elapsed_s", 0)}s</td>'
                f'<td>{_esc(m.get("mode", ""))}</td>'
                f'<td>{_esc(m.get("generated_at", ""))}</td></tr>'
            )
        runs_html = (
            '<h2>스캔 run</h2>'
            '<table class="tbl"><thead><tr><th>대상</th><th>확정</th><th>검토필요</th>'
            '<th>소요</th><th>모드</th><th>생성</th></tr></thead>'
            f'<tbody>{"".join(rrows)}</tbody></table>'
        )

    target_line = " · ".join(_esc(t) for t in targets) if targets else "-"
    elapsed_line = f"{elapsed:.0f}s" if elapsed else "—"
    note_line = ('<div class="src">' + " · ".join(_esc(n) for n in notes) + '</div>'
                 if notes else "")
    return _TEMPLATE.format(
        title=_esc(title), targets=target_line, today=date.today().isoformat(),
        run_count=len(runs), elapsed=elapsed_line, note=note_line,
        kpis=kpi_html, type_bars=type_bars, sev_bars=sev_bars,
        findings=findings_tbl, near_misses=nm_html, runs=runs_html,
    )


def load_runs(paths: list[str]) -> list[dict[str, Any]]:
    """경로/글롭 목록 → run-export dict 목록(스키마 일치만, 최신순)."""
    files: list[Path] = []
    for pat in paths:
        hits = [Path(p) for p in glob.glob(pat)] or ([Path(pat)] if Path(pat).exists() else [])
        files.extend(hits)
    runs: list[tuple[float, dict]] = []
    seen: set[str] = set()
    for fp in files:
        key = str(fp.resolve())
        if key in seen:
            continue
        seen.add(key)
        try:
            d = json.loads(fp.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            continue
        if isinstance(d, dict) and d.get("schema") == SCHEMA:
            runs.append((fp.stat().st_mtime, d))
    runs.sort(key=lambda t: t[0], reverse=True)
    return [d for _mt, d in runs]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="run-export JSON → 집계 대쉬보드 HTML")
    ap.add_argument("paths", nargs="+", help="run-export JSON 경로/글롭 (예: reports/*.json)")
    ap.add_argument("-o", "--out", default="reports/dashboard.html")
    ap.add_argument("--title", default="웹취약점 AI Agent — 대쉬보드")
    args = ap.parse_args(argv)

    runs = load_runs(args.paths)
    if not runs:
        print(f"run-export JSON 을 찾지 못함(schema={SCHEMA}). 경로 확인: {args.paths}")
        return 1
    html_out = generate_dashboard(runs, title=args.title)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html_out, encoding="utf-8")
    print(f"대쉬보드 저장: {out}  (run {len(runs)}개 집계, {len(html_out)} bytes)")
    return 0


_TEMPLATE = """<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--ink:#1a1d21;--mut:#5b636b;--line:#e3e6ea;
--hi:#2563eb;--ok:#16a34a;--high:#dc2626;--med:#d97706;--low:#2563eb;
--xss:#8b5cf6;--sqli:#2563eb;--idor:#0891b2;--track:rgba(127,127,127,.14);}}
@media (prefers-color-scheme:dark){{:root:not([data-theme="light"]){{
--bg:#0f1216;--card:#171b21;--ink:#e6e9ee;--mut:#9aa4af;--line:#262c34;--hi:#60a5fa;}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans KR",sans-serif;}}
.wrap{{max-width:1040px;margin:0 auto;padding:28px 16px 64px}}
h1{{font-size:22px;margin:0 0 4px}}
h2{{font-size:15px;color:var(--mut);margin:30px 0 12px;font-weight:600}}
h2 .muted{{font-weight:400;font-size:13px}}
.sub{{color:var(--mut);margin-bottom:8px}}
.src{{color:var(--mut);font-size:12.5px;background:var(--card);border:1px solid var(--line);
border-left:3px solid var(--hi);border-radius:8px;padding:8px 11px;margin:0 0 16px}}
.counts{{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0 8px}}
.pill{{background:var(--card);border:1px solid var(--line);border-radius:12px;
padding:12px 16px;min-width:120px;display:flex;flex-direction:column;gap:2px}}
.pill b{{font-size:26px;line-height:1.1}}
.pill span{{color:var(--mut);font-size:12.5px}}
.pill.p-confirmed b{{color:var(--high)}}
.pill.p-verified b{{color:var(--ok)}}
.pill.p-fp b{{color:var(--ok)}}
.pill.p-near b{{color:var(--med)}}
.panels{{display:grid;grid-template-columns:1fr 1fr;gap:14px}}
@media (max-width:640px){{.panels{{grid-template-columns:1fr}}}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}}
.panel h3{{margin:0 0 12px;font-size:14px;color:var(--mut);font-weight:600}}
.bar{{display:flex;align-items:center;gap:10px;margin:7px 0}}
.bar .bl{{width:92px;font-size:13px;flex:none}}
.bar .btrack{{flex:1;height:14px;background:var(--track);border-radius:7px;overflow:hidden}}
.bar .bfill{{display:block;height:100%;border-radius:7px;min-width:2px}}
.bar .bv{{width:28px;text-align:right;font-size:13px;color:var(--mut);flex:none}}
.bfill.t-xss{{background:var(--xss)}} .bfill.t-sqli{{background:var(--sqli)}}
.bfill.t-idor{{background:var(--idor)}}
.bfill.s-high{{background:var(--high)}} .bfill.s-medium{{background:var(--med)}}
.bfill.s-low{{background:var(--low)}}
.tbl{{width:100%;border-collapse:collapse;font-size:13.5px;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden}}
.tbl th,.tbl td{{text-align:left;padding:9px 11px;border-bottom:1px solid var(--line);
vertical-align:top}}
.tbl tr:last-child td{{border-bottom:none}}
.tbl th{{color:var(--mut);font-weight:600;background:rgba(127,127,127,.05);font-size:12.5px}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;
background:rgba(127,127,127,.12);padding:1px 5px;border-radius:4px;word-break:break-all}}
.tag{{font-size:12px;font-weight:700;color:#fff;padding:2px 8px;border-radius:6px;white-space:nowrap}}
.tag.t-xss{{background:var(--xss)}} .tag.t-sqli{{background:var(--sqli)}} .tag.t-idor{{background:var(--idor)}}
.proof{{font-weight:600}} .pd{{display:block;color:var(--mut);font-size:12px;margin-top:2px}}
.sev{{font-size:12px;font-weight:700;padding:2px 8px;border-radius:6px;white-space:nowrap}}
.sev.s-high{{background:var(--high);color:#fff}} .sev.s-medium{{background:var(--med);color:#fff}}
.sev.s-low{{background:var(--low);color:#fff}}
.note{{color:var(--mut);font-size:13px;background:var(--card);border:1px solid var(--line);
border-left:3px solid var(--med);border-radius:8px;padding:10px 12px;margin:0 0 12px}}
.empty{{color:var(--mut);background:var(--card);border:1px dashed var(--line);
border-radius:10px;padding:18px;text-align:center}}
.foot{{color:var(--mut);font-size:12px;margin-top:34px;border-top:1px solid var(--line);padding-top:14px}}
</style></head><body><div class="wrap">
<h1>{title}</h1>
<div class="sub">대상 {targets} · run {run_count}개 · 총 소요 {elapsed} · 생성 {today}</div>
{note}
<div class="counts">{kpis}</div>
<div class="panels">
<div class="panel"><h3>유형 분포</h3>{type_bars}</div>
<div class="panel"><h3>심각도 분포</h3>{sev_bars}</div>
</div>
<h2>확정 근거 <span class="muted">(측정 신호 기준 · 오탐 0)</span></h2>
{findings}
{near_misses}
{runs}
<div class="foot">자동 생성 · 모든 테스트는 인가된 환경에서만 수행됨. 확정은 결정론 측정 신호에만
근거하며(LLM 은 탐색·판단, 확정은 측정), 오탐은 설계상 0 입니다. 상세 서사·완성형 PoC 는
per-scan 리포트(full_report.html)를 참조.</div>
</div></body></html>"""


if __name__ == "__main__":
    raise SystemExit(main())
