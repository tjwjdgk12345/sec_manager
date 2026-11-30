"""HTMLReport — 탐지·검증 결과를 '눈으로 보이는' 단일 HTML 페이지로 생성.

파이프라인 단계 칩(호출부가 실제 실행한 단계를 그대로 전달 — 기본은 멀티에이전트:
정찰→인증→멀티에이전트 전문가[라우팅·탐지·IDOR·익스플로잇 통합]→검증→리포트)과
발견 카드(심각도·완성형 PoC·증거·조치)를 자체 포함 HTML 로 렌더한다. 단계 묘사는
하드코딩이 아니라 호출부가 전달한 stages 를 그대로 따른다.
외부 의존 없음, 라이트/다크 모두 대응. 발표/시연용.
"""

from __future__ import annotations

import html
from datetime import date
from typing import Any

from ..core.finding import VULN_IDOR, VULN_SQLI, VULN_XSS

_VULN_KO = {VULN_XSS: "XSS", VULN_SQLI: "SQL Injection", VULN_IDOR: "IDOR"}
_REMEDIATION = {
    VULN_XSS: "출력 컨텍스트에 맞는 이스케이프/인코딩, CSP, 위험한 sink 회피.",
    VULN_SQLI: "파라미터 바인딩(Prepared Statement), 입력 검증, 오류 메시지 비노출.",
    VULN_IDOR: "객체 접근마다 소유권/권한 검사, 추측 어려운 식별자, 서버측 인가.",
}


def _esc(s: Any) -> str:
    return html.escape(str(s))


def _fmt_dur(secs: float) -> str:
    """초 → '1시간 3분 20초' 류 사람이 읽는 표기(0 자리는 생략)."""
    secs = int(round(secs))
    h, rem = divmod(secs, 3600)
    m, s = divmod(rem, 60)
    parts = []
    if h:
        parts.append(f"{h}시간")
    if m:
        parts.append(f"{m}분")
    if s or not parts:
        parts.append(f"{s}초")
    return " ".join(parts)


def generate_html(candidates: list[Any], target: str,
                  stages: list[dict] | None = None,
                  title: str = "웹취약점 AI Agent — 실측 리포트",
                  near_misses: list[Any] | None = None,
                  timings: list | None = None,
                  usage: dict | None = None,
                  model: str = "") -> str:
    stages = stages or []
    near_misses = near_misses or []
    timings = timings or []
    usage = usage or {}
    verified = sum(1 for c in candidates if c.finding.verified)

    # 실행 통계(걸린 시간 · LLM 토큰) — 시간 병목·비용 투명화
    stats_html = ""
    total_s = sum(s for _n, s in timings)
    if timings or usage.get("calls"):
        pills = []
        if total_s:
            pills.append(f'<div class="pill"><b>{_fmt_dur(total_s)}</b><br>총 소요</div>')
        if usage.get("calls"):
            pills.append(f'<div class="pill"><b>{usage.get("total", 0):,}</b><br>LLM 토큰(합계)</div>')
            pills.append(f'<div class="pill"><b>{usage.get("calls", 0):,}</b><br>LLM 호출</div>')
        rows = "".join(
            f'<tr><td>{_esc(nm)}</td><td>{secs:.1f}s</td>'
            f'<td>{(secs / total_s * 100 if total_s else 0):.1f}%</td></tr>'
            for nm, secs in timings
        )
        tok_line = ""
        if usage.get("calls"):
            tok_line = (
                f'<div class="nm-note">LLM(qwen 등) 토큰: 프롬프트 '
                f'{usage.get("prompt", 0):,} + 생성 {usage.get("completion", 0):,} '
                f'= 합계 {usage.get("total", 0):,} · {usage.get("calls", 0):,}회 호출 · '
                f'콜당 평균 {(total_s / usage["calls"]):.1f}s</div>'
            ) if usage.get("calls") and total_s else ""
        stats_html = (
            '<h2 style="font-size:15px;color:var(--mut)">실행 통계</h2>'
            f'<div class="counts">{"".join(pills)}</div>'
            + tok_line
            + ('<table class="nm-tbl"><thead><tr><th>단계</th><th>소요</th>'
               '<th>비중</th></tr></thead><tbody>' + rows + '</tbody></table>'
               if rows else "")
        )

    # 파이프라인 단계 칩
    stage_html = "".join(
        f'<div class="stage"><span class="snum">{i}</span>'
        f'<span class="sname">{_esc(s.get("name",""))}</span>'
        f'<span class="sdetail">{_esc(s.get("detail",""))}</span></div>'
        + ('<div class="arrow">→</div>' if i < len(stages) else "")
        for i, s in enumerate(stages, 1)
    )

    # 발견 카드
    cards = []
    for i, c in enumerate(candidates, 1):
        f = c.finding
        loc = f.location
        ge = (f.evidence.detail or {}).get("grounded_exploit")
        cp = (f.evidence.detail or {}).get("complete_poc")
        sev = c.severity.upper()
        vcls = "ok" if f.verified else "warn"
        vtxt = "✅ 검증 확정" if f.verified else "⚠️ 미확정"
        poc_block = ""
        if ge and ge.get("confirmed"):
            poc_block = (
                '<div class="poc complete"><div class="poc-h">완성형 PoC '
                '<span class="badge-c">실측 검증</span></div>'
                f'<div class="meta">UNION <code>{_esc(ge.get("context"))}</code> · '
                f'컬럼 {_esc(ge.get("columns"))}개 · 반영 #{_esc(ge.get("reflected_column"))}</div>'
                + (f'<div class="extracted">추출 데이터: <code>{_esc(ge.get("extracted",""))[:400]}</code></div>'
                   if ge.get("extracted") else "")
                + f'<pre><code>{_esc(ge.get("curl",""))}</code></pre></div>'
            )
        elif cp and cp.get("type") == "idor":
            poc_block = (
                '<div class="poc complete"><div class="poc-h">완성형 PoC '
                '<span class="badge-c">인증 교차 접근</span></div>'
                f'<div class="meta">{_esc(cp.get("note",""))}</div>'
                f'<pre><code>{_esc(cp.get("curl",""))}</code></pre>'
                + (f'<div class="extracted">반환된 피해자 데이터: <code>{_esc(cp.get("returned",""))[:300]}</code></div>'
                   if cp.get("returned") else "") + '</div>'
            )
        elif cp and cp.get("type") == "auth_bypass":
            poc_block = (
                '<div class="poc complete"><div class="poc-h">완성형 PoC '
                '<span class="badge-c">인증 우회</span></div>'
                f'<div class="meta">{_esc(cp.get("note",""))}</div>'
                f'<pre><code>{_esc(cp.get("curl",""))}</code></pre></div>'
            )
        elif cp and cp.get("type") == "xss":
            poc_block = (
                '<div class="poc complete"><div class="poc-h">완성형 PoC '
                '<span class="badge-c">브라우저 실행</span></div>'
                f'<div class="meta">{_esc(cp.get("note",""))}</div>'
                f'<div class="extracted">브라우저에서 열기: <code>{_esc(cp.get("browser_url",""))[:200]}</code></div>'
                f'<pre><code>{_esc(cp.get("weaponized",""))}</code></pre></div>'
            )
        elif cp and cp.get("type") == "body-idor":
            poc_block = (
                '<div class="poc complete"><div class="poc-h">완성형 PoC '
                '<span class="badge-c">본문 소유자/객체참조 위조</span></div>'
                f'<div class="meta">{_esc(cp.get("note",""))}</div>'
                f'<pre><code>{_esc(cp.get("curl",""))}</code></pre></div>'
            )
        else:
            poc_block = (f'<div class="poc"><div class="poc-h">재현 PoC</div>'
                         f'<pre><code>{_esc(_probe_curl(f))}</code></pre></div>')
        evidence = ""
        if f.evidence.response_excerpt:
            evidence = (f'<div class="ev">응답 근거: '
                        f'<code>{_esc(f.evidence.response_excerpt[:220])}</code></div>')
        cards.append(
            f'<div class="card sev-{c.severity}">'
            f'<div class="card-h"><span class="num">#{i}</span>'
            f'<span class="vuln">{_esc(_VULN_KO.get(f.vuln_type, f.vuln_type))}</span>'
            f'<span class="sig">{_esc(f.signal)}</span>'
            f'<span class="sev">{_esc(sev)}</span>'
            f'<span class="verified {vcls}">{vtxt}</span></div>'
            f'<div class="loc"><code>{_esc(loc.get("method",""))} {_esc(loc.get("url",""))}</code>'
            f' · 파라미터 <code>{_esc(loc.get("param",""))}</code> · 신뢰도 {_esc(f.confidence)}</div>'
            f'{poc_block}{evidence}'
            f'<div class="rem">조치: {_esc(_REMEDIATION.get(f.vuln_type, "-"))}</div>'
            f'</div>'
        )

    # 검토 필요(near-miss) — 게이팅: LLM 트리아지가 '검토권장'한 것만. '잡음'은 제외.
    # 제외된 전건은 JSON 사이드카에 보존(감사용) → 리포트는 깨끗, 전체는 안 사라짐.
    nm_html = ""
    if near_misses:
        def _wr(nm: Any) -> bool:
            return bool(((nm.evidence.detail or {}) if nm.evidence else {}).get(
                "triage", {}).get("worth_review"))
        shown = [nm for nm in near_misses if _wr(nm)]
        dropped = len(near_misses) - len(shown)
        if shown:
            rows = []
            for j, nm in enumerate(shown, 1):
                loc = nm.location or {}
                detail = (getattr(nm.evidence, "detail", {}) or {}) if nm.evidence else {}
                nmd = detail.get("near_miss", {})
                tri = detail.get("triage", {})
                votes = _esc(tri.get("votes", "") or "-")
                guess = _esc(tri.get("guess") or _VULN_KO.get(nm.vuln_type, nm.vuln_type))
                where = f'{_esc(loc.get("method",""))} {_esc(loc.get("url",""))} ({_esc(loc.get("param",""))})'
                reaction = f'{_esc(nmd.get("base_status","?"))}→{_esc(nmd.get("status","?"))}'
                reason = _esc(tri.get("reason", ""))
                rows.append(f'<tr><td>N{j}</td><td>{votes}</td>'
                            f'<td>{guess}</td><td><code>{where}</code></td>'
                            f'<td>{reaction}</td><td>{reason}</td></tr>')
            drop_note = (f' LLM 이 잡음으로 분류한 {dropped}건은 제외(전건은 .nearmiss.json).'
                         if dropped else '')
            nm_html = (
                f'<h2 style="font-size:15px;color:var(--mut)">검토 필요 '
                f'(LLM 트리아지 {len(shown)}건 · 미확정)</h2>'
                '<div class="nm-note">⚠️ 확정 취약점이 아님. 확정 판정(증거카드+N=3 다수결+수치 백스톱, '
                '0 FP)이 확정하지 못한 반응 중 LLM 트리아지(다수결)가 검토 가치 있다 본 것. 사람이 직접 검증 대상.'
                f'{drop_note}</div>'
                '<table class="nm-tbl"><thead><tr><th>#</th><th>투표</th>'
                '<th>추정</th><th>위치</th><th>반응</th><th>사유</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table>')

    return _TEMPLATE.format(
        title=_esc(title), target=_esc(target), today=date.today().isoformat(),
        model_html=(f' · 모델 <code>{_esc(model)}</code>' if model else ''),
        total=len(candidates), verified=verified,
        stages=stage_html, cards="".join(cards), near_misses=nm_html,
        stats=stats_html,
    )


def _probe_curl(finding: Any) -> str:
    from .poc import PoCGenerator
    try:
        return PoCGenerator.build(finding).curl
    except Exception:  # noqa: BLE001
        return ""


_TEMPLATE = """<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#f6f7f9;--card:#fff;--ink:#1a1d21;--mut:#5b636b;--line:#e3e6ea;
--hi:#2563eb;--hi2:#1e40af;--code:#0f172a;--codeink:#e2e8f0;
--high:#dc2626;--med:#d97706;--low:#2563eb;}}
@media (prefers-color-scheme:dark){{:root:not([data-theme="light"]){{
--bg:#0f1216;--card:#171b21;--ink:#e6e9ee;--mut:#9aa4af;--line:#262c34;
--hi:#60a5fa;--code:#0b0e12;--codeink:#d7e0ea;}}}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Noto Sans KR",sans-serif;}}
.wrap{{max-width:980px;margin:0 auto;padding:28px 16px 60px}}
h1{{font-size:22px;margin:0 0 4px}}
.sub{{color:var(--mut);margin-bottom:20px}}
.counts{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 26px}}
.pill{{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:10px 14px}}
.nm-note{{color:var(--mut);font-size:13px;background:var(--card);border:1px solid var(--line);
border-left:3px solid var(--med);border-radius:8px;padding:10px 12px;margin:6px 0 12px}}
.nm-tbl{{width:100%;border-collapse:collapse;font-size:13px;background:var(--card);
border:1px solid var(--line);border-radius:8px;overflow:hidden}}
.nm-tbl th,.nm-tbl td{{text-align:left;padding:7px 9px;border-bottom:1px solid var(--line);
vertical-align:top}}
.nm-tbl th{{color:var(--mut);font-weight:600;background:rgba(127,127,127,.06)}}
.nm-tbl code{{font-size:12px}}
.nm-y{{color:var(--med);font-weight:700;white-space:nowrap}}
.nm-n{{color:var(--mut);white-space:nowrap}}
.pill b{{font-size:20px;color:var(--hi)}}
.flow{{display:flex;align-items:stretch;gap:6px;flex-wrap:wrap;margin:0 0 30px}}
.stage{{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:8px 12px;min-width:120px}}
.snum{{display:inline-block;width:20px;height:20px;line-height:20px;text-align:center;
background:var(--hi);color:#fff;border-radius:50%;font-size:12px;margin-right:6px}}
.sname{{font-weight:600}} .sdetail{{display:block;color:var(--mut);font-size:12px;margin-top:3px}}
.arrow{{display:flex;align-items:center;color:var(--mut);font-size:18px}}
.card{{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--line);
border-radius:12px;padding:16px 18px;margin:14px 0}}
.card.sev-high{{border-left-color:var(--high)}}
.card.sev-medium{{border-left-color:var(--med)}}
.card.sev-low{{border-left-color:var(--low)}}
.card-h{{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:8px}}
.num{{color:var(--mut)}} .vuln{{font-weight:700;font-size:16px}}
.sig{{color:var(--mut);font-size:13px}}
.sev{{margin-left:auto;font-size:12px;font-weight:700;padding:2px 8px;border-radius:6px;
background:var(--high);color:#fff}}
.card.sev-medium .sev{{background:var(--med)}} .card.sev-low .sev{{background:var(--low)}}
.verified{{font-size:12px;padding:2px 8px;border-radius:6px;border:1px solid var(--line)}}
.verified.ok{{color:#16a34a}} .verified.warn{{color:var(--med)}}
.loc{{color:var(--mut);font-size:13px;margin-bottom:10px}}
code{{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px;
background:rgba(127,127,127,.12);padding:1px 5px;border-radius:4px}}
pre{{background:var(--code);color:var(--codeink);padding:12px;border-radius:8px;
overflow-x:auto;margin:8px 0 0}} pre code{{background:none;padding:0;color:inherit}}
.poc{{margin:10px 0}} .poc-h{{font-weight:600;margin-bottom:4px}}
.poc.complete{{border:1px dashed var(--high);border-radius:8px;padding:10px 12px;
background:rgba(220,38,38,.05)}}
.badge-c{{font-size:11px;background:var(--high);color:#fff;padding:1px 7px;border-radius:5px}}
.meta,.extracted,.ev{{font-size:12.5px;color:var(--mut);margin:6px 0}}
.rem{{margin-top:10px;font-size:13px;color:var(--mut)}}
.foot{{color:var(--mut);font-size:12px;margin-top:30px;border-top:1px solid var(--line);
padding-top:14px}}
</style></head><body><div class="wrap">
<h1>{title}</h1>
<div class="sub">대상 <code>{target}</code> · 생성 {today}{model_html}</div>
<div class="counts">
<div class="pill"><b>{total}</b><br>탐지 후보</div>
<div class="pill"><b>{verified}</b><br>검증 확정</div>
</div>
<h2 style="font-size:15px;color:var(--mut)">파이프라인 · 오케스트레이티드 멀티에이전트</h2>
<div class="flow">{stages}</div>
{stats}
<h2 style="font-size:15px;color:var(--mut)">발견 (확정 · 0 FP)</h2>
{cards}
{near_misses}
<div class="foot">자동 생성 · 모든 테스트는 인가된 환경에서만 수행됨. 완성형 PoC 는 실제 응답으로
검증된 실측 결과입니다.</div>
</div></body></html>"""
