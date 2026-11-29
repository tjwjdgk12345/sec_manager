# -*- coding: utf-8 -*-
"""리포트에 사용 모델·오케스트레이티드 파이프라인 표기 회귀 — md/html 헤더 + run-export meta.model.
(meta.model 이 None 이라 GUI 지난-리포트 목록 모델 표기가 비던 문제 포함.)
"""
from src.core.finding import VULN_SQLI, Evidence, Finding
from src.core.triage import triage
from src.report.run_export import build_run_export
from src.verify.html_report import generate_html
from src.verify.report import ReportGenerator


def _cands():
    f = Finding(vuln_type=VULN_SQLI,
                location={"url": "http://h/login", "param": "email", "method": "POST"},
                signal="error-based", confidence=0.9, evidence=Evidence(detail={}))
    return triage([f]).candidates


def test_md_header_has_model_and_pipeline():
    md = ReportGenerator().generate(_cands(), target="http://h", model="claude-haiku-5-5")
    assert "- 모델: claude-haiku-5-5" in md
    assert "- 파이프라인: 오케스트레이티드 멀티에이전트" in md


def test_md_no_model_line_when_empty_but_pipeline_stays():
    md = ReportGenerator().generate(_cands(), target="http://h", model="")
    assert "- 모델:" not in md
    assert "- 파이프라인: 오케스트레이티드 멀티에이전트" in md


def test_html_header_has_model_and_pipeline_label():
    html = generate_html(_cands(), target="http://h", model="claude-haiku-5-5")
    assert "claude-haiku-5-5" in html and "모델" in html
    assert "파이프라인 · 오케스트레이티드 멀티에이전트" in html


def test_run_export_meta_carries_model_and_pipeline():
    exp = build_run_export(_cands(), "http://h", model="qwen2.5:7b", mode="agent")
    meta = exp["meta"]
    assert meta["model"] == "qwen2.5:7b"
    assert meta["pipeline"] == "orchestrated-multiagent"
    assert meta["mode"] == "agent"          # 기존 mode 값 불변(호환)


def test_run_export_meta_model_none_when_empty():
    exp = build_run_export(_cands(), "http://h", mode="agent")
    assert exp["meta"]["model"] is None
