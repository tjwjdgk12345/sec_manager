"""리포트·대쉬보드 생성.

- run_export: 스캔 1회 결과 → 기계가 읽을 구조화 JSON(대쉬보드의 데이터 계약).
- dashboard: run-export JSON 하나 이상 → 집계·지표·커버리지 단일 HTML(자체완결).

per-scan 상세 서사는 src/verify/html_report.py(generate_html)가 담당하고,
여기(dashboard)는 그 위층의 집계/지표 뷰다.
"""
