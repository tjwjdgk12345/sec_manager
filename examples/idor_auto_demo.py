"""IDOR 자동화 데모: 제공된 두 계정으로 자동 로그인 → 토큰 추출 → IDOR 자동 검사.

기존 idor_detect_demo 는 토큰/ID 를 수동으로 넣었지만, 여기서는 AuthHarness 가
로그인 엔드포인트로 두 계정을 로그인해 **토큰과 소유 id 를 자동 추출**하고
IDORTarget 을 자동 구성한다. 수동 자격 주입 없음.

자체 포함: 로컬 취약/안전 서버를 띄워 오프라인·결정적으로 검증.
  /api/profile/{id}      → 소유권 검사 없음 (IDOR 취약)
  /api/profile_safe/{id} → 토큰 소유자만 (안전)

실행:  python examples/idor_auto_demo.py
"""

from __future__ import annotations

import sys
import threading
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.vuln_test_server import Handler, QuietServer  # noqa: E402
from src.recon.auth import auto_idor_findings, login_http  # noqa: E402


def main() -> None:
    port = 8795
    server = QuietServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    print(f"로컬 테스트 서버 기동: {base}")

    try:
        # 1) 제공된 두 테스트 계정으로 자동 로그인 → 토큰/소유 id 추출
        print("\n[1] 두 계정 자동 로그인 (토큰/소유 id 추출)")
        attacker = login_http(f"{base}/api/login", "alice@example.com", "pw-alice")
        victim = login_http(f"{base}/api/login", "bob@example.com", "pw-bob")
        if not (attacker and victim):
            print("    로그인 실패"); return
        print(f"    공격자 A: {attacker.email} token={attacker.token} owned_id={attacker.owned_id}")
        print(f"    피해자 B: {victim.email} token={victim.token} owned_id={victim.owned_id}")

        # 2) IDOR 자동 검사 (수동 토큰/ID 주입 없음)
        print("\n[2] IDOR 자동 검사 (path_id 엔드포인트)")
        for label, tpl in [("취약(소유권 검사 없음)", f"{base}/api/profile/{{id}}"),
                           ("안전(소유권 검사)", f"{base}/api/profile_safe/{{id}}")]:
            findings = auto_idor_findings([tpl], attacker, victim)
            print(f"\n  [{label}] {tpl}")
            if not findings:
                print("    ▷ IDOR 신호 없음 (안전/오탐 아님)")
            for f in findings:
                print(f"    ▶ {f.summary_line()}")
                print(f"      상세: {f.evidence.detail}")
    finally:
        server.shutdown()

    print("\n요약: AuthHarness 가 두 계정을 자동 로그인해 토큰을 뽑고, 공격자 A 가 "
          "피해자 B 프로필에 접근되는지(IDOR) 자동 검사.")


if __name__ == "__main__":
    main()
