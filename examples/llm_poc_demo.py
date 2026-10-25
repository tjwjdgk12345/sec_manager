"""LLM(Gemini) 기반 PoC 생성 데모.

결정적 탐지기로 취약점을 확인한 뒤, Gemini 로 풍부한 PoC 문서(설명·완성형 초안·
영향·조치)를 생성한다. 생성물은 사람 검토용 초안이며 자동 실행하지 않는다.

사전: Gemini API 키를 아래 중 하나로 제공 (채팅에 붙여넣지 말 것):
  - 환경변수:  set GEMINI_API_KEY=...   (Windows, 현재 셸)
               setx GEMINI_API_KEY ...  (영구, 새 셸부터)
  - 파일:      프로젝트 루트에 .gemini_key 파일에 키만 한 줄 (gitignore 됨)

실행:
    python examples/llm_poc_demo.py --url "http://localhost:3000/rest/products/search?q=apple" --param q
    python examples/llm_poc_demo.py   # 기본: 로컬 취약 서버 대상
"""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
except Exception:
    pass

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.detectors.base import InjectionTarget  # noqa: E402
from src.detectors.sqli import SQLiDetector  # noqa: E402
from src.verify.llm_poc import LLMPoCGenerator  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="LLM PoC 생성 데모 (Gemini 또는 로컬 qwen)")
    parser.add_argument("--url", help="대상 URL (미지정 시 로컬 서버)")
    parser.add_argument("--param", default="q")
    parser.add_argument("--out", default="reports/llm_poc.md")
    args = parser.parse_args()

    gen = LLMPoCGenerator()  # Gemini 키 있으면 Gemini, 없으면 로컬 qwen 자동 선택
    if not gen.available():
        print("[오류] 사용 가능한 LLM 백엔드가 없습니다.")
        print("  로컬 qwen: Ollama 실행 + `ollama pull qwen2.5:7b`")
        print("  또는 Gemini: 환경변수 GEMINI_API_KEY / 루트 .gemini_key 파일")
        sys.exit(1)
    print(f"PoC 생성 백엔드: {gen.backend()}")

    server = None
    if args.url:
        url, param = args.url, args.param
    else:
        from examples.vuln_test_server import Handler, QuietServer
        server = QuietServer(("127.0.0.1", 8763), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url, param = "http://127.0.0.1:8763/product?id=1", "id"
        print("로컬 테스트 서버 기동")

    try:
        print(f"[1] 탐지: {url} ({param})")
        det = SQLiDetector(try_time_based=False)
        findings = det.run(None, InjectionTarget(url=url, param=param, kind="query"))
        if not findings:
            print("    취약점 신호 없음 — 종료")
            return
        f = findings[0]
        print(f"    확인: {f.summary_line()}")

        print(f"[2] {gen.backend()} 로 PoC 생성")
        md = gen.generate(f)
    finally:
        if server is not None:
            server.shutdown()

    print("\n" + "=" * 56)
    print(md)
    print("=" * 56)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    print(f"\n저장: {out}")
    print("주의: 생성된 PoC 는 사람 검토용 초안입니다. 허용된 환경에서만, 비파괴로 사용하세요.")


if __name__ == "__main__":
    main()
