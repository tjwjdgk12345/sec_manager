"""LLM 기반 PoC 생성 (Gemini) — 결정적 재현 위에 풍부한 설명·초안을 얹는다.

결정적 PoCGenerator 는 '검증된 재현(curl)'을 만든다(증거). 이 모듈은 그 Finding 과
재현을 **실제 증거로 근거 제시**하며 Gemini 에게 다음을 생성하게 한다:
  1) 취약점 설명 (왜 취약하고 어떻게 동작하는지)
  2) 완성형 PoC 초안 (권한 있는 테스트 환경 기준, 비파괴)
  3) 영향(무엇을 할 수 있나)
  4) 조치 방안

안전 원칙:
  - 생성물은 **사람 검토용 초안**이다. 자동 실행하지 않는다.
  - 모델이 지어내지 않도록 실제 payload/응답 증거를 프롬프트에 넣고,
    "증거에 없는 건 추측으로 표시하라"고 지시한다.
  - 허용된 테스트 대상(예: 로컬 Juice Shop)에 한정됨을 명시한다.
"""

from __future__ import annotations

import json
from typing import Any

from ..core.finding import Finding
from ..llm.gemini import GeminiClient
from .poc import PoCGenerator


def _default_client() -> Any:
    """PoC 생성 백엔드 자동 선택: Gemini 키 있으면 Gemini, 없으면 로컬 qwen(Ollama).

    둘 다 `generate(prompt, system=...)` 인터페이스를 제공하므로 생성 코드는 동일하다.
    """
    gem = GeminiClient()
    if gem.is_available():
        return gem
    from ..llm.client import OllamaClient
    return OllamaClient()

_SYSTEM = (
    "너는 웹 보안 전문가다. 주어진 '이미 확인된 취약점'과 그 재현 증거를 바탕으로, "
    "권한 있는 테스트 환경(사용자 소유의 취약 실습 앱)에서 쓸 PoC 문서를 작성한다. "
    "증거에 근거해 사실만 쓰고, 추정은 '추정:'으로 표시한다. 파괴적 행위(데이터 삭제 등)는 "
    "제안하지 않는다. 출력은 한국어 Markdown 이다."
)

_TEMPLATE = """## 확인된 취약점 (탐지기 결과)
- 유형: {vuln_type}
- 위치: {method} {url} (파라미터: {param})
- 신호: {signal} / 신뢰도: {confidence}
- 성공한 payload: `{payload}`
- 재현 명령(결정적): `{curl}`
- 증거(요청): {req}
- 증거(응답 발췌): {resp}
- 증거(상세): {detail}

위 '실제 증거'만을 근거로 다음을 작성하라. 증거에 없는 값(테이블명·컬럼 등)은
구체적 값을 지어내지 말고 '추정:' 또는 플레이스홀더로 표시하라.

1. **취약점 설명** — 왜 취약하며 어떻게 동작하는지 (2~4문장)
2. **완성형 PoC 초안** — 이 취약점을 실제로 활용하는 다음 단계(예: {next_step}).
   권한 있는 테스트 환경 기준, 비파괴. 실행 가능한 명령/코드 형태로.
3. **영향** — 공격자가 얻을 수 있는 것
4. **조치 방안** — 구체적 수정 방법
"""

_NEXT_STEP = {
    "sqli": "UNION 기반으로 컬럼 수를 맞춰 데이터 열람(DB/테이블 열거)",
    "xss": "세션 토큰 등을 외부로 보내는 스크립트(테스트용 수집 엔드포인트)",
    "idor": "식별자를 열거해 접근 가능한 객체 범위 확인",
}


class LLMPoCGenerator:
    """LLM 으로 Finding → 풍부한 PoC Markdown 생성.

    백엔드는 Gemini(키 있을 때) 또는 로컬 qwen(Ollama) 둘 다 지원한다
    (둘 다 generate(prompt, system) 제공). client 미지정 시 자동 선택.
    """

    def __init__(self, client: Any = None) -> None:
        self.client = client or _default_client()

    def available(self) -> bool:
        try:
            return self.client.is_available()
        except Exception:  # noqa: BLE001
            return False

    def backend(self) -> str:
        return type(self.client).__name__

    def generate(self, finding: Finding) -> str:
        poc = PoCGenerator.build(finding)
        loc = finding.location
        ev = finding.evidence
        prompt = _TEMPLATE.format(
            vuln_type=finding.vuln_type,
            method=loc.get("method", ""),
            url=loc.get("url", ""),
            param=loc.get("param", ""),
            signal=finding.signal,
            confidence=finding.confidence,
            payload=poc.payload,
            curl=poc.curl,
            req=ev.request,
            resp=(ev.response_excerpt or "")[:300],
            detail=json.dumps(ev.detail, ensure_ascii=False)[:500],
            next_step=_NEXT_STEP.get(finding.vuln_type, "취약점 활용 단계"),
        )
        return self.client.generate(prompt, system=_SYSTEM)
