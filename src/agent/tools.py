"""Agent가 호출할 수 있는 도구(tool) 정의와 레지스트리.

각 도구는:
  - name        : 모델이 부르는 이름
  - description : 언제 쓰는지 (모델이 선택 근거로 사용)
  - parameters  : JSON Schema 형태의 인자 스펙
  - fn          : 실제 실행 함수 (**kwargs 로 인자 전달)

register()로 등록하면 to_ollama_schema()가 Ollama/OpenAI 호환 tools 배열을 만든다.
이 구조는 이후 PageExplorer/NetworkCollector/각 Detector를 도구로 붙일 때 그대로 재사용한다.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    fn: Callable[..., Any]

    def to_schema(self) -> dict[str, Any]:
        """Ollama/OpenAI 호환 function-tool 스키마."""
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(
        self,
        name: str,
        description: str,
        parameters: dict[str, Any],
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """데코레이터로 도구 등록."""

        def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
            self._tools[name] = Tool(name, description, parameters, fn)
            return fn

        return deco

    def add(self, tool: Tool) -> None:
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def to_schemas(self) -> list[dict[str, Any]]:
        return [t.to_schema() for t in self._tools.values()]

    def call(self, name: str, arguments: dict[str, Any]) -> Any:
        tool = self._tools.get(name)
        if tool is None:
            raise KeyError(f"등록되지 않은 도구: {name!r}")
        import time
        depth = getattr(self, "_t_depth", 0)   # 중첩(scan_cluster→scan_sqli)은 바깥에만 귀속
        t0 = time.monotonic() if depth == 0 else None
        self._t_depth = depth + 1
        try:
            return tool.fn(**arguments)
        finally:
            self._t_depth = depth
            if t0 is not None:
                tm = getattr(self, "_timing", None)
                if tm is None:
                    tm = self._timing = {}
                rec = tm.setdefault(name, [0, 0.0])
                rec[0] += 1
                rec[1] += time.monotonic() - t0

    def merge(self, other: "ToolRegistry") -> "ToolRegistry":
        """다른 레지스트리의 도구들을 이 레지스트리에 합친다 (정찰+탐지 결합 등)."""
        self._tools.update(other._tools)
        return self

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)


# --- 1주차 최소 예제 도구 ---------------------------------------------------

def build_example_registry() -> ToolRegistry:
    """LLM이 도구 하나를 호출하고 결과를 받는 최소 루프용 예제 도구 모음."""
    registry = ToolRegistry()

    @registry.register(
        name="reflect_probe",
        description=(
            "주어진 문자열이 그대로 반사되는지 확인하는 모의 프로브. "
            "실제 XSS 반사 탐지의 축소판으로, 입력 마커가 이스케이프 없이 "
            "되돌아오면 reflected=true 를 돌려준다."
        ),
        parameters={
            "type": "object",
            "properties": {
                "payload": {
                    "type": "string",
                    "description": "반사 여부를 확인할 마커 문자열",
                }
            },
            "required": ["payload"],
        },
    )
    def reflect_probe(payload: str) -> dict[str, Any]:
        # 모의 대상: '<' 를 이스케이프하지 않고 그대로 되돌려주는 취약한 서버라고 가정
        reflected = "<" in payload  # 데모용 규칙
        return {
            "payload": payload,
            "reflected": reflected,
            "context": "html_body",
            "note": "데모용 모의 응답 (실제 HTTP 요청 아님)",
        }

    return registry


# --- 정찰(recon) 도구: PageExplorer 를 Agent 도구로 노출 ----------------------

def build_recon_registry(session: Any, login_config: Any = None) -> ToolRegistry:
    """실제 브라우저 세션 위에서 페이지 구조를 탐색하는 도구 모음.

    Agent가 목표(예: "이 사이트의 입력 지점을 파악해줘")에 맞춰
    explore_site 를 호출하면, 요약된 사이트 구조/엔드포인트/폼을 돌려준다.
    반환 형식은 탐지기 입력으로 바로 쓸 수 있도록 요약 위주로 구성한다.

    login_config(LoginConfig)를 주면 `login` 도구도 등록된다. 인증이 필요한
    페이지를 탐색하기 전에 Agent가 이 도구를 먼저 호출하도록 한다.
    자격증명은 이 클로저에만 담기고 LLM 에는 노출되지 않는다(도구 인자 없음).
    """
    from ..browser.explorer import PageExplorer  # 지연 임포트(순환/선택 의존)

    registry = ToolRegistry()

    if login_config is not None:

        @registry.register(
            name="login",
            description=(
                "대상 사이트에 미리 설정된 테스트 계정으로 로그인한다. "
                "인증이 필요한(로그인 후에만 보이는) 페이지를 탐색하기 전에 "
                "반드시 이 도구를 먼저 호출한다. 인자는 필요 없다."
            ),
            parameters={"type": "object", "properties": {}},
        )
        def login() -> dict[str, Any]:
            session.login_form(**login_config.as_login_kwargs())
            ok = True
            if login_config.success_selector:
                try:
                    session.wait_for(login_config.success_selector, timeout=10)
                except Exception:  # noqa: BLE001
                    ok = False
            return {"logged_in": ok, "current_url": session.current_url()}

    @registry.register(
        name="explore_site",
        description=(
            "허용된 테스트 사이트의 페이지 구조를 탐색한다. 시작 URL에서 동일 호스트 "
            "링크를 따라가며 각 페이지의 폼·입력 필드·엔드포인트를 수집해 요약을 돌려준다. "
            "어떤 입력 지점(파라미터/폼)이 있는지 파악해 다음 탐지 단계를 계획할 때 사용한다."
        ),
        parameters={
            "type": "object",
            "properties": {
                "seed_url": {"type": "string", "description": "탐색 시작 URL"},
                "max_depth": {
                    "type": "integer",
                    "description": "링크를 따라갈 최대 깊이 (기본 2)",
                },
                "max_pages": {
                    "type": "integer",
                    "description": "방문할 최대 페이지 수 (기본 20)",
                },
            },
            "required": ["seed_url"],
        },
    )
    def explore_site(
        seed_url: str, max_depth: int = 2, max_pages: int = 20
    ) -> dict[str, Any]:
        explorer = PageExplorer(
            session, max_depth=max_depth, max_pages=max_pages,
            keep_fragment=None, verbose=False     # SPA 자동감지(시드에 '#/' 보이면 ON)
        )
        result = explorer.crawl(seed_url)
        # 모델에 넘길 때는 토큰을 아끼기 위해 요약 + 엔드포인트 + 폼 위치만 전달
        return {
            "summary": result.summary(),
            "endpoints": result.endpoints(),
            "forms": result.all_forms(),
        }

    return registry


# --- 탐지(detector) 도구: 실제 취약점 탐지기를 Agent 도구로 노출 -----------------

def build_detector_registry(session: Any) -> ToolRegistry:
    """탐지기를 Agent 도구로 노출한다.

    Agent 가 정찰로 찾은 입력 지점(파라미터)에 대해 scan_xss 를 호출하면,
    실제 브라우저로 페이로드를 주입해 반사형 XSS 여부를 판정하고 Finding 요약을 돌려준다.
    """
    from ..detectors.base import InjectionTarget  # 지연 임포트
    from ..detectors.sqli import SQLiDetector
    from ..detectors.xss import XSSDetector

    registry = ToolRegistry()

    @registry.register(
        name="scan_xss",
        description=(
            "허용된 테스트 사이트의 특정 입력 지점에 반사형 XSS 취약점이 있는지 검사한다. "
            "URL 과 파라미터 이름을 주면 실제 브라우저로 페이로드를 주입해 "
            "스크립트 실행/DOM 파싱 여부로 판정하고, 취약하면 근거와 함께 결과를 돌려준다."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "검사할 대상 URL"},
                "param": {"type": "string", "description": "주입할 쿼리 파라미터 이름"},
            },
            "required": ["url", "param"],
        },
    )
    def scan_xss(url: str, param: str) -> dict[str, Any]:
        det = XSSDetector()
        target = InjectionTarget(url=url, param=param, method="GET", kind="query")
        findings = det.run(session, target)
        if not findings:
            return {"vulnerable": False, "note": "반사형 XSS 신호 없음"}
        f = findings[0]
        return {
            "vulnerable": f.signal in ("reflected-executed", "reflected-parsed"),
            "signal": f.signal,
            "confidence": f.confidence,
            "evidence": f.evidence.detail,
        }

    @registry.register(
        name="scan_sqli",
        description=(
            "허용된 테스트 사이트의 특정 쿼리 파라미터에 SQL Injection 취약점이 있는지 "
            "검사한다. 원본 요청과 변형 요청을 비교해 오류/불리언/시간 기반 신호로 판정한다."
        ),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "검사할 대상 URL"},
                "param": {"type": "string", "description": "검사할 쿼리 파라미터 이름"},
            },
            "required": ["url", "param"],
        },
    )
    def scan_sqli(url: str, param: str) -> dict[str, Any]:
        det = SQLiDetector()
        target = InjectionTarget(url=url, param=param, method="GET", kind="query")
        findings = det.run(session, target)
        if not findings:
            return {"vulnerable": False, "note": "SQLi 신호 없음"}
        f = findings[0]
        return {
            "vulnerable": True,
            "signal": f.signal,
            "confidence": f.confidence,
            "evidence": f.evidence.detail,
        }

    return registry
