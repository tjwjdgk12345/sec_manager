"""GuidedSQLiAgent — SQLi 하이브리드 오케스트레이터(범용 GuidedAgent + sqli_spec 래퍼).

구조·불변식은 guided.py(GuidedAgent) 와 guided_specs.py(sqli_spec) 참조. 이 파일은
기존 호출부·테스트 호환을 위한 얇은 래퍼다. 라이브 검증: 주스숍 search 5/5, redirect FP 0/2.
"""

from __future__ import annotations

from typing import Any, Callable

from .guided import GuidedAgent, GuidedResult  # noqa: F401  (재노출)
from .guided_specs import sqli_spec

MeasureFn = Callable[[str], dict]


class GuidedSQLiAgent:
    """SQLi 전용 진입점 — measure_fn(value)→관측 을 주면 GuidedAgent 로 위임."""

    def __init__(self, client: Any, measure_fn: MeasureFn, base_value: str = "1",
                 max_steps: int = 6, verbose: bool = False) -> None:
        self._agent = GuidedAgent(client, sqli_spec(measure_fn, base_value),
                                  max_steps=max_steps, verbose=verbose)

    def run(self) -> GuidedResult:
        return self._agent.run()
