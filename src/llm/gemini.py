"""Gemini API 클라이언트 (PoC 생성용).

PoC 생성처럼 '설명·초안'이 필요한 레이어는 더 강한 모델이 값한다. 탐지·판정은
여전히 결정적 코드가 담당하고, Gemini 는 그 결과(증거)를 받아 풍부한 PoC 를 생성한다.

의존성 없이 REST API 를 직접 호출한다(requests). API 키는 다음 순서로 찾는다:
  1) 환경변수 GEMINI_API_KEY 또는 GOOGLE_API_KEY
  2) 프로젝트 루트의 .gemini_key 파일 (gitignore 됨)
키를 코드/깃에 넣지 않기 위함이다.
"""

from __future__ import annotations

import os
from pathlib import Path

import requests

_ENDPOINT = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"


def _grounding_sources(candidate: dict) -> list[str]:
    """candidate.groundingMetadata 에서 출처 URL 을 추출(있으면)."""
    out: list[str] = []
    meta = candidate.get("groundingMetadata") or {}
    for chunk in meta.get("groundingChunks", []) or []:
        uri = (chunk.get("web") or {}).get("uri")
        if uri:
            out.append(uri)
    return out


def load_api_key() -> str | None:
    key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if key:
        return key.strip()
    f = Path(__file__).resolve().parents[2] / ".gemini_key"
    if f.exists():
        return f.read_text(encoding="utf-8").strip() or None
    return None


class GeminiClient:
    def __init__(
        self,
        model: str = "gemini-2.0-flash",
        api_key: str | None = None,
        timeout: int = 60,
    ) -> None:
        self.model = model
        self.api_key = api_key or load_api_key()
        self.timeout = timeout

    def is_available(self) -> bool:
        return bool(self.api_key)

    def generate(self, prompt: str, system: str | None = None,
                 temperature: float = 0.3, use_search: bool = False) -> str:
        """프롬프트를 보내 생성된 텍스트를 반환. use_search=True 면 Google Search 그라운딩."""
        return self.generate_grounded(prompt, system, temperature, use_search)[0]

    def generate_grounded(
        self, prompt: str, system: str | None = None,
        temperature: float = 0.3, use_search: bool = False,
    ) -> tuple[str, list[str]]:
        """생성 텍스트와 (검색 그라운딩 시) 출처 URL 목록을 함께 반환.

        use_search=True 면 google_search 도구를 붙여 Gemini 가 최신 웹 정보를
        근거로 답하게 한다 (OT 9-10주: '검색 결과' 활용). 출처는 groundingMetadata 에서 추출.
        """
        if not self.api_key:
            raise RuntimeError(
                "Gemini API 키가 없습니다. 환경변수 GEMINI_API_KEY 를 설정하거나 "
                "프로젝트 루트에 .gemini_key 파일을 두세요."
            )
        body: dict = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": temperature},
        }
        if system:
            body["systemInstruction"] = {"parts": [{"text": system}]}
        if use_search:
            body["tools"] = [{"google_search": {}}]  # Gemini 2.x Google Search 그라운딩

        url = _ENDPOINT.format(model=self.model)
        resp = requests.post(
            url, params={"key": self.api_key}, json=body, timeout=self.timeout
        )
        resp.raise_for_status()
        data = resp.json()
        try:
            cand = data["candidates"][0]
            text = cand["content"]["parts"][0]["text"]
        except (KeyError, IndexError):
            return f"(생성 실패: {data.get('promptFeedback', data)})", []
        return text, _grounding_sources(cand)
