import os
from typing import Any

import httpx

from curupira.llm.base import LLMError
from curupira.llm.prompts import build_prompt
from curupira.models import PrioritizedFinding

DEFAULT_BASE_URL = "http://localhost:11434"
DEFAULT_MODEL = "llama3.1:8b"
HTTP_TIMEOUT = 120.0


class OllamaProvider:
    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        temperature: float = 0.2,
        timeout: float = HTTP_TIMEOUT,
    ) -> None:
        self.model = model or os.getenv("CURUPIRA_LLM_MODEL") or DEFAULT_MODEL
        resolved_url = base_url or os.getenv("CURUPIRA_OLLAMA_URL") or DEFAULT_BASE_URL
        self.base_url = resolved_url.rstrip("/")
        self.temperature = temperature
        self.timeout = timeout

    def explain(self, finding: PrioritizedFinding) -> str:
        prompt = build_prompt(finding)
        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(
                    f"{self.base_url}/api/generate",
                    json={
                        "model": self.model,
                        "prompt": prompt,
                        "stream": False,
                        "options": {"temperature": self.temperature},
                    },
                )
                resp.raise_for_status()
                data: dict[str, Any] = resp.json()
        except httpx.HTTPError as exc:
            raise LLMError(
                f"Ollama request to {self.base_url} (model={self.model}) failed: {exc}"
            ) from exc
        return str(data.get("response", "")).strip()
