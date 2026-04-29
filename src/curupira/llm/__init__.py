from collections.abc import Callable
from typing import Any

from curupira.llm.base import LLMError, LLMProvider
from curupira.llm.ollama import OllamaProvider

ProviderFactory = Callable[..., LLMProvider]

PROVIDERS: dict[str, ProviderFactory] = {
    "ollama": OllamaProvider,
}


def make_provider(name: str, **kwargs: Any) -> LLMProvider:
    factory = PROVIDERS.get(name)
    if factory is None:
        raise LLMError(
            f"Unknown LLM provider '{name}'. Supported: {', '.join(PROVIDERS)}"
        )
    cleaned = {k: v for k, v in kwargs.items() if v is not None}
    return factory(**cleaned)


__all__ = ["PROVIDERS", "LLMError", "LLMProvider", "OllamaProvider", "make_provider"]
