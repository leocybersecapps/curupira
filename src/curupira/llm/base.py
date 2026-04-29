from typing import Protocol, runtime_checkable

from curupira.models import PrioritizedFinding


class LLMError(RuntimeError):
    """Raised when an LLM provider fails to produce a response."""


@runtime_checkable
class LLMProvider(Protocol):
    def explain(self, finding: PrioritizedFinding) -> str: ...
