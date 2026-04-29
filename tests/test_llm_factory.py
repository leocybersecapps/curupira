import pytest

from curupira.llm import LLMError, OllamaProvider, make_provider


def test_make_provider_returns_ollama():
    provider = make_provider("ollama", model="test", base_url="http://example:11434")
    assert isinstance(provider, OllamaProvider)
    assert provider.model == "test"
    assert provider.base_url == "http://example:11434"


def test_make_provider_strips_trailing_slash():
    provider = make_provider("ollama", base_url="http://example:11434/")
    assert provider.base_url == "http://example:11434"


def test_make_provider_uses_defaults_when_none():
    provider = make_provider("ollama")
    assert provider.model
    assert provider.base_url


def test_make_provider_ignores_none_kwargs():
    provider = make_provider("ollama", model=None, base_url=None)
    assert provider.model
    assert provider.base_url


def test_unknown_provider_raises():
    with pytest.raises(LLMError):
        make_provider("unknown-provider")


def test_provider_reads_env_when_no_args(monkeypatch):
    monkeypatch.setenv("CURUPIRA_LLM_MODEL", "env-model")
    monkeypatch.setenv("CURUPIRA_OLLAMA_URL", "http://env-host:9999")
    provider = make_provider("ollama")
    assert provider.model == "env-model"
    assert provider.base_url == "http://env-host:9999"
