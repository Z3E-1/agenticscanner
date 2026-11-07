import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from agenticscanner.ai.provider import AIProvider


def make_provider(monkeypatch, models):
    monkeypatch.setattr(AIProvider, "_initialize_providers", lambda self: None)
    provider = AIProvider()
    provider._providers = models
    provider._provider_order = list(models)
    provider._get_route_order = lambda task: list(models)
    return provider


@pytest.mark.parametrize("status", [401, 403])
def test_rejected_access_is_not_retried_across_tool_and_text_calls(monkeypatch, status):
    error = RuntimeError("access denied")
    error.status_code = status
    bad = SimpleNamespace(model_name="model", ainvoke=AsyncMock(side_effect=error))
    bad.bind_tools = lambda tools: bad
    good = SimpleNamespace(model_name="model", ainvoke=AsyncMock(return_value=SimpleNamespace(content="ok")))
    provider = make_provider(monkeypatch, {"gemini": bad, "ollama": good})
    async def run():
        assert (await provider.chat_with_tools("test", tools=[{"name": "tool"}]))["content"] == "ok"
        assert await provider.chat("test", provider="gemini") == "ok"
    asyncio.run(run())
    assert bad.ainvoke.await_count == 1


def test_transient_server_failure_remains_retryable(monkeypatch):
    error = RuntimeError("temporary")
    error.status_code = 503
    model = SimpleNamespace(model_name="model", ainvoke=AsyncMock(side_effect=[error, SimpleNamespace(content="ok")]))
    provider = make_provider(monkeypatch, {"ollama": model})
    async def run():
        with pytest.raises(RuntimeError, match="All AI providers failed"):
            await provider.chat("test")
        assert await provider.chat("test") == "ok"
    asyncio.run(run())


def test_local_provider_honors_caller_timeout(monkeypatch):
    model = SimpleNamespace(model_name="model", ainvoke=AsyncMock())
    provider = make_provider(monkeypatch, {"lmstudio": model})
    async def wait_for(coro, timeout):
        coro.close()
        assert timeout == 7
        raise asyncio.TimeoutError
    monkeypatch.setattr(asyncio, "wait_for", wait_for)
    with pytest.raises(RuntimeError, match="timeout 7s"):
        asyncio.run(provider.chat("test", timeout=7))
