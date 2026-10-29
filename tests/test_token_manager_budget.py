import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from agenticscanner.ai.provider import AIProvider
from agenticscanner.infra.token_manager import TokenManager


def test_local_context_window_is_used_for_token_budget():
    manager = TokenManager(provider="ollama", max_ctx=4096)

    assert manager.max_context == 4096
    assert manager.response_reserve == 1024
    assert manager.available == 3072


def test_default_ollama_budget_matches_local_provider_default():
    manager = TokenManager(provider="ollama")

    assert manager.max_context == 4096
    assert manager.available == 3072


def test_provider_uses_smallest_configured_context_in_fallback_route():
    provider = object.__new__(AIProvider)
    provider.config = SimpleNamespace(ai=SimpleNamespace(
        ollama_model="qwen3:20b",
        ollama_num_ctx=4096,
        lmstudio_ctx=8192,
    ))
    provider._provider_order = ["lmstudio", "ollama"]
    provider._providers = {"lmstudio": object(), "ollama": object()}
    provider._rate_limiter = SimpleNamespace(can_call=lambda _name: True)

    assert provider.get_context_window(task_type="reasoning") == 4096


def test_cloud_only_context_uses_provider_capacity():
    provider = object.__new__(AIProvider)
    provider.config = SimpleNamespace(ai=SimpleNamespace(
        ollama_model="qwen3:20b",
        ollama_num_ctx=4096,
        lmstudio_ctx=8192,
    ))
    provider._provider_order = ["gemini"]
    provider._providers = {"gemini": object()}
    provider._rate_limiter = SimpleNamespace(can_call=lambda _name: True)

    assert provider.get_context_window(task_type="reasoning") == 1_000_000


def test_function_calling_text_response_does_not_repeat_full_chat_prompt():
    class TextOnlyLLM:
        model_name = "gemini-test"

        def bind_tools(self, _tools):
            return self

        async def ainvoke(self, _messages):
            return SimpleNamespace(content="ACTION: curl_get", tool_calls=[])

    provider = object.__new__(AIProvider)
    provider._providers = {"gemini": TextOnlyLLM()}
    provider._provider_order = ["gemini"]
    provider._rate_limiter = SimpleNamespace(
        can_call=lambda _name: True,
        record_call=lambda _name: None,
    )
    provider.chat = AsyncMock(side_effect=AssertionError("duplicate chat fallback"))

    result = asyncio.run(provider.chat_with_tools(
        prompt="full prompt",
        tools=[{"name": "curl_get"}],
        task_type="reasoning",
    ))

    assert result == {"content": "ACTION: curl_get", "tool_calls": []}
    provider.chat.assert_not_awaited()
