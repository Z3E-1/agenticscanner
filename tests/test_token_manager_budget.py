import asyncio
import sys
from types import SimpleNamespace
from unittest.mock import AsyncMock

from agenticscanner.ai.provider import AIProvider
from agenticscanner.infra.token_manager import TokenManager


def test_lmstudio_uses_configured_four_thousand_token_context():
    provider = object.__new__(AIProvider)
    provider.config = SimpleNamespace(ai=SimpleNamespace(
        ollama_model="qwen3:20b",
        ollama_num_ctx=32768,
        lmstudio_ctx=4096,
    ))
    provider._provider_order = ["lmstudio"]
    provider._providers = {"lmstudio": object()}
    provider._rate_limiter = SimpleNamespace(can_call=lambda _name: True)

    assert provider.get_context_window(task_type="reasoning") == 4096


def test_local_context_window_is_used_for_token_budget():
    manager = TokenManager(provider="ollama", max_ctx=4096)

    assert manager.max_context == 4096
    assert manager.response_reserve == 1024
    assert manager.available == 3072


def test_lmstudio_omits_reasoning_effort_unless_explicitly_configured(monkeypatch):
    captured = {}

    class FakeChatOpenAI:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    monkeypatch.setitem(sys.modules, "langchain_openai", SimpleNamespace(ChatOpenAI=FakeChatOpenAI))
    provider = object.__new__(AIProvider)
    provider.config = SimpleNamespace(ai=SimpleNamespace(
        lmstudio_enabled=True,
        lmstudio_model="local-model",
        lmstudio_base_url="http://127.0.0.1:1234/v1",
        lmstudio_max_tokens=1024,
        lmstudio_reasoning_effort="",
    ))

    assert isinstance(provider._create_provider("lmstudio"), FakeChatOpenAI)
    assert captured["max_tokens"] == 1024
    assert "reasoning_effort" not in captured
    assert "model_kwargs" not in captured


def test_default_ollama_budget_matches_local_provider_default():
    manager = TokenManager(provider="ollama")

    assert manager.max_context == 32768
    assert manager.available == 28672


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


def test_lmstudio_normalizes_content_blocks_to_plain_text_messages():
    captured = []

    class LocalLLM:
        model_name = "local-model"

        async def ainvoke(self, messages):
            captured.extend(messages)
            return SimpleNamespace(content="done", additional_kwargs={})

    provider = object.__new__(AIProvider)
    provider._providers = {"lmstudio": LocalLLM()}
    provider._provider_order = ["lmstudio"]
    provider._rate_limiter = SimpleNamespace(
        can_call=lambda _name: True,
        record_call=lambda _name: None,
    )
    provider._call_counts = {"lmstudio": 0}
    provider._total_calls = 0
    provider._total_errors = 0
    provider._total_cached = 0

    result = asyncio.run(provider.chat(
        prompt=[{"text": "inspect "}, {"type": "text", "text": "the target"}],
        system_prompt=[{"content": "Return one action."}],
        task_type="reasoning",
    ))

    assert result == "done"
    assert [message.content for message in captured] == [
        "Return one action.", "inspect the target",
    ]
    assert all(isinstance(message.content, str) for message in captured)
