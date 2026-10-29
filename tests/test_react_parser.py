"""Robustness tests for the ReAct parser (_parse_ai_response) against the MALFORMED output a small
local model (gpt-oss-20b) actually emits: tool name glued to its JSON, a bare single-char "tool",
nested/brace-containing ACTION_INPUT, and SQLi payloads whose core character is an apostrophe.

These guard the four fixes:
  P1 balanced-brace ACTION_INPUT scan (not the old non-greedy `{.*?}` that truncated nested JSON),
  P2 strict-JSON-first parsing (the old `'`→`"` swap corrupted apostrophes in SQLi payloads),
  P3 rejection of junk/invalid tool tokens (a bare "S" burned a whole iteration),
  P4 glued `ACTION: tool{json}` split + correct offset (not response.index of the name in THOUGHT).
"""
import asyncio
import sys
from unittest.mock import MagicMock

# Stub heavy optional deps so agentic_pentest imports cleanly (mirrors test_web_hardening).
for _m in ("playwright", "playwright.sync_api", "jwt", "requests"):
    sys.modules.setdefault(_m, MagicMock())

import pytest  # noqa: E402
from agenticscanner.agents.agentic_pentest import AgenticPentestEngine  # noqa: E402

E = AgenticPentestEngine  # _parse_ai_response + _balanced_json + _loads_loose use no instance state


def _parse(resp):
    eng = object.__new__(AgenticPentestEngine)
    return eng._parse_ai_response(resp)


def test_normal_parse():
    t, a, ai = _parse('THOUGHT: look at the login\nACTION: sqli_test\nACTION_INPUT: {"url": "http://t/?id=1", "param": "id"}')
    assert a == "sqli_test"
    assert ai == {"url": "http://t/?id=1", "param": "id"}
    assert "login" in t


def test_p1_nested_json_not_truncated():
    # The old non-greedy {.*?} stopped at the first '}', corrupting a nested multi_tool batch.
    resp = ('ACTION: multi_tool\n'
            'ACTION_INPUT: {"tools":[{"tool":"xss_test","args":{"url":"u1"}},{"tool":"lfi_test","args":{"url":"u2"}}]}')
    _, a, ai = _parse(resp)
    assert a == "multi_tool"
    assert isinstance(ai.get("tools"), list) and len(ai["tools"]) == 2
    assert ai["tools"][1]["tool"] == "lfi_test"


def test_p2_sqli_apostrophe_preserved():
    # The apostrophe IS the SQLi payload — it must survive parsing verbatim.
    resp = 'ACTION: sqli_test\nACTION_INPUT: {"url": "http://t/?id=1", "payload": "1\' OR \'1\'=\'1"}'
    _, a, ai = _parse(resp)
    assert a == "sqli_test"
    assert ai["payload"] == "1' OR '1'='1"


def test_p2_braces_inside_string_value():
    # An SSTI payload with braces inside a JSON string must not end the balanced scan early.
    resp = 'ACTION: ssti_test\nACTION_INPUT: {"url": "http://t/", "payload": "{{7*7}}"}'
    _, a, ai = _parse(resp)
    assert a == "ssti_test"
    assert ai["payload"] == "{{7*7}}"


def test_p3_bare_single_char_tool_rejected():
    # A stray "ACTION: S" must NOT become a tool (it wasted a whole iteration as "Unknown tool: S").
    _, a, ai = _parse("THOUGHT: I will stop now\nACTION: S\nACTION_INPUT: {}")
    assert a == ""


def test_p3_valid_short_tool_accepted():
    # Real tools are >=3 chars lowercase snake_case — they must still parse.
    _, a, _ = _parse('ACTION: login\nACTION_INPUT: {"url": "http://t/login"}')
    assert a == "login"


def test_p4_glued_action_json_split():
    # 20b often glues the JSON to the tool name on the ACTION line.
    _, a, ai = _parse('ACTION: ssrf_test{"url":"http://t/?x=1","param":"x"}')
    assert a == "ssrf_test"
    assert ai == {"url": "http://t/?x=1", "param": "x"}


def test_p4_tool_name_mentioned_in_thought_first():
    # The balanced scan must anchor to the ACTION line, not an earlier mention of the name/brace
    # inside THOUGHT (the old response.index(raw_action) could start at the wrong offset).
    resp = ('THOUGHT: I considered ssrf_test earlier with {"foo":"bar"} but will run it now\n'
            'ACTION: ssrf_test\nACTION_INPUT: {"url":"http://real/","param":"u"}')
    _, a, ai = _parse(resp)
    assert a == "ssrf_test"
    assert ai == {"url": "http://real/", "param": "u"}


def test_balanced_json_helper():
    assert E._balanced_json('x {"a":{"b":1}} y', 0) == '{"a":{"b":1}}'
    assert E._balanced_json('no braces', 0) == ""
    # a brace inside a string value does not close the object early
    assert E._balanced_json('{"p":"a}b"}', 0) == '{"p":"a}b"}'


def test_loads_loose_trailing_comma_and_strict_first():
    assert E._loads_loose('{"a":1,}') == {"a": 1}
    # strict parse first → apostrophes in values are untouched
    assert E._loads_loose('{"p":"1\' OR \'1\'=\'1"}') == {"p": "1' OR '1'='1"}


def test_ai_think_parses_text_from_function_call_response_without_second_full_prompt():
    class FakeAI:
        def __init__(self):
            self.chat_calls = 0

        async def chat_with_tools(self, **kwargs):
            return {
                "content": 'THOUGHT: inspect the page\nACTION: curl_get\nACTION_INPUT: {"url":"http://target.test/"}',
                "tool_calls": [],
            }

        async def chat(self, **kwargs):
            self.chat_calls += 1
            return ""

    engine = object.__new__(AgenticPentestEngine)
    engine.ai = FakeAI()
    engine._build_prompt = lambda: "large prompt"
    engine._token_mgr = None

    thought, action, action_input = asyncio.run(engine._ai_think())

    assert action == "curl_get"
    assert action_input == {"url": "http://target.test/"}
    assert "inspect the page" in thought
    assert engine.ai.chat_calls == 0


def test_ai_think_uses_compact_retry_after_unparseable_function_call_response():
    class FakeAI:
        def __init__(self):
            self.chat_prompt = None

        async def chat_with_tools(self, **kwargs):
            return {"content": "I will inspect the target now.", "tool_calls": []}

        async def chat(self, **kwargs):
            self.chat_prompt = kwargs["prompt"]
            return 'THOUGHT: inspect the target\nACTION: curl_get\nACTION_INPUT: {"url":"http://target.test/"}'

    engine = object.__new__(AgenticPentestEngine)
    engine.ai = FakeAI()
    engine._build_prompt = lambda: "x" * 10000
    engine._token_mgr = None
    engine.target = "http://target.test"

    _, action, action_input = asyncio.run(engine._ai_think())

    assert action == "curl_get"
    assert action_input == {"url": "http://target.test/"}
    assert len(engine.ai.chat_prompt) < 2000
    assert "PREVIOUS RESPONSE" in engine.ai.chat_prompt
