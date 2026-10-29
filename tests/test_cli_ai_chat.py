from agenticscanner.cli import (
    _ai_chat_router_response,
    _build_ai_chat_prompt,
    _execute_ai_chat_tool,
    _infer_ai_chat_tool_decision,
    _parse_ai_chat_tool_decision,
    _remember_ai_chat_turn,
)


def test_ai_chat_prompt_includes_recent_conversation_and_current_question():
    history = [
        ("sana merhaba dedim mesajım geldiyse selam de", "Merhaba, mesajın geldi."),
        ("naber", "İyiyim, teşekkürler!"),
    ]

    prompt = _build_ai_chat_prompt(history, "Demin sana hangi mesajları attım?", "192.168.190.131")

    assert "User: naber" in prompt
    assert "Assistant: İyiyim, teşekkürler!" in prompt
    assert "Demin sana hangi mesajları attım?" in prompt
    assert "192.168.190.131" in prompt


def test_ai_chat_history_is_bounded_and_truncates_turns():
    history = []
    for i in range(12):
        _remember_ai_chat_turn(history, f"user-{i}" * 300, f"assistant-{i}" * 500)

    assert len(history) == 10
    assert history[0][0].startswith("user-2")
    assert len(history[-1][0]) == 1000
    assert len(history[-1][1]) == 1500


def test_ai_chat_prompt_does_not_assume_ssh_operating_system():
    prompt = _build_ai_chat_prompt([], "hello", "192.168.190.131", True, True)

    assert "operating system is not implied" in prompt
    assert "Kali" not in prompt
    assert "SSH executor status: configured; connected." in prompt
    assert "test_ssh_connection checks" in prompt


def test_ai_chat_prompt_does_not_claim_ssh_is_available_when_unconfigured():
    prompt = _build_ai_chat_prompt([], "makineye bağlan", "", False, False)

    assert "SSH executor status: not configured; not connected." in prompt
    assert "Available chat tools" in prompt


def test_ai_chat_parses_text_only_tool_decisions_and_normal_responses():
    decision = _parse_ai_chat_tool_decision(
        '```json\n{"tool":"ssh_command","arguments":{"command":"lscpu"}}\n```'
    )

    assert decision == ("ssh_command", {"command": "lscpu"})
    assert _parse_ai_chat_tool_decision('{"tool":"dangerous_tool","arguments":{}}') is None
    assert _ai_chat_router_response(
        '{"tool":null,"response":"Merhaba!"}'
    ) == "Merhaba!"


def test_ai_chat_routes_common_remote_actions_without_model_tool_calling():
    assert _infer_ai_chat_tool_decision(
        "what process are working on machine"
    ) == (
        "ssh_command",
        {"command": "ps -eo pid,ppid,stat,%cpu,%mem,comm --sort=-%cpu | head -20"},
    )
    assert _infer_ai_chat_tool_decision("SSH bağlantısını test et") == (
        "test_ssh_connection",
        {},
    )
    assert _infer_ai_chat_tool_decision("list the connections") == (
        "ssh_command",
        {"command": "ss -tunap"},
    )
    assert _infer_ai_chat_tool_decision("tell me a joke") is None


def test_ai_chat_ssh_tool_requires_confirmation_before_execution():
    class SSH:
        is_configured = True

        class config:
            host = "scanner.example"
            port = 22

    class ToolExecutorStub:
        called = False

        def execute(self, tool_name, arguments):
            self.called = True
            assert tool_name == "ssh_command"
            assert arguments == {"command": "lscpu", "timeout": 120}
            return True, "CPU(s): 8"

    tool_executor = ToolExecutorStub()
    declined = _execute_ai_chat_tool(
        "ssh_command",
        {"command": "lscpu"},
        SSH(),
        tool_executor,
        confirm=lambda *_args, **_kwargs: False,
    )

    assert "cancelled" in declined
    assert not tool_executor.called

    result = _execute_ai_chat_tool(
        "ssh_command",
        {"command": "lscpu"},
        SSH(),
        tool_executor,
        confirm=lambda *_args, **_kwargs: True,
    )

    assert tool_executor.called
    assert "CPU(s): 8" in result


def test_ai_chat_invalid_confirmation_cancels_without_reprompting(monkeypatch):
    class SSH:
        is_configured = True

        class config:
            host = "scanner.example"
            port = 22

    class ToolExecutorStub:
        called = False

        def execute(self, *_args, **_kwargs):
            self.called = True
            return True, "unexpected"

    answers = iter(["| PID |", "y"])
    prompts = []

    def prompt_once(*args, **kwargs):
        prompts.append((args, kwargs))
        return next(answers)

    monkeypatch.setattr("agenticscanner.cli.Prompt.ask", prompt_once)
    tool_executor = ToolExecutorStub()
    result = _execute_ai_chat_tool(
        "ssh_command",
        {"command": "ps aux"},
        SSH(),
        tool_executor,
    )

    assert "cancelled" in result
    assert not tool_executor.called
    assert len(prompts) == 1


def test_ai_chat_tool_refuses_unconfigured_host_and_invalid_command():
    class SSH:
        is_configured = False

    assert "not configured" in _execute_ai_chat_tool(
        "ssh_command", {"command": "lscpu"}, SSH(), object()
    )


def test_ai_chat_rejects_multiline_commands_before_confirmation():
    class SSH:
        is_configured = True

        class config:
            host = "scanner.example"
            port = 22

    class ToolExecutorStub:
        def execute(self, *_args, **_kwargs):
            raise AssertionError("multiline command must not execute")

    result = _execute_ai_chat_tool(
        "ssh_command",
        {"command": "lscpu\nrm important-data"},
        SSH(),
        ToolExecutorStub(),
        confirm=lambda *_args, **_kwargs: True,
    )

    assert "single line" in result
