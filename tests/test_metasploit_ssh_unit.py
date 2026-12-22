"""Unit tests for SSH-backed Metasploit execution (BlackArch/Kali VM) and prompt visibility."""
from __future__ import annotations

from agenticscanner.agents._agp_common import AVAILABLE_TOOLS
from agenticscanner.agents._tool_executor import ToolExecutor


def _make_executor():
    ex = ToolExecutor.__new__(ToolExecutor)
    calls = []

    def fake_ssh(cmd, timeout=120):
        calls.append((cmd, timeout))
        return "[*] Target appears vulnerable", "", 0

    ex._ssh = fake_ssh
    ex._scope_manager = None
    return ex, calls


def test_metasploit_tools_visible_in_available_tools():
    assert "metasploit_search" in AVAILABLE_TOOLS
    assert "metasploit_execute" in AVAILABLE_TOOLS


def test_metasploit_execute_defaults_to_ssh_mode():
    ex, calls = _make_executor()
    ok, out = ex._tool_metasploit_execute({
        "module": "exploit/unix/webapp/example",
        "options": {"RHOSTS": "192.168.190.131", "RPORT": 8080},
        "use_rpc": "false",
        "check_only": "false",
    })
    assert ok is True
    assert "Mode: SSH" in out
    assert len(calls) == 1
    cmd, timeout = calls[0]
    assert "msfconsole -q -x " in cmd
    assert "exploit -z" in cmd
    # shlex.quote adds shell escaping; check for key values rather than exact format
    assert "RHOSTS" in cmd and "192.168.190.131" in cmd
    assert "RPORT" in cmd and "8080" in cmd
    assert timeout == 600


def test_metasploit_execute_check_only_and_json_options():
    ex, calls = _make_executor()
    ok, out = ex._tool_metasploit_execute({
        "module": "auxiliary/scanner/http/http_version",
        "options": '{"RHOSTS": "192.168.190.131"}',
        "check_only": "true",
    })
    assert ok is True
    assert "Check-only: True" in out
    assert len(calls) == 1
    assert "check" in calls[0][0]
    assert "exploit -z" not in calls[0][0]


def test_metasploit_execute_rejects_bad_inputs_before_ssh():
    ex, calls = _make_executor()

    ok, out = ex._tool_metasploit_execute({"module": "bad/path", "options": {"RHOSTS": "1.2.3.4"}})
    assert not ok and "Invalid module path" in out

    ok, out = ex._tool_metasploit_execute({"module": "exploit/test/mod", "options": {}})
    assert not ok and "RHOSTS is required" in out

    ok, out = ex._tool_metasploit_execute({
        "module": "auxiliary/scanner/test",
        "options": {"BAD-KEY": "1.2.3.4"},
    })
    assert not ok and "Invalid option name" in out

    ok, out = ex._tool_metasploit_execute({
        "module": "auxiliary/scanner/test",
        "options": {"RHOSTS": "1.2.3.4; id"},
    })
    assert not ok and "Invalid characters" in out

    assert calls == []
