from agenticscanner.agents._tool_executor import ToolExecutor


def test_validate_target_accepts_url_query_separator():
    executor = ToolExecutor.__new__(ToolExecutor)

    target = "http://192.168.1.2:8080/path?id=1&Submit=Submit"

    assert executor._validate_target(target) == target


def test_ssl_test_uses_url_hostname_and_port(monkeypatch):
    executor = ToolExecutor.__new__(ToolExecutor)
    seen = {}

    def fake_ssh(command, timeout):
        seen["command"] = command
        return "", "", 1

    executor._ssh = fake_ssh

    ok, _ = executor._tool_ssl_test({
        "url": "http://192.168.1.2:8443/path?id=1&Submit=Submit"
    })

    assert ok
    assert "-p 8443" in seen["command"]
    assert "192.168.1.2:8443" in seen["command"]
    assert "path" not in seen["command"]
