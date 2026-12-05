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


def test_sqlmap_post_requires_fresh_parameter_confirmation():
    executor = ToolExecutor.__new__(ToolExecutor)
    executor._auth_cookies = {}
    executor._auth_headers = {}
    commands = []

    def fake_ssh(command, timeout=300):
        commands.append(command)
        return "Parameter: username (POST)\nType: boolean-based blind", "", 0

    executor._ssh = fake_ssh

    ok, output = executor._tool_sqlmap_post({
        "url": "http://t/login",
        "param": "username",
        "data": "username=1&password=x&Login=Login",
    })

    assert ok and "Parameter: username (POST)" in output
    assert "--flush-session" in commands[0]
    assert "-p 'username'" in commands[0]


def test_mutate_request_body_preserves_nested_json_and_headers():
    executor = ToolExecutor.__new__(ToolExecutor)

    body = executor._mutate_request_body(
        '{"user":{"name":"alice","role":"user"},"items":[{"id":1}]}',
        "user.name",
        "payload",
    )

    assert body == '{"user":{"name":"payload","role":"user"},"items":[{"id":1}]}'


def test_param_request_preserves_patch_method_body_and_headers():
    executor = ToolExecutor.__new__(ToolExecutor)
    seen = {}
    executor._curl = lambda url, **kwargs: (
        seen.update({"url": url, **kwargs}) or "", "", 0)

    executor._send_param_request(
        "http://t/api/profile", "user.name", "alice2",
        {
            "method": "PATCH",
            "data": '{"user":{"name":"alice","role":"user"}}',
            "content_type": "json",
            "headers": {"Authorization": "Bearer fixture"},
        },
    )

    assert seen["method"] == "PATCH"
    assert seen["data"] == '{"user":{"name":"alice2","role":"user"}}'
    assert seen["headers"]["Authorization"] == "Bearer fixture"
    assert seen["headers"]["Content-Type"] == "application/json"
