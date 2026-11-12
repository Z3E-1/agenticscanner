from unittest.mock import Mock

import pytest

from agenticscanner.agents._tool_executor import ToolExecutor


def executor():
    ex = ToolExecutor.__new__(ToolExecutor)
    ex._auth_cookies = {"session": "expired"}
    ex._auth_headers = {}
    ex._last_authenticated = False
    ex._session_last_checked = 0
    ex._check_scope = lambda args: ""
    ex._session_alive = Mock(return_value=False)
    ex._relogin = Mock(return_value=(False, "invalid credentials"))
    return ex


@pytest.mark.parametrize("tool", ["sqlmap_post", "nosqli_test", "stored_xss_test", "cmdi_test",
                                  "file_upload_test"])
def test_dead_session_never_executes_detector(tool):
    ex = executor()
    detector = Mock(return_value=(True, "vulnerable"))
    setattr(ex, "_tool_" + tool, detector)
    ok, output = ex.execute(tool, {"url": "http://lab.test/protected"})
    assert not ok and "not executed" in output
    detector.assert_not_called()


def test_ambiguous_probe_cannot_clear_known_dead_session_but_recovery_can():
    ex = executor()
    detector = Mock(return_value=(True, "tested"))
    ex._tool_xss_test = detector
    args = {"url": "http://lab.test/protected"}
    assert ex.execute("xss_test", args)[0] is False
    ex._session_alive.return_value = None
    assert ex.execute("xss_test", args)[0] is False
    detector.assert_not_called()
    ex._session_alive.return_value = True
    assert ex.execute("xss_test", args) == (True, "tested")
    detector.assert_called_once()


def test_successful_relogin_allows_detector():
    ex = executor()
    ex._relogin.return_value = (True, "verified")
    ex._tool_xss_test = Mock(return_value=(True, "tested"))
    ok, output = ex.execute("xss_test", {"url": "http://lab.test/protected"})
    assert ok and "re-logged in" in output
    ex._tool_xss_test.assert_called_once()


def test_web_audit_handler_refuses_when_session_dead():
    # web_audit is also invoked directly by the engine, so its handler must self-guard.
    ex = executor()
    ex._get_target = lambda: "http://lab.test/protected"
    ex._validate_url = lambda url: url

    ok, output = ToolExecutor._tool_web_audit(ex, {"url": "http://lab.test/protected"})

    assert not ok and "not executed" in output
    ex._session_alive.assert_called_once()


def test_header_only_auth_is_guarded_too():
    ex = executor()
    ex._auth_cookies = {}
    ex._auth_headers = {"Authorization": "Bearer expired"}
    ex._get_target = lambda: "http://lab.test/protected"
    ex._validate_url = lambda url: url

    ok, output = ToolExecutor._tool_web_audit(ex, {"url": "http://lab.test/protected"})

    assert not ok and "not executed" in output
    ex._session_alive.assert_called_once()


def test_expired_bearer_token_is_a_dead_session_not_ambiguous():
    ex = executor()
    ex._auth_cookies = {}
    ex._auth_headers = {"Authorization": "Bearer expired"}
    ex._curl = Mock(return_value=("HTTP/1.1 401 Unauthorized\r\n\r\n", "", 0))

    assert ToolExecutor._session_alive(ex, "http://lab.test/api/me") is False


def test_unauthenticated_401_stays_inconclusive():
    ex = executor()
    ex._auth_cookies = {}
    ex._auth_headers = {}
    ex._curl = Mock(return_value=("HTTP/1.1 401 Unauthorized\r\n\r\n", "", 0))

    assert ToolExecutor._session_alive(ex, "http://lab.test/api/me") is None
