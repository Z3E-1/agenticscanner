from unittest.mock import Mock

import pytest

from agenticscanner.agents._tool_executor import ToolExecutor


def executor():
    ex = ToolExecutor.__new__(ToolExecutor)
    ex._auth_cookies = {"session": "expired"}
    ex._last_authenticated = False
    ex._session_last_checked = 0
    ex._check_scope = lambda args: ""
    ex._session_alive = Mock(return_value=False)
    ex._relogin = Mock(return_value=(False, "invalid credentials"))
    return ex


@pytest.mark.parametrize("tool", ["sqlmap_post", "nosqli_test", "stored_xss_test", "cmdi_test", "file_upload_test"])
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
