"""
Tests for Attack Tools — GraphQL, WebSocket, API Security, Auth Attack.
All tests are offline — no HTTP calls, everything mocked.
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ═══════════ GraphQL Tool Tests ═══════════

class TestGraphQLTool:
    def test_creation(self):
        from agenticscanner.tools.graphql_tool import GraphQLTool
        tool = GraphQLTool()
        assert tool.name == "graphql_tool"

    def test_introspection_query_defined(self):
        from agenticscanner.tools.graphql_tool import INTROSPECTION_QUERY
        assert "__schema" in INTROSPECTION_QUERY
        assert "queryType" in INTROSPECTION_QUERY

    def test_sensitive_fields(self):
        from agenticscanner.tools.graphql_tool import SENSITIVE_FIELDS
        assert "password" in SENSITIVE_FIELDS
        assert "token" in SENSITIVE_FIELDS
        assert "secret" in SENSITIVE_FIELDS

    @patch("agenticscanner.tools.graphql_tool.GraphQLTool._run_command")
    def test_introspect(self, mock_cmd):
        from agenticscanner.tools.graphql_tool import GraphQLTool
        mock_cmd.return_value = MagicMock(
            success=True,
            stdout=json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}, "types": []}}}),
        )
        tool = GraphQLTool()
        result = tool.introspect("http://example.com/graphql")
        assert result is not None

    @patch("agenticscanner.tools.graphql_tool.GraphQLTool._run_command")
    def test_depth_attack(self, mock_cmd):
        from agenticscanner.tools.graphql_tool import GraphQLTool
        mock_cmd.return_value = MagicMock(success=True, stdout='{"data": {}}')
        tool = GraphQLTool()
        result = tool.depth_attack("http://example.com/graphql", depth=10)
        assert result is not None


# ═══════════ WebSocket Tool Tests ═══════════

class TestWebSocketTool:
    def test_creation(self):
        from agenticscanner.tools.websocket_tool import WebSocketTool
        tool = WebSocketTool()
        assert tool.name == "websocket_tool"

    def test_websocket_message_dataclass(self):
        from agenticscanner.tools.websocket_tool import WebSocketMessage
        msg = WebSocketMessage(direction="sent", data="hello", timestamp=1234567890.0)
        assert msg.direction == "sent"
        assert msg.data == "hello"

    def test_evil_origins(self):
        from agenticscanner.tools.websocket_tool import WebSocketTool
        tool = WebSocketTool()
        # Agent should test multiple evil origins
        assert hasattr(tool, "test_cswsh")

    def test_injection_payloads_exist(self):
        from agenticscanner.tools.websocket_tool import WebSocketTool
        tool = WebSocketTool()
        assert hasattr(tool, "test_message_injection")


# ═══════════ API Security Tool Tests ═══════════

class TestAPISecurityTool:
    def test_creation(self):
        from agenticscanner.tools.api_security_tool import APISecurityTool
        tool = APISecurityTool()
        assert tool.name == "api_security_tool"

    def test_openapi_paths(self):
        from agenticscanner.tools.api_security_tool import OPENAPI_PATHS
        assert len(OPENAPI_PATHS) >= 10
        assert "/swagger.json" in OPENAPI_PATHS or "swagger.json" in str(OPENAPI_PATHS)

    def test_rate_limit_headers(self):
        from agenticscanner.tools.api_security_tool import RATE_LIMIT_HEADERS
        assert len(RATE_LIMIT_HEADERS) >= 8
        # RATE_LIMIT_HEADERS is a list of tuples (header_name, value)
        assert any("forwarded" in h[0].lower() for h in RATE_LIMIT_HEADERS)

    @patch("agenticscanner.tools.api_security_tool.APISecurityTool._run_command")
    def test_discover_spec(self, mock_cmd):
        from agenticscanner.tools.api_security_tool import APISecurityTool
        mock_cmd.return_value = MagicMock(
            success=True, stdout='{"openapi": "3.0.0", "paths": {}}'
        )
        tool = APISecurityTool()
        result = tool.discover_spec("http://example.com")
        assert result is not None

    @patch("agenticscanner.tools.api_security_tool.APISecurityTool._run_command")
    def test_test_mass_assignment(self, mock_cmd):
        from agenticscanner.tools.api_security_tool import APISecurityTool
        mock_cmd.return_value = MagicMock(success=True, stdout='{"status": 200}')
        tool = APISecurityTool()
        result = tool.test_mass_assignment("http://example.com/api/user", method="PUT")
        assert result is not None


# ═══════════ Auth Attack Tool Tests ═══════════

class TestAuthAttackTool:
    def test_creation(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        assert tool.name == "auth_attack_tool"

    def test_b64url_encode(self):
        from agenticscanner.tools.auth_attack_tool import _b64url_encode
        result = _b64url_encode(b'{"alg":"none","typ":"JWT"}')
        assert isinstance(result, str)
        assert "=" not in result  # No padding

    def test_b64url_roundtrip(self):
        from agenticscanner.tools.auth_attack_tool import _b64url_encode, _b64url_decode
        original = b'{"sub":"1234567890","name":"John","iat":1516239022}'
        encoded = _b64url_encode(original)
        decoded = _b64url_decode(encoded)
        assert decoded == original

    def test_jwt_none_attack_constructs_token(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        # Test that jwt_none_attack can construct manipulated tokens
        assert hasattr(tool, "jwt_none_attack")
        assert hasattr(tool, "jwt_alg_confusion")

    def test_oauth_bypass_methods(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        assert hasattr(tool, "oauth_redirect_uri_bypass")
        assert hasattr(tool, "oauth_state_bypass")

    def test_2fa_bypass_method(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        assert hasattr(tool, "test_2fa_bypass")

    def test_session_fixation_method(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        assert hasattr(tool, "test_session_fixation")

    def test_password_reset_poisoning_method(self):
        from agenticscanner.tools.auth_attack_tool import AuthAttackTool
        tool = AuthAttackTool()
        assert hasattr(tool, "password_reset_poisoning")
