"""
Tests for Platform Integrations — Intigriti, YesWeHack.
All tests are offline — HTTP calls mocked.
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ═══════════ Intigriti Tests ═══════════

class TestIntiAsset:
    def test_creation(self):
        from agenticscanner.platforms.intigriti import IntiAsset
        asset = IntiAsset(endpoint="*.example.com", asset_type="wildcard", tier=2)
        assert asset.endpoint == "*.example.com"
        assert asset.tier == 2
        assert asset.in_scope is True


class TestIntiProgram:
    def test_creation(self):
        from agenticscanner.platforms.intigriti import IntiProgram
        p = IntiProgram(program_id="123", handle="test-prog", name="Test Program")
        assert p.program_id == "123"
        assert p.handle == "test-prog"

    def test_url_property(self):
        from agenticscanner.platforms.intigriti import IntiProgram
        p = IntiProgram(program_id="1", handle="myapp", name="My App", company_handle="myco")
        assert "myco" in p.url
        assert "myapp" in p.url


class TestIntiReport:
    def test_to_dict(self):
        from agenticscanner.platforms.intigriti import IntiReport
        r = IntiReport(report_id="r1", title="XSS", severity="high", state="new")
        d = r.to_dict()
        assert d["report_id"] == "r1"
        assert d["severity"] == "high"


class TestIntiClient:
    def test_creation_unconfigured(self):
        from agenticscanner.platforms.intigriti import IntiClient
        client = IntiClient()
        assert client.is_configured is False

    def test_creation_configured(self):
        from agenticscanner.platforms.intigriti import IntiClient
        client = IntiClient(api_token="test-token-123")
        assert client.is_configured is True

    def test_request_unconfigured_raises(self):
        from agenticscanner.platforms.intigriti import IntiClient
        client = IntiClient()
        with pytest.raises(RuntimeError, match="not configured"):
            client._request("GET", "/test")

    def test_severity_mapping(self):
        from agenticscanner.platforms.intigriti import IntiClient
        client = IntiClient(api_token="t")
        assert client._severity_id("critical") == 5
        assert client._severity_id("high") == 4
        assert client._severity_id("medium") == 3
        assert client._severity_id("low") == 2
        assert client._severity_id("info") == 1

    def test_cache(self):
        from agenticscanner.platforms.intigriti import IntiClient
        client = IntiClient(api_token="t")
        client._set_cache("key1", {"data": "value"})
        assert client._cached("key1") == {"data": "value"}
        assert client._cached("nonexistent") is None

    @patch("httpx.Client")
    def test_list_programs(self, mock_client_cls):
        from agenticscanner.platforms.intigriti import IntiClient
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {}
        mock_response.text = json.dumps([{
            "programId": "p1",
            "handle": "testprog",
            "name": "Test Program",
            "status": "open",
            "minBounty": 100,
            "maxBounty": 5000,
        }])
        mock_response.json.return_value = json.loads(mock_response.text)
        mock_response.raise_for_status = MagicMock()

        mock_http = MagicMock()
        mock_http.__enter__ = MagicMock(return_value=mock_http)
        mock_http.__exit__ = MagicMock(return_value=False)
        mock_http.request.return_value = mock_response
        mock_client_cls.return_value = mock_http

        client = IntiClient(api_token="test-token")
        programs = client.list_programs()
        assert len(programs) == 1
        assert programs[0].handle == "testprog"
        assert programs[0].min_bounty == 100

    @patch("httpx.Client")
    def test_get_scope(self, mock_client_cls):
        from agenticscanner.platforms.intigriti import IntiClient
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.headers = {}
        mock_response.text = json.dumps([
            {"endpoint": "*.example.com", "type": {"value": "wildcard"}, "tier": {"value": 1}},
            {"endpoint": "api.example.com", "type": {"value": "url"}, "tier": {"value": 2}},
        ])
        mock_response.json.return_value = json.loads(mock_response.text)
        mock_response.raise_for_status = MagicMock()

        mock_http = MagicMock()
        mock_http.__enter__ = MagicMock(return_value=mock_http)
        mock_http.__exit__ = MagicMock(return_value=False)
        mock_http.request.return_value = mock_response
        mock_client_cls.return_value = mock_http

        client = IntiClient(api_token="test-token")
        assets = client.get_scope("p1")
        assert len(assets) == 2
        assert assets[0].endpoint == "*.example.com"


# ═══════════ YesWeHack Tests ═══════════

class TestYWHAsset:
    def test_creation(self):
        from agenticscanner.platforms.yeswehack import YWHAsset
        asset = YWHAsset(scope="*.example.com", asset_type="web-application")
        assert asset.scope == "*.example.com"
        assert asset.in_scope is True


class TestYWHProgram:
    def test_creation(self):
        from agenticscanner.platforms.yeswehack import YWHProgram
        p = YWHProgram(slug="test-prog", title="Test Program")
        assert p.slug == "test-prog"
        assert p.public is True

    def test_url_property(self):
        from agenticscanner.platforms.yeswehack import YWHProgram
        p = YWHProgram(slug="my-prog", title="My Prog")
        assert "my-prog" in p.url


class TestYWHReport:
    def test_to_dict(self):
        from agenticscanner.platforms.yeswehack import YWHReport
        r = YWHReport(report_id="42", title="SSRF", severity="critical", status="new")
        d = r.to_dict()
        assert d["report_id"] == "42"
        assert d["severity"] == "critical"


class TestYWHClient:
    def test_creation_unconfigured(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient()
        assert client.is_configured is False

    def test_creation_with_jwt(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient(jwt_token="test-jwt-token")
        assert client.is_configured is True

    def test_creation_with_credentials(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient(email="user@test.com", password="pass123")
        assert client.is_configured is True

    def test_request_unconfigured_raises(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient()
        with pytest.raises(RuntimeError, match="not configured"):
            client._request("GET", "/test")

    def test_severity_mapping(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient(jwt_token="t")
        assert client._severity_value("critical")["id"] == 4
        assert client._severity_value("high")["id"] == 3
        assert client._severity_value("medium")["id"] == 2
        assert client._severity_value("low")["id"] == 1

    def test_cache(self):
        from agenticscanner.platforms.yeswehack import YWHClient
        client = YWHClient(jwt_token="t")
        client._set_cache("k1", [1, 2, 3])
        assert client._cached("k1") == [1, 2, 3]
        assert client._cached("missing") is None

    @patch("httpx.Client")
    def test_list_programs(self, mock_client_cls):
        from agenticscanner.platforms.yeswehack import YWHClient
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = json.dumps({"items": [
            {"slug": "prog1", "title": "Program 1", "public": True, "bounty_reward_min": 50, "bounty_reward_max": 10000},
        ]})
        mock_response.json.return_value = json.loads(mock_response.text)
        mock_response.raise_for_status = MagicMock()

        mock_http = MagicMock()
        mock_http.__enter__ = MagicMock(return_value=mock_http)
        mock_http.__exit__ = MagicMock(return_value=False)
        mock_http.request.return_value = mock_response
        mock_client_cls.return_value = mock_http

        client = YWHClient(jwt_token="test-jwt")
        programs = client.list_programs()
        assert len(programs) == 1
        assert programs[0].slug == "prog1"
        assert programs[0].min_bounty == 50

    @patch("httpx.Client")
    def test_get_scope(self, mock_client_cls):
        from agenticscanner.platforms.yeswehack import YWHClient
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.text = json.dumps({"items": [
            {"scope": "*.example.com", "asset_type": "web-application", "scope_type": "in"},
            {"scope": "internal.example.com", "asset_type": "api", "scope_type": "out", "out_of_scope": True},
        ]})
        mock_response.json.return_value = json.loads(mock_response.text)
        mock_response.raise_for_status = MagicMock()

        mock_http = MagicMock()
        mock_http.__enter__ = MagicMock(return_value=mock_http)
        mock_http.__exit__ = MagicMock(return_value=False)
        mock_http.request.return_value = mock_response
        mock_client_cls.return_value = mock_http

        client = YWHClient(jwt_token="test-jwt")
        scope = client.get_scope("prog1")
        assert len(scope) == 2
        assert scope[0].scope == "*.example.com"
        assert scope[0].in_scope is True
        assert scope[1].bounty_eligible is False
