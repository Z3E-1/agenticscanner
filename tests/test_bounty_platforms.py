"""
Tests for Bug Bounty Platform Integration — HackerOne, BugCrowd, ScopeResolver, ReportSubmitter.

Tests are fully offline — all HTTP calls are mocked.
"""
import json
import os
import pytest
from datetime import datetime
from unittest.mock import patch, MagicMock, PropertyMock

# ══════════════════════════════════════════════════════════════
# HackerOne API Tests
# ══════════════════════════════════════════════════════════════

class TestHackerOneAPI:
    """Test HackerOneAPI client."""

    def test_init_requires_credentials(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        with pytest.raises(ValueError, match="requires both"):
            HackerOneAPI(username="", api_token="")
        with pytest.raises(ValueError, match="requires both"):
            HackerOneAPI(username="user", api_token="")

    def test_init_success(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="testuser", api_token="testtoken")
        assert api.username == "testuser"
        assert api.api_token == "testtoken"
        assert api.BASE_URL == "https://api.hackerone.com/v1/"
        api.close()

    def test_weakness_map_coverage(self):
        from agenticscanner.platforms.hackerone import H1_WEAKNESS_MAP
        expected_categories = [
            "sqli", "xss", "csrf", "ssrf", "idor", "lfi", "rce",
            "xxe", "ssti", "cors", "open_redirect", "clickjacking",
        ]
        for cat in expected_categories:
            assert cat in H1_WEAKNESS_MAP, f"Missing VRT mapping: {cat}"

    def test_get_programs_parses_response(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")

        mock_response = {
            "data": [
                {
                    "attributes": {
                        "handle": "paypal",
                        "name": "PayPal",
                        "state": "open_for_submissions",
                        "offers_bounties": True,
                        "submission_state": "open",
                    }
                },
                {
                    "attributes": {
                        "handle": "shopify",
                        "name": "Shopify",
                        "state": "open_for_submissions",
                        "offers_bounties": True,
                    }
                },
            ],
            "links": {},
        }

        with patch.object(api, "_get", return_value=mock_response):
            programs = api.get_programs()

        assert len(programs) == 2
        assert programs[0].handle == "paypal"
        assert programs[0].name == "PayPal"
        assert programs[0].offers_bounties is True
        assert programs[1].handle == "shopify"
        api.close()

    def test_get_scope_parses_structured_scopes(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")

        prog_response = {
            "data": {
                "attributes": {
                    "name": "TestProg",
                    "state": "open_for_submissions",
                    "offers_bounties": True,
                    "policy": "Do not test production.",
                    "bounty_table": {
                        "bounties": [
                            {"severity": "critical", "min_bounty_table_amount": 5000,
                             "max_bounty_table_amount": 10000, "currency": "USD"},
                            {"severity": "high", "min_bounty_table_amount": 1000,
                             "max_bounty_table_amount": 3000},
                        ]
                    },
                }
            }
        }

        scopes_response = {
            "data": [
                {
                    "attributes": {
                        "asset_identifier": "*.example.com",
                        "asset_type": "WILDCARD",
                        "eligible_for_bounty": True,
                        "eligible_for_submission": True,
                        "max_severity_rating": "critical",
                    }
                },
                {
                    "attributes": {
                        "asset_identifier": "api.example.com",
                        "asset_type": "URL",
                        "eligible_for_bounty": True,
                        "eligible_for_submission": True,
                    }
                },
                {
                    "attributes": {
                        "asset_identifier": "blog.example.com",
                        "asset_type": "URL",
                        "eligible_for_submission": False,
                    }
                },
            ]
        }

        def mock_get(path, params=None):
            if "structured_scopes" in path:
                return scopes_response
            return prog_response

        with patch.object(api, "_get", side_effect=mock_get):
            program = api.get_scope("testprog")

        assert program.handle == "testprog"
        assert len(program.in_scope) == 2
        assert len(program.out_of_scope) == 1
        assert program.in_scope[0].identifier == "*.example.com"
        assert program.in_scope[0].eligible_for_bounty is True
        assert program.out_of_scope[0].identifier == "blog.example.com"
        assert len(program.bounty_ranges) == 2
        assert program.bounty_ranges[0].severity == "critical"
        assert program.bounty_ranges[0].max_amount == 10000

        # Test scope_domains
        domains = program.scope_domains()
        assert "*.example.com" in domains
        assert "api.example.com" in domains
        assert "blog.example.com" not in domains

        api.close()

    def test_get_scope_summary(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI, H1Program, H1Asset
        api = HackerOneAPI(username="u", api_token="t")

        mock_prog = H1Program(
            handle="test", name="Test",
            in_scope=[
                H1Asset(identifier="*.test.com", asset_type="WILDCARD",
                        eligible_for_submission=True),
                H1Asset(identifier="api.test.com", asset_type="URL",
                        eligible_for_submission=True),
            ],
            out_of_scope=[
                H1Asset(identifier="blog.test.com", asset_type="URL"),
            ],
        )

        with patch.object(api, "get_scope", return_value=mock_prog):
            summary = api.get_scope_summary("test")

        assert "*.test.com" in summary["in_scope"]
        assert "api.test.com" in summary["in_scope"]
        assert "blog.test.com" in summary["out_of_scope"]
        assert summary["program"] is mock_prog
        api.close()

    def test_submit_report_dry_run(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")

        result = api.submit_report(
            program_handle="testprog",
            title="XSS in search",
            severity="high",
            category="xss",
            description="Reflected XSS in q parameter",
            url="https://example.com/search?q=<script>",
            dry_run=True,
        )

        assert result["dry_run"] is True
        assert result["program"] == "testprog"
        assert result["title"] == "XSS in search"
        assert result["weakness"] == "cross_site_scripting_xss"
        assert "payload" in result
        api.close()

    def test_submit_report_actual(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")

        mock_response = {
            "data": {"id": "12345", "type": "report"}
        }

        with patch.object(api, "_post", return_value=mock_response):
            result = api.submit_report(
                program_handle="testprog",
                title="SQLi in login",
                severity="critical",
                category="sqli",
                description="SQL injection",
                dry_run=False,
            )

        assert result["submitted"] is True
        assert result["report_id"] == "12345"
        assert "hackerone.com/reports/12345" in result["url"]
        api.close()

    def test_h1_program_to_dict(self):
        from agenticscanner.platforms.hackerone import H1Program, H1Asset, H1BountyRange
        prog = H1Program(
            handle="test", name="Test Prog",
            in_scope=[H1Asset(identifier="*.test.com", asset_type="WILDCARD",
                              eligible_for_bounty=True)],
            bounty_ranges=[H1BountyRange(severity="critical", min_amount=5000, max_amount=10000)],
        )
        d = prog.to_dict()
        assert d["handle"] == "test"
        assert len(d["in_scope"]) == 1
        assert d["in_scope"][0]["identifier"] == "*.test.com"
        assert d["bounty_ranges"][0]["max"] == 10000

    def test_cache_and_clear(self):
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")
        api._cache["test_key"] = (datetime.now(), {"data": []})
        assert len(api._cache) == 1
        api.clear_cache()
        assert len(api._cache) == 0
        api.close()


# ══════════════════════════════════════════════════════════════
# BugCrowd API Tests
# ══════════════════════════════════════════════════════════════

class TestBugCrowdAPI:
    """Test BugCrowdAPI client."""

    def test_init_requires_token(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        with pytest.raises(ValueError, match="requires an API token"):
            BugCrowdAPI(api_token="")

    def test_init_success(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        api = BugCrowdAPI(api_token="test_token")
        assert api.api_token == "test_token"
        assert api.BASE_URL == "https://api.bugcrowd.com/"
        api.close()

    def test_vrt_map_coverage(self):
        from agenticscanner.platforms.bugcrowd import BC_VRT_MAP
        expected = ["sqli", "xss", "csrf", "ssrf", "idor", "rce", "xxe", "ssti"]
        for cat in expected:
            assert cat in BC_VRT_MAP, f"Missing VRT: {cat}"

    def test_get_programs_parses(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        api = BugCrowdAPI(api_token="t")

        mock_response = {
            "data": [
                {
                    "id": "uuid-1",
                    "attributes": {
                        "code": "tesla",
                        "name": "Tesla Bug Bounty",
                        "organization": {"name": "Tesla"},
                        "category": "bug_bounty",
                        "min_reward": 100,
                        "max_reward": 50000,
                    }
                },
            ],
            "meta": {"totalHits": 1},
        }

        with patch.object(api, "_get", return_value=mock_response):
            programs = api.get_programs()

        assert len(programs) == 1
        assert programs[0].code == "tesla"
        assert programs[0].max_reward == 50000
        api.close()

    def test_get_scope_with_target_groups(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        api = BugCrowdAPI(api_token="t")

        prog_response = {
            "data": {
                "id": "uuid-1",
                "attributes": {
                    "code": "tesla",
                    "name": "Tesla",
                    "category": "bug_bounty",
                    "min_reward": 100,
                    "max_reward": 50000,
                }
            }
        }

        tg_response = {
            "data": [
                {
                    "id": "tg-1",
                    "attributes": {
                        "name": "Web Targets",
                        "in_scope": True,
                        "targets": {
                            "data": [
                                {"attributes": {"name": "*.tesla.com", "uri": "https://*.tesla.com",
                                                "category": "website", "in_scope": True}},
                                {"attributes": {"name": "api.tesla.com", "uri": "https://api.tesla.com",
                                                "category": "api", "in_scope": True}},
                            ]
                        },
                    }
                },
                {
                    "id": "tg-2",
                    "attributes": {
                        "name": "Out of Scope",
                        "in_scope": False,
                        "targets": {
                            "data": [
                                {"attributes": {"name": "shop.tesla.com", "uri": "https://shop.tesla.com",
                                                "category": "website", "in_scope": False}},
                            ]
                        },
                    }
                },
            ]
        }

        def mock_get(path, params=None):
            if "target_groups" in path:
                return tg_response
            return prog_response

        with patch.object(api, "_get", side_effect=mock_get):
            program = api.get_scope("uuid-1")

        assert program.code == "tesla"
        assert len(program.target_groups) == 2

        domains = program.scope_domains()
        assert "https://*.tesla.com" in domains
        assert "https://api.tesla.com" in domains

        excluded = program.excluded_domains()
        assert "https://shop.tesla.com" in excluded
        api.close()

    def test_submit_report_dry_run(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        api = BugCrowdAPI(api_token="t")

        result = api.submit_report(
            program_id="uuid-1",
            title="SSRF in webhook",
            severity="high",
            category="ssrf",
            description="SSRF via webhook URL parameter",
            dry_run=True,
        )

        assert result["dry_run"] is True
        assert result["vrt_id"] == "server_side_request_forgery"
        assert result["title"] == "SSRF in webhook"
        api.close()

    def test_bc_program_to_dict(self):
        from agenticscanner.platforms.bugcrowd import BCProgram, BCTargetGroup, BCTarget
        prog = BCProgram(
            uuid="u1", code="test", name="Test",
            min_reward=100, max_reward=5000,
            target_groups=[
                BCTargetGroup(id="tg1", name="Web", targets=[
                    BCTarget(name="*.test.com", uri="https://*.test.com", category="website"),
                ]),
            ],
        )
        d = prog.to_dict()
        assert d["code"] == "test"
        assert len(d["target_groups"]) == 1
        assert d["target_groups"][0]["targets"][0]["name"] == "*.test.com"

    def test_context_manager(self):
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        with BugCrowdAPI(api_token="t") as api:
            assert api.api_token == "t"


# ══════════════════════════════════════════════════════════════
# Scope Resolver Tests
# ══════════════════════════════════════════════════════════════

class TestBountyScopeResolver:
    """Test BountyScopeResolver."""

    def test_detect_platform_hackerone(self):
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver
        from agenticscanner.platforms.hackerone import HackerOneAPI
        api = HackerOneAPI(username="u", api_token="t")
        resolver = BountyScopeResolver(api)
        assert resolver._platform_name == "hackerone"
        api.close()

    def test_detect_platform_bugcrowd(self):
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver
        from agenticscanner.platforms.bugcrowd import BugCrowdAPI
        api = BugCrowdAPI(api_token="t")
        resolver = BountyScopeResolver(api)
        assert resolver._platform_name == "bugcrowd"
        api.close()

    def test_fetch_scope_calls_api(self):
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        mock_api.get_scope_summary.return_value = {
            "in_scope": ["*.example.com", "api.example.com"],
            "out_of_scope": ["blog.example.com"],
            "bounty_range": {"critical": "$5000-$10000"},
        }

        messages = []
        resolver = BountyScopeResolver(mock_api, on_status=messages.append)
        result = resolver.fetch_scope("testprog")

        assert len(result["in_scope"]) == 2
        assert mock_api.get_scope_summary.called
        assert any("Fetching scope" in m for m in messages)

    def test_build_scope_manager(self):
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "MockAPI"

        resolver = BountyScopeResolver(mock_api)
        scope_data = {
            "in_scope": ["*.example.com", "api.example.com"],
            "out_of_scope": ["blog.example.com"],
            "program": MagicMock(name="TestProg"),
        }

        mgr = resolver.build_scope_manager(scope_data)
        assert "*.example.com" in mgr.scope.includes
        assert "api.example.com" in mgr.scope.includes
        assert "blog.example.com" in mgr.scope.excludes

    def test_list_programs(self):
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        mock_api.get_programs.return_value = [MagicMock(), MagicMock()]

        resolver = BountyScopeResolver(mock_api)
        programs = resolver.list_programs()
        assert len(programs) == 2


# ══════════════════════════════════════════════════════════════
# Report Submitter Tests
# ══════════════════════════════════════════════════════════════

class TestReportSubmitter:
    """Test ReportSubmitter."""

    def test_detect_platform(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_h1 = MagicMock()
        mock_h1.__class__.__name__ = "HackerOneAPI"
        s = ReportSubmitter(mock_h1)
        assert s.platform == "hackerone"

        mock_bc = MagicMock()
        mock_bc.__class__.__name__ = "BugCrowdAPI"
        s = ReportSubmitter(mock_bc)
        assert s.platform == "bugcrowd"

    def test_finding_to_submission_data_dict(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        s = ReportSubmitter(mock_api)

        finding = {
            "id": "f-001",
            "title": "XSS in search",
            "severity": "high",
            "category": "xss",
            "description": "Reflected XSS",
            "evidence": "<script>alert(1)</script>",
            "url": "https://example.com/search",
            "verified": True,
        }

        data = s.finding_to_submission_data(finding)
        assert data["title"] == "XSS in search"
        assert data["severity"] == "high"
        assert data["category"] == "xss"
        assert data["verified"] is True
        assert data["finding_id"] == "f-001"

    def test_finding_to_submission_data_object(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        s = ReportSubmitter(mock_api)

        mock_finding = MagicMock()
        mock_finding.to_dict.return_value = {
            "id": "f-002", "title": "SQLi", "severity": "critical",
            "category": "sqli", "description": "SQL injection",
            "verified": True, "url": "https://x.com/login",
        }

        data = s.finding_to_submission_data(mock_finding)
        assert data["title"] == "SQLi"
        assert data["severity"] == "critical"

    def test_submit_finding_skips_unverified(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        s = ReportSubmitter(mock_api)

        finding = {
            "id": "f-003", "title": "Info Disclosure",
            "severity": "low", "category": "info",
            "description": "Version disclosed", "verified": False,
        }

        record = s.submit_finding(finding, "testprog", require_verified=True)
        assert record.status == "skipped_unverified"
        mock_api.submit_report.assert_not_called()

    def test_submit_finding_dry_run(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        mock_api.submit_report.return_value = {
            "dry_run": True, "program": "test", "title": "XSS",
        }
        s = ReportSubmitter(mock_api, platform="hackerone")

        finding = {
            "id": "f-004", "title": "XSS", "severity": "high",
            "category": "xss", "verified": True,
            "description": "Found XSS",
        }

        record = s.submit_finding(finding, "testprog", dry_run=True, require_verified=True)
        assert record.status == "dry_run"
        assert record.dry_run is True

    def test_submit_finding_prevents_duplicate(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        mock_api.submit_report.return_value = {"dry_run": True}
        s = ReportSubmitter(mock_api, platform="hackerone")

        finding = {"id": "f-005", "title": "SSRF", "severity": "high",
                    "category": "ssrf", "verified": True, "description": "SSRF found"}

        r1 = s.submit_finding(finding, "prog", dry_run=True)
        r2 = s.submit_finding(finding, "prog", dry_run=True)
        assert r1.status == "dry_run"
        assert r2.status == "already_submitted"

    def test_submit_findings_severity_filter(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "HackerOneAPI"
        mock_api.submit_report.return_value = {"dry_run": True}
        s = ReportSubmitter(mock_api, platform="hackerone")

        findings = [
            {"id": "f-10", "title": "Critical RCE", "severity": "critical",
             "category": "rce", "verified": True, "description": "RCE"},
            {"id": "f-11", "title": "Low Info", "severity": "low",
             "category": "info", "verified": True, "description": "Info"},
            {"id": "f-12", "title": "High XSS", "severity": "high",
             "category": "xss", "verified": True, "description": "XSS"},
        ]

        results = s.submit_findings(
            findings, "prog",
            severity_filter=["critical", "high"],
            dry_run=True,
        )

        # Only critical and high should be submitted
        assert len(results) == 2
        titles = [r.title for r in results]
        assert "Critical RCE" in titles
        assert "High XSS" in titles

    def test_get_summary(self):
        from agenticscanner.platforms.report_submitter import ReportSubmitter, SubmissionRecord

        mock_api = MagicMock()
        mock_api.__class__.__name__ = "BugCrowdAPI"
        s = ReportSubmitter(mock_api)
        s.submissions = [
            SubmissionRecord(finding_id="1", platform="bugcrowd", program="test",
                             title="XSS", severity="high", status="dry_run"),
            SubmissionRecord(finding_id="2", platform="bugcrowd", program="test",
                             title="SQLi", severity="critical", status="submitted"),
        ]
        summary = s.get_summary()
        assert "bugcrowd" in summary
        assert "dry_run: 1" in summary
        assert "submitted: 1" in summary


# ══════════════════════════════════════════════════════════════
# Config Tests
# ══════════════════════════════════════════════════════════════

class TestBountyConfig:
    """Test BountyConfig in config.py."""

    def test_bounty_config_defaults(self):
        from agenticscanner.config import BountyConfig
        cfg = BountyConfig()
        assert cfg.auto_submit_verified_only is True
        assert "critical" in cfg.auto_submit_severities

    def test_app_config_has_bounty(self):
        from agenticscanner.config import AppConfig
        cfg = AppConfig()
        assert hasattr(cfg, "bounty")
        assert hasattr(cfg.bounty, "h1_username")
        assert hasattr(cfg.bounty, "bc_api_token")


# ══════════════════════════════════════════════════════════════
# CLI Integration Tests (no actual API calls)
# ══════════════════════════════════════════════════════════════

class TestBountyCLI:
    """Test the bounty CLI command structure (import only — no execution)."""

    def test_bounty_command_registered(self):
        """bounty command should be registered in the app."""
        from agenticscanner.cli import app
        command_names = [cmd.name or cmd.callback.__name__ for cmd in app.registered_commands]
        assert "bounty" in command_names

    def test_env_example_has_bounty_vars(self):
        """Check .env.example includes bounty platform variables."""
        env_path = os.path.join(
            os.path.dirname(os.path.dirname(__file__)), ".env.example"
        )
        if os.path.exists(env_path):
            content = open(env_path, encoding="utf-8").read()
            assert "H1_USERNAME" in content
            assert "H1_API_TOKEN" in content
            assert "BC_API_TOKEN" in content
            assert "AUTO_SUBMIT_VERIFIED_ONLY" in content


# ══════════════════════════════════════════════════════════════
# H1BountyRange / BCTarget edge cases
# ══════════════════════════════════════════════════════════════

class TestDataModels:
    """Test edge cases in data models."""

    def test_h1_bounty_range_str(self):
        from agenticscanner.platforms.hackerone import H1BountyRange
        br = H1BountyRange(severity="critical", min_amount=5000, max_amount=10000)
        assert "$5000" in str(br)
        assert "$10000" in str(br)

    def test_h1_bounty_range_no_max(self):
        from agenticscanner.platforms.hackerone import H1BountyRange
        br = H1BountyRange(severity="low", min_amount=100, max_amount=0)
        assert "$100+" in str(br)

    def test_bc_target_defaults(self):
        from agenticscanner.platforms.bugcrowd import BCTarget
        t = BCTarget(name="*.test.com")
        assert t.in_scope is True
        assert t.tags == []
        assert t.category == ""

    def test_h1_asset_defaults(self):
        from agenticscanner.platforms.hackerone import H1Asset
        a = H1Asset(identifier="*.test.com", asset_type="WILDCARD")
        assert a.eligible_for_bounty is False
        assert a.eligible_for_submission is True

    def test_submission_record_to_dict(self):
        from agenticscanner.platforms.report_submitter import SubmissionRecord
        r = SubmissionRecord(
            finding_id="f1", platform="hackerone", program="test",
            title="XSS", severity="high", status="submitted",
            report_id="123", report_url="https://hackerone.com/reports/123",
        )
        d = r.to_dict()
        assert d["finding_id"] == "f1"
        assert d["report_id"] == "123"
        assert d["platform"] == "hackerone"
