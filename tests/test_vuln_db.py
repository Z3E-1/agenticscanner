"""
Unit tests for VulnDB — verifies all categories have proper metadata.
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from agenticscanner.core.vuln_db import VULN_DB, VulnInfo, enrich_finding, get_compliance_summary


class TestVulnDB:
    """Test VulnDB completeness and correctness."""

    def test_minimum_categories(self):
        """Must have at least 50 categories after expansion."""
        assert len(VULN_DB) >= 50, f"Only {len(VULN_DB)} categories — need 50+"

    def test_all_entries_have_cwe(self):
        """Every entry must have a CWE ID."""
        for cat, info in VULN_DB.items():
            assert info.cwe_id, f"{cat}: missing CWE ID"
            assert info.cwe_id.startswith("CWE-"), f"{cat}: invalid CWE format: {info.cwe_id}"

    def test_all_entries_have_owasp(self):
        """Every entry must have OWASP category."""
        for cat, info in VULN_DB.items():
            assert info.owasp_category, f"{cat}: missing OWASP category"
            assert info.owasp_id, f"{cat}: missing OWASP ID"

    def test_all_entries_have_remediation(self):
        """Every entry must have remediation text."""
        for cat, info in VULN_DB.items():
            assert info.remediation, f"{cat}: missing remediation"
            assert len(info.remediation) > 20, f"{cat}: remediation too short"

    def test_all_entries_have_cvss_score(self):
        """Every entry must have a CVSS score."""
        for cat, info in VULN_DB.items():
            assert 0 <= info.cvss_score <= 10, f"{cat}: invalid CVSS score {info.cvss_score}"

    def test_all_entries_have_cvss_vector(self):
        """Every entry must have a CVSS vector string."""
        for cat, info in VULN_DB.items():
            if info.cvss_score > 0:
                assert info.cvss_vector, f"{cat}: missing CVSS vector"

    def test_all_entries_have_references(self):
        """Every entry must have at least one reference URL."""
        for cat, info in VULN_DB.items():
            assert info.references, f"{cat}: missing references"
            for ref in info.references:
                assert ref.startswith("http"), f"{cat}: invalid reference URL: {ref}"

    def test_critical_categories_present(self):
        """Essential bug bounty categories must exist."""
        required = [
            "sqli", "xss", "lfi", "ssti", "rce", "ssrf", "csrf", "cors",
            "idor", "jwt", "xxe", "file_upload", "subdomain_takeover",
            "deserialization", "smuggling", "bola", "bfla", "mass_assignment",
            "oauth_misconfig", "prototype_pollution",
        ]
        for cat in required:
            assert cat in VULN_DB, f"Missing critical category: {cat}"

    def test_enrich_finding_known(self):
        info = enrich_finding("sqli")
        assert info.cwe_id == "CWE-89"
        assert info.cvss_score == 9.8

    def test_enrich_finding_unknown(self):
        info = enrich_finding("nonexistent_vuln_type")
        assert info.cwe_id == "CWE-0"

    def test_compliance_summary(self):
        findings = [
            {"category": "sqli", "title": "SQLi in login"},
            {"category": "xss", "title": "Reflected XSS"},
        ]
        summary = get_compliance_summary(findings)
        assert "pci_dss" in summary
        assert "owasp_top10" in summary
        assert len(summary["owasp_top10"]) > 0


class TestNewCategories:
    """Test newly added categories have proper data."""

    NEW_CATEGORIES = [
        "nosql_injection", "ldap_injection", "prototype_pollution",
        "oauth_misconfig", "saml_bypass", "hpp", "mass_assignment",
        "bola", "bfla", "session_fixation", "2fa_bypass",
        "business_logic", "api_abuse", "graphql_batching",
        "dns_rebinding", "path_traversal", "email_injection",
        "sspp", "password_reset", "account_takeover",
    ]

    @pytest.mark.parametrize("category", NEW_CATEGORIES)
    def test_new_category_exists(self, category):
        assert category in VULN_DB, f"New category '{category}' not in VULN_DB"

    @pytest.mark.parametrize("category", NEW_CATEGORIES)
    def test_new_category_complete(self, category):
        info = VULN_DB[category]
        assert info.cwe_id and info.cwe_id.startswith("CWE-")
        assert info.owasp_category
        assert info.owasp_id
        assert info.remediation
        assert info.cvss_score > 0
        assert info.references


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
