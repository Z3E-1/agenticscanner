"""
Unit tests for finding deduplication logic.
"""
import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

try:
    from agenticscanner.core.deduplicator import FindingDeduplicator
    HAS_DEDUP = True
except ImportError:
    HAS_DEDUP = False


@pytest.mark.skipif(not HAS_DEDUP, reason="FindingDeduplicator not available")
class TestFindingDeduplicator:
    """Test finding deduplication."""

    def setup_method(self):
        self.dedup = FindingDeduplicator()

    def test_exact_duplicate_rejected(self):
        findings = [
            {"category": "xss", "url": "http://example.com/page?q=1", "title": "XSS in q"},
            {"category": "xss", "url": "http://example.com/page?q=1", "title": "XSS in q"},
        ]
        result = self.dedup.deduplicate(findings)
        assert len(result) == 1

    def test_different_urls_kept(self):
        findings = [
            {"category": "xss", "url": "http://example.com/page1?q=1", "title": "XSS in q"},
            {"category": "xss", "url": "http://example.com/page2?q=1", "title": "XSS in q"},
        ]
        result = self.dedup.deduplicate(findings)
        assert len(result) == 2

    def test_different_categories_kept(self):
        findings = [
            {"category": "xss", "url": "http://example.com/page?q=1", "title": "XSS"},
            {"category": "sqli", "url": "http://example.com/page?q=1", "title": "SQLi"},
        ]
        result = self.dedup.deduplicate(findings)
        assert len(result) == 2

    def test_empty_findings(self):
        result = self.dedup.deduplicate([])
        assert len(result) == 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
