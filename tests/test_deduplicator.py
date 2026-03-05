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
        assert not self.dedup.is_duplicate("xss", "http://example.com/page?q=1", "XSS in q")
        assert self.dedup.is_duplicate("xss", "http://example.com/page?q=1", "XSS in q")

    def test_different_urls_kept(self):
        assert not self.dedup.is_duplicate("xss", "http://example.com/page1?q=1", "XSS in q")
        assert not self.dedup.is_duplicate("xss", "http://example.com/page2?q=1", "XSS in q")

    def test_different_categories_kept(self):
        assert not self.dedup.is_duplicate("xss", "http://example.com/page?q=1", "XSS")
        assert not self.dedup.is_duplicate("sqli", "http://example.com/page?q=1", "SQLi")

    def test_empty_findings(self):
        assert not self.dedup.is_duplicate("", "", "")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
