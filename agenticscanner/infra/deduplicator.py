"""
Finding Deduplication System — prevents duplicate vulnerability reports.
Uses URL normalization + category fingerprinting.
"""
import hashlib
import logging
from typing import Optional
from urllib.parse import urlparse, parse_qs, urlencode

logger = logging.getLogger(__name__)


class FindingDeduplicator:
    """Prevents duplicate findings using fingerprint-based dedup."""

    def __init__(self):
        self._fingerprints: set[str] = set()
        self._blocked_count = 0

    def _normalize_url(self, url: str) -> str:
        """Normalize URL: strip param values, sort params, lowercase."""
        if not url:
            return ""
        try:
            parsed = urlparse(url.lower().strip())
            base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
            if parsed.query:
                params = parse_qs(parsed.query, keep_blank_values=True)
                # Keep param names only, replace values with '*'
                normalized = {k: ["*"] for k in sorted(params.keys())}
                base += "?" + urlencode(normalized, doseq=True)
            return base
        except Exception:
            return url.lower().strip().split("?")[0]

    def fingerprint(self, category: str, url: str, title: str = "") -> str:
        """Generate unique fingerprint for a finding."""
        norm_url = self._normalize_url(url)
        norm_title = title.lower().strip() if title else ""
        key = f"{category.lower().strip()}:{norm_url}:{norm_title}"
        return hashlib.md5(key.encode()).hexdigest()[:16]

    def is_duplicate(self, category: str, url: str, title: str = "") -> bool:
        """Check if finding is a duplicate."""
        fp = self.fingerprint(category, url, title)
        if fp in self._fingerprints:
            self._blocked_count += 1
            logger.info(f"[Dedup] Blocked duplicate: {category} @ {url}")
            return True
        self._fingerprints.add(fp)
        return False

    def reset(self):
        """Reset dedup state."""
        self._fingerprints.clear()
        self._blocked_count = 0

    @property
    def stats(self) -> dict:
        return {"unique": len(self._fingerprints), "blocked": self._blocked_count}
