"""
Rate Limit Manager & AI Response Cache.
Tracks per-provider call budgets and cools down automatically.
"""
import hashlib
import logging
import time
import threading
from collections import defaultdict
from typing import Optional

logger = logging.getLogger(__name__)


class RateLimitManager:
    """Per-provider rate limit tracking with automatic cooldown."""

    def __init__(self):
        self._cooldowns: dict[str, float] = {}           # provider -> cooldown_until
        self._minute_counts: dict[str, list[float]] = defaultdict(list)  # provider -> [timestamps]
        self._lock = threading.Lock()

        # Provider-specific limits (requests per minute)
        self.limits = {
            "groq": 25,         # Groq free: 30 RPM, keep 5 buffer
            "gemini": 10,       # Gemini free: 15 RPM
            "openrouter": 15,   # OpenRouter free: ~20 RPM
            "huggingface": 10,
            "ollama": 999,      # Local: no limit
        }

    def can_call(self, provider: str) -> bool:
        """Check if provider is available (not rate-limited, under RPM budget)."""
        now = time.time()
        with self._lock:
            # Check explicit cooldown
            if provider in self._cooldowns:
                if now < self._cooldowns[provider]:
                    return False
                else:
                    del self._cooldowns[provider]

            # Check RPM budget
            limit = self.limits.get(provider, 30)
            window = self._minute_counts[provider]
            # Remove entries older than 60s
            window[:] = [t for t in window if now - t < 60]
            return len(window) < limit

    def record_call(self, provider: str):
        """Record a successful API call."""
        with self._lock:
            self._minute_counts[provider].append(time.time())

    def mark_rate_limited(self, provider: str, seconds: int = 60):
        """Mark provider as rate-limited for given seconds."""
        with self._lock:
            self._cooldowns[provider] = time.time() + seconds
        logger.warning(f"[RateLimit] {provider} cooldown {seconds}s")

    def get_wait_time(self, provider: str) -> float:
        """Get seconds to wait before provider is available."""
        now = time.time()
        with self._lock:
            if provider in self._cooldowns:
                remaining = self._cooldowns[provider] - now
                if remaining > 0:
                    return remaining
            # Check RPM window
            limit = self.limits.get(provider, 30)
            window = self._minute_counts[provider]
            window[:] = [t for t in window if now - t < 60]
            if len(window) >= limit:
                # Wait until oldest entry expires
                return 60 - (now - window[0]) + 0.5
        return 0

    def status(self) -> dict:
        """Return current status of all providers."""
        now = time.time()
        result = {}
        for p in self.limits:
            window = self._minute_counts.get(p, [])
            window = [t for t in window if now - t < 60]
            cd = self._cooldowns.get(p, 0)
            result[p] = {
                "rpm_used": len(window),
                "rpm_limit": self.limits.get(p, 30),
                "cooldown_remaining": max(0, cd - now),
                "available": self.can_call(p),
            }
        return result


class AIResponseCache:
    """Cache for AI responses to avoid duplicate API calls."""

    def __init__(self, ttl: int = 1800, max_size: int = 200):
        self._cache: dict[str, dict] = {}
        self._ttl = ttl
        self._max_size = max_size
        self._hits = 0
        self._misses = 0

    def _hash(self, system_prompt: str, prompt: str) -> str:
        """Generate cache key from prompts."""
        combined = f"{system_prompt[:200]}||{prompt[:500]}"
        return hashlib.sha256(combined.encode()).hexdigest()[:24]

    def get(self, system_prompt: str, prompt: str) -> Optional[str]:
        """Look up cached response."""
        key = self._hash(system_prompt, prompt)
        entry = self._cache.get(key)
        if entry and (time.time() - entry["ts"] < self._ttl):
            self._hits += 1
            logger.debug(f"[Cache] HIT ({self._hits}/{self._hits + self._misses})")
            return entry["response"]
        self._misses += 1
        return None

    def put(self, system_prompt: str, prompt: str, response: str):
        """Store response in cache."""
        if len(self._cache) >= self._max_size:
            # Evict oldest
            oldest_key = min(self._cache, key=lambda k: self._cache[k]["ts"])
            del self._cache[oldest_key]
        key = self._hash(system_prompt, prompt)
        self._cache[key] = {"response": response, "ts": time.time()}

    @property
    def stats(self) -> dict:
        return {"hits": self._hits, "misses": self._misses, "size": len(self._cache)}
