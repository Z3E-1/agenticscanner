"""
Rate Limiter — Token Bucket & Adaptive Throttling.

Features:
  - Token bucket algorithm for global rate limiting
  - Per-target adaptive throttling
  - Concurrent request limiter
  - WAF module integration hooks
  - Thread-safe design
"""
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TargetConfig:
    """Per-target rate configuration."""
    requests_per_second: float = 10.0
    max_concurrent: int = 5
    delay_on_429: float = 30.0
    delay_on_waf: float = 10.0
    backoff_multiplier: float = 2.0
    max_delay: float = 120.0


class TokenBucket:
    """Token bucket rate limiter — thread-safe.

    Tokens are added at a fixed rate. Each request consumes one token.
    If no tokens are available, the caller blocks until one is added.
    """

    def __init__(self, rate: float = 10.0, capacity: int = 20):
        """
        Args:
            rate: Tokens per second
            capacity: Maximum bucket size (burst capacity)
        """
        self._rate = max(0.1, rate)
        self._capacity = max(1, capacity)
        self._tokens = float(capacity)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, timeout: float = 60.0) -> bool:
        """Acquire a token, blocking until one is available or timeout.

        Returns True if token acquired, False on timeout.
        """
        deadline = time.monotonic() + timeout
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return True
                wait_time = (1.0 - self._tokens) / self._rate

            if time.monotonic() + wait_time > deadline:
                return False
            time.sleep(min(wait_time, 0.5))

    def _refill(self):
        """Add tokens based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
        self._last_refill = now

    def update_rate(self, new_rate: float):
        """Dynamically adjust the token rate."""
        with self._lock:
            self._rate = max(0.1, new_rate)

    @property
    def available_tokens(self) -> float:
        with self._lock:
            self._refill()
            return self._tokens


class ConcurrencyLimiter:
    """Limits the number of concurrent requests using a semaphore."""

    def __init__(self, max_concurrent: int = 5):
        self._semaphore = threading.Semaphore(max_concurrent)
        self._active = 0
        self._lock = threading.Lock()

    def acquire(self, timeout: float = 60.0) -> bool:
        result = self._semaphore.acquire(timeout=timeout)
        if result:
            with self._lock:
                self._active += 1
        return result

    def release(self):
        with self._lock:
            self._active = max(0, self._active - 1)
        self._semaphore.release()

    @property
    def active_count(self) -> int:
        with self._lock:
            return self._active


class RateLimiter:
    """Global rate limiter with per-target adaptive throttling.

    Combines token bucket rate limiting with concurrent request limiting.
    Integrates with WAF detection to automatically slow down when WAFs
    block requests or rate-limit the scanner.

    Usage:
        rl = RateLimiter(global_rps=10, max_concurrent=5)
        rl.configure_target("example.com", requests_per_second=5)

        with rl.throttle("example.com"):
            # make request
            pass

        rl.report_waf_block("example.com")  # auto-slows
        rl.report_rate_limit("example.com")  # auto-slows more
    """

    def __init__(self, global_rps: float = 10.0, max_concurrent: int = 5):
        self._global_bucket = TokenBucket(rate=global_rps, capacity=int(global_rps * 2))
        self._concurrency = ConcurrencyLimiter(max_concurrent)
        self._target_buckets: dict[str, TokenBucket] = {}
        self._target_configs: dict[str, TargetConfig] = {}
        self._target_delays: dict[str, float] = {}
        self._lock = threading.Lock()

    def configure_target(self, target: str, **kwargs):
        """Set per-target rate configuration."""
        with self._lock:
            config = self._target_configs.get(target, TargetConfig())
            for k, v in kwargs.items():
                if hasattr(config, k):
                    setattr(config, k, v)
            self._target_configs[target] = config
            self._target_buckets[target] = TokenBucket(
                rate=config.requests_per_second,
                capacity=int(config.requests_per_second * 2),
            )

    def throttle(self, target: str = ""):
        """Context manager that rate-limits and concurrency-limits a request.

        Usage:
            with rl.throttle("example.com"):
                # make request
                pass
        """
        return _ThrottleContext(self, target)

    def acquire(self, target: str = "", timeout: float = 60.0) -> bool:
        """Manually acquire rate limit and concurrency tokens."""
        # Apply adaptive delay
        delay = self._target_delays.get(target, 0)
        if delay > 0:
            time.sleep(delay)

        # Global rate limit
        if not self._global_bucket.acquire(timeout):
            return False

        # Per-target rate limit
        with self._lock:
            bucket = self._target_buckets.get(target)
        if bucket and not bucket.acquire(timeout):
            return False

        # Concurrency limit
        return self._concurrency.acquire(timeout)

    def release(self, target: str = ""):
        """Release concurrency token."""
        self._concurrency.release()

    def report_waf_block(self, target: str):
        """Report that a WAF blocked a request — increase delay."""
        with self._lock:
            config = self._target_configs.get(target, TargetConfig())
            current = self._target_delays.get(target, 0)
            new_delay = max(current * config.backoff_multiplier, config.delay_on_waf)
            self._target_delays[target] = min(new_delay, config.max_delay)
            # Also slow down the target bucket
            bucket = self._target_buckets.get(target)
            if bucket:
                bucket.update_rate(max(0.5, config.requests_per_second / 2))
        logger.warning(f"[RateLimit] WAF block on {target} — delay increased to {new_delay:.1f}s")

    def report_rate_limit(self, target: str):
        """Report a 429 response — engage significant backoff."""
        with self._lock:
            config = self._target_configs.get(target, TargetConfig())
            self._target_delays[target] = min(config.delay_on_429, config.max_delay)
            bucket = self._target_buckets.get(target)
            if bucket:
                bucket.update_rate(max(0.2, config.requests_per_second / 4))
        logger.warning(f"[RateLimit] 429 on {target} — engaging backoff ({config.delay_on_429}s)")

    def report_success(self, target: str):
        """Report a successful request — gradually reduce delay."""
        with self._lock:
            current = self._target_delays.get(target, 0)
            if current > 0:
                self._target_delays[target] = max(0, current * 0.9)

    def reset_target(self, target: str):
        """Reset all throttling for a target."""
        with self._lock:
            self._target_delays.pop(target, None)
            config = self._target_configs.get(target, TargetConfig())
            self._target_buckets[target] = TokenBucket(
                rate=config.requests_per_second,
                capacity=int(config.requests_per_second * 2),
            )

    @property
    def stats(self) -> dict:
        """Return current rate limiter statistics."""
        with self._lock:
            return {
                "global_tokens": self._global_bucket.available_tokens,
                "active_requests": self._concurrency.active_count,
                "target_delays": dict(self._target_delays),
                "configured_targets": list(self._target_configs.keys()),
            }


class _ThrottleContext:
    """Context manager for rate-limited request execution."""

    def __init__(self, limiter: RateLimiter, target: str):
        self._limiter = limiter
        self._target = target

    def __enter__(self):
        self._limiter.acquire(self._target)
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self._limiter.release(self._target)
        return False
