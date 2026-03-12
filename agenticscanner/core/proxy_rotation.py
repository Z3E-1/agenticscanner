"""
Proxy & IP Rotation — Round-robin proxy chains, evasion headers, rate-aware rotation.
"""
import itertools
import logging
import random
import time
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class ProxyEntry:
    url: str  # e.g. "socks5://user:pass@host:port" or "http://host:port"
    protocol: str = "http"  # http, https, socks4, socks5
    country: str = ""
    last_used: float = 0.0
    fail_count: int = 0
    avg_latency_ms: float = 0.0
    _request_count: int = 0

    @property
    def is_healthy(self) -> bool:
        return self.fail_count < 3

    def record_success(self, latency_ms: float):
        self._request_count += 1
        self.fail_count = max(0, self.fail_count - 1)
        # Running average
        self.avg_latency_ms = (
            (self.avg_latency_ms * (self._request_count - 1) + latency_ms) / self._request_count
        )
        self.last_used = time.time()

    def record_failure(self):
        self.fail_count += 1
        self.last_used = time.time()


class ProxyRotator:
    """Manage and rotate proxies for evasion and rate-limit avoidance."""

    def __init__(
        self,
        proxies: Optional[list[str]] = None,
        rotation_strategy: str = "round_robin",  # round_robin, random, least_used, latency
        cooldown_seconds: float = 2.0,
        max_failures: int = 3,
    ):
        self._entries: list[ProxyEntry] = []
        self._cycle = None
        self._strategy = rotation_strategy
        self._cooldown = cooldown_seconds
        self._max_failures = max_failures
        self._index = 0

        if proxies:
            for p in proxies:
                self.add_proxy(p)

    def add_proxy(self, url: str, protocol: str = "", country: str = ""):
        """Add a proxy to the pool."""
        if not protocol:
            if url.startswith("socks5"):
                protocol = "socks5"
            elif url.startswith("socks4"):
                protocol = "socks4"
            elif url.startswith("https"):
                protocol = "https"
            else:
                protocol = "http"

        entry = ProxyEntry(url=url, protocol=protocol, country=country)
        self._entries.append(entry)
        self._rebuild_cycle()

    def add_proxies_from_file(self, filepath: str):
        """Load proxies from a file (one per line: protocol://host:port)."""
        try:
            with open(filepath, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        self.add_proxy(line)
            logger.info(f"Loaded {len(self._entries)} proxies from {filepath}")
        except Exception as e:
            logger.error(f"Failed to load proxies from {filepath}: {e}")

    def _rebuild_cycle(self):
        healthy = [e for e in self._entries if e.is_healthy]
        if healthy:
            self._cycle = itertools.cycle(healthy)

    @property
    def pool_size(self) -> int:
        return len([e for e in self._entries if e.is_healthy])

    def get_next(self) -> Optional[str]:
        """Get the next proxy URL based on the rotation strategy."""
        healthy = [e for e in self._entries if e.is_healthy]
        if not healthy:
            logger.warning("No healthy proxies available")
            return None

        now = time.time()

        if self._strategy == "round_robin":
            entry = self._get_round_robin(healthy, now)
        elif self._strategy == "random":
            entry = self._get_random(healthy, now)
        elif self._strategy == "least_used":
            entry = self._get_least_used(healthy, now)
        elif self._strategy == "latency":
            entry = self._get_lowest_latency(healthy, now)
        else:
            entry = self._get_round_robin(healthy, now)

        if entry:
            entry.last_used = now
            return entry.url
        return None

    def _get_round_robin(self, healthy: list[ProxyEntry], now: float) -> Optional[ProxyEntry]:
        """Round-robin with cooldown respect."""
        for _ in range(len(healthy)):
            self._index = (self._index + 1) % len(healthy)
            entry = healthy[self._index]
            if now - entry.last_used >= self._cooldown:
                return entry
        # If all on cooldown, return the oldest-used one
        return min(healthy, key=lambda e: e.last_used)

    def _get_random(self, healthy: list[ProxyEntry], now: float) -> Optional[ProxyEntry]:
        available = [e for e in healthy if now - e.last_used >= self._cooldown]
        if available:
            return random.choice(available)
        return random.choice(healthy)

    def _get_least_used(self, healthy: list[ProxyEntry], now: float) -> Optional[ProxyEntry]:
        return min(healthy, key=lambda e: e._request_count)

    def _get_lowest_latency(self, healthy: list[ProxyEntry], now: float) -> Optional[ProxyEntry]:
        tested = [e for e in healthy if e._request_count > 0]
        if tested:
            return min(tested, key=lambda e: e.avg_latency_ms)
        return random.choice(healthy)

    def report_success(self, proxy_url: str, latency_ms: float):
        """Report successful use of a proxy."""
        for e in self._entries:
            if e.url == proxy_url:
                e.record_success(latency_ms)
                return

    def report_failure(self, proxy_url: str):
        """Report failed use of a proxy."""
        for e in self._entries:
            if e.url == proxy_url:
                e.record_failure()
                if not e.is_healthy:
                    logger.warning(f"Proxy {proxy_url} marked unhealthy after {e.fail_count} failures")
                    self._rebuild_cycle()
                return

    def get_evasion_headers(self) -> dict:
        """Generate randomized headers for WAF evasion."""
        ip = f"{random.randint(1,254)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        ua_pool = [
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
            "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
        ]

        headers = {
            "User-Agent": random.choice(ua_pool),
            "X-Forwarded-For": ip,
            "X-Real-IP": ip,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.8", "de-DE,de;q=0.9"]),
            "Accept-Encoding": "gzip, deflate, br",
            "Connection": "keep-alive",
        }

        # Randomly include some optional headers
        if random.random() > 0.5:
            headers["DNT"] = "1"
        if random.random() > 0.5:
            headers["Upgrade-Insecure-Requests"] = "1"
        if random.random() > 0.7:
            headers["Cache-Control"] = random.choice(["no-cache", "max-age=0"])

        return headers

    def get_status(self) -> dict:
        """Get pool status summary."""
        healthy = [e for e in self._entries if e.is_healthy]
        return {
            "total_proxies": len(self._entries),
            "healthy_proxies": len(healthy),
            "unhealthy_proxies": len(self._entries) - len(healthy),
            "strategy": self._strategy,
            "cooldown_seconds": self._cooldown,
            "proxies": [
                {
                    "url": e.url[:30] + "...",
                    "protocol": e.protocol,
                    "healthy": e.is_healthy,
                    "fail_count": e.fail_count,
                    "avg_latency_ms": round(e.avg_latency_ms, 1),
                    "requests": e._request_count,
                }
                for e in self._entries
            ],
        }
