"""
TLS Fingerprinting Transport — curl_cffi based HTTP client for JA3/JA4 spoofing.
Allows impersonating real browser TLS signatures to bypass WAFs that block on
client fingerprint (Cloudflare, Akamai, AWS WAF, etc.).
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

# Browser impersonation profiles for curl_cffi
BROWSER_PROFILES = {
    "chrome": "chrome120",
    "chrome119": "chrome119",
    "chrome120": "chrome120",
    "chrome124": "chrome124",
    "firefox": "firefox121",
    "firefox121": "firefox121",
    "firefox123": "firefox123",
    "safari": "safari17_0",
    "safari17": "safari17_0",
    "safari17_2": "safari17_2",
    "edge": "edge120",
    "edge120": "edge120",
}

DEFAULT_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"


@dataclass
class TLSRequest:
    """Request compatible with web_audit.Request."""
    method: str
    url: str
    headers: dict
    body: Optional[str] = None
    content_type: str = ""

    @property
    def is_get(self) -> bool:
        return self.method.upper() in ("GET", "HEAD", "OPTIONS")


@dataclass
class TLSResponse:
    """Response compatible with web_audit.Response."""
    status: int
    headers: dict
    text: str
    url: str
    first_status: int = 0
    elapsed_ms: float = 0.0
    error: str = ""


class TLSFingerprintedClient:
    """
    curl_cffi based async HTTP client with browser TLS fingerprint impersonation.
    
    Usage:
        client = TLSFingerprintedClient(impersonate="chrome120")
        async with client:
            resp = await client.send(request)
    """
    
    def __init__(
        self,
        impersonate: str = "chrome120",
        concurrency: int = 12,
        timeout: float = 12.0,
        proxy: str = "",
        default_headers: Optional[dict] = None,
        verify: bool = False,
        request_guard=None,
    ):
        self.impersonate = impersonate
        self.concurrency = concurrency
        self.timeout = timeout
        self.proxy = proxy or None
        self.verify = verify
        self.request_guard = request_guard
        self.policy_denials: set[str] = set()
        
        # Default headers matching the impersonated browser
        self.default_headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        if default_headers:
            self.default_headers.update(default_headers)
        
        self._session = None
        self._sem = None
        self._throttle_until = 0.0
        self._retry_429 = 3
        
        # Check if curl_cffi is available
        self._curl_cffi_available = self._check_curl_cffi()
        if not self._curl_cffi_available:
            logger.warning("[TLS Client] curl_cffi not available - install with: pip install curl_cffi")
    
    def _check_curl_cffi(self) -> bool:
        """Check if curl_cffi is installed and has the requested profile."""
        try:
            import curl_cffi.requests as curl_requests
            # Check if the impersonate profile exists
            session = curl_requests.AsyncSession(impersonate=self.impersonate)
            return True
        except Exception as e:
            logger.debug(f"[TLS Client] curl_cffi check failed: {e}")
            return False
    
    async def __aenter__(self):
        if not self._curl_cffi_available:
            raise RuntimeError("curl_cffi not available. Install: pip install curl_cffi")
        
        import curl_cffi.requests as curl_requests
        import asyncio
        
        self._sem = asyncio.Semaphore(self.concurrency)
        
        # Create curl_cffi session with browser impersonation
        self._session = curl_requests.AsyncSession(
            impersonate=self.impersonate,
            timeout=self.timeout,
            verify=self.verify,
            proxy=self.proxy,
        )
        
        # Set default headers
        for k, v in self.default_headers.items():
            self._session.headers[k] = v
        
        return self
    
    async def __aexit__(self, *exc):
        if self._session:
            try:
                await self._session.close()
            except AttributeError:
                # Fallback for older versions that use aclose
                await self._session.aclose()
    
    def reset_auth_session(self):
        """Clear cookies and auth headers for new credential attempt."""
        if self._session:
            self._session.cookies.clear()
            for key in ("cookie", "authorization"):
                self._session.headers.pop(key, None)
    
    async def _wait_backoff(self, delay: float):
        if self.request_guard is None:
            await asyncio.sleep(delay)
            return
        try:
            # Policy system removed - use simple sleep
            await asyncio.sleep(delay)
        except Exception as error:
            self.policy_denials.add(str(error))
            raise
    
    async def send(self, req: TLSRequest, follow_redirects: Optional[bool] = None) -> TLSResponse:
        """Send an HTTP request with browser TLS fingerprint."""
        if not self._session:
            raise RuntimeError("Client not initialized - use async with")
        
        async with self._sem:
            headers = dict(self.default_headers)
            headers.update(req.headers or {})
            
            # Handle redirects
            allow_redirects = True
            if self.request_guard is not None:
                allow_redirects = False
            if follow_redirects is not None:
                allow_redirects = follow_redirects
            
            # Prepare request data
            data = req.body if req.body else None
            
            attempts = 0
            while True:
                # Check throttle
                now = time.monotonic()
                if now < self._throttle_until:
                    await self._wait_backoff(self._throttle_until - now)
                
                try:
                    start = time.monotonic()
                    
                    # Make the request
                    resp = await self._session.request(
                        method=req.method,
                        url=req.url,
                        headers=headers,
                        data=data,
                        allow_redirects=allow_redirects,
                        timeout=self.timeout,
                    )
                    
                    elapsed_ms = (time.monotonic() - start) * 1000
                    
                    # Handle 429 rate limiting
                    if resp.status_code == 429:
                        attempts += 1
                        if attempts > self._retry_429:
                            return TLSResponse(
                                status=resp.status_code,
                                headers=dict(resp.headers),
                                text=resp.text,
                                url=str(resp.url),
                                elapsed_ms=elapsed_ms,
                                error="Rate limited (429) - max retries exceeded"
                            )
                        backoff = min(30.0, 2.0 * attempts)
                        self._throttle_until = time.monotonic() + backoff
                        await self._wait_backoff(backoff)
                        continue
                    
                    # Success - reset throttle
                    self._throttle_until = 0.0
                    
                    return TLSResponse(
                        status=resp.status_code,
                        headers=dict(resp.headers),
                        text=resp.text,
                        url=str(resp.url),
                        first_status=resp.status_code,
                        elapsed_ms=elapsed_ms,
                    )
                    
                except Exception as e:
                    elapsed_ms = (time.monotonic() - start) * 1000
                    logger.debug(f"[TLS Client] Request failed: {e}")
                    
                    if self.request_guard is not None:
                        try:
                            from agenticscanner.infra.execution_boundary import await_policy_io
                            await await_policy_io(self.request_guard, lambda: None)
                        except Exception:
                            pass
                    
                    return TLSResponse(
                        status=0,
                        headers={},
                        text="",
                        url=req.url,
                        elapsed_ms=elapsed_ms,
                        error=str(e)
                    )


async def create_tls_client(
    impersonate: Optional[str] = None,
    **kwargs
) -> Optional[TLSFingerprintedClient]:
    """
    Factory function to create a TLS fingerprinted client.
    
    Returns None if curl_cffi is not available or impersonate profile is invalid.
    """
    profile = impersonate or os.getenv("WEB_AUDIT_IMPERSONATE", "chrome120")
    
    if profile not in BROWSER_PROFILES:
        logger.warning(f"[TLS Client] Unknown profile: {profile}. Available: {list(BROWSER_PROFILES.keys())}")
        profile = "chrome120"
    
    try:
        client = TLSFingerprintedClient(impersonate=BROWSER_PROFILES[profile], **kwargs)
        if not client._curl_cffi_available:
            return None
        return client
    except Exception as e:
        logger.warning(f"[TLS Client] Failed to create client: {e}")
        return None
