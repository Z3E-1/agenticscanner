"""
CAPTCHA / anti-bot challenge solving (#15) — for AUTHORIZED engagements only.

Many real targets sit behind Cloudflare or a CAPTCHA (reCAPTCHA / hCaptcha / Turnstile)
that blocks automated scanning before the app is even reachable. This module:
  * detects the challenge type + sitekey on a page,
  * solves reCAPTCHA v2/v3, hCaptcha and Turnstile via a solving service (2captcha API), and
  * bypasses a Cloudflare JS challenge via a self-hosted FlareSolverr instance.

Everything is gated behind explicit config (a solving API key / a FlareSolverr URL) — nothing
runs unless the operator set it up for their authorized target. No dependencies beyond stdlib.
"""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)


def detect_captcha(html: str) -> dict:
    """Identify the anti-bot challenge on a page. Returns {'type': ..., 'sitekey': ...}
    where type is one of recaptcha_v2 / recaptcha_v3 / hcaptcha / turnstile / cloudflare / none."""
    h = html or ""
    low = h.lower()

    def sitekey(*pats: str) -> str:
        for p in pats:
            m = re.search(p, h, re.IGNORECASE)
            if m:
                return m.group(1)
        return ""

    if "challenges.cloudflare.com/turnstile" in low or "cf-turnstile" in low:
        return {"type": "turnstile", "sitekey": sitekey(r'data-sitekey=["\']([^"\']+)')}
    if "hcaptcha.com/1/api.js" in low or "h-captcha" in low:
        return {"type": "hcaptcha", "sitekey": sitekey(r'data-sitekey=["\']([^"\']+)')}
    if "recaptcha/api.js" in low or "g-recaptcha" in low or "grecaptcha" in low:
        is_v3 = "recaptcha/api.js?render=" in low
        return {"type": "recaptcha_v3" if is_v3 else "recaptcha_v2",
                "sitekey": sitekey(r'data-sitekey=["\']([^"\']+)', r'render=([A-Za-z0-9_\-]{20,})')}
    if ("just a moment" in low or "checking your browser" in low
            or "cf-chl" in low or "__cf_chl" in low or "cf_chl_opt" in low):
        return {"type": "cloudflare", "sitekey": ""}
    return {"type": "none", "sitekey": ""}


class CaptchaSolver:
    """Solve token-based CAPTCHAs via the 2captcha HTTP API (in.php submit → res.php poll)."""

    def __init__(self, api_key: str, provider: str = "2captcha", timeout: int = 180):
        self.api_key = api_key
        self.provider = provider
        self.timeout = timeout
        self.base = "https://2captcha.com"

    def _http(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "agenticscanner"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read().decode("utf-8", errors="replace")

    def solve(self, captcha_type: str, sitekey: str, page_url: str) -> str | None:
        """Submit a captcha job and poll for the solved token. Returns the token or None."""
        if not self.api_key or not sitekey:
            return None
        method = {
            "recaptcha_v2": {"method": "userrecaptcha"},
            "recaptcha_v3": {"method": "userrecaptcha", "version": "v3", "min_score": "0.3"},
            "hcaptcha": {"method": "hcaptcha"},
            "turnstile": {"method": "turnstile"},
        }.get(captcha_type)
        if not method:
            return None
        params = {"key": self.api_key, "googlekey": sitekey, "sitekey": sitekey,
                  "pageurl": page_url, "json": "1", **method}
        try:
            submit = json.loads(self._http(f"{self.base}/in.php?" + urllib.parse.urlencode(params)))
            if str(submit.get("status")) != "1":
                logger.warning(f"[captcha] submit failed: {submit.get('request')}")
                return None
            cid = submit["request"]
            deadline = time.time() + self.timeout
            while time.time() < deadline:
                time.sleep(6)
                res = json.loads(self._http(
                    f"{self.base}/res.php?key={self.api_key}&action=get&id={cid}&json=1"))
                if str(res.get("status")) == "1":
                    return res["request"]
                if res.get("request") != "CAPCHA_NOT_READY":
                    logger.warning(f"[captcha] solve error: {res.get('request')}")
                    return None
            return None
        except Exception as e:
            logger.warning(f"[captcha] solver error: {e}")
            return None


class FlareSolverr:
    """Bypass a Cloudflare JS challenge via a self-hosted FlareSolverr proxy (free, headless)."""

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def get(self, target_url: str, timeout_ms: int = 60000) -> dict | None:
        payload = json.dumps({"cmd": "request.get", "url": target_url, "maxTimeout": timeout_ms}).encode()
        req = urllib.request.Request(f"{self.base_url}/v1", data=payload,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_ms / 1000 + 10) as r:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
            sol = data.get("solution", {}) or {}
            cookies = "; ".join(f"{c['name']}={c['value']}" for c in sol.get("cookies", []))
            return {"cookies": cookies, "user_agent": sol.get("userAgent", ""),
                    "status": sol.get("status"), "html": (sol.get("response", "") or "")[:20000]}
        except Exception as e:
            logger.warning(f"[flaresolverr] error: {e}")
            return None
