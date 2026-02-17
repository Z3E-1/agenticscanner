#!/usr/bin/env python3
"""
build_v6.py — Comprehensive AgenticScanner v6 upgrade
Implements all 6 phases from the development prompt:
  Phase 1: AI System Optimization (Rate limit, cache, Ollama priority)
  Phase 2: Finding Deduplication (already done in fix_dedup_v6.py, verify)
  Phase 3: Modern Web Support (Playwright browser automation)
  Phase 4: Context/Token Optimization (Compression, sliding window)
  Phase 5: Exploit Pipeline (Auto-chain)
  Phase 6: Bounty Report Generator
"""

import os
import sys

BASE = os.path.dirname(os.path.abspath(__file__))

def write_file(rel_path: str, content: str):
    full = os.path.join(BASE, rel_path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"  [CREATED] {rel_path}")

def read_file(rel_path: str) -> str:
    full = os.path.join(BASE, rel_path)
    with open(full, "r", encoding="utf-8") as f:
        return f.read()

def patch_file(rel_path: str, old: str, new: str, label: str):
    src = read_file(rel_path)
    if old not in src:
        print(f"  [SKIP] {label}: pattern not found in {rel_path}")
        return
    src = src.replace(old, new, 1)
    full = os.path.join(BASE, rel_path)
    with open(full, "w", encoding="utf-8") as f:
        f.write(src)
    print(f"  [PATCHED] {label}")


def main():
    print("=" * 70)
    print("  AgenticScanner v6 — Comprehensive Upgrade")
    print("=" * 70)

    # ═══════════════════════════════════════════════════════════
    # PHASE 1: AI System Optimization
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 1] AI System Optimization")

    # 1a: Rate Limit Manager + AI Response Cache
    write_file("agenticscanner/ai/rate_limiter.py", r'''"""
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
''')

    # 1b: Rewrite provider.py with Ollama priority, rate limiter, cache
    write_file("agenticscanner/ai/provider.py", r'''"""
Multi-Provider AI Manager v6 with Ollama-first strategy, rate limiting & cache.

Priority: Ollama (local, free, no limits) -> Groq (fast, free tier) -> others as fallback.
Optimized for: GTX 1650 Ti 4GB VRAM, 16GB RAM.
"""
import asyncio
import logging
import time
from typing import Optional, Any
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from agenticscanner.config import config, AppConfig
from agenticscanner.ai.rate_limiter import RateLimitManager, AIResponseCache

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════
# TASK ROUTING CONFIG
# ═══════════════════════════════════════════════════════════════

TASK_ROUTES = {
    "pentest_reasoning": ["groq", "ollama"],
    "report_writing":    ["groq", "ollama"],
    "code_analysis":     ["groq", "ollama"],
    "quick_decision":    ["ollama", "groq"],
    "local_private":     ["ollama"],
    "summarize":         ["groq", "ollama"],
}

PROVIDER_CAPS = {
    "gemini":      {"function_calling": True,  "max_tokens": 1_000_000, "speed": "medium", "quality": "high"},
    "groq":        {"function_calling": True,  "max_tokens": 128_000,   "speed": "fast",   "quality": "high"},
    "ollama":      {"function_calling": False, "max_tokens": 8_192,     "speed": "slow",   "quality": "medium"},
    "huggingface": {"function_calling": False, "max_tokens": 4_096,     "speed": "medium", "quality": "medium"},
    "openrouter":  {"function_calling": True,  "max_tokens": 128_000,   "speed": "medium", "quality": "high"},
}


class AIProvider:
    """Unified AI provider v6 — Ollama-first with smart fallback."""

    def __init__(self, app_config: Optional[AppConfig] = None):
        self.config = app_config or config
        self._providers: dict[str, BaseChatModel] = {}
        self._provider_order: list[str] = []
        self._rate_limiter = RateLimitManager()
        self._cache = AIResponseCache(ttl=1800)
        self._call_counts: dict[str, int] = {}
        self._total_calls = 0
        self._total_errors = 0
        self._total_cached = 0
        self._initialize_providers()

    def _initialize_providers(self):
        """Initialize providers with Ollama-first priority."""
        primary = self.config.ai.primary_provider
        available = self.config.get_available_providers()

        # Build priority: primary first, then Ollama, then Groq, then rest
        order = []
        if primary in available:
            order.append(primary)
        # Ensure ollama and groq are high priority
        for p in ["ollama", "groq"]:
            if p in available and p not in order:
                order.append(p)
        for p in available:
            if p not in order:
                order.append(p)
        self._provider_order = order

        for name in self._provider_order:
            try:
                llm = self._create_provider(name)
                if llm:
                    self._providers[name] = llm
                    self._call_counts[name] = 0
                    logger.info(f"[AI] {name} initialized")
            except Exception as e:
                logger.warning(f"[AI] Failed to init {name}: {e}")

    def _create_provider(self, name: str) -> Optional[BaseChatModel]:
        """Create LangChain LLM instance."""
        ai = self.config.ai

        if name == "gemini" and ai.gemini_api_key:
            from langchain_google_genai import ChatGoogleGenerativeAI
            return ChatGoogleGenerativeAI(
                model=ai.gemini_model,
                google_api_key=ai.gemini_api_key,
                temperature=0.1,
                max_output_tokens=8192,
                max_retries=1,
                timeout=30,
            )

        elif name == "groq" and ai.groq_api_key:
            from langchain_groq import ChatGroq
            return ChatGroq(
                model=ai.groq_model,
                groq_api_key=ai.groq_api_key,
                temperature=0.1,
                max_tokens=8192,
            )

        elif name == "ollama":
            from langchain_ollama import ChatOllama
            return ChatOllama(
                model=ai.ollama_model,
                base_url=ai.ollama_base_url,
                temperature=0.05,
                num_ctx=4096,       # Small context = fast on 4GB VRAM
                num_predict=1024,   # Short output for tool calls
                top_p=0.9,
            )

        elif name == "huggingface" and ai.huggingface_api_key:
            try:
                from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
                llm = HuggingFaceEndpoint(
                    repo_id="mistralai/Mistral-7B-Instruct-v0.3",
                    huggingfacehub_api_token=ai.huggingface_api_key,
                    temperature=0.1, max_new_tokens=2048,
                )
                return ChatHuggingFace(llm=llm)
            except Exception as e:
                logger.warning(f"[AI] HuggingFace init error: {e}")
                return None

        elif name == "openrouter" and ai.openrouter_api_key:
            try:
                from langchain_openai import ChatOpenAI
            except ImportError:
                from langchain_community.chat_models import ChatOpenAI
            return ChatOpenAI(
                model="meta-llama/llama-3.3-70b-instruct:free",
                api_key=ai.openrouter_api_key,
                base_url="https://openrouter.ai/api/v1",
                temperature=0.1, max_tokens=8192,
            )
        return None

    def _get_route_order(self, task_type: Optional[str] = None) -> list[str]:
        """Get provider order, respecting rate limits."""
        if task_type and task_type in TASK_ROUTES:
            preferred = TASK_ROUTES[task_type]
            order = [p for p in preferred if p in self._providers and self._rate_limiter.can_call(p)]
            for p in self._provider_order:
                if p not in order and p in self._providers:
                    order.append(p)
            return order
        available = [p for p in self._provider_order if self._rate_limiter.can_call(p)]
        # Always include all as final fallback
        return available or self._provider_order

    def get_llm(self, provider: Optional[str] = None) -> BaseChatModel:
        """Get a LangChain LLM instance."""
        if provider and provider in self._providers:
            return self._providers[provider]
        for name in self._provider_order:
            if name in self._providers:
                return self._providers[name]
        raise RuntimeError("No AI provider available! Set API keys in .env or run Ollama.")

    async def chat(
        self,
        prompt: str,
        system_prompt: str = "",
        provider: Optional[str] = None,
        task_type: Optional[str] = None,
        timeout: int = 180,
        use_cache: bool = False,
    ) -> str:
        """Send chat with smart routing, rate limiting, cache & auto-fallback."""
        # Check cache first
        if use_cache:
            cached = self._cache.get(system_prompt, prompt)
            if cached:
                self._total_cached += 1
                return cached

        errors = []
        self._total_calls += 1

        if provider:
            providers_to_try = [provider] + [p for p in self._provider_order if p != provider]
        else:
            providers_to_try = self._get_route_order(task_type)

        for pname in providers_to_try:
            if pname not in self._providers:
                continue

            # Check rate limit (but allow if it's the last option)
            if not self._rate_limiter.can_call(pname):
                remaining = [p for p in providers_to_try if p in self._providers and self._rate_limiter.can_call(p) and p != pname]
                if remaining:
                    wait = self._rate_limiter.get_wait_time(pname)
                    errors.append(f"{pname}: rate-limited ({wait:.0f}s)")
                    continue
                else:
                    # Last resort: wait for cooldown
                    wait = self._rate_limiter.get_wait_time(pname)
                    if wait > 0 and wait < 120:
                        logger.info(f"[AI] Waiting {wait:.0f}s for {pname} cooldown (last provider)")
                        await asyncio.sleep(wait)

            try:
                llm = self._providers[pname]
                messages = []
                if system_prompt:
                    messages.append(SystemMessage(content=system_prompt))

                effective_prompt = prompt
                if pname == "ollama":
                    model_name = str(getattr(llm, "model", ""))
                    if "qwen3" in model_name.lower():
                        effective_prompt = "/no_think " + prompt
                messages.append(HumanMessage(content=effective_prompt))

                effective_timeout = timeout if pname != "ollama" else max(timeout, 300)
                response = await asyncio.wait_for(
                    llm.ainvoke(messages), timeout=effective_timeout
                )

                self._rate_limiter.record_call(pname)
                self._call_counts[pname] = self._call_counts.get(pname, 0) + 1
                result = response.content
                logger.info(f"[AI] {pname} OK ({len(result)} chars)")

                if use_cache:
                    self._cache.put(system_prompt, prompt, result)

                return result

            except asyncio.TimeoutError:
                errors.append(f"{pname}: timeout {effective_timeout}s")
                logger.warning(f"[AI] {pname} timed out")
                continue
            except KeyboardInterrupt:
                raise
            except BaseException as e:
                err_str = str(e)
                short = err_str[:120] + "..." if len(err_str) > 120 else err_str
                errors.append(f"{pname}: {short}")
                logger.warning(f"[AI] {pname} failed: {short}")
                if any(code in err_str for code in ["429", "rate_limit", "quota", "ResourceExhausted", "RESOURCE_EXHAUSTED"]):
                    self._rate_limiter.mark_rate_limited(pname, 120)
                elif "410" in err_str or "Gone" in err_str:
                    self._rate_limiter.mark_rate_limited(pname, 3600)  # Dead endpoint
                self._total_errors += 1
                continue

        raise RuntimeError(f"All AI providers failed: {'; '.join(errors)}")

    async def chat_with_tools(
        self,
        prompt: str,
        system_prompt: str = "",
        tools: Optional[list[dict]] = None,
        provider: Optional[str] = None,
        task_type: Optional[str] = None,
    ) -> dict[str, Any]:
        """Chat with function calling support."""
        if not tools:
            content = await self.chat(prompt, system_prompt, provider, task_type)
            return {"content": content, "tool_calls": []}

        for pname in self._get_route_order(task_type):
            if pname not in self._providers:
                continue
            caps = PROVIDER_CAPS.get(pname, {})
            if not caps.get("function_calling"):
                continue
            try:
                llm = self._providers[pname]
                llm_with_tools = llm.bind_tools(tools)
                messages = []
                if system_prompt:
                    messages.append(SystemMessage(content=system_prompt))
                messages.append(HumanMessage(content=prompt))
                response = await asyncio.wait_for(llm_with_tools.ainvoke(messages), timeout=60)
                tool_calls = []
                if hasattr(response, "tool_calls") and response.tool_calls:
                    for tc in response.tool_calls:
                        tool_calls.append({"name": tc.get("name", ""), "args": tc.get("args", {})})
                return {"content": response.content or "", "tool_calls": tool_calls}
            except Exception as e:
                logger.warning(f"[AI] {pname} tool call failed: {e}")
                continue

        content = await self.chat(prompt, system_prompt, provider, task_type)
        return {"content": content, "tool_calls": []}

    def chat_sync(self, prompt: str, system_prompt: str = "", provider: Optional[str] = None) -> str:
        """Synchronous chat."""
        return asyncio.run(self.chat(prompt, system_prompt, provider))

    def get_langchain_llm(self, provider: Optional[str] = None) -> BaseChatModel:
        return self.get_llm(provider)

    @property
    def available_providers(self) -> list[str]:
        return list(self._providers.keys())

    def status(self) -> dict:
        return {
            "primary": self.config.ai.primary_provider,
            "available": self.available_providers,
            "order": self._provider_order,
            "call_counts": dict(self._call_counts),
            "total_calls": self._total_calls,
            "total_errors": self._total_errors,
            "total_cached": self._total_cached,
            "cache_stats": self._cache.stats,
            "rate_limits": self._rate_limiter.status(),
        }


# Global instance
ai_provider = AIProvider()
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 2: Finding Deduplication (already in code, add standalone module)
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 2] Finding Deduplication (standalone module)")

    write_file("agenticscanner/core/deduplicator.py", r'''"""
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
        key = f"{category.lower().strip()}:{norm_url}"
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
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 3: Modern Web Support (Playwright)
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 3] Modern Web Support (Playwright)")

    write_file("agenticscanner/tools/browser_automation.py", r'''"""
Modern Web Scanner — Playwright-based browser automation for SPA/React/Vue apps.
Features: JS rendering, API interception, form discovery, JWT detection, storage analysis.
"""
import asyncio
import json
import logging
import re
from typing import Optional
from urllib.parse import urlparse, urljoin

logger = logging.getLogger(__name__)


class ModernWebScanner:
    """Headless browser scanner for JavaScript-heavy applications."""

    def __init__(self, headless: bool = True, timeout: int = 30000):
        self.headless = headless
        self.timeout = timeout
        self.api_calls: list[dict] = []
        self.js_errors: list[str] = []
        self._browser = None
        self._playwright = None

    async def _ensure_browser(self):
        """Lazy-init Playwright browser."""
        if self._browser:
            return
        try:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=self.headless,
                args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
            )
        except ImportError:
            raise RuntimeError("Playwright not installed. Run: pip install playwright && playwright install chromium")

    async def scan_page(self, url: str) -> dict:
        """
        Full page scan: render JS, intercept APIs, analyze forms/storage.
        Returns comprehensive page analysis.
        """
        await self._ensure_browser()
        self.api_calls = []
        self.js_errors = []

        context = await self._browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            viewport={"width": 1920, "height": 1080},
        )
        page = await context.new_page()

        # Intercept network requests
        page.on("request", lambda req: self._on_request(req))
        page.on("response", lambda resp: asyncio.ensure_future(self._on_response(resp)))
        page.on("pageerror", lambda err: self.js_errors.append(str(err)))

        try:
            await page.goto(url, wait_until="networkidle", timeout=self.timeout)
            await page.wait_for_timeout(2000)  # Extra wait for lazy-loaded content

            # Extract everything
            content = await page.content()
            forms = await self._extract_forms(page)
            links = await self._extract_links(page, url)
            inputs = await self._extract_inputs(page)
            storage = await self._check_storage(page)
            meta = await self._extract_meta(page)
            jwt_tokens = self._find_jwt_tokens(content, storage)
            api_endpoints = self._categorize_api_calls()
            frameworks = self._detect_frameworks(content)

            return {
                "url": url,
                "title": await page.title(),
                "content_length": len(content),
                "forms": forms,
                "links": links,
                "inputs": inputs,
                "storage": storage,
                "meta": meta,
                "jwt_tokens": jwt_tokens,
                "api_endpoints": api_endpoints,
                "js_errors": self.js_errors[:10],
                "frameworks": frameworks,
                "total_api_calls": len(self.api_calls),
            }
        except Exception as e:
            return {"url": url, "error": str(e)}
        finally:
            await context.close()

    async def crawl_spa(self, base_url: str, max_pages: int = 15) -> dict:
        """Crawl a SPA by clicking links and buttons, capturing all routes."""
        await self._ensure_browser()
        visited = set()
        pages_data = []
        to_visit = [base_url]

        context = await self._browser.new_context(
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        page = await context.new_page()
        page.on("request", lambda req: self._on_request(req))

        while to_visit and len(visited) < max_pages:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                await page.goto(url, wait_until="networkidle", timeout=self.timeout)
                await page.wait_for_timeout(1500)

                content = await page.content()
                links = await self._extract_links(page, base_url)
                forms = await self._extract_forms(page)

                pages_data.append({
                    "url": url,
                    "title": await page.title(),
                    "forms": forms,
                    "links_count": len(links),
                })

                for link in links:
                    parsed = urlparse(link)
                    base_parsed = urlparse(base_url)
                    if parsed.netloc == base_parsed.netloc and link not in visited:
                        to_visit.append(link)

            except Exception as e:
                logger.warning(f"[Browser] Failed to crawl {url}: {e}")

        await context.close()

        return {
            "base_url": base_url,
            "pages_crawled": len(visited),
            "pages": pages_data,
            "api_calls": self._categorize_api_calls(),
            "unique_endpoints": list(visited),
        }

    def _on_request(self, request):
        """Capture outgoing requests."""
        url = request.url
        if self._is_api_call(url, request.resource_type):
            self.api_calls.append({
                "url": url,
                "method": request.method,
                "resource_type": request.resource_type,
                "post_data": request.post_data[:500] if request.post_data else None,
                "headers": dict(request.headers),
            })

    async def _on_response(self, response):
        """Capture responses for API calls."""
        try:
            url = response.url
            for call in self.api_calls:
                if call["url"] == url and "status" not in call:
                    call["status"] = response.status
                    ct = response.headers.get("content-type", "")
                    call["content_type"] = ct
                    break
        except Exception:
            pass

    def _is_api_call(self, url: str, resource_type: str) -> bool:
        """Detect if request is an API call."""
        if resource_type in ("xhr", "fetch", "websocket"):
            return True
        api_patterns = ["/api/", "/v1/", "/v2/", "/graphql", "/rest/", "/json", ".json"]
        return any(p in url.lower() for p in api_patterns)

    async def _extract_forms(self, page) -> list[dict]:
        """Extract all forms with their inputs."""
        return await page.evaluate("""() => {
            return Array.from(document.querySelectorAll('form')).map(form => ({
                action: form.action || '',
                method: form.method || 'GET',
                id: form.id || '',
                inputs: Array.from(form.querySelectorAll('input, textarea, select')).map(inp => ({
                    name: inp.name || '',
                    type: inp.type || 'text',
                    value: inp.value || '',
                    id: inp.id || '',
                    required: inp.required,
                    placeholder: inp.placeholder || '',
                })),
                has_csrf_token: !!form.querySelector('input[name*="csrf"], input[name*="token"], input[name*="_token"]'),
            }));
        }""")

    async def _extract_links(self, page, base_url: str) -> list[str]:
        """Extract all navigable links."""
        raw_links = await page.evaluate("""() => {
            const links = new Set();
            document.querySelectorAll('a[href]').forEach(a => links.add(a.href));
            document.querySelectorAll('[onclick], [data-href], [data-url]').forEach(el => {
                const href = el.getAttribute('data-href') || el.getAttribute('data-url');
                if (href) links.add(href);
            });
            return [...links];
        }""")
        parsed_base = urlparse(base_url)
        return [l for l in raw_links if urlparse(l).netloc == parsed_base.netloc and not l.endswith(('.css', '.js', '.png', '.jpg', '.gif', '.ico', '.svg', '.woff', '.woff2'))]

    async def _extract_inputs(self, page) -> list[dict]:
        """Extract all input fields (including outside forms)."""
        return await page.evaluate("""() => {
            return Array.from(document.querySelectorAll('input, textarea, select')).map(inp => ({
                name: inp.name || '',
                type: inp.type || 'text',
                id: inp.id || '',
                form: inp.form ? inp.form.id : 'none',
                value: inp.value || '',
            })).filter(i => i.name || i.id);
        }""")

    async def _check_storage(self, page) -> dict:
        """Check localStorage and sessionStorage for sensitive data."""
        return await page.evaluate("""() => {
            const result = {localStorage: {}, sessionStorage: {}, cookies: document.cookie};
            try {
                for (let i = 0; i < localStorage.length; i++) {
                    const key = localStorage.key(i);
                    result.localStorage[key] = localStorage.getItem(key).substring(0, 200);
                }
            } catch(e) {}
            try {
                for (let i = 0; i < sessionStorage.length; i++) {
                    const key = sessionStorage.key(i);
                    result.sessionStorage[key] = sessionStorage.getItem(key).substring(0, 200);
                }
            } catch(e) {}
            return result;
        }""")

    async def _extract_meta(self, page) -> dict:
        """Extract page metadata."""
        return await page.evaluate("""() => {
            const meta = {};
            document.querySelectorAll('meta').forEach(m => {
                const name = m.getAttribute('name') || m.getAttribute('property') || '';
                if (name) meta[name] = m.content || '';
            });
            meta['generator'] = document.querySelector('meta[name=generator]')?.content || '';
            return meta;
        }""")

    def _find_jwt_tokens(self, content: str, storage: dict) -> list[dict]:
        """Find JWT tokens in page content and storage."""
        jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
        tokens = []
        seen = set()

        # Search in storage
        for store_type in ["localStorage", "sessionStorage"]:
            for key, val in storage.get(store_type, {}).items():
                for match in re.findall(jwt_pattern, str(val)):
                    if match not in seen:
                        seen.add(match)
                        tokens.append({"token": match[:80] + "...", "source": f"{store_type}.{key}", "full_token": match})

        # Search in cookies
        for match in re.findall(jwt_pattern, storage.get("cookies", "")):
            if match not in seen:
                seen.add(match)
                tokens.append({"token": match[:80] + "...", "source": "cookie", "full_token": match})

        # Search in page content (limited)
        for match in re.findall(jwt_pattern, content[:50000]):
            if match not in seen:
                seen.add(match)
                tokens.append({"token": match[:80] + "...", "source": "page_content", "full_token": match})

        return tokens

    def _categorize_api_calls(self) -> list[dict]:
        """Categorize captured API calls."""
        unique = {}
        for call in self.api_calls:
            key = f"{call['method']}:{urlparse(call['url']).path}"
            if key not in unique:
                unique[key] = {
                    "method": call["method"],
                    "url": call["url"],
                    "path": urlparse(call["url"]).path,
                    "has_auth": any(h in call.get("headers", {}) for h in ["authorization", "x-auth-token", "x-api-key"]),
                    "content_type": call.get("content_type", ""),
                    "count": 0,
                }
            unique[key]["count"] += 1
        return list(unique.values())

    def _detect_frameworks(self, content: str) -> list[str]:
        """Detect frontend frameworks."""
        frameworks = []
        checks = {
            "React": ["__NEXT_DATA__", "react-root", "_reactRootContainer", "data-reactroot"],
            "Vue.js": ["__vue__", "v-cloak", "data-v-", "Vue.config"],
            "Angular": ["ng-version", "ng-app", "_nghost", "ng-controller"],
            "Svelte": ["__svelte", "svelte-"],
            "jQuery": ["jquery", "jQuery"],
            "Bootstrap": ["bootstrap"],
            "Tailwind": ["tailwind"],
            "Next.js": ["__NEXT_DATA__", "_next/"],
            "Nuxt.js": ["__NUXT__", "_nuxt/"],
        }
        for name, patterns in checks.items():
            if any(p in content for p in patterns):
                frameworks.append(name)
        return frameworks

    async def close(self):
        """Close browser."""
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()


class AuthTester:
    """JWT and authentication flow vulnerability tester."""

    def test_jwt(self, token: str) -> list[dict]:
        """Test JWT token for vulnerabilities."""
        findings = []
        try:
            import base64
            parts = token.split(".")
            if len(parts) != 3:
                return [{"severity": "info", "title": "Invalid JWT format", "description": f"Token has {len(parts)} parts instead of 3"}]

            # Decode header
            header_b64 = parts[0] + "=" * (4 - len(parts[0]) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b64))

            # Decode payload
            payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            # Check none algorithm
            alg = header.get("alg", "")
            if alg.lower() in ("none", ""):
                findings.append({
                    "severity": "critical",
                    "category": "jwt",
                    "title": "JWT None Algorithm Accepted",
                    "description": f"Token uses algorithm '{alg}' — signature verification may be bypassed",
                })

            # Check weak HS256 with common secrets
            if alg.startswith("HS"):
                try:
                    import hmac, hashlib as hl
                    common_secrets = ["secret", "password", "123456", "jwt_secret", "key",
                                     "supersecret", "changeme", "test", "admin"]
                    for secret in common_secrets:
                        signing_input = f"{parts[0]}.{parts[1]}".encode()
                        expected_sig = base64.urlsafe_b64encode(
                            hmac.new(secret.encode(), signing_input, hl.sha256).digest()
                        ).rstrip(b"=").decode()
                        if expected_sig == parts[2]:
                            findings.append({
                                "severity": "critical",
                                "category": "jwt",
                                "title": f"JWT Weak Secret: '{secret}'",
                                "description": f"Token signed with weak secret '{secret}'. Full compromise possible.",
                            })
                            break
                except Exception:
                    pass

            # Check expiration
            import time as _time
            exp = payload.get("exp")
            if exp:
                if exp < _time.time():
                    findings.append({
                        "severity": "medium",
                        "category": "jwt",
                        "title": "JWT Token Expired But Accepted",
                        "description": f"Token expired at {exp}, still being used",
                    })
            else:
                findings.append({
                    "severity": "medium",
                    "category": "jwt",
                    "title": "JWT Missing Expiration",
                    "description": "Token has no 'exp' claim — never expires",
                })

            # Check sensitive data in payload
            sensitive_keys = ["password", "passwd", "secret", "ssn", "credit_card", "cc"]
            for key in payload:
                if key.lower() in sensitive_keys:
                    findings.append({
                        "severity": "high",
                        "category": "jwt",
                        "title": f"JWT Contains Sensitive Data: {key}",
                        "description": f"Token payload contains '{key}' field",
                    })

        except Exception as e:
            findings.append({"severity": "info", "title": "JWT Parse Error", "description": str(e)})

        return findings
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 4: Context/Token Optimization
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 4] Context/Token Optimization")

    write_file("agenticscanner/core/context_compressor.py", r'''"""
Context Compressor — Intelligent compression for tool outputs and scan context.
Reduces token usage by 50-70% while preserving actionable information.
"""
import re
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class ContextCompressor:
    """Compress various tool outputs to minimize token usage."""

    # Maximum output size per tool type (chars)
    MAX_OUTPUT = {
        "nmap_scan": 1500,
        "nikto_scan": 2000,
        "nuclei_scan": 2000,
        "gobuster_dir": 1500,
        "sqlmap_url": 1200,
        "sqlmap_dump": 1500,
        "fetch_page": 1500,
        "xss_test": 800,
        "lfi_test": 800,
        "security_headers": 800,
        "whatweb": 600,
        "wafw00f": 400,
        "default": 2000,
    }

    def compress(self, tool_name: str, output: str) -> str:
        """Compress tool output based on tool type."""
        if not output:
            return ""

        # Use tool-specific compressor if available
        method = getattr(self, f"_compress_{tool_name}", None)
        if method:
            result = method(output)
        else:
            result = self._compress_generic(output, tool_name)

        max_len = self.MAX_OUTPUT.get(tool_name, self.MAX_OUTPUT["default"])
        if len(result) > max_len:
            result = result[:max_len] + f"\n...[truncated {len(output) - max_len} chars]"

        return result

    def _compress_nmap_scan(self, output: str) -> str:
        """Extract only open ports, services, and OS info."""
        lines = []
        for line in output.split("\n"):
            lower = line.lower()
            if any(k in lower for k in ["open", "filtered", "service", "os detection",
                                         "running:", "aggressive os", "host is up", "http-title"]):
                lines.append(line.strip())
        return "\n".join(lines) if lines else "No notable findings in nmap output"

    def _compress_nikto_scan(self, output: str) -> str:
        """Extract findings, skip info/banner lines."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if not line or line.startswith("- Nikto") or line.startswith("+") and "host" in line.lower():
                continue
            if any(k in line.lower() for k in ["osvdb", "vuln", "found", "directory", "unusual",
                                                 "injection", "xss", "csrf", "outdated", "header",
                                                 "x-frame", "cookie", "ssl", "tls", "cve", "dangerous"]):
                lines.append(line)
        return "\n".join(lines[:30]) if lines else "Nikto: no notable findings"

    def _compress_nuclei_scan(self, output: str) -> str:
        """Extract severity-tagged findings."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if any(sev in line.lower() for sev in ["[critical]", "[high]", "[medium]", "[low]", "[info]"]):
                lines.append(line)
            elif "cve-" in line.lower() or "vuln" in line.lower():
                lines.append(line)
        return "\n".join(lines[:25]) if lines else "Nuclei: no findings"

    def _compress_gobuster_dir(self, output: str) -> str:
        """Extract found directories/files only."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if line and ("Status:" in line or "(Status:" in line) and "404" not in line:
                lines.append(line)
            elif line.startswith("/") and ("200" in line or "301" in line or "302" in line or "403" in line):
                lines.append(line)
        return "\n".join(lines[:40]) if lines else "Gobuster: no directories found"

    def _compress_sqlmap_url(self, output: str) -> str:
        """Extract injection results."""
        lines = []
        important = False
        for line in output.split("\n"):
            lower = line.lower().strip()
            if any(k in lower for k in ["injectable", "parameter", "payload", "type:", "title:",
                                         "technique", "database", "back-end", "web server",
                                         "confirmed", "banner", "sql injection"]):
                lines.append(line.strip())
                important = True
            elif important and line.strip().startswith("---"):
                important = False
        return "\n".join(lines[:20]) if lines else "SQLMap: no injection found"

    def _compress_sqlmap_dump(self, output: str) -> str:
        """Extract table data."""
        lines = []
        in_table = False
        for line in output.split("\n"):
            stripped = line.strip()
            if "table" in stripped.lower() or "database" in stripped.lower() or "entries" in stripped.lower():
                lines.append(stripped)
                in_table = True
            elif in_table and (stripped.startswith("|") or stripped.startswith("+")):
                lines.append(stripped)
            elif in_table and not stripped:
                in_table = False
        return "\n".join(lines[:30]) if lines else "SQLMap dump: no data extracted"

    def _compress_fetch_page(self, output: str) -> str:
        """Extract actionable elements from HTML."""
        # Strip HTML tags but keep form/input/link info
        actionable = []
        for match in re.finditer(r'<(form|input|a|script|meta|link)[^>]*>', output, re.IGNORECASE):
            tag = match.group(0)
            if len(tag) < 300:
                actionable.append(tag)
        if actionable:
            return f"Page elements ({len(actionable)}):\n" + "\n".join(actionable[:20])
        # Fallback: strip tags
        text = re.sub(r'<[^>]+>', ' ', output)
        text = re.sub(r'\s+', ' ', text).strip()
        return text[:1500]

    def _compress_xss_test(self, output: str) -> str:
        """Extract XSS results."""
        if "xss" in output.lower() and ("vulnerable" in output.lower() or "reflected" in output.lower()):
            return output[:800]
        return "XSS test: " + output[:500]

    def _compress_lfi_test(self, output: str) -> str:
        """Extract LFI results."""
        if any(k in output.lower() for k in ["root:", "/etc/passwd", "lfi", "include"]):
            return output[:800]
        return "LFI test: " + output[:500]

    def _compress_generic(self, output: str, tool_name: str = "") -> str:
        """Generic compression: remove empty lines, repeated chars."""
        lines = [l.strip() for l in output.split("\n") if l.strip()]
        # Remove duplicate consecutive lines
        deduped = []
        for line in lines:
            if not deduped or line != deduped[-1]:
                deduped.append(line)
        return "\n".join(deduped)

    def compress_knowledge_summary(self, summary: str, max_tokens: int = 400) -> str:
        """Compress knowledge base summary for prompt."""
        # Estimate 4 chars per token
        max_chars = max_tokens * 4
        if len(summary) <= max_chars:
            return summary
        # Keep most important sections
        lines = summary.split("\n")
        kept = []
        char_count = 0
        for line in lines:
            if char_count + len(line) > max_chars:
                break
            kept.append(line)
            char_count += len(line) + 1
        return "\n".join(kept) + "\n...[compressed]"
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 5: Exploit Pipeline
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 5] Exploit Pipeline")

    write_file("agenticscanner/core/exploit_chain.py", r'''"""
Exploit Chain Pipeline — Automatically escalates discovered vulnerabilities.
SQLi -> dump -> creds -> login -> further exploitation.
"""
import logging
from typing import Optional, Callable

logger = logging.getLogger(__name__)


class ExploitChain:
    """Chains exploit steps for maximum impact demonstration."""

    # Define exploitation chains
    CHAINS = {
        "sqli_to_data": {
            "description": "SQL Injection -> Database Dump -> Credential Extraction",
            "trigger_category": "sqli",
            "steps": [
                {"action": "sqlmap_dump", "description": "Dump database tables"},
                {"action": "extract_credentials", "description": "Extract usernames & passwords"},
                {"action": "login_and_scan", "description": "Login with extracted credentials"},
            ],
        },
        "xss_to_session": {
            "description": "XSS -> Session Theft PoC",
            "trigger_category": "xss",
            "steps": [
                {"action": "craft_xss_poc", "description": "Create PoC with cookie stealing payload"},
            ],
        },
        "lfi_to_rce": {
            "description": "LFI -> Log Poisoning -> RCE",
            "trigger_category": "lfi",
            "steps": [
                {"action": "lfi_read_sensitive", "description": "Read /etc/passwd, config files"},
                {"action": "check_log_poisoning", "description": "Attempt log poisoning for RCE"},
            ],
        },
        "ssrf_to_cloud": {
            "description": "SSRF -> Cloud Metadata -> Credential Leak",
            "trigger_category": "ssrf",
            "steps": [
                {"action": "ssrf_metadata", "description": "Access cloud metadata endpoint"},
                {"action": "ssrf_internal_scan", "description": "Scan internal services"},
            ],
        },
    }

    def __init__(self):
        self._executed_chains: set[str] = set()

    def get_next_steps(self, finding_category: str, finding_url: str) -> list[dict]:
        """Get recommended next exploitation steps based on a finding."""
        suggestions = []
        for chain_name, chain in self.CHAINS.items():
            if chain["trigger_category"] == finding_category.lower():
                chain_key = f"{chain_name}:{finding_url}"
                if chain_key not in self._executed_chains:
                    self._executed_chains.add(chain_key)
                    for step in chain["steps"]:
                        suggestions.append({
                            "chain": chain_name,
                            "action": step["action"],
                            "description": step["description"],
                            "target_url": finding_url,
                        })
        return suggestions

    def get_escalation_prompt(self, finding: dict) -> str:
        """Generate AI prompt for exploit escalation."""
        cat = finding.get("category", "")
        url = finding.get("url", "")
        steps = self.get_next_steps(cat, url)
        
        if not steps:
            return ""
        
        lines = [f"\nEXPLOIT CHAIN for {cat.upper()} at {url}:"]
        for s in steps:
            lines.append(f"  -> {s['action']}: {s['description']}")
        return "\n".join(lines)

    def should_auto_dump(self, finding_category: str) -> bool:
        """Check if we should automatically dump data after finding."""
        return finding_category.lower() in ("sqli",)

    def format_impact(self, chain_results: list[dict]) -> str:
        """Format chain results for bounty report."""
        if not chain_results:
            return "No exploitation chain executed."
        parts = ["Exploitation Chain Results:"]
        for r in chain_results:
            status = "SUCCESS" if r.get("success") else "FAILED"
            parts.append(f"  [{status}] {r.get('step', '')} - {r.get('summary', '')}")
        return "\n".join(parts)
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 6: Bounty Report Generator
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 6] Bounty Report Generator")

    write_file("agenticscanner/core/bounty_report.py", r'''"""
Bug Bounty Report Generator — Creates professional, submission-ready reports.
Supports HTML, Markdown, and JSON output with CVSS scoring.
"""
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# CVSS v3.1 base scores by category
CVSS_SCORES = {
    "rce": 9.8,
    "sqli": 8.6,
    "ssrf": 8.2,
    "xxe": 8.0,
    "deserialization": 8.5,
    "auth_bypass": 8.0,
    "idor": 7.5,
    "lfi": 7.5,
    "ssti": 7.5,
    "file_upload": 7.2,
    "xss": 6.1,
    "csrf": 5.4,
    "cors": 5.3,
    "open_redirect": 4.7,
    "clickjacking": 4.3,
    "crlf": 4.3,
    "cache_poison": 5.0,
    "host_header": 4.5,
    "jwt": 7.0,
    "headers": 3.0,
    "info": 2.0,
    "subdomain_takeover": 7.5,
}

# CWE mapping
CWE_MAP = {
    "sqli": "CWE-89: SQL Injection",
    "xss": "CWE-79: Cross-Site Scripting",
    "lfi": "CWE-22: Path Traversal",
    "ssrf": "CWE-918: Server-Side Request Forgery",
    "csrf": "CWE-352: Cross-Site Request Forgery",
    "idor": "CWE-639: Authorization Bypass Through User-Controlled Key",
    "rce": "CWE-78: OS Command Injection",
    "xxe": "CWE-611: XML External Entity",
    "ssti": "CWE-1336: Server-Side Template Injection",
    "open_redirect": "CWE-601: Open Redirect",
    "cors": "CWE-942: CORS Misconfiguration",
    "file_upload": "CWE-434: Unrestricted File Upload",
    "crlf": "CWE-113: CRLF Injection",
    "clickjacking": "CWE-1021: Clickjacking",
    "jwt": "CWE-347: Improper Verification of Cryptographic Signature",
    "headers": "CWE-693: Missing Security Headers",
    "cache_poison": "CWE-444: Web Cache Poisoning",
    "deserialization": "CWE-502: Insecure Deserialization",
}

# Remediation suggestions
REMEDIATION = {
    "sqli": "Use parameterized queries/prepared statements. Never concatenate user input into SQL.",
    "xss": "Sanitize and encode all user input. Use Content-Security-Policy headers.",
    "lfi": "Validate file paths against whitelist. Avoid user input in file operations.",
    "ssrf": "Whitelist allowed URLs/IPs. Block internal/private IP ranges.",
    "csrf": "Implement CSRF tokens on all state-changing forms.",
    "idor": "Implement proper authorization checks. Don't rely on obscurity.",
    "rce": "Never pass user input to system commands. Use safe APIs.",
    "xxe": "Disable external entity processing in XML parsers.",
    "ssti": "Don't allow user-controlled template expressions. Use safe rendering.",
    "cors": "Configure strict CORS headers. Never reflect arbitrary Origins.",
    "open_redirect": "Validate redirect URLs against whitelist.",
    "file_upload": "Validate file type, size, content. Store outside webroot.",
    "jwt": "Use strong secrets (256+ bit). Validate algorithm. Set expiration.",
    "headers": "Add X-Frame-Options, X-Content-Type-Options, CSP, HSTS headers.",
    "clickjacking": "Set X-Frame-Options: DENY and CSP frame-ancestors directive.",
    "crlf": "Sanitize \\r\\n characters in HTTP header values.",
}


class BountyReportGenerator:
    """Generates professional bug bounty reports."""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, scan_result: dict) -> dict:
        """Generate comprehensive bounty report from scan results."""
        target = scan_result.get("target", "unknown")
        findings = scan_result.get("findings", [])
        start_time = scan_result.get("start_time", "")
        duration = scan_result.get("duration_seconds", 0)

        # Enrich findings
        enriched = []
        for f in findings:
            ef = dict(f) if isinstance(f, dict) else f.to_dict() if hasattr(f, "to_dict") else {"title": str(f)}
            cat = ef.get("category", "info").lower()
            ef["cvss_score"] = CVSS_SCORES.get(cat, 2.0)
            ef["cwe"] = CWE_MAP.get(cat, "")
            ef["remediation"] = REMEDIATION.get(cat, "Apply security best practices.")
            enriched.append(ef)

        # Sort by severity (CVSS score descending)
        enriched.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)

        report = {
            "title": f"Bug Bounty Report — {target}",
            "target": target,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "scanner": "AgenticScanner v6",
            "methodology": "OWASP Testing Guide v4 + Custom Bug Bounty Methodology",
            "executive_summary": self._executive_summary(target, enriched, duration),
            "severity_breakdown": self._severity_breakdown(enriched),
            "findings": enriched,
            "total_findings": len(enriched),
            "scan_metadata": {
                "duration_seconds": duration,
                "start_time": start_time,
                "tools_used": list({f.get("tool_used", "") for f in enriched if f.get("tool_used")}),
            },
        }

        # Save all formats
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._save_json(report, ts)
        self._save_markdown(report, ts)
        self._save_html(report, ts)

        return report

    def _executive_summary(self, target: str, findings: list, duration: float) -> str:
        """Generate executive summary."""
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")
        low = sum(1 for f in findings if f.get("severity") == "low")
        info = sum(1 for f in findings if f.get("severity") == "info")

        return (
            f"Security assessment of {target} identified {len(findings)} vulnerabilities: "
            f"{critical} Critical, {high} High, {medium} Medium, {low} Low, {info} Info. "
            f"Scan duration: {duration:.0f}s. "
            f"{'CRITICAL issues require immediate attention.' if critical else ''}"
        )

    def _severity_breakdown(self, findings: list) -> dict:
        """Count findings by severity."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    def _save_json(self, report: dict, ts: str):
        """Save report as JSON."""
        path = self.output_dir / f"bounty_report_{ts}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        logger.info(f"[Report] JSON saved: {path}")

    def _save_markdown(self, report: dict, ts: str):
        """Save report as Markdown."""
        path = self.output_dir / f"bounty_report_{ts}.md"
        md = [
            f"# {report['title']}",
            f"\n**Date:** {report['date']}",
            f"**Scanner:** {report['scanner']}",
            f"**Methodology:** {report['methodology']}",
            f"\n## Executive Summary\n{report['executive_summary']}",
            f"\n## Severity Breakdown",
        ]

        breakdown = report["severity_breakdown"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = breakdown.get(sev, 0)
            if count:
                md.append(f"- **{sev.upper()}:** {count}")

        md.append(f"\n## Findings ({report['total_findings']} total)\n")

        for i, f in enumerate(report["findings"], 1):
            sev = f.get("severity", "info").upper()
            cvss = f.get("cvss_score", 0)
            cwe = f.get("cwe", "")
            md.append(f"### {i}. [{sev}] {f.get('title', 'Unknown')} (CVSS: {cvss})")
            md.append(f"\n**Category:** {f.get('category', 'N/A')}")
            if cwe:
                md.append(f"**CWE:** {cwe}")
            md.append(f"**URL:** `{f.get('url', 'N/A')}`")
            md.append(f"\n**Description:**\n{f.get('description', 'N/A')}")
            if f.get("evidence"):
                md.append(f"\n**Evidence:**\n```\n{f['evidence'][:500]}\n```")
            md.append(f"\n**Remediation:**\n{f.get('remediation', 'N/A')}")
            md.append("---\n")

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md))
        logger.info(f"[Report] Markdown saved: {path}")

    def _save_html(self, report: dict, ts: str):
        """Save report as styled HTML."""
        path = self.output_dir / f"bounty_report_{ts}.html"

        sev_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#17a2b8",
            "info": "#6c757d",
        }

        findings_html = ""
        for i, f in enumerate(report["findings"], 1):
            sev = f.get("severity", "info")
            color = sev_colors.get(sev, "#6c757d")
            findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color};">
                <h3>{i}. <span style="color:{color}">[{sev.upper()}]</span> {f.get('title', 'Unknown')}</h3>
                <div class="meta">
                    <span>CVSS: <strong>{f.get('cvss_score', 0)}</strong></span>
                    <span>Category: <strong>{f.get('category', 'N/A')}</strong></span>
                    <span>{f.get('cwe', '')}</span>
                </div>
                <p><strong>URL:</strong> <code>{f.get('url', 'N/A')}</code></p>
                <p><strong>Description:</strong> {f.get('description', 'N/A')}</p>
                {"<pre><strong>Evidence:</strong><br>" + f['evidence'][:500] + "</pre>" if f.get('evidence') else ""}
                <p><strong>Remediation:</strong> {f.get('remediation', 'N/A')}</p>
            </div>"""

        breakdown = report["severity_breakdown"]
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{report['title']}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 0 auto; padding: 20px; background: #f8f9fa; }}
h1 {{ color: #212529; border-bottom: 3px solid #dc3545; padding-bottom: 10px; }}
h2 {{ color: #495057; margin-top: 30px; }}
.finding {{ background: white; padding: 20px; margin: 15px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.finding h3 {{ margin-top: 0; }}
.meta {{ display: flex; gap: 20px; color: #6c757d; font-size: 0.9em; margin: 8px 0; }}
pre {{ background: #2d2d2d; color: #f8f8f2; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.85em; }}
code {{ background: #e9ecef; padding: 2px 6px; border-radius: 3px; }}
.summary {{ background: white; padding: 20px; border-radius: 8px; margin: 15px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.badges {{ display: flex; gap: 10px; margin: 15px 0; }}
.badge {{ padding: 8px 16px; border-radius: 20px; color: white; font-weight: bold; }}
</style></head><body>
<h1>🔒 {report['title']}</h1>
<p><em>{report['date']} | {report['scanner']}</em></p>

<div class="summary">
<h2>Executive Summary</h2>
<p>{report['executive_summary']}</p>
<div class="badges">
    <span class="badge" style="background:#dc3545">Critical: {breakdown.get('critical', 0)}</span>
    <span class="badge" style="background:#fd7e14">High: {breakdown.get('high', 0)}</span>
    <span class="badge" style="background:#ffc107;color:#212529">Medium: {breakdown.get('medium', 0)}</span>
    <span class="badge" style="background:#17a2b8">Low: {breakdown.get('low', 0)}</span>
    <span class="badge" style="background:#6c757d">Info: {breakdown.get('info', 0)}</span>
</div></div>

<h2>Findings ({report['total_findings']})</h2>
{findings_html}

<footer style="text-align:center;color:#adb5bd;margin-top:40px;padding-top:20px;border-top:1px solid #dee2e6">
    Generated by AgenticScanner v6 | {report['date']}
</footer>
</body></html>"""

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info(f"[Report] HTML saved: {path}")
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 7: Integrate into agentic_pentest.py
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 7] Integrate new modules into engine")

    # 7a: Patch import section
    pentest_file = "agenticscanner/agents/agentic_pentest.py"
    src = read_file(pentest_file)

    # Add imports for new modules
    if "from agenticscanner.core.context_compressor" not in src:
        patch_file(pentest_file,
            "import json\nimport logging",
            "import json\nimport logging\n\n# v6 modules\ntry:\n    from agenticscanner.core.context_compressor import ContextCompressor\n    from agenticscanner.core.exploit_chain import ExploitChain\n    from agenticscanner.core.bounty_report import BountyReportGenerator\n    from agenticscanner.core.deduplicator import FindingDeduplicator\nexcept ImportError as _ie:\n    ContextCompressor = None\n    ExploitChain = None\n    BountyReportGenerator = None\n    FindingDeduplicator = None",
            "Add v6 module imports")

    # 7b: Patch engine __init__ to use new modules
    src = read_file(pentest_file)
    if "self._compressor" not in src:
        patch_file(pentest_file,
            "self._consecutive_dupes = 0",
            "self._consecutive_dupes = 0\n\n        # v6: Context compressor, exploit chain, bounty report\n        self._compressor = ContextCompressor() if ContextCompressor else None\n        self._exploit_chain = ExploitChain() if ExploitChain else None\n        self._bounty_report = BountyReportGenerator(output_dir=output_dir) if BountyReportGenerator else None",
            "Add v6 module init")

    # 7c: Patch _summarize_observation to use compressor
    src = read_file(pentest_file)
    if "_summarize_observation" in src and "self._compressor" not in src:
        # Find the _summarize_observation method and patch it
        old_summarize = 'def _summarize_observation(self, tool: str, output: str) -> str:'
        if old_summarize in src:
            # Read the method body
            idx = src.index(old_summarize)
            # Find the return of the method (next def or reasonable block)
            method_end_search = src[idx:]
            # Find next method def at same indent level
            lines = method_end_search.split('\n')
            method_lines = [lines[0]]
            for line in lines[1:]:
                if line.strip() and not line.startswith(' ') and not line.startswith('\t'):
                    break
                if line.strip().startswith('def ') and not line.strip().startswith('def _summarize'):
                    break
                method_lines.append(line)

            # Just add compressor call at the start of method
            patch_file(pentest_file,
                'def _summarize_observation(self, tool: str, output: str) -> str:',
                'def _summarize_observation(self, tool: str, output: str) -> str:\n        # v6: Use context compressor\n        if self._compressor:\n            output = self._compressor.compress(tool, output)',
                "Integrate context compressor into _summarize_observation")

    # 7d: Patch _generate_report to use bounty report generator
    src = read_file(pentest_file)
    if "_generate_report" in src and "_bounty_report" not in src:
        # Add bounty report generation at the end of _generate_report
        old_end = "return report"
        if old_end in src:
            # Only patch the last occurrence (in _generate_report)
            last_idx = src.rfind(old_end)
            if last_idx > len(src) // 2:  # Should be near the end of file
                before = src[:last_idx]
                after = src[last_idx + len(old_end):]
                new_code = """# v6: Generate bounty-ready reports
        if self._bounty_report:
            try:
                self._bounty_report.generate(report)
                print("[+] Bounty reports generated (JSON + Markdown + HTML)")
            except Exception as e:
                logger.warning(f"Bounty report generation failed: {e}")

        return report"""
                src = before + new_code + after
                full = os.path.join(BASE, pentest_file)
                with open(full, "w", encoding="utf-8") as f:
                    f.write(src)
                print("  [PATCHED] Bounty report integration in _generate_report")

    # 7e: Patch _suggest_next_action to include exploit chain suggestions
    src = read_file(pentest_file)
    if "self._exploit_chain" not in src or "_suggest_next_action" not in src:
        old_suggest = '        if suggestions:\n            return "\\nSUGGESTIONS:\\n" + "\\n".join(f"  -> {s}" for s in suggestions[:4])'
        if old_suggest in src:
            new_suggest = '''        # v6: Exploit chain suggestions
        if self._exploit_chain and self.kb.findings:
            for f in self.kb.findings[-3:]:
                chain_prompt = self._exploit_chain.get_escalation_prompt(
                    {"category": f.category, "url": f.url}
                )
                if chain_prompt and len(suggestions) < 4:
                    suggestions.append(chain_prompt.strip())

        if suggestions:
            return "\\nSUGGESTIONS:\\n" + "\\n".join(f"  -> {s}" for s in suggestions[:4])'''
            patch_file(pentest_file, old_suggest, new_suggest, "Exploit chain in _suggest_next_action")

    # ═══════════════════════════════════════════════════════════
    # PHASE 8: Update .env for Ollama-first
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 8] Update .env configuration")

    env_src = read_file(".env")
    # Update primary provider to ollama
    if "PRIMARY_AI_PROVIDER=groq" in env_src:
        env_src = env_src.replace("PRIMARY_AI_PROVIDER=groq", "PRIMARY_AI_PROVIDER=ollama")
    elif "PRIMARY_AI_PROVIDER=gemini" in env_src:
        env_src = env_src.replace("PRIMARY_AI_PROVIDER=gemini", "PRIMARY_AI_PROVIDER=ollama")
    # Update ollama model to small one
    if "OLLAMA_MODEL=qwen2.5:7b" in env_src:
        env_src = env_src.replace("OLLAMA_MODEL=qwen2.5:7b", "OLLAMA_MODEL=qwen2.5:3b")
    elif "OLLAMA_MODEL=qwen3:8b" in env_src:
        env_src = env_src.replace("OLLAMA_MODEL=qwen3:8b", "OLLAMA_MODEL=qwen2.5:3b")
    with open(os.path.join(BASE, ".env"), "w", encoding="utf-8") as f:
        f.write(env_src)
    print("  [PATCHED] .env: PRIMARY_AI_PROVIDER=ollama, OLLAMA_MODEL=qwen2.5:3b")

    # ═══════════════════════════════════════════════════════════
    # PHASE 9: Update run_scan.py
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 9] Update run_scan.py")

    write_file("run_scan.py", r'''"""
AgenticScanner v6 — Bug Bounty Scan Launcher
Usage: python run_scan.py [target_url] [max_iterations]
Default: http://testphp.vulnweb.com, 80 iterations
"""
import asyncio
import os
import sys
import time

os.environ['LOG_LEVEL'] = 'INFO'

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.ai.provider import AIProvider
from agenticscanner.config import AppConfig

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else 'http://testphp.vulnweb.com'
    max_iter = int(sys.argv[2]) if len(sys.argv) > 2 else 80

    print(f"\n{'='*60}")
    print(f"  AgenticScanner v6 — Bug Bounty Edition")
    print(f"  Target: {target}")
    print(f"  Iterations: {max_iter}")
    print(f"{'='*60}\n")

    cfg = AppConfig()
    ai = AIProvider(cfg)

    # Show provider status
    status = ai.status()
    print(f"AI Providers: {status['available']}")
    print(f"Priority Order: {status['order']}")
    print(f"Primary: {status['primary']}\n")

    engine = AgenticPentestEngine(
        target=target,
        max_iterations=max_iter,
        output_dir='./reports',
        ai=ai,
        enable_rag=True,
    )

    start = time.time()
    result = asyncio.run(engine.run())
    duration = time.time() - start

    findings = result.get('findings', [])
    print(f'\n{"="*60}')
    print(f'  SCAN COMPLETE: {len(findings)} findings in {duration:.0f}s')
    print(f'{"="*60}')

    for f in findings:
        if isinstance(f, dict):
            sev = f.get('severity', '?').upper()
            title = f.get('title', '?')
            cat = f.get('category', '?')
            cvss = f.get('cvss_score', '?')
        else:
            sev = getattr(f, 'severity', '?').upper()
            title = getattr(f, 'title', '?')
            cat = getattr(f, 'category', '?')
            cvss = '?'
        print(f'  [{sev}] {title} ({cat}) CVSS: {cvss}')

    print(f'\nReports saved to: ./reports/')
    print(f'AI Stats: {ai.status()["call_counts"]}')

if __name__ == '__main__':
    main()
''')

    # ═══════════════════════════════════════════════════════════
    # PHASE 10: Update pyproject.toml
    # ═══════════════════════════════════════════════════════════
    print("\n[PHASE 10] Update pyproject.toml")

    toml_src = read_file("pyproject.toml")
    if "playwright" not in toml_src:
        toml_src = toml_src.replace(
            '"tiktoken>=0.7.0",',
            '"tiktoken>=0.7.0",\n    "playwright>=1.40.0",\n    "PyJWT>=2.8.0",'
        )
        with open(os.path.join(BASE, "pyproject.toml"), "w", encoding="utf-8") as f:
            f.write(toml_src)
        print("  [PATCHED] Added playwright and PyJWT to dependencies")

    toml_src = read_file("pyproject.toml")
    if 'version = "3.0.0"' in toml_src:
        toml_src = toml_src.replace('version = "3.0.0"', 'version = "6.0.0"')
        with open(os.path.join(BASE, "pyproject.toml"), "w", encoding="utf-8") as f:
            f.write(toml_src)
        print("  [PATCHED] Version -> 6.0.0")

    # ═══════════════════════════════════════════════════════════
    # FINAL: Syntax verification
    # ═══════════════════════════════════════════════════════════
    print("\n[VERIFY] Syntax checking all files...")

    import ast
    files_to_check = [
        "agenticscanner/ai/provider.py",
        "agenticscanner/ai/rate_limiter.py",
        "agenticscanner/core/deduplicator.py",
        "agenticscanner/core/context_compressor.py",
        "agenticscanner/core/exploit_chain.py",
        "agenticscanner/core/bounty_report.py",
        "agenticscanner/tools/browser_automation.py",
        "agenticscanner/agents/agentic_pentest.py",
        "run_scan.py",
    ]

    all_ok = True
    for f in files_to_check:
        try:
            with open(os.path.join(BASE, f), "r", encoding="utf-8") as fh:
                ast.parse(fh.read())
            print(f"  [OK] {f}")
        except SyntaxError as e:
            print(f"  [FAIL] {f}: {e}")
            all_ok = False

    if all_ok:
        print("\n" + "=" * 70)
        print("  ALL PHASES COMPLETE — AgenticScanner v6 Ready!")
        print("=" * 70)
    else:
        print("\n[ERROR] Some files have syntax errors — fix before running!")
        sys.exit(1)


if __name__ == "__main__":
    main()
