"""
Multi-Provider AI Manager v6 with Ollama-first strategy, rate limiting & cache.

Priority: Ollama (local, free, no limits) -> Groq (fast, free tier) -> others as fallback.
Optimized for: GTX 1650 Ti 4GB VRAM, 16GB RAM.
"""
import asyncio
import logging
import time
from typing import Optional, Any
from pydantic import SecretStr
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage
from agenticscanner.config import config, AppConfig
from agenticscanner.ai.rate_limiter import RateLimitManager, AIResponseCache

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════
# TASK ROUTING CONFIG
# ═══════════════════════════════════════════════════════════════

TASK_ROUTES = {
    "pentest_reasoning": ["groq", "lmstudio", "ollama"],
    "report_writing":    ["groq", "lmstudio", "ollama"],
    "code_analysis":     ["groq", "lmstudio", "ollama"],
    "quick_decision":    ["lmstudio", "ollama", "groq"],
    "local_private":     ["lmstudio", "ollama"],
    "summarize":         ["groq", "lmstudio", "ollama"],
}

PROVIDER_CAPS = {
    "gemini":      {"function_calling": True,  "max_tokens": 1_000_000, "speed": "medium", "quality": "high"},
    "groq":        {"function_calling": True,  "max_tokens": 128_000,   "speed": "fast",   "quality": "high"},
    "ollama":      {"function_calling": False, "max_tokens": 8_192,     "speed": "slow",   "quality": "medium"},
    "huggingface": {"function_calling": False, "max_tokens": 4_096,     "speed": "medium", "quality": "medium"},
    "openrouter":  {"function_calling": True,  "max_tokens": 128_000,   "speed": "medium", "quality": "high"},
    "lmstudio":    {"function_calling": True,  "max_tokens": 32_768,    "speed": "medium", "quality": "medium"},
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
        """Initialize providers with smart priority."""
        primary = self.config.ai.primary_provider
        available = self.config.get_available_providers()

        # Build priority: primary first, then Groq (high quality), then Ollama (reliable fallback)
        order = []
        if primary in available:
            order.append(primary)
        # Ensure groq and ollama are high priority (groq=quality, ollama=reliability)
        for p in ["groq", "ollama"]:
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
                api_key=ai.groq_api_key,
                temperature=0.1,
                max_tokens=8192,
            )

        elif name == "ollama":
            from langchain_ollama import ChatOllama
            # Detect cloud models (no local VRAM needed) vs local models
            is_cloud = "cloud" in ai.ollama_model
            return ChatOllama(
                model=ai.ollama_model,
                base_url=ai.ollama_base_url,
                temperature=0.05,
                num_ctx=32768 if is_cloud else 4096,
                num_predict=4096 if is_cloud else 1024,
                top_p=0.9,
            )

        elif name == "huggingface" and ai.huggingface_api_key:
            try:
                from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
                llm = HuggingFaceEndpoint(
                    model="mistralai/Mistral-7B-Instruct-v0.3",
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
                api_key=SecretStr(ai.openrouter_api_key),
                base_url="https://openrouter.ai/api/v1",
                temperature=0.1, max_tokens=8192,
            )

        elif name == "lmstudio" and ai.lmstudio_enabled:
            try:
                from langchain_openai import ChatOpenAI
            except ImportError:
                from langchain_community.chat_models import ChatOpenAI
            return ChatOpenAI(
                model=ai.lmstudio_model,
                # LMStudio requires a non-empty api_key; value is irrelevant
                api_key=SecretStr("lm-studio"),
                base_url=ai.lmstudio_base_url,
                temperature=0.05,
                max_tokens=ai.lmstudio_max_tokens,
                timeout=300,
                max_retries=1,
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
                    # Last resort: wait for cooldown (wait up to 90s for primary/groq)
                    wait = self._rate_limiter.get_wait_time(pname)
                    if wait > 0 and wait <= 90:
                        print(f"[AI] All providers busy, waiting {wait:.0f}s for {pname}...")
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

                effective_timeout = timeout if pname not in ("ollama", "lmstudio") else max(timeout, 300)
                response = await asyncio.wait_for(
                    llm.ainvoke(messages), timeout=effective_timeout
                )

                self._rate_limiter.record_call(pname)
                self._call_counts[pname] = self._call_counts.get(pname, 0) + 1
                result = response.content if isinstance(response.content, str) else str(response.content)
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
            except Exception as e:
                err_str = str(e)
                short = err_str[:120] + "..." if len(err_str) > 120 else err_str
                errors.append(f"{pname}: {short}")
                logger.warning(f"[AI] {pname} failed: {short}")
                if any(code in err_str for code in ["429", "rate_limit", "quota", "ResourceExhausted", "RESOURCE_EXHAUSTED"]):
                    # Groq TPM resets per minute, shorter cooldown
                    cooldown = 60 if pname == "groq" else 120
                    self._rate_limiter.mark_rate_limited(pname, cooldown)
                    print(f"[RateLimit] {pname} cooldown {cooldown}s")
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
                fc_timeout = 180 if pname in ("lmstudio", "ollama") else 60
                response = await asyncio.wait_for(llm_with_tools.ainvoke(messages), timeout=fc_timeout)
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
