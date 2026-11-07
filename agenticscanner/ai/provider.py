"""
Multi-Provider AI Manager v6 with Ollama-first strategy, rate limiting & cache.

Priority: Ollama (local, free, no limits) -> Groq (fast, free tier) -> others as fallback.
Optimized for: GTX 1650 Ti 4GB VRAM, 16GB RAM.
"""
import asyncio
import logging
import os
import re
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
    # nvidia (build.nvidia.com) first: reliable hosted reasoning models with tool-calling, no local VRAM.
    "pentest_reasoning": ["nvidia", "groq", "lmstudio", "ollama"],
    "report_writing":    ["nvidia", "groq", "lmstudio", "ollama"],
    "code_analysis":     ["nvidia", "groq", "lmstudio", "ollama"],
    "quick_decision":    ["nvidia", "lmstudio", "ollama", "groq"],
    "local_private":     ["lmstudio", "ollama"],          # privacy-only: never routes to a cloud provider
    "summarize":         ["nvidia", "groq", "lmstudio", "ollama"],
}

PROVIDER_CAPS = {
    "gemini":      {"function_calling": True,  "max_tokens": 1_000_000, "speed": "medium", "quality": "high"},
    "groq":        {"function_calling": True,  "max_tokens": 128_000,   "speed": "fast",   "quality": "high"},
    "nvidia":      {"function_calling": True,  "max_tokens": 128_000,   "speed": "fast",   "quality": "high"},
    "ollama":      {"function_calling": False, "max_tokens": 8_192,     "speed": "slow",   "quality": "medium"},
    "huggingface": {"function_calling": False, "max_tokens": 4_096,     "speed": "medium", "quality": "medium"},
    "openrouter":  {"function_calling": True,  "max_tokens": 128_000,   "speed": "medium", "quality": "high"},
    "lmstudio":    {"function_calling": False, "max_tokens": 32_768,    "speed": "medium", "quality": "medium"},
}


def _is_thinking_model(llm) -> bool:
    """Detect reasoning/'thinking' models that emit reasoning_content and burn tokens on internal
    chain-of-thought — they can't reliably produce structured function calls via the OpenAI tools API,
    so the engine routes them to the text-ReAct path (and extracts their reasoning_content) instead.
    Covers Qwen/DeepSeek-R1 plus the reasoning-first families in the NVIDIA build.nvidia.com catalog
    (nemotron-ultra/super, kimi) so picking one of those there still drives the loop correctly."""
    model_name = str(getattr(llm, "model_name", getattr(llm, "model", ""))).lower()
    return any(k in model_name for k in (
        "thinking", "reasoning", "-r1", "deepseek-r1", "qwq", "/o1", "/o3",
        "nemotron-ultra", "nemotron-3-ultra", "nemotron-super", "kimi",
    ))


def _content_to_text(content) -> str:
    """Normalize a LangChain message ``content`` to plain text.

    Newer providers (e.g. Gemini 3.x) return ``content`` as a LIST of content
    parts (``[{"type": "text", "text": "..."}, ...]``) instead of a plain string.
    ``str(content)`` on that list yields a Python-repr string that breaks the
    THOUGHT/ACTION regex, and ``.strip()`` on it raises AttributeError — both
    silently discard the model's answer (and any tool calls). Flatten either
    shape to text.
    """
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for p in content:
            if isinstance(p, str):
                parts.append(p)
            elif isinstance(p, dict):
                t = p.get("text")
                if t is None:
                    t = p.get("content", "")
                parts.append(t if isinstance(t, str) else str(t))
        return "".join(parts)
    return "" if content is None else str(content)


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
        self._unavailable_providers: dict[str, int] = {}
        # last reasoning/chain-of-thought captured from a reasoning model (gpt-oss etc.), so the
        # engine/CLI can SHOW the model's thinking instead of discarding it.
        self._last_reasoning = ""
        self._last_raw_response = ""   # full raw model output (never truncated) for verbose debugging
        self._initialize_providers()

    def _initialize_providers(self):
        """Initialize providers with smart priority."""
        primary = self.config.ai.primary_provider
        available = self.config.get_available_providers()

        # #7: drop dead / rate-limited providers so the engine does NOT waste an API
        # round-trip (and log spam) on them EVERY iteration. With a local primary, the
        # dead cloud FC providers (e.g. a retired gemini model, groq TPM too small, an
        # openrouter free model gone) only slowed each tool-call down before the local
        # text-ReAct fallback ran. Set AI_DISABLED_PROVIDERS=groq,gemini,openrouter in .env.
        disabled = {p.strip().lower() for p in os.getenv("AI_DISABLED_PROVIDERS", "").split(",") if p.strip()}
        if disabled:
            available = [p for p in available if p not in disabled]
            logger.info(f"[AI] Disabled providers via AI_DISABLED_PROVIDERS: {sorted(disabled)}")
            if primary in disabled:
                logger.warning(f"[AI] primary '{primary}' is in AI_DISABLED_PROVIDERS — check your config")

        # Build priority: primary first, then Groq (high quality), then Ollama (reliable fallback)
        order = []
        if primary in available:
            order.append(primary)
        # Ensure nvidia/groq/ollama are high priority (nvidia+groq=hosted quality, ollama=local fallback)
        for p in ["nvidia", "groq", "ollama"]:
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

        # Dedicated exploit-writer provider: an uncensored/coder model (Dolphin etc.) served on the
        # LM Studio endpoint via JIT. It is deliberately NOT added to _provider_order, so normal
        # routing never uses it — only a caller asking for provider="exploit" (the exploit-writing
        # step) hits it, keeping the aligned worker for the ReAct loop.
        exmodel = (getattr(self.config.ai, "exploit_model", "") or "").strip()
        if exmodel:
            try:
                try:
                    from langchain_openai import ChatOpenAI
                except ImportError:
                    from langchain_community.chat_models import ChatOpenAI
                exbase = (getattr(self.config.ai, "exploit_base_url", "") or "").strip() \
                    or self.config.ai.lmstudio_base_url
                self._providers["exploit"] = ChatOpenAI(
                    model=exmodel, api_key=SecretStr("lm-studio"), base_url=exbase,
                    temperature=0.15, max_tokens=self.config.ai.lmstudio_max_tokens,
                    timeout=300, max_retries=1)
                self._call_counts["exploit"] = 0
                logger.info(f"[AI] exploit-writer '{exmodel}' ready at {exbase} (used only for PoC writing)")
            except Exception as e:
                logger.warning(f"[AI] Failed to init exploit-writer '{exmodel}': {e}")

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
                num_ctx=32768 if is_cloud else ai.ollama_num_ctx,
                num_predict=4096 if is_cloud else 1024,
                top_p=0.9,
            )

        elif name == "huggingface" and ai.huggingface_api_key:
            try:
                from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
                llm = HuggingFaceEndpoint(
                    model=os.getenv("HUGGINGFACE_MODEL", "mistralai/Mistral-7B-Instruct-v0.3"),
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
                model=os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free"),
                api_key=SecretStr(ai.openrouter_api_key),
                base_url="https://openrouter.ai/api/v1",
                temperature=0.1, max_tokens=8192,
            )

        elif name == "lmstudio" and ai.lmstudio_enabled:
            try:
                from langchain_openai import ChatOpenAI
            except ImportError:
                from langchain_community.chat_models import ChatOpenAI
            # Thinking models need extra tokens: reasoning eats into max_tokens budget
            is_thinking = "thinking" in ai.lmstudio_model.lower() or "reasoning" in ai.lmstudio_model.lower()
            effective_max_tokens = ai.lmstudio_max_tokens * 3 if is_thinking else ai.lmstudio_max_tokens
            # gpt-oss / reasoning models on LM Studio honor a reasoning_effort budget. Pass it so the
            # operator can control how long the model "thinks" (default low = fast on a modest GPU;
            # raise via LMSTUDIO_REASONING_EFFORT for deeper reasoning).
            base_kwargs = dict(
                model=ai.lmstudio_model,
                # LMStudio requires a non-empty api_key; value is irrelevant
                api_key=SecretStr("lm-studio"),
                base_url=ai.lmstudio_base_url,
                temperature=0.05,
                max_tokens=effective_max_tokens,
                timeout=300,
                max_retries=1,
            )
            effort = (getattr(ai, "lmstudio_reasoning_effort", "") or "").strip().lower()
            if effort in ("low", "medium", "high"):
                # reasoning_effort is a first-class param on newer langchain_openai; fall back to
                # the request body on older versions that don't accept the kwarg.
                try:
                    return ChatOpenAI(reasoning_effort=effort, **base_kwargs)
                except TypeError:
                    return ChatOpenAI(model_kwargs={"reasoning_effort": effort}, **base_kwargs)
            return ChatOpenAI(**base_kwargs)

        elif name == "nvidia" and ai.nvidia_api_key:
            # build.nvidia.com (NIM) exposes an OpenAI-compatible endpoint — reuse ChatOpenAI, no new dep.
            try:
                from langchain_openai import ChatOpenAI
            except ImportError:
                from langchain_community.chat_models import ChatOpenAI
            nv_kwargs = dict(
                model=ai.nvidia_model,
                api_key=SecretStr(ai.nvidia_api_key),
                base_url=ai.nvidia_base_url,
                temperature=0.1, max_tokens=8192,
                timeout=120, max_retries=1,
            )
            # Deployed NVIDIA models are reasoning-first — they burn ~40s emitting a <think> pass before
            # the tool-call, which overruns the FC timeout. chat_template_kwargs.enable_thinking=False
            # makes them answer directly (~5s, measured) with tool-calls intact. langchain forwards it via
            # `extra_body` (newer) or `model_kwargs["extra_body"]` (older).
            if getattr(ai, "nvidia_disable_thinking", True):
                extra = {"chat_template_kwargs": {"enable_thinking": False}}
                try:
                    return ChatOpenAI(extra_body=extra, **nv_kwargs)
                except TypeError:
                    return ChatOpenAI(model_kwargs={"extra_body": extra}, **nv_kwargs)
            return ChatOpenAI(**nv_kwargs)

        return None

    def get_context_window(self, task_type: Optional[str] = None) -> int:
        """Return a conservative context limit across providers that may serve this task."""
        from agenticscanner.infra.token_manager import CONTEXT_LIMITS

        limits = []
        for name in self._get_route_order(task_type):
            if name not in self._providers:
                continue
            if name == "ollama":
                configured = 32768 if "cloud" in self.config.ai.ollama_model else self.config.ai.ollama_num_ctx
            elif name == "lmstudio":
                configured = self.config.ai.lmstudio_ctx
            else:
                configured = CONTEXT_LIMITS.get(
                    name, PROVIDER_CAPS.get(name, {}).get("max_tokens", 4096)
                )
            if configured > 0:
                limits.append(configured)
        return min(limits) if limits else 4096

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

    def _disable_on_access_error(self, name: str, error: Exception) -> None:
        """Do not retry rejected credentials until this provider instance is recreated."""
        status = getattr(error, "status_code", None)
        if status is None:
            status = getattr(getattr(error, "response", None), "status_code", None)
        if status in (401, 403):
            if not hasattr(self, "_unavailable_providers"):
                self._unavailable_providers = {}
            self._unavailable_providers[name] = status
            logger.warning("[AI] %s disabled for this instance after HTTP %s; check credentials/access", name, status)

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
            if pname in getattr(self, "_unavailable_providers", {}):
                errors.append(f"{pname}: disabled after HTTP {self._unavailable_providers[pname]}")
                continue

            # Check rate limit (but allow if it's the last option)
            if not self._rate_limiter.can_call(pname):
                remaining = [p for p in providers_to_try if p in self._providers
                             and p not in getattr(self, "_unavailable_providers", {})
                             and self._rate_limiter.can_call(p) and p != pname]
                if remaining:
                    wait = self._rate_limiter.get_wait_time(pname)
                    errors.append(f"{pname}: rate-limited ({wait:.0f}s)")
                    continue
                else:
                    # Last resort: wait for cooldown (wait up to 120s for primary/groq)
                    wait = self._rate_limiter.get_wait_time(pname)
                    if wait > 0 and wait <= 120:
                        print(f"[AI] All providers busy, waiting {wait:.0f}s for {pname}...")
                        logger.info(f"[AI] Waiting {wait:.0f}s for {pname} cooldown (last provider)")
                        await asyncio.sleep(wait)

            try:
                llm = self._providers[pname]
                messages = []
                if system_prompt:
                    messages.append(SystemMessage(content=system_prompt))

                effective_prompt = prompt
                if pname in ("ollama", "lmstudio"):
                    model_name = str(getattr(llm, "model_name", getattr(llm, "model", "")))
                    if "qwen3" in model_name.lower() and "thinking" in model_name.lower():
                        effective_prompt = "/no_think " + prompt
                messages.append(HumanMessage(content=effective_prompt))

                effective_timeout = timeout
                response = await asyncio.wait_for(
                    llm.ainvoke(messages), timeout=effective_timeout
                )

                self._rate_limiter.record_call(pname)
                self._call_counts[pname] = self._call_counts.get(pname, 0) + 1
                result = _content_to_text(response.content)

                # Capture the model's chain-of-thought (reasoning models: gpt-oss, qwen3-thinking)
                # ALWAYS — not only on empty content — so the engine/CLI can SHOW the thinking.
                _reasoning = getattr(response, "reasoning_content", None)
                if not _reasoning:
                    _reasoning = (getattr(response, "additional_kwargs", {}) or {}).get("reasoning_content", "")
                self._last_reasoning = (_reasoning or "").strip()
                # Many local gpt-oss / DeepSeek / LM Studio builds do NOT split the reasoning into
                # reasoning_content — they emit it INLINE as <think>…</think> (or a harmony analysis
                # channel) inside content. Recover it so the CLI can still show the FULL thinking
                # (this is why the live runs printed [THOUGHT] but almost never [THINKING]).
                if not self._last_reasoning and result:
                    _mt = re.search(r"<think>(.*?)</think>", result, re.DOTALL | re.IGNORECASE)
                    if not _mt:
                        _mt = re.search(r"<\|channel\|>analysis<\|message\|>(.*?)(?:<\|end\|>|<\|channel\|>final)",
                                        result, re.DOTALL | re.IGNORECASE)
                    if _mt:
                        self._last_reasoning = _mt.group(1).strip()
                # Keep the FULL raw model output (never truncated) so the engine can print it verbatim.
                self._last_raw_response = result or ""

                # Qwen3 Thinking fallback: if content is empty, extract from reasoning_content
                if not result or not result.strip():
                    reasoning = getattr(response, "reasoning_content", None)
                    if not reasoning:
                        add_kw = getattr(response, "additional_kwargs", {})
                        reasoning = add_kw.get("reasoning_content", "")
                    if reasoning and reasoning.strip():
                        # Try to find ACTION/ACTION_INPUT markers in reasoning first
                        action_m = re.search(r'ACTION:\s*(\S+)', reasoning)
                        if action_m:
                            # Reasoning contains structured output — use it directly
                            result = reasoning.strip()
                            logger.info(f"[AI] {pname}: extracted structured response from reasoning_content ({len(result)} chars)")
                        else:
                            # Reasoning is just chain-of-thought — synthesize action from intent
                            result = self._synthesize_action_from_reasoning(reasoning.strip())
                            logger.info(f"[AI] {pname}: synthesized action from reasoning_content ({len(result)} chars)")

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
                self._disable_on_access_error(pname, e)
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

        errors = []
        fc_providers = [
            p for p in self._get_route_order(task_type)
            if p in self._providers and PROVIDER_CAPS.get(p, {}).get("function_calling")
            and not _is_thinking_model(self._providers[p])  # Skip thinking models — they can't produce structured FC
        ]

        # If no FC providers left (e.g. only thinking model available), skip straight to text fallback
        if not fc_providers:
            logger.info("[AI] No FC-capable providers (thinking models excluded), using text fallback")
            content = await self.chat(prompt, system_prompt, provider, task_type)
            return {"content": content, "tool_calls": []}

        for pname in fc_providers:
            if pname in getattr(self, "_unavailable_providers", {}):
                continue
            # Check rate limit — wait if this is the last FC-capable provider
            if not self._rate_limiter.can_call(pname):
                remaining_fc = [
                    p for p in fc_providers
                    if p != pname and p in self._providers and self._rate_limiter.can_call(p)
                    and p not in getattr(self, "_unavailable_providers", {})
                ]
                if remaining_fc:
                    wait = self._rate_limiter.get_wait_time(pname)
                    errors.append(f"{pname}: rate-limited ({wait:.0f}s)")
                    continue
                else:
                    # Last resort: wait for cooldown
                    wait = self._rate_limiter.get_wait_time(pname)
                    if 0 < wait <= 120:
                        print(f"[AI] All FC providers busy, waiting {wait:.0f}s for {pname}...")
                        logger.info(f"[AI] Waiting {wait:.0f}s for {pname} cooldown (last FC provider)")
                        await asyncio.sleep(wait)

            try:
                llm = self._providers[pname]
                llm_with_tools = llm.bind_tools(tools)
                messages = []
                if system_prompt:
                    messages.append(SystemMessage(content=system_prompt))
                messages.append(HumanMessage(content=prompt))
                fc_timeout = 180 if pname in ("lmstudio", "ollama", "nvidia") else 60
                response = await asyncio.wait_for(llm_with_tools.ainvoke(messages), timeout=fc_timeout)
                self._rate_limiter.record_call(pname)
                tool_calls = []
                if hasattr(response, "tool_calls") and response.tool_calls:
                    for tc in response.tool_calls:
                        tool_calls.append({"name": tc.get("name", ""), "args": tc.get("args", {})})
                content = _content_to_text(response.content)
                # Fallback: extract content from reasoning_content if both empty
                if not content.strip() and not tool_calls:
                    reasoning = getattr(response, "reasoning_content", None)
                    if not reasoning:
                        add_kw = getattr(response, "additional_kwargs", {})
                        reasoning = add_kw.get("reasoning_content", "")
                    if reasoning:
                        content = reasoning.strip()
                        logger.info(f"[AI] {pname}: extracted tool response from reasoning_content")
                if content.strip() and not tool_calls:
                    return {"content": content, "tool_calls": []}
                return {"content": content, "tool_calls": tool_calls}
            except Exception as e:
                self._disable_on_access_error(pname, e)
                err_str = str(e)
                short = err_str[:120] + "..." if len(err_str) > 120 else err_str
                errors.append(f"{pname}: {short}")
                logger.warning(f"[AI] {pname} tool call failed: {e}")
                if any(code in err_str for code in ["429", "rate_limit", "quota", "ResourceExhausted", "RESOURCE_EXHAUSTED"]):
                    cooldown = 60 if pname == "groq" else 120
                    self._rate_limiter.mark_rate_limited(pname, cooldown)
                    print(f"[RateLimit] {pname} cooldown {cooldown}s")
                continue

        # Fallback to text-only chat (which has its own rate limit waiting)
        content = await self.chat(prompt, system_prompt, provider, task_type)
        return {"content": content, "tool_calls": []}

    def chat_sync(self, prompt: str, system_prompt: str = "", provider: Optional[str] = None) -> str:
        """Synchronous chat."""
        return asyncio.run(self.chat(prompt, system_prompt, provider))

    @staticmethod
    def _synthesize_action_from_reasoning(reasoning: str) -> str:
        """Extract tool intent from thinking model's chain-of-thought.
        When a thinking model produces only reasoning_content (no structured output),
        try to build THOUGHT/ACTION/ACTION_INPUT from the reasoning text."""
        # Known tool names to look for in reasoning
        recon_tools = ["nmap_scan", "whatweb", "nikto_scan", "nuclei_scan", "wafw00f",
                        "security_headers", "ssl_test", "dns_recon", "gobuster_dir",
                        "dirsearch", "subfinder", "shodan_search", "wayback_urls"]
        exploit_tools = ["sqlmap_url", "sqlmap_forms", "xss_test", "dalfox_xss",
                         "lfi_test", "ssrf_test", "ssti_test", "commix_test"]
        all_tools = recon_tools + exploit_tools + [
            "curl_get", "fetch_page", "multi_tool", "add_finding", "add_note", "finish"]

        reasoning_lower = reasoning.lower()
        mentioned_tools = [t for t in all_tools if t in reasoning_lower]

        if not mentioned_tools:
            # No tools found in reasoning — return as-is for text parsing
            return reasoning

        # Extract target from reasoning if present
        target_m = re.search(r'(?:target|host|ip).*?(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', reasoning, re.I)
        url_m = re.search(r'(https?://[^\s,\'"]+)', reasoning, re.I)
        target = url_m.group(1) if url_m else (target_m.group(1) if target_m else "")

        # If multi_tool is mentioned or multiple tools, create multi_tool action
        if len(mentioned_tools) >= 3 or "multi_tool" in mentioned_tools:
            tools_list = [t for t in mentioned_tools if t != "multi_tool"][:5]
            tools_json = ", ".join(
                f'{{"tool": "{t}", "args": {{"target": "{target}"}}}}'
                for t in tools_list
            )
            return (
                f"THOUGHT: Run parallel recon based on reasoning analysis\n"
                f'ACTION: multi_tool\n'
                f'ACTION_INPUT: {{"tools": [{tools_json}]}}'
            )

        # Single tool
        tool = mentioned_tools[0]
        arg_key = "url" if tool in ("curl_get", "fetch_page", "sqlmap_url") else "target"
        return (
            f"THOUGHT: Execute {tool} based on reasoning analysis\n"
            f"ACTION: {tool}\n"
            f'ACTION_INPUT: {{"{arg_key}": "{target}"}}'
        )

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
