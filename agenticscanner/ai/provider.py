"""
Multi-Provider AI Manager v3 with automatic fallback & smart routing.

Features:
- Multi-provider: Gemini, Groq, Ollama, HuggingFace, OpenRouter
- Automatic fallback chain on failure
- Smart routing: route tasks to best provider (P15)
- Function calling support for compatible providers (P2)
- Rate limit tracking & cooldown
- Optimized for low-resource systems (4GB VRAM / GTX 1650 Ti)
"""
import asyncio
import logging
import time
from typing import Optional, Any
from langchain_core.language_models import BaseChatModel
from langchain_core.messages import HumanMessage, SystemMessage, AIMessage
from agenticscanner.config import config, AppConfig

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════
# TASK ROUTING CONFIG (P15)
# ═══════════════════════════════════════════════════════════════

TASK_ROUTES = {
    # task_type -> preferred provider (falls back to normal chain)
    "pentest_reasoning": ["gemini", "groq", "ollama"],      # complex reasoning -> best model
    "report_writing":    ["gemini", "groq", "ollama"],       # long text gen
    "code_analysis":     ["groq", "gemini", "ollama"],       # fast code analysis
    "quick_decision":    ["groq", "ollama", "gemini"],       # low latency
    "local_private":     ["ollama"],                          # sensitive data -> local only
    "summarize":         ["groq", "gemini", "ollama"],       # fast summarization
}

# Provider capabilities
PROVIDER_CAPS = {
    "gemini": {"function_calling": True, "max_tokens": 1_000_000, "speed": "medium", "quality": "high"},
    "groq":   {"function_calling": True, "max_tokens": 128_000, "speed": "fast", "quality": "high"},
    "ollama": {"function_calling": False, "max_tokens": 32_768, "speed": "slow", "quality": "medium"},
    "huggingface": {"function_calling": False, "max_tokens": 4096, "speed": "medium", "quality": "medium"},
    "openrouter":  {"function_calling": True, "max_tokens": 128_000, "speed": "medium", "quality": "high"},
}


class AIProvider:
    """Unified AI provider v3 with smart routing and fallback."""

    def __init__(self, app_config: Optional[AppConfig] = None):
        self.config = app_config or config
        self._providers: dict[str, BaseChatModel] = {}
        self._provider_order: list[str] = []
        self._rate_limits: dict[str, float] = {}  # provider -> cooldown_until timestamp
        self._call_counts: dict[str, int] = {}
        self._total_calls = 0
        self._total_errors = 0
        self._initialize_providers()

    def _initialize_providers(self):
        """Initialize all available AI providers in priority order."""
        primary = self.config.ai.primary_provider
        available = self.config.get_available_providers()

        self._provider_order = [primary] if primary in available else []
        for p in available:
            if p not in self._provider_order:
                self._provider_order.append(p)

        for provider_name in self._provider_order:
            try:
                llm = self._create_provider(provider_name)
                if llm:
                    self._providers[provider_name] = llm
                    self._call_counts[provider_name] = 0
                    logger.info(f"[AI] {provider_name} provider initialized")
            except Exception as e:
                logger.warning(f"[AI] Failed to init {provider_name}: {e}")

    def _create_provider(self, name: str) -> Optional[BaseChatModel]:
        """Create a LangChain LLM instance for the given provider."""
        ai = self.config.ai

        if name == "gemini" and ai.gemini_api_key:
            from langchain_google_genai import ChatGoogleGenerativeAI
            return ChatGoogleGenerativeAI(
                model=ai.gemini_model,
                google_api_key=ai.gemini_api_key,
                temperature=0.1,
                max_output_tokens=8192,
                max_retries=1,  # Fail fast on 429 instead of retrying 40+ seconds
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
                temperature=0.05,  # Lower temp = more deterministic tool selection
                num_ctx=8192,  # Reduced: fits compressed prompt, much faster on 4GB VRAM
                num_predict=1024,  # Shorter output = faster generation (tool calls are short)
                top_p=0.9,
            )

        elif name == "huggingface" and ai.huggingface_api_key:
            try:
                from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
                llm = HuggingFaceEndpoint(
                    repo_id="mistralai/Mistral-7B-Instruct-v0.3",
                    huggingfacehub_api_token=ai.huggingface_api_key,
                    temperature=0.1,
                    max_new_tokens=2048,
                )
                return ChatHuggingFace(llm=llm)
            except ImportError:
                logger.warning("[AI] langchain-huggingface not installed")
                return None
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
                temperature=0.1,
                max_tokens=8192,
            )

        return None

    def _is_rate_limited(self, provider: str) -> bool:
        """Check if provider is currently rate-limited."""
        cooldown = self._rate_limits.get(provider, 0)
        return time.time() < cooldown

    def _mark_rate_limited(self, provider: str, seconds: int = 60):
        """Mark provider as rate-limited."""
        self._rate_limits[provider] = time.time() + seconds
        logger.warning(f"[AI] {provider} rate-limited for {seconds}s")

    def _get_route_order(self, task_type: Optional[str] = None) -> list[str]:
        """Get provider order for a specific task type (P15)."""
        if task_type and task_type in TASK_ROUTES:
            preferred = TASK_ROUTES[task_type]
            order = [p for p in preferred if p in self._providers and not self._is_rate_limited(p)]
            # Add remaining providers as fallback
            for p in self._provider_order:
                if p not in order and p in self._providers and not self._is_rate_limited(p):
                    order.append(p)
            return order
        # Default: exclude rate-limited
        return [p for p in self._provider_order if not self._is_rate_limited(p)] or self._provider_order

    def get_llm(self, provider: Optional[str] = None) -> BaseChatModel:
        """Get a LangChain LLM instance. Falls back automatically."""
        if provider and provider in self._providers:
            return self._providers[provider]
        for name in self._provider_order:
            if name in self._providers:
                return self._providers[name]
        raise RuntimeError(
            "No AI provider available! Set at least one API key in .env.\n"
            "Free options:\n"
            "  - GEMINI_API_KEY from https://aistudio.google.com/app/apikey\n"
            "  - GROQ_API_KEY from https://console.groq.com/keys\n"
            "  - Or run Ollama locally: ollama pull qwen3:8b"
        )

    async def chat(
        self,
        prompt: str,
        system_prompt: str = "",
        provider: Optional[str] = None,
        task_type: Optional[str] = None,
        timeout: int = 180,
    ) -> str:
        """Send a chat message with smart routing and auto-fallback."""
        errors = []
        self._total_calls += 1

        if provider:
            providers_to_try = [provider] + [p for p in self._provider_order if p != provider]
        else:
            providers_to_try = self._get_route_order(task_type)

        for pname in providers_to_try:
            if pname not in self._providers:
                continue
            # Skip rate-limited providers (unless it's the only one)
            if self._is_rate_limited(pname) and len([p for p in providers_to_try if p in self._providers and not self._is_rate_limited(p)]) > 0:
                errors.append(f"{pname}: rate-limited, skipping")
                continue
            try:
                llm = self._providers[pname]
                messages = []
                if system_prompt:
                    messages.append(SystemMessage(content=system_prompt))
                # Disable thinking mode for qwen3 models (saves 50%+ latency)
                effective_prompt = prompt
                if pname == "ollama":
                    model_name = getattr(self._providers.get(pname), "model", "")
                    if "qwen3" in str(model_name).lower():
                        effective_prompt = "/no_think " + prompt
                messages.append(HumanMessage(content=effective_prompt))

                # Use longer timeout for local models
                effective_timeout = timeout if pname != "ollama" else max(timeout, 300)
                response = await asyncio.wait_for(
                    llm.ainvoke(messages), timeout=effective_timeout
                )
                self._call_counts[pname] = self._call_counts.get(pname, 0) + 1
                logger.info(f"[AI] Response from {pname} ({len(response.content)} chars)")
                return response.content

            except asyncio.CancelledError:
                errors.append(f"{pname}: cancelled")
                continue
            except asyncio.TimeoutError:
                errors.append(f"{pname}: timeout {timeout}s")
                logger.warning(f"[AI] {pname} timed out after {timeout}s")
                continue
            except KeyboardInterrupt:
                raise
            except BaseException as e:
                err_str = str(e)
                short_err = err_str[:120] + "..." if len(err_str) > 120 else err_str
                errors.append(f"{pname}: {short_err}")
                logger.debug(f"[AI] {pname} full error: {err_str}")
                logger.warning(f"[AI] {pname} failed: {short_err}")
                # Rate limit detection
                if any(code in err_str for code in ["429", "rate_limit", "quota", "ResourceExhausted"]):
                    self._mark_rate_limited(pname, 120)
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
        """
        Chat with function calling support (P2).
        Returns: {"content": str, "tool_calls": list[dict]} 
        Falls back to text-only if provider doesn't support tools.
        """
        if not tools:
            content = await self.chat(prompt, system_prompt, provider, task_type)
            return {"content": content, "tool_calls": []}

        providers_to_try = self._get_route_order(task_type)
        
        for pname in providers_to_try:
            if pname not in self._providers:
                continue
            caps = PROVIDER_CAPS.get(pname, {})
            
            if caps.get("function_calling"):
                try:
                    llm = self._providers[pname]
                    llm_with_tools = llm.bind_tools(tools)
                    messages = []
                    if system_prompt:
                        messages.append(SystemMessage(content=system_prompt))
                    messages.append(HumanMessage(content=prompt))
                    
                    response = await asyncio.wait_for(
                        llm_with_tools.ainvoke(messages), timeout=60
                    )
                    
                    tool_calls = []
                    if hasattr(response, "tool_calls") and response.tool_calls:
                        for tc in response.tool_calls:
                            tool_calls.append({
                                "name": tc.get("name", ""),
                                "args": tc.get("args", {}),
                            })
                    
                    return {
                        "content": response.content or "",
                        "tool_calls": tool_calls,
                    }
                except Exception as e:
                    logger.warning(f"[AI] {pname} function calling failed: {e}")
                    continue
        
        # Fallback: text-only
        content = await self.chat(prompt, system_prompt, provider, task_type)
        return {"content": content, "tool_calls": []}

    def chat_sync(
        self,
        prompt: str,
        system_prompt: str = "",
        provider: Optional[str] = None,
    ) -> str:
        """Synchronous version of chat."""
        return asyncio.run(self.chat(prompt, system_prompt, provider))

    def get_langchain_llm(self, provider: Optional[str] = None) -> BaseChatModel:
        """Get raw LangChain LLM for use in chains/agents."""
        return self.get_llm(provider)

    @property
    def available_providers(self) -> list[str]:
        return list(self._providers.keys())

    def status(self) -> dict:
        """Return status of all providers."""
        return {
            "primary": self.config.ai.primary_provider,
            "available": self.available_providers,
            "order": self._provider_order,
            "call_counts": dict(self._call_counts),
            "total_calls": self._total_calls,
            "total_errors": self._total_errors,
            "rate_limited": [p for p in self._providers if self._is_rate_limited(p)],
        }


# Global instance
ai_provider = AIProvider()
