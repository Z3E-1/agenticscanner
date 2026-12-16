"""
Token Management System - Accurate token counting and context window budgeting.
Prevents context overflow on long scans.
"""
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# Approximate token limits per provider
CONTEXT_LIMITS = {
    "gemini": 1_000_000,  # Gemini 2.0 Flash
    "groq": 128_000,      # Llama 3.3 70B
    "ollama": 32_768,      # Ollama default num_ctx
    "lmstudio": 16_384,    # LM Studio default (most models support 8k-32k)
    "openrouter": 128_000,
    "huggingface": 32_768,
}

# Reserve tokens for AI response
RESPONSE_RESERVE = 4096


class TokenManager:
    """Manages token counting and context window budgeting."""

    def __init__(self, provider: str = "ollama", max_ctx: Optional[int] = None):
        self.provider = provider
        self.max_context = max_ctx or CONTEXT_LIMITS.get(provider, 32_768)
        self.response_reserve = min(RESPONSE_RESERVE, max(512, self.max_context // 4))
        self.available = max(1, self.max_context - self.response_reserve)
        self._total_input_tokens = 0
        self._total_output_tokens = 0
        self._call_count = 0
        # Try tiktoken for accurate counting, fall back to estimate
        self._encoder = None
        try:
            import tiktoken
            self._encoder = tiktoken.get_encoding("cl100k_base")
        except Exception:
            logger.debug("[TokenManager] tiktoken not available, using estimate")

    def count_tokens(self, text: str) -> int:
        """Count tokens in text. Uses tiktoken if available, else estimates."""
        if not text:
            return 0
        if self._encoder:
            return len(self._encoder.encode(text))
        # Rough estimate: ~4 chars per token for English, ~2 for code/JSON
        return max(1, len(text) // 3)

    def fits_in_context(self, text: str) -> bool:
        """Check if text fits in remaining context window."""
        return self.count_tokens(text) <= self.available

    def truncate_to_fit(self, text: str, max_tokens: Optional[int] = None) -> str:
        """Truncate text to fit within token budget."""
        limit = max_tokens or self.available
        tokens = self.count_tokens(text)
        if tokens <= limit:
            return text
        # Reserve tokens for the truncation suffix
        suffix = f"\n...[TRUNCATED to fit {limit} token budget]..."
        suffix_tokens = self.count_tokens(suffix)
        effective_limit = limit - suffix_tokens
        # Binary search for right truncation point
        ratio = effective_limit / tokens
        cut = int(len(text) * ratio * 0.9)  # 90% of estimated cut point
        while self.count_tokens(text[:cut]) > effective_limit:
            cut = int(cut * 0.9)
        return text[:cut] + suffix

    def truncate_middle(self, text: str, max_tokens: Optional[int] = None,
                        head_ratio: float = 0.45) -> str:
        """Fit `text` within budget by eliding the MIDDLE — keep the HEAD (rules/context) AND the
        TAIL (freshest history / answer scaffold). truncate_to_fit() cuts the END, which in the ReAct
        prompt guillotined the THOUGHT/ACTION/ACTION_INPUT template and the most-recent observation;
        this keeps both ends and drops the stale middle instead."""
        limit = max_tokens or self.available
        total = self.count_tokens(text)
        if total <= limit:
            return text
        marker = "\n...[history elided to fit token budget]...\n"
        keep = max(1, limit - self.count_tokens(marker))
        head_tokens = max(1, int(keep * head_ratio))
        tail_tokens = max(1, keep - head_tokens)
        n = len(text)
        hc = min(n, max(1, int(n * head_tokens / total)))
        while hc > 1 and self.count_tokens(text[:hc]) > head_tokens:
            hc = int(hc * 0.9)
        tc = min(n - hc, max(1, int(n * tail_tokens / total)))
        while tc > 1 and self.count_tokens(text[-tc:]) > tail_tokens:
            tc = int(tc * 0.9)
        return text[:hc] + marker + (text[-tc:] if tc > 0 else "")

    def budget_allocation(self, total_sections: int = 5) -> dict:
        """Allocate token budget across prompt sections.
        
        Returns recommended token limits for each section:
        - system_prompt: Static instructions
        - knowledge: Current knowledge base
        - history: Action history  
        - observation: Last tool output
        - user_prompt: Dynamic instructions
        """
        budget = self.available
        return {
            "system_prompt": int(budget * 0.15),   # 15% for system prompt
            "knowledge": int(budget * 0.25),        # 25% for knowledge base
            "history": int(budget * 0.20),           # 20% for action history
            "observation": int(budget * 0.30),       # 30% for last observation
            "user_prompt": int(budget * 0.10),       # 10% for dynamic prompt
        }

    def record_usage(self, input_tokens: int, output_tokens: int):
        """Record token usage for tracking."""
        self._total_input_tokens += input_tokens
        self._total_output_tokens += output_tokens
        self._call_count += 1

    @property
    def stats(self) -> dict:
        """Return usage statistics."""
        return {
            "provider": self.provider,
            "max_context": self.max_context,
            "total_input_tokens": self._total_input_tokens,
            "total_output_tokens": self._total_output_tokens,
            "total_tokens": self._total_input_tokens + self._total_output_tokens,
            "api_calls": self._call_count,
            "avg_input_per_call": (
                self._total_input_tokens // self._call_count 
                if self._call_count > 0 else 0
            ),
        }

    def update_provider(self, provider: str, max_ctx: Optional[int] = None):
        """Switch provider context limits (e.g., after failover)."""
        self.provider = provider
        self.max_context = max_ctx or CONTEXT_LIMITS.get(provider, 32_768)
        self.response_reserve = min(RESPONSE_RESERVE, max(512, self.max_context // 4))
        self.available = max(1, self.max_context - self.response_reserve)
