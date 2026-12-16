"""
AgenticScanner Configuration System
Loads settings from .env and provides defaults.
"""
import logging
import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
from dotenv import load_dotenv
from agenticscanner.infra.runner_config import ssh_settings_from_environment

load_dotenv()

logger = logging.getLogger(__name__)


@dataclass
class AIConfig:
    """AI provider configuration."""
    primary_provider: str = os.getenv("PRIMARY_AI_PROVIDER", "gemini")
    
    # Gemini
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-3.6-flash")
    
    # Groq
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    groq_model: str = os.getenv("GROQ_MODEL", "llama-3.1-8b-instant")
    
    # Ollama
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "phi3:mini")
    ollama_num_ctx: int = int(os.getenv("OLLAMA_NUM_CTX", "4096"))
    
    # HuggingFace
    huggingface_api_key: str = os.getenv("HUGGINGFACE_API_KEY", "")
    
    # OpenRouter
    openrouter_api_key: str = os.getenv("OPENROUTER_API_KEY", "")

    # NVIDIA build.nvidia.com (NIM / API Catalog — OpenAI-compatible, FREE tier, reliable cloud).
    # Free key at https://build.nvidia.com (starts with 'nvapi-'). Great fix when a local model is too
    # heavy to load: powerful hosted models (llama-3.3-70b etc.) with tool-calling, no VRAM needed.
    nvidia_api_key: str = os.getenv("NVIDIA_API_KEY", "")
    # Live-verified fast instruct model with tool-calling on the free tier (~2.6s). Many catalog models
    # are listed but NOT deployed for direct inference (404), and older ones EOL (410) — verify before use.
    nvidia_model: str = os.getenv("NVIDIA_MODEL", "nvidia/nemotron-3.5-lightning-30b-a3b")
    nvidia_base_url: str = os.getenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")
    # Deployed NVIDIA models are mostly reasoning-first: they emit a verbose <think> pass before the
    # answer/tool-call (~40s/call → blows the FC timeout). Disable it so they respond directly (~5s,
    # measured) with tool-calls intact. Set false only if a chosen model rejects the flag (HTTP 400).
    nvidia_disable_thinking: bool = os.getenv("NVIDIA_DISABLE_THINKING", "true").lower() in ("true", "1", "yes")

    # LMStudio (local OpenAI-compatible server — https://lmstudio.ai)
    lmstudio_enabled: bool = os.getenv("LMSTUDIO_ENABLED", "false").lower() in ("true", "1", "yes")
    lmstudio_base_url: str = os.getenv("LMSTUDIO_BASE_URL", "http://localhost:1234/v1")
    lmstudio_model: str = os.getenv("LMSTUDIO_MODEL", "local-model")
    lmstudio_max_tokens: int = int(os.getenv("LMSTUDIO_MAX_TOKENS", "4096"))
    lmstudio_ctx: int = int(os.getenv("LMSTUDIO_CTX", "16384"))
    # Optional: LM Studio builds/models that do not implement reasoning_effort reject the parameter.
    # Leave empty by default; set low/medium/high only after confirming the loaded model supports it.
    lmstudio_reasoning_effort: str = os.getenv("LMSTUDIO_REASONING_EFFORT", "")
    # Dedicated model for WRITING exploit PoCs only — an uncensored/coder model (e.g. Dolphin,
    # qwen2.5-coder) that won't refuse authorized PoC generation the aligned worker (gpt-oss) rejects.
    # Served on the SAME LM Studio endpoint via JIT (set the exact model name LM Studio exposes), or
    # EXPLOIT_BASE_URL for a 2nd port. Empty => exploit writing falls back to the normal worker.
    exploit_model: str = os.getenv("EXPLOIT_MODEL", "")
    exploit_base_url: str = os.getenv("EXPLOIT_BASE_URL", "")


@dataclass
class OSINTConfig:
    """OSINT API keys."""
    shodan_api_key: str = os.getenv("SHODAN_API_KEY", "")
    censys_api_id: str = os.getenv("CENSYS_API_ID", "")
    censys_api_secret: str = os.getenv("CENSYS_API_SECRET", "")
    virustotal_api_key: str = os.getenv("VIRUSTOTAL_API_KEY", "")
    hunter_api_key: str = os.getenv("HUNTER_API_KEY", "")


@dataclass
class SSHConfig:
    """SSH runner settings; SCANNER_SSH_* overrides legacy KALI_SSH_* aliases."""
    enabled: bool = field(default_factory=lambda: ssh_settings_from_environment()["enabled"])
    host: str = field(default_factory=lambda: ssh_settings_from_environment()["host"])
    port: int = field(default_factory=lambda: ssh_settings_from_environment()["port"])
    username: str = field(default_factory=lambda: ssh_settings_from_environment()["username"])
    password: str = field(default_factory=lambda: ssh_settings_from_environment()["password"])
    key_file: str = field(default_factory=lambda: ssh_settings_from_environment()["key_file"])
    timeout: int = field(default_factory=lambda: ssh_settings_from_environment()["timeout"])
    runner_profile: str = field(default_factory=lambda: ssh_settings_from_environment()["runner_profile"])


@dataclass
class MetasploitConfig:
    """Metasploit RPC configuration."""
    rpc_host: str = os.getenv("METASPLOIT_RPC_HOST", "127.0.0.1")
    rpc_port: int = int(os.getenv("METASPLOIT_RPC_PORT", "55553"))
    rpc_user: str = os.getenv("METASPLOIT_RPC_USER", "msf")
    rpc_pass: str = os.getenv("METASPLOIT_RPC_PASS", "")
    use_rpc: bool = os.getenv("METASPLOIT_USE_RPC", "false").lower() in ("true", "1", "yes")


@dataclass
class ScannerConfig:
    """Scanner operational configuration."""
    max_concurrent_scans: int = int(os.getenv("MAX_CONCURRENT_SCANS", "3"))
    scan_timeout: int = int(os.getenv("SCAN_TIMEOUT", "300"))
    report_output_dir: str = os.getenv("REPORT_OUTPUT_DIR", "./reports")
    log_level: str = os.getenv("LOG_LEVEL", "INFO")
    report_language: str = os.getenv("REPORT_LANGUAGE", "tr")  # tr, en, de, fr, es, ja, zh


@dataclass
class BountyConfig:
    """Bug bounty platform configuration."""
    h1_username: str = os.getenv("H1_USERNAME", "")
    h1_api_token: str = os.getenv("H1_API_TOKEN", "")
    bc_api_token: str = os.getenv("BC_API_TOKEN", "")
    auto_submit_severities: str = os.getenv("AUTO_SUBMIT_SEVERITIES", "critical,high")
    auto_submit_verified_only: bool = os.getenv("AUTO_SUBMIT_VERIFIED_ONLY", "true").lower() in ("true", "1", "yes")


@dataclass
class AppConfig:
    """Main application configuration."""
    ai: AIConfig = field(default_factory=AIConfig)
    osint: OSINTConfig = field(default_factory=OSINTConfig)
    scanner: ScannerConfig = field(default_factory=ScannerConfig)
    ssh: SSHConfig = field(default_factory=SSHConfig)
    metasploit: MetasploitConfig = field(default_factory=MetasploitConfig)
    bounty: BountyConfig = field(default_factory=BountyConfig)

    def __post_init__(self):
        """Initialize SecretManager for credential masking and secure storage."""
        self._secret_manager = None
        try:
            from agenticscanner.infra.secret_manager import SecretManager
            self._secret_manager = SecretManager()
            logger.debug("[Config] SecretManager initialized")
        except ImportError:
            logger.warning("[Config] SecretManager not available — credentials will NOT be masked")

    @property
    def secret_manager(self):
        """Access the global SecretManager instance."""
        return self._secret_manager

    def mask_sensitive(self, text: str) -> str:
        """Mask sensitive data in text using SecretManager patterns."""
        if self._secret_manager:
            return self._secret_manager.mask_text(text)
        return text
    
    def validate(self) -> list[str]:
        """Validate configuration and return list of warnings."""
        warnings = []

        # ── AI provider ──────────────────────────────────────────────────
        if not self.ai.gemini_api_key and self.ai.primary_provider == "gemini":
            warnings.append("GEMINI_API_KEY not set - Gemini provider won't work")
        if not self.ai.groq_api_key and self.ai.primary_provider == "groq":
            warnings.append("GROQ_API_KEY not set - Groq provider won't work")
        if not self.ai.openrouter_api_key and self.ai.primary_provider == "openrouter":
            warnings.append("OPENROUTER_API_KEY not set - OpenRouter provider won't work")
        if not self.ai.huggingface_api_key and self.ai.primary_provider == "huggingface":
            warnings.append("HUGGINGFACE_API_KEY not set - HuggingFace provider won't work")
        if not self.ai.nvidia_api_key and self.ai.primary_provider == "nvidia":
            warnings.append("NVIDIA_API_KEY not set - NVIDIA (build.nvidia.com) provider won't work")

        # ── SSH ───────────────────────────────────────────────────────────
        if self.ssh.enabled:
            if not self.ssh.host:
                warnings.append(
                    "SSH enabled but SCANNER_SSH_HOST (legacy: KALI_SSH_HOST) is not set — "
                    "all SSH-based tools will be unavailable"
                )
            if not (1 <= self.ssh.port <= 65535):
                warnings.append(
                    f"SSH port {self.ssh.port} is outside the valid range 1-65535"
                )
            if self.ssh.timeout < 1 or self.ssh.timeout > 300:
                warnings.append(
                    f"SSH timeout {self.ssh.timeout}s is unusual; recommended range: 5-60"
                )
            if self.ssh.password == "kali" and not self.ssh.key_file:
                warnings.append(
                    "SSH is using the default password 'kali' — set a strong password or "
                    "use key-based auth (SCANNER_SSH_KEY_FILE) for production use"
                )

        # ── Scanner ───────────────────────────────────────────────────────
        if self.scanner.scan_timeout < 30:
            warnings.append(
                f"SCAN_TIMEOUT={self.scanner.scan_timeout}s is very low; "
                "most tools require at least 120 s to complete"
            )
        if self.scanner.max_concurrent_scans < 1:
            warnings.append("MAX_CONCURRENT_SCANS must be >= 1")

        # ── Report output directory ───────────────────────────────────────
        from pathlib import Path as _Path
        try:
            _Path(self.scanner.report_output_dir).mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            warnings.append(
                f"Cannot create report output directory "
                f"'{self.scanner.report_output_dir}': {exc}"
            )

        return warnings

    def get_available_providers(self) -> list[str]:
        """Return list of available AI providers."""
        providers = []
        if self.ai.gemini_api_key:
            providers.append("gemini")
        if self.ai.groq_api_key:
            providers.append("groq")
        if self.ai.huggingface_api_key:
            providers.append("huggingface")
        if self.ai.openrouter_api_key:
            providers.append("openrouter")
        if self.ai.nvidia_api_key:
            providers.append("nvidia")
        if self.ai.lmstudio_enabled:
            providers.append("lmstudio")
        # Ollama is always potentially available
        providers.append("ollama")
        # Honour AI_DISABLED_PROVIDERS — previously this env var was NEVER consumed,
        # so dead providers were retried on EVERY AI call (119x each in one live scan),
        # adding minutes of latency and driving the supervisor onto a dead model.
        disabled = {p.strip().lower()
                    for p in os.getenv("AI_DISABLED_PROVIDERS", "").split(",") if p.strip()}
        if disabled:
            providers = [p for p in providers if p.lower() not in disabled]
        return providers


# Global config instance
config = AppConfig()
