"""
AgenticScanner Configuration System
Loads settings from .env and provides defaults.
"""
import os
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
from dotenv import load_dotenv

load_dotenv()


@dataclass
class AIConfig:
    """AI provider configuration."""
    primary_provider: str = os.getenv("PRIMARY_AI_PROVIDER", "gemini")
    
    # Gemini
    gemini_api_key: str = os.getenv("GEMINI_API_KEY", "")
    gemini_model: str = os.getenv("GEMINI_MODEL", "gemini-2.0-flash")
    
    # Groq
    groq_api_key: str = os.getenv("GROQ_API_KEY", "")
    groq_model: str = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
    
    # Ollama
    ollama_base_url: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "phi3:mini")
    
    # HuggingFace
    huggingface_api_key: str = os.getenv("HUGGINGFACE_API_KEY", "")
    
    # OpenRouter
    openrouter_api_key: str = os.getenv("OPENROUTER_API_KEY", "")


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
    """SSH configuration for remote Kali Linux VM."""
    enabled: bool = os.getenv("KALI_SSH_ENABLED", "true").lower() in ("true", "1", "yes")
    host: str = os.getenv("KALI_SSH_HOST", "")
    port: int = int(os.getenv("KALI_SSH_PORT", "22"))
    username: str = os.getenv("KALI_SSH_USER", "kali")
    password: str = os.getenv("KALI_SSH_PASSWORD", "kali")
    key_file: str = os.getenv("KALI_SSH_KEY_FILE", "")
    timeout: int = int(os.getenv("KALI_SSH_TIMEOUT", "10"))


@dataclass
class ScannerConfig:
    """Scanner operational configuration."""
    max_concurrent_scans: int = int(os.getenv("MAX_CONCURRENT_SCANS", "3"))
    scan_timeout: int = int(os.getenv("SCAN_TIMEOUT", "300"))
    report_output_dir: str = os.getenv("REPORT_OUTPUT_DIR", "./reports")
    log_level: str = os.getenv("LOG_LEVEL", "INFO")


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
    bounty: BountyConfig = field(default_factory=BountyConfig)
    
    def validate(self) -> list[str]:
        """Validate configuration and return list of warnings."""
        warnings = []
        if not self.ai.gemini_api_key and self.ai.primary_provider == "gemini":
            warnings.append("GEMINI_API_KEY not set - Gemini provider won't work")
        if not self.ai.groq_api_key and self.ai.primary_provider == "groq":
            warnings.append("GROQ_API_KEY not set - Groq provider won't work")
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
        # Ollama is always potentially available
        providers.append("ollama")
        return providers


# Global config instance
config = AppConfig()
