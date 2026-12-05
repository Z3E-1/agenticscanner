"""
Secret Manager — Credential Masking & Secure Storage.

Features:
  - In-memory credential encryption using Fernet (symmetric)
  - Automatic credential masking in log output and reports
  - Secure storage for discovered credentials during scans
  - Pattern-based detection and redaction
"""
import base64
import hashlib
import json
import logging
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def _derive_key(passphrase: str = "") -> bytes:
    """Derive a Fernet-compatible key from a passphrase or random bytes."""
    if not passphrase:
        passphrase = os.environ.get("SCANNER_SECRET_KEY", "")
    if not passphrase:
        # Generate ephemeral random key for this session
        passphrase = base64.urlsafe_b64encode(os.urandom(32)).decode()
        logger.warning(
            "[SecretMgr] No SCANNER_SECRET_KEY set — using ephemeral random key. "
            "Credentials will NOT survive restarts. Set SCANNER_SECRET_KEY env var for persistence."
        )
    key_bytes = hashlib.sha256(passphrase.encode()).digest()
    return base64.urlsafe_b64encode(key_bytes)


@dataclass
class StoredCredential:
    """A credential discovered during scanning."""
    source: str               # Where it was found (e.g. "sqli_dump", "js_analysis")
    credential_type: str      # "username_password", "api_key", "jwt", "aws_key"
    identifier: str           # username, key name (masked)
    value_hash: str           # SHA-256 hash of the actual value
    encrypted_value: str      # Fernet-encrypted value
    target: str = ""          # Which target it was found on
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())


class SecretManager:
    """Manages credential encryption, masking, and secure storage.

    Usage:
        sm = SecretManager()
        sm.store_credential("sqli", "username_password", "admin", "p@ssw0rd123")
        masked = sm.mask_text("Found password=p@ssw0rd123 in response")
        # Returns: "Found password=[REDACTED] in response"
    """

    # Regex patterns for sensitive data detection
    MASK_PATTERNS = [
        # Key=Value patterns
        (re.compile(
            r'((?:password|passwd|pass|pwd|secret|token|api[_-]?key|apikey|'
            r'api[_-]?secret|auth|credential|private[_-]?key|access[_-]?key|'
            r'secret[_-]?key|session[_-]?id)\s*[=:]\s*)["\']?(\S{4,})["\']?',
            re.IGNORECASE
        ), r'\1[REDACTED]'),
        # JWT tokens
        (re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+'), '[JWT_REDACTED]'),
        # AWS access keys
        (re.compile(r'AKIA[A-Z0-9]{16}'), '[AWS_KEY_REDACTED]'),
        # GitHub tokens
        (re.compile(r'(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9_]{36,}'), '[GH_TOKEN_REDACTED]'),
        # Bearer tokens in headers
        (re.compile(r'(Bearer\s+)[A-Za-z0-9_\-\.]{20,}', re.IGNORECASE), r'\1[TOKEN_REDACTED]'),
        # Basic auth
        (re.compile(r'(Basic\s+)[A-Za-z0-9+/=]{10,}', re.IGNORECASE), r'\1[AUTH_REDACTED]'),
        # Connection strings
        (re.compile(
            r'((?:mongodb|mysql|postgres|redis|amqp)://[^:]+:)[^@]+(@)',
            re.IGNORECASE
        ), r'\1[REDACTED]\2'),
        # Session cookies are frequently embedded in generated Python dicts or raw headers.
        (re.compile(
            r'(["\']?(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|'
            r'connect\.sid|sessionid|session_id|laravel_session|ci_session)["\']?\s*[:=]\s*["\']?)([^"\'\s;,}]+)',
            re.IGNORECASE
        ), r'\1[SESSION_REDACTED]'),
        (re.compile(
            r'((?:Set-Cookie|Cookie)\s*:\s*[^;\r\n=]+\s*=\s*)[^;\r\n]+',
            re.IGNORECASE
        ), r'\1[SESSION_REDACTED]'),
    ]

    def __init__(self, passphrase: str = ""):
        self._key = _derive_key(passphrase)
        self._credentials: list[StoredCredential] = []
        self._lock = threading.Lock()
        self._fernet = None

    def _get_fernet(self):
        """Lazy-init Fernet cipher."""
        if self._fernet is None:
            try:
                from cryptography.fernet import Fernet
                self._fernet = Fernet(self._key)
            except ImportError:
                logger.warning("[SecretMgr] cryptography not installed — using base64 fallback")
                self._fernet = _FallbackCipher(self._key)
        return self._fernet

    def encrypt(self, plaintext: str) -> str:
        """Encrypt a string value."""
        cipher = self._get_fernet()
        return cipher.encrypt(plaintext.encode()).decode()

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt a string value."""
        cipher = self._get_fernet()
        return cipher.decrypt(ciphertext.encode()).decode()

    def store_credential(self, source: str, cred_type: str, identifier: str,
                         value: str, target: str = ""):
        """Store a discovered credential securely."""
        stored = StoredCredential(
            source=source,
            credential_type=cred_type,
            identifier=self.mask_text(identifier),
            value_hash=hashlib.sha256(value.encode()).hexdigest(),
            encrypted_value=self.encrypt(value),
            target=target,
        )
        with self._lock:
            # Deduplicate by hash
            if not any(c.value_hash == stored.value_hash for c in self._credentials):
                self._credentials.append(stored)
                logger.info(f"[SecretMgr] Stored credential: type={cred_type} source={source}")

    def get_credentials(self, decrypt: bool = False) -> list[dict]:
        """Get stored credentials. Values are decrypted only if decrypt=True."""
        with self._lock:
            results = []
            for cred in self._credentials:
                entry = {
                    "source": cred.source,
                    "type": cred.credential_type,
                    "identifier": cred.identifier,
                    "target": cred.target,
                    "timestamp": cred.timestamp,
                }
                if decrypt:
                    try:
                        entry["value"] = self.decrypt(cred.encrypted_value)
                    except Exception:
                        entry["value"] = "[DECRYPTION_FAILED]"
                else:
                    entry["value_hash"] = cred.value_hash[:16] + "..."
                results.append(entry)
            return results

    def mask_text(self, text: str) -> str:
        """Apply all masking patterns to redact sensitive data from text."""
        if not isinstance(text, str):
            return str(text)
        for pattern, replacement in self.MASK_PATTERNS:
            text = pattern.sub(replacement, text)
        return text

    @staticmethod
    def _sensitive_key(key: str) -> bool:
        normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
        if normalized in {"tokencount", "total_tokens", "totaltokens", "passwordpolicy"}:
            return False
        if normalized in {"pass", "loginpass", "userpass"}:
            return True
        return bool(re.search(
            r"password|passwd|pwd|secret|api_key|apikey|authorization|"
            r"access_key|accesskey|cookie|sessionid|phpsessid|jwt|bearer",
            normalized,
            re.I,
        ))

    def mask_dict(self, data: dict) -> dict:
        """Recursively mask sensitive values, including bare values keyed as credentials."""
        masked = {}
        for key, value in data.items():
            if self._sensitive_key(str(key)):
                masked[key] = "[REDACTED]"
            elif isinstance(value, str):
                masked[key] = self.mask_text(value)
            elif isinstance(value, dict):
                masked[key] = self.mask_dict(value)
            elif isinstance(value, list):
                masked[key] = [
                    self.mask_text(v) if isinstance(v, str) else
                    self.mask_dict(v) if isinstance(v, dict) else v
                    for v in value
                ]
            else:
                masked[key] = value
        return masked

    def export_encrypted(self, filepath: str):
        """Export all credentials to an encrypted JSON file."""
        with self._lock:
            data = []
            for cred in self._credentials:
                data.append({
                    "source": cred.source,
                    "type": cred.credential_type,
                    "identifier": cred.identifier,
                    "encrypted_value": cred.encrypted_value,
                    "target": cred.target,
                    "timestamp": cred.timestamp,
                })
        encrypted_json = self.encrypt(json.dumps(data, ensure_ascii=False))
        Path(filepath).write_text(encrypted_json, encoding="utf-8")
        logger.info(f"[SecretMgr] Exported {len(data)} credentials to {filepath}")

    @property
    def credential_count(self) -> int:
        with self._lock:
            return len(self._credentials)


class _FallbackCipher:
    """XOR-based fallback when cryptography package is not installed.
    
    WARNING: This is NOT cryptographically secure. Install 'cryptography'
    package for proper Fernet encryption: pip install cryptography
    """

    def __init__(self, key: bytes):
        self._key = key
        logger.warning(
            "[SecretMgr] Using insecure fallback cipher! "
            "Install 'cryptography' package: pip install cryptography"
        )

    def encrypt(self, data: bytes) -> bytes:
        key = self._key
        encrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
        return base64.urlsafe_b64encode(encrypted)

    def decrypt(self, data: bytes) -> bytes:
        decoded = base64.urlsafe_b64decode(data)
        key = self._key
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(decoded))
