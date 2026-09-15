"""
Structured Logging & Audit Trail System for AgenticScanner.

Features:
  - JSON-structured log output with per-scan log files
  - Credential masking filter (auto-redacts API keys, passwords, tokens)
  - Audit trail for tool calls, AI decisions, findings
  - Log rotation and level configuration
  - Thread-safe design
"""
import json
import logging
import logging.handlers
import os
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional


# ──────────────────────────────────────────────────────────
# Credential Masking Filter
# ──────────────────────────────────────────────────────────

# Patterns that should be redacted in log output
_SENSITIVE_PATTERNS = [
    # API keys / tokens
    (re.compile(r'((?:api[_-]?key|apikey|api[_-]?secret|token|bearer)\s*[=:]\s*)["\']?([A-Za-z0-9_\-\.]{8,})["\']?', re.I), r'\1[REDACTED]'),
    # Passwords
    (re.compile(r'((?:password|passwd|pass|pwd|secret)\s*[=:]\s*)["\']?(\S{4,})["\']?', re.I), r'\1[REDACTED]'),
    # JWT tokens
    (re.compile(r'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+'), '[JWT_REDACTED]'),
    # AWS keys
    (re.compile(r'AKIA[A-Z0-9]{16}'), '[AWS_KEY_REDACTED]'),
    # Generic long hex/base64 secrets
    (re.compile(r'((?:SECRET|PRIVATE|KEY)\s*[=:]\s*)["\']?([A-Za-z0-9+/=]{20,})["\']?', re.I), r'\1[REDACTED]'),
    # SSH password in commands
    (re.compile(r'(sshpass\s+-p\s+)\S+'), r'\1[REDACTED]'),
]


class CredentialMaskingFilter(logging.Filter):
    """Logging filter that automatically redacts sensitive data from log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = mask_sensitive(record.msg)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {k: mask_sensitive(str(v)) if isinstance(v, str) else v
                               for k, v in record.args.items()}
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    mask_sensitive(str(a)) if isinstance(a, str) else a
                    for a in record.args
                )
        return True


def mask_sensitive(text: str) -> str:
    """Mask sensitive data in a text string."""
    for pattern, replacement in _SENSITIVE_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


# ──────────────────────────────────────────────────────────
# JSON Formatter
# ──────────────────────────────────────────────────────────

class JSONFormatter(logging.Formatter):
    """Format log records as JSON lines for machine parsing."""

    def format(self, record: logging.LogRecord) -> str:
        log_entry = {
            "timestamp": datetime.fromtimestamp(record.created).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "module": record.module,
            "function": record.funcName,
            "line": record.lineno,
        }
        if record.exc_info and record.exc_info[1]:
            log_entry["exception"] = self.formatException(record.exc_info)
        # Include extra fields if present
        for key in ("scan_id", "target", "tool", "phase", "finding_id"):
            val = getattr(record, key, None)
            if val is not None:
                log_entry[key] = val
        return json.dumps(log_entry, ensure_ascii=False)


# ──────────────────────────────────────────────────────────
# Scan Logger
# ──────────────────────────────────────────────────────────

class ScanLogger:
    """Per-scan structured logger with JSON output.

    Creates a dedicated log file for each scan session.

    Usage:
        scan_log = ScanLogger(scan_id="scan_001", target="example.com")
        scan_log.info("Starting scan", tool="nmap")
        scan_log.finding("XSS found", severity="high", url="...")
        scan_log.close()
    """

    def __init__(
        self,
        scan_id: str,
        target: str = "",
        log_dir: str = "./logs",
        level: str = "INFO",
        max_bytes: int = 10 * 1024 * 1024,  # 10 MB
        backup_count: int = 5,
    ):
        self.scan_id = scan_id
        self.target = target
        self._log_dir = Path(log_dir)
        self._log_dir.mkdir(parents=True, exist_ok=True)

        # Create dedicated logger
        self._logger = logging.getLogger(f"agenticscanner.scan.{scan_id}")
        self._logger.setLevel(getattr(logging, level.upper(), logging.INFO))
        self._logger.propagate = False

        # JSON file handler with rotation
        log_file = self._log_dir / f"scan_{scan_id}.jsonl"
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        file_handler.setFormatter(JSONFormatter())
        file_handler.addFilter(CredentialMaskingFilter())
        self._logger.addHandler(file_handler)

        # Console handler (human-readable)
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s | %(message)s", datefmt="%H:%M:%S")
        )
        console_handler.addFilter(CredentialMaskingFilter())
        self._logger.addHandler(console_handler)

        self._logger.info("Scan session started", extra={"scan_id": scan_id, "target": target})

    def info(self, msg: str, **kwargs):
        self._logger.info(msg, extra={"scan_id": self.scan_id, **kwargs})

    def warning(self, msg: str, **kwargs):
        self._logger.warning(msg, extra={"scan_id": self.scan_id, **kwargs})

    def error(self, msg: str, **kwargs):
        self._logger.error(msg, extra={"scan_id": self.scan_id, **kwargs})

    def debug(self, msg: str, **kwargs):
        self._logger.debug(msg, extra={"scan_id": self.scan_id, **kwargs})

    def tool_call(self, tool_name: str, args: dict, result_summary: str = "", success: bool = True):
        """Log a tool invocation with arguments and result."""
        masked_args = {k: mask_sensitive(str(v)) for k, v in args.items()}
        self._logger.info(
            f"TOOL_CALL: {tool_name} -> {'OK' if success else 'FAIL'} | {result_summary[:200]}",
            extra={"scan_id": self.scan_id, "tool": tool_name, "phase": "execution"},
        )

    def ai_decision(self, provider: str, action: str, reasoning: str = ""):
        """Log an AI agent decision."""
        self._logger.info(
            f"AI_DECISION: [{provider}] {action} | {reasoning[:200]}",
            extra={"scan_id": self.scan_id, "phase": "ai"},
        )

    def finding(self, title: str, severity: str = "info", category: str = "", url: str = "",
                finding_id: str = ""):
        """Log a discovered finding."""
        self._logger.info(
            f"FINDING: [{severity.upper()}] {title} | {url}",
            extra={"scan_id": self.scan_id, "finding_id": finding_id, "phase": "finding"},
        )

    def close(self):
        """Close all handlers."""
        self._logger.info("Scan session ended", extra={"scan_id": self.scan_id})
        for handler in self._logger.handlers[:]:
            handler.close()
            self._logger.removeHandler(handler)


# ──────────────────────────────────────────────────────────
# Audit Trail
# ──────────────────────────────────────────────────────────

class AuditTrail:
    """Thread-safe audit trail that records all significant events during a scan.

    Events are stored in-memory and can be exported to JSON.
    """

    def __init__(self):
        self._events: list[dict] = []
        self._lock = threading.Lock()

    def record(self, event_type: str, data: dict):
        """Record an audit event."""
        entry = {
            "timestamp": datetime.now().isoformat(),
            "type": event_type,
            **{k: mask_sensitive(str(v)) if isinstance(v, str) else v for k, v in data.items()},
        }
        with self._lock:
            self._events.append(entry)

    def record_tool_call(self, tool: str, args: dict, success: bool, output_preview: str = ""):
        self.record("tool_call", {
            "tool": tool,
            "args": {k: str(v)[:100] for k, v in args.items()},
            "success": success,
            "output_preview": output_preview[:200],
        })

    def record_finding(self, finding_id: str, severity: str, title: str, category: str, url: str = ""):
        self.record("finding", {
            "finding_id": finding_id,
            "severity": severity,
            "title": title,
            "category": category,
            "url": url,
        })

    def record_ai_action(self, provider: str, action: str, tool_selected: str = ""):
        self.record("ai_decision", {
            "provider": provider,
            "action": action,
            "tool_selected": tool_selected,
        })

    def record_phase_change(self, from_phase: str, to_phase: str):
        self.record("phase_change", {"from": from_phase, "to": to_phase})

    def export_json(self, filepath: Optional[str] = None) -> str:
        """Export audit trail as JSON."""
        with self._lock:
            data = json.dumps(self._events, indent=2, ensure_ascii=False)
        if filepath:
            Path(filepath).write_text(data, encoding="utf-8")
        return data

    @property
    def events(self) -> list[dict]:
        with self._lock:
            return list(self._events)

    @property
    def summary(self) -> dict:
        """Return summary statistics of the audit trail."""
        with self._lock:
            type_counts: dict[str, int] = {}
            for e in self._events:
                t = e.get("type", "unknown")
                type_counts[t] = type_counts.get(t, 0) + 1
            return {
                "total_events": len(self._events),
                "event_types": type_counts,
            }


# ──────────────────────────────────────────────────────────
# Module-level setup
# ──────────────────────────────────────────────────────────

def setup_global_logging(level: str = "INFO"):
    """Configure the global agenticscanner logger with credential masking."""
    root_logger = logging.getLogger("agenticscanner")
    root_logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(name)s | %(levelname)s | %(message)s", datefmt="%H:%M:%S")
        )
        handler.addFilter(CredentialMaskingFilter())
        root_logger.addHandler(handler)
