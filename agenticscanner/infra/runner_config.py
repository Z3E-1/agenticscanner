"""Resolve general SSH runner settings, retaining explicit legacy aliases."""
import os

from agenticscanner.infra.runner_profiles import get_runner_profile


def ssh_settings_from_environment(environ=None):
    """Read configuration only; never connect or return it as diagnostic output.

    SCANNER_SSH_* takes precedence even when empty. KALI_SSH_* remains a
    fallback for existing installations. Non-Kali profiles have no default
    credentials and must be explicitly enabled.
    """
    env = os.environ if environ is None else environ
    profile = env.get("SCANNER_RUNNER_PROFILE", "kali")
    get_runner_profile(profile)

    def value(name, default):
        return env.get("SCANNER_SSH_" + name, env.get("KALI_SSH_" + name, default))

    enabled = value("ENABLED", "true" if profile == "kali" else "false").lower()
    if enabled not in {"true", "1", "yes", "false", "0", "no"}:
        raise ValueError("SCANNER_SSH_ENABLED must be true or false")
    try:
        port = int(value("PORT", "22"))
        timeout = int(value("TIMEOUT", "10"))
    except (TypeError, ValueError) as exc:
        raise ValueError("SSH port and timeout must be integers") from exc
    if not 1 <= port <= 65535 or not 1 <= timeout <= 300:
        raise ValueError("SSH port must be 1..65535 and timeout 1..300 seconds")
    return {
        "runner_profile": profile, "enabled": enabled in {"true", "1", "yes"},
        "host": value("HOST", ""), "port": port,
        "username": value("USER", "kali" if profile == "kali" else ""),
        "password": value("PASSWORD", "kali" if profile == "kali" else ""),
        "key_file": value("KEY_FILE", ""), "timeout": timeout,
    }
