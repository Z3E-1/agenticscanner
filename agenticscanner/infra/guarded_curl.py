"""Validate a deliberately small curl argv profile before guarded command I/O.

Unknown flags, files, redirects, multiple URLs and other executables fail closed.
This profile is for reviewed API/auth wrappers, not a general shell sandbox.
"""

from __future__ import annotations

import math
import re


class PolicyBlockedError(RuntimeError):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"BLOCKED by execution policy: {reason}")


def prepare_curl(cmd: list[str], guard, *, timeout: float, cwd=None, sudo=False) -> list[str]:
    """Reserve one validated HTTP attempt and return deterministic curl arguments."""
    if not isinstance(cmd, list) or not cmd or any(not isinstance(value, str) or "\0" in value for value in cmd):
        raise PolicyBlockedError("invalid_command")
    if cmd[0] != "curl" or cwd is not None or sudo:
        raise PolicyBlockedError("unsupported_command_profile")
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool) or not math.isfinite(timeout) or timeout <= 0:
        raise PolicyBlockedError("invalid_timeout")
    no_value = {"-s", "--silent", "-S", "--show-error", "-sS", "-i", "--include", "-I", "--head"}
    values = {"-H", "--header", "-d", "--data", "--data-raw", "-X", "--request", "-o", "--output", "-w", "--write-out", "-D", "--dump-header", "-c", "--cookie-jar", "-b", "--cookie", "--url", "-A", "--user-agent"}
    urls = []
    method = None
    has_data = False
    head = False
    index = 1
    while index < len(cmd):
        item = cmd[index]
        if item in no_value:
            head = head or item in {"-I", "--head"}
        elif item in values:
            index += 1
            if index >= len(cmd):
                raise PolicyBlockedError("missing_curl_option_value")
            value = cmd[index]
            if item in {"-X", "--request"}:
                if method is not None or not re.fullmatch(r"[A-Za-z-]{1,32}", value):
                    raise PolicyBlockedError("ambiguous_http_method")
                method = value.upper()
            elif item in {"-d", "--data", "--data-raw"}:
                if value.startswith("@"):
                    raise PolicyBlockedError("curl_file_input_disabled")
                has_data = True
            elif item in {"-H", "--header"}:
                if value.startswith("@") or "\r" in value or "\n" in value:
                    raise PolicyBlockedError("curl_file_or_multiline_header_disabled")
            elif item in {"-A", "--user-agent"} and ("\r" in value or "\n" in value):
                raise PolicyBlockedError("curl_multiline_user_agent_disabled")
            elif item in {"-o", "--output"} and value not in {"-", "/dev/null"}:
                raise PolicyBlockedError("curl_file_output_disabled")
            elif item in {"-D", "--dump-header", "-c", "--cookie-jar"} and value != "-":
                raise PolicyBlockedError("curl_file_output_disabled")
            elif item in {"-b", "--cookie"} and ("=" not in value or value.startswith("@")):
                raise PolicyBlockedError("curl_file_input_disabled")
            elif item in {"-w", "--write-out"} and (value.startswith("@") or "%output{" in value.lower()):
                raise PolicyBlockedError("curl_file_format_disabled")
            elif item == "--url":
                urls.append(value)
        elif item.startswith(("http://", "https://")):
            urls.append(item)
        else:
            raise PolicyBlockedError("curl_option_not_allowed")
        index += 1
    if len(urls) != 1:
        raise PolicyBlockedError("single_http_target_required")
    if head and (has_data or method is not None):
        raise PolicyBlockedError("ambiguous_http_method")
    if has_data and method in {"GET", "HEAD"}:
        raise PolicyBlockedError("ambiguous_http_method")
    effective_method = method or ("HEAD" if head else "POST" if has_data else "GET")
    error = guard.admit(urls[0], effective_method)
    if error:
        raise PolicyBlockedError(error)
    # -q must be the first curl option; do not inherit .curlrc, URL globbing,
    # environment proxies, redirect following, or retries that escape accounting.
    return ["curl", "-q", "--globoff", "--noproxy", "*", "--proto", "=http,https",
            "--max-redirs", "0", "--retry", "0", "--max-time", str(timeout), *cmd[1:]]
