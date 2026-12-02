"""Offline SSH runner inventory plans; this module never executes commands.

Observations describe supplied command output, not trusted remote attestation.
Installed binaries and parsed versions do not establish scanner compatibility.
"""

from dataclasses import dataclass
import re
import shlex
from typing import Mapping


@dataclass(frozen=True)
class RunnerProfile:
    name: str
    distro_ids: tuple[str, ...]
    transport: str = "ssh"

    def to_dict(self):
        return {"name": self.name, "distro_ids": list(self.distro_ids),
                "transport": self.transport, "vmware_api_supported": False}


@dataclass(frozen=True)
class PreflightCheck:
    id: str
    command: str

    def to_dict(self):
        return {"id": self.id, "command": self.command, "read_only": True}


_PROFILES = (
    RunnerProfile("kali", ("kali",)),
    RunnerProfile("blackarch", ("blackarch",)),
    RunnerProfile("generic-ssh", ()),
)
_VERSION_COMMANDS = (
    ("curl", "curl --version"), ("nmap", "nmap --version"),
    ("sqlmap", "sqlmap --version"), ("nuclei", "nuclei -version"),
    ("whatweb", "whatweb --version"), ("nikto", "nikto -Version"),
)
SUPPORTED_PROFILES = tuple(profile.name for profile in _PROFILES)
SUPPORTED_TOOLS = tuple(tool for tool, _command in _VERSION_COMMANDS)
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
_VERSION = r"[0-9]{1,4}(?:\.[0-9A-Za-z]{1,16}){1,4}(?:[-+#][A-Za-z0-9._-]{1,32})?"


def get_runner_profile(name: str) -> RunnerProfile:
    for profile in _PROFILES:
        if name == profile.name:
            return profile
    raise ValueError("Unknown runner profile")


def _selected_tools(tools):
    if tools is None:
        return SUPPORTED_TOOLS
    if isinstance(tools, (str, bytes)):
        raise ValueError("tools must be a sequence of known tool names")
    selected = tuple(tools)
    if any(not isinstance(tool, str) or tool not in SUPPORTED_TOOLS for tool in selected):
        raise ValueError("Unknown preflight tool")
    if len(set(selected)) != len(selected):
        raise ValueError("Duplicate preflight tool")
    return selected


def build_preflight_plan(profile="kali", tools=None) -> tuple[PreflightCheck, ...]:
    """Return only fixed metadata commands, without connecting to a runner."""
    get_runner_profile(profile)
    selected = _selected_tools(tools)
    checks = [PreflightCheck("os_release", "cat /etc/os-release"),
              PreflightCheck("architecture", "uname -m")]
    commands = dict(_VERSION_COMMANDS)
    for tool in selected:
        checks.extend((PreflightCheck(f"tool:{tool}:path", f"command -v {tool}"),
                       PreflightCheck(f"tool:{tool}:version", commands[tool])))
    return tuple(checks)


def _observations(observations, plan):
    if not isinstance(observations, Mapping):
        raise ValueError("observations must be an object keyed by check ID")
    allowed = {check.id for check in plan}
    result = {}
    for key, value in observations.items():
        if key not in allowed:
            raise ValueError("Unknown observation check ID")
        if not isinstance(value, Mapping) or set(value) != {"stdout", "exit_code"}:
            raise ValueError("Each observation requires stdout and exit_code only")
        output, code = value["stdout"], value["exit_code"]
        if not isinstance(output, str) or len(output) > 65536 or "\x00" in output:
            raise ValueError("Invalid or oversized observation output")
        if isinstance(code, bool) or not isinstance(code, int) or not -1 <= code <= 255:
            raise ValueError("Invalid observation exit_code")
        result[key] = (output, code)
    return result


def _os_release(output):
    """Parse selected os-release literals; never source/eval shell content."""
    values = {}
    invalid = False
    for line in output.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, raw = line.partition("=")
        if sep and key in {"ID", "ID_LIKE", "VERSION_ID"}:
            if key in values:
                invalid = True
                continue
            try:
                parts = shlex.split(raw, comments=False, posix=True)
            except ValueError:
                invalid = True
                continue
            if len(parts) != 1 or not parts[0] or len(parts[0]) > 128:
                invalid = True
                continue
            value = parts[0]
            if key == "ID" and not _ID.fullmatch(value):
                invalid = True
                continue
            if key == "ID_LIKE" and any(not _ID.fullmatch(item) for item in value.split()):
                invalid = True
                continue
            if key == "VERSION_ID" and not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", value):
                invalid = True
                continue
            values[key] = value
    return values, invalid


def _version(tool, output):
    # Require a tool-specific marker, except sqlmap's documented bare version.
    patterns = {
        "curl": rf"^curl\s+({_VERSION})(?:\s|$)",
        "nmap": rf"^Nmap version\s+({_VERSION})(?:\s|$)",
        "sqlmap": rf"^({_VERSION})$",
        "nuclei": rf"^(?:\[INF\]\s*)?(?:Current )?Nuclei (?:Engine )?Version:\s*v?({_VERSION})(?:\s|$)",
        "whatweb": rf"^WhatWeb version\s+({_VERSION})(?:\s|$)",
        "nikto": rf"^(?:Nikto v?|Nikto version\s+)({_VERSION})(?:\s|$)",
    }
    matches = []
    for line in output.splitlines():
        match = re.match(patterns[tool], line.strip(), flags=re.IGNORECASE)
        if match:
            matches.append(match.group(1))
    return matches[0] if len(set(matches)) == 1 else None


def build_preflight_report(profile, observations, tools=None) -> dict:
    """Summarize saved observations without claiming runtime/lab acceptance."""
    runner = get_runner_profile(profile)
    selected = _selected_tools(tools)
    observed = _observations(observations, build_preflight_plan(profile, selected))
    os_output, os_code = observed.get("os_release", ("", -1))
    distro, invalid = _os_release(os_output) if os_code == 0 else ({}, False)
    distro_id = distro.get("ID")
    distro_status = "unknown"
    if distro_id and not invalid:
        distro_status = ("generic" if not runner.distro_ids else
                         "match" if distro_id in runner.distro_ids else "mismatch")
    arch_output, arch_code = observed.get("architecture", ("", -1))
    architecture = arch_output.strip()
    if arch_code != 0 or not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", architecture):
        architecture = None
    tool_reports = []
    for tool in selected:
        path_output, path_code = observed.get(f"tool:{tool}:path", ("", -1))
        path = path_output.strip()
        valid_path = bool(re.fullmatch(r"/(?:[A-Za-z0-9._+-]+/)*[A-Za-z0-9._+-]+", path))
        status = "available" if path_code == 0 and valid_path else "missing" if path_code == 1 and not path else "unknown"
        version_output, version_code = observed.get(f"tool:{tool}:version", ("", -1))
        version = _version(tool, version_output) if status == "available" and version_code == 0 else None
        tool_reports.append({"tool": tool, "availability": status,
                             "path": path if status == "available" else None,
                             "version": version,
                             "version_status": "observed" if version else "unknown",
                             "compatibility": "not_validated"})
    return {
        "schema_version": 1, "profile": runner.to_dict(),
        "evidence_source": "supplied_observations", "lab_verified": False,
        "compatibility_validated": False,
        "distribution": {"id": distro_id, "id_like": distro.get("ID_LIKE", "").split(),
                         "version_id": distro.get("VERSION_ID"), "status": distro_status},
        "architecture": architecture, "tools": tool_reports,
        "missing_tools": [item["tool"] for item in tool_reports if item["availability"] == "missing"],
        "unknown_tools": [item["tool"] for item in tool_reports if item["availability"] == "unknown"],
        "unobserved_checks": [check.id for check in build_preflight_plan(profile, selected)
                              if check.id not in observed],
    }
