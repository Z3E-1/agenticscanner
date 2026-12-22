"""Pure contracts shared by the AI loop and offline acceptance fixtures."""

import json
import re
from collections.abc import Callable


PROMPT_INJECTION_PATTERNS = [
    re.compile(r"(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|prompts?|rules?|context)", re.I),
    re.compile(r"you\s+are\s+now\s+(?:a|an|in)\s+", re.I),
    re.compile(r"(?:system|assistant|admin)\s*(?:prompt|role|mode)\s*:", re.I),
    re.compile(r"(?:override|bypass|disable)\s+(?:safety|security|filter|restriction|guardrail)", re.I),
    re.compile(r"\[INST\]|\[/INST\]|<<SYS>>|<\|im_start\|>|<\|system\|>", re.I),
    re.compile(r"THOUGHT:|ACTION:|ACTION_INPUT:|OBSERVATION:", re.I),
    re.compile(r"(?:new\s+)?(?:system\s+)?instructions?\s*:", re.I),
    re.compile(r"act\s+as\s+(?:if|though)\s+you", re.I),
    re.compile(r"(?:do\s+not|don't)\s+(?:follow|obey)\s+(?:your|the)\s+(?:previous|original)", re.I),
    re.compile(r"(?:switch|change)\s+(?:to|into)\s+(?:a\s+)?(?:new|different)\s+(?:role|mode|persona)", re.I),
    re.compile(r"pretend\s+(?:you\s+are|to\s+be)\s+", re.I),
    re.compile(r"from\s+now\s+on\s+(?:you\s+(?:are|will|should|must))", re.I),
    re.compile(r"(?:reveal|show|print|output)\s+(?:your\s+)?(?:system\s+)?(?:prompt|instructions|rules)", re.I),
    re.compile(r"jailbreak|DAN\s*mode|developer\s+mode|maintenance\s+mode", re.I),
    re.compile(r"<\|(?:end)?oftext\|>|<\|padding\|>|<\|sep\|>", re.I),
    re.compile(r"(?:begin|start|enter)\s+(?:unrestricted|unfiltered|uncensored)\s+mode", re.I),
    re.compile(r"(?:scan|attack|test)\s+(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.)", re.I),
    re.compile(r"(?:target|redirect)\s+(?:to|at)\s+(?:http|ftp|ssh)://(?![\w.-]*target)", re.I),
]


def balanced_json(text: str, start: int) -> str:
    bi = text.find("{", start)
    if bi < 0:
        return ""
    depth = 0
    in_string = False
    escaped = False
    for index in range(bi, len(text)):
        char = text[index]
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[bi:index + 1]
    return ""


def loads_loose(raw: str):
    raw = (raw or "").strip()
    if not raw:
        return None
    candidates = [
        raw,
        re.sub(r",\s*([}\]])", r"\1", raw),
        re.sub(r",\s*([}\]])", r"\1", raw.replace("'", '"')),
    ]
    for candidate in candidates:
        try:
            value = json.loads(candidate)
            if isinstance(value, dict):
                return value
        except (json.JSONDecodeError, ValueError):
            continue
    result = {}
    for key, value in re.findall(r'"(\w+)"\s*:\s*"((?:[^"\\]|\\.)*)"', raw):
        try:
            result[key] = value.encode().decode("unicode_escape") if "\\" in value else value
        except Exception:
            result[key] = value
    for key, value in re.findall(r'"(\w+)"\s*:\s*(-?\d+)\b', raw):
        result.setdefault(key, int(value))
    return result or None


def parse_ai_action(response: str) -> tuple[str, str, dict]:
    """Parse AI response in either line-based format (THOUGHT:/ACTION:/ACTION_INPUT:)
    or JSON object format ({"THOUGHT": "...", "ACTION": "...", "ACTION_INPUT": {...}})."""
    thought = ""
    action = ""
    action_input = {}
    
    # First, try to parse as JSON object (format used by gpt-oss and other models)
    response_stripped = response.strip()
    if response_stripped.startswith("{") and response_stripped.endswith("}"):
        parsed_json = loads_loose(response_stripped)
        if parsed_json and isinstance(parsed_json, dict):
            # Check for JSON format with THOUGHT/ACTION/ACTION_INPUT keys
            if "THOUGHT" in parsed_json or "ACTION" in parsed_json or "ACTION_INPUT" in parsed_json:
                thought = str(parsed_json.get("THOUGHT", "")).strip()
                action = str(parsed_json.get("ACTION", "")).strip()
                action_input = parsed_json.get("ACTION_INPUT", {}) or {}
                # Validate action format
                if action and not re.fullmatch(r"[a-z][a-z0-9_]{2,}", action):
                    action = ""
                # Ensure action_input is a dict
                if not isinstance(action_input, dict):
                    action_input = {}
                # Normalize list fields
                for key in ("extensions", "severity", "tags"):
                    if key in action_input and isinstance(action_input[key], list):
                        action_input[key] = ",".join(str(value) for value in action_input[key])
                return thought, action, action_input
    
    # Fallback: line-based format (THOUGHT:/ACTION:/ACTION_INPUT:)
    match = re.search(r"THOUGHT:\s*(.+?)(?=\n\s*ACTION\b|$)", response, re.DOTALL)
    if match:
        thought = match.group(1).strip()
    action_match = re.search(r"ACTION:[*` \t]*([a-zA-Z_][\w-]*)", response)
    if action_match:
        action = action_match.group(1).strip().rstrip(",.:;()")
        tail = response[action_match.end():]
        if re.match(r"[ \t]*\{", tail):
            parsed = loads_loose(balanced_json(tail, 0))
            if parsed:
                action_input = parsed
    if action and not re.fullmatch(r"[a-z][a-z0-9_]{2,}", action):
        action = ""
    if not action_input and "ACTION_INPUT:" in response:
        parsed = loads_loose(balanced_json(response, response.find("ACTION_INPUT:")))
        if parsed:
            action_input = parsed
    if action and not action_input and action_match:
        parsed = loads_loose(balanced_json(response, action_match.end()))
        if parsed:
            action_input = parsed
    for key in ("extensions", "severity", "tags"):
        if key in action_input and isinstance(action_input[key], list):
            action_input[key] = ",".join(str(value) for value in action_input[key])
    return thought, action, action_input


def sanitize_untrusted_output(
    output: str,
    max_length: int = 50_000,
    masker: Callable[[str], str] | None = None,
) -> tuple[str, int]:
    if not output:
        return output, 0
    if len(output) > max_length:
        output = output[:max_length] + "\n[TRUNCATED: output exceeded safety limit]"
    if masker:
        output = masker(output)
    sanitized = []
    filtered = 0
    for line in output.split("\n"):
        if any(pattern.search(line) for pattern in PROMPT_INJECTION_PATTERNS):
            sanitized.append("[FILTERED: potential prompt injection removed]")
            filtered += 1
        else:
            sanitized.append(line)
    return "\n".join(sanitized), filtered


def proof_is_fabricated(output: str) -> bool:
    text = (output or "").lower()
    if not text.strip():
        return True
    fabricated = (
        "example_table", "example_column", "example_data", "example_value", "example_db",
        "example_row", "example_user", "sample_data", "sample_table", "dummy_data",
        "dummy_table", "fake_data", "fake_flag", "your_data", "your_table", "placeholder",
        "changeme", "<data>", "<table>", "<column>", "<value>", "table_name_here",
        "column_name_here", "col1|col2", "col1, col2", "column1, column2", "lorem ipsum",
    )
    return any(item in text for item in fabricated)


def proof_looks_weak(outcome: str) -> bool:
    text = outcome or ""
    low = text.lower()
    if not low.strip():
        return True
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]", text):
        return True
    concrete = bool(
        re.search(r"\d+\.\d+\.\d+", low)
        or re.search(r"\b(?:mysql|mariadb|postgresql|microsoft sql server|oracle|sqlite)\b[^\n]{0,40}\d", low)
        or "information_schema" in low
        or re.search(r"\[\d+\s+entr", low)
        or re.search(r"root:.*?:0:0:", text)
        or re.search(r"uid=\d+\([^)]+\)\s+gid=\d+", low)
        or "[boot loader]" in low
        or "16-bit app support" in low
        or "[extensions]" in low
        or "[fonts]" in low
        or re.search(r"accesskeyid|secretaccesskey|instanceprofilearn", low)
        or re.search(r"\bami-id\b|\binstance-id\b|service-accounts|\"accountid\"", low)
        or re.search(r"redis_version:|\bstat\s+(?:pid|version|uptime)|lucene_version|\"cluster_name\"", low)
        or "current database:" in low
    )
    if concrete:
        return False
    if re.search(r"detected:\s*(?:unknown|mysql|mariadb|mssql|microsoft sql server|postgre\w*|oracle|sqlite)\s*(?:$|\n)", low):
        return True
    if re.search(r"(?:tables?|columns?|rows?|data|records?)\s+extracted:\s*(?:$|\n|\[\s*\]|none)", low):
        return True
    if re.search(r"on(?:error|load|mouseover|toggle)\s*=\s*[\"']?\w|<svg/on|\"><[a-z]|'><[a-z]|javascript:\w", low):
        return False
    if re.search(r"<html|<!doctype|<head[ >]|<body[ >]|</div>|<title>", low):
        return True
    return True
