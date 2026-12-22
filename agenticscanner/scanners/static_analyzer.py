"""Deterministic Static Analysis Engine (SAST + Secrets + Config/IaC).

Provides zero-external-dependency static scanning complementary to the
dynamic web_audit (DAST) engine. Suitable for local source trees, CI gates,
and pre-engagement white-box reviews.
"""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable


DEFAULT_IGNORED_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    "node_modules",
    "dist",
    "build",
    "rag_db",
    "sessions",
    "reports",
    "test_reports",
})

SCANNABLE_EXTENSIONS = frozenset({
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".php",
    ".asp",
    ".aspx",
    ".jsp",
    ".java",
    ".go",
    ".rb",
    ".sh",
    ".bash",
    ".ps1",
    ".yaml",
    ".yml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".sql",
    ".tf",
    ".hcl",
})


@dataclass
class StaticFinding:
    """Single deterministic static analysis finding."""

    rule_id: str
    category: str
    severity: str
    title: str
    file_path: str
    line: int
    evidence: str
    cwe: str = ""
    confidence: float = 0.8
    remediation: str = ""
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


def _redact_secret(value: str) -> str:
    """Keep only a short prefix/suffix so reports never leak full credentials."""
    text = value.strip()
    if len(text) <= 8:
        return "***"
    return f"{text[:4]}...{text[-2:]}"


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    extensions: frozenset[str] | None
    cwe: str
    confidence: float
    remediation: str
    is_secret: bool = False


_CODE_RULES: tuple[_Rule, ...] = (
    # --- Hardcoded secrets ---
    _Rule(
        rule_id="SECRET-AWS-ACCESS-KEY",
        category="secrets",
        severity="critical",
        title="Hardcoded AWS Access Key ID",
        pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        extensions=None,
        cwe="CWE-798",
        confidence=0.95,
        remediation="Revoke the key in IAM and load credentials from environment variables or a secret manager.",
        is_secret=True,
    ),
    _Rule(
        rule_id="SECRET-GITHUB-TOKEN",
        category="secrets",
        severity="critical",
        title="Hardcoded GitHub Personal Access Token",
        pattern=re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
        extensions=None,
        cwe="CWE-798",
        confidence=0.95,
        remediation="Revoke the token in GitHub settings and inject it via CI/runtime secrets.",
        is_secret=True,
    ),
    _Rule(
        rule_id="SECRET-SLACK-TOKEN",
        category="secrets",
        severity="high",
        title="Hardcoded Slack Token",
        pattern=re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        extensions=None,
        cwe="CWE-798",
        confidence=0.92,
        remediation="Rotate the Slack token and move it to a secure secret store.",
        is_secret=True,
    ),
    _Rule(
        rule_id="SECRET-PRIVATE-KEY",
        category="secrets",
        severity="critical",
        title="Hardcoded Private Key Material",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        extensions=None,
        cwe="CWE-321",
        confidence=0.98,
        remediation="Remove the private key from source control, rotate it immediately, and load it from a vault.",
        is_secret=True,
    ),
    _Rule(
        rule_id="SECRET-GENERIC-ASSIGN",
        category="secrets",
        severity="high",
        title="Possible Hardcoded Secret or Password",
        pattern=re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|client_secret|jwt_secret|db_password|password)\b\s*[:=]\s*['"]([^'"\s]{8,})['"]"""
        ),
        extensions=None,
        cwe="CWE-798",
        confidence=0.72,
        remediation="Move secrets out of source files into environment variables or a dedicated secret manager.",
        is_secret=True,
    ),
    # --- Python SAST ---
    _Rule(
        rule_id="PY-EVAL-EXEC",
        category="code_injection",
        severity="high",
        title="Dangerous use of eval() or exec()",
        pattern=re.compile(r"\b(?:eval|exec)\s*\("),
        extensions=frozenset({".py"}),
        cwe="CWE-94",
        confidence=0.75,
        remediation="Avoid dynamic code execution; use ast.literal_eval() or an explicit dispatch table.",
    ),
    _Rule(
        rule_id="PY-PICKLE-LOAD",
        category="deserialization",
        severity="high",
        title="Unsafe pickle deserialization",
        pattern=re.compile(r"\bpickle\.(?:loads?|Unpickler)\s*\("),
        extensions=frozenset({".py"}),
        cwe="CWE-502",
        confidence=0.88,
        remediation="Use JSON or another safe serialization format for untrusted data.",
    ),
    _Rule(
        rule_id="PY-YAML-LOAD",
        category="deserialization",
        severity="high",
        title="Potentially unsafe yaml.load() without SafeLoader",
        pattern=re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        extensions=frozenset({".py"}),
        cwe="CWE-502",
        confidence=0.85,
        remediation="Replace yaml.load() with yaml.safe_load().",
    ),
    _Rule(
        rule_id="PY-SUBPROCESS-SHELL",
        category="cmdi",
        severity="high",
        title="Subprocess invoked with shell=True",
        pattern=re.compile(r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)\s*\([^)]*shell\s*=\s*True"),
        extensions=frozenset({".py"}),
        cwe="CWE-78",
        confidence=0.86,
        remediation="Pass an argument list with shell=False and avoid interpolating untrusted input.",
    ),
    _Rule(
        rule_id="PY-OS-SYSTEM",
        category="cmdi",
        severity="high",
        title="OS command execution via os.system/os.popen",
        pattern=re.compile(r"\bos\.(?:system|popen)\s*\("),
        extensions=frozenset({".py"}),
        cwe="CWE-78",
        confidence=0.82,
        remediation="Use subprocess.run() with shell=False and explicit argument lists.",
    ),
    _Rule(
        rule_id="PY-TLS-VERIFY-FALSE",
        category="tls",
        severity="medium",
        title="TLS certificate verification disabled (verify=False)",
        pattern=re.compile(r"\bverify\s*=\s*False\b"),
        extensions=frozenset({".py"}),
        cwe="CWE-295",
        confidence=0.8,
        remediation="Enable TLS certificate verification in production environments.",
    ),
    _Rule(
        rule_id="PY-SQL-FSTRING",
        category="sqli",
        severity="high",
        title="Possible SQL injection via formatted query string",
        pattern=re.compile(r"""(?i)(?:execute|executemany)\s*\(\s*f['"][^'"]*(?:SELECT|INSERT|UPDATE|DELETE)\b"""),
        extensions=frozenset({".py"}),
        cwe="CWE-89",
        confidence=0.84,
        remediation="Use parameterized queries / bound placeholders instead of string interpolation.",
    ),
    _Rule(
        rule_id="PY-WEAK-HASH",
        category="crypto",
        severity="low",
        title="Weak hash algorithm (MD5/SHA1)",
        pattern=re.compile(r"\bhashlib\.(?:md5|sha1)\s*\("),
        extensions=frozenset({".py"}),
        cwe="CWE-327",
        confidence=0.7,
        remediation="Use SHA-256/SHA-512 for integrity checks, or Argon2/bcrypt/scrypt for passwords.",
    ),
    # --- JavaScript / TypeScript SAST ---
    _Rule(
        rule_id="JS-INNERHTML",
        category="xss",
        severity="medium",
        title="Potential DOM XSS sink (innerHTML/outerHTML/document.write)",
        pattern=re.compile(r"\b(?:innerHTML|outerHTML)\s*=|\bdocument\.write(?:ln)?\s*\("),
        extensions=frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}),
        cwe="CWE-79",
        confidence=0.72,
        remediation="Use textContent or sanitize HTML with DOMPurify before inserting into the DOM.",
    ),
    _Rule(
        rule_id="JS-DANGEROUS-HTML",
        category="xss",
        severity="medium",
        title="React dangerouslySetInnerHTML usage",
        pattern=re.compile(r"\bdangerouslySetInnerHTML\b"),
        extensions=frozenset({".js", ".jsx", ".ts", ".tsx"}),
        cwe="CWE-79",
        confidence=0.78,
        remediation="Ensure HTML passed to dangerouslySetInnerHTML is strictly sanitized.",
    ),
    _Rule(
        rule_id="JS-EVAL",
        category="code_injection",
        severity="high",
        title="Dynamic code execution via eval() or new Function()",
        pattern=re.compile(r"\beval\s*\(|\bnew\s+Function\s*\("),
        extensions=frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}),
        cwe="CWE-94",
        confidence=0.78,
        remediation="Avoid eval() and Function constructors; parse structured data with JSON.parse().",
    ),
    # --- PHP SAST ---
    _Rule(
        rule_id="PHP-CMDI",
        category="cmdi",
        severity="high",
        title="Potential PHP command execution sink",
        pattern=re.compile(r"\b(?:shell_exec|passthru|system|exec|proc_open)\s*\("),
        extensions=frozenset({".php"}),
        cwe="CWE-78",
        confidence=0.76,
        remediation="Validate inputs against an allowlist and avoid passing user data to shell commands.",
    ),
    _Rule(
        rule_id="PHP-UNSERIALIZE",
        category="deserialization",
        severity="high",
        title="Unsafe PHP unserialize() usage",
        pattern=re.compile(r"\bunserialize\s*\("),
        extensions=frozenset({".php"}),
        cwe="CWE-502",
        confidence=0.84,
        remediation="Use json_decode() instead of unserialize(), or restrict allowed_classes.",
    ),
    _Rule(
        rule_id="PHP-INCLUDE-VAR",
        category="lfi",
        severity="high",
        title="Dynamic PHP include/require with variable",
        pattern=re.compile(r"\b(?:include|include_once|require|require_once)\s*\(?\s*\$"),
        extensions=frozenset({".php"}),
        cwe="CWE-98",
        confidence=0.74,
        remediation="Map user input through a strict allowlist before including any file.",
    ),
)

_PLACEHOLDER_SECRETS = frozenset({
    "changeme",
    "your_secret",
    "your-secret",
    "your_api_key",
    "placeholder",
    "example",
    "xxxxxxxx",
    "********",
    "test",
    "testpass",
    "password",
    "secret",
})


class StaticAnalyzer:
    """Deterministic static analysis engine for source code, secrets, and configs."""

    def __init__(
        self,
        *,
        ignored_dirs: Iterable[str] = DEFAULT_IGNORED_DIRS,
        max_file_bytes: int = 1_000_000,
    ):
        self.ignored_dirs = frozenset(ignored_dirs)
        self.max_file_bytes = max_file_bytes

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        path = Path(file_path)
        name_lower = path.name.lower()
        ext = path.suffix.lower()

        if name_lower == "dockerfile" or name_lower.startswith("dockerfile."):
            findings.extend(self._scan_dockerfile(text, file_path))
        elif name_lower == "requirements.txt" or name_lower.endswith("-requirements.txt"):
            findings.extend(self._scan_requirements(text, file_path))
        elif name_lower == "package.json":
            findings.extend(self._scan_package_json(text, file_path))
        elif name_lower == "package-lock.json":
            findings.extend(self._scan_package_lock(text, file_path))
        elif name_lower == "poetry.lock":
            findings.extend(self._scan_poetry_lock(text, file_path))
        elif name_lower == "go.mod":
            findings.extend(self._scan_go_mod(text, file_path))
        elif name_lower == "composer.json":
            findings.extend(self._scan_composer_json(text, file_path))
        elif ext in {".yaml", ".yml"}:
            findings.extend(self._scan_yaml_iac(text, file_path))
        elif ext == ".tf":
            findings.extend(self._scan_terraform(text, file_path))

        ast_findings: list[StaticFinding] = []
        ast_covered_rules: set[str] = set()
        if ext == ".py":
            ast_findings = self._scan_python_ast(text, file_path)
            # When Python parses cleanly, trust AST over regex for these sinks so
            # comments, docstrings, and string literals don't cause false positives.
            if ast_findings or self._parses_as_python(text):
                ast_covered_rules = {
                    "PY-EVAL-EXEC",
                    "PY-PICKLE-LOAD",
                    "PY-YAML-LOAD",
                    "PY-SUBPROCESS-SHELL",
                    "PY-OS-SYSTEM",
                    "PY-TLS-VERIFY-FALSE",
                    "PY-WEAK-HASH",
                }
                findings.extend(ast_findings)

        # Strip C-style comments for JS/TS and PHP regex rules so commented-out sinks
        # do not trigger false positives (D2). Preserve line count for accurate reporting.
        regex_text = (
            self._strip_c_style_comments(text)
            if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".php"}
            else text
        )
        lines = regex_text.splitlines()
        orig_lines = text.splitlines()
        for rule in _CODE_RULES:
            if rule.extensions is not None and ext not in rule.extensions:
                continue
            if rule.rule_id in ast_covered_rules:
                continue
            scan_lines = orig_lines if rule.is_secret else lines
            for idx, line in enumerate(scan_lines, start=1):
                match = rule.pattern.search(line)
                if not match:
                    continue
                if rule.is_secret and rule.rule_id == "SECRET-GENERIC-ASSIGN":
                    captured = (match.group(1) or "").strip().lower()
                    if (
                        captured in _PLACEHOLDER_SECRETS
                        or captured.startswith(("${", "{{", "<", "os.getenv", "env("))
                    ):
                        continue
                    evidence = f"Matched secret assignment: {_redact_secret(match.group(1))}"
                elif rule.is_secret:
                    evidence = f"Matched secret pattern: {_redact_secret(match.group(0))}"
                else:
                    evidence = line.strip()[:160]
                findings.append(
                    StaticFinding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        title=rule.title,
                        file_path=file_path,
                        line=idx,
                        evidence=evidence,
                        cwe=rule.cwe,
                        confidence=rule.confidence,
                        remediation=rule.remediation,
                    )
                )
        return findings

    @staticmethod
    def _parses_as_python(text: str) -> bool:
        import ast
        try:
            ast.parse(text)
            return True
        except SyntaxError:
            return False

    def _scan_python_ast(self, text: str, file_path: str) -> list[StaticFinding]:
        """AST-based Python sink detection (ignores comments, docstrings, and strings)."""
        import ast

        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []

        findings: list[StaticFinding] = []
        lines = text.splitlines()

        def _snippet(lineno: int) -> str:
            if 1 <= lineno <= len(lines):
                return lines[lineno - 1].strip()[:160]
            return ""

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            lineno = getattr(node, "lineno", 1)
            func = node.func

            # eval(...) / exec(...)
            if isinstance(func, ast.Name) and func.id in {"eval", "exec"}:
                findings.append(StaticFinding(
                    rule_id="PY-EVAL-EXEC",
                    category="code_injection",
                    severity="high",
                    title=f"Dangerous call to {func.id}() (AST verified)",
                    file_path=file_path,
                    line=lineno,
                    evidence=_snippet(lineno),
                    cwe="CWE-94",
                    confidence=0.9,
                    remediation="Avoid dynamic code execution; use ast.literal_eval() or an explicit dispatch table.",
                ))
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                owner, attr = func.value.id, func.attr
                if owner == "pickle" and attr in {"load", "loads", "Unpickler"}:
                    findings.append(StaticFinding(
                        rule_id="PY-PICKLE-LOAD",
                        category="deserialization",
                        severity="high",
                        title=f"Unsafe pickle.{attr}() deserialization (AST verified)",
                        file_path=file_path,
                        line=lineno,
                        evidence=_snippet(lineno),
                        cwe="CWE-502",
                        confidence=0.92,
                        remediation="Use JSON or another safe serialization format for untrusted data.",
                    ))
                elif owner == "yaml" and attr == "load":
                    has_safe_loader = any(
                        kw.arg == "Loader" and isinstance(kw.value, (ast.Name, ast.Attribute))
                        and "Safe" in ast.dump(kw.value)
                        for kw in node.keywords
                    )
                    if not has_safe_loader:
                        findings.append(StaticFinding(
                            rule_id="PY-YAML-LOAD",
                            category="deserialization",
                            severity="high",
                            title="Unsafe yaml.load() without SafeLoader (AST verified)",
                            file_path=file_path,
                            line=lineno,
                            evidence=_snippet(lineno),
                            cwe="CWE-502",
                            confidence=0.9,
                            remediation="Replace yaml.load() with yaml.safe_load().",
                        ))
                elif owner == "subprocess" and attr in {"run", "Popen", "call", "check_output", "check_call"}:
                    shell_true = any(
                        kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                        for kw in node.keywords
                    )
                    if shell_true:
                        findings.append(StaticFinding(
                            rule_id="PY-SUBPROCESS-SHELL",
                            category="cmdi",
                            severity="high",
                            title=f"subprocess.{attr}() invoked with shell=True (AST verified)",
                            file_path=file_path,
                            line=lineno,
                            evidence=_snippet(lineno),
                            cwe="CWE-78",
                            confidence=0.92,
                            remediation="Pass an argument list with shell=False and avoid interpolating untrusted input.",
                        ))
                elif owner == "os" and attr in {"system", "popen"}:
                    findings.append(StaticFinding(
                        rule_id="PY-OS-SYSTEM",
                        category="cmdi",
                        severity="high",
                        title=f"OS command execution via os.{attr}() (AST verified)",
                        file_path=file_path,
                        line=lineno,
                        evidence=_snippet(lineno),
                        cwe="CWE-78",
                        confidence=0.9,
                        remediation="Use subprocess.run() with shell=False and explicit argument lists.",
                    ))
                elif owner == "hashlib" and attr in {"md5", "sha1"}:
                    findings.append(StaticFinding(
                        rule_id="PY-WEAK-HASH",
                        category="crypto",
                        severity="low",
                        title=f"Weak hash algorithm hashlib.{attr}() (AST verified)",
                        file_path=file_path,
                        line=lineno,
                        evidence=_snippet(lineno),
                        cwe="CWE-327",
                        confidence=0.85,
                        remediation="Use SHA-256/SHA-512 for integrity checks, or Argon2/bcrypt/scrypt for passwords.",
                    ))
            if any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            ):
                findings.append(StaticFinding(
                    rule_id="PY-TLS-VERIFY-FALSE",
                    category="tls",
                    severity="medium",
                    title="TLS certificate verification disabled (verify=False, AST verified)",
                    file_path=file_path,
                    line=lineno,
                    evidence=_snippet(lineno),
                    cwe="CWE-295",
                    confidence=0.9,
                    remediation="Enable TLS certificate verification in production environments.",
                ))
        return findings

    @staticmethod
    def _strip_c_style_comments(text: str) -> str:
        """Replace `//...` and `/*...*/` comments with spaces, preserving newlines."""
        def _blank(match: re.Match[str]) -> str:
            s = match.group(0)
            return "".join("\n" if ch == "\n" else " " for ch in s)

        out = re.sub(r"/\*.*?\*/", _blank, text, flags=re.DOTALL)
        out = re.sub(r"//[^\n]*", _blank, out)
        return out

    @staticmethod
    def _version_tuple(version: str) -> tuple[int, ...] | None:
        cleaned = re.sub(r"^[v^~>=<\s]+", "", str(version or "").strip())
        nums = re.findall(r"\d+", cleaned.split("-", 1)[0])
        if not nums:
            return None
        return tuple(int(n) for n in nums[:3])

    def _check_known_vuln(self, pkg: str, ver: str, file_path: str, line: int = 1) -> StaticFinding | None:
        """Minimal offline known-vulnerable version check for high-profile dependencies (D1)."""
        known = {
            "lodash": ((4, 17, 21), "high", "Prototype Pollution (CVE-2021-23337 / CVE-2020-8203)"),
            "axios": ((0, 21, 2), "high", "ReDoS / SSRF advisories in legacy axios"),
            "pyyaml": ((5, 4, 0), "critical", "Arbitrary Code Execution via yaml.load (CVE-2020-14343)"),
            "jinja2": ((3, 1, 3), "medium", "HTML attribute injection advisory in older Jinja2"),
            "flask": ((2, 2, 5), "medium", "Session cookie Vary header disclosure advisory"),
        }
        entry = known.get(pkg.strip().lower())
        if not entry:
            return None
        vt = self._version_tuple(ver)
        min_safe, sev, desc = entry
        if vt is not None and vt < min_safe:
            return StaticFinding(
                rule_id="SCA-KNOWN-VULN",
                category="dependency",
                severity=sev,
                title=f"Potentially vulnerable dependency {pkg}=={ver}",
                file_path=file_path,
                line=line,
                evidence=f"{pkg} {ver} < fixed {'.'.join(map(str, min_safe))}: {desc}",
                cwe="CWE-1104",
                confidence=0.88,
                remediation=f"Upgrade {pkg} to >= {'.'.join(map(str, min_safe))}.",
            )
        return None

    def _scan_package_lock(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for npm package-lock.json (v2/v3 `packages` and v1 `dependencies`)."""
        import json

        findings: list[StaticFinding] = []
        try:
            data = json.loads(text)
        except Exception:
            return findings
        if not isinstance(data, dict):
            return findings
        seen: set[tuple[str, str]] = set()
        for key, meta in (data.get("packages") or {}).items():
            if not isinstance(meta, dict) or not key.startswith("node_modules/"):
                continue
            pkg = key.split("node_modules/")[-1]
            ver = str(meta.get("version") or "")
            if (pkg, ver) in seen:
                continue
            seen.add((pkg, ver))
            f = self._check_known_vuln(pkg, ver, file_path)
            if f:
                findings.append(f)
        for pkg, meta in (data.get("dependencies") or {}).items():
            if not isinstance(meta, dict):
                continue
            ver = str(meta.get("version") or "")
            if (pkg, ver) in seen:
                continue
            seen.add((pkg, ver))
            f = self._check_known_vuln(pkg, ver, file_path)
            if f:
                findings.append(f)
        return findings

    def _scan_poetry_lock(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for Python poetry.lock."""
        findings: list[StaticFinding] = []
        cur_name = ""
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("[[package]]"):
                cur_name = ""
            elif stripped.startswith("name = "):
                cur_name = stripped.split("=", 1)[1].strip().strip('"\'')
            elif cur_name and stripped.startswith("version = "):
                ver = stripped.split("=", 1)[1].strip().strip('"\'')
                f = self._check_known_vuln(cur_name, ver, file_path, line=idx)
                if f:
                    findings.append(f)
                cur_name = ""
        return findings

    def _scan_go_mod(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for Go go.mod (flags unpinned/pseudo or insecure replace directives)."""
        findings: list[StaticFinding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = re.sub(r"(?:^|\s)//.*$", "", line).strip()
            if stripped.startswith("replace ") and ("http://" in stripped):
                findings.append(StaticFinding(
                    rule_id="SCA-GO-INSECURE-REPLACE",
                    category="dependency",
                    severity="medium",
                    title="Insecure HTTP replace directive in go.mod",
                    file_path=file_path,
                    line=idx,
                    evidence=stripped[:140],
                    cwe="CWE-1104",
                    confidence=0.82,
                    remediation="Use HTTPS module sources and verify checksums with go.sum.",
                ))
        return findings

    def _scan_composer_json(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for PHP composer.json (floating/wildcard requirements)."""
        import json

        findings: list[StaticFinding] = []
        try:
            data = json.loads(text)
        except Exception:
            return findings
        if not isinstance(data, dict):
            return findings
        for section in ("require", "require-dev"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                v = str(ver or "").strip().lower()
                if v in {"*", "dev-master", "dev-main"}:
                    findings.append(StaticFinding(
                        rule_id="SCA-PHP-FLOATING-DEP",
                        category="dependency",
                        severity="low",
                        title=f"Floating PHP dependency constraint for '{pkg}'",
                        file_path=file_path,
                        line=1,
                        evidence=f"{section}.{pkg}: {ver}",
                        cwe="CWE-1104",
                        confidence=0.8,
                        remediation="Pin dependencies to explicit semver constraints and commit composer.lock.",
                    ))
        return findings

    def _scan_yaml_iac(self, text: str, file_path: str) -> list[StaticFinding]:
        """IaC checks for Kubernetes and Docker Compose YAML manifests."""
        findings: list[StaticFinding] = []
        rules = (
            (re.compile(r"(?i)\bprivileged\s*:\s*true\b"), "IAC-PRIVILEGED-CONTAINER", "high",
             "Container configured in privileged mode", "CWE-250",
             "Remove privileged: true and grant only minimal Linux capabilities."),
            (re.compile(r"(?i)\bhostNetwork\s*:\s*true\b"), "IAC-HOST-NETWORK", "medium",
             "Pod configured with hostNetwork: true", "CWE-284",
             "Avoid hostNetwork unless strictly required by infrastructure components."),
            (re.compile(r"(?i)\brunAsNonRoot\s*:\s*false\b"), "IAC-RUN-AS-ROOT", "medium",
             "Container explicitly allows running as root (runAsNonRoot: false)", "CWE-250",
             "Set runAsNonRoot: true and specify a non-root runAsUser."),
        )
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            for pat, rid, sev, title, cwe, rem in rules:
                if pat.search(stripped):
                    findings.append(StaticFinding(
                        rule_id=rid,
                        category="misconfig",
                        severity=sev,
                        title=title,
                        file_path=file_path,
                        line=idx,
                        evidence=stripped[:160],
                        cwe=cwe,
                        confidence=0.88,
                        remediation=rem,
                    ))
        return findings

    def _scan_terraform(self, text: str, file_path: str) -> list[StaticFinding]:
        """IaC checks for Terraform (.tf) security configurations."""
        findings: list[StaticFinding] = []
        rules = (
            (re.compile(r"""['"]0\.0\.0\.0/0['"]"""), "TF-OPEN-CIDR", "medium",
             "Security rule exposes ingress/egress to 0.0.0.0/0", "CWE-284",
             "Restrict CIDR blocks to the minimum required IP ranges."),
            (re.compile(r"""(?i)\bacl\s*=\s*['"]public-read(?:-write)?['"]"""), "TF-PUBLIC-S3-ACL", "high",
             "Storage bucket configured with public ACL", "CWE-732",
             "Use private ACLs and block public access at the account/bucket level."),
            (re.compile(r"""(?i)\bencrypted\s*=\s*false\b"""), "TF-UNENCRYPTED-STORAGE", "medium",
             "Storage resource configured without encryption", "CWE-311",
             "Enable encryption at rest (encrypted = true)."),
        )
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for pat, rid, sev, title, cwe, rem in rules:
                if pat.search(stripped):
                    findings.append(StaticFinding(
                        rule_id=rid,
                        category="misconfig",
                        severity=sev,
                        title=title,
                        file_path=file_path,
                        line=idx,
                        evidence=stripped[:160],
                        cwe=cwe,
                        confidence=0.85,
                        remediation=rem,
                    ))
        return findings

    def _scan_dockerfile(self, text: str, file_path: str) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        has_user = False
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if re.match(r"(?i)^USER\s+(?!root\b|0\b)\S+", stripped):
                has_user = True
            if re.match(r"(?i)^FROM\s+[^\s:@]+:latest\b", stripped):
                findings.append(
                    StaticFinding(
                        rule_id="DOCKER-LATEST-TAG",
                        category="misconfig",
                        severity="low",
                        title="Dockerfile uses mutable :latest base image tag",
                        file_path=file_path,
                        line=idx,
                        evidence=stripped[:160],
                        cwe="CWE-1104",
                        confidence=0.9,
                        remediation="Pin the base image to an explicit version tag or SHA-256 digest.",
                    )
                )
        if not has_user and text.strip():
            findings.append(
                StaticFinding(
                    rule_id="DOCKER-ROOT-USER",
                    category="misconfig",
                    severity="medium",
                    title="Dockerfile does not specify a non-root USER",
                    file_path=file_path,
                    line=1,
                    evidence="Missing non-root USER instruction",
                    cwe="CWE-250",
                    confidence=0.85,
                    remediation="Add a non-root USER instruction for runtime execution.",
                )
            )
        return findings

    def _scan_requirements(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for Python requirements.txt (unpinned / floating versions)."""
        findings: list[StaticFinding] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.split("#", 1)[0].strip()
            if not stripped or stripped.startswith(("-", "git+", "http://", "https://")):
                continue
            if "==" not in stripped:
                findings.append(
                    StaticFinding(
                        rule_id="SCA-PY-UNPINNED",
                        category="dependency",
                        severity="low",
                        title="Unpinned Python dependency in requirements file",
                        file_path=file_path,
                        line=idx,
                        evidence=stripped[:120],
                        cwe="CWE-1104",
                        confidence=0.8,
                        remediation="Pin exact versions (package==x.y.z) and verify with hashes or a lockfile.",
                    )
                )
        return findings

    def _scan_package_json(self, text: str, file_path: str) -> list[StaticFinding]:
        """Offline SCA check for Node package.json (wildcard / latest dependency ranges)."""
        import json

        findings: list[StaticFinding] = []
        try:
            data = json.loads(text)
        except Exception:
            return findings
        if not isinstance(data, dict):
            return findings

        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                v = str(ver or "").strip().lower()
                if v in ("*", "latest", "") or v.startswith("http://"):
                    findings.append(
                        StaticFinding(
                            rule_id="SCA-JS-FLOATING-DEP",
                            category="dependency",
                            severity="medium" if v.startswith("http://") else "low",
                            title=f"Floating or insecure dependency range for '{pkg}'",
                            file_path=file_path,
                            line=1,
                            evidence=f"{section}.{pkg}: {ver}",
                            cwe="CWE-1104",
                            confidence=0.85,
                            remediation="Pin dependencies to explicit versions/semver ranges over HTTPS and maintain a lockfile.",
                        )
                    )
        return findings

    def scan_file(self, file_path: str | Path) -> list[StaticFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []
        return self.scan_text(text, str(path))

    def scan_path(self, target_path: str | Path, *, max_files: int = 2000) -> dict:
        root = Path(target_path)
        if not root.exists():
            return {
                "target": str(root),
                "files_scanned": 0,
                "findings": [],
                "summary": {"total": 0, "by_severity": {}, "by_category": {}},
                "error": "path_not_found",
            }

        files_scanned = 0
        all_findings: list[StaticFinding] = []
        truncated = False

        if root.is_file():
            all_findings.extend(self.scan_file(root))
            files_scanned = 1
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in sorted(dirnames) if d not in self.ignored_dirs]
                for fname in sorted(filenames):
                    if files_scanned >= max_files:
                        truncated = True
                        break
                    fpath = Path(dirpath) / fname
                    low = fname.lower()
                    if (
                        fpath.suffix.lower() not in SCANNABLE_EXTENSIONS
                        and low != "dockerfile"
                        and not low.startswith("dockerfile.")
                        and low not in {"requirements.txt", "package-lock.json", "poetry.lock", "go.mod", "composer.json"}
                        and not low.endswith("-requirements.txt")
                    ):
                        continue
                    files_scanned += 1
                    all_findings.extend(self.scan_file(fpath))
                if truncated:
                    break

        by_sev: dict[str, int] = {}
        by_cat: dict[str, int] = {}
        for f in all_findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return {
            "target": str(root),
            "files_scanned": files_scanned,
            "truncated": truncated,
            "findings": [f.to_dict() for f in all_findings],
            "summary": {
                "total": len(all_findings),
                "by_severity": by_sev,
                "by_category": by_cat,
            },
        }


def scan_static_path(target_path: str | Path, *, max_files: int = 2000) -> dict:
    """Convenience entry point for deterministic static analysis."""
    return StaticAnalyzer().scan_path(target_path, max_files=max_files)


def extract_static_seed_routes(static_result: dict) -> list[str]:
    """Derive candidate HTTP route hints from StaticAnalyzer findings for live DAST seeding (D3)."""
    routes: set[str] = set()
    for f in (static_result or {}).get("findings", []):
        fp = str(f.get("file_path") or "").replace("\\", "/")
        if not fp:
            continue
        stem = Path(fp).stem.lower()
        if stem and stem not in {"__init__", "main", "index", "app", "config", "settings", "utils"}:
            routes.add(f"/{stem}")
    return sorted(routes)[:50]


_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}


def exceeds_severity_threshold(result: dict, min_severity: str) -> bool:
    """Return True if any finding in *result* meets or exceeds *min_severity*."""
    threshold = _SEVERITY_RANK.get((min_severity or "").strip().lower())
    if threshold is None:
        return False
    return any(
        _SEVERITY_RANK.get(str(f.get("severity", "")).lower(), -1) >= threshold
        for f in result.get("findings", [])
    )


def export_static_sarif(result: dict, output_path: str | Path | None = None) -> dict:
    """Convert a `scan_static_path()` result into a SARIF 2.1.0 report dict.

    Optionally writes the JSON file to *output_path*.
    """
    import json

    rules_seen: dict[str, dict] = {}
    sarif_results: list[dict] = []

    for f in result.get("findings", []):
        rule_id = str(f.get("rule_id") or "STATIC-UNKNOWN")
        severity = str(f.get("severity") or "medium").lower()
        level = _SARIF_LEVEL.get(severity, "warning")
        cwe = str(f.get("cwe") or "")

        if rule_id not in rules_seen:
            rule_entry: dict = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": str(f.get("title") or rule_id)},
                "defaultConfiguration": {"level": level},
                "properties": {"category": str(f.get("category") or "static")},
            }
            if cwe:
                rule_entry["properties"]["tags"] = ["security", cwe]
            if f.get("remediation"):
                rule_entry["help"] = {"text": str(f["remediation"])}
            rules_seen[rule_id] = rule_entry

        sarif_results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": f"{f.get('title', rule_id)}: {f.get('evidence', '')}".strip(),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.get("file_path") or "").replace("\\", "/")},
                    "region": {"startLine": max(1, int(f.get("line") or 1))},
                }
            }],
            "properties": {
                "severity": severity,
                "confidence": float(f.get("confidence") or 0.0),
                "category": str(f.get("category") or "static"),
                "cwe": cwe,
            },
        })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "AgenticScanner StaticAnalyzer",
                    "informationUri": "https://github.com/agenticscanner",
                    "rules": list(rules_seen.values()),
                }
            },
            "results": sarif_results,
        }],
    }

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(sarif, indent=2, ensure_ascii=False), encoding="utf-8")

    return sarif
