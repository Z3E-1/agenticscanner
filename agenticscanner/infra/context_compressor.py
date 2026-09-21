"""
Context Compressor — Intelligent compression for tool outputs and scan context.
Reduces token usage by 50-70% while preserving actionable information.
"""
import re
import logging
from typing import Optional

logger = logging.getLogger(__name__)


class ContextCompressor:
    """Compress various tool outputs to minimize token usage."""

    # Maximum output size per tool type (chars)
    # Exploit-relevant tools (HTTP responses / injection tests) keep a MUCH larger window — the model
    # needs the raw request/response material (SQL error, reflected payload, dumped rows, file content)
    # to reason and write a real PoC. Recon-summary tools stay compact.
    MAX_OUTPUT = {
        "nmap_scan": 2000,
        "nikto_scan": 3000,
        "nuclei_scan": 3000,
        "gobuster_dir": 2000,
        "sqlmap_url": 3500,
        "sqlmap_dump": 6000,
        "fetch_page": 6000,
        "curl_get": 6000,
        "curl_post": 6000,
        "sqli_probe": 5000,
        "xss_test": 4000,
        "lfi_test": 4000,
        "ssti_test": 4000,
        "ssrf_test": 4000,
        "commix_test": 4000,
        "security_headers": 1200,
        "whatweb": 800,
        "wafw00f": 500,
        "default": 3500,
    }

    def compress(self, tool_name: str, output: str) -> str:
        """Compress tool output based on tool type."""
        if not output:
            return ""

        # Use tool-specific compressor if available
        method = getattr(self, f"_compress_{tool_name}", None)
        if method:
            result = method(output)
        else:
            result = self._compress_generic(output, tool_name)

        max_len = self.MAX_OUTPUT.get(tool_name, self.MAX_OUTPUT["default"])
        if len(result) > max_len:
            # Keep BOTH ends: the injected-response evidence (SQL error, reflected payload, dumped
            # rows, LFI file content) usually sits at the END of an HTTP body, so a head-only cut
            # discards exactly what proves the vuln. Preserve head + tail like the executor's _truncate.
            head = (max_len * 2) // 3
            tail = max_len - head
            result = (result[:head]
                      + f"\n...[elided {len(result) - max_len} chars]...\n"
                      + result[-tail:])

        return result

    def _compress_nmap_scan(self, output: str) -> str:
        """Extract only open ports, services, and OS info."""
        lines = []
        for line in output.split("\n"):
            lower = line.lower()
            if any(k in lower for k in ["open", "filtered", "service", "os detection",
                                         "running:", "aggressive os", "host is up", "http-title"]):
                lines.append(line.strip())
        return "\n".join(lines) if lines else "No notable findings in nmap output"

    def _compress_nikto_scan(self, output: str) -> str:
        """Extract findings, skip info/banner lines."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if not line or line.startswith("- Nikto") or line.startswith("+") and "host" in line.lower():
                continue
            if any(k in line.lower() for k in ["osvdb", "vuln", "found", "directory", "unusual",
                                                 "injection", "xss", "csrf", "outdated", "header",
                                                 "x-frame", "cookie", "ssl", "tls", "cve", "dangerous"]):
                lines.append(line)
        return "\n".join(lines[:30]) if lines else "Nikto: no notable findings"

    def _compress_nuclei_scan(self, output: str) -> str:
        """Extract severity-tagged findings."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if any(sev in line.lower() for sev in ["[critical]", "[high]", "[medium]", "[low]", "[info]"]):
                lines.append(line)
            elif "cve-" in line.lower() or "vuln" in line.lower():
                lines.append(line)
        return "\n".join(lines[:25]) if lines else "Nuclei: no findings"

    def _compress_gobuster_dir(self, output: str) -> str:
        """Extract found directories/files only."""
        lines = []
        for line in output.split("\n"):
            line = line.strip()
            if line and ("Status:" in line or "(Status:" in line) and "404" not in line:
                lines.append(line)
            elif line.startswith("/") and ("200" in line or "301" in line or "302" in line or "403" in line):
                lines.append(line)
        return "\n".join(lines[:40]) if lines else "Gobuster: no directories found"

    def _compress_sqlmap_url(self, output: str) -> str:
        """Extract injection results."""
        lines = []
        important = False
        for line in output.split("\n"):
            lower = line.lower().strip()
            if any(k in lower for k in ["injectable", "parameter", "payload", "type:", "title:",
                                         "technique", "database", "back-end", "web server",
                                         "confirmed", "banner", "sql injection"]):
                lines.append(line.strip())
                important = True
            elif important and line.strip().startswith("---"):
                important = False
        return "\n".join(lines[:20]) if lines else "SQLMap: no injection found"

    def _compress_sqlmap_dump(self, output: str) -> str:
        """Extract table data."""
        lines = []
        in_table = False
        for line in output.split("\n"):
            stripped = line.strip()
            if "table" in stripped.lower() or "database" in stripped.lower() or "entries" in stripped.lower():
                lines.append(stripped)
                in_table = True
            elif in_table and (stripped.startswith("|") or stripped.startswith("+")):
                lines.append(stripped)
            elif in_table and not stripped:
                in_table = False
        return "\n".join(lines[:30]) if lines else "SQLMap dump: no data extracted"

    def _compress_fetch_page(self, output: str) -> str:
        """Extract actionable elements from HTML."""
        sections = []

        # Extract HTML comments (may contain flags, debug info, credentials, hints)
        comments = re.findall(r'<!--(.*?)-->', output, re.DOTALL)
        if comments:
            comment_lines = []
            for c in comments:
                c = c.strip()
                # Skip empty and boilerplate comments
                if c and len(c) > 2 and not re.match(r'^\[if\s', c, re.I):
                    comment_lines.append(f"<!-- {c[:200]} -->")
            if comment_lines:
                sections.append("HTML Comments:\n" + "\n".join(comment_lines[:10]))

        # Extract page title
        title_m = re.search(r'<title[^>]*>(.*?)</title>', output, re.I | re.DOTALL)
        if title_m:
            sections.append(f"Title: {title_m.group(1).strip()[:100]}")

        # Extract actionable tags (forms, inputs, links, scripts, meta)
        actionable = []
        for match in re.finditer(r'<(form|input|a|script|meta|link)[^>]*>', output, re.IGNORECASE):
            tag = match.group(0)
            if len(tag) < 300:
                actionable.append(tag)
        if actionable:
            sections.append(f"Page elements ({len(actionable)}):\n" + "\n".join(actionable[:20]))

        if sections:
            return "\n\n".join(sections)

        # Fallback: strip tags
        text = re.sub(r'<[^>]+>', ' ', output)
        text = re.sub(r'\s+', ' ', text).strip()
        return text[:1500]

    def _compress_xss_test(self, output: str) -> str:
        """Extract XSS results."""
        if "xss" in output.lower() and ("vulnerable" in output.lower() or "reflected" in output.lower()):
            return output[:800]
        return "XSS test: " + output[:500]

    def _compress_lfi_test(self, output: str) -> str:
        """Extract LFI results."""
        if any(k in output.lower() for k in ["root:", "/etc/passwd", "lfi", "include"]):
            return output[:800]
        return "LFI test: " + output[:500]

    def _compress_generic(self, output: str, tool_name: str = "") -> str:
        """Generic compression: remove empty lines, repeated chars."""
        lines = [l.strip() for l in output.split("\n") if l.strip()]
        # Remove duplicate consecutive lines
        deduped = []
        for line in lines:
            if not deduped or line != deduped[-1]:
                deduped.append(line)
        return "\n".join(deduped)

    def compress_knowledge_summary(self, summary: str, max_tokens: int = 400) -> str:
        """Compress knowledge base summary for prompt."""
        # Estimate 4 chars per token
        max_chars = max_tokens * 4
        if len(summary) <= max_chars:
            return summary
        # Keep most important sections
        lines = summary.split("\n")
        kept = []
        char_count = 0
        for line in lines:
            if char_count + len(line) > max_chars:
                break
            kept.append(line)
            char_count += len(line) + 1
        return "\n".join(kept) + "\n...[compressed]"
