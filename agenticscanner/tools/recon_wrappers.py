"""Safe CLI wrappers for modern discovery/fuzzing tools (Katana, Arjun, ffuf, XSStrike).

Designed to run via SSH on BlackArch/Kali VMs or locally when installed.
All inputs are strictly validated against shell metacharacters and executed
with argument lists (shell=False) or shlex-quoted SSH commands.
"""
from __future__ import annotations

import json
import re
import shlex
from urllib.parse import urlsplit

from agenticscanner.tools.base import BaseTool, ToolResult


_UNSAFE_CHARS = re.compile(r"[;&|`$<>()\n\r]")


def _validate_target_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw or _UNSAFE_CHARS.search(raw):
        raise ValueError("Invalid or unsafe target URL")
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError("Target URL must include http:// or https:// scheme and host")
    return raw


class KatanaTool(BaseTool):
    """JS-aware crawler wrapper for Katana."""

    name = "katana"
    description = "Fast JS-aware web crawler for discovering endpoints and routes"
    binary_name = "katana"

    def build_command(self, target: str, *, depth: int = 3, js_crawl: bool = True, timeout: int = 180) -> list[str]:
        url = _validate_target_url(target)
        depth = max(1, min(int(depth), 6))
        cmd = ["katana", "-u", url, "-d", str(depth), "-silent", "-jsonl"]
        if js_crawl:
            cmd.append("-jc")
        return cmd

    def parse_output(self, stdout: str) -> dict:
        urls: list[str] = []
        seen: set[str] = set()
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                endpoint = data.get("request", {}).get("endpoint") or data.get("endpoint") or ""
            except Exception:
                endpoint = line
            if endpoint and endpoint not in seen:
                seen.add(endpoint)
                urls.append(endpoint)
        return {"urls": urls, "count": len(urls)}

    def run(self, target: str, *, depth: int = 3, js_crawl: bool = True, timeout: int = 180) -> ToolResult:
        cmd = self.build_command(target, depth=depth, js_crawl=js_crawl, timeout=timeout)
        res = self._run_command(cmd, timeout=timeout)
        res.parsed_data = self.parse_output(res.stdout)
        return res


class ArjunTool(BaseTool):
    """Hidden HTTP parameter discovery wrapper for Arjun."""

    name = "arjun"
    description = "Discovers hidden GET/POST query and body parameters"
    binary_name = "arjun"

    def build_command(self, target: str, *, method: str = "GET", timeout: int = 180) -> list[str]:
        url = _validate_target_url(target)
        meth = str(method or "GET").upper()
        if meth not in {"GET", "POST", "JSON"}:
            raise ValueError("Method must be GET, POST, or JSON")
        return ["arjun", "-u", url, "-m", meth, "-q"]

    def parse_output(self, stdout: str) -> dict:
        params: list[str] = []
        for match in re.finditer(r"parameter[s]?\s*found[:\s]+([A-Za-z0-9_.,\-\s]+)", stdout or "", re.IGNORECASE):
            for p in match.group(1).split(","):
                cleaned = p.strip()
                if cleaned and cleaned not in params:
                    params.append(cleaned)
        return {"parameters": params, "count": len(params)}

    def run(self, target: str, *, method: str = "GET", timeout: int = 180) -> ToolResult:
        cmd = self.build_command(target, method=method, timeout=timeout)
        res = self._run_command(cmd, timeout=timeout)
        res.parsed_data = self.parse_output(res.stdout)
        return res


class FfufTool(BaseTool):
    """Fast web directory/path discovery wrapper for ffuf."""

    name = "ffuf"
    description = "Fast web content and path discovery fuzzer"
    binary_name = "ffuf"

    def build_command(
        self,
        target: str,
        *,
        wordlist: str = "/usr/share/wordlists/dirb/common.txt",
        threads: int = 20,
        rate: int = 50,
    ) -> list[str]:
        url = _validate_target_url(target)
        if "FUZZ" not in url:
            url = url.rstrip("/") + "/FUZZ"
        wl = str(wordlist or "").strip()
        if not wl or _UNSAFE_CHARS.search(wl):
            raise ValueError("Invalid wordlist path")
        threads = max(1, min(int(threads), 60))
        rate = max(1, min(int(rate), 200))
        return ["ffuf", "-u", url, "-w", wl, "-t", str(threads), "-rate", str(rate), "-s", "-json"]

    def parse_output(self, stdout: str) -> dict:
        hits: list[dict] = []
        for line in (stdout or "").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
                hits.append({
                    "url": item.get("url", ""),
                    "status": item.get("status", 0),
                    "length": item.get("length", 0),
                })
            except Exception:
                continue
        return {"hits": hits, "count": len(hits)}

    def run(
        self,
        target: str,
        *,
        wordlist: str = "/usr/share/wordlists/dirb/common.txt",
        threads: int = 20,
        rate: int = 50,
        timeout: int = 180,
    ) -> ToolResult:
        cmd = self.build_command(target, wordlist=wordlist, threads=threads, rate=rate)
        res = self._run_command(cmd, timeout=timeout)
        res.parsed_data = self.parse_output(res.stdout)
        return res


class XSStrikeTool(BaseTool):
    """Context-aware XSS detection wrapper for XSStrike."""

    name = "xsstrike"
    description = "Context-aware XSS reflection and filter analysis scanner"
    binary_name = "xsstrike"

    def build_command(self, target: str, *, crawl: bool = False) -> list[str]:
        url = _validate_target_url(target)
        cmd = ["xsstrike", "-u", url, "--skip"]
        if crawl:
            cmd.append("--crawl")
        return cmd

    def parse_output(self, stdout: str) -> dict:
        hits: list[str] = []
        for line in (stdout or "").splitlines():
            if any(marker in line.lower() for marker in ("vulnerable", "payload:", "reflected")):
                hits.append(line.strip()[:240])
        return {"signals": hits, "count": len(hits)}

    def run(self, target: str, *, crawl: bool = False, timeout: int = 180) -> ToolResult:
        cmd = self.build_command(target, crawl=crawl)
        res = self._run_command(cmd, timeout=timeout)
        res.parsed_data = self.parse_output(res.stdout)
        return res


def format_ssh_command(tool: BaseTool, *args, **kwargs) -> str:
    """Safely shell-quote a wrapper's command list for remote SSH execution."""
    cmd = tool.build_command(*args, **kwargs)
    return " ".join(shlex.quote(part) for part in cmd)
