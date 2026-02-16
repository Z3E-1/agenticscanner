"""
Web application scanning tools - Nikto, Gobuster/Dirb/Feroxbuster, WhatWeb, SQLMap, WPScan.
"""
from typing import Optional
from .base import BaseTool, ToolResult


class NiktoTool(BaseTool):
    name = "nikto"
    description = "Web server vulnerability scanner"
    binary_name = "nikto"

    def scan(self, target: str, port: int = 80, ssl: bool = False) -> ToolResult:
        cmd = ["nikto", "-h", target, "-p", str(port)]
        if ssl:
            cmd.append("-ssl")
        return self._run_command(cmd, timeout=600)

    def full_scan(self, target: str) -> ToolResult:
        cmd = ["nikto", "-h", target, "-C", "all", "-Tuning", "x"]
        return self._run_command(cmd, timeout=900)


class GobusterTool(BaseTool):
    name = "gobuster"
    description = "Directory and file brute-forcer"
    binary_name = "gobuster"

    def dir_scan(
        self,
        target: str,
        wordlist: str = "/usr/share/wordlists/dirb/common.txt",
        extensions: str = "php,html,txt,js,asp,aspx",
        threads: int = 30,
    ) -> ToolResult:
        cmd = [
            "gobuster", "dir",
            "-u", target,
            "-w", wordlist,
            "-x", extensions,
            "-t", str(threads),
            "-q", "--no-error",
        ]
        return self._run_command(cmd, timeout=600)

    def dns_scan(
        self,
        domain: str,
        wordlist: str = "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    ) -> ToolResult:
        cmd = [
            "gobuster", "dns",
            "-d", domain,
            "-w", wordlist,
            "-q",
        ]
        return self._run_command(cmd, timeout=300)

    def vhost_scan(self, target: str, wordlist: str) -> ToolResult:
        cmd = [
            "gobuster", "vhost",
            "-u", target,
            "-w", wordlist,
            "-q",
        ]
        return self._run_command(cmd, timeout=300)


class FeroxbusterTool(BaseTool):
    name = "feroxbuster"
    description = "Fast content discovery tool written in Rust"
    binary_name = "feroxbuster"

    def scan(
        self,
        target: str,
        wordlist: str = "/usr/share/wordlists/dirb/common.txt",
        extensions: str = "php,html,txt,js",
        threads: int = 30,
        depth: int = 3,
    ) -> ToolResult:
        cmd = [
            "feroxbuster",
            "-u", target,
            "-w", wordlist,
            "-x", extensions,
            "-t", str(threads),
            "-d", str(depth),
            "--quiet",
        ]
        return self._run_command(cmd, timeout=600)


class WhatWebTool(BaseTool):
    name = "whatweb"
    description = "Web technology fingerprinting"
    binary_name = "whatweb"

    def scan(self, target: str, aggression: int = 3) -> ToolResult:
        cmd = ["whatweb", "-a", str(aggression), "-v", target]
        return self._run_command(cmd, timeout=120)


class SQLMapTool(BaseTool):
    name = "sqlmap"
    description = "Automatic SQL injection detection and exploitation"
    binary_name = "sqlmap"

    def test_url(self, url: str, level: int = 3, risk: int = 2) -> ToolResult:
        cmd = [
            "sqlmap", "-u", url,
            "--level", str(level),
            "--risk", str(risk),
            "--batch",
            "--random-agent",
        ]
        return self._run_command(cmd, timeout=600)

    def test_post(
        self, url: str, data: str, level: int = 3, risk: int = 2
    ) -> ToolResult:
        cmd = [
            "sqlmap", "-u", url,
            "--data", data,
            "--level", str(level),
            "--risk", str(risk),
            "--batch",
            "--random-agent",
        ]
        return self._run_command(cmd, timeout=600)

    def dump_database(self, url: str, dbms: str = "") -> ToolResult:
        cmd = [
            "sqlmap", "-u", url,
            "--batch",
            "--dbs",
            "--random-agent",
        ]
        if dbms:
            cmd.extend(["--dbms", dbms])
        return self._run_command(cmd, timeout=600)

    def test_forms(self, target: str) -> ToolResult:
        cmd = [
            "sqlmap", "-u", target,
            "--forms",
            "--batch",
            "--crawl=2",
            "--random-agent",
        ]
        return self._run_command(cmd, timeout=600)


class WPScanTool(BaseTool):
    name = "wpscan"
    description = "WordPress vulnerability scanner"
    binary_name = "wpscan"

    def scan(self, target: str, enumerate: str = "vp,vt,u") -> ToolResult:
        cmd = [
            "wpscan", "--url", target,
            "--enumerate", enumerate,
            "--random-user-agent",
            "--no-banner",
        ]
        return self._run_command(cmd, timeout=600)

    def brute_force(
        self, target: str, userlist: str, passlist: str
    ) -> ToolResult:
        cmd = [
            "wpscan", "--url", target,
            "-U", userlist,
            "-P", passlist,
            "--random-user-agent",
        ]
        return self._run_command(cmd, timeout=900)


class CurlTool(BaseTool):
    name = "curl"
    description = "HTTP request tool for manual testing"
    binary_name = "curl"

    def get(self, url: str, headers: dict | None = None, follow: bool = True) -> ToolResult:
        cmd = ["curl", "-s", "-i"]
        if follow:
            cmd.append("-L")
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        cmd.append(url)
        return self._run_command(cmd, timeout=30)

    def post(self, url: str, data: str, content_type: str = "application/x-www-form-urlencoded") -> ToolResult:
        cmd = [
            "curl", "-s", "-i", "-X", "POST",
            "-H", f"Content-Type: {content_type}",
            "-d", data,
            url,
        ]
        return self._run_command(cmd, timeout=30)
