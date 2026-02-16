"""
Network pentesting tools - Hydra, Hashcat, John, Netcat, enum4linux, SMBClient.
"""
from typing import Optional
from .base import BaseTool, ToolResult


class HydraTool(BaseTool):
    name = "hydra"
    description = "Online password brute-forcing tool"
    binary_name = "hydra"

    def brute_force(
        self,
        target: str,
        service: str,
        userlist: str,
        passlist: str,
        port: Optional[int] = None,
        threads: int = 16,
    ) -> ToolResult:
        cmd = [
            "hydra",
            "-L", userlist,
            "-P", passlist,
            "-t", str(threads),
            "-f",
        ]
        if port:
            cmd.extend(["-s", str(port)])
        cmd.extend([target, service])
        return self._run_command(cmd, timeout=900)

    def single_user(
        self,
        target: str,
        service: str,
        username: str,
        passlist: str,
        port: Optional[int] = None,
    ) -> ToolResult:
        cmd = ["hydra", "-l", username, "-P", passlist, "-f"]
        if port:
            cmd.extend(["-s", str(port)])
        cmd.extend([target, service])
        return self._run_command(cmd, timeout=600)


class JohnTool(BaseTool):
    name = "john"
    description = "Password hash cracker (John the Ripper)"
    binary_name = "john"

    def crack(self, hash_file: str, wordlist: str = "", format: str = "") -> ToolResult:
        cmd = ["john"]
        if wordlist:
            cmd.extend(["--wordlist=" + wordlist])
        if format:
            cmd.extend(["--format=" + format])
        cmd.append(hash_file)
        return self._run_command(cmd, timeout=600)

    def show(self, hash_file: str) -> ToolResult:
        cmd = ["john", "--show", hash_file]
        return self._run_command(cmd, timeout=30)


class HashcatTool(BaseTool):
    name = "hashcat"
    description = "Advanced GPU-based password cracker"
    binary_name = "hashcat"

    def crack(
        self,
        hash_file: str,
        wordlist: str,
        hash_type: int = 0,
        rules: str = "",
    ) -> ToolResult:
        cmd = [
            "hashcat",
            "-m", str(hash_type),
            "-a", "0",
            hash_file,
            wordlist,
            "--force",
        ]
        if rules:
            cmd.extend(["-r", rules])
        return self._run_command(cmd, timeout=900)


class NetcatTool(BaseTool):
    name = "netcat"
    description = "Network utility for connections, port scanning, and banner grabbing"
    binary_name = "nc"

    def banner_grab(self, target: str, port: int) -> ToolResult:
        cmd = ["nc", "-nv", "-w", "5", target, str(port)]
        return self._run_command(cmd, timeout=15)

    def port_check(self, target: str, port: int) -> ToolResult:
        cmd = ["nc", "-zv", "-w", "3", target, str(port)]
        return self._run_command(cmd, timeout=10)


class Enum4LinuxTool(BaseTool):
    name = "enum4linux"
    description = "SMB/NetBIOS enumeration tool"
    binary_name = "enum4linux"

    def full_enum(self, target: str) -> ToolResult:
        cmd = ["enum4linux", "-a", target]
        return self._run_command(cmd, timeout=300)

    def user_enum(self, target: str) -> ToolResult:
        cmd = ["enum4linux", "-U", target]
        return self._run_command(cmd, timeout=120)


class SMBClientTool(BaseTool):
    name = "smbclient"
    description = "SMB share enumeration and access"
    binary_name = "smbclient"

    def list_shares(self, target: str, username: str = "", password: str = "") -> ToolResult:
        cmd = ["smbclient", "-L", target, "-N"]
        if username:
            cmd.extend(["-U", f"{username}%{password}"])
        return self._run_command(cmd, timeout=30)


class MetasploitTool(BaseTool):
    name = "metasploit"
    description = "Metasploit Framework for exploit execution"
    binary_name = "msfconsole"

    def run_module(self, resource_script: str) -> ToolResult:
        """Run a Metasploit resource script."""
        cmd = ["msfconsole", "-q", "-r", resource_script]
        return self._run_command(cmd, timeout=600)

    def search_exploit(self, query: str) -> ToolResult:
        """Search for exploits in Metasploit."""
        cmd = ["msfconsole", "-q", "-x", f"search {query}; exit"]
        return self._run_command(cmd, timeout=120)

    def generate_resource_script(self, module: str, options: dict, payload: str = "") -> str:
        """Generate a Metasploit resource script."""
        lines = [f"use {module}"]
        for key, value in options.items():
            lines.append(f"set {key} {value}")
        if payload:
            lines.append(f"set PAYLOAD {payload}")
        lines.append("run")
        lines.append("exit")
        return "\n".join(lines)


class SearchsploitTool(BaseTool):
    name = "searchsploit"
    description = "Search ExploitDB for known exploits"
    binary_name = "searchsploit"

    def search(self, query: str) -> ToolResult:
        cmd = ["searchsploit", query]
        return self._run_command(cmd, timeout=30)

    def search_json(self, query: str) -> ToolResult:
        cmd = ["searchsploit", "-j", query]
        return self._run_command(cmd, timeout=30)

    def get_exploit(self, exploit_id: str) -> ToolResult:
        cmd = ["searchsploit", "-x", exploit_id]
        return self._run_command(cmd, timeout=15)
