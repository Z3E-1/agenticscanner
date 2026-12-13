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
    description = "Metasploit Framework for exploit execution and vulnerability validation"
    binary_name = "msfconsole"

    def __init__(self, request_guard=None, rpc_host: str = "127.0.0.1", rpc_port: int = 55553, 
                 rpc_user: str = "msf", rpc_pass: str = "", use_rpc: bool = False):
        super().__init__(request_guard=request_guard)
        self.rpc_host = rpc_host
        self.rpc_port = rpc_port
        self.rpc_user = rpc_user
        self.rpc_pass = rpc_pass
        self.use_rpc = use_rpc
        self._rpc_client = None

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

    def execute_module(self, module: str, options: dict, payload: str = "", timeout: int = 600) -> ToolResult:
        """Execute a Metasploit module with the given options and payload.
        
        This method generates a resource script and executes it.
        Supports both direct msfconsole execution and RPC API for production use.
        """
        if self.use_rpc:
            return self._execute_via_rpc(module, options, payload, timeout)
        
        resource_script = self.generate_resource_script(module, options, payload)
        return self.run_module(resource_script)

    def _execute_via_rpc(self, module: str, options: dict, payload: str, timeout: int) -> ToolResult:
        """Execute module via Metasploit RPC API for production use."""
        try:
            from msfrpc import MsfRpcClient
        except ImportError:
            return ToolResult(
                tool_name=self.name,
                command="execute_module_rpc",
                stdout="",
                stderr="msfrpc library not installed. Install with: pip install msfrpc",
                return_code=1,
                execution_time=0,
                success=False,
                parsed_data={"error": "msfrpc not available"}
            )

        try:
            client = MsfRpcClient(self.rpc_pass, server=self.rpc_host, port=self.rpc_port, 
                                  username=self.rpc_user, ssl=False)
            
            # Get module
            exploit = client.modules.use('exploit', module.split('/')[-1]) if module.startswith('exploit/') else \
                      client.modules.use('auxiliary', module.split('/')[-1]) if module.startswith('auxiliary/') else \
                      client.modules.use('post', module.split('/')[-1])
            
            # Set options
            for key, value in options.items():
                exploit[key] = value
            
            if payload:
                exploit.payload = payload
            
            # Execute
            job_id = exploit.execute()
            
            # Wait for completion
            import time
            start = time.time()
            while time.time() - start < timeout:
                job = client.jobs.list.get(str(job_id))
                if not job:
                    break
                time.sleep(1)
            
            # Get session if exploit succeeded
            sessions = client.sessions.list
            session_info = {}
            for sid, sinfo in sessions.items():
                if sinfo.get('via_exploit') == module:
                    session_info[sid] = sinfo
            
            return ToolResult(
                tool_name=self.name,
                command=f"execute_module_rpc {module}",
                stdout=f"Module executed via RPC. Job ID: {job_id}. Sessions: {session_info}",
                stderr="",
                return_code=0,
                execution_time=time.time() - start,
                success=True,
                parsed_data={"job_id": job_id, "sessions": session_info}
            )
        except Exception as e:
            return ToolResult(
                tool_name=self.name,
                command=f"execute_module_rpc {module}",
                stdout="",
                stderr=str(e),
                return_code=1,
                execution_time=0,
                success=False,
                parsed_data={"error": str(e)}
            )

    def list_modules(self, module_type: str = "exploit") -> ToolResult:
        """List available Metasploit modules of a given type."""
        cmd = ["msfconsole", "-q", "-x", f"search type:{module_type}; exit"]
        return self._run_command(cmd, timeout=120)

    def get_module_info(self, module: str) -> ToolResult:
        """Get detailed information about a specific module."""
        cmd = ["msfconsole", "-q", "-x", f"info {module}; exit"]
        return self._run_command(cmd, timeout=60)

    def check_target(self, module: str, options: dict) -> ToolResult:
        """Check if a target is vulnerable without exploiting (check command)."""
        options_check = options.copy()
        options_check['CHECK'] = 'true'
        return self.execute_module(module, options_check, timeout=120)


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


class CrackMapExecTool(BaseTool):
    """CrackMapExec wrapper for SMB/WinRM/LDAP/SSH/MSSQL enumeration and exploitation."""
    name = "crackmapexec"
    description = "CrackMapExec for network enumeration, credential validation, and lateral movement"
    binary_name = "crackmapexec"

    def smb_enum(self, target: str, username: str = "", password: str = "", hash_: str = "",
                 domain: str = "", shares: bool = True, users: bool = True, sessions: bool = True) -> ToolResult:
        """Enumerate SMB shares, users, sessions."""
        cmd = ["crackmapexec", "smb", target]
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-H", hash_])
        if domain:
            cmd.extend(["-d", domain])
        if shares:
            cmd.append("--shares")
        if users:
            cmd.append("--users")
        if sessions:
            cmd.append("--sessions")
        return self._run_command(cmd, timeout=120)

    def smb_spray(self, target: str, users_file: str, password: str, domain: str = "") -> ToolResult:
        """Password spray against SMB."""
        cmd = ["crackmapexec", "smb", target, "-u", users_file, "-p", password]
        if domain:
            cmd.extend(["-d", domain])
        return self._run_command(cmd, timeout=300)

    def smb_pth(self, target: str, username: str, hash_: str, domain: str = "",
                command: str = "", exec_method: str = "smbexec") -> ToolResult:
        """Pass-the-hash execution via SMB."""
        cmd = ["crackmapexec", "smb", target, "-u", username, "-H", hash_]
        if domain:
            cmd.extend(["-d", domain])
        if command:
            cmd.extend(["-x", command, "--exec-method", exec_method])
        return self._run_command(cmd, timeout=120)

    def ldap_enum(self, target: str, username: str = "", password: str = "", domain: str = "") -> ToolResult:
        """Enumerate LDAP/AD."""
        cmd = ["crackmapexec", "ldap", target]
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if domain:
            cmd.extend(["-d", domain])
        cmd.append("--users")
        return self._run_command(cmd, timeout=120)

    def winrm_exec(self, target: str, username: str, password: str = "", hash_: str = "",
                   domain: str = "", command: str = "") -> ToolResult:
        """Execute command via WinRM."""
        cmd = ["crackmapexec", "winrm", target, "-u", username]
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-H", hash_])
        if domain:
            cmd.extend(["-d", domain])
        if command:
            cmd.extend(["-x", command])
        return self._run_command(cmd, timeout=120)

    def mssql_enum(self, target: str, username: str = "", password: str = "", domain: str = "") -> ToolResult:
        """Enumerate MSSQL."""
        cmd = ["crackmapexec", "mssql", target]
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if domain:
            cmd.extend(["-d", domain])
        return self._run_command(cmd, timeout=120)


class KerberoastTool(BaseTool):
    """Kerberoasting and AS-REP roasting for AD credential access."""
    name = "kerberoast"
    description = "Kerberoasting (SPN scanning + TGS extraction) and AS-REP roasting"
    binary_name = "python3"

    def __init__(self, request_guard=None, impacket_path: str = "/usr/share/doc/python3-impacket/examples"):
        super().__init__(request_guard=request_guard)
        self.impacket_path = impacket_path

    def get_spns(self, domain: str, username: str, password: str = "", hash_: str = "",
                 dc_ip: str = "", output_file: str = "") -> ToolResult:
        """Request SPNs for kerberoasting (GetUserSPNs.py)."""
        script = f"{self.impacket_path}/GetUserSPNs.py"
        cmd = ["python3", script, "-request", f"{domain}/{username}"]
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-hashes", f":{hash_}"])
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if output_file:
            cmd.extend(["-outputfile", output_file])
        return self._run_command(cmd, timeout=120)

    def asrep_roast(self, domain: str, users_file: str, dc_ip: str = "",
                    output_file: str = "") -> ToolResult:
        """AS-REP roasting for users without pre-auth (GetNPUsers.py)."""
        script = f"{self.impacket_path}/GetNPUsers.py"
        cmd = ["python3", script, "-usersfile", users_file, f"{domain}/"]
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if output_file:
            cmd.extend(["-outputfile", output_file])
        cmd.append("-format")
        cmd.append("hashcat")
        return self._run_command(cmd, timeout=120)


class DCSyncTool(BaseTool):
    """DCSync and secretsdump for AD credential dumping."""
    name = "dcsync"
    description = "DCSync (lsadump::dcsync) and secretsdump.py for credential extraction"
    binary_name = "python3"

    def __init__(self, request_guard=None, impacket_path: str = "/usr/share/doc/python3-impacket/examples"):
        super().__init__(request_guard=request_guard)
        self.impacket_path = impacket_path

    def dcsync(self, domain: str, username: str, password: str = "", hash_: str = "",
               dc_ip: str = "", just_dc: bool = True, output_file: str = "") -> ToolResult:
        """Run DCSync via secretsdump.py."""
        script = f"{self.impacket_path}/secretsdump.py"
        auth = f"{domain}/{username}"
        if password:
            auth += f":{password}"
        if hash_:
            auth += f" -hashes :{hash_}"
        cmd = ["python3", script, auth]
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if just_dc:
            cmd.append("-just-dc")
        if output_file:
            cmd.extend(["-outputfile", output_file])
        return self._run_command(cmd, timeout=300)

    def dump_local(self, target: str, username: str, password: str = "", hash_: str = "",
                   domain: str = "", output_file: str = "") -> ToolResult:
        """Dump local SAM/LSA secrets via secretsdump.py."""
        script = f"{self.impacket_path}/secretsdump.py"
        auth = f"{domain}/{username}"
        if password:
            auth += f":{password}"
        if hash_:
            auth += f" -hashes :{hash_}"
        cmd = ["python3", script, auth]
        if output_file:
            cmd.extend(["-outputfile", output_file])
        return self._run_command(cmd, timeout=120)


class BloodHoundTool(BaseTool):
    """BloodHound / SharpHound ingestion for AD attack path analysis."""
    name = "bloodhound"
    description = "BloodHound data collection (SharpHound) and ingestion"
    binary_name = "sharp_hound"

    def collect(self, domain: str = "", username: str = "", password: str = "",
                dc_ip: str = "", collection_method: str = "All",
                output_dir: str = "/tmp/bloodhound") -> ToolResult:
        """Run SharpHound collector."""
        cmd = ["sharp_hound", "-c", collection_method, "-o", output_dir]
        if domain:
            cmd.extend(["-d", domain])
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if dc_ip:
            cmd.extend(["-dc", dc_ip])
        return self._run_command(cmd, timeout=600)

    def ingest(self, data_dir: str, neo4j_uri: str = "bolt://localhost:7687",
               neo4j_user: str = "neo4j", neo4j_pass: str = "") -> ToolResult:
        """Ingest BloodHound data into Neo4j (requires bloodhound-cli or Python ingester)."""
        cmd = ["bloodhound-import", "-d", data_dir, "-u", neo4j_uri]
        if neo4j_user:
            cmd.extend(["-u", neo4j_user])
        if neo4j_pass:
            cmd.extend(["-p", neo4j_pass])
        return self._run_command(cmd, timeout=300)


class PivotTool(BaseTool):
    """Pivot/Proxy tools: Chisel, Ligolo-ng, SSHuttle, SSH dynamic forwarding."""
    name = "pivot"
    description = "Network pivot/proxy: Chisel, Ligolo-ng, SSHuttle, SSH dynamic forwarding"
    binary_name = "chisel"

    def chisel_server(self, port: int = 8000, reverse: bool = True, key: str = "") -> ToolResult:
        """Start Chisel server (attacker side)."""
        cmd = ["chisel", "server", "-p", str(port)]
        if reverse:
            cmd.append("--reverse")
        if key:
            cmd.extend(["--key", key])
        return self._run_command(cmd, timeout=10)

    def chisel_client(self, server: str, remote_port: int, local_port: int = 1080,
                      reverse: bool = True) -> ToolResult:
        """Start Chisel client (pivot side) - creates SOCKS proxy."""
        cmd = ["chisel", "client", server, f"R:socks"]
        if reverse:
            cmd.append("--reverse")
        return self._run_command(cmd, timeout=10)

    def ligolo_agent(self, connect_url: str, tun_name: str = "ligolo") -> ToolResult:
        """Run Ligolo-ng agent on pivot host."""
        cmd = ["ligolo-agent", "-connect", connect_url, "-tun", tun_name]
        return self._run_command(cmd, timeout=10)

    def sshuttle(self, target_network: str, ssh_user: str, ssh_host: str,
                 ssh_port: int = 22, ssh_key: str = "") -> ToolResult:
        """Route traffic through SSH (sshuttle)."""
        cmd = ["sshuttle", "-r", f"{ssh_user}@{ssh_host}:{ssh_port}", target_network]
        if ssh_key:
            cmd.extend(["--ssh-cmd", f"ssh -i {ssh_key}"])
        return self._run_command(cmd, timeout=10)

    def ssh_dynamic_forward(self, ssh_user: str, ssh_host: str, local_port: int = 1080,
                            ssh_port: int = 22, ssh_key: str = "") -> ToolResult:
        """SSH dynamic port forwarding (SOCKS proxy)."""
        cmd = ["ssh", "-D", str(local_port), "-p", str(ssh_port)]
        if ssh_key:
            cmd.extend(["-i", ssh_key])
        cmd.append(f"{ssh_user}@{ssh_host}")
        return self._run_command(cmd, timeout=10)


class NTLMRelayTool(BaseTool):
    """NTLM Relay via Responder + ntlmrelayx."""
    name = "ntlm_relay"
    description = "LLMNR/NBT-NS poisoning (Responder) + NTLM relay (ntlmrelayx)"
    binary_name = "responder"

    def __init__(self, request_guard=None, impacket_path: str = "/usr/share/doc/python3-impacket/examples"):
        super().__init__(request_guard=request_guard)
        self.impacket_path = impacket_path

    def responder(self, interface: str = "eth0", analyze_mode: bool = False) -> ToolResult:
        """Start Responder for LLMNR/NBT-NS poisoning."""
        cmd = ["responder", "-I", interface]
        if analyze_mode:
            cmd.append("-A")
        return self._run_command(cmd, timeout=10)

    def ntlmrelayx(self, target: str, relay_type: str = "smb",
                   username: str = "", password: str = "", domain: str = "",
                   command: str = "", dump_laps: bool = False,
                   dump_gmsa: bool = False) -> ToolResult:
        """Run ntlmrelayx to relay captured NTLM auth."""
        script = f"{self.impacket_path}/ntlmrelayx.py"
        cmd = ["python3", script, "-t", target, "-smb2support"]
        if relay_type:
            cmd.extend(["-t", target, "-smb2support"])
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if domain:
            cmd.extend(["-d", domain])
        if command:
            cmd.extend(["-c", command])
        if dump_laps:
            cmd.append("--dump-laps")
        if dump_gmsa:
            cmd.append("--dump-gmsa")
        return self._run_command(cmd, timeout=300)


class CertipyTool(BaseTool):
    """Certipy for ADCS (Active Directory Certificate Services) vulnerability scanning and exploitation."""
    name = "certipy"
    description = "ADCS vulnerability scanner (ESC1-8) and certificate abuse"
    binary_name = "certipy"

    def find(self, target: str, username: str = "", password: str = "",
             hash_: str = "", domain: str = "", dc_ip: str = "",
             vulnerable_only: bool = True, json_output: bool = True) -> ToolResult:
        """Find ADCS vulnerabilities (ESC1-8)."""
        cmd = ["certipy", "find", "-target", target]
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-hashes", hash_])
        if domain:
            cmd.extend(["-domain", domain])
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if vulnerable_only:
            cmd.append("-vulnerable")
        if json_output:
            cmd.extend(["-json", "-stdout"])
        return self._run_command(cmd, timeout=120)

    def req(self, target: str, ca: str, template: str, username: str = "",
            password: str = "", hash_: str = "", domain: str = "",
            dc_ip: str = "", upn: str = "", dns: str = "") -> ToolResult:
        """Request certificate via vulnerable template (ESC1)."""
        cmd = ["certipy", "req", "-target", target, "-ca", ca, "-template", template]
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-hashes", hash_])
        if domain:
            cmd.extend(["-domain", domain])
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if upn:
            cmd.extend(["-upn", upn])
        if dns:
            cmd.extend(["-dns", dns])
        return self._run_command(cmd, timeout=120)

    def auth(self, target: str, pfx: str, username: str = "", domain: str = "",
             dc_ip: str = "") -> ToolResult:
        """Authenticate with PFX certificate (ESC8, shadow credentials)."""
        cmd = ["certipy", "auth", "-target", target, "-pfx", pfx]
        if username:
            cmd.extend(["-u", username])
        if domain:
            cmd.extend(["-domain", domain])
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        return self._run_command(cmd, timeout=60)

    def shadow_auto(self, target: str, account: str, dc_ip: str = "",
                    username: str = "", password: str = "", hash_: str = "",
                    domain: str = "") -> ToolResult:
        """Shadow credentials (ESC8) - add key credential to computer/user."""
        cmd = ["certipy", "shadow", "auto", "-target", target, "-account", account]
        if dc_ip:
            cmd.extend(["-dc-ip", dc_ip])
        if username:
            cmd.extend(["-u", username])
        if password:
            cmd.extend(["-p", password])
        if hash_:
            cmd.extend(["-hashes", hash_])
        if domain:
            cmd.extend(["-domain", domain])
        return self._run_command(cmd, timeout=120)
