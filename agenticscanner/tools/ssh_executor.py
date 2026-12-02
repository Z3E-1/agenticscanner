"""
SSH Remote Executor v2 - Run commands on remote Kali Linux VM.
Features:
- Persistent SSH connection with auto-reconnect
- Connection pooling for parallel execution (P17)
- Command queuing and retry logic
"""
import logging
import time
import threading
import queue
from typing import Optional
from dataclasses import dataclass
from contextlib import contextmanager

import paramiko
from agenticscanner.infra.ssh_policy import ssh_policy_active, ssh_policy_error, reject_unreviewed_ssh_operation

logger = logging.getLogger(__name__)


@dataclass
class SSHConfig:
    """SSH connection configuration."""
    host: str = ""
    port: int = 22
    username: str = "kali"
    password: str = "kali"
    key_file: str = ""
    timeout: int = 10
    enabled: bool = False
    runner_profile: str = "kali"


class SSHConnection:
    """A single SSH connection wrapper."""

    def __init__(self, config: SSHConfig):
        self.config = config
        self._client: Optional[paramiko.SSHClient] = None
        self._in_use = False
        self._lock = threading.Lock()

    @property
    def is_connected(self) -> bool:
        if ssh_policy_error():
            return False
        if not self._client:
            return False
        try:
            transport = self._client.get_transport()
            if transport and transport.is_active():
                transport.send_ignore()
                return True
        except Exception:
            pass
        return False

    def connect(self) -> bool:
        if ssh_policy_error():
            return False
        try:
            self._client = paramiko.SSHClient()
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            connect_kwargs = {
                "hostname": self.config.host,
                "port": self.config.port,
                "username": self.config.username,
                "timeout": self.config.timeout,
                "allow_agent": False,
                "look_for_keys": False,
            }
            if self.config.key_file:
                connect_kwargs["key_filename"] = self.config.key_file
            else:
                connect_kwargs["password"] = self.config.password
            self._client.connect(**connect_kwargs)
            return True
        except Exception as e:
            logger.error("[SSH] Guarded connection failed" if ssh_policy_active() else f"[SSH] Connection failed: {e}")
            return False

    def disconnect(self):
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def execute(self, command: str, timeout: int = 300, sudo: bool = False) -> tuple[str, str, int]:
        error = ssh_policy_error(command, timeout=timeout, sudo=sudo, consume=True)
        if error:
            return "", f"BLOCKED by execution policy: {error}", -1
        if not self.is_connected:
            if not self.connect():
                return ("", "SSH connection not available", -1)

        if sudo and self.config.username != "root":
            command = f"echo '{self.config.password}' | sudo -S {command}"

        try:
            error = ssh_policy_error()
            if error:
                return "", f"BLOCKED by execution policy: {error}", -1
            stdin, stdout, stderr = self._client.exec_command(command, timeout=timeout)
            exit_code = stdout.channel.recv_exit_status()
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            if sudo and self.config.password in err:
                err = err.replace(f"[sudo] password for {self.config.username}: ", "")
            return (out, err, exit_code)
        except Exception as e:
            logger.error("[SSH] Guarded execution failed" if ssh_policy_active() else f"[SSH] Execution error: {e}")
            self.disconnect()
            return ("", "Guarded SSH execution failed" if ssh_policy_active() else f"SSH execution error: {e}", -1)


class SSHPool:
    """Connection pool for parallel SSH execution (P17)."""

    def __init__(self, config: SSHConfig, pool_size: int = 3):
        self._config = config
        self._pool_size = pool_size
        self._connections: list[SSHConnection] = []
        self._available: queue.Queue = queue.Queue()
        self._lock = threading.Lock()
        self._initialized = False

    def initialize(self):
        reject_unreviewed_ssh_operation()
        if self._initialized:
            return
        for _ in range(self._pool_size):
            conn = SSHConnection(self._config)
            if conn.connect():
                self._connections.append(conn)
                self._available.put(conn)
        self._initialized = True
        logger.info(f"[SSH Pool] Initialized {self._available.qsize()}/{self._pool_size} connections")

    @contextmanager
    def get_connection(self, timeout: float = 30.0):
        """Borrow a connection from the pool."""
        reject_unreviewed_ssh_operation()
        conn = None
        try:
            conn = self._available.get(timeout=timeout)
            if not conn.is_connected:
                conn.connect()
            yield conn
        finally:
            if conn is not None:
                self._available.put(conn)

    def execute_parallel(self, commands: list[str], timeout: int = 300) -> list[tuple[str, str, int]]:
        """Execute multiple commands in parallel using pool."""
        reject_unreviewed_ssh_operation()
        if not self._initialized:
            self.initialize()

        results = [None] * len(commands)
        threads = []

        def _run(idx, cmd):
            try:
                with self.get_connection() as conn:
                    results[idx] = conn.execute(cmd, timeout=timeout)
            except queue.Empty:
                results[idx] = ("", "Pool exhausted - no connection available", -1)
            except Exception as e:
                results[idx] = ("", f"Error: {e}", -1)

        for i, cmd in enumerate(commands):
            t = threading.Thread(target=_run, args=(i, cmd), daemon=True)
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=timeout + 10)

        return [r if r is not None else ("", "Thread timeout", -1) for r in results]

    def close_all(self):
        for conn in self._connections:
            conn.disconnect()
        self._connections.clear()
        self._initialized = False


class SSHExecutor:
    """Manages SSH connection to remote Kali Linux VM."""

    _instance: Optional["SSHExecutor"] = None
    _lock = threading.Lock()

    def __new__(cls, *args, **kwargs):
        """Singleton pattern - one SSH connection shared across all tools."""
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self, ssh_config: Optional[SSHConfig] = None):
        if self._initialized:
            return
        self._initialized = True
        self.config = ssh_config or SSHConfig()
        self._client: Optional[paramiko.SSHClient] = None
        self._connected = False
        # Per-instance lock: Paramiko channels are not thread-safe.
        # Serialise every exec_command call so concurrent tool threads
        # don't interleave reads/writes on the same transport.
        self._exec_lock = threading.Lock()
        # Connection pool for parallel execution
        self._pool: Optional[SSHPool] = None
        self._pool_lock = threading.Lock()
        # Keepalive background thread
        self._keepalive_thread: Optional[threading.Thread] = None
        self._keepalive_stop = threading.Event()

    def configure(self, ssh_config: SSHConfig):
        """Update SSH configuration."""
        reject_unreviewed_ssh_operation()
        self.config = ssh_config
        if self._connected:
            self.disconnect()

    @property
    def is_configured(self) -> bool:
        """Check if SSH is configured with valid settings."""
        return bool(self.config.enabled and self.config.host)

    @property
    def is_connected(self) -> bool:
        """Check if SSH connection is active."""
        if ssh_policy_error():
            return False
        if not self._client:
            return False
        try:
            transport = self._client.get_transport()
            if transport and transport.is_active():
                transport.send_ignore()
                return True
        except Exception:
            pass
        self._connected = False
        return False

    def connect(self) -> bool:
        """Establish SSH connection to Kali VM."""
        if ssh_policy_error():
            return False
        # Fast-fail: a startup probe found the Kali VM unreachable this run, so every connect attempt
        # would just burn the full `timeout` (seconds x retries) and stall the scan. Once disabled,
        # all SSH tools return immediately and the engine proceeds on its local capabilities.
        if getattr(self, "_disabled", False):
            return False
        if not self.is_configured:
            logger.warning("[SSH] Not configured - set SCANNER_SSH_HOST (legacy: KALI_SSH_HOST)")
            return False

        if self.is_connected:
            return True

        try:
            self._client = paramiko.SSHClient()
            self._client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

            connect_kwargs = {
                "hostname": self.config.host,
                "port": self.config.port,
                "username": self.config.username,
                "timeout": self.config.timeout,
                "allow_agent": False,
                "look_for_keys": False,
            }

            if self.config.key_file:
                connect_kwargs["key_filename"] = self.config.key_file
            else:
                connect_kwargs["password"] = self.config.password

            self._client.connect(**connect_kwargs)
            self._connected = True
            self._connect_fails = 0
            self._start_keepalive()
            logger.info(f"[SSH] Connected to {self.config.host}:{self.config.port} as {self.config.username}")
            return True

        except paramiko.AuthenticationException:
            logger.error(f"[SSH] Authentication failed for {self.config.username}@{self.config.host}")
            return False
        except paramiko.SSHException as e:
            logger.error("[SSH] Guarded connection failed" if ssh_policy_active() else f"[SSH] SSH error: {e}")
            return False
        except Exception as e:
            if ssh_policy_active():
                logger.error("[SSH] Guarded connection failed")
                return False
            logger.error(f"[SSH] Connection failed: {e}")
            # SELF-DISABLE: after a couple of connect TIMEOUTS the host is down/hung; stop trying so
            # every tool doesn't each burn the full connect timeout (which stalled whole scans for
            # minutes). A one-off blip won't trip it; a dead/suspended VM will. Reset on any success.
            _msg = str(e).lower()
            if any(s in _msg for s in ("tim", "unreachable", "no route", "refused", "reset")):
                self._connect_fails = getattr(self, "_connect_fails", 0) + 1
                if self._connect_fails >= 2:
                    self._disabled = True
                    logger.warning("[SSH] repeated connect failures — disabling SSH for this run "
                                   "(host unreachable/hung); tools proceed on local capabilities.")
            return False

    def disconnect(self):
        """Close SSH connection and pool."""
        self._keepalive_stop.set()
        if self._pool:
            self._pool.close_all()
            self._pool = None
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None
            self._connected = False
            logger.info("[SSH] Disconnected")

    def _start_keepalive(self):
        """Start background keepalive thread to prevent SSH timeouts."""
        if ssh_policy_active():
            return
        if self._keepalive_thread and self._keepalive_thread.is_alive():
            return
        self._keepalive_stop.clear()

        def _keepalive_loop():
            while not self._keepalive_stop.wait(timeout=30):
                try:
                    if self._client:
                        transport = self._client.get_transport()
                        if transport and transport.is_active():
                            transport.send_ignore()
                except Exception:
                    pass

        self._keepalive_thread = threading.Thread(
            target=_keepalive_loop, daemon=True, name="ssh-keepalive"
        )
        self._keepalive_thread.start()

    def get_pool(self, pool_size: int = 3) -> SSHPool:
        """Get or create the connection pool for parallel execution."""
        reject_unreviewed_ssh_operation()
        with self._pool_lock:
            if self._pool is None:
                self._pool = SSHPool(self.config, pool_size=pool_size)
                self._pool.initialize()
            return self._pool

    def execute_parallel(self, commands: list[str], timeout: int = 300) -> list[tuple[str, str, int]]:
        """Execute multiple commands in parallel using the connection pool."""
        reject_unreviewed_ssh_operation()
        pool = self.get_pool()
        return pool.execute_parallel(commands, timeout=timeout)

    def execute(
        self,
        command: str,
        timeout: int = 300,
        sudo: bool = False,
    ) -> tuple[str, str, int]:
        """
        Execute a command on the remote Kali VM.

        Returns:
            tuple: (stdout, stderr, exit_code)
        """
        guarded = ssh_policy_active()
        error = ssh_policy_error(command, timeout=timeout, sudo=sudo, consume=True)
        if error:
            return "", f"BLOCKED by execution policy: {error}", -1
        if not self.connect():
            return ("", "SSH connection not available", -1)

        if sudo and self.config.username != "root":
            command = f"echo '{self.config.password}' | sudo -S {command}"

        display_command = "[policy-guarded command]" if guarded else command
        # Serialise command execution: Paramiko's SSHClient / Transport is not
        # thread-safe for concurrent exec_command calls on the same connection.
        with self._exec_lock:
            error = ssh_policy_error(command, timeout=timeout, sudo=sudo)
            if error:
                return "", f"BLOCKED by execution policy: {error}", -1
            try:
                logger.info(f"[SSH] Executing: {display_command[:200]}")
                stdin, stdout, stderr = self._client.exec_command(
                    command, timeout=timeout
                )

                # IMPORTANT: recv_exit_status() ignores the exec_command timeout and
                # blocks until the remote command finishes. A hanging command (e.g.
                # `curl` with no --max-time to an unreachable host) would otherwise
                # freeze the whole engine indefinitely. Bound the wait explicitly and
                # abort the command if it overruns the timeout.
                channel = stdout.channel
                if guarded:
                    deadline = time.monotonic() + timeout
                    finished = False
                    while True:
                        error = ssh_policy_error()
                        if error and error != "paused":
                            channel.close()
                            return "", f"BLOCKED by execution policy: {error}", -125
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        if channel.status_event.wait(timeout=min(remaining, 0.2)):
                            error = ssh_policy_error()
                            if error and error != "paused":
                                channel.close()
                                return "", f"BLOCKED by execution policy: {error}", -125
                            finished = True
                            break
                else:
                    finished = channel.status_event.wait(timeout=timeout)
                if not finished:
                    if guarded:
                        channel.close()
                        return "", "Guarded SSH transport timed out", -124
                    # Timed out — but DRAIN whatever the command already produced instead of
                    # throwing it away. sqlmap/nuclei/nikto emit the useful part (injection
                    # table, findings) early; discarding it on timeout made a confirmed SQLi
                    # look like a bare "timed out" (that was the bug). Return the partial output.
                    partial_out = b""
                    partial_err = b""
                    try:
                        channel.setblocking(False)
                        while channel.recv_ready() and len(partial_out) < 300000:
                            chunk = channel.recv(65536)
                            if not chunk:
                                break
                            partial_out += chunk
                        while channel.recv_stderr_ready() and len(partial_err) < 100000:
                            chunk = channel.recv_stderr(65536)
                            if not chunk:
                                break
                            partial_err += chunk
                    except Exception:
                        pass
                    try:
                        channel.close()
                    except Exception:
                        pass
                    out = partial_out.decode("utf-8", errors="replace")
                    err = partial_err.decode("utf-8", errors="replace")
                    logger.warning(f"[SSH] Command timed out after {timeout}s "
                                   f"(returning {len(out)} bytes partial): {display_command[:120]}")
                    note = f"\n[SSH: command hit the {timeout}s time limit — output above is partial]"
                    if out.strip():
                        return (out + note, err, -124)
                    return ("", (err + note).strip() or f"SSH command timed out after {timeout}s", -124)

                exit_code = channel.recv_exit_status()
                if guarded:
                    # Never call BufferedFile.read(): it can wait for EOF after exit
                    # status, outside the live cancellation loop. Drain ready bytes only.
                    output, errors = bytearray(), bytearray()
                    for ready, receive, buffer, limit in (
                        (channel.recv_ready, channel.recv, output, 300000),
                        (channel.recv_stderr_ready, channel.recv_stderr, errors, 100000),
                    ):
                        while ready():
                            error = ssh_policy_error()
                            if (error and error != "paused") or time.monotonic() >= deadline:
                                channel.close()
                                return "", "Guarded SSH output cancelled", -125
                            chunk = receive(65536)
                            if not chunk:
                                break
                            buffer.extend(chunk)
                            if len(buffer) > limit:
                                channel.close()
                                return "", "Guarded SSH output limit exceeded", -126
                    channel.close()
                    out, err = output.decode("utf-8", errors="replace"), errors.decode("utf-8", errors="replace")
                else:
                    out = stdout.read().decode("utf-8", errors="replace")
                    err = stderr.read().decode("utf-8", errors="replace")

                # Remove sudo password echo from stderr
                if sudo and self.config.password in err:
                    err = err.replace(f"[sudo] password for {self.config.username}: ", "")

                logger.info(f"[SSH] Exit code: {exit_code}, stdout: {len(out)} bytes, stderr: {len(err)} bytes")
                return (out, err, exit_code)

            except paramiko.SSHException as e:
                logger.error("[SSH] Guarded execution failed" if guarded else f"[SSH] Execution error: {e}")
                self._connected = False
                return ("", "Guarded SSH execution failed" if guarded else f"SSH execution error: {e}", -1)
            except Exception as e:
                logger.error("[SSH] Guarded execution failed" if guarded else f"[SSH] Error: {e}")
                return ("", "Guarded SSH execution failed" if guarded else str(e), -1)

    def check_tool(self, tool_name: str) -> bool:
        """Check if a tool is available on the remote Kali VM."""
        reject_unreviewed_ssh_operation()
        if not self.connect():
            return False
        out, err, code = self.execute(f"which {tool_name}")
        return code == 0 and bool(out.strip())

    def get_remote_tools(self) -> dict[str, bool]:
        """Check availability of all common pentesting tools on Kali."""
        reject_unreviewed_ssh_operation()
        tools = [
            "nmap", "nikto", "gobuster", "feroxbuster", "whatweb",
            "sqlmap", "wpscan", "curl", "hydra", "john", "hashcat",
            "netcat", "enum4linux", "smbclient", "msfconsole", "searchsploit",
            "subfinder", "amass", "theHarvester", "dnsrecon", "whois",
            "waybackurls", "nuclei", "httpx",
        ]
        if not self.connect():
            return {t: False for t in tools}

        # Check all at once - each check is independent (separated by ;)
        checks = [f'which {t} >/dev/null 2>&1 && echo "{t}:YES" || echo "{t}:NO"' for t in tools]
        check_cmd = "; ".join(checks)
        out, _, code = self.execute(check_cmd, timeout=30)

        result = {}
        for line in out.strip().split("\n"):
            line = line.strip()
            if ":" in line:
                parts = line.split(":")
                name = parts[0]
                available = parts[-1].strip() == "YES"
                result[name] = available

        # Fill in any missing
        for t in tools:
            if t not in result:
                result[t] = False

        return result

    def test_connection(self) -> dict:
        """Test SSH connection and return system info."""
        reject_unreviewed_ssh_operation()
        if not self.connect():
            return {
                "connected": False,
                "error": "Could not establish SSH connection",
            }

        out, _, _ = self.execute("uname -a && cat /etc/os-release 2>/dev/null | head -5")
        tools = self.get_remote_tools()
        available_count = sum(1 for v in tools.values() if v)

        return {
            "connected": True,
            "host": f"{self.config.host}:{self.config.port}",
            "user": self.config.username,
            "system_info": out.strip(),
            "tools_available": available_count,
            "tools_total": len(tools),
            "tools": tools,
        }

    def upload_file(self, local_path: str, remote_path: str) -> bool:
        """Upload a file to the Kali VM via SFTP."""
        reject_unreviewed_ssh_operation()
        if not self.connect():
            return False
        try:
            sftp = self._client.open_sftp()
            sftp.put(local_path, remote_path)
            sftp.close()
            logger.info(f"[SSH] Uploaded {local_path} -> {remote_path}")
            return True
        except Exception as e:
            logger.error(f"[SSH] Upload failed: {e}")
            return False

    def download_file(self, remote_path: str, local_path: str) -> bool:
        """Download a file from the Kali VM via SFTP."""
        reject_unreviewed_ssh_operation()
        if not self.connect():
            return False
        try:
            sftp = self._client.open_sftp()
            sftp.get(remote_path, local_path)
            sftp.close()
            logger.info(f"[SSH] Downloaded {remote_path} -> {local_path}")
            return True
        except Exception as e:
            logger.error(f"[SSH] Download failed: {e}")
            return False

    def __del__(self):
        self.disconnect()


# Global singleton instance
ssh_executor = SSHExecutor()
