"""
Base tool wrapper with common functionality.
All pentesting tools inherit from this.
Supports both local execution and remote SSH execution on Kali Linux VM.
"""
import asyncio
import subprocess
import shutil
import logging
import time
import shlex
from typing import Optional
from dataclasses import dataclass
from agenticscanner.infra.guarded_curl import PolicyBlockedError, prepare_curl
from agenticscanner.infra.ssh_policy import ssh_command_access, ssh_policy_active
from agenticscanner.infra.execution_boundary import guarded_command_errors

logger = logging.getLogger(__name__)


@dataclass
class ToolResult:
    """Standardized result from a tool execution."""
    tool_name: str
    command: str
    stdout: str
    stderr: str
    return_code: int
    execution_time: float
    success: bool
    parsed_data: Optional[dict] = None
    remote: bool = False

    def summary(self) -> str:
        status = "SUCCESS" if self.success else "FAILED"
        location = " [KALI-SSH]" if self.remote else ""
        return (
            f"[{self.tool_name}]{location} {status} in {self.execution_time:.1f}s\n"
            f"Command: {self.command}\n"
            f"Output: {self.stdout[:2000]}{'...(truncated)' if len(self.stdout) > 2000 else ''}"
        )


def _get_ssh_executor():
    """Lazy import to avoid circular imports."""
    from agenticscanner.tools.ssh_executor import ssh_executor
    return ssh_executor


class BaseTool:
    """Base class for all pentesting tool wrappers.
    
    Automatically routes commands to remote Kali VM via SSH when configured,
    falls back to local execution otherwise.
    """

    name: str = "base_tool"
    description: str = "Base tool"
    binary_name: str = ""

    def __init__(self, request_guard=None):
        self._available: Optional[bool] = None
        self._remote_available: Optional[bool] = None
        self.request_guard = request_guard

    @property
    def is_available(self) -> bool:
        """Check if the tool is available (locally or remotely on Kali)."""
        if getattr(self, "request_guard", None) is not None or ssh_policy_active():
            raise PolicyBlockedError("availability_probe_unavailable")
        if self._available is None:
            # First check remote (Kali VM)
            ssh = _get_ssh_executor()
            if ssh.is_configured and ssh.connect():
                self._remote_available = ssh.check_tool(self.binary_name)
                if self._remote_available:
                    self._available = True
                    return True
            # Then check local
            self._available = shutil.which(self.binary_name) is not None
        return self._available

    @property
    def is_remote(self) -> bool:
        """Check if tool will execute on remote Kali VM."""
        if self._remote_available is None:
            _ = self.is_available  # triggers check
        return bool(self._remote_available)

    @guarded_command_errors
    def _run_command(
        self,
        cmd: list[str],
        timeout: int = 300,
        cwd: Optional[str] = None,
        sudo: bool = False,
    ) -> ToolResult:
        """Execute a command locally or on remote Kali VM.
        
        Automatically routes to SSH if Kali VM is configured and tool is available there.
        """
        guarded = getattr(self, "request_guard", None) is not None
        if not guarded and ssh_policy_active():
            raise PolicyBlockedError("unguarded_command_profile")
        if guarded:
            cmd = prepare_curl(cmd, self.request_guard, timeout=timeout, cwd=cwd, sudo=sudo)
        # The remote side is a shell: preserve the same argv semantics as local execution.
        cmd_str = shlex.join(cmd)
        display_command = "[policy-guarded curl]" if guarded else cmd_str
        logger.info("[%s] Running: %s", self.name, display_command)
        start = time.time()

        # Try remote execution on Kali VM first
        try:
            ssh = _get_ssh_executor()
        except Exception:
            if guarded:
                raise PolicyBlockedError("guarded_transport_unavailable") from None
            raise
        if ssh.is_configured:
            remote_cmd = cmd_str
            if cwd:
                remote_cmd = f"cd {shlex.quote(cwd)} && {cmd_str}"

            try:
                with ssh_command_access(self.request_guard if guarded else None, remote_cmd, timeout=timeout, sudo=sudo):
                    stdout, stderr, exit_code = ssh.execute(remote_cmd, timeout=timeout, sudo=sudo)
            except Exception:
                if guarded:
                    raise PolicyBlockedError("guarded_transport_failed") from None
                raise
            elapsed = time.time() - start
            if guarded and exit_code != 0:
                raise PolicyBlockedError("guarded_transport_failed")

            return ToolResult(
                tool_name=self.name,
                command=display_command,
                stdout=stdout,
                stderr=stderr,
                return_code=exit_code,
                execution_time=elapsed,
                success=exit_code == 0,
                remote=True,
            )

        # Fall back to local execution
        try:
            guard = self.request_guard
            if guard is not None:
                error = guard.continuation_error()
                if error:
                    raise PolicyBlockedError(error)
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, cwd=cwd)
                deadline = time.monotonic() + timeout
                while True:
                    error = guard.continuation_error()
                    remaining = deadline - time.monotonic()
                    if (error and error != "paused") or remaining <= 0:
                        if proc.poll() is None:
                            try:
                                proc.kill()
                            except ProcessLookupError:
                                pass
                        try:
                            proc.communicate(timeout=2)
                        except subprocess.TimeoutExpired:
                            raise PolicyBlockedError("guarded_transport_termination_unconfirmed") from None
                        reason = f"guarded_transport_cancelled:{error}" if error and error != "paused" else "guarded_transport_timeout"
                        raise PolicyBlockedError(reason)
                    try:
                        stdout, stderr = proc.communicate(timeout=min(remaining, 0.2))
                        break
                    except subprocess.TimeoutExpired:
                        continue
                error = guard.continuation_error()
                if error and error != "paused":
                    raise PolicyBlockedError(f"guarded_transport_cancelled:{error}")
                elapsed = time.time() - start
                if proc.returncode != 0:
                    raise PolicyBlockedError("guarded_transport_failed")
                return ToolResult(
                    tool_name=self.name, command=display_command, stdout=stdout, stderr=stderr,
                    return_code=proc.returncode, execution_time=elapsed, success=True,
                )
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                cwd=cwd,
            )
            elapsed = time.time() - start
            return ToolResult(
                tool_name=self.name,
                command=display_command,
                stdout=proc.stdout,
                stderr=proc.stderr,
                return_code=proc.returncode,
                execution_time=elapsed,
                success=proc.returncode == 0,
            )
        except PolicyBlockedError:
            raise
        except subprocess.TimeoutExpired:
            if guarded:
                raise PolicyBlockedError("guarded_transport_timeout") from None
            elapsed = time.time() - start
            return ToolResult(
                tool_name=self.name,
                command=cmd_str,
                stdout="",
                stderr=f"Command timed out after {timeout}s",
                return_code=-1,
                execution_time=elapsed,
                success=False,
            )
        except FileNotFoundError:
            if guarded:
                raise PolicyBlockedError("guarded_transport_unavailable") from None
            return ToolResult(
                tool_name=self.name,
                command=cmd_str,
                stdout="",
                stderr=f"{self.binary_name} not found. Install it or check PATH.",
                return_code=-1,
                execution_time=0,
                success=False,
            )
        except Exception as e:
            if guarded:
                raise PolicyBlockedError("guarded_transport_failed") from None
            elapsed = time.time() - start
            return ToolResult(
                tool_name=self.name,
                command=cmd_str,
                stdout="",
                stderr=str(e),
                return_code=-1,
                execution_time=elapsed,
                success=False,
            )

    async def _run_command_async(
        self,
        cmd: list[str],
        timeout: int = 300,
        cwd: Optional[str] = None,
    ) -> ToolResult:
        """Async version of command execution."""
        if getattr(self, "request_guard", None) is None and ssh_policy_active():
            raise PolicyBlockedError("unguarded_command_profile")
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, lambda: self._run_command(cmd, timeout, cwd)
        )
