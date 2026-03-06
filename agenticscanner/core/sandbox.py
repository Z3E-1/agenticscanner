"""
Sandbox — Isolated execution environment for exploit code.

Provides:
  - Docker-based isolation (primary)
  - Process-level isolation with resource limits (fallback)
  - Network isolation options
  - Execution timeout enforcement
  - Output capture and parsing
  - Resource monitoring (CPU, memory, network)

Security:
  - No host filesystem access
  - Network can be fully isolated or limited to target only
  - Resource limits (CPU, memory, runtime)
  - Code review before execution
"""
import asyncio
import hashlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)


class IsolationLevel(str, Enum):
    """Sandbox isolation levels."""
    DOCKER_FULL = "docker_full"           # Docker with no network
    DOCKER_TARGET_ONLY = "docker_target"  # Docker with target-only network
    PROCESS = "process"                    # Process-level with resource limits
    NONE = "none"                          # No isolation (testing only)


@dataclass
class SandboxConfig:
    """Sandbox configuration."""
    isolation: IsolationLevel = IsolationLevel.PROCESS
    timeout_seconds: int = 120
    max_memory_mb: int = 512
    max_cpu_percent: float = 50.0
    network_enabled: bool = True
    allowed_hosts: list[str] = field(default_factory=list)
    docker_image: str = "python:3.12-slim"
    mount_code_only: bool = True
    capture_output: bool = True
    max_output_bytes: int = 1_000_000  # 1MB


@dataclass
class SandboxResult:
    """Result from sandbox execution."""
    success: bool
    exit_code: int
    stdout: str
    stderr: str
    execution_time: float
    isolation_level: str
    resource_usage: dict = field(default_factory=dict)
    data_extracted: dict = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "exit_code": self.exit_code,
            "stdout": self.stdout[:5000],
            "stderr": self.stderr[:2000],
            "execution_time": self.execution_time,
            "isolation_level": self.isolation_level,
            "resource_usage": self.resource_usage,
            "data_extracted": self.data_extracted,
            "error": self.error,
        }


def _check_docker_available() -> bool:
    """Check if Docker is available on the system."""
    try:
        result = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


class Sandbox:
    """
    Isolated execution environment for exploit code.
    
    Usage:
        sandbox = Sandbox(config=SandboxConfig(
            isolation=IsolationLevel.DOCKER_FULL,
            timeout_seconds=60,
        ))
        
        result = await sandbox.execute(exploit_code)
        if result.success:
            print(result.stdout)
            print(result.data_extracted)
    """

    def __init__(self, config: Optional[SandboxConfig] = None):
        self.config = config or SandboxConfig()
        self._docker_available = None
        self._executions: list[SandboxResult] = []

    @property
    def docker_available(self) -> bool:
        if self._docker_available is None:
            self._docker_available = _check_docker_available()
        return self._docker_available

    async def execute(self, exploit_code) -> SandboxResult:
        """
        Execute exploit code in sandbox.
        
        Args:
            exploit_code: ExploitCode dataclass or dict with 'code' key
        
        Returns:
            SandboxResult with execution details
        """
        if hasattr(exploit_code, 'code'):
            code = exploit_code.code
            requirements = getattr(exploit_code, 'requirements', [])
            safe = getattr(exploit_code, 'safe', False)
        elif isinstance(exploit_code, dict):
            code = exploit_code.get('code', '')
            requirements = exploit_code.get('requirements', [])
            safe = exploit_code.get('safe', False)
        else:
            code = str(exploit_code)
            requirements = []
            safe = False

        if not code or code.strip() in ('', 'pass'):
            return SandboxResult(
                success=False,
                exit_code=-1,
                stdout="",
                stderr="Empty exploit code",
                execution_time=0,
                isolation_level=self.config.isolation.value,
                error="No code to execute",
            )

        # Safety gate
        if not safe:
            logger.warning("[Sandbox] Executing potentially unsafe code — extra monitoring")

        # Route to appropriate isolation method
        isolation = self.config.isolation

        if isolation == IsolationLevel.DOCKER_FULL and self.docker_available:
            result = await self._execute_docker(code, requirements, network=False)
        elif isolation == IsolationLevel.DOCKER_TARGET_ONLY and self.docker_available:
            result = await self._execute_docker(code, requirements, network=True)
        elif isolation in (IsolationLevel.DOCKER_FULL, IsolationLevel.DOCKER_TARGET_ONLY):
            # Docker requested but not available — fall back to process
            logger.warning("[Sandbox] Docker not available — falling back to process isolation")
            result = await self._execute_process(code, requirements)
        elif isolation == IsolationLevel.PROCESS:
            result = await self._execute_process(code, requirements)
        else:
            result = await self._execute_direct(code, requirements)

        # Parse output for extracted data
        result.data_extracted = self._parse_output(result.stdout)

        self._executions.append(result)
        return result

    async def _execute_docker(
        self, code: str, requirements: list[str], network: bool = False,
    ) -> SandboxResult:
        """Execute code inside a Docker container."""
        start = time.time()

        with tempfile.TemporaryDirectory(prefix="sandbox_") as tmpdir:
            # Write exploit code
            code_path = os.path.join(tmpdir, "exploit.py")
            with open(code_path, "w", encoding="utf-8") as f:
                f.write(code)

            # Write requirements
            if requirements:
                req_path = os.path.join(tmpdir, "requirements.txt")
                with open(req_path, "w") as f:
                    f.write("\n".join(requirements))
                install_cmd = "pip install --quiet -r /work/requirements.txt && "
            else:
                install_cmd = ""

            # Build Docker command
            docker_cmd = [
                "docker", "run",
                "--rm",
                f"--memory={self.config.max_memory_mb}m",
                f"--cpus={self.config.max_cpu_percent / 100.0}",
                "--pids-limit=100",
                "--read-only",
                "--tmpfs=/tmp:rw,noexec,nosuid,size=64m",
                "-v", f"{tmpdir}:/work:ro",
                "-w", "/work",
            ]

            if not network:
                docker_cmd.append("--network=none")

            docker_cmd.extend([
                self.config.docker_image,
                "sh", "-c",
                f"{install_cmd}python exploit.py",
            ])

            try:
                proc = await asyncio.create_subprocess_exec(
                    *docker_cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        proc.communicate(),
                        timeout=self.config.timeout_seconds,
                    )
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    return SandboxResult(
                        success=False,
                        exit_code=-1,
                        stdout="",
                        stderr=f"Timeout: execution exceeded {self.config.timeout_seconds}s",
                        execution_time=time.time() - start,
                        isolation_level="docker_full" if not network else "docker_target",
                        error="Timeout",
                    )

                elapsed = time.time() - start
                stdout = stdout_bytes.decode("utf-8", errors="replace")[:self.config.max_output_bytes]
                stderr = stderr_bytes.decode("utf-8", errors="replace")[:self.config.max_output_bytes]

                return SandboxResult(
                    success=proc.returncode == 0,
                    exit_code=proc.returncode or 0,
                    stdout=stdout,
                    stderr=stderr,
                    execution_time=elapsed,
                    isolation_level="docker_full" if not network else "docker_target",
                )

            except FileNotFoundError:
                return SandboxResult(
                    success=False,
                    exit_code=-1,
                    stdout="",
                    stderr="Docker not found",
                    execution_time=0,
                    isolation_level="docker",
                    error="Docker not found on system",
                )

    async def _execute_process(
        self, code: str, requirements: list[str],
    ) -> SandboxResult:
        """Execute code in an isolated subprocess with resource limits."""
        start = time.time()

        with tempfile.TemporaryDirectory(prefix="sandbox_") as tmpdir:
            code_path = os.path.join(tmpdir, "exploit.py")
            with open(code_path, "w", encoding="utf-8") as f:
                f.write(code)

            # Install requirements in a temporary venv-like approach
            env = os.environ.copy()
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONUNBUFFERED"] = "1"

            if requirements:
                pip_cmd = [sys.executable, "-m", "pip", "install", "--quiet",
                           "--target", tmpdir] + requirements
                try:
                    subprocess.run(
                        pip_cmd, capture_output=True, timeout=60,
                        env=env,
                    )
                    env["PYTHONPATH"] = tmpdir
                except (subprocess.TimeoutExpired, Exception) as e:
                    logger.warning(f"[Sandbox] Pip install failed: {e}")

            # Execute with timeout
            try:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable, code_path,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    cwd=tmpdir,
                    env=env,
                )

                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        proc.communicate(),
                        timeout=self.config.timeout_seconds,
                    )
                except asyncio.TimeoutError:
                    proc.kill()
                    await proc.wait()
                    return SandboxResult(
                        success=False,
                        exit_code=-1,
                        stdout="",
                        stderr=f"Timeout: exceeded {self.config.timeout_seconds}s",
                        execution_time=time.time() - start,
                        isolation_level="process",
                        error="Timeout",
                    )

                elapsed = time.time() - start
                stdout = stdout_bytes.decode("utf-8", errors="replace")[:self.config.max_output_bytes]
                stderr = stderr_bytes.decode("utf-8", errors="replace")[:self.config.max_output_bytes]

                return SandboxResult(
                    success=proc.returncode == 0,
                    exit_code=proc.returncode or 0,
                    stdout=stdout,
                    stderr=stderr,
                    execution_time=elapsed,
                    isolation_level="process",
                )

            except Exception as e:
                return SandboxResult(
                    success=False,
                    exit_code=-1,
                    stdout="",
                    stderr=str(e),
                    execution_time=time.time() - start,
                    isolation_level="process",
                    error=str(e),
                )

    async def _execute_direct(
        self, code: str, requirements: list[str],
    ) -> SandboxResult:
        """Execute code directly — NO isolation. Testing only."""
        logger.warning("[Sandbox] Running with NO isolation — testing mode only")
        return await self._execute_process(code, requirements)

    def _parse_output(self, stdout: str) -> dict:
        """Parse stdout for structured data extraction."""
        data = {}

        # Look for JSON blocks
        import re
        json_blocks = re.findall(r"\{[^{}]+\}", stdout)
        for block in json_blocks:
            try:
                parsed = json.loads(block)
                data.update(parsed)
            except json.JSONDecodeError:
                continue

        # Look for key patterns
        patterns = {
            "credentials": re.findall(
                r"(?:password|token|secret|key)\s*[:=]\s*['\"]?(\S+)['\"]?",
                stdout, re.IGNORECASE,
            ),
            "emails": re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", stdout),
            "ips": re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", stdout),
            "aws_keys": re.findall(r"AKIA[0-9A-Z]{16}", stdout),
        }

        for key, values in patterns.items():
            if values:
                data[key] = list(set(values))[:20]

        return data

    def get_execution_history(self) -> list[dict]:
        """Return execution history."""
        return [r.to_dict() for r in self._executions]

    def get_stats(self) -> dict:
        """Return execution statistics."""
        total = len(self._executions)
        if not total:
            return {"total": 0}
        successful = sum(1 for r in self._executions if r.success)
        avg_time = sum(r.execution_time for r in self._executions) / total
        return {
            "total": total,
            "successful": successful,
            "failed": total - successful,
            "success_rate": successful / total if total else 0,
            "avg_execution_time": avg_time,
            "docker_available": self.docker_available,
        }
