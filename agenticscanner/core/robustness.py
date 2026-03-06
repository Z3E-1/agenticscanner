"""
Robustness Hardening — Health monitoring, graceful degradation, circuit breakers,
state persistence, memory management, and retry strategies for the scanner.
"""
import gc
import json
import logging
import os
import psutil
import signal
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger(__name__)


# ═══════════════════ Circuit Breaker ═══════════════════

class CircuitState(Enum):
    CLOSED = "closed"           # Normal operation
    OPEN = "open"               # Failing, reject calls
    HALF_OPEN = "half_open"     # Testing recovery


@dataclass
class CircuitBreaker:
    """
    Circuit breaker pattern for external service calls.

    Prevents cascading failures by tracking errors and temporarily
    disabling calls to failing services.
    """
    name: str
    failure_threshold: int = 5
    recovery_timeout: float = 60.0      # Seconds before half-open
    half_open_max_calls: int = 2

    state: CircuitState = CircuitState.CLOSED
    failure_count: int = 0
    success_count: int = 0
    last_failure_time: float = 0.0
    _half_open_calls: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def can_execute(self) -> bool:
        """Check if execution is allowed."""
        with self._lock:
            if self.state == CircuitState.CLOSED:
                return True
            elif self.state == CircuitState.OPEN:
                if time.time() - self.last_failure_time >= self.recovery_timeout:
                    self.state = CircuitState.HALF_OPEN
                    self._half_open_calls = 0
                    logger.info(f"[CB:{self.name}] → HALF_OPEN")
                    return True
                return False
            else:  # HALF_OPEN
                return self._half_open_calls < self.half_open_max_calls

    def record_success(self):
        """Record a successful call."""
        with self._lock:
            self.success_count += 1
            if self.state == CircuitState.HALF_OPEN:
                self._half_open_calls += 1
                if self._half_open_calls >= self.half_open_max_calls:
                    self.state = CircuitState.CLOSED
                    self.failure_count = 0
                    logger.info(f"[CB:{self.name}] → CLOSED (recovered)")
            elif self.state == CircuitState.CLOSED:
                self.failure_count = max(0, self.failure_count - 1)

    def record_failure(self):
        """Record a failed call."""
        with self._lock:
            self.failure_count += 1
            self.last_failure_time = time.time()
            if self.state == CircuitState.HALF_OPEN:
                self.state = CircuitState.OPEN
                logger.warning(f"[CB:{self.name}] → OPEN (recovery failed)")
            elif self.failure_count >= self.failure_threshold:
                self.state = CircuitState.OPEN
                logger.warning(f"[CB:{self.name}] → OPEN ({self.failure_count} failures)")

    def execute(self, func: Callable, *args, **kwargs):
        """Execute function through circuit breaker."""
        if not self.can_execute():
            raise CircuitOpenError(f"Circuit breaker '{self.name}' is OPEN")

        try:
            result = func(*args, **kwargs)
            self.record_success()
            return result
        except Exception as e:
            self.record_failure()
            raise

    def reset(self):
        with self._lock:
            self.state = CircuitState.CLOSED
            self.failure_count = 0
            self.success_count = 0


class CircuitOpenError(Exception):
    """Raised when circuit breaker is open."""
    pass


class CircuitBreakerRegistry:
    """Central registry for all circuit breakers."""

    def __init__(self):
        self._breakers: dict[str, CircuitBreaker] = {}
        self._lock = threading.Lock()

    def get(self, name: str, **kwargs) -> CircuitBreaker:
        with self._lock:
            if name not in self._breakers:
                self._breakers[name] = CircuitBreaker(name=name, **kwargs)
            return self._breakers[name]

    def status(self) -> dict:
        return {
            name: {
                "state": cb.state.value,
                "failures": cb.failure_count,
                "successes": cb.success_count,
            }
            for name, cb in self._breakers.items()
        }

    def reset_all(self):
        for cb in self._breakers.values():
            cb.reset()


# Global registry
circuit_registry = CircuitBreakerRegistry()


# ═══════════════════ Health Monitor ═══════════════════

@dataclass
class HealthStatus:
    healthy: bool
    timestamp: str
    uptime_seconds: float
    memory_mb: float
    memory_percent: float
    cpu_percent: float
    ssh_connected: bool
    active_scans: int
    circuit_breakers: dict
    warnings: list[str] = field(default_factory=list)


class HealthMonitor:
    """
    Monitor system health: memory, CPU, SSH connectivity, scan status.
    Triggers graceful degradation when resources are constrained.
    """

    MEMORY_WARNING_MB = 1024        # 1 GB
    MEMORY_CRITICAL_MB = 512        # 512 MB
    CPU_WARNING_PERCENT = 85
    CHECK_INTERVAL = 30             # seconds

    def __init__(self):
        self._start_time = time.time()
        self._active_scans = 0
        self._degraded = False
        self._monitor_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._callbacks: list[Callable] = []

    def start(self):
        """Start background health monitoring."""
        if self._monitor_thread and self._monitor_thread.is_alive():
            return
        self._stop_event.clear()
        self._monitor_thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="health-monitor"
        )
        self._monitor_thread.start()
        logger.info("[Health] Monitor started")

    def stop(self):
        self._stop_event.set()
        if self._monitor_thread:
            self._monitor_thread.join(timeout=5)
        logger.info("[Health] Monitor stopped")

    def on_degradation(self, callback: Callable):
        """Register callback for degradation events."""
        self._callbacks.append(callback)

    def check(self) -> HealthStatus:
        """Run a full health check."""
        proc = psutil.Process()
        mem_info = proc.memory_info()
        mem_mb = mem_info.rss / (1024 * 1024)
        mem_percent = proc.memory_percent()
        cpu = proc.cpu_percent(interval=0.1)

        ssh_ok = self._check_ssh()
        warnings = []

        if mem_mb > self.MEMORY_CRITICAL_MB * 2:
            warnings.append(f"High memory: {mem_mb:.0f} MB")
        if cpu > self.CPU_WARNING_PERCENT:
            warnings.append(f"High CPU: {cpu:.1f}%")
        if not ssh_ok:
            warnings.append("SSH connection unavailable")

        available_mem = psutil.virtual_memory().available / (1024 * 1024)
        if available_mem < self.MEMORY_CRITICAL_MB:
            warnings.append(f"Low system memory: {available_mem:.0f} MB available")

        return HealthStatus(
            healthy=len(warnings) == 0,
            timestamp=datetime.utcnow().isoformat(),
            uptime_seconds=time.time() - self._start_time,
            memory_mb=mem_mb,
            memory_percent=mem_percent,
            cpu_percent=cpu,
            ssh_connected=ssh_ok,
            active_scans=self._active_scans,
            circuit_breakers=circuit_registry.status(),
            warnings=warnings,
        )

    def register_scan_start(self):
        self._active_scans += 1

    def register_scan_end(self):
        self._active_scans = max(0, self._active_scans - 1)

    @property
    def is_degraded(self) -> bool:
        return self._degraded

    def _monitor_loop(self):
        while not self._stop_event.is_set():
            try:
                status = self.check()

                # Check for degradation
                available_mem = psutil.virtual_memory().available / (1024 * 1024)
                was_degraded = self._degraded

                if available_mem < self.MEMORY_CRITICAL_MB:
                    self._degraded = True
                    self._trigger_gc()
                    logger.warning(f"[Health] DEGRADED — low memory ({available_mem:.0f} MB)")
                elif status.cpu_percent > 95:
                    self._degraded = True
                    logger.warning(f"[Health] DEGRADED — high CPU ({status.cpu_percent:.1f}%)")
                else:
                    self._degraded = False

                if self._degraded and not was_degraded:
                    for cb in self._callbacks:
                        try:
                            cb(status)
                        except Exception:
                            pass

                if status.warnings:
                    logger.warning(f"[Health] Warnings: {', '.join(status.warnings)}")

            except Exception as e:
                logger.error(f"[Health] Monitor error: {e}")

            self._stop_event.wait(self.CHECK_INTERVAL)

    def _check_ssh(self) -> bool:
        try:
            from agenticscanner.tools.ssh_executor import ssh_executor
            return ssh_executor.is_configured and ssh_executor._pool._connections[0].is_connected if ssh_executor._pool._connections else False
        except Exception:
            return False

    @staticmethod
    def _trigger_gc():
        collected = gc.collect()
        logger.info(f"[Health] GC collected {collected} objects")


# ═══════════════════ Retry Strategy ═══════════════════

class RetryStrategy:
    """
    Configurable retry with exponential backoff, jitter, and max attempts.
    """

    def __init__(
        self,
        max_attempts: int = 3,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        exponential_base: float = 2.0,
        jitter: bool = True,
        retryable_exceptions: tuple = (Exception,),
    ):
        self.max_attempts = max_attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.exponential_base = exponential_base
        self.jitter = jitter
        self.retryable_exceptions = retryable_exceptions

    def execute(self, func: Callable, *args, **kwargs):
        """Execute function with retry logic."""
        last_exception = None

        for attempt in range(1, self.max_attempts + 1):
            try:
                return func(*args, **kwargs)
            except self.retryable_exceptions as e:
                last_exception = e
                if attempt == self.max_attempts:
                    break

                delay = self._calculate_delay(attempt)
                logger.warning(
                    f"[Retry] Attempt {attempt}/{self.max_attempts} failed: {e}. "
                    f"Retrying in {delay:.1f}s"
                )
                time.sleep(delay)

        raise last_exception

    def _calculate_delay(self, attempt: int) -> float:
        delay = self.base_delay * (self.exponential_base ** (attempt - 1))
        delay = min(delay, self.max_delay)
        if self.jitter:
            import random
            delay *= (0.5 + random.random())
        return delay


# ═══════════════════ Graceful Shutdown ═══════════════════

class GracefulShutdown:
    """
    Handle graceful shutdown on SIGINT/SIGTERM.
    Saves scan state, closes connections, generates partial reports.
    """

    def __init__(self):
        self._shutdown_requested = False
        self._cleanup_handlers: list[Callable] = []
        self._scan_state_path: Optional[str] = None
        self._lock = threading.Lock()

    def install(self):
        """Install signal handlers."""
        signal.signal(signal.SIGINT, self._handle_signal)
        if sys.platform != "win32":
            signal.signal(signal.SIGTERM, self._handle_signal)
        logger.info("[Shutdown] Graceful shutdown handlers installed")

    def register_cleanup(self, handler: Callable):
        self._cleanup_handlers.append(handler)

    def set_state_path(self, path: str):
        self._scan_state_path = path

    @property
    def should_stop(self) -> bool:
        return self._shutdown_requested

    def _handle_signal(self, signum, frame):
        with self._lock:
            if self._shutdown_requested:
                logger.warning("[Shutdown] Forced shutdown!")
                sys.exit(1)

            self._shutdown_requested = True
            logger.info(f"[Shutdown] Signal {signum} received — starting graceful shutdown")

        self._run_cleanup()

    def _run_cleanup(self):
        for handler in self._cleanup_handlers:
            try:
                handler()
            except Exception as e:
                logger.error(f"[Shutdown] Cleanup error: {e}")

        logger.info("[Shutdown] Cleanup complete")

    def save_checkpoint(self, state: dict):
        """Save current scan state for resume."""
        if not self._scan_state_path:
            return

        path = Path(self._scan_state_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        checkpoint = {
            "timestamp": datetime.utcnow().isoformat(),
            "partial": True,
            "state": state,
        }

        with open(path, "w") as f:
            json.dump(checkpoint, f, indent=2, default=str)
        logger.info(f"[Shutdown] Checkpoint saved to {path}")


# ═══════════════════ Memory Monitor ═══════════════════

class MemoryGuard:
    """
    Track and limit memory usage per scan component.
    Auto-evicts caches when memory pressure is high.
    """

    def __init__(self, max_memory_mb: float = 2048):
        self.max_memory_mb = max_memory_mb
        self._caches: dict[str, dict] = {}
        self._lock = threading.Lock()

    def register_cache(self, name: str, cache: dict):
        """Register a cache dict for eviction."""
        with self._lock:
            self._caches[name] = cache

    def check_and_evict(self) -> bool:
        """Check memory and evict caches if needed. Returns True if evicted."""
        current_mb = psutil.Process().memory_info().rss / (1024 * 1024)

        if current_mb < self.max_memory_mb * 0.8:
            return False

        logger.warning(f"[MemGuard] High memory: {current_mb:.0f} MB / {self.max_memory_mb:.0f} MB")

        with self._lock:
            for name, cache in sorted(self._caches.items(), key=lambda x: len(x[1]), reverse=True):
                if not cache:
                    continue
                size_before = len(cache)
                # Evict oldest half
                keys = list(cache.keys())[:len(cache) // 2]
                for k in keys:
                    del cache[k]
                logger.info(f"[MemGuard] Evicted {size_before - len(cache)} entries from '{name}'")

        gc.collect()
        after_mb = psutil.Process().memory_info().rss / (1024 * 1024)
        logger.info(f"[MemGuard] Memory after eviction: {after_mb:.0f} MB")
        return True

    def get_usage(self) -> dict:
        proc = psutil.Process()
        mem = proc.memory_info()
        return {
            "rss_mb": mem.rss / (1024 * 1024),
            "vms_mb": mem.vms / (1024 * 1024),
            "percent": proc.memory_percent(),
            "limit_mb": self.max_memory_mb,
            "caches": {name: len(cache) for name, cache in self._caches.items()},
        }


# ═══════════════════ Error Collector ═══════════════════

@dataclass
class ErrorRecord:
    timestamp: str
    component: str
    error_type: str
    message: str
    traceback: str = ""
    context: dict = field(default_factory=dict)


class ErrorCollector:
    """Central error recording for post-scan analysis."""

    def __init__(self, max_errors: int = 500):
        self._errors: list[ErrorRecord] = []
        self._max = max_errors
        self._lock = threading.Lock()

    def record(self, component: str, error: Exception, context: dict = None):
        with self._lock:
            record = ErrorRecord(
                timestamp=datetime.utcnow().isoformat(),
                component=component,
                error_type=type(error).__name__,
                message=str(error),
                traceback=traceback.format_exc(),
                context=context or {},
            )
            self._errors.append(record)
            if len(self._errors) > self._max:
                self._errors = self._errors[-self._max:]

    @property
    def error_count(self) -> int:
        return len(self._errors)

    def get_errors(self, component: str = None) -> list[ErrorRecord]:
        with self._lock:
            if component:
                return [e for e in self._errors if e.component == component]
            return list(self._errors)

    def summary(self) -> dict:
        by_component: dict[str, int] = {}
        by_type: dict[str, int] = {}
        for e in self._errors:
            by_component[e.component] = by_component.get(e.component, 0) + 1
            by_type[e.error_type] = by_type.get(e.error_type, 0) + 1
        return {
            "total_errors": len(self._errors),
            "by_component": by_component,
            "by_type": by_type,
        }

    def to_json(self) -> str:
        return json.dumps([
            {
                "timestamp": e.timestamp,
                "component": e.component,
                "error_type": e.error_type,
                "message": e.message,
                "context": e.context,
            }
            for e in self._errors
        ], indent=2)


# ═══════════════════ Singletons ═══════════════════

health_monitor = HealthMonitor()
memory_guard = MemoryGuard()
error_collector = ErrorCollector()
graceful_shutdown = GracefulShutdown()
