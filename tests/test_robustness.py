"""
Tests for Robustness Hardening — Circuit breaker, health monitor, retry, shutdown, memory guard.
"""
import json
import time
import threading
import pytest
from unittest.mock import patch, MagicMock


# ═══════════ Circuit Breaker Tests ═══════════

class TestCircuitBreaker:
    def test_initial_state_closed(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test")
        assert cb.state == CircuitState.CLOSED
        assert cb.can_execute() is True

    def test_opens_after_threshold(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test", failure_threshold=3)
        for _ in range(3):
            cb.record_failure()
        assert cb.state == CircuitState.OPEN
        assert cb.can_execute() is False

    def test_stays_closed_below_threshold(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test", failure_threshold=5)
        for _ in range(4):
            cb.record_failure()
        assert cb.state == CircuitState.CLOSED
        assert cb.can_execute() is True

    def test_half_open_after_timeout(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test", failure_threshold=2, recovery_timeout=0.1)
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitState.OPEN
        time.sleep(0.15)
        assert cb.can_execute() is True
        assert cb.state == CircuitState.HALF_OPEN

    def test_recover_from_half_open(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test", failure_threshold=2, recovery_timeout=0.1, half_open_max_calls=2)
        cb.record_failure()
        cb.record_failure()
        time.sleep(0.15)
        cb.can_execute()  # transition to half_open
        cb.record_success()
        cb.record_success()
        assert cb.state == CircuitState.CLOSED

    def test_execute_success(self):
        from agenticscanner.core.robustness import CircuitBreaker
        cb = CircuitBreaker(name="test")
        result = cb.execute(lambda x: x * 2, 5)
        assert result == 10
        assert cb.success_count == 1

    def test_execute_failure(self):
        from agenticscanner.core.robustness import CircuitBreaker
        cb = CircuitBreaker(name="test")
        with pytest.raises(ValueError):
            cb.execute(lambda: (_ for _ in ()).throw(ValueError("fail")))
        assert cb.failure_count == 1

    def test_execute_when_open_raises(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitOpenError
        cb = CircuitBreaker(name="test", failure_threshold=1)
        cb.record_failure()
        with pytest.raises(CircuitOpenError):
            cb.execute(lambda: True)

    def test_reset(self):
        from agenticscanner.core.robustness import CircuitBreaker, CircuitState
        cb = CircuitBreaker(name="test", failure_threshold=2)
        cb.record_failure()
        cb.record_failure()
        assert cb.state == CircuitState.OPEN
        cb.reset()
        assert cb.state == CircuitState.CLOSED
        assert cb.failure_count == 0


class TestCircuitBreakerRegistry:
    def test_get_creates(self):
        from agenticscanner.core.robustness import CircuitBreakerRegistry
        reg = CircuitBreakerRegistry()
        cb = reg.get("ssh")
        assert cb.name == "ssh"

    def test_get_returns_same(self):
        from agenticscanner.core.robustness import CircuitBreakerRegistry
        reg = CircuitBreakerRegistry()
        cb1 = reg.get("api")
        cb2 = reg.get("api")
        assert cb1 is cb2

    def test_status(self):
        from agenticscanner.core.robustness import CircuitBreakerRegistry
        reg = CircuitBreakerRegistry()
        reg.get("svc1")
        reg.get("svc2")
        status = reg.status()
        assert "svc1" in status
        assert "svc2" in status

    def test_reset_all(self):
        from agenticscanner.core.robustness import CircuitBreakerRegistry
        reg = CircuitBreakerRegistry()
        cb = reg.get("test", failure_threshold=1)
        cb.record_failure()
        reg.reset_all()
        assert cb.can_execute() is True


# ═══════════ Retry Strategy Tests ═══════════

class TestRetryStrategy:
    def test_success_no_retry(self):
        from agenticscanner.core.robustness import RetryStrategy
        rs = RetryStrategy(max_attempts=3)
        call_count = 0

        def success():
            nonlocal call_count
            call_count += 1
            return "ok"

        result = rs.execute(success)
        assert result == "ok"
        assert call_count == 1

    def test_retries_on_failure(self):
        from agenticscanner.core.robustness import RetryStrategy
        rs = RetryStrategy(max_attempts=3, base_delay=0.01)
        call_count = 0

        def fail_twice():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ConnectionError("fail")
            return "recovered"

        result = rs.execute(fail_twice)
        assert result == "recovered"
        assert call_count == 3

    def test_raises_after_max_attempts(self):
        from agenticscanner.core.robustness import RetryStrategy
        rs = RetryStrategy(max_attempts=2, base_delay=0.01)

        with pytest.raises(ValueError):
            rs.execute(lambda: (_ for _ in ()).throw(ValueError("always fail")))

    def test_delay_calculation(self):
        from agenticscanner.core.robustness import RetryStrategy
        rs = RetryStrategy(base_delay=1.0, exponential_base=2.0, jitter=False)
        assert rs._calculate_delay(1) == 1.0
        assert rs._calculate_delay(2) == 2.0
        assert rs._calculate_delay(3) == 4.0

    def test_max_delay_cap(self):
        from agenticscanner.core.robustness import RetryStrategy
        rs = RetryStrategy(base_delay=10.0, max_delay=30.0, jitter=False)
        assert rs._calculate_delay(5) == 30.0


# ═══════════ Graceful Shutdown Tests ═══════════

class TestGracefulShutdown:
    def test_creation(self):
        from agenticscanner.core.robustness import GracefulShutdown
        gs = GracefulShutdown()
        assert gs.should_stop is False

    def test_register_cleanup(self):
        from agenticscanner.core.robustness import GracefulShutdown
        gs = GracefulShutdown()
        cleanup_called = []
        gs.register_cleanup(lambda: cleanup_called.append(True))
        gs._run_cleanup()
        assert len(cleanup_called) == 1

    def test_save_checkpoint(self, tmp_path):
        from agenticscanner.core.robustness import GracefulShutdown
        gs = GracefulShutdown()
        path = str(tmp_path / "checkpoint.json")
        gs.set_state_path(path)
        gs.save_checkpoint({"findings": [1, 2, 3], "phase": "exploit"})
        import json
        with open(path) as f:
            data = json.load(f)
        assert data["partial"] is True
        assert data["state"]["phase"] == "exploit"


# ═══════════ Memory Guard Tests ═══════════

class TestMemoryGuard:
    def test_creation(self):
        from agenticscanner.core.robustness import MemoryGuard
        mg = MemoryGuard(max_memory_mb=1024)
        assert mg.max_memory_mb == 1024

    def test_register_cache(self):
        from agenticscanner.core.robustness import MemoryGuard
        mg = MemoryGuard()
        cache = {"a": 1, "b": 2}
        mg.register_cache("test_cache", cache)
        assert "test_cache" in mg._caches

    def test_get_usage(self):
        from agenticscanner.core.robustness import MemoryGuard
        mg = MemoryGuard(max_memory_mb=2048)
        usage = mg.get_usage()
        assert "rss_mb" in usage
        assert "vms_mb" in usage
        assert "limit_mb" in usage
        assert usage["limit_mb"] == 2048


# ═══════════ Error Collector Tests ═══════════

class TestErrorCollector:
    def test_creation(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector()
        assert ec.error_count == 0

    def test_record(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector()
        ec.record("scanner", ValueError("test error"), {"target": "example.com"})
        assert ec.error_count == 1

    def test_filter_by_component(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector()
        ec.record("scanner", ValueError("err1"))
        ec.record("ssh", ConnectionError("err2"))
        ec.record("scanner", ValueError("err3"))
        scanner_errors = ec.get_errors("scanner")
        assert len(scanner_errors) == 2

    def test_summary(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector()
        ec.record("scanner", ValueError("e1"))
        ec.record("scanner", TypeError("e2"))
        ec.record("ssh", ConnectionError("e3"))
        summary = ec.summary()
        assert summary["total_errors"] == 3
        assert summary["by_component"]["scanner"] == 2
        assert summary["by_type"]["ValueError"] == 1
        assert summary["by_type"]["TypeError"] == 1

    def test_max_errors_eviction(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector(max_errors=5)
        for i in range(10):
            ec.record("test", ValueError(f"error {i}"))
        assert ec.error_count == 5
        # Should keep the last 5
        errors = ec.get_errors()
        assert "error 9" in errors[-1].message

    def test_to_json(self):
        from agenticscanner.core.robustness import ErrorCollector
        ec = ErrorCollector()
        ec.record("test", ValueError("json test"))
        result = json.loads(ec.to_json())
        assert len(result) == 1
        assert result[0]["error_type"] == "ValueError"


# ═══════════ Health Monitor Tests ═══════════

class TestHealthMonitor:
    def test_creation(self):
        from agenticscanner.core.robustness import HealthMonitor
        hm = HealthMonitor()
        assert hm.is_degraded is False

    def test_check(self):
        from agenticscanner.core.robustness import HealthMonitor
        hm = HealthMonitor()
        status = hm.check()
        assert status.memory_mb > 0
        assert status.uptime_seconds >= 0
        assert isinstance(status.healthy, bool)

    def test_scan_tracking(self):
        from agenticscanner.core.robustness import HealthMonitor
        hm = HealthMonitor()
        hm.register_scan_start()
        assert hm._active_scans == 1
        hm.register_scan_start()
        assert hm._active_scans == 2
        hm.register_scan_end()
        assert hm._active_scans == 1
        hm.register_scan_end()
        assert hm._active_scans == 0
        hm.register_scan_end()  # Shouldn't go below 0
        assert hm._active_scans == 0
