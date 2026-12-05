import importlib.util
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("bench_dvwa", ROOT / "scripts" / "bench_dvwa.py")
BENCH = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(BENCH)


def test_bench_endpoints_keep_origin_only():
    assert BENCH.endpoint(
        "http://192.168.1.2:8080/path?id=1", "/login.php"
    ) == "http://192.168.1.2:8080/login.php"
    assert BENCH.target_endpoint(
        "http://192.168.1.2:8080/", "/vulnerabilities/sqli/?id=1&Submit=Submit"
    ) == "http://192.168.1.2:8080/vulnerabilities/sqli/?id=1&Submit=Submit"


def test_bench_requires_low_proof_and_impossible_true_negative():
    rows = [
        {"level": "low", "ok": True, "interrupted": False,
         "categories": ["sqli"], "confirmed_injectables": 1},
        {"level": "medium", "ok": True, "interrupted": False,
         "categories": [], "confirmed_injectables": 0},
        {"level": "high", "ok": True, "interrupted": False,
         "categories": [], "confirmed_injectables": 0},
        {"level": "impossible", "ok": True, "interrupted": False,
         "categories": [], "confirmed_injectables": 0},
    ]
    assert BENCH.evaluate(rows) == []

    rows[0]["categories"] = []
    rows[-1]["categories"] = ["xss"]
    rows[-1]["confirmed_injectables"] = 1
    failures = BENCH.evaluate(rows)
    assert "low: expected a proven SQLi finding" in failures
    assert "impossible: confirmed injectable false positive" in failures


def test_windows_benchmark_process_can_be_attached_to_job():
    if os.name != "nt":
        return
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(1)"])
    job = BENCH.attach_windows_job(process)
    try:
        BENCH.terminate_process_tree(process, job)
        assert process.returncode is not None
    finally:
        import ctypes
        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(job)
