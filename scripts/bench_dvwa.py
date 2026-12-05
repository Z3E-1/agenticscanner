"""Repeatable authorized DVWA regression matrix.

This is a lab harness only. It does not add DVWA-specific routing to the scanner.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit, urlunsplit


ROOT = Path(__file__).resolve().parents[1]
LEVELS = ("low", "medium", "high", "impossible")
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9


def endpoint(base_url: str, path: str) -> str:
    parts = urlsplit(base_url)
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def target_endpoint(base_url: str, target_path: str) -> str:
    base = urlsplit(base_url)
    target = urlsplit(target_path)
    path = target.path or "/"
    return urlunsplit((base.scheme, base.netloc, path, target.query, ""))


def newest_report(output_dir: Path) -> Path | None:
    reports = sorted(output_dir.glob("agentic_report_*.json"), key=lambda path: path.stat().st_mtime)
    return reports[-1] if reports else None


def attach_windows_job(process) -> object | None:
    """Put the scan and every descendant browser/tool into one killable Windows Job."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class BasicLimits(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", BasicLimits),
            ("IoInfo", IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    limits = ExtendedLimits()
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel32.SetInformationJobObject(
        job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        ctypes.byref(limits), ctypes.sizeof(limits),
    ):
        kernel32.CloseHandle(job)
        raise ctypes.WinError(ctypes.get_last_error())
    if not kernel32.AssignProcessToJobObject(job, int(process._handle)):
        kernel32.CloseHandle(job)
        raise ctypes.WinError(ctypes.get_last_error())
    return job


def terminate_process_tree(process, job=None) -> None:
    if os.name == "nt" and job is not None:
        import ctypes
        ctypes.WinDLL("kernel32", use_last_error=True).TerminateJobObject(job, 1)
    elif os.name != "nt":
        os.killpg(process.pid, signal.SIGKILL)
    else:
        process.kill()
    process.wait()


def run_level(args: argparse.Namespace, level: str) -> dict:
    output_dir = Path(args.output_root) / level
    output_dir.mkdir(parents=True, exist_ok=True)
    log_path = output_dir / "console.log"
    command = [
        sys.executable,
        "-m",
        "agenticscanner.cli",
        "scan",
        target_endpoint(args.base_url, args.target_path),
        "--iterations",
        str(args.iterations),
        "--provider",
        args.provider,
        "--profile",
        args.profile,
        "--login-url",
        endpoint(args.base_url, "/login.php"),
        "--login-verify-url",
        endpoint(args.base_url, "/index.php"),
        "--login-user",
        args.username,
        "--login-pass",
        args.password,
        "--login-user-field",
        "username",
        "--login-pass-field",
        "password",
        "--login-success-marker",
        args.success_marker,
        "--cookies",
        f"security={level}",
        "--language",
        args.language,
        "--output",
        str(output_dir),
        "--session",
        f"dvwa-bench-{level}",
        "--yes",
        "--legacy",
    ]
    print(f"\n== {level.upper()} ==")
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            env={
                **os.environ,
                "LM_FULL_OUTPUT": "false",
                "REPORT_SUMMARY_TIMEOUT": "15",
                "WEB_AUDIT_AUTORUN_TIMEOUT": "300",
                "EXPLOIT_ATTEMPTS": "1",
                "EXPLOIT_CALL_TIMEOUT_S": "45",
                "API_AUTORUN": "false",
                "RECON_AUTORUN": "false",
            },
            start_new_session=(os.name != "nt"),
        )
        try:
            job = attach_windows_job(process)
        except Exception:
            terminate_process_tree(process)
            raise
        try:
            return_code = process.wait(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            terminate_process_tree(process, job)
            return {
                "level": level, "ok": False, "exit_code": 124,
                "report": "", "error": f"scan exceeded {args.timeout}s; see {log_path}",
            }
        finally:
            if job is not None:
                import ctypes
                ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(job)
    report_path = newest_report(output_dir)
    if return_code != 0 or report_path is None:
        return {
            "level": level, "ok": False, "exit_code": return_code,
            "report": str(report_path or ""), "error": f"no report; see {log_path}",
        }
    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("findings") or []
    confirmed = [
        finding for finding in findings
        if finding.get("finding_class") == "confirmed-exploit"
        or (finding.get("verified") and finding.get("exploitable"))
    ]
    injection_categories = {"sqli", "sql_injection", "xss", "lfi", "ssti",
                            "rce", "command_injection", "cmdi", "ssrf", "xxe", "csrf"}
    confirmed_injectables = [
        finding for finding in confirmed
        if str(finding.get("category") or "").lower() in injection_categories
    ]
    categories = sorted({
        str(finding.get("category") or "").lower() for finding in confirmed_injectables
    })
    return {
        "level": level,
        "ok": True,
        "exit_code": return_code,
        "report": str(report_path),
        "interrupted": bool(report.get("interrupted")),
        "finding_total": len(findings),
        "confirmed_exploit": len(confirmed),
        "confirmed_injectables": len(confirmed_injectables),
        "categories": categories,
        "actions": report.get("action_log") or [],
    }


def evaluate(rows: list[dict]) -> list[str]:
    failures = []
    by_level = {row["level"]: row for row in rows}
    for row in rows:
        if not row["ok"] or row.get("interrupted"):
            failures.append(f"{row['level']}: scan/report incomplete")
    low = by_level.get("low") or {}
    if not any(category == "sqli" for category in low.get("categories", [])):
        failures.append("low: expected a proven SQLi finding")
    impossible = by_level.get("impossible") or {}
    if impossible.get("confirmed_injectables", 0):
        failures.append("impossible: confirmed injectable false positive")
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the authorized four-level DVWA regression matrix")
    parser.add_argument("--base-url", default=os.getenv("DVWA_BASE_URL", "http://192.168.190.131:8080/"))
    parser.add_argument(
        "--target-path",
        default=os.getenv(
            "DVWA_TARGET_PATH",
            "/vulnerabilities/sqli/?id=1&Submit=Submit",
        ),
    )
    parser.add_argument("--username", default=os.getenv("DVWA_USER", "smithy"))
    parser.add_argument("--password", default=os.getenv("DVWA_PASSWORD", "password"))
    parser.add_argument("--success-marker", default="Logout")
    parser.add_argument("--provider", default=os.getenv("DVWA_PROVIDER", "lmstudio"))
    parser.add_argument("--profile", default=os.getenv("DVWA_PROFILE", "deep"))
    parser.add_argument("--language", default="tr")
    parser.add_argument("--iterations", type=int, default=int(os.getenv("DVWA_ITERATIONS", "30")))
    parser.add_argument("--timeout", type=int, default=int(os.getenv("DVWA_TIMEOUT_S", "1200")))
    parser.add_argument("--level-gap", type=int, default=int(os.getenv("DVWA_LEVEL_GAP_S", "20")))
    parser.add_argument("--output-root", default=str(ROOT / "reports" / "dvwa-bench"))
    args = parser.parse_args()

    rows = []
    for index, level in enumerate(LEVELS):
        rows.append(run_level(args, level))
        if index < len(LEVELS) - 1 and args.level_gap > 0:
            print(f"Cooling down {args.level_gap}s before next level...")
            time.sleep(args.level_gap)
    print("\nLEVEL | OK | FINDINGS | CONFIRMED | INJECTABLE | CATEGORIES")
    for row in rows:
        print(f"{row['level']:10} | {str(row.get('ok')):5} | "
              f"{row.get('finding_total', 0):8} | {row.get('confirmed_exploit', 0):9} | "
              f"{row.get('confirmed_injectables', 0):10} | {','.join(row.get('categories', [])) or '-'}")
    failures = evaluate(rows)
    matrix_path = Path(args.output_root) / "matrix.json"
    matrix_path.parent.mkdir(parents=True, exist_ok=True)
    matrix_path.write_text(json.dumps({
        "base_url": args.base_url, "rows": rows, "failures": failures,
    }, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nMatrix: {matrix_path}")
    if failures:
        print("\nFAILURES:")
        for failure in failures:
            print(f" - {failure}")
        return 1
    print("\nPASS: low exploit proof and impossible-level false-positive gate succeeded.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
