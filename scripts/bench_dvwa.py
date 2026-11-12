"""Run the scanner against all four security levels of an authorized DVWA lab."""

import argparse
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit
from uuid import uuid4

import httpx

from agenticscanner.scanners.web_audit import parse_links_and_forms


LEVELS = ("low", "medium", "high", "impossible")
INJECTABLE = {
    "sqli", "sql_injection", "xss", "rce", "cmdi", "command_injection",
    "lfi", "rfi", "file_upload", "csrf",
}


def login_form(url, html):
    _, forms = parse_links_and_forms(url, html)
    for form in forms:
        if form.method != "POST" or form.content_type != "form":
            continue
        fields = parse_qsl(form.body or "", keep_blank_values=True)
        if {"username", "password"}.issubset(name for name, _ in fields):
            return form.url, fields
    return None


def authenticate(client, base, level, username, password):
    login = urljoin(base, "login.php")
    protected = urljoin(base, "vulnerabilities/sqli/")
    page = client.get(login)
    page.raise_for_status()
    form = login_form(login, page.text)
    if not form:
        raise ValueError("DVWA login form was not found")
    action, fields = form
    if urlsplit(action)[:2] != urlsplit(base)[:2]:
        raise ValueError("Login form points to another origin")
    credentials = {"username": username, "password": password}
    body = urlencode([(name, credentials.get(name, value)) for name, value in fields])
    result = client.post(action, content=body,
                         headers={"Content-Type": "application/x-www-form-urlencoded"})
    if result.status_code not in (200, 302, 303):
        raise ValueError(f"DVWA login returned HTTP {result.status_code}")
    session = client.cookies.get("PHPSESSID")
    if not session or any(not char.isascii() or not (char.isalnum() or char in ",-") for char in session):
        raise ValueError("DVWA did not return a valid session ID")
    cookies = f"PHPSESSID={session}; security={level}"
    check = client.get(protected, headers={"Cookie": cookies})
    if check.status_code != 200 or login_form(protected, check.text):
        raise ValueError("DVWA session could not access the protected SQLi page")
    return cookies


def summarize(report):
    findings = report["findings"]
    classes = Counter(f["category"] for f in findings
                      if f.get("verified") is True and f.get("category") in INJECTABLE)
    return {
        "findings": len(findings),
        "confirmed": sum(classes.values()),
        "confirmed_classes": dict(classes),
        "actions_ok": report["actions_taken"],
        "actions_failed": report["actions_failed"],
        "coverage": report.get("coverage_summary", {}),
    }


def diagnose_log(log):
    """Return fixed observations, never raw log content or model-generated advice."""
    observations = set()
    for line in log.splitlines():
        lower = line.lower()
        if "[ai]" in lower and "failed" in lower:
            if re.search(r"(?:error code:|http)\s*(?:401|403)\b", lower):
                observations.add("AI provider rejected access (HTTP 401/403).")
            elif "connection error" in lower:
                observations.add("AI provider connection failed.")
            elif re.search(r"(?:error code:|http)\s*400\b", lower):
                observations.add("AI provider rejected a request (HTTP 400).")
        if "[ai]" in lower and "timed out" in lower:
            observations.add("An AI provider call timed out.")
        if "[session]" in lower and "session is dead" in lower:
            observations.add("The scanner reported an expired authenticated session.")
    return sorted(observations)


def run_level(args, base, level, directory):
    started = time.monotonic()
    log_file = directory / "scan.log"

    def error_row(error):
        diagnostics = []
        if log_file.is_file():
            try:
                diagnostics = diagnose_log(log_file.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                diagnostics = []
        message = str(error)
        if log_file.is_file():
            message = f"{message}. See {log_file}"
        return {"level": level, "error": message,
                "seconds": round(time.monotonic() - started, 1),
                "timeout_seconds": args.timeout, "timed_out": False,
                "returncode": None,
                "log": str(log_file) if log_file.is_file() else "",
                "diagnostics": diagnostics}

    try:
        with httpx.Client(timeout=15, follow_redirects=False, trust_env=False) as client:
            cookies = authenticate(client, base, level, args.username, args.password)
        directory.mkdir()
        session_id = f"dvwa-{level}-{uuid4().hex[:10]}"
        command = [
            sys.executable, "-m", "agenticscanner.cli", "scan", base,
            "--iterations", str(args.iterations), "--output", str(directory),
            "--session", session_id, "--cookies", cookies,
            # Keep the verified initial session and let the scanner log in again when DVWA
            # expires it during long scans. Passing cookies alone makes later exploit checks
            # silently unauthenticated after the session lifetime elapses.
            "--login-url", urljoin(base, "login.php"),
            "--login-user", args.username, "--login-pass", args.password,
            "--yes", "--no-rag",
        ]
        if args.provider:
            command += ["--provider", args.provider]
        try:
            run = subprocess.run(command, capture_output=True, timeout=args.timeout)
            output = run.stdout + b"\n" + run.stderr
        except subprocess.TimeoutExpired as error:
            output = (error.stdout or b"") + b"\n" + (error.stderr or b"")
            run = None
        sid = cookies.split(";", 1)[0].split("=", 1)[1]
        log = output.decode("utf-8", errors="replace").replace(sid, "[SESSION REDACTED]")
        log_file.write_text(log, encoding="utf-8")
        if run is None or run.returncode:
            message = "Scan timed out" if run is None else f"Scanner exited with code {run.returncode}"
            return {"level": level, "error": f"{message}. See {log_file}",
                    "seconds": round(time.monotonic() - started, 1),
                    "timeout_seconds": args.timeout, "timed_out": run is None,
                    "returncode": None if run is None else run.returncode,
                    "log": str(log_file), "diagnostics": diagnose_log(log)}
        for path in sorted(directory.glob("agentic_report_*.json")):
            report = json.loads(path.read_text(encoding="utf-8"))
            if report.get("session_id") == session_id and not report.get("interrupted"):
                return {"level": level, "seconds": round(time.monotonic() - started, 1),
                        "report": str(path), **summarize(report)}
        raise ValueError("No completed report for this session")
    except (httpx.HTTPError, OSError, ValueError, KeyError) as error:
        return error_row(error)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", help="Base URL of the authorized DVWA lab")
    parser.add_argument("--username", default=os.environ.get("DVWA_USERNAME", "admin"))
    parser.add_argument("--iterations", type=int, default=30)
    parser.add_argument("--timeout", type=int, default=1800, help="Seconds per scan")
    parser.add_argument("--provider", default="")
    parser.add_argument("--output", type=Path, default=Path("reports/dvwa-bench"))
    args = parser.parse_args()
    args.password = os.environ.get("DVWA_PASSWORD", "password")
    parsed = urlsplit(args.target)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username
            or parsed.query or parsed.fragment):
        parser.error("target must be an HTTP(S) base URL without credentials, query, or fragment")
    if min(args.iterations, args.timeout) < 1:
        parser.error("iterations and timeout must be positive")
    base = args.target.rstrip("/") + "/"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    root = (args.output / f"{stamp}-{uuid4().hex[:6]}").resolve()
    root.mkdir(parents=True)
    rows = []
    for level in LEVELS:
        print(f"[{level}] Running benchmark", flush=True)
        try:
            rows.append(run_level(args, base, level, root / level))
        except (httpx.HTTPError, OSError, ValueError, KeyError) as error:
            rows.append({"level": level, "error": str(error), "seconds": 0.0,
                         "timeout_seconds": args.timeout, "timed_out": False,
                         "returncode": None, "log": "", "diagnostics": []})
        (root / "matrix.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")

    print("\nLevel | Seconds | Findings | Confirmed | Actions ok/fail")
    for row in rows:
        if "error" in row:
            print(f"{row['level']} | ERROR: {row['error']}")
            for observation in row.get("diagnostics", []):
                print(f"  {observation}")
            continue
        print(f"{row['level']} | {row['seconds']} | {row['findings']} | {row['confirmed']} | "
              f"{row['actions_ok']}/{row['actions_failed']}")
        for category, counts in sorted(row["coverage"].items()):
            print(f"  {category}: " + ", ".join(f"{key}={value}" for key, value in sorted(counts.items())))
    print(f"Matrix: {root / 'matrix.json'}")
    return int(any("error" in row for row in rows))


if __name__ == "__main__":
    sys.exit(main())
