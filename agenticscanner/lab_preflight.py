"""Check local lab prerequisites without installing anything or contacting a target.

Lives in the package (not `scripts/`) so the installed console script can run it;
`scripts/preflight_lab.py` remains a thin wrapper for `python -m scripts.preflight_lab`.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path

COMPONENTS = ("all", "browser", "wordlists")

WORDLISTS = {
    "directory discovery": "/usr/share/wordlists/dirb/common.txt",
    "subdomain discovery": "/usr/share/wordlists/amass/subdomains-top1mil-5000.txt",
    "short username list": "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt",
    "password list": "/usr/share/wordlists/rockyou.txt",
    "SNMP community list": "/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt",
    "extended username list": "/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt",
}


def check_wordlists(paths=None):
    results = []
    for name, value in (WORDLISTS if paths is None else paths).items():
        path = Path(value)
        try:
            with path.open("rb") as stream:
                present = bool(stream.read(1))
            detail = "Readable, nonempty file" if present else "File is empty"
        except OSError as error:
            present = False
            detail = f"File unavailable ({type(error).__name__})"
        results.append({"name": name, "ok": present, "path": str(path), "detail": detail})
    return results


def chromium_executable():
    # Starting the local Playwright driver resolves the configured browser cache,
    # including PLAYWRIGHT_BROWSERS_PATH; this does not launch a browser.
    from playwright.sync_api import sync_playwright
    with sync_playwright() as playwright:
        return Path(playwright.chromium.executable_path)


def check_browser():
    if importlib.util.find_spec("playwright") is None:
        return [{"name": "Playwright Python", "ok": False,
                 "detail": "Package missing from this Python environment"}]
    results = [{"name": "Playwright Python", "ok": True, "detail": "Package found"}]
    try:
        executable = chromium_executable()
        available = executable.is_file() and os.access(executable, os.R_OK | os.X_OK)
        results.append({"name": "Chromium executable", "ok": available,
                        "path": str(executable),
                        "detail": "Executable found" if available else "Executable missing or inaccessible"})
    except Exception as error:
        results.append({"name": "Chromium executable", "ok": False,
                        "detail": f"Cannot resolve browser executable ({type(error).__name__})"})
    return results


def run_checks(component="all"):
    """Run the selected checks and return their result entries."""
    results = []
    if component in ("all", "browser"):
        results.extend(check_browser())
    if component in ("all", "wordlists"):
        results.extend(check_wordlists())
    return results


def report(results, as_json=False):
    """Print results and return True when every selected check passed."""
    ok = all(result["ok"] for result in results)
    if as_json:
        print(json.dumps({"ok": ok, "checks": results}, ensure_ascii=False, indent=2))
    else:
        print("Local prerequisite check (no scan, download or installation)")
        for result in results:
            label = "OK" if result["ok"] else "MISSING"
            suffix = f" — {result['path']}" if "path" in result else ""
            print(f"[{label}] {result['name']}: {result['detail']}{suffix}")
        print("Browser startup, OS libraries, SSH and target connectivity are not tested.")
    return ok


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check local lab prerequisites.")
    parser.add_argument("--component", choices=COMPONENTS, default="all",
                        help="Check only dependencies executed on this machine")
    parser.add_argument("--json", action="store_true", help="Print machine-readable results")
    args = parser.parse_args(argv)
    return 0 if report(run_checks(args.component), args.json) else 1


if __name__ == "__main__":
    raise SystemExit(main())
