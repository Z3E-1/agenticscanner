# Local lab prerequisite check

Run the checker with the same Python environment used for AgenticScanner:

```powershell
python -m scripts.preflight_lab --component browser
```

The browser runs on the scanner host. Wordlists belong on the host executing
the command-line tools, which may be a separate Linux SSH host. On that host,
from a checkout of this project, run:

```sh
python -m scripts.preflight_lab --component wordlists
```

Use `--component all` (the default) when both roles share one host. Add `--json`
for machine-readable results. Exit status is `0` when all selected checks pass
and `1` when a prerequisite is missing. No credentials or target URL are needed.
The checker never connects over SSH, scans a target, downloads packages, creates
symlinks or installs anything. The browser check starts the local Playwright
driver to resolve its configured Chromium path; it does not launch Chromium.

## Manual browser setup

On the scanner host, activate the project environment, install the project's
dependencies, then provision the matching Chromium build explicitly:

```sh
python -m pip install -e .
python -m playwright install chromium
python -m scripts.preflight_lab --component browser
```

These installation commands require network access and are **not** run by the
checker. If using `PLAYWRIGHT_BROWSERS_PATH`, set the same value for installation,
the checker and the scanner. A successful check proves that the Python package
and expected executable exist; it does not prove that Linux shared libraries,
sandbox permissions or a graphical environment permit browser startup.

## Manual wordlist setup

Provision these files on the tool host using your distribution's wordlist
packages or an existing SecLists installation. The paths below come from the
current tool defaults, rather than assuming one distribution's layout:

| Purpose | Expected path |
| --- | --- |
| Directory discovery | `/usr/share/wordlists/dirb/common.txt` |
| Subdomains | `/usr/share/wordlists/amass/subdomains-top1mil-5000.txt` |
| Short usernames | `/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt` |
| Password list | `/usr/share/wordlists/rockyou.txt` |
| SNMP communities | `/usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt` |
| Extended usernames | `/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt` |

If a distribution stores a file elsewhere, either pass its actual path to a tool
that supports a wordlist argument or create the expected parent directories and
a symlink manually after checking that its destination is absent. Preserve any
existing files. A compressed `rockyou.txt.gz` is not a substitute for the expected
plain-text file; extract it explicitly if needed. Re-run the wordlist check on
the tool host afterwards. It checks readability and nonempty content, not list
quality or completeness. A missing optional tool's list indicates reduced
readiness for that tool; it does not prevent unrelated checks from running.

## CLI

The same check is also exposed as an AgenticScanner CLI command. Run it from the
project checkout:

```powershell
python -m agenticscanner.cli preflight --component browser
```

After an editable install the installed entry point works too:

```powershell
agenticscanner preflight --component browser
```

Use `--component wordlists` or the default `--component all`, and add `--json`
for machine-readable output. The command exits with status `0` when every
selected check passes and `1` when any selected prerequisite is missing.

