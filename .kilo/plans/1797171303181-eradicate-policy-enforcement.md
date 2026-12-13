# Eradicate Policy Enforcement & End-to-End Debugging Plan

## Objective
Completely remove the remaining policy enforcement mechanism that blocks tool-calling (especially SSH execution), then run end-to-end tests against local vulnerable targets and iteratively fix failures.

## Current State
- `agenticscanner/infra/ssh_policy.py` — partially stubbed (returns False / None), but still imported by `ssh_executor.py`, `tools/base.py`, `browser_automation.py`, `research_tool.py`.
- `agenticscanner/infra/execution_policy.py`, `execution_boundary.py`, `policy_profiles.py` — **do not exist** as source files, yet imported by tests and CLI.
- Tests referencing these missing modules fail on import.
- `guarded_curl.py` still raises `PolicyBlockedError` and validates curl profiles.
- `ssh_executor.py` still calls `reject_unreviewed_ssh_operation()`, `ssh_policy_error()`, `ssh_policy_active()` guards throughout.

## Phase 1: Complete Removal of Policy Enforcement Logic

### 1.1 Files to modify (remove policy guards)
- `agenticscanner/infra/ssh_policy.py` — delete entirely; replace imports with no-op stubs or remove.
- `agenticscanner/tools/ssh_executor.py` — remove all `ssh_policy_*` / `reject_unreviewed_ssh_operation` calls; keep direct SSH execution.
- `agenticscanner/tools/base.py` — remove `ssh_policy_active()` checks and `ssh_command_access` context manager usage.
- `agenticscanner/tools/browser_automation.py` — remove `ssh_policy_active()` import and guard.
- `agenticscanner/tools/research_tool.py` — remove `ssh_policy_active()` guard.
- `agenticscanner/infra/guarded_curl.py` — either delete or convert to plain curl arg builder without `PolicyBlockedError`.
- `agenticscanner/agents/_tool_executor.py` — remove `execution_policy` attribute references; keep `None`.
- `agenticscanner/cli.py` — remove `_scan_execution_policy` and policy resume logic; keep scan flow.
- `agenticscanner/agents/_engine.py` — remove `execution_policy=None` plumbing (already None).

### 1.2 Files to delete (obsolete tests)
- `tests/test_ssh_policy_unit.py`
- `tests/test_execution_policy_unit.py`
- `tests/test_execution_boundary_unit.py`
- `tests/test_browser_policy_unit.py`
- `tests/test_cli_policy_unit.py`
- `tests/test_operator_approval_unit.py`
- `tests/test_guarded_curl_unit.py` (if purely policy-focused)
- `tests/test_web_audit_policy_unit.py`
- `tests/test_policy_resume_unit.py`

### 1.3 Verification
- Run `pytest` and confirm no import errors from missing policy modules.
- Grep for remaining `policy`, `guard`, `allowlist`, `blocklist`, `restrict`, `approval`, `permission` references in active (non-dead_code) source.
- Confirm `ssh_executor.execute()` works without policy gates.

## Phase 2: End-to-End Testing & Deployment Setup

### 2.1 Target Environment
- Configure SSH to BlackArch VM (192.168.190.131) — already configured.
- Run DVWA locally on BlackArch VM (Docker or native).
- Run VulnWeb target (http://testasp.vulnweb.com/) as secondary.

### 2.2 Execution Coverage
- Verify SSH commands execute end-to-end (no `ssh_policy_error` blocks).
- Verify reconnaissance modules (gobuster, dirsearch, nikto) run.
- Verify exploitation/validation probes (sqlmap, curl) run.
- Confirm no silent drops, timeouts, or permission blocks.

## Phase 3: Vulnerability & Bug Triage
Capture runtime exceptions, tool-calling failures, parsing errors, SSH issues, logic bugs in a structured table:
| ID | Severity | Component/File:Line | Root Cause & Error Trace | Impact |

## Phase 4: Strict One-by-One Iterative Fixing
For each issue found:
1. Isolate & Fix (one at a time, Critical first).
2. Verify with specific failing test or live probe.
3. Log fix and verification output.
4. Advance to next issue until full clean run succeeds.

## Risks
- Removing policy guards may expose security-sensitive operations; acceptable for local lab testing.
- Tests that assert policy restrictions will be deleted; remaining tests must still pass.
- `guarded_curl` removal may affect API audit flow; verify `api_audit` still works.

## Validation
- `pytest` full suite passes (excluding 2 pre-existing Windows web-lfi-safe failures).
- Live scan against DVWA completes without policy blocks.
- SSH tool-calling verified end-to-end.