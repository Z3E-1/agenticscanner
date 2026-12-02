# SAFE-1 — Guarded execution contract

This document describes the application's protected execution profiles. It is not an
OS sandbox, a vulnerability-detection benchmark or platform/lab certification.

## Entry points and compatibility

`scan` requires `--policy-mode observe|bounded|approved`, an explicit tool allowlist,
call/request budgets, duration, and UTC Unix start/end timestamps. Start is inclusive,
end exclusive. The window must be open when scanning begins. `--scope` adds targets;
a `!` prefix excludes a target. Exclusions take precedence.

`resume` restores the saved policy, counters, deadline and journal before engine or
transport setup. An approved session gets a fresh operator prompt. A saved policy
cannot be discarded with `--legacy`, replaced, or installed into an old legacy session.
Start a new protected session to install a policy.

`scan --legacy`, `resume --legacy`, and explicit `--legacy` on `hunt`, target `scope`
discovery, ZAP, Burp and bounty scanning select unprotected compatibility behavior.
Those commands cannot silently enter legacy scanning. Bounty program metadata listing
is separate from target scanning. Legacy behavior and standalone third-party clients
are outside SAFE-1; they are not presented as protected scans.

Applications can pass `ExecutionPolicy` to `AgenticPentestEngine` or `ToolExecutor`.
Older Python callers with no policy remain compatibility callers. API absolute windows
are optional together for old checkpoints; elapsed-duration limits always apply.
Configured model/provider calls are the AI control plane, not target test requests.
RAG, CVE lookups, notifications, OOB and baseline-verifier initialization are disabled
in protected engine profiles until they have separately reviewed service policies.

## Reviewed and blocked tool profiles

The executable profile manifest is
[policy_profiles.py](../agenticscanner/infra/policy_profiles.py). All 96 native handlers
are classified: 43 reviewed HTTP/wrapper/local profiles and 53 blocked browser/external
profiles. The generated [catalog](CAPABILITY_STATUS.md) and
[JSON catalog](capability_status.json) expose `policy_profile` for every tool.
CI rejects an added handler without a profile. A reviewed transport profile does not
certify all detector options, detection accuracy or dependency availability.

Unknown/unreviewed profiles, arbitrary SSH, proxy scanners, background shell jobs,
plugins and generated PoCs are denied before their bodies/imports perform work.
Allowlisting or approving such a tool does not enable its transport. Browser launch
requires an isolated runner: Playwright HTTP routes alone do not contain WebRTC,
WebTransport or browser background networking. Protected profiles therefore do not
launch Chromium. Existing route/delegation tests cover adapter logic behind that gate,
not an available isolated browser deployment. Legacy browser use remains outside this
contract. An engine's automatic legacy recon/browser/API/exploitation startup drivers
are disabled in policy mode; explicit admitted tool calls form the protected work.

## Modes and operator control

| Mode | Admission |
|---|---|
| `observe` | Allowlisted read/local profiles; integrated HTTP requests use GET/HEAD only. |
| `bounded` | Allowlisted reviewed actions within scope/budgets; high-impact profiles require approved mode. |
| `approved` | One exact normalized tool/argument combination per operator consent. |

The high-impact list includes generic POST, command execution probes, stored content,
SSRF/XXE/cache poisoning, active web audit, API access/write/rate-limit tests and auth
state-changing tests. Blocked external profiles remain blocked in all modes.
GET/HEAD describe transport methods; they cannot guarantee an application's endpoint
has no server-side side effects. The operator must choose the target and action profile.

## CLI per-action operator approval

An interactive terminal is required for approved CLI mode. `y` permits one action,
`n` is the default rejection, and `stop` signals engine stop. `--yes` skips only the
initial authorization question. EOF/prompt failure denies admission; Ctrl+C interrupts.
Headless approved resume releases session ownership before returning its error.

The preview shows tool, selected target/method/parameter metadata and an argument
fingerprint. Query/fragment values, bodies, payloads, commands and credential values
are hidden. This is a summary, not full payload review or a general secret detector.
Control characters are escaped and Rich renders plain text. The fingerprint binds
hidden values; it does not enable an unreviewed transport.

Dispatcher/direct/nested calls share the gate. Dispatcher-to-handler handoff does not
ask or charge twice; nested tools need separate admission. Prompts and budget checks
are serialized. Consent is rechecked against live pause/stop, scope, window, duration,
policy identity and arguments before durable admission. Failure leaves no deferred
approval token. The stdin command listener is disabled while approval owns input;
`stop` at the prompt and Ctrl+C remain available. The callback is not an AI tool.

PowerShell example (reserved example hostname; documentation only):

```powershell
$start = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
agenticscanner scan https://app.example.test --policy-mode approved --policy-tools curl_get,fetch_page,security_headers,js_analyze --policy-max-calls 25 --policy-max-requests 100 --policy-duration 300 --policy-start $start --policy-end ($start + 300)
```

## Target and transport boundaries

Scope uses exact hosts, DNS-label wildcards, literal IP/CIDR membership and HTTP(S)
origin/path boundaries, including encoded dot-segment normalization. A hostname in a
query or suffix lookalike does not establish scope. Host-only rules permit other ports;
use URL rules to constrain origin/port/path. No arbitrary Python/socket sandbox or DNS
address-pinning guarantee is implied.

Central curl and API/auth wrappers validate one reviewed HTTP(S) argv profile before
I/O. Curl uses `-q` first, no globbing/environment proxy/redirect/retry, and an explicit
timeout. File inputs, multiline headers, unknown flags and multiple URLs are denied.
Remote arguments use `shlex.join`; cwd/sudo overrides and raw commands are blocked.
JS analysis uses the guarded HTTP adapter for pages, nested bundles and source maps,
including auth headers, per-request scope/budgets, no redirects/proxies and cancellation.

A tool-call budget and HTTP-attempt budget are separate and atomic. Integrated retries,
including HTTP 429 retries, reserve new attempts. Failures still consume an admitted
attempt. Guards are bound to executor, policy, thread/operation and live lifetime;
worker transports receive an explicit revocable permit. A detached/absent policy
cannot select legacy handlers inside an existing protected scope. API/auth wrappers
get fresh permits and never fall back to unrestricted transports after an error.

A transport denial taints the operation: even if a broad handler exception swallows
it, the action returns incomplete, not clean success. Unreviewed flags/options can
make an otherwise reviewed handler incomplete. No clean finding is inferred from an
empty transport error. Policy failures propagate to the report and CLI exit code 2.

## Stop, duration and cleanup

Subsequent actions/requests stop immediately at their admission checks. Integrated
local curl processes are killed/reaped; guarded SSH channels are closed; async HTTP
and route fetches are cancelled. HTTP 429/throttle waits also react to stop/deadline.
SSH reads drain ready buffers with live checks and byte limits; protected code never
uses an unbounded buffered read after exit status. A paused engine exits on expiry.

Already-issued requests cannot be undone. Closing an SSH channel does not certify
remote process termination; the reviewed curl command is independently bounded and
cannot start redirects/retries. SSH connection setup may take its configured timeout,
but admission is rechecked before any subsequent target command. Opaque/background
commands and browser processes are blocked rather than assigned these guarantees.

CLI owns target/session resources across startup, login, run, exceptions and interrupts.
Target lock files retain their inode; they are not unlinked at release. Initialized
engines that will not run can call `close_session()`. An engine cannot close its
ownership while running or reuse a released policy session.

## Durable admission, audit and resume

The first checkpoint and SQLite admission journal are created under OS session ownership
before the protected constructor runs. Tool/request reservations and policy stop are
committed before action. Resume merges checkpoint and journal usage/time conservatively;
uncertain commits are not refunded. Missing/corrupt required storage and write failures
fail closed. Old policy checkpoints migrate under the same lock. Wall-clock rollback
is rejected; downtime counts toward duration. Approvals never survive resume.

The `audit_events` table records tool/request decisions, control stop and tool-result
status with counters/timestamps, without argument bodies or result text. Reports expose
`execution_policy` counters/status. Failed actions and admitted actions without a result
remain incomplete across resume. This describes profile action outcomes, not complete
route coverage (COVER-1), vulnerability accuracy, or a successful lab run.

Session JSON writes are flushed/fsynced temporary files followed by atomic replacement.
A failed replace preserves the previous file. Identifiers cannot traverse directories
or name Windows alternate data streams. Session/target locks coordinate local cooperating
processes. Cross-machine synchronization, malicious file rollback/tampering, guaranteed
power-loss durability on every filesystem and encryption of all scan data are not
claimed. Existing non-policy session fields may contain scan data and credentials.

## Acceptance evidence

[SAFE acceptance tests](../tests/test_safe_acceptance_unit.py) cover every native profile
entry, reviewed JS HTTP paths, swallowed denials, durable metadata, interrupted results
and paused expiry. Additional [CLI](../tests/test_cli_policy_unit.py),
[operator](../tests/test_operator_approval_unit.py),
[session](../tests/test_policy_resume_unit.py),
[SSH](../tests/test_ssh_policy_unit.py),
[curl](../tests/test_guarded_curl_unit.py) and
[HTTP auditor](../tests/test_web_audit_policy_unit.py) regressions cover real method
bodies with fake transports, fake operators, temporary files and local subprocesses.
No live target, real browser, SSH server or AI provider is used by these acceptance
checks. Detector/platform certification and isolated external/browser runners remain
separate capability-development and laboratory work.
