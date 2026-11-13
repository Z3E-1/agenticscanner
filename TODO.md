# AgenticScanner — Engine Improvement TODO

## Verification update — 2026-11-13 (session 5)

- Full local regression suite: **352 passed**. No live scan was started.
- EXPL-4 follow-up: explicit SQLi triage verdicts now control candidate
  bookkeeping. Error/clean verdicts cannot become candidates because their
  diagnostic text contains words such as "boolean" or "candidate". Invalid
  authenticated sessions cannot contribute candidates either.
- Preliminary triage no longer marks a SQLmap confirmation cell attempted or
  changes its result. Previously recorded confirmation results remain intact.
- EXPL-3, remaining EXPL-4 class breadth and live OBSV-2 acceptance remain open.

## Verification update — 2026-11-13 (session 4)

- Full local regression suite: **344 passed**. No live scan was started.
- EXPL-4 partial: GET SQLi triage now targets the requested parameter while
  preserving other query fields and their encoding. Repeated baseline and probe
  responses must be stable. Transport/HTTP/authentication failures and unstable
  content are inconclusive, not clean. A reproducible signal is only a candidate
  requiring confirmation; it never sets an injection-confirmed verdict.
- Comparison uses a bounded linear similarity estimate on capped response bodies.
  HTTP 500 SQL errors and interim/proxy response headers remain inconclusive.
- EXPL-3 automatic escalation was not implemented: the parallel task was stopped
  by the service security filter. LFI/command-injection manual-path work and the
  four-level live DVWA acceptance matrix remain open.

## Verification update — 2026-11-13 (session 3)

- Full local regression suite: **329 passed**, including the real offline
  Chromium DOM test. Browser artifacts now use the test's own temporary
  directory, avoiding the host global temp-directory permission failure.
- Verified coverage now checks the finding's input parameter and known HTTP
  method instead of matching only the endpoint and category. Ambiguous companion
  queries and POST findings without method evidence do not close coverage.
  Complete request-body and form-variant provenance remains open.
- No live scan was started. Pre-existing uncommitted `web_audit.py` changes
  are preserved separately from this follow-up.

## Verification update — 2026-11-13 (session 2)

- Regression suite on this checkout: **319 passed**, 1 test blocked by the host
  sandbox (`tests/test_browser_form_controls.py` spawns a Playwright child whose
  piped stdio and temp directory are denied: `WinError 5`). The earlier 22
  `tmp_path` errors were the same environment artifact (Python 3.13 creates
  pytest temp dirs with mode 0o700, which this sandboxed token cannot reopen);
  running with a permissive-`mkdir` shim gives 319 passed. These are host
  artifacts, not product regressions.
- **REPT-2 done.** Findings now carry one of three evidence classes:
  `confirmed_exploit`, `active_unconfirmed`, `passive_perimeter`. A new
  `Finding.exploitation_proof` string is written only where exploitation was
  actually demonstrated (PoC/exploit run extracted data, sqlmap dump, strong
  tool-confirmed payload, browser canary execution, stored-XSS surface, proven
  login). Boolean `verified`/`exploitable` flags alone are not accepted as
  proof. The headline risk is computed from confirmed exploitation only, and
  HTML/Markdown/PDF/SARIF/CSV/bounty exports show the class per finding and
  separate confirmed from unconfirmed and passive sections. SARIF invocations
  now also carry coverage warnings as `toolExecutionNotifications`.
- **REPT-3 done.** An unverified `AUTH` observation keeps its evidence but is
  downgraded below HIGH (`low`, CVSS 0, `exploitable=False`, description notes
  the original severity); an independently verified AUTH keeps its severity.
- **INFRA-1 done.** The prerequisite checker moved to
  `agenticscanner/lab_preflight.py` (so the installed console script can import
  it), with `scripts/preflight_lab.py` kept as a wrapper. New CLI command:
  `python -m agenticscanner.cli preflight [--component all|browser|wordlists]
  [--json]` exits 1 when a selected prerequisite is missing. `agenticscanner
  preflight` works after an editable install. Documented in
  `docs/lab-preflight.md`; offline tests cover selection, JSON and exit codes.
- **Session-integrity gap closed (audit follow-up).** The dead-session guard now
  covers `web_audit` as well as the heavy exploit tools, and applies to
  header-only (Bearer/token) authentication, not just cookie jars. An expired
  token answered with HTTP 401 is treated as a dead session; 401 on an
  unauthenticated probe stays inconclusive. A blocked tool is recorded as
  skipped, so an unauthenticated login-page response cannot become a finding.
- **Benchmark diagnostic rows completed (audit follow-up).** Every failed level
  now keeps elapsed seconds, the configured timeout, `timed_out`, return code,
  log path and fixed diagnostics — including authentication failures and
  missing-report errors, which previously degraded to `{level, error}`.
- Still open: live four-level DVWA matrix (no scan was started in this session),
  raw multipart replay, live sqlmap token-refresh acceptance, full per-cell
  lifecycle/retry policy, and the historical EXPL-3/EXPL-4 breadth items.

## Verification update — 2026-11-13

### Implementation follow-up

- Forms sharing a POST action now retain separate variants through capture,
  planning, confirmation bookkeeping and session save/resume. Rotating CSRF
  values do not create new variants. Native token refresh matches companion
  fields and rejects ambiguous matches. SQLmap's own token selection among
  multiple forms on one source page remains unverified.
- POST capture, planner and session restore now preserve ordered duplicate field
  names and values. Legacy dictionary records remain supported.
- Browser form extraction preserves every selected enabled option, including
  multiple values with the same name; disabled options/optgroups are excluded.
  This is verified with a local Chromium DOM fixture, without a live target.
- Report verification flags require boolean true; string values such as "false"
  no longer appear verified. Bounty summaries distinguish verified findings
  from unverified candidates instead of declaring every candidate a vulnerability.
- Transient transport failures now receive one planner retry after fresh cells;
  exhausted retries stay errors. The SQLmap GET dedup reservation is released
  for that retry so the executor actually runs it.
- Captured POST form fields and source pages now survive session save/resume,
  including completion-time saves. Legacy sessions remain loadable;
  arbitrary multipart replay still requires follow-up.
- Session integrity: detection tools now stop when an authenticated session is
  known to be invalid and cannot be refreshed. Inconclusive checks do not erase
  that state; a verified session or successful re-login restores testing.
  This prevents unauthenticated responses from being presented as valid tests
  of the protected application. Live acceptance remains unverified.
- Coverage integrity: session-blocked cells are recorded as skipped and remain
  eligible for testing after authentication recovers. Their output cannot mark
  the cell confirmed or clean, even when it contains cached SQLmap text.
- Current regression suite: **298 passed** (2026-11-13, offline; no live scan).
- Provider reliability: HTTP 401/403 disables a provider for the current instance,
  including tool-to-text fallback. Local model calls now honor the caller timeout
  instead of silently raising it to 6000 seconds. Transient failures remain retryable.
- Benchmark failures now retain elapsed time, timeout, exit code and fixed diagnostic
  observations in the matrix without copying raw logs into diagnostics.
- Main and secondary bounty HTML/Markdown reports display coverage warnings;
  JSON retains them. Zero-finding scans now also produce these exports.
- OBSV-2 now has a four-level benchmark runner. It verifies a fresh DVWA
  session per level and saves the scan reports, logs and `matrix.json`.
  The first attempted live matrix did not complete: all four levels hit the
  30-minute timeout. The low-level log shows the authenticated session expired
  because the benchmark passed cookies without reusable login credentials;
  the runner now passes its verified DVWA login so the scanner can re-login.
  That run also logged NVIDIA HTTP 403 and LM Studio connection/HTTP 400 AI
  failures, so a completed live matrix remains pending until a usable provider
  is configured and the benchmark is rerun.
- OBSV-1 adds planner coverage by vulnerability class to the scan log and JSON
  report. The JSON also includes each planned endpoint and parameter. SQLi
  outcomes match the exact request, and an unverified finding does not count as
  confirmed coverage.
- EXPL-5 routes `login_and_scan` through the CSRF-aware login flow. Candidate
  cookies are committed only after a successful same-origin verification GET
  to a supplied protected URL or the login redirect. Login redirects and
  rendered password forms are rejected, including when they return HTTP 200.
- The deterministic HTTP auditor refreshes protected form fields on the
  same-origin source page immediately before each URL-encoded or multipart
  submission. It keeps the probe value and companion fields, serializes refresh
  and submission for single-use tokens, and skips POST if refresh fails.
  Native POST probes now refresh captured form tokens as well. Sqlmap receives
  the token field and source URL for POST confirmation and extraction.
- ORCH-5 now records negative sqlmap confirmations for the exact method, URL,
  parameter and body. Failed dumps, transport errors and missing parameters
  do not count as clean results or veto another input. A connection failure
  during GET/POST confirmation gets one immediate retry.
- Multipart file inputs discovered in static or rendered forms receive a small
  generated text fixture. The transport test verifies the filename, bytes,
  duplicate text fields and CSRF value in the encoded HTTP request.

- JSON capture now keeps complete bodies up to 16 KiB and distinguishes nested
  field shapes at the same endpoint. The deterministic web auditor sends captured
  JSON and multipart text fields using their matching HTTP encoding.
- Multipart regression coverage inspects the encoded HTTP request and verifies
  duplicate fields, CSRF values, and mutation of the chosen text field. Replaying
  arbitrary captured multipart bodies remains open.
- SQL dump dedup now distinguishes request method, POST body and parameter.
  A failed confirmation leaves the dump eligible for a later attempt, and cached
  confirmation for one parameter cannot authorize extraction for another.

- Regression suite: **244 passed**. Includes actual native-detector request tests
  for POST XSS, LFI, SSTI, CRLF and redirect (offline transport, no external target).
- POST planner now schedules SQLi using captured bodies, XSS, SSTI, NoSQL,
  CRLF, and parameter-appropriate LFI, command injection, SSRF and redirect.
- Shared form transport preserves original query, encoded payloads, duplicate
  companion fields, blank values and captured CSRF fields. Form actions resolve
  relative to the page and retain the source for token refresh.
- SQL dump now requires positive confirmation evidence before database enumeration;
  GET confirmation evidence is reusable and POST extraction retains the body.
- Same-host exclusions now take precedence over the host shortcut in both planner
  and render-crawl ingestion. Planner rotates between classes and no longer allows
  early finish merely because ten finish requests occurred.
- Renderer failures add an explicit reduced-coverage observation and JSON report
  warning. Static HTTP audit remains available.
- Still unverified/incomplete: live DVWA acceptance matrix, raw multipart replay,
  live sqlmap token refresh validation, full per-cell lifecycle/retry policy,
  coverage warnings in remaining specialized report formats, and the remaining
  historical completion criteria. These are not covered by the passing test count.

The initial checkpoint below is historical; the follow-up above supersedes it.

The historical completion labels below are not acceptance-test certification.
Consolidated working branch: `codex/consolidate-planner`, based on `229ac2c`
(GitHub main changes plus the previously unmerged REPT-1 commit).
Original branches and worktrees are preserved.

- Regression suite after initial consolidation and planner changes: **232 passed**.
- ORCH-4 remains **partial**: GET planning now includes SQLi, XSS, LFI, command
  injection, SSTI, NoSQL, CRLF, SSRF and redirect checks (some selected by parameter
  hints). Full coverage states, fairness and remaining classes still need work.
- EXPL-2 remains **partial**: POST form SQLi and native command-injection routing
  are scheduled; full POST support for other detectors is not yet verified.
  Legacy KB form records retain names only, so companion values are still inferred;
  preserving actual values/CSRF tokens is required before calling this complete.
- EXPL-1 remains **partial**: dump ordering needs an explicit confirmation guard.
- CRAWL-1 remains **partial**: authenticated crawl wiring exists; reduced-coverage
  reporting and end-to-end fallback verification remain outstanding.
- Live DVWA matrix was **not run** in this verification. Unit tests do not prove
  recall, authentication success or a production false-positive rate.
- PR #6 is already merged; the historical "in review" statement below is stale.

Test discovery is restricted to `tests/`, preventing historical `test_output.txt`
from being collected as a doctest. Other worktrees were not deleted.

> **Derived from:** the DVWA 4-level bench analysis (`docs/scanner-dvwa-level-analysis.md`), 2026-10-29.
> **Core finding:** detection tools work (manual `sqlmap` + valid session confirms SQLi in ~10s), but the
> **AI orchestration loop** confirms **zero** injectable vulns even at DVWA `low`. Fix the **orchestration
> and the exploitation routing**, not the individual tools. All tasks are **general** — none is a
> DVWA-specific hack (DVWA is only the measurable test bench).

## How to use this file
- Work top-down by priority. **P0 blocks everything else** (without it, exploit tools never run so you
  cannot measure any other improvement).
- Each task has a stable **ID** (`ORCH-1`, `EXPL-2`, …). Reference it in commits/PRs: `fix(ORCH-1): …`.
- Check a box only when its **Acceptance criteria** pass **and** its **Test** is green.
- The **regression gate** for all of this is the local DVWA bench (see `BENCH` at the bottom): after each
  task, re-run the matrix and record the delta in the task's `Result:` line.

## Legend
- Priority: **P0** critical (unblocks the engine) · **P1** high (correctness/coverage) · **P2** medium
  (quality/noise) · **P3** low (observability/eval).
- Effort: **S** < 0.5d · **M** 0.5–2d · **L** > 2d.
- Status: `[ ]` todo · `[~]` in progress · `[x]` done.

---

## ✅ CURRENT STATUS (updated 2026-10-31)

**Core goal ACHIEVED.** On the DVWA bench the scanner now autonomously **confirms and exploits a
CRITICAL UNION-based SQLi and dumps `dvwa.users`** — it previously confirmed zero injectable vulns at
any difficulty level. The full chain works end-to-end:
`login (whole-form) → authenticated deep render-crawl → KB ingest (scope-gated) → coverage planner →
companion URL ?id=1&Submit=Submit → sqlmap confirm → sqlmap_dump → [CRITICAL] SQLi verified=True`.

**Shipped to `main` (merged):** ORCH-1, ORCH-2, ORCH-3 (PR #5) · the session-lifecycle fix (PR #4) ·
the langchain-openai dep (PR #3).
**In review (PR #6, not yet merged):** ORCH-4 + CRAWL-1 + the login submit-field fix + scope-gating.
Branch `claude/agentic-pentester-scan-29f6a6`, **227 tests green**.

| State | Tasks |
|-------|-------|
| **Done** | ORCH-1, ORCH-2, ORCH-3, **ORCH-4**, **CRAWL-1**, **AUTH-LOGIN** (submit-field), **SCOPE-GATE**; EXPL-1 (confirm→dump) proven; EXPL-2 (GET/POST routing) via the planner |
| **Partial** | INFRA-1 (Playwright installed on this host; no bootstrap script yet) |
| **Remaining (none block the core capability — breadth & quality)** | ORCH-5 · EXPL-3 (payload/tamper escalation) · EXPL-4 (real probe payloads + differential) · EXPL-5 (`login_and_scan` verify) · REPT-1/2/3 (report dedup / passive-vs-confirmed / AUTH verifier) · OBSV-1/2 (telemetry + bench harness) |

**Next up (recommended order):** REPT-1/2 (make the report headline reflect confirmed exploitation,
not header noise) → EXPL-3/EXPL-4 (confirm the other classes: XSS/LFI/cmdi, and at medium/high) →
OBSV-2 (wire the DVWA matrix as a repeatable eval) → ORCH-5 / EXPL-5 / REPT-3.

---

## Progress log
- **2026-10-29 — P0 (ORCH-1/2/3) done + merged with the auth-fix (PR #4) + `--login` CLI added.**
  Verified live on DVWA low: `sqlmap_url`/`sqlmap_forms` now RUN (were 0), the ORCH-1 confirm driver
  fires, supervisor `STOP` is binding (`BLOCKED: ... STOP curl_get` seen), and with `--login` the
  session stays alive the whole scan (0 dead-session warnings). **But SQLi is still NOT confirmed** —
  the gap moved downstream: the (weak) worker sqlmapped the WRONG targets (`/config/?C=N;O=D` Apache
  sort link, `login.php`) and never the real `/vulnerabilities/sqli/?id=..&Submit=Submit`, then
  called `finish` early with the worklist unexhausted. → **ORCH-4 is now the critical path** (drive the
  confirming tools at the REAL endpoint×param cells, include companion form fields, gate `finish`).

- **2026-10-29 (later) — ORCH-4 done; Playwright (INFRA-1) installed on the scan host.** With the
  coverage planner + `--login recrawl=true` + Playwright, render-crawl now RUNS (was "Playwright not
  installed") and the full 30-iter budget is used. **SQLi STILL not confirmed** — the blocker is now
  one layer deeper: render-crawl discovers only ~2 shallow endpoints and the authenticated DVWA menu
  (`/vulnerabilities/sqli/` …) is NEVER mapped (0 occurrences), so the planner still has no vuln cell
  to drive. Root cause chain, in order, each fixed revealing the next: ORCH veto/loop → target
  selection → session lifecycle → post-login recrawl → **authenticated DEEP render-crawl (now the
  blocker)**. Next: **CRAWL-1** — inject the captured session cookie into the Playwright browser
  context and crawl the post-login surface to a real depth, so the vuln endpoints enter the KB.

- **2026-10-31 — CRAWL-1 authenticated render-crawl built + proven standalone.** ModernWebScanner now
  injects the session cookie into the browser context; a direct smoke test (authed, max_pages=18)
  crawls **18 pages and reaches EVERY DVWA vuln endpoint** (/vulnerabilities/sqli, sqli_blind, exec,
  fi, upload, csrf, xss_r/s/d, …) and extracts the sqli form (id + Submit). **But the full scan still
  maps only ~2 pages** — the scan's discovery path (web_audit autorun render-crawl + the "authed
  re-crawl") isn't using the `--login` session / the proven deep render-crawl at the right point. So
  the final remaining piece is **wiring**: trigger an authenticated deep render-crawl (ModernWebScanner
  with cookies, the smoke-tested path) after login and feed its forms/links into the KB so the ORCH-4
  planner gets the vuln cells. Mechanism done; wiring/timing is the last step. 224 tests green.

- **2026-10-31 (wiring) — render-crawl → KB ingest PROVEN standalone; in-scan firing is the last detail.**
  `_ingest_render_crawl_forms` (authenticated ModernWebScanner) run standalone with a valid session
  **adds 34 KB params including `/vulnerabilities/sqli/?id=1` + `?Submit=1`, sqli_blind, exec(ip),
  csrf, brute** — exactly the cells the ORCH-4 planner needs. Wired into `_post_auth_recrawl`, but the
  same call returned **0** inside the live `--login` scan (browser launch/session/timing in the CLI
  login path — needs added logging to pin). So: every component is proven (authed render-crawl → KB →
  planner → companion sqlmap); the only open item is making the ingest actually fire in-scan. Next:
  add crawl-result logging to `_ingest_render_crawl_forms`, confirm the CLI `--login` session is
  menu-authenticated at ingest time, re-bench.

- **2026-10-31 (DONE) — END-TO-END SQLi CONFIRMED on DVVA low, autonomously.** Root cause of the
  in-scan miss was two more bugs, now fixed: (a) `_tool_login` POSTed only user/pass/token and
  **omitted the submit button** → DVWA ignored the login → unauthenticated session (yet reported ok);
  now it submits the whole login form. (b) third-party links (youtube/irongeek) leaked into the KB and
  the planner burned its budget on out-of-scope sqlmap runs; now both the render-crawl ingest and the
  coverage planner are **scope-gated**. Final bench chain: login → authenticated render-crawl ingest
  (18 pages / 34 params incl. `/vulnerabilities/sqli/?id=1`) → scope-filtered planner → companion URL
  `?id=1&Submit=Submit` → **sqlmap confirms UNION SQLi (MySQL/MariaDB)** → **sqlmap_dump extracts
  dvwa.users** → report records `[CRITICAL] SQLi 'UNION' verified=True` (28 findings). CRAWL-1 + its
  fixes = 8 commits, 227 tests green. The orchestration overhaul is complete end-to-end.

## Summary board

| ID | Title | RC | Prio | Effort | Status |
|----|-------|----|------|--------|--------|
| ORCH-1 | Stop vetoing the confirming tool (`sqlmap_url` must be allowed to run once) | RC1 | P0 | M | [x] |
| ORCH-2 | Make supervisor STOP directives actually binding | RC1 | P0 | M | [x] |
| ORCH-3 | Hard per-URL / per-tool action caps (kill the fetch_page loop) | RC1/RC7 | P0 | S | [x] |
| ORCH-4 | Deterministic coverage planner over endpoint × vuln-class | RC7 | P1 | L | [x] |
| ORCH-5 | Fix "dead-end" bookkeeping so a FAILED-but-unconfirmed probe ≠ permanent veto | RC1 | P1 | M | [x] |
| AUTH-LOGIN | `_tool_login` submits the WHOLE login form (submit button + hidden) + verifies auth | — | P1 | S | [x] |
| SCOPE-GATE | Scope-gate the render-crawl ingest AND the coverage planner (never target a foreign host) | — | P1 | S | [x] |
| EXPL-1 | Enforce confirm → exploit → dump ordering | RC3 | P1 | M | [x] |
| EXPL-2 | GET vs POST/form param routing (`sqlmap_url` vs `sqlmap_forms`/`post`) | RC2 | P1 | M | [x] |
| EXPL-3 | Deterministic payload escalation (tamper/encoding/technique) | RC2 | P1 | L | [ ] |
| EXPL-4 | Real manual-probe payloads + differential detection | RC4 | P1 | M | [~] |
| EXPL-5 | `login_and_scan` must verify auth (CSRF-aware) before claiming success | — | P2 | S | [x] |
| REPT-1 | Dedup HEADERS findings per host-class (stop count inflation) | RC5 | P2 | S | [x] |
| REPT-2 | Separate passive/perimeter from confirmed-exploit in the report | RC5 | P2 | M | [x] |
| REPT-3 | Give AUTH a verifier or stop rating it HIGH while unverified | RC5 | P2 | S | [x] |
| CRAWL-1 | **Authenticated DEEP render-crawl** (inject session cookie into the browser, crawl post-login menu) + non-JS fallback | RC6 | P1 | M | [x] |
| INFRA-1 | Install Playwright (+ wordlists) on the scan host — **done on this host**; bootstrap/preflight script | RC6 | P2 | S | [x] |
| OBSV-1 | Per-class coverage/outcome telemetry line at end of scan | — | P3 | S | [x] |
| OBSV-2 | Wire the DVWA bench matrix as a repeatable eval harness | — | P3 | M | [~] |

---

## P0 — Orchestration (without these the engine can't exploit anything)

### [ ] ORCH-1 — Stop vetoing the confirming tool
**RC1 · P0 · M**

**Problem.** The supervisor is prompted to emit `STOP <tool>` and *"if a param's SQLi is already recorded,
do NOT re-order sqlmap"* (`_run_supervisor`, `agenticscanner/agents/_engine.py:649-661`). The parser then
**excludes** the STOPped tool (`_parse_supervisor_directive`, `_engine.py:701-729`), and the enforcer
**drops** any `sqlmap_url`/`sqli_probe` directive whose base is in `_dead_sqli_bases()`
(`_enforce_supervisor`, `_engine.py:747-761`). Net: `sqlmap_url` — the deterministic SQLi confirmer — is
suppressed. In the bench it ran **0 times** at low/medium (6× `STOP sqlmap_url` per scan) and so **no SQLi
was ever confirmed**.

**Affected code.**
- `_engine.py:616 _run_supervisor` — the prompt wording.
- `_engine.py:701 _parse_supervisor_directive` — STOP-tool exclusion.
- `_engine.py:731 _enforce_supervisor` — the dead-end drop.

**Implementation.**
1. Introduce the concept of a **confirmation gate per (endpoint, param, vuln-class)**: a param may be
   `sqlmap_url`-tested **once** (per technique set) before it can be declared dead. Track it in the KB
   (e.g. `kb.confirm_attempts[(base, param, "sqli")]`).
2. In the supervisor prompt, change rule (2): the worker must **confirm once** with `sqlmap_url`
   (or `sqlmap_forms`/`post`) before pivoting. Only re-ordering sqlmap on an **already-confirmed** param
   is forbidden — not the first confirmation.
3. The supervisor may only `STOP sqlmap_url` when `kb` shows that (endpoint,param) is **already confirmed**
   OR the confirmation gate for it is exhausted. Make `STOP` of a confirming tool a no-op otherwise.
4. Never let `_break_loop`/`_enforce_supervisor` pivot **away** from a param that has not yet had its one
   confirming run.

**Acceptance.** On a DVWA `low` scan, `sqlmap_url` (or forms/post) runs at least once against
`/vulnerabilities/sqli/` and `/vulnerabilities/sqli_blind/`, and the report contains a **CONFIRMED** SQLi
finding. `grep -c 'STOP sqlmap_url'` on a healthy run is 0 for unconfirmed params.

**Test.** Unit: a KB with an unconfirmed sqli param → `_parse_supervisor_directive`/`_enforce_supervisor`
must not strip/drop the confirming tool. Bench: DVWA low → ≥1 confirmed SQLi. `Result:` _tbd_.

---

### [ ] ORCH-2 — Make supervisor STOP directives binding
**RC1 · P0 · M**

**Problem.** The supervisor correctly diagnoses *"worker trapped in a fetch_page loop on the root URL"*
(up to **41×** in the high run) but the worker **ignores** it and keeps fetching root. Enforcement exists
(`_enforce_supervisor`, `_engine.py:731`) but (a) only fires after **≥2** deviations, (b) requires a
`want_url`, and (c) self-drops for the sqlmap family. So a `STOP fetch_page` is never actually enforced.

**Affected code.** `_engine.py:731 _enforce_supervisor`, `_engine.py:777 _break_loop`, the worker
dispatch that applies `_force_this_action`.

**Implementation.**
1. Parse the `STOP <tool>` clause into a **hard block set** for the next K iterations (e.g. K=3): while a
   tool is STOP-blocked, the dispatcher refuses it and substitutes the supervisor's NEXT action (or the
   coverage planner's next item — see ORCH-4).
2. Reduce the deviation tolerance for a STOP from ≥2 to **immediate** for `fetch_page`/`curl_get` churn.
3. Keep an allow-list exception: STOP must never block a confirming tool on an unconfirmed param (ORCH-1).

**Acceptance.** When the supervisor says `STOP fetch_page`, `fetch_page` does not run again until a
different productive action has run. Bench: `fetch_page` count per scan drops from ~12 to ≤4.

**Test.** Unit: inject a STOP directive, feed the worker another `fetch_page` → dispatcher substitutes.
Bench: fetch_page share of the iteration budget < 20%. `Result:` _tbd_.

---

### [ ] ORCH-3 — Hard per-URL / per-tool action caps
**RC1/RC7 · P0 · S**

**Problem.** ~half of the 27–30 iterations were spent re-fetching the **root URL**. `_already_tested`
(`_tool_executor.py:4026`) dedups exact repeats but slight variations (`Default.aspx` vs `default.aspx`,
differing query) slip through, and there is no hard cap.

**Implementation.**
1. Add a normalized key `(tool, scheme+host+path, sorted-params)` and a counter in the executor/engine.
2. Cap: same normalized `fetch_page`/`curl_get` key ≤ 2; same base path across ALL read-only tools ≤ 4.
   On cap hit, return a terminal observation that forces a pivot (feeds ORCH-4).
3. Expose the caps as config (`SCAN_URL_FETCH_CAP`, default 2).

**Acceptance.** No normalized (tool,url) runs more than its cap in a scan. Bench: 0 occurrences of the
"stuck in fetch_page loop" supervisor diagnosis.

**Test.** Unit: call `execute("fetch_page", same url)` 3× → 3rd returns the cap message. `Result:` _tbd_.

---

## P1 — Orchestration planner & exploitation routing

### [ ] ORCH-4 — Deterministic coverage planner (endpoint × vuln-class)
**RC7 · P1 · L**

**Problem.** The next action is re-decided by a small LLM every step, which fixates. A `_coverage_summary`
exists (`_engine.py:523`) but is only *advisory text* in the supervisor map.

**Implementation.**
1. Build a deterministic worklist from the KB: for each discovered endpoint+param, the set of applicable
   vuln-class checks (sqli, xss, lfi, cmdi, ssrf, idor, upload, csrf, redirect, crlf, xxe).
2. Maintain per-cell state: `untested → probing → confirmed|clean|dead`.
3. A planner step picks the highest-value **untested** cell when the LLM's choice is redundant or capped
   (ties into ORCH-3). The LLM still reasons/handles novel cases; the planner guarantees breadth.
4. `finish` is only allowed when the worklist is exhausted or the iteration budget is spent.

**Acceptance.** On DVWA low, every vuln-class page is attempted at least once within the budget (sqli,
sqli_blind, xss_r, xss_s, xss_d, fi, exec/cmdi, upload, csrf, brute). Bench: ≥8 distinct vuln-class tools
invoked (vs 3–5 today).

**Test.** Unit: seed a KB with 5 endpoints → planner yields each untested cell before any repeat.
`Result:` _tbd_.

---

### [x] ORCH-5 — "Dead-end" bookkeeping must not treat a bad probe as a permanent veto
**RC1 · P1 · M**

**Problem.** `_dead_sqli_bases()` marks an endpoint dead after sqlmap "fails", but in the bench sqlmap
"failed" only because it ran via `sqlmap_dump` on `?id=test` **before** any confirmation (RC3) — a tooling
mistake, not a real negative. Once marked dead, ORCH-1's path permanently vetoes sqlmap there.

**Implementation.**
1. Only mark a base dead when a **proper** confirming run (correct method/param, ORCH-1/EXPL-1/EXPL-2)
   returned a clean differential — never on a mis-ordered/mis-paramed run.
2. Record the *reason* a base is dead; allow one re-try if the reason was a tooling error.

**Acceptance.** A base is never in `_dead_sqli_bases()` unless a correctly-formed sqlmap confirming run
came back negative. `Result:` done — negatives are keyed by exact method/URL/param/body cell and transport/missing-parameter/dump errors are excluded; one transient retry releases the dedup reservation (`_engine.py` `_note_tool_outcome`, `_tool_executor.py`). Tests: `tests/test_orchestration_guards.py`, `tests/test_coverage_integrity.py`.

---

### [x] EXPL-1 — Enforce confirm → exploit → dump ordering
**RC3 · P1 · M**

**Problem.** The agent ran `sqlmap_dump` (`_tool_executor.py:1260`) before `sqlmap_url`
(`_tool_executor.py:1178`) → "not injectable" → nothing recorded.

**Implementation.**
1. In `_tool_sqlmap_dump`, if no confirmed injection exists for the (url,param), **auto-run the
   confirmation first** (call the `sqlmap_url` path), and only dump when confirmed.
2. Gate `sqlmap_dump` in the tool schema/phase (`agenticscanner/agents/models.py` `ScanPhase`,
   `_agp_common.py` phase hints) so it is a POST_EXPLOIT-only action.
3. Record a `confirmed` flag on the KB finding so dump/exploit-chain can rely on it.

**Acceptance.** Calling `sqlmap_dump` on an unconfirmed param triggers confirmation first; a real dump
produces a CONFIRMED SQLi + extracted data finding on DVWA low. `Result:` done in code — dump requires positive confirmation evidence, GET evidence is reusable and POST extraction retains the body; live re-verification remains pending with the DVWA matrix.

**Test.** Unit (mock `_ssh`): `sqlmap_dump` with empty confirm-state issues the confirm command first.

---

### [x] EXPL-2 — GET vs POST/form param routing
**RC2 · P1 · M**

**Problem.** DVWA medium turns SQLi into a **POST form** (`mysql_real_escape_string`); the scanner kept
using GET `sqli_probe`/`sqlmap_url` and never used `sqlmap_forms` (`_tool_executor.py:1241`) or
`sqlmap_post` (`:1250`). Same for XSS/LFI where the param is in a form.

**Implementation.**
1. When mapping a param (crawl / `_summarize_web_surface`), record its **method** and **form** context.
2. Route: GET param → `sqlmap_url`; POST/form param → `sqlmap_forms`/`sqlmap_post` with the right body.
   Do the same routing for xss/lfi/cmdi drivers (use `curl_post` bodies, not GET query).

**Acceptance.** On DVWA medium, SQLi is tested via the POST form and confirmed. `Result:` code+offline tests done — planner emits `sqlmap_forms`/`sqlmap_post` for captured form params and native detectors use the matching encoding; confirmation on the live medium level is still part of the pending DVWA matrix.

**Test.** Unit: a form-param KB entry routes to `sqlmap_forms`/`sqlmap_post`, not `sqlmap_url`.

---

### [ ] EXPL-3 — Deterministic payload escalation
**RC2 · P1 · L**

Current follow-up: automatic escalation remains unimplemented. The parallel
implementation task was stopped by the service security filter; no escalation
code was added in this follow-up. Live acceptance has not been run.

**Problem.** No tamper/encoding/alternate-technique escalation when a baseline probe is inconclusive
(bench: ~0 real tamper use across all levels). WAF/tamper helper exists (`_waf_sqlmap_tamper`,
`_tool_executor.py:148`; `scanners/waf.py:288 get_sqlmap_tamper`) but isn't driven by a differential.

**Implementation.**
1. A small deterministic escalation ladder per class: baseline → encoding (url/double/unicode) →
   comment/whitespace tamper → alternate technique (time-based when boolean fails), bounded to N rungs.
2. Trigger escalation on an **inconclusive** differential, not on the LLM's whim; stop at first confirm.
3. Reuse `get_sqlmap_tamper()` / fingerprinted-WAF tamper for the sqlmap rungs.

**Acceptance.** On DVWA high (stricter filter), at least the classes that are still exploitable are
confirmed via an escalated payload. `Result:` _tbd_.

---

### [~] EXPL-4 — Real manual-probe payloads + differential detection
**RC4 · P1 · M**

Current follow-up: GET SQLi triage now preserves the selected
parameter and companion fields, compare repeated responses, and treat transport,
authentication and unstable responses as inconclusive. This is a partial
correctness improvement; LFI/command-injection manual-path acceptance and the
live DVWA acceptance criteria remain open.

**Problem.** "Manual testing" used non-triggering values (`?id=test`, `page=include.php`) → no error →
gave up.

**Implementation.**
1. Replace probe literals with real detection payloads per class: SQLi `1' AND SLEEP(2)-- -` /
   `1' OR '1'='1' -- -`; LFI `../../../../etc/passwd` + php filter wrapper; cmdi `;id` / `|id`;
   XSS unique-marker `"><svg onload=…>`.
2. Detect by **differential** (baseline vs payload: length/status/timing/marker-reflection), not error-
   string matching. (Native `_curl_sqli_probe` already does some of this — extend it and make the manual
   path use the same comparator.)

**Acceptance.** A manual curl probe on DVWA low SQLi/LFI/cmdi flips to "candidate" and feeds confirmation.
`Result:` _tbd_.

---

### [x] EXPL-5 — `login_and_scan` must verify auth before claiming success
**P2 · S** (surfaced during the session-fix live test)

**Problem.** `_tool_login_and_scan` (`_tool_executor.py:~2875`) does not handle a CSRF `user_token`, so it
can capture an **unauthenticated** session yet still report `ok=True` (the session guard masked it, but the
weak path over-reports). The CSRF-aware path is `_tool_login` (`_tool_executor.py:5832`).

**Implementation.** After the login POST, verify with `_session_alive` (added in PR #4) against a known
protected URL; only commit cookies + report success when verified. Prefer the `_extract_csrf` flow.

**Acceptance.** A login that lands back on the login page returns `ok=False` and does not set
`_last_authenticated`. **Add a unit test** mirroring the PR #4 tests in `tests/test_web_hardening.py`.

---

## P2 — Reporting quality & coverage

### [x] REPT-1 — Dedup HEADERS findings per host-class
**RC5 · P2 · S**

**Problem.** Reports are dominated by duplicate HEADERS findings (16 at low … 24 at impossible), scaling
with pages crawled, which makes the "finding count" meaningless.

**Implementation.** Key a missing-header finding by `(host, header-name)` not by URL; emit once with the
representative URL + an "N pages affected" count. Apply in the finding-add path
(`_verify_and_add_finding` / the central dedup guard in the engine).

**Acceptance.** A scan reports at most one finding per missing-header class per host. `Result:` done — `_verify_and_add_finding` collapses headers/info_disclosure/csp per (category, host) and appends an "(N pages)" count. Test: `tests/test_web_hardening.py`.

---

### [x] REPT-2 — Separate passive/perimeter from confirmed-exploit
**RC5 · P2 · M**

**Implementation.** Tag each finding `class: passive|active-unconfirmed|confirmed-exploit`; render them in
separate report sections and compute the headline risk from **confirmed-exploit** only. Bounty/CVSS stays,
but a header finding never outranks a confirmed SQLi in the summary.

**Acceptance.** The report's top-line reflects confirmed exploitation, not header count. `Result:` done —
`agenticscanner/reporting/classification.py` (three classes, `headline`, per-class severity),
`Finding.exploitation_proof` written only on demonstrated exploitation, and HTML/Markdown/PDF/SARIF/CSV/
bounty exports render class sections. Boolean `verified`/`exploitable` flags are not accepted as proof.
Tests: `tests/test_report_evidence_classes.py`.

---

### [x] REPT-3 — AUTH finding: verify or don't rate HIGH
**RC5 · P2 · S**

**Problem.** The `AUTH` finding is emitted `[HIGH]` but always `AUTO-UNVERIFIED (no independent verifier
for 'auth')`.

**Implementation.** Add a light auth verifier (e.g. a credential-stuffing / default-creds differential, or
a missing-lockout check) OR downgrade unverified AUTH to INFO/LOW until a verifier exists.

**Acceptance.** No `[HIGH]` finding is shipped unverified. `Result:` done — every unverified path in
`_verify_and_add_finding` routes through `mark_unverified()`, which downgrades `auth` from
critical/high/medium to `low`, zeroes CVSS and `exploitable`, and records the original severity. An
independently verified AUTH keeps its severity. Tests: `tests/test_auth_finding_severity.py`.

---

### [ ] CRAWL-1 — Non-JS fallback + reduced-coverage flag when Playwright absent
**RC6 · P2 · M**

**Problem.** `[render-crawl] failed: RuntimeError: Playwright not installed` → JS/DOM surface (and
DOM-XSS) invisible, silently.

**Implementation.** When the renderer is unavailable, fall back to a static link/param extractor over the
fetched HTML, and attach an explicit `coverage: reduced (no JS rendering)` banner to the report so the
blind spot is visible rather than silent.

**Acceptance.** A scan without Playwright still enumerates static links/params and the report states the
reduced-coverage caveat. `Result:` _tbd_.

---

### [x] INFRA-1 — Bench VM bootstrap (Playwright + wordlists)
**RC6 · P2 · S**

**Problem.** The BlackArch bench VM lacked Playwright and the Kali wordlist paths
(`/usr/share/wordlists/...`) the scanner hard-codes (already symlinked to SecLists this session).

**Implementation.** A small bootstrap script for the bench host: `pip install playwright && playwright
install chromium`, and the SecLists symlinks (`dirb/common.txt`, `amass/...`, `rockyou`). Document it in
`docs/` so the bench is reproducible.

**Acceptance.** A fresh bench host passes a `preflight` that checks Playwright + the 4 wordlist paths.
`Result:` done — `agenticscanner/lab_preflight.py` checks the Playwright package, the resolved Chromium
executable and six wordlist paths (readable + nonempty) without installing or scanning. Exposed as
`preflight` in the CLI (`--component`, `--json`, exit 1 on failure); `scripts/preflight_lab.py` remains a
wrapper. Docs: `docs/lab-preflight.md`; tests: `tests/test_lab_preflight.py`,
`tests/test_cli_preflight.py`.

---

## P3 — Observability & eval

### [x] OBSV-1 — Per-class coverage/outcome telemetry
**P3 · S**

**Implementation.** At scan end, print a matrix: vuln-class → {attempted, confirmed, clean, skipped,
error}. Makes regressions obvious at a glance and feeds the eval harness.

**Acceptance.** Every scan ends with the coverage/outcome table in the log + report.

---

### [~] OBSV-2 — DVWA bench as a repeatable eval harness
**P3 · M**

**Implementation.** Script the 4-level matrix (session setup per level via the `security` cookie + an
authenticated PHPSESSID, then scan) into a single `make bench` / `scripts/bench_dvwa.sh` that prints the
results matrix and the per-class coverage, so every orchestration change is measured the same way.
Expected baseline today: 0 confirmed injectable vulns at all levels — the target is ≥ the DVWA low set
confirmed at low, degrading sensibly at medium/high, and **0 false positives at impossible** (requires a completed live run on the current code).

**Acceptance.** `scripts/bench_dvwa.sh` reproduces the matrix in `docs/scanner-dvwa-level-analysis.md`.
The runner is implemented and the offline regression tests pass. A fresh run against a live DVWA instance remains pending.

---

## Definition of done (for the whole P0+P1 block)
On the DVWA bench, authenticated, 30 iterations:
- **low:** confirms SQLi (incl. blind), reflected+stored XSS, command injection, LFI, file upload, CSRF.
- **medium:** confirms the same via POST-form routing + basic bypass.
- **high:** confirms the subset still exploitable via escalated payloads.
- **impossible:** **0** confirmed injectable findings (no false positives) — not yet verified on the current code; the latest run timed out.
- Across all: `fetch_page` ≤ 20% of actions, 0 "stuck in fetch_page loop" diagnoses, `sqlmap_url`/forms
  runs at least once per unconfirmed injectable param, report headline reflects confirmed exploitation.

## BENCH — how to reproduce the measurement
Target: local DVWA at `http://<bench-host>:8080/` (Docker `vulnerables/web-dvwa`).

From the project root, with the scanner environment active:

```sh
python -m scripts.bench_dvwa http://127.0.0.1:8080/
```

`sh scripts/bench_dvwa.sh <target>` runs the same command. The default is 30
iterations per level. Set `DVWA_USERNAME` and `DVWA_PASSWORD` for non-default
lab credentials and use `--provider` to pin the scanner provider. Results land
in a fresh subdirectory of `reports/dvwa-bench/`, with one log and report per
level and a shared `matrix.json`. A level that cannot authenticate or produce a
completed report is recorded as an error, and the command exits nonzero after
trying all four levels.

Per level ∈ {low, medium, high, impossible}: get an authenticated `PHPSESSID` (admin/password, CSRF-aware
login), then scan with `--cookies "PHPSESSID=<authed>; security=<level>"` (DVWA reads the level from the
`security` cookie). Compare confirmed-exploit findings + the per-class coverage table against the
Definition of done. Baseline snapshot: `docs/scanner-dvwa-level-analysis.md`.
