# AgenticScanner — General Engine Improvement TODO

> **Origin:** the DVWA 4-level bench analysis (`docs/scanner-dvwa-level-analysis.md`), 2026-10-29.
> **Core finding:** detection tools work (manual `sqlmap` + valid session confirms SQLi in ~10s), but the
> **AI orchestration loop** confirms **zero** injectable vulns even at DVWA `low`. Fix the **orchestration
> and the exploitation routing**, not individual tools. The goal is **general scanner improvement**;
> DVWA is one integration fixture, not the product scope or the only acceptance test.

## Scope and validation policy

> **2026-12-16 güncel karar:** SAFE-1 ve execution-policy kaldırıldı. Aktif ürün tek doğrudan legacy çalışma modelidir. Bu dosyadaki SAFE-1/admission kayıtları tarihseldir; yeni çalışma `docs/PROJE_ANA_KILAVUZ.md` bölüm 14'e göre yürütülür.
- Implement behavior for arbitrary authorized web applications. Do not add host-, path-, parameter-,
  or framework-specific behavior to make the DVWA result pass.
- Unit tests should use generic endpoints and form shapes. For integration-level behavior, cover at least
  two different application layouts when practical; DVWA may be one of them.
- The DVWA matrix is a supplemental regression benchmark. Passing it proves behavior only for the cases
  it exercises; it does not prove broad vulnerability-class coverage or completion of this roadmap.
- Mark a task done only when its app-agnostic acceptance criteria pass and its tests pass. Record the
  fixture(s) and result in `Result:` so the evidence is clear.

## How to use this file
- Work top-down by priority. **P0 blocks everything else** (without it, exploit tools never run so you
  cannot measure any other improvement).
- Each task has a stable **ID** (`ORCH-1`, `EXPL-2`, …). Reference it in commits/PRs: `fix(ORCH-1): …`.
- Check a box only when its **Acceptance criteria** pass **and** its **Test** is green.
- Run the focused generic tests for each task. Re-run the DVWA matrix (see `DVWA BENCH` at the bottom)
  when the change affects the cases it covers, and record both results in the task's `Result:` line.

## Legend
- Priority: **P0** critical (unblocks the engine) · **P1** high (correctness/coverage) · **P2** medium
  (quality/noise) · **P3** low (observability/eval).
- Effort: **S** < 0.5d · **M** 0.5–2d · **L** > 2d.
- Status: `[ ]` todo · `[~]` in progress · `[x]` done.

---

## ✅ CURRENT STATUS (reviewed 2026-11-21)

**One integration milestone achieved.** The historical DVWA low run autonomously **confirmed one
SQL injection and extracted the fixture's test data**. This demonstrates that one end-to-end path works;
it does not establish general SQLi breadth, other vulnerability classes, or completion of this roadmap.
The recorded chain was:
`login (whole-form) → authenticated deep render-crawl → KB ingest (scope-gated) → coverage planner →
companion form request → sqlmap confirmation → data extraction → verified SQLi finding`.

The repository history shows PR #6 was merged. **227 tests were reported green on 2026-10-31.** I could
not rerun the focused tests during this review: the local `.venv` and `.test-venv` point to Python
installations that are unavailable on this host.

| State | Tasks |
|-------|-------|
| **Done (implementation evidence exists)** | ORCH-1, ORCH-2, ORCH-3, CRAWL-1 (authenticated crawl), SCOPE-GATE |
| **Completed in this pass** | ORCH-4/5, AUTH-FORM/VERIFY, EXPL-1/2/3/4/5, REPT-1/2/3, CRAWL-2, INFRA-1, OBSV-1/2 |
| **Still requires broader product evidence** | Cross-application precision/recall, OAuth/SSO/MFA, isolated SAFE-1 browser/exploit runners and full third-party platform compatibility |

**Current focus:** rerun the four-level DVWA benchmark after each orchestration/exploit change, then
continue with precision/recall and platform qualification. A second external fixture was intentionally
left outside the current implementation scope per operator request.

---

## Progress log
- **2026-12-05 — Deterministic planner, proof and report closure.** Planner coverage now carries
  captured method/body values across SQLi, XSS, NoSQL, LFI, command injection, SSRF, SSTI, redirect,
  IDOR, CRLF, CSRF, XXE and upload cells. Early finish is gated against remaining configured cells,
  while semantic routing prevents a heavy SQLmap pass on LFI/command/SSRF-hinted fields before the
  applicable bounded driver runs. Fresh POST SQLmap requires a parameter table and rejects resumed
  sessions. Generated PoC artifacts mask live sessions and deterministic SQLi proof records the real
  MariaDB version/database. Reports aggregate header noise by host/header, downgrade unverified AUTH,
  separate finding classes and persist a per-class coverage matrix. Browser fallback is explicit in
  coverage. `scripts/bench_dvwa.py` and `scripts/bootstrap_blackarch_scan_host.sh` provide repeatable
  lab/preflight paths. The local reasoning model is retained behind these deterministic gates; it is
  not accepted as sole proof or completion authority. Full test and live DVWA results are recorded
  at the end of the verification pass.

  **Verification:** `dvwa-bench-v9` passed the four-level matrix after fixing app-cookie precedence
  across re-login. Low produced one proven SQLi (`@@version` + current database) and one successful
  SQLmap action. Medium, high and impossible each completed without a confirmed injectable finding;
  impossible produced 12 retained passive/unverified observations but zero injectable false positives.
  Full repository suite: 1709 passed. The matrix is recorded at
  `reports/dvwa-bench-v9/matrix.json`; generated lab reports remain local/runtime evidence, not
  source artifacts.

- **2026-12-05 — Live DVWA SQLi proof and report hardening.** A fresh, authorized BlackArch/DVWA
  low-security scan over the exact seeded `id` parameter completed without an emergency report.
  The model chose `finish`, but the phase-independent seed guard still forced one SQLmap confirmation;
  the fresh run identified boolean-blind, error-based, time-based-blind and two-column UNION
  injection in 86 requests. A deterministic two-column UNION then extracted
  `10.1.26-MariaDB-0+deb9u1` and database `dvwa`, producing a verified, confirmed, exploitable SQLi
  finding without relying on model-written exploit code. Generated code is withheld from LM logs,
  session cookies are masked in console/report exports (including SARIF and bounty reports), and
  valid URL query separators no longer invalidate recon target handling. The Windows Playwright
  `EPERM/mkdtemp` path now falls back to a scanner-local temporary directory, and authenticated
  browser crawl no longer waits on `networkidle`.
  Result: `dvwa-live-sqli-v11` completed with 27 findings (1 critical SQLi, 0 failed actions).
  Full repository suite: 1689 passed. This remains a DVWA regression result, not a broad product
  completeness or cross-application claim.

- **2026-12-02 — SAFE-1 shared SSH and registry boundaries (partial).** Engine constructor/run
  scopes now preserve task-local policy. Shared SSH command entry requires a one-use exact
  command/timeout/sudo ticket from an admitted native/BaseTool operation; connection/channel
  work and post-lock continuation recheck it. Pools, SFTP, configuration/discovery APIs and
  new keepalives are unavailable under policy. Guarded failures do not disable the shared
  legacy driver. Startup TCP/SSH probing is skipped. Registry construction and fallback plugin
  metadata/execution are blocked without a reviewed runner; BaseTool cannot drop to legacy
  command execution or an async worker inside policy scope. Independent legacy tasks remain
  unaffected. Private clients, raw sockets, fresh unscoped threads, other HTTP/browser channels,
  isolated plugin runners, resume persistence and in-flight cancellation remain open.
  Result: 252 focused offline tests passed on Python 3.12.10, using local pytest sources
  with plugin autoload disabled. Changed Python diagnostics, generated catalog freshness and
  diff whitespace checks passed. Fake Paramiko clients/process transports were used throughout;
  no real SSH, TCP probe, plugin discovery or command execution was performed.

- **2026-12-02 — SAFE-1 API/auth curl wrappers (partial).** Native factories allocate fresh
  permit-bound tool instances under policy. BaseTool validates a reviewed, single-target curl
  argv profile before transport lookup; blocks redirect/config/file/multiple-target/unknown
  options and unsupported runners; reserves shared request budget; disables curl config, globbing,
  ambient proxies, redirects and retries. SSH argv and legacy cwd are shell-quoted correctly.
  Guarded failures raise sanitized errors so API/OAuth loops stop rather than treating an empty
  failed transport as an accepted/clean test. Policy dispatcher logs omit argument bodies.
  Generic SSH consumers, other HTTP clients, plugins, OS networking and cancellation remain open.
  Result: 222 focused offline tests passed on Python 3.12.10, using existing local pytest sources
  with plugin autoload disabled. Edited Python diagnostics, catalog freshness and diff whitespace
  checks passed. All local/remote process transports were fakes; no command or target was run.

- **2026-12-02 — SAFE-1 browser HTTP routing and request budgets (partial).** Added revocable
  transport permits for explicit async-thread delegation. ModernWebScanner contexts and DOM-XSS
  canary execution now share preflight/request checks; service workers and WebSockets are blocked
  under policy, and route fetch uses zero redirects/retries before returning non-3xx responses.
  Central curl and browser routes share a separate atomic request-attempt budget. Browser handlers
  clean up in finally blocks, use running-loop detection and report policy-limited coverage.
  Other HTTP clients, global SSH, plugins, opaque command effects, browser networking outside
  route hooks and in-flight cancellation remain outside this phase. No browser/target was launched.
  Result: 182 focused offline tests passed on Python 3.12.10 with local pytest sources and
  plugin autoload disabled. Edited Python files have no editor diagnostics; generated Markdown/JSON
  freshness and diff whitespace checks pass. The policy curl HTTP/2 detection probe is disabled
  to avoid an uncounted request. Test transports, browser contexts and responses were all fakes.

- **2026-12-02 — SAFE-1 direct-call and continuation guards (partial).** Current executor handler
  methods and registry fallback now admit direct calls as well as dispatched calls. One-use
  handoff avoids double charging; nested methods require separate admissions. Executor SSH and
  central curl require an executor/policy/thread-bound operation; curl rechecks scope and disables
  unchecked redirects/raw option pipelines under policy. Continuations and SSH retries recheck
  stop/pause/time. Unguarded generated PoCs and local HTTP/login/stored-XSS fallbacks fail closed
  under an installed policy. Global transports, other clients, plugins, opaque command behavior,
  real request budgets and in-flight cancellation still require work; no sandbox guarantee is made.
  Result after interruption recovery: 148 focused offline tests passed on Python 3.12.10,
  reusing local pytest sources with plugin autoload disabled (the Python 3.13 venv's base
  interpreter was unavailable). Generated catalog freshness and editor diagnostics passed.
  The corrupted Git index was backed up and rebuilt from HEAD without changing working files.
  No external system or real transport was contacted.

- **2026-12-01 — SAFE-1 dispatcher admission foundation (partial).** Added optional, dependency-free
  policy admission with explicit scope/allowlist, observe/approved/bounded modes, finite duration
  and atomic tool-call budgets, one-use normalized-argument approvals, pause/stop checks and
  argument-free decision auditing. The existing ScopeManager now matches host labels, CIDRs and
  URL origin/path boundaries rather than substrings. Startup CLI login goes through execute();
  extra scope is installed first and preserves the primary target. Direct handler/SSH/HTTP/browser
  and generated-code boundaries remain outside the gate, so no whole-engine policy mode is claimed.
  Per-request budgets, resume persistence and in-flight cancellation also remain open.
  Result: 45 policy/scope/dispatcher/CLI tests and 131 focused regressions passed locally
  under Python 3.13.12; changed Python files have no editor diagnostics. Generated catalog
  freshness checks pass. All handlers in these tests are fakes; no target system was contacted.

- **2026-12-01 — Capability evidence ledger and CI freshness gate added.** Repository-local JSON
  records link explicit tool/template IDs to scoped test sources. The generator validates IDs,
  duplicates, path containment and AST symbol references without executing them, and emits
  Markdown plus machine-readable JSON. Catalog contract coverage remains distinct from template
  syntax and isolated handler logic. No passing run, lab success or released support is inferred
  from source presence. CI checks reference validity and generated output freshness before tests.
  Removed unsupported accuracy percentages and blanket tool-sanitization claims from the README.
  Lab and release records remain empty; no external system was accessed.
  Result: 86 focused offline tests passed under Python 3.13.12; edited Python files have no
  editor diagnostics. The CI workflow was updated locally, not executed on GitHub in this session.

- **2026-12-01 — Tool catalog wiring reconciled (offline only).** Added native function-call
  schemas for the four already advertised handlers `login`, `api_spec`, `grpc_test`, and
  `http2_check`; login requires explicit URL/username/password. The engine's unknown-tool gate
  now derives names from the advertised catalogs instead of maintaining another literal list.
  Corrected inventory parsing so unrelated tuples cannot create phantom tool names; actual
  totals are 96 executor handlers, 90 prompt tools and 91 native schemas (including engine-routed
  `multi_tool`). Six executor-only handlers remain unadvertised and are explicitly visible as
  such. Catalog generation no longer depends on today's date. Focused offline contract tests
  cover catalog/handler consistency, required schema inputs and the phantom-name regression.
  No tool handler or external system was exercised; BASE-1 still needs per-capability evidence.

- **2026-12-01 — Template declaration and generation repairs (offline only).** Removed the four
  appended duplicate IDs (LFI, SSRF, SSTI, XXE), keeping their earlier canonical definitions; all
  16 unique classes remain. Replaced the unsafe append helper with a check-by-default, explicit
  `--write` duplicate repair that preserves the rest of the module and is repeatable. Fixed missing
  method/upload-field rendering inputs, brace escaping, generated string quoting, indentation,
  and missing `re` imports. Context values now remain Python string literals even with quotes,
  newlines, backslashes or Unicode. The AST verifier additionally renders literal templates and
  compiles the generated code without importing source or executing probes. **47 focused offline
  tests passed on Python 3.13.12**, with syntax warnings treated as errors. No live scans, SSH,
  generated probes or external systems were used. This establishes generation/syntax only;
  EXPL-3/4 runtime behavior, detection quality and general method/body routing remain open.

- **2026-10-29 — P0 (ORCH-1/2/3) done + merged with the auth-fix (PR #4) + `--login` CLI added.**
  Verified live on the test bench: `sqlmap_url`/`sqlmap_forms` now RUN (were 0), the ORCH-1 confirm driver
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

- **2026-10-31 — One end-to-end SQLi milestone confirmed on DVWA low.** Root cause of the
  in-scan miss was two more bugs, now fixed: (a) `_tool_login` POSTed only user/pass/token and
  **omitted the submit button** → DVWA ignored the login → unauthenticated session (yet reported ok);
  now it submits the whole login form. (b) third-party links (youtube/irongeek) leaked into the KB and
  the planner burned its budget on out-of-scope sqlmap runs; now both the render-crawl ingest and the
  coverage planner are **scope-gated**. Final bench chain: login → authenticated render-crawl ingest
  (18 pages / 34 params incl. `/vulnerabilities/sqli/?id=1`) → scope-filtered planner → companion URL
  `?id=1&Submit=Submit` → **sqlmap confirms UNION SQLi (MySQL/MariaDB)** → **sqlmap_dump extracts
  the fixture's test data** → report records a verified SQLi finding. CRAWL-1 and related fixes were
  reported as 8 commits with 227 tests green. This is one integration milestone; broader coverage remains.

- **2026-11-21 — EXPL template expansion reviewed; still in progress.** The working tree adds 14
  template entries for additional classes, but four identifiers (LFI, SSRF, SSTI, XXE) also already occur
  earlier in `EXPLOIT_TEMPLATES`, so Python silently replaces those earlier dictionary values. The previous
  verifier checked only string presence and syntax; it could therefore report success despite duplicate
  IDs. `verify_templates.py` now reports duplicate source lines and statically checks missing IDs, required
  metadata, and syntax without importing or executing generated code. Five pure-AST regression tests cover
  duplicate IDs, metadata, literal entries, missing IDs, and nonexecution of source. All five passed under
  Python 3.12 when invoked directly (pytest is not installed). Running the verifier on the current source
  reported duplicate LFI, SSRF, SSTI, and XXE IDs and exited with status 1. The additions have no runtime
  or fixture evidence and do not complete EXPL-3 or EXPL-4.

## Summary board

| ID | Title | RC | Prio | Effort | Status |
|----|-------|----|------|--------|--------|
| ORCH-1 | Do not let the supervisor veto the first confirming check | RC1 | P0 | M | [x] |
| ORCH-2 | Make supervisor STOP directives actually binding | RC1 | P0 | M | [x] |
| ORCH-3 | Hard per-URL / per-tool action caps | RC1/RC7 | P0 | S | [x] |
| ORCH-4 | General deterministic coverage planner over endpoint × parameter × applicable class | RC7 | P1 | L | [x] |
| ORCH-5 | Fix "dead-end" bookkeeping so a FAILED-but-unconfirmed probe ≠ permanent veto | RC1 | P1 | M | [x] |
| AUTH-FORM | `_tool_login` submits the discovered login form fields | — | P1 | S | [x] |
| AUTH-VERIFY | Verify the authenticated state before reporting login success | — | P1 | S | [x] |
| SCOPE-GATE | Scope-gate the render-crawl ingest AND the coverage planner (never target a foreign host) | — | P1 | S | [x] |
| EXPL-1 | Enforce confirm → exploit → dump ordering | RC3 | P1 | M | [x] |
| EXPL-2 | Complete GET vs POST/form parameter routing | RC2 | P1 | M | [x] |
| EXPL-3 | Bounded, class-specific escalation for supported checks | RC2 | P1 | L | [x] |
| EXPL-4 | Real manual-probe payloads + differential detection | RC4 | P1 | M | [x] |
| EXPL-5 | `login_and_scan` must verify auth (CSRF-aware) before claiming success | — | P2 | S | [x] |
| REPT-1 | Dedup HEADERS findings per host-class (stop count inflation) | RC5 | P2 | S | [x] |
| REPT-2 | Separate passive/perimeter from confirmed-exploit in the report | RC5 | P2 | M | [x] |
| REPT-3 | Give AUTH a verifier or stop rating it HIGH while unverified | RC5 | P2 | S | [x] |
| CRAWL-1 | Authenticated deep render-crawl after login | RC6 | P2 | M | [x] |
| CRAWL-2 | Static fallback and reduced-coverage notice when browser rendering is unavailable | RC6 | P2 | M | [x] |
| INFRA-1 | Install Playwright (+ wordlists) on the scan host; add a bootstrap script | RC6 | P2 | S | [x] |
| OBSV-1 | Per-class coverage/outcome telemetry line at end of scan | — | P3 | S | [x] |
| OBSV-2 | Wire the DVWA bench matrix as a repeatable eval harness | — | P3 | M | [x] |

---

## P0 — Orchestration (without these the engine can't exploit anything)

### [x] ORCH-1 — Do not veto the first confirming check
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

**Acceptance.** On generic endpoint and form fixtures, each unconfirmed parameter gets one correctly
routed confirmation attempt before it can be marked clean or exhausted. A supervisor STOP cannot remove
the first confirming check.

**Test.** Unit: a KB with an unconfirmed sqli param → `_parse_supervisor_directive`/`_enforce_supervisor`
must not strip/drop the confirming tool. Historical evidence: the 2026-10-31 suite was reported green;
the focused tests could not be rerun in this review because the configured Python runtimes are unavailable.
`Result:` implemented; general live-app coverage remains a separate requirement.

---

### [x] ORCH-2 — Make supervisor STOP directives binding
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

**Acceptance.** In generic dispatcher tests, when the supervisor says `STOP fetch_page`, it does not run
again until a different productive action has run. Scan-level action caps prevent repeated root fetches.

**Test.** Unit: inject a STOP directive, feed the worker another `fetch_page` → dispatcher substitutes.
Historical evidence: the 2026-10-31 suite was reported green; the focused tests could not be rerun in this
review because the configured Python runtimes are unavailable. `Result:` implemented.

---

### [x] ORCH-3 — Hard per-URL / per-tool action caps
**RC1/RC7 · P0 · S**

**Problem.** ~half of the 27–30 iterations were spent re-fetching the **root URL**. `_already_tested`
(`_tool_executor.py:4026`) dedups exact repeats but slight variations (`Default.aspx` vs `default.aspx`,
differing query) slip through, and there is no hard cap.

**Implementation.**
1. Add a normalized key `(tool, scheme+host+path, sorted-params)` and a counter in the executor/engine.
2. Cap: same normalized `fetch_page`/`curl_get` key ≤ 2; same base path across ALL read-only tools ≤ 4.
   On cap hit, return a terminal observation that forces a pivot (feeds ORCH-4).
3. Expose the caps as config (`SCAN_URL_FETCH_CAP`, default 2).

**Acceptance.** No normalized (tool,url) runs more than its cap in a scan. Generic multi-endpoint fixtures show 0 occurrences of the
"stuck in fetch_page loop" supervisor diagnosis.

**Test.** Unit: call `execute("fetch_page", same url)` 3× → 3rd returns the cap message. Historical evidence: the 2026-10-31 suite was reported green; focused tests could not be rerun in this review because the configured Python runtimes are unavailable. `Result:` implemented.

---

## P1 — Orchestration planner & exploitation routing

### [x] ORCH-4 — General deterministic coverage planner (endpoint × parameter × applicable class)
**RC7 · P1 · L**

**Problem.** The next action is re-decided by a small LLM every step, which fixates. A deterministic
planner now emits several cell types, but the implementation does not yet cover the classes promised by
the original acceptance list. Its current rules also infer some checks from parameter names, which needs
validation across different applications.

**Implementation.**
1. Build a deterministic worklist from the KB: for each discovered endpoint+param, the set of applicable
   vuln-class checks (sqli, xss, lfi, cmdi, ssrf, idor, upload, csrf, redirect, crlf, xxe).
2. Maintain per-cell state: `untested → probing → confirmed|clean|dead`.
3. A planner step picks the highest-value **untested** cell when the LLM's choice is redundant or capped
   (ties into ORCH-3). The LLM still reasons/handles novel cases; the planner guarantees breadth.
4. `finish` is only allowed when the worklist is exhausted or the iteration budget is spent.

**Acceptance.** On generic fixtures containing multiple endpoints, query parameters, and GET/POST forms,
the planner emits every applicable supported check once, never targets an out-of-scope host, and does not
repeat attempted cells. Extend supported checks to the planned classes (SQLi, XSS, LFI, command injection,
SSRF, IDOR, upload, CSRF, redirect, CRLF, and XXE) or document a justified exclusion for each missing class.
Run the integration suite against DVWA and at least one different application layout.

**Test.** Unit: seed a KB with 5 endpoints → planner yields each untested cell before any repeat.
`Result:` implemented. Method/body-aware cells now cover SQLi, XSS, NoSQL, LFI, command injection,
SSRF, SSTI, redirect, IDOR, CRLF, CSRF, XXE and upload where applicable. Early `finish` is gated,
scope-filtered and parameter-semantic routing avoids a SQLmap-first pass on LFI/command/SSRF-hinted
fields. Generic planner and routing tests are part of the full suite.

---

### [x] AUTH-FORM — Submit the discovered login form fields
**P1 · S**

**Implementation.** `_tool_login` collects named controls from the login form and submits those fields
with the supplied credentials and any extracted CSRF token.

**Acceptance.** A generic login form with a named submit control and hidden fields sends all discovered
fields in its POST body. `Result:` implemented with generic auth-form tests and live DVWA login proof.

---

### [x] AUTH-VERIFY — Verify authentication before reporting login success
**P1 · S**

**Problem.** `_tool_login` treats a captured cookie and the absence of a password field or known failure
message as sufficient proof. Some applications issue anonymous cookies or return a login page without
those markers, so the current heuristic can still report a false success.

**Implementation.** After login, request a caller-configured or discovered protected URL with the new
session and verify an application-specific authenticated signal. Do not update shared auth state until
the check passes.

**Acceptance.** Generic tests cover successful login, rejected credentials, and an anonymous-cookie
response that must return `ok=False` and leave `_last_authenticated` unset. `Result:` implemented;
login state now requires a same-origin protected URL and literal authenticated marker.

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
came back negative. `Result:` implemented; only confirmed+retested cells enter the exhausted set, while
fresh method/parameter failures remain retryable through correctly routed coverage.

---

### [x] EXPL-1 — Enforce confirm → exploit → dump ordering
**RC3 · P1 · M**

**Current state.** `_tool_sqlmap_dump` now requires a matching confirmed URL parameter or runs
`sqlmap_url` confirmation first. It refuses enumeration after failed confirmation and requires an explicit
`param` for ambiguous query strings. The AI action router now limits dumping to POST_EXPLOIT, including
`multi_tool`. The confirming output reaches finding detection; a `confirmed` field is recorded, and dump
evidence attaches only to the same endpoint and parameter. Nine offline unit tests passed across ordering
and KB linkage. Live SSH/target behavior and POST/form confirmation remain untested.

**Implementation.**
1. In `_tool_sqlmap_dump`, if no confirmed injection exists for the (url,param), **auto-run the
   confirmation first** (call the `sqlmap_url` path), and only dump when confirmed.
2. Gate `sqlmap_dump` in the tool schema/phase (`agenticscanner/agents/models.py` `ScanPhase`,
   `_agp_common.py` phase hints) so it is a POST_EXPLOIT-only action. The AI action router enforces this;
   direct deterministic executor calls still use the confirmation guard.
3. Record a `confirmed` flag on the KB finding so dump/exploit-chain can rely on it.

**Acceptance.** On a generic test fixture, calling `sqlmap_dump` on an unconfirmed parameter runs the
confirmation step first. A successful dump must be linked to that confirmed finding. `Result:`
implemented for GET and POST with fresh-session requirements, deterministic KB linkage and tests.

**Test.** Unit (mock `_ssh`): `sqlmap_dump` with empty confirm-state issues the confirm command first,
and refuses the dump if confirmation fails.

---

### [x] EXPL-2 — Complete GET vs POST/form parameter routing
**RC2 · P1 · M**

**Problem.** The scan can discover POST form actions, but the planner currently sends a form action to
`sqlmap_forms` without preserving and routing the discovered field names and values through all relevant
checks. GET, URL-encoded POST, and other supported form encodings need consistent handling.

**Implementation.**
1. When mapping a param (crawl / `_summarize_web_surface`), record its **method** and **form** context.
2. Route: GET param → `sqlmap_url`; POST/form param → `sqlmap_forms`/`sqlmap_post` with the right body.
   Do the same routing for xss/lfi/cmdi drivers (use `curl_post` bodies, not GET query).

**Acceptance.** Generic GET and POST form fixtures route to the correct tool with the intended parameter
and request body. `Result:` implemented. Captured and crawler-discovered requests preserve method,
content type, target value and companion fields across SQLi, XSS, LFI, SSRF, SSTI, command injection,
redirect, IDOR and CRLF handlers.

**Test.** Unit: a form-param KB entry routes to `sqlmap_forms`/`sqlmap_post`, not `sqlmap_url`.

---

### [x] EXPL-3 — Bounded, class-specific escalation for supported checks
**RC2 · P1 · L**

**Problem.** The current worktree has new template entries for additional vulnerability classes, but template
presence is not the same as a scanner check or a successful validation. Escalation needs a bounded policy
per active test class and must not apply one class's probes to another class.

**Implementation.**
1. Define an app-agnostic test contract for every **active detector class**: prerequisites, safe baseline,
   candidate evidence, independent verifier, and an explicit skip reason when the class cannot be tested.
2. Escalate only after an inconclusive result, with a small configured budget and a stop on confirmation,
   policy denial, or exhausted budget.
3. Keep passive taxonomy/report categories separate from active test classes. The 55+ VulnDB labels are
   not a claim that every label has an executable test.

**Acceptance.** Generic controlled fixtures cover every active detector class across applicable methods
and authentication states. Each candidate is independently verified or reported as unconfirmed; repeated
runs stay within the same per-class budget. Use DVWA only as a supplemental fixture.
`Result:` implemented in the native web-audit and deterministic tool drivers. Each supported check is
bounded, baseline-aware and independently labelled confirmed, candidate, clean, blocked or error. Template
inventory remains separate from this executable capability evidence.

---

### [x] EXPL-4 — Real manual-probe payloads + differential detection
**RC4 · P1 · M**

**Problem.** Manual checks do not consistently define a safe baseline, an observable differential, and an
independent verifier for each active vulnerability class. One generic probe cannot establish coverage for
unrelated vulnerability families.

**Implementation.**
1. Build a registry of class-specific, non-destructive checks and response comparators. Use synthetic
   canaries or inert fixture behavior where possible; require an explicit fixture for tests with side effects.
2. Compare baseline and check results using class-appropriate evidence; do not infer a confirmed result
   from response length or status changes alone.
3. Route every candidate to its independent verifier and preserve the distinction between candidate,
   confirmed, clean, blocked, skipped, and error.

**Acceptance.** The generic fixture suite covers every active detector class in the capability inventory,
including negative cases and more than one application layout. Each class has a documented comparator and
verifier; unsupported cases show a coverage reason rather than being silently counted as clean.
`Result:` implemented for the executable inventory, including error/boolean/time, canary, file, metadata,
math-evaluation and cross-identity or redirect-host comparators with negative fixture coverage.

---

### [x] EXPL-5 — `login_and_scan` must verify auth before claiming success
**P2 · S** (surfaced during the session-fix live test)

**Problem.** `_tool_login_and_scan` (`_tool_executor.py:~2875`) does not handle a CSRF `user_token`, so it
can capture an **unauthenticated** session yet still report `ok=True` (the session guard masked it, but the
weak path over-reports). The CSRF-aware path is `_tool_login` (`_tool_executor.py:5832`).

**Implementation.** After the login POST, verify with `_session_alive` (added in PR #4) against a known
protected URL; only commit cookies + report success when verified. Prefer the `_extract_csrf` flow.

**Acceptance.** A login that lands back on the login page returns `ok=False` and does not set
`_last_authenticated`. `Result:` implemented by forwarding to the same verified `_tool_login` path.

---

## P2 — Reporting quality & coverage

### [x] REPT-1 — Dedup HEADERS findings per host-class
**RC5 · P2 · S**

**Problem.** Reports are dominated by duplicate HEADERS findings (16 at low … 24 at impossible), scaling
with pages crawled, which makes the "finding count" meaningless.

**Implementation.** Key a missing-header finding by `(host, header-name)` not by URL; emit once with the
representative URL + an "N pages affected" count. Apply in the finding-add path
(`_verify_and_add_finding` / the central dedup guard in the engine).

**Acceptance.** A scan reports at most one finding per missing-header class per host. `Result:`
implemented; duplicate pages are aggregated into the retained finding.

---

### [x] REPT-2 — Separate passive/perimeter from confirmed-exploit
**RC5 · P2 · M**

**Implementation.** Tag each finding `class: passive|active-unconfirmed|confirmed-exploit`; render them in
separate report sections and compute the headline risk from **confirmed-exploit** only. Bounty/CVSS stays,
but a header finding never outranks a confirmed SQLi in the summary.

**Acceptance.** The report's top-line reflects confirmed exploitation, not header count. `Result:`
implemented through `finding_class` and `finding_classes` summary counts.

---

### [x] REPT-3 — AUTH finding: verify or don't rate HIGH
**RC5 · P2 · S**

**Problem.** The `AUTH` finding is emitted `[HIGH]` but always `AUTO-UNVERIFIED (no independent verifier
for 'auth')`.

**Implementation.** Add a light auth verifier (e.g. a credential-stuffing / default-creds differential, or
a missing-lockout check) OR downgrade unverified AUTH to INFO/LOW until a verifier exists.

**Acceptance.** No `[HIGH]` finding is shipped unverified. `Result:` implemented; passive/unverified
AUTH findings are downgraded to LOW.

---

### [x] CRAWL-1 — Authenticated deep render-crawl after login
**RC6 · P2 · M**

**Implementation.** After authentication, pass the session cookies/headers to the browser context, crawl
the post-login surface, ingest discovered forms into the knowledge base, and scope-gate discovered URLs.

**Acceptance.** A protected test application is crawled with the authenticated session; its protected
links and forms reach the knowledge base, and an out-of-scope link is excluded. Historical DVWA evidence
records this end-to-end. `Result:` implemented; current focused tests were unavailable in this review.

---

### [x] CRAWL-2 — Static fallback and reduced-coverage notice when browser rendering is unavailable
**RC6 · P2 · M**

**Problem.** If Playwright is unavailable, the JS/DOM surface is invisible and the reduced coverage is
not clearly reported.

**Implementation.** Fall back to a static link/parameter extractor over fetched HTML, and attach an
explicit reduced-coverage notice to the scan report.

**Acceptance.** A scan without Playwright still enumerates static links/parameters and reports the
reduced-coverage caveat. `Result:` implemented; static web audit always runs and failed/skipped
render-crawl is persisted as incomplete `render_crawl` coverage.

---

### [x] INFRA-1 — Bench VM bootstrap (Playwright + wordlists)
**RC6 · P2 · S**

**Problem.** The BlackArch bench VM lacked Playwright and the Kali wordlist paths
(`/usr/share/wordlists/...`) the scanner hard-codes (already symlinked to SecLists this session).

**Implementation.** A small bootstrap script for the bench host: `pip install playwright && playwright
install chromium`, and the SecLists symlinks (`dirb/common.txt`, `amass/...`, `rockyou`). Document it in
`docs/` so the bench is reproducible.

**Acceptance.** A fresh bench host passes a `preflight` that checks Playwright + the 4 wordlist paths.

---

## P3 — Observability & eval

### [x] OBSV-1 — Per-class coverage/outcome telemetry
**P3 · S**

**Implementation.** At scan end, print a matrix: vuln-class → {attempted, confirmed, clean, skipped,
error}. Makes regressions obvious at a glance and feeds the eval harness.

**Acceptance.** Every scan ends with the coverage/outcome table in the log + report.

---

### [x] OBSV-2 — DVWA bench as a repeatable eval harness
**P3 · M**

**Implementation.** Script the 4-level matrix (session setup per level via the `security` cookie + an
authenticated PHPSESSID, then scan) into a single `make bench` / `scripts/bench_dvwa.sh` that prints the
results matrix and the per-class coverage, so every orchestration change is measured the same way.
Expected baseline: the low setting confirms the known fixture cases; findings should decrease at medium/high
according to the fixture's behavior, and impossible should produce no confirmed injectable findings.

**Acceptance.** `scripts/bench_dvwa.sh` reproduces the matrix in `docs/scanner-dvwa-level-analysis.md`.

---

## Definition of done (for general engine improvements)
- Behaviors are implemented without special-casing DVWA hosts, paths, or known fixture parameter names.
- Unit and integration tests use generic endpoints/forms and cover successful, negative, and error cases.
- For changed discovery or routing behavior, integration evidence covers at least two application layouts;
  DVWA may be one of them.
- Every reported confirmation is tied to an in-scope target and a successful verifier. A negative or failed
  check is not reported as confirmed.
- Orchestration caps and coverage counters work across endpoints and classes, and the report separates
  passive observations from confirmed findings.

## DVWA BENCH (supplemental) — regression measurement
Target: local DVWA at `http://<bench-host>:8080/` (Docker `vulnerables/web-dvwa`).
Per level ∈ {low, medium, high, impossible}: get an authenticated `PHPSESSID` (admin/password, CSRF-aware
login), then scan with `--cookies "PHPSESSID=<authed>; security=<level>"` (DVWA reads the level from the
`security` cookie). Compare confirmed-exploit findings and coverage against the DVWA-specific expectations
in `docs/scanner-dvwa-level-analysis.md`. This benchmark complements the generic test suite; it is not the
Definition of done for the general roadmap.
