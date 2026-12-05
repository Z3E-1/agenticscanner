# AgenticScanner — DVWA Difficulty-Level Behaviour Analysis

**Date:** 2026-10-29
**Target:** local DVWA v1.10 (Docker `vulnerables/web-dvwa`) at `http://192.168.190.131:8080/`, on the BlackArch VM
**Method:** authenticated scan (admin/password), `--iterations 30`, one run per DVWA security level, with the session-lifecycle fix (PR #4) in effect.
**Goal:** understand the scanner's behaviour at each difficulty level and diagnose, in **general** (non-DVWA-specific) terms, why it fails to confirm all vulnerabilities. DVWA is used only as a test bench — the fixes implied here are to the engine, not to anything DVWA-specific.

---

## 1. Results matrix

| Level | Duration | Findings | **Real vulns CONFIRMED** | Actions ok/fail | Profile |
|-------|----------|----------|--------------------------|-----------------|---------|
| low        | 312s | 27 | **0** | 15 / 15 | HEADERS 16 · Nikto 5 · INFO 3 · AUTH 2 (unverified) |
| medium     | 336s | 27 | **0** | 14 / 14 | same |
| high       | 305s | 27 | **0** | 15 / 11 | same |
| impossible | 378s | 37 | 0 (**no false positives**) | 14 / 16 | same + more duplicate HEADERS (24) |

**Headline:** the difficulty setting had essentially **no effect** on output. The scanner produced the same perimeter-only findings at every level and confirmed **zero** injectable vulnerabilities (SQLi, blind SQLi, reflected/stored/DOM XSS, command injection, LFI/RFI, file upload, CSRF) — **even at LOW**, where every one of them is trivially exploitable.

This is **not a detection-capability gap.** A manual `sqlmap -u '.../vulnerabilities/sqli/?id=1&Submit=Submit' --cookie='PHPSESSID=…; security=low'` confirms the SQLi (boolean + error + time-based + UNION) in ~10 seconds. The bottleneck is the **AI orchestration loop**, not the underlying tools.

---

## 2. General root causes (ranked by impact)

### RC1 — The supervisor vetoes the confirming tool, and its directives are not binding
The clearest and biggest cause. In every run the supervisor repeatedly emits:
```
[SUPERVISOR] STOP sqlmap_url
Pivot to manual testing. Run: curl_get(".../vulnerabilities/sqli/?id=test") ...
```
(6× per scan) and also diagnoses the worker correctly:
```
[SUPERVISOR] DIAGNOSIS: The worker is trapped in a fetch_page loop on the root URL,
repeatedly fetching the same page instead of pivoting to the discovered vulnerable endpoints...
```
(up to **41×** in the high run) — but the worker **ignores it** and keeps fetching the root URL. Net effect: `sqlmap_url` (the deterministic SQLi confirmer) is suppressed, and ~half the iteration budget is burned re-fetching the same page.

**Fix direction:** make the confirming tools (`sqlmap_url`, a real `sqli_probe`) first-class and **not vetoable** by the anti-loop heuristic; make supervisor STOP directives **enforced** (hard-block the looping tool and force the next action) rather than advisory text the worker can disregard.

### RC2 — No payload / vector adaptation to filters or form shape
At medium the SQLi becomes a **POST form** parameter guarded by `mysql_real_escape_string`; at high it is session-stored with a stricter filter. The scanner kept using the same **GET** `sqli_probe` at every level, never routed to `sqlmap_forms` / `sqlmap_post`, and never applied tamper scripts or encoding (grep for `tamper|sqlmap_forms|sqlmap_post|encoding` ≈ 0 real uses). It cannot adapt the attack vector when the filter or the form shape changes.

**Fix direction:** exploitation drivers should (a) detect GET vs POST/form params and route to the matching tool, and (b) **escalate** payloads deterministically (tamper, encoding, alternate techniques) when a baseline probe is inconclusive — not leave that decision to the LLM.

### RC3 — "Confirm before dump" ordering is broken
The agent ran `sqlmap_dump` (a *post-confirmation* action) **before** `sqlmap_url` (confirmation), against `?id=test`, got "not injectable", and recorded nothing.

**Fix direction:** `sqlmap_dump` must auto-run the `sqlmap_url` confirmation first (or refuse until a confirmed injection exists). Enforce a **confirm → exploit → dump** ordering in the tool graph.

### RC4 — Weak manual-probe payloads
When the supervisor pushed "manual testing", it used **non-triggering** values (`?id=test`, `page=include.php`) that never fire the vulnerability, so the agent saw no error and moved on.

**Fix direction:** manual/probe payloads must be real detection payloads (`1' OR '1'='1' -- -`, `1' AND SLEEP(2)-- -`, `../../../../etc/passwd`, `<script>…`) and detection must use **differential** response comparison, not only error-string matching.

### RC5 — The findings pipeline reports perimeter noise, not exploitation
Every level's report is dominated by **duplicate HEADERS findings** (16–24, scaling with how many pages got crawled) plus nikto directory-listing and an **unverified** AUTH finding. The "finding count" (27 / 37) is meaningless; confirmed-exploitation findings = 0 at all levels.

**Fix direction:** dedup header findings to one per header-class per host (not per page); separate "passive / perimeter" from "confirmed-exploit" in the report so the count reflects real risk; give AUTH a verifier or stop labelling it HIGH while "no independent verifier".

### RC6 — render-crawl is dead without Playwright → no JS/DOM surface
`[render-crawl] failed: RuntimeError: Playwright not installed`. The browser-rendering crawler never ran, so JS-rendered / DOM-based surface (and DOM-XSS) is invisible.

**Fix direction:** install Playwright on the scanning host; add a non-JS link-extraction fallback; and clearly flag reduced coverage when the renderer is unavailable instead of silently losing the authenticated/JS surface.

### RC7 — Iteration budget / anti-loop is ineffective (overlaps RC1)
~half of the 27–30 iterations were spent on `fetch_page` churn on the root URL. The anti-loop machinery **detects** the loop but cannot **stop** it.

**Fix direction:** hard per-URL and per-tool action caps, plus a deterministic **coverage planner** that walks the discovered *endpoint × vuln-class* matrix instead of letting the LLM re-decide the next action every step.

---

## 3. What is working

- **No false positives at IMPOSSIBLE** — the scanner did not invent SQLi/XSS on properly-secured code. Correct true-negative behaviour.
- **Session-lifecycle fix (PR #4) holds** — across all four runs the `[session]` guard fired 0 times and there were 0 AI-provider failures / circuit-breaker trips: the authenticated session stayed alive for the whole scan.
- **Deterministic perimeter checks work** — security-header analysis, nikto, and CVE/recon ran reliably and are verified.

---

## 4. Recommended next steps (engine, general)

1. **RC1 + RC7 first** (highest ROI): enforce supervisor STOP, make confirming tools non-vetoable, add per-URL/per-tool caps + a coverage planner.
2. **RC3**: enforce confirm→dump ordering.
3. **RC2 + RC4**: GET/POST routing + deterministic payload escalation + real probe payloads.
4. **RC5**: dedup/segment the findings report.
5. **RC6**: Playwright on the host + non-JS fallback.

None of the above is DVWA-specific; DVWA only made the gaps measurable.

## 5. Current remediation status (2026-12-05)

The historical result above remains a valid record of the old failure, not a current
claim. The engine now:

- deterministically seeds one fresh confirmation for an operator-supplied endpoint and parameter;
- expands discovered GET/POST forms into method- and body-aware coverage cells;
- gates early `finish` against remaining high-value cells;
- routes SQLmap away from semantically stronger LFI/command/SSRF first-line params;
- masks session material in generated PoC artifacts and all report formats;
- extracts concrete SQLi impact with a deterministic column-count-aware UNION proof;
- records per-class coverage and separates passive, active-unconfirmed and proven findings.

The repeatable four-level harness is `scripts/bench_dvwa.py`. It uses DVWA only as a
supplemental acceptance fixture; all routing and proof behavior remains application-agnostic.
The local `gpt-oss-20b-heretic-ara-v3-i1` model remains suitable for bounded function-calling
and report assistance, but it is not sufficient as the sole orchestration or exploit-proof
authority. The scanner therefore treats its decisions as input to deterministic coverage,
policy and proof gates rather than as final evidence.

### 5.1 Four-level result

The `reports/dvwa-bench-v9` matrix completed:

| Level | Findings | Confirmed exploit | Confirmed injectable |
|-------|----------|-------------------|----------------------|
| low | 16 | 1 SQLi | 1 |
| medium | 15 | 0 | 0 |
| high | 15 | 0 | 0 |
| impossible | 12 | 0 | 0 |

The low proof extracted the MariaDB version and current database through a fresh two-column UNION.
Medium/high/impossible completed without an injectable false positive. This closes the historical
“same perimeter-only output at every level” regression for the tested SQLi route while retaining the
existing limitation: it does not certify every DVWA vulnerability class or broad live-target recall.
