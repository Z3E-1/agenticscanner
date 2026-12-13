# AgenticScanner — AI-Assisted Security Assessment

<div align="center">

**Evidence-tracked security testing for authorized web, API, and infrastructure assessments**

*Hosted and local AI providers • Configurable SSH runners • Policy-aware workflows*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![Capability evidence](https://img.shields.io/badge/capabilities-evidence%20tracked-blue.svg)](docs/CAPABILITY_STATUS.md)

</div>

---

## What is it?

AgenticScanner is an AI-assisted security assessment product. Feature declarations, engine wiring, test-source coverage, and lab/release evidence are tracked separately in the [capability status catalog](docs/CAPABILITY_STATUS.md). A listed integration or vulnerability class is not, by itself, a claim of runtime or lab validation. It combines:

- **SSH tool integrations** (nmap, sqlmap, nuclei, nikto, gobuster, etc.; see the capability catalog for wiring and evidence)
- **5 AI providers** with smart fallback routing + **native function calling** (Gemini/Groq/OpenRouter)
- **Custom ReAct loop** — AI-assisted orchestration within the configured scan mode
- **Input validation and shell-argument sanitization** in tool handlers
- **Finding verification** — measured detection accuracy remains subject to fixture evaluation
- **OOB blind vulnerability detection** (interactsh integration)
- **Browser automation** (Playwright-based DOM XSS with console canary, SPA crawling)
- **NVD CVE intelligence** (technology → known CVE mapping)
- **WAF detection & adaptive evasion** (9 signatures)
- **RAG knowledge system** (ChromaDB + consistent local embeddings, with optional Ollama)
- **Bug bounty platform integration** (HackerOne + BugCrowd APIs)
- **Professional bug bounty reports** (HTML, Markdown, JSON)
- **Metasploit Framework integration** — Full module execution via direct msfconsole or RPC API, with check-only validation, session management, and SAFE-1 approved mode protection

### Architecture

Capability evidence is maintained in [capability_evidence.json](docs/capability_evidence.json).
The [developer guide](docs/CAPABILITY_EVIDENCE.md) explains evidence scopes and regeneration;
CI checks both the Markdown and [machine-readable catalog](docs/capability_status.json).
The [SSH profile and offline evaluation guide](docs/RUNNER_EVALUATION.md) explains
`runner-preflight`, `evaluate-offline`, and general `SCANNER_SSH_*` configuration
with legacy Kali aliases. These commands assess saved observations without starting
a scan; synthetic fixture scores do not establish VM support or detection accuracy.
`evaluate-local` additionally runs real SQLi/XSS detector methods against built-in
in-memory SQLite/HTML applications with safe controls. Its narrow regression results,
limitations, and exit codes are documented in the same guide.
Native audit failures and remaining work are exposed in structured
[coverage reports](docs/WEB_AUDIT_COVERAGE.md), independently of findings.
The offline detector corpus now exercises 10 active vulnerability families across
25 vulnerable/safe/blocked cells. Passive/static response analysis adds bounded
DOM source-to-sink, CORS/cache, cookie, HSTS, SRI and source-map checks, with
analysis counts and errors included in coverage output. These regressions are
not claims of Burp/Acunetix-equivalent live-target precision or recall.
Login now requires [protected-page verification](docs/AUTH_VERIFICATION.md)
(`verify_url` and `success_marker`), including the scan CLI login options.
`evaluate-auth` runs the user/admin acceptance matrix entirely in memory.
`evaluate-identities` adds an [identity × endpoint × method worklist](docs/IDENTITY_COVERAGE.md)
and an 18-cell acceptance matrix across separate HTML and JSON API fixtures.
OpenAPI/Swagger JSON declarations are matched to native runtime observations in
the [API coverage report](docs/API_COVERAGE.md). `evaluate-api-spec` exercises the
contract matcher, including missing routes, wrong methods and unattempted work.
The report also checks required parameter/body presence against supplied request
metadata, independently of HTTP attempts. Missing metadata and unsupported schema
rules remain unknown; a presence match does not establish schema validity or a finding.
Native BOLA/BFLA, rate-limit, mass-assignment and API full-scan wrappers now feed
their actual HTTP outcomes into the same report, with source labels and distinct
status transitions. Transport failures and missing runtime evidence are incomplete.
Native HTML and Markdown show readable API operation coverage even when no
finding is produced; bounty reports preserve coverage when generated. Historical
records and unattempted work remain visible. `api-coverage-view saved-report.json` renders saved data
offline; `--spec contract.json --base-url https://api.example.test` explicitly
joins matching local contract path templates. Default reports retain opaque
operation references. See the [view commands and limits](docs/API_COVERAGE.md#readable-operation-view).
The [code generation contract](docs/EXPLOIT_GENERATION.md) separates unavailable
providers and failed generation from syntax/static checks. Static acceptance
does not establish execution or lab evidence; generation tests never run the source.
All 16 exploit templates and the AI generation route remain available. Native
legacy SSH execution remains in the engine; policy-mode isolated execution is
still an open integration, as detailed in the same guide.
`evaluate-template` now runs the generated canonical XSS Python template against
five in-memory cases. Its baseline control rejects static-page false positives
while retaining all seven payloads. This verifies template/fixture execution;
`evaluate-template --kind all` additionally runs each of the 16 registered,
pinned template sources against isolated in-memory HTTP adapters. Every class
has vulnerable, safe, transport-error, and blocked fixtures; XSS retains its
five-case baseline/escaping matrix. These are source-to-fixture execution
checks, not real-target, browser, VM, or lab certification.
The [documentation index](docs/README.md) summarizes current contracts and
historical analysis. In particular, configured Kali SSH is not a Kali release
certification, BlackArch compatibility is unverified. The Metasploit integration
is now production-ready with full module execution support via both direct
msfconsole and RPC API, protected by SAFE-1 approved mode with operator
approval. Protected execution profiles and their explicit blocked integrations
are described in the [SAFE-1 contract](docs/EXECUTION_POLICY.md); legacy modes
are outside that contract. Local fixture checks are regression evidence, not customer-target
benchmarking, browser isolation, or release certification.
The [dispatcher policy API](docs/EXECUTION_POLICY.md) adds scoped tool-call admission;
its remaining integration boundaries are documented before whole-engine mode support.
RAG now remains available in protected policy scans as retrieval-only and cannot
seed, ingest or learn in that mode. `rag-bootstrap` ingests the versioned local
security corpus; external HackTricks/OWASP/Payloads downloads remain explicit
operator actions with provenance, trust and license-review metadata. See the
[RAG architecture and limits](docs/RAG_ARCHITECTURE.md).
If Chroma is unavailable, the durable SQLite lexical fallback keeps local corpus
retrieval operational without moving or rewriting the Chroma database.
The authoritative product support and certification boundaries are in the
[support matrix](docs/SUPPORT_MATRIX.md); a declared wrapper or passing local
fixture is not a platform, lab or release certification.

```
┌─────────────────────────────────────────────────────────────────┐
│                      CLI (Typer + Rich)                         │
│  scan • hunt • bounty • resume • status • tools • rag-seed     │
├─────────────────────────────────────────────────────────────────┤
│              Agentic PenTest Engine v7 (ReAct Loop)             │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  5 Phases: RECON → DISCOVERY → EXPLOIT → POST → REPORT │    │
│  │  AI decides tools + params autonomously each iteration  │    │
│  └─────────────────────────────────────────────────────────┘    │
├──────────┬──────────┬───────────┬──────────┬────────────────────┤
│ Verifier │ OOB Srv  │ CVE Intel │ WAF/EVA  │ Browser (Playwright)│
│ Evidence │interactsh│ NVD 2.0   │ 9 sigs   │ DOM XSS, SPA crawl │
├──────────┴──────────┴───────────┴──────────┴────────────────────┤
│          Bounty Platforms: HackerOne │ BugCrowd                  │
│          Scope Resolve → Pipeline → Auto-Submit (dry-run)       │
├─────────────────────────────────────────────────────────────────┤
│              AI Provider Layer (Auto-Fallback + Cache)           │
│  Gemini │ Groq │ Ollama │ HuggingFace │ OpenRouter             │
├─────────────────────────────────────────────────────────────────┤
│              Tool Executor (SSH to Kali VM, command injection safe) │
│  60+ tools: nmap, sqlmap, nuclei, nikto, gobuster, wpscan,         │
│  hydra, subfinder, whatweb, dalfox, commix, feroxbuster...         │
│  + URL validation + shell sanitization on ALL handlers             │
├─────────────────────────────────────────────────────────────────┤
│  RAG (ChromaDB)  │  VulnDB (55+)  │  Memory  │  Scope Manager  │
└──────────────────┴────────────────┴──────────┴──────────────────┘
```

## Quick Start

### 1. Prerequisites

- **Python 3.10+** (Windows, Linux, or WSL)
- **Kali Linux VM** with SSH enabled (configure IP in `.env`)
- **1+ AI API key** (Gemini and Groq are both free)

### 2. Installation

```bash
git clone https://github.com/youruser/agenticscanner.git
cd agenticscanner

# Create virtual environment
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux/Mac:
source .venv/bin/activate

# Install
pip install -e .

# Install Playwright for browser automation
playwright install chromium
```

### 3. Configuration

```bash
cp .env.example .env
# Edit .env with your API keys and Kali VM settings
```

**Required `.env` variables:**
```ini
# At least ONE AI key required:
GROQ_API_KEY=gsk_...          # Free: https://console.groq.com/keys
GEMINI_API_KEY=AIza...        # Free: https://aistudio.google.com/app/apikey

# Kali VM SSH connection (REQUIRED):
KALI_SSH_HOST=192.168.1.77
KALI_SSH_USER=kali
KALI_SSH_PASS=kali

# Optional:
NVD_API_KEY=...               # Faster CVE lookups: https://nvd.nist.gov/developers/request-an-api-key
OPENROUTER_API_KEY=...
HUGGINGFACE_API_KEY=...
```

For local models, `OLLAMA_NUM_CTX` controls Ollama's configured context window (default: `4096`); the scan prompt budget is capped against the smallest configured context among available providers. `LMSTUDIO_CTX` supplies the corresponding context setting used for prompt budgeting with LM Studio.

### 4. Kali VM Setup

```bash
# On Kali Linux — install all tools:
sudo apt update && sudo apt install -y nmap nikto whatweb sqlmap \
    gobuster feroxbuster wpscan hydra john netcat-openbsd \
    dnsrecon whois theharvester amass sslscan

# Go-based tools:
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/hahwul/dalfox/v2@latest
go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest

# Update nuclei templates:
nuclei -update-templates
```

### 5. Verify Setup

```bash
agenticscanner status    # Check AI providers & Kali connection
agenticscanner tools     # List available tools
```

---

## Usage

### Single Target Scan

```bash
# Default scan (50 iterations)
agenticscanner scan https://target.com --legacy

# With specific AI provider
agenticscanner scan https://target.com --provider groq --legacy

# Authenticated scan
agenticscanner scan https://target.com --cookies "PHPSESSID=abc123" --legacy
agenticscanner scan https://target.com --auth-header "Authorization: Bearer eyJ..." --legacy

# With extra scope
agenticscanner scan https://target.com --scope "*.target.com,api.target.com" --legacy
```

Protected `scan` requires an explicit `observe`, `bounded` or `approved` policy,
tool/call/request budgets and a UTC test window. See the
[execution policy contract](docs/EXECUTION_POLICY.md) for a complete example and the
generated per-tool profile matrix. Compatibility examples below use explicit `--legacy`;
legacy behavior is outside SAFE-1. Protected mode does not launch unisolated browsers,
external scanners, plugins or generated PoCs. Guarded HTTP and local profiles remain
available; profile limits are reported as incomplete rather than clean scans.

### Scan Profiles

```bash
# Quick: 15 iterations, recon + nuclei + headers only
agenticscanner scan https://target.com --profile quick --legacy

# Deep: 100 iterations, all tools, maximum coverage
agenticscanner scan https://target.com --profile deep --legacy

# Stealth: 30 iterations, slow timing, WAF evasion
agenticscanner scan https://target.com --profile stealth --legacy

# API: 50 iterations, GraphQL/REST/JWT/CORS focus
agenticscanner scan https://target.com --profile api --legacy

# WordPress: 40 iterations, wpscan + wp nuclei templates
agenticscanner scan https://target.com --profile wp --legacy
```

### Multi-Target Hunt

```bash
agenticscanner hunt targets.txt --iterations 30 --legacy
```

### Bug Bounty Platform Scan

```bash
# List HackerOne programs
agenticscanner bounty -p hackerone --list --legacy

# Scan a HackerOne program (scope auto-resolved)
agenticscanner bounty -p hackerone --program paypal -i 50 --concurrent 3 --legacy

# BugCrowd scan with auto-submit preview (dry-run)
agenticscanner bounty -p bugcrowd --program tesla -i 100 --auto-submit --legacy

# Live submit verified critical/high findings (CAUTION!)
agenticscanner bounty -p hackerone --program shopify --auto-submit --no-dry-run --severity critical,high --legacy
```

### Resume Interrupted Scan

```bash
agenticscanner resume <session-id>
# An old unprotected session must be selected explicitly:
agenticscanner resume <legacy-session-id> --legacy
```

Experimental `scan --policy-mode approved` asks for one operator approval per admitted
tool action and requires an interactive terminal plus explicit scope/tool/budget/window
options. `--yes` does not skip these prompts. Resuming an approved session asks again;
opaque bodies/commands and credential fields are hidden in the summary. See the
[policy modes and operator workflow](docs/EXECUTION_POLICY.md#cli-per-action-operator-approval)
for options and current transport limitations.

### Other Commands

```bash
agenticscanner status       # AI providers + SSH status
agenticscanner tools        # List all tools
agenticscanner ai           # Interactive assistant; remembers the last 10 turns per session
agenticscanner rag-seed     # Seed RAG knowledge base
agenticscanner rag-status   # Check RAG provider and collection counts
agenticscanner rag-ingest ./knowledge/ # Ingest text, HTML, JSON, or PDF files
agenticscanner rag-ingest-scans ./scan-reports/ # Import historical JSON reports
agenticscanner rag-query "technology or vulnerability question" # Search with citations
agenticscanner ai-test      # Test AI providers
```

RAG data is stored locally (override with `RAG_DB_PATH`). PDF ingestion extracts
selectable text page-by-page and includes page citations; scanned/image-only PDFs
need OCR before ingestion. `rag-ingest-scans` accepts a JSON report or a directory
of JSON reports and sanitizes common credentials before storing report summaries.
RAG uses the local Ollama `nomic-embed-text` model by default, matching the
HackTricks vectors already in the local database. Use `RAG_EMBEDDER=cpu` only
when intentionally creating or rebuilding a corpus with sentence-transformers.
Do not switch providers for an existing collection without deliberately
rebuilding/re-indexing that collection.

Inside `agenticscanner ai`, you can ask in natural language to test the SSH connection or inspect
the remote scanner (for example, "show CPU information"). The assistant can call the SSH tools;
it displays AI-generated commands and asks for confirmation before running them. Explicit
`ssh <command>` and `run <command>` chat commands are also available.

---

## How It Works

### The ReAct Loop

Each iteration:
1. **AI THINKS** — analyzes knowledge base, past results, phase strategy
2. **AI DECIDES** — picks a tool + parameters autonomously
3. **TOOL EXECUTES** — runs on Kali VM via SSH
4. **AUTO-DETECT** — extracts findings from tool output
5. **VERIFY** — runs category-specific verification (XSS: HTML context, SSTI: unique math, SSRF: OOB callback, etc.)
6. **KNOWLEDGE** — extracts URLs, params, tech stack, forms

### 5 Scan Phases

| Phase | Budget | Focus |
|-------|--------|-------|
| RECON | 30% | nmap, whatweb, nuclei, subfinder, wafw00f |
| DISCOVERY | 25% | gobuster, spider, browser_crawl, parameter discovery |
| EXPLOITATION | 30% | sqlmap, xss_test, ssti_test, ssrf_test, dalfox |
| POST_EXPLOIT | 10% | Deep dive on confirmed vulns, chain building |
| REPORTING | 5% | Report generation, finding cleanup |

### False Positive Elimination (v7)

The **FindingVerifier** runs per-category checks:

| Category | Verification Method |
|----------|-------------------|
| XSS | Unique canary tag in unencoded HTML body + text/html Content-Type |
| SSTI | `{{1337*7331}}=9801447` cross-verified with `{{9876*1234}}=12187784` |
| SSRF | OOB callback via interactsh → cloud metadata → internal service |
| LFI | `/etc/passwd` structure regex (≥3 valid entries) |
| RCE | Baseline latency + sleep timing with proper threshold |
| IDOR | PII comparison across different ID responses |
| CORS | Evil origin reflection + credentials mode check |
| SQLi | Trusts sqlmap output (already high-reliability tool) |
| Nuclei | Trusts template output (pre-verified by ProjectDiscovery) |

### OOB (Out-of-Band) Detection

For blind vulnerabilities (blind SSRF, blind XSS, blind XXE):
1. Starts `interactsh-client` on Kali VM
2. Generates unique callback URLs per test
3. Polls for interactions after each tool execution
4. Confirms blind vulnerabilities with OOB evidence

### CVE Intelligence

When technologies are detected during recon:
1. Queries NVD API 2.0 for known CVEs (40+ CPE mappings)
2. Maps CVEs to nuclei templates for automated exploitation
3. Adds CVE context to AI prompt for prioritized testing

---

## Supported Tools (40+)

| Category | Tools |
|----------|-------|
| **Port Scanning** | nmap |
| **Web Scanning** | nikto, whatweb, wpscan |
| **Directory Discovery** | gobuster, feroxbuster |
| **Vulnerability Scanning** | nuclei (auto-updated templates) |
| **SQL Injection** | sqlmap (URL + dump modes) |
| **XSS** | custom xss_test, dalfox, **browser_xss** (DOM XSS with Playwright canary) |
| **SSTI** | custom ssti_test (unique math verification) |
| **SSRF** | custom ssrf_test (OOB + metadata + internal) |
| **Command Injection** | commix |
| **Subdomain Discovery** | subfinder, amass, theHarvester |
| **DNS** | dnsrecon, whois |
| **SSL/TLS** | sslscan, ssl_test |
| **Brute Force** | hydra |
| **Browser** | browser_scan, browser_crawl (Playwright) |
| **OSINT** | waybackurls, httpx |
| **WAF** | wafw00f + custom detection (9 signatures) |
| **Other** | cors_test, csrf_test, jwt_test, graphql_test, idor_test |

## VulnDB (55+ Categories)

Full CVSS scoring, CWE mapping, OWASP 2021 classification, PCI DSS / ISO 27001 / NIST compliance:

`sqli` `xss` `lfi` `ssti` `rce` `ssrf` `csrf` `cors` `idor` `jwt` `xxe` `file_upload` `crlf` `host_header` `http_methods` `smuggling` `subdomain_takeover` `graphql` `deserialization` `clickjacking` `headers` `info` `nuclei` `brute_force` `cache_poison` `websocket` `race_condition` `cloud_misconfig` `dns` `nosql_injection` `ldap_injection` `prototype_pollution` `oauth_misconfig` `saml_bypass` `hpp` `mass_assignment` `bola` `bfla` `session_fixation` `2fa_bypass` `business_logic` `api_abuse` `graphql_batching` `dns_rebinding` `path_traversal` `email_injection` `sspp` `password_reset` `account_takeover` `api_idor` `server_misconfig` `sensitive_data` `cors_preflight` `xml_injection` `insecure_download` `error_handling` `insufficient_logging` `ssrf_pdf` `exposed_admin` `exposed_repo`

## AI Provider System

Auto-fallback with rate limiting, caching, and smart routing:

```
Gemini (Primary) → Groq → HuggingFace → OpenRouter → Ollama (Local)
```

| Provider | Free | Speed | Quality |
|----------|------|-------|---------|
| Gemini | ✅ 15 RPM, 1M token/day | Fast | Excellent |
| Groq | ✅ 30 RPM | Very Fast | Excellent |
| HuggingFace | ✅ Inference API | Medium | Good |
| OpenRouter | ✅ Some models free | Varies | Varies |
| Ollama | ✅ Fully local | Depends | Good |

## Project Structure

```
agenticscanner/
├── agenticscanner/
│   ├── cli.py                    # CLI (Typer + Rich)
│   ├── config.py                 # Configuration
│   ├── pipeline.py               # Multi-target orchestration
│   ├── agents/
│   │   ├── agentic_pentest.py    # CORE ENGINE (~4,200 LOC)
│   │   └── master_agent.py       # LangGraph orchestrator
│   ├── core/
│   │   ├── verifier.py           # Finding verification (v7)
│   │   ├── oob_server.py         # OOB blind detection (v7)
│   │   ├── cve_lookup.py         # NVD CVE intelligence (v7)
│   │   ├── vuln_db.py            # VulnDB (55+ categories)
│   │   ├── waf.py                # WAF detection + evasion
│   │   ├── scope.py              # Scope management
│   │   ├── memory.py             # Episodic memory
│   │   ├── rag.py                # RAG (ChromaDB + nomic-embed)
│   │   └── deduplicator.py       # Finding deduplication
│   ├── ai/
│   │   └── provider.py           # Multi-provider AI + function calling
│   ├── platforms/
│   │   ├── hackerone.py          # HackerOne API v1 client
│   │   ├── bugcrowd.py           # BugCrowd API v4 client
│   │   ├── scope_resolver.py     # Platform scope → pipeline resolver
│   │   └── report_submitter.py   # Auto-submit findings to platforms
│   └── tools/
│       ├── ssh_executor.py       # SSH to Kali VM
│       └── browser_automation.py # Playwright scanner
├── tests/                        # 200 unit + integration tests
├── reports/                      # Generated reports
├── .env.example
└── pyproject.toml
```

## Running Tests

```bash
python -m pytest tests/ -v
# 200 tests across 9 test files:
#   test_detection_logic.py  (31 tests) — SSTI, XSS, LFI, SSRF, SQLi, CORS, CSRF, RCE
#   test_integration.py      (31 tests) — Command injection, verifier, browser, FC schemas
#   test_ai_parsing.py       (12 tests) — AI response parsing edge cases
#   test_vuln_db.py          (30 tests) — VulnDB completeness & enrichment
#   test_scope.py            ( 5 tests) — Scope management
#   test_deduplicator.py     ( 4 tests) — Finding deduplication
#   test_waf.py              ( 5 tests) — WAF detection
#   test_exporter.py         (27 tests) — SARIF, CSV, Markdown export
#   test_verifier.py         (15 tests) — Finding verification & FP elimination
#   test_bounty_platforms.py (40 tests) — HackerOne, BugCrowd, ScopeResolver, ReportSubmitter
```

---

## v7.1 Changelog (Production-Ready Refactor)

### Security (P0 — Critical)
- **Command Injection Prevention**: All 60+ tool handlers now validate URLs/targets via `_validate_url()`, `_validate_target()`, and `_sanitize_shell_arg()`. Centralized shell metacharacter guard in `execute()` dispatcher prevents injection even if individual handlers are bypassed.
- **SSH Command Filtering**: `ssh_command` blocks dangerous patterns (`rm -rf`, `mkfs`, `dd`, fork bombs).
- **Verifier Gate on `add_finding`**: AI-recorded findings now pass through the FindingVerifier before being added — false positives are rejected automatically.

### Browser Automation (P0)
- **`browser_xss` tool**: DOM XSS testing via Playwright — injects payloads into URL params and checks browser console for unique canary strings. Supports 4 XSS vector types (img onerror, script, svg onload, details ontoggle).

### AI Function Calling (P1)
- **64 structured tool schemas** (`FC_TOOL_SCHEMAS`): Full JSON Schema definitions for all tools, enabling native function calling on Gemini/Groq/OpenRouter.
- **`_ai_think()` upgrade**: Tries function calling first for structured tool invocation, falls back to text-based parsing for Ollama and other providers without FC support.

### Tests
- **200 tests** (up from 129): `test_integration.py` (31) + `test_bounty_platforms.py` (40) covering command injection, verifier, browser XSS, FC schemas, HackerOne/BugCrowd APIs, scope resolver, report submitter.

### Bug Bounty Platform Integration (v7.2)
- **HackerOne API v1**: Program listing, structured scope retrieval, bounty range parsing, report submission (dry-run default). Rate limiting (200 req/min) + 1h response cache + exponential backoff.
- **BugCrowd API v4**: Program listing, target groups → targets resolution, VRT-mapped report submission. Rate limiting (100 req/min) + caching.
- **`BountyScopeResolver`**: Platform scope → wildcard expansion (subfinder) → httpx alive probe → AgenticScanner pipeline. Automatic out-of-scope exclusion.
- **`ReportSubmitter`**: Finding → platform-format conversion with severity filtering, verification gates, duplicate prevention, dry-run mode, interactive confirmation.
- **CLI `bounty` command**: `agenticscanner bounty -p hackerone --program paypal -i 50 --concurrent 3`
- **24 VRT mappings** per platform (HackerOne weakness IDs + BugCrowd VRT v2 taxonomy).

---

## Legal Disclaimer

⚠️ **This tool is designed ONLY for authorized penetration testing and bug bounty programs.**

- Only scan targets you have explicit authorization to test
- Follow all applicable laws and regulations
- Practice responsible disclosure
- The authors are not responsible for misuse of this tool

## License

MIT License
