# AgenticScanner — AI-Assisted Security Assessment

<div align="center">

**Evidence-tracked security testing for authorized web, API, and infrastructure assessments**

*Hosted and local AI providers • Configurable SSH runners • Direct legacy execution*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![Capability evidence](https://img.shields.io/badge/capabilities-evidence%20tracked-blue.svg)](docs/CAPABILITY_STATUS.md)

</div>

---

## What is it?

AgenticScanner is an **AI-assisted security assessment workbench** combining a **deterministic scanning layer** with an **AI ReAct orchestration layer**. Feature declarations, engine wiring, test-source coverage, and lab/release evidence are tracked separately in the [capability status catalog](docs/CAPABILITY_STATUS.md). A listed integration or vulnerability class is not, by itself, a claim of runtime or lab validation.

### Core Capabilities (Evidence-Based)

| Area | Status | Evidence |
|------|--------|----------|
| **Web/API Scanning** | Fixture + Lab | 15 active detectors in `web_audit`, authenticated DVWA crawl proven |
| **Exploit Generation** | Fixture | 16 pinned templates, deterministic SQLi/LFI/SSTI/CMDi drivers |
| **AI Orchestration** | Regression | 7-scenario offline contract, 91 function-calling schemas |
| **Authentication** | Fixture | HTML + JSON API fixtures, 18-cell identity×endpoint matrix |
| **API Coverage** | Fixture | OpenAPI/Swagger matching, request presence, readable views |
| **Bug Bounty Workflows** | Regression | HackerOne/BugCrowd API clients, scope resolver, dry-run submitter |
| **Reporting** | Fixture | SARIF 2.1.0, CSV, Markdown, HTML, PDF, delta reports |
| **RAG/Knowledge** | Regression + Fixture | ChromaDB + nomic-embed, SQLite fallback, 139 chunks from corpus |
| **Metasploit** | Regression | SSH-backed search + execute (msfconsole + RPC), check-only mode |

### Architecture (Two-Layer Design)

```
┌─────────────────────────────────────────────────────────────────┐
│                      CLI (Typer + Rich)                         │
│  scan • hunt • bounty • resume • status • tools • rag-seed     │
├─────────────────────────────────────────────────────────────────┤
│              Agentic PenTest Engine (ReAct Loop)                │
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
│  Gemini │ Groq │ Ollama │ HuggingFace │ OpenRouter │ NVIDIA │ LM Studio │
├─────────────────────────────────────────────────────────────────┤
│              Tool Executor (SSH to Kali/BlackArch VM)            │
│  90+ _tool_* handlers: nmap, sqlmap, nuclei, nikto, gobuster,   │
│  wpscan, hydra, subfinder, whatweb, feroxbuster, browser, etc.  │
│  + URL validation + shell sanitization on ALL handlers           │
├─────────────────────────────────────────────────────────────────┤
│  RAG (ChromaDB)  │  VulnDB (80+)  │  Memory  │  Scope Manager  │
└──────────────────┴────────────────┴──────────┴──────────────────┘
```

**Key Principle**: Discovery + exploitation run via **deterministic paths** (web_audit, exploit drivers); AI loop provides adaptive orchestration only. All AI providers can fail — deterministic layer still produces findings with impact proof.

---

## Quick Start

### 1. Prerequisites

- **Python 3.10+** (Windows, Linux, or WSL)
- **Kali Linux or BlackArch VM** with SSH enabled (configure IP in `.env`)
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
# Edit .env with your API keys and VM settings
```

**Required `.env` variables:**

```ini
# At least ONE AI key required:
GROQ_API_KEY=gsk_...          # Free: https://console.groq.com/keys
GEMINI_API_KEY=AIza...        # Free: https://aistudio.google.com/app/apikey

# VM SSH connection (REQUIRED):
SCANNER_SSH_HOST=192.168.1.77
SCANNER_SSH_USER=kali
SCANNER_SSH_PASS=kali
# Legacy aliases still work: KALI_SSH_HOST, KALI_SSH_USER, KALI_SSH_PASS

# Optional:
NVD_API_KEY=...               # Faster CVE lookups: https://nvd.nist.gov/developers/request-an-api-key
OPENROUTER_API_KEY=...
HUGGINGFACE_API_KEY=...
NVIDIA_API_KEY=nvapi-...
LMSTUDIO_ENABLED=true
LMSTUDIO_BASE_URL=http://localhost:1234/v1
EXPLOIT_MODEL=qwen2.5-coder  # Optional uncensored model for PoC generation
```

For local models: `OLLAMA_NUM_CTX` controls Ollama context (default `4096`); `LMSTUDIO_CTX` must match the model's **loaded** context. `LMSTUDIO_MAX_TOKENS` defaults to `2048`; with 4K context keep `PROMPT_TOKEN_BUDGET=1800`. `LMSTUDIO_REASONING_EFFORT` empty by default (some models reject it).

### 4. VM Setup (Kali / BlackArch)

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
agenticscanner status    # Check AI providers & SSH connection
agenticscanner tools     # List available tools
```

---

## Usage

### Single Target Scan

```bash
# Default scan (50 iterations)
agenticscanner scan https://target.com

# With specific AI provider
agenticscanner scan https://target.com --provider groq

# Authenticated scan
agenticscanner scan https://target.com --cookies "PHPSESSID=abc123"
agenticscanner scan https://target.com --auth-header "Authorization: Bearer eyJ..."

# With login credentials (auto-relogin on session expiry)
agenticscanner scan https://target.com --login-url https://target.com/login \
    --login-user admin --login-pass password --verify-url https://target.com/dashboard \
    --success-marker "Logout"

# With extra scope
agenticscanner scan https://target.com --scope "*.target.com,api.target.com"
```

The `--legacy` flag is accepted for backward compatibility but not required.

### Scan Profiles

```bash
# Quick: 15 iterations, recon + nuclei + headers only
agenticscanner scan https://target.com --profile quick

# Deep: 100 iterations, all tools, maximum coverage
agenticscanner scan https://target.com --profile deep

# Stealth: 30 iterations, slow timing, WAF evasion
agenticscanner scan https://target.com --profile stealth

# API: 50 iterations, GraphQL/REST/JWT/CORS focus
agenticscanner scan https://target.com --profile api

# WordPress: 40 iterations, wpscan + wp nuclei templates
agenticscanner scan https://target.com --profile wp
```

### Multi-Target Hunt

```bash
agenticscanner hunt targets.txt --iterations 30
```

### Bug Bounty Platform Scan

```bash
# List HackerOne programs
agenticscanner bounty -p hackerone --list

# Scan a HackerOne program (scope auto-resolved)
agenticscanner bounty -p hackerone --program paypal -i 50 --concurrent 3

# BugCrowd scan with auto-submit preview (dry-run)
agenticscanner bounty -p bugcrowd --program tesla -i 100 --auto-submit

# Live submit verified critical/high findings (CAUTION!)
agenticscanner bounty -p hackerone --program shopify --auto-submit --no-dry-run --severity critical,high
```

### Resume Interrupted Scan

```bash
agenticscanner resume <session-id>
```

### Other Commands

```bash
agenticscanner status              # AI providers + SSH status
agenticscanner tools               # List all tools (90+ handlers)
agenticscanner ai                  # Interactive assistant (remembers last 10 turns)
agenticscanner rag-seed            # Seed RAG knowledge base
agenticscanner rag-status          # Check RAG provider and collection counts
agenticscanner rag-ingest ./knowledge/           # Ingest text, HTML, JSON, PDF
agenticscanner rag-ingest-scans ./scan-reports/  # Import historical JSON reports
agenticscanner rag-query "technology or vulnerability question"  # Search with citations
agenticscanner ai-test             # Test AI providers
agenticscanner runner-preflight    # SSH profile preflight (no scan)
agenticscanner evaluate-offline    # Run offline evaluation suite
agenticscanner evaluate-local      # Run detector methods against in-memory fixtures
agenticscanner evaluate-auth       # Run auth acceptance matrix
agenticscanner evaluate-identities # Run identity×endpoint×method worklist
agenticscanner evaluate-api-spec   # Run API contract matching evaluation
agenticscanner evaluate-template   # Run exploit template fixture execution
agenticscanner api-coverage-view saved-report.json  # Offline API coverage view
```

---

## How It Works

### The ReAct Loop

Each iteration:
1. **AI THINKS** — analyzes knowledge base, past results, phase strategy
2. **AI DECIDES** — picks a tool + parameters autonomously (function calling or text parsing)
3. **TOOL EXECUTES** — runs on VM via SSH (or locally for pure-Python tools)
4. **AUTO-DETECT** — extracts findings from tool output
5. **VERIFY** — runs category-specific verification
6. **KNOWLEDGE** — extracts URLs, params, tech stack, forms

### 5 Scan Phases

| Phase | Budget | Focus |
|-------|--------|-------|
| RECON | ~12% | nmap, whatweb, nuclei, subfinder, wafw00f |
| DISCOVERY | ~15% | gobuster, katana, browser_crawl, parameter discovery, api_spec |
| EXPLOITATION | ~45% | sqlmap, xss_test, ssti_test, ssrf_test, deterministic exploit drivers |
| POST_EXPLOIT | ~18% | Deep dive on confirmed vulns, credential ledger, auth-bypass chains |
| REPORTING | ~10% | Report generation, finding cleanup, coverage summary |

### Deterministic Exploit Drivers (LLM-Free)

| Class | Driver | Proof |
|-------|--------|-------|
| SQLi | `sqlmap_dump` (boolean/error/time/UNION) | DB version, table data |
| LFI | Multi-file read (`/etc/passwd`, configs) | File content with structure validation |
| SSTI | Engine-specific RCE probe (`id`, file read) | Command output / file content |
| CMDi | `id` / `whoami` execution | Command output |
| Auth Bypass | Credential replay from SQLi/LFI dumps | Authenticated session + new findings |
| SSRF | OAST callback via interactsh | OOB interaction proof |

### Finding Verification (v7)

| Category | Verification Method |
|----------|-------------------|
| XSS | Unique canary in unencoded HTML body + `text/html` Content-Type |
| SSTI | `{{1337*7331}}=9801447` cross-verified with `{{9876*1234}}=12187784` |
| SSRF | OOB callback via interactsh → cloud metadata → internal service |
| LFI | `/etc/passwd` structure regex (≥3 valid entries) |
| RCE | Baseline latency + sleep timing with proper threshold |
| IDOR | PII comparison across different ID responses |
| CORS | Evil origin reflection + credentials mode check |
| SQLi | Trusts sqlmap output (high-reliability tool) |
| Nuclei | Trusts template output (pre-verified by ProjectDiscovery) |

### OOB (Out-of-Band) Detection

For blind vulnerabilities (blind SSRF, blind XSS, blind XXE):
1. Starts `interactsh-client` on VM
2. Generates unique callback URLs per test
3. Polls for interactions after each tool execution
4. Confirms blind vulnerabilities with OOB evidence

### CVE Intelligence

When technologies are detected during recon:
1. Queries NVD API 2.0 for known CVEs (40+ CPE mappings)
2. Maps CVEs to nuclei templates for automated exploitation
3. Adds CVE context to AI prompt for prioritized testing

---

## Tool Ecosystem (90+ Handlers)

### Web Application Scanning
| Tool | Binary | Capabilities |
|------|--------|--------------|
| Nikto | `nikto` | Web server vuln scan, full scan with all checks |
| Gobuster | `gobuster` | Directory brute-force, DNS subdomain enum, vhost scan |
| Feroxbuster | `feroxbuster` | Fast recursive content discovery (Rust) |
| WhatWeb | `whatweb` | Technology fingerprinting (aggression levels) |
| SQLMap | `sqlmap` | SQLi detection/exploitation, form crawling, DB dumping |
| WPScan | `wpscan` | WordPress vuln scan, brute-force |
| Curl | `curl` | Manual HTTP testing (GET/POST with headers) |

### API Security Testing (Pure Python, No Binary Deps)
- **OpenAPI/Swagger Discovery** — probes 33 common paths, validates JSON schema
- **BOLA/IDOR** — cross-identity object access with SHA-256 response comparison
- **BFLA** — admin endpoint access with regular user creds
- **Rate Limit Bypass** — IP rotation via 14 proxy headers + control validation
- **Mass Assignment** — privileged field injection with readback verification
- **HPP** — duplicate parameters, array notation, encoding tricks
- **gRPC Reflection** — service/method enumeration via `grpcurl`

### Network Scanning
| Method | Description |
|--------|-------------|
| `quick_scan` | Top 1000 TCP SYN scan |
| `full_scan` | All ports + service/version + OS fingerprint + default scripts |
| `vuln_scan` | NSE vulnerability scripts |
| `udp_scan` | Top 100 UDP ports |

### Browser Automation (Playwright)
- **ModernWebScanner** — renders JS, extracts forms, links, inputs, storage, API calls (XHR/fetch/WS), JWT tokens, framework detection
- **Prototype Pollution** — query + fragment vectors, execution-confirmed
- **DOM Clobbering** — named element exposure + sink proximity
- **SPA Crawling** — authenticated context (cookies/headers applied)
- **AuthTester** — JWT `none` alg, weak HS256, missing exp, sensitive payload

### Reconnaissance (Modern Tool Wrappers)
- **Katana** — JS-aware crawler (depth, JSONL output)
- **Arjun** — Hidden HTTP parameter discovery
- **Ffuf** — Fast content/path fuzzing (rate-limited, JSON)
- **XSStrike** — Context-aware XSS reflection/filter analysis

### OSINT/Recon
- **Subfinder** — Passive subdomain enum (recursive)
- **Amass** — Passive/active DNS enum + brute force
- **TheHarvester** — Emails, subdomains, names from 6+ sources
- **Nuclei** — Template-based vuln scanning (severity filter)
- **Httpx** — HTTP probing + tech detection + status/title

### Network/AD Pentesting
- **Hydra/John/Hashcat** — Brute-force, hash cracking
- **CrackMapExec** — SMB/LDAP/WinRM/MSSQL enum, spray, PTH, command exec
- **Kerberoast** — SPN scanning, AS-REP roasting
- **DCSync** — secretsdump.py (DCSync, local SAM/LSA)
- **BloodHound** — SharpHound collection + Neo4j ingestion
- **Pivot** — Chisel, Ligolo-ng, sshuttle, SSH dynamic forwarding
- **Certipy** — ADCS ESC1-8 find, cert request, PFX auth, shadow credentials

### Pure-Python Vulnerability Tools (Always Available)
| Tool | Key Techniques |
|------|----------------|
| **RaceConditionTool** | Barrier-synchronized concurrent requests, double-spend, TOCTOU |
| **CachePoisoningTool** | 36 unkeyed headers, cache deception (48 suffixes), parameter cloaking |
| **FileUploadTool** | 46 extension bypasses, content-type manipulation, 56 path traversal filenames, SVG XSS, polyglots |
| **CORSTool** | 15 origin bypasses, preflight bypass, Vary: Origin missing |
| **DNSTool** | AXFR zone transfer, subdomain takeover (48 fingerprints), DNS rebinding, DNSSEC |
| **BusinessLogicTool** | Price/quantity manipulation (7 strategies), IDOR, privilege injection, workflow bypass |

---

## VulnDB (80+ Categories)

Full CVSS 3.1 scoring, CWE mapping, OWASP 2021 classification, PCI DSS / ISO 27001 / NIST compliance mapping:

```
sqli, xss, lfi, ssti, rce, ssrf, csrf, cors, idor, jwt, xxe, file_upload, crlf,
host_header, http_methods, smuggling, subdomain_takeover, graphql, deserialization,
clickjacking, headers, info, nuclei, brute_force, cache_poison, websocket,
race_condition, cloud_misconfig, dns, nosql_injection, ldap_injection,
prototype_pollution, oauth_misconfig, saml_bypass, hpp, mass_assignment, bola,
bfla, session_fixation, 2fa_bypass, business_logic, api_abuse, graphql_batching,
dns_rebinding, path_traversal, email_injection, sspp, password_reset,
account_takeover, api_idor, server_misconfig, sensitive_data, cors_preflight,
xml_injection, insecure_download, error_handling, insufficient_logging,
ssrf_pdf, exposed_admin, exposed_repo, command_injection, open_redirect,
ssi, ssrf_inband, code_injection, sqli_second_order, xss_stored, lfi_rce,
auth_bypass, privilege_escalation, container_escape
```

---

## AI Provider System

Auto-fallback with rate limiting, caching, and smart routing:

```
Gemini (Primary) → Groq → NVIDIA → HuggingFace → OpenRouter → Ollama → LM Studio
```

| Provider | Free | Speed | Quality | Notes |
|----------|------|-------|---------|-------|
| Gemini | ✅ 15 RPM, 1M token/day | Fast | Excellent | Primary default |
| Groq | ✅ 30 RPM | Very Fast | Excellent | Best for speed |
| NVIDIA | ✅ API key | Fast | Excellent | Nemotron models |
| HuggingFace | ✅ Inference API | Medium | Good | |
| OpenRouter | ✅ Some models free | Varies | Varies | Model marketplace |
| Ollama | ✅ Fully local | Depends | Good | Local inference |
| LM Studio | ✅ Fully local | Depends | Good | Local, uncensored exploit model optional |

**Function Calling**: 91 native JSON schemas for Gemini/Groq/OpenRouter/NVIDIA; text-based parsing fallback for others.

---

## Project Structure

```
agenticscanner/
├── agenticscanner/
│   ├── cli.py                    # CLI (Typer + Rich)
│   ├── config.py                 # Configuration (dataclass + .env)
│   ├── pipeline.py               # Multi-target orchestration (BountyPipeline)
│   ├── agents/                   # AI Engine (split from 9.6k LOC monolith)
│   │   ├── _engine.py            # ReAct loop, phase mgmt, supervisor cascade
│   │   ├── _engine_exploitation.py # Deterministic exploit drivers (Mixin)
│   │   ├── _tool_executor.py     # 90+ _tool_* methods (SSH execution)
│   │   ├── _agp_common.py        # Shared preamble, tool catalog, schemas
│   │   ├── agentic_pentest.py    # Compat shim (13 lines)
│   │   ├── base_agent.py         # Abstract base for specialized agents
│   │   ├── models.py             # Finding, KnowledgeBase, ScanPhase
│   │   ├── replanner.py          # Dynamic re-planner (LangGraph-style)
│   │   └── ai_contract.py        # Prompt injection defense, JSON parsing
│   ├── ai/
│   │   ├── provider.py           # Multi-provider + fallback + FC
│   │   └── rate_limiter.py       # Token bucket per provider
│   ├── infra/                    # Operational infrastructure
│   │   ├── coverage_ledger.py    # Cell-level coverage (endpoint×method×param×detector)
│   │   ├── coverage_history.py   # Historical coverage validation
│   │   ├── api_coverage.py       # OpenAPI contract matching
│   │   ├── api_spec_loader.py    # Multi-format spec loader
│   │   ├── api_runtime.py        # Event bus for API observations
│   │   ├── api_requirements.py   # Request presence rules
│   │   ├── api_session.py        # Engine integration bridge
│   │   ├── identity_coverage.py  # Identity×operation matrix
│   │   ├── identity_planner.py   # Generation-based identity epochs
│   │   ├── identity_session.py   # Engine binding for identity
│   │   ├── deduplicator.py       # Finding deduplication
│   │   ├── context_compressor.py # Tool-specific output compression
│   │   ├── scan_control.py       # Pause/resume/stop/steer channel
│   │   ├── pipeline.py           # Multi-target pipeline
│   │   ├── runner_config.py      # SSH runner configuration
│   │   ├── runner_profiles.py    # Kali/BlackArch profiles + preflight
│   │   ├── ssh_executor.py       # SSH with pool, circuit breaker
│   │   ├── robustness.py         # CircuitBreaker, HealthMonitor, RetryStrategy
│   │   ├── rate_limiter.py       # Token bucket + adaptive throttling
│   │   ├── scope.py              # Target scope management
│   │   ├── secret_manager.py     # Credential masking
│   │   ├── structured_logger.py  # Logging infrastructure
│   │   ├── session_runtime.py    # Session management
│   │   ├── token_manager.py      # Token handling
│   │   ├── oob_server.py         # OAST interactsh server
│   │   ├── auth_verification.py  # Login verification logic
│   │   ├── captcha_solver.py     # CAPTCHA handling
│   │   ├── asset_graph.py        # Asset dependency graph
│   │   └── policy_profiles.py    # Scan policy definitions
│   ├── intel/                    # Intelligence & Knowledge
│   │   ├── vuln_db.py            # Centralized VulnDB (80+ categories)
│   │   ├── rag.py                # RAG (ChromaDB + nomic-embed, SQLite fallback)
│   │   ├── memory.py             # Session persistence + episodic memory
│   │   ├── knowledge_base.py     # Curated pentest playbook
│   │   └── cve_lookup.py         # NVD API 2.0 + CPE mappings
│   ├── platforms/                # Bug Bounty Platform Integration
│   │   ├── hackerone.py          # HackerOne API v1 client
│   │   ├── bugcrowd.py           # BugCrowd API v4 client
│   │   ├── scope_resolver.py     # Scope → subdomain → httpx → pipeline
│   │   └── report_submitter.py   # Submission orchestrator (dry-run default)
│   ├── reporting/                # Report Generation & Export
│   │   ├── exporter.py           # SARIF 2.1.0, CSV, MD, HTML, PDF
│   │   ├── delta_report.py       # Scan-to-scan comparison
│   │   ├── bounty_report.py      # Professional bug bounty reports
│   │   ├── api_coverage.py       # Readable API coverage views
│   │   ├── notifications.py      # Webhook (Slack/Discord) + Email
│   │   └── finding_lifecycle.py  # Append-only SQLite finding journal
│   ├── tools/                    # Tool Framework (BaseTool + Registry)
│   │   ├── base.py               # Hybrid execution (SSH + local fallback)
│   │   ├── registry.py           # ToolRegistry → 47+ StructuredTools
│   │   ├── ssh_executor.py       # SSH singleton + connection pool
│   │   ├── browser_automation.py # Playwright scanner + AuthTester
│   │   ├── web_tools.py          # Nikto, Gobuster, Feroxbuster, WhatWeb, SQLMap, WPScan, Curl
│   │   ├── api_security_tool.py  # Pure-Python API security testing
│   │   ├── nmap_tool.py          # Nmap scanning
│   │   ├── network_tools.py      # AD/Network pentest tools (Metasploit, etc.)
│   │   ├── recon_wrappers.py     # Katana, Arjun, Ffuf, XSStrike
│   │   ├── research_tool.py      # CVE/ExploitDB/GitHub research
│   │   ├── osint_tools.py        # Subfinder, Amass, Nuclei, Httpx, etc.
│   │   ├── race_condition_tool.py
│   │   ├── cache_poisoning_tool.py
│   │   ├── file_upload_tool.py
│   │   ├── cors_tool.py
│   │   ├── dns_tool.py
│   │   └── business_logic_tool.py
│   └── evaluation/               # Offline Evaluation Framework
│       ├── offline.py            # Core evaluator (corpus + observations)
│       ├── local_runner.py       # Real detector methods vs in-memory apps
│       ├── local_fixtures.py     # 50+ test cases (SQLite, HTML, API)
│       ├── auth_runner.py        # Login verification evaluation
│       ├── auth_fixtures.py      # Stateful form/session semantics
│       ├── identity_runner.py    # Identity coverage matrix evaluation
│       ├── api_spec_runner.py    # API coverage engine evaluation
│       ├── api_spec_fixture.py   # OpenAPI/Swagger in-memory fixtures
│       ├── api_auth_fixture.py   # JSON API auth fixtures
│       ├── ai_acceptance.py      # AI contract parsing evaluation
│       ├── rag_benchmark.py      # Hybrid reranking benchmark
│       ├── template_runner.py    # Exploit template fixture execution
│       └── template_fixture.py   # In-memory HTTP endpoints for templates
├── tests/                        # 1300+ unit + integration tests
├── scripts/                      # Utility scripts (bench, bootstrap, etc.)
├── knowledge/                    # Local security corpus (Markdown)
├── docs/                         # Documentation (architecture, contracts, etc.)
├── .env.example
├── pyproject.toml
└── README.md
```

---

## Running Tests

```bash
python -m pytest tests/ -v
# 1300+ tests across 20+ test files covering:
#   - Detection logic (SSTI, XSS, LFI, SSRF, SQLi, CORS, CSRF, RCE)
#   - Integration (command injection, verifier, browser, FC schemas)
#   - AI parsing (response parsing edge cases)
#   - VulnDB (completeness & enrichment)
#   - Scope management
#   - Finding deduplication
#   - WAF detection
#   - Exporters (SARIF, CSV, Markdown)
#   - Finding verification & FP elimination
#   - Bounty platforms (HackerOne, BugCrowd, ScopeResolver, ReportSubmitter)
#   - Tool catalog contracts
#   - Runner profiles & CLI
#   - Authentication verification & fixtures
#   - Identity coverage & evaluation
#   - API spec coverage & fixtures
#   - Web audit coverage & policy
#   - Research tool
#   - Template generation & evaluation
#   - Local fixture evaluation
```

```bash
# Run evaluation suite
agenticscanner evaluate-offline
agenticscanner evaluate-local
agenticscanner evaluate-auth
agenticscanner evaluate-identities
agenticscanner evaluate-api-spec
agenticscanner evaluate-template --kind all
```

---

## Documentation

| Document | Purpose |
|----------|---------|
| [Capability Status](docs/CAPABILITY_STATUS.md) | Evidence-tracked capability matrix (Declared/Regression/Fixture/Lab/Released) |
| [Capability Evidence Guide](docs/CAPABILITY_EVIDENCE.md) | How to maintain evidence ledger |
| [Support Matrix](docs/SUPPORT_MATRIX.md) | Platform/integration support levels with honest limits |
| [Architecture](docs/ARCHITECTURE.md) | Developer guide: two-layer design, folder map, how to add features |
| [Development Plan](docs/DEVELOPMENT_PLAN.md) | 6-phase plan synthesizing Shannon, Strix, ARTEX patterns |
| [Geliştirme Yol Haritası](docs/GELISTIRME_YOL_HARITASI.md) | Turkish roadmap with verified gaps and priorities |
| [Auth Verification](docs/AUTH_VERIFICATION.md) | Login verification contract (verify_url + success_marker) |
| [API Coverage](docs/API_COVERAGE.md) | API contract matching, request presence, readable views |
| [Identity Coverage](docs/IDENTITY_COVERAGE.md) | Identity×endpoint×method worklist and acceptance matrix |
| [Web Audit Coverage](docs/WEB_AUDIT_COVERAGE.md) | Coverage snapshot contract, audit_point, incomplete handling |
| [Exploit Generation](docs/EXPLOIT_GENERATION.md) | Code generation contract (provider errors, syntax, static checks) |
| [Runner Evaluation](docs/RUNNER_EVALUATION.md) | SSH profile preflight, offline/local evaluation guide |
| [RAG Architecture](docs/RAG_ARCHITECTURE.md) | ChromaDB + SQLite fallback, trust levels, ingestion |
| [Competitive Review](docs/COMPETITIVE_CAPABILITY_REVIEW.md) | Market position vs Strix, Shannon, ZAP, Burp, XBOW, Horizon3 |
| [Finding Lifecycle](docs/FINDING_LIFECYCLE.md) | Append-only SQLite journal, delta matching, retest outcomes |

---

## Legal Disclaimer

⚠️ **This tool is designed ONLY for authorized penetration testing and bug bounty programs.**

- Only scan targets you have explicit authorization to test
- Follow all applicable laws and regulations
- Practice responsible disclosure
- The authors are not responsible for misuse of this tool

---

## License

MIT License — see [LICENSE](LICENSE) file for details.

---

## Contributing

See [DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) for the phased roadmap. Key principles:

1. **Evidence over claims** — every capability needs test-source or lab evidence
2. **Deterministic first** — new checks go in deterministic layer; AI orchestrates
3. **No demo code** — acceptance criteria: "completed + actually works"
4. **Single source of truth** — capability registry drives README, roadmap, TODO