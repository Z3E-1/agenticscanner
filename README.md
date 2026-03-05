# AgenticScanner v7 — Autonomous AI Bug Bounty Engine

<div align="center">

**AI-Powered Autonomous Penetration Testing & Bug Bounty Hunter**

*Groq • Gemini • Ollama • HuggingFace • OpenRouter × Kali Linux × Playwright*

[![Python 3.10+](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![Tests](https://img.shields.io/badge/tests-129%20passed-brightgreen.svg)]()
[![VulnDB](https://img.shields.io/badge/VulnDB-55%2B%20categories-orange.svg)]()

</div>

---

## What is it?

AgenticScanner is a fully autonomous AI pentester that combines:

- **40+ Kali Linux tools** via SSH (nmap, sqlmap, nuclei, nikto, gobuster, etc.)
- **5 AI providers** with smart fallback routing
- **Custom ReAct loop** — AI decides what to test, not you
- **Real-time finding verification** — 96% → <10% false positive rate
- **OOB blind vulnerability detection** (interactsh integration)
- **Browser automation** (Playwright-based DOM XSS, SPA crawling)
- **NVD CVE intelligence** (technology → known CVE mapping)
- **WAF detection & adaptive evasion** (9 signatures)
- **RAG knowledge system** (ChromaDB + nomic-embed-text)
- **Professional bug bounty reports** (HTML, Markdown, JSON)

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      CLI (Typer + Rich)                         │
│   scan • hunt • resume • status • tools • rag-seed • ai-test   │
├─────────────────────────────────────────────────────────────────┤
│              Agentic PenTest Engine v7 (ReAct Loop)             │
│  ┌─────────────────────────────────────────────────────────┐    │
│  │  5 Phases: RECON → DISCOVERY → EXPLOIT → POST → REPORT │    │
│  │  AI decides tools + params autonomously each iteration  │    │
│  └─────────────────────────────────────────────────────────┘    │
├──────────┬──────────┬───────────┬──────────┬────────────────────┤
│ Verifier │ OOB Srv  │ CVE Intel │ WAF/EVA  │ Browser (Playwright)│
│ FP<10%   │interactsh│ NVD 2.0   │ 9 sigs   │ DOM XSS, SPA crawl │
├──────────┴──────────┴───────────┴──────────┴────────────────────┤
│              AI Provider Layer (Auto-Fallback + Cache)           │
│  Gemini │ Groq │ Ollama │ HuggingFace │ OpenRouter             │
├─────────────────────────────────────────────────────────────────┤
│              Tool Executor (SSH to Kali VM)                      │
│  40+ tools: nmap, sqlmap, nuclei, nikto, gobuster, wpscan,     │
│  hydra, subfinder, whatweb, dalfox, commix, feroxbuster...     │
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
agenticscanner scan https://target.com

# With specific AI provider
agenticscanner scan https://target.com --provider groq

# Authenticated scan
agenticscanner scan https://target.com --cookies "PHPSESSID=abc123"
agenticscanner scan https://target.com --auth-header "Authorization: Bearer eyJ..."

# With extra scope
agenticscanner scan https://target.com --scope "*.target.com,api.target.com"
```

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

### Resume Interrupted Scan

```bash
agenticscanner resume <session-id>
```

### Other Commands

```bash
agenticscanner status       # AI providers + SSH status
agenticscanner tools        # List all tools
agenticscanner rag-seed     # Seed RAG knowledge base
agenticscanner ai-test      # Test AI providers
```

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
| **XSS** | custom xss_test, dalfox |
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
│   │   ├── agentic_pentest.py    # CORE ENGINE (~3,750 LOC)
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
│   │   └── provider.py           # Multi-provider AI (5 providers)
│   └── tools/
│       ├── ssh_executor.py       # SSH to Kali VM
│       └── browser_automation.py # Playwright scanner
├── tests/                        # 129 unit tests
├── reports/                      # Generated reports
├── .env.example
└── pyproject.toml
```

## Running Tests

```bash
python -m pytest tests/ -v
# 129 tests across 7 test files:
#   test_detection_logic.py  (31 tests) — SSTI, XSS, LFI, SSRF, SQLi, CORS, CSRF, RCE
#   test_ai_parsing.py       (12 tests) — AI response parsing edge cases
#   test_vuln_db.py          (30 tests) — VulnDB completeness & enrichment
#   test_scope.py            ( 5 tests) — Scope management
#   test_deduplicator.py     ( 4 tests) — Finding deduplication
#   test_waf.py              ( 5 tests) — WAF detection
#   test_exporter.py         (27 tests) — SARIF, CSV, Markdown export
#   test_verifier.py         (15 tests) — Finding verification & FP elimination
```

---

## Legal Disclaimer

⚠️ **This tool is designed ONLY for authorized penetration testing and bug bounty programs.**

- Only scan targets you have explicit authorization to test
- Follow all applicable laws and regulations
- Practice responsible disclosure
- The authors are not responsible for misuse of this tool

## License

MIT License
