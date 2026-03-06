# AgenticScanner v8.0 — Development Plan

**Prepared:** 2025-01-XX  
**Current Version:** 7.2.0  
**Status:** 203 tests passing, 0 failures  
**Codebase:** ~8,500+ LOC across 36+ source files

---

## Phase 1: Advanced Attack Capabilities (v7.3)
**Priority:** HIGH | **ETA:** 2 weeks

### 1.1 GraphQL Attack Module
- [ ] Introspection query automation (field/type enumeration)
- [ ] Batch query abuse detection (DoS via nested queries)
- [ ] Authorization bypass testing per field/mutation
- [ ] Schema-based fuzzing (generate mutations with invalid types)
- [ ] Tools: custom GraphQL introspection + Clairvoyance integration

### 1.2 WebSocket Security Testing
- [ ] WebSocket handshake hijacking detection
- [ ] CSWSH (Cross-Site WebSocket Hijacking) check
- [ ] Message injection fuzzing
- [ ] Origin validation bypass testing
- [ ] Integration with Burp WebSocket tools via SSH

### 1.3 API Security (REST + gRPC)
- [ ] OpenAPI/Swagger spec auto-discovery and parsing
- [ ] BOLA/BFLA automated endpoint testing
- [ ] Rate limit bypass techniques (header rotation, IP spoofing detection)
- [ ] Mass assignment detection via response diff analysis
- [ ] Parameter pollution (HPP) systematic testing
- [ ] gRPC reflection enumeration and method fuzzing

### 1.4 Advanced Authentication Attacks
- [ ] OAuth2 flow manipulation (redirect_uri, state, code reuse)
- [ ] SAML XML signature wrapping attacks
- [ ] JWT algorithm confusion (RS256→HS256, none, jwk injection)
- [ ] Password reset flow poisoning (Host header, email parameter)
- [ ] 2FA bypass automation (race conditions, backup code brute-force)

---

## Phase 2: Intelligence & Reconnaissance (v7.4)
**Priority:** HIGH | **ETA:** 2 weeks

### 2.1 Passive Intelligence Gathering
- [ ] Certificate Transparency log monitoring (crt.sh API)
- [ ] DNS zone transfer attempts + DNSSEC validation
- [ ] SPF/DKIM/DMARC analysis for email security
- [ ] GitHub/GitLab secret scanning (API keys, tokens in repos)
- [ ] Shodan/Censys integration for exposed service discovery
- [ ] Google dorking automation for sensitive file discovery

### 2.2 JavaScript Analysis
- [ ] JS file endpoint extraction (regex + AST parsing)
- [ ] Source map detection and download for de-obfuscation
- [ ] API key/secret detection in client-side code
- [ ] DOM sink/source analysis for DOM XSS
- [ ] Webpack chunk analysis for hidden routes

### 2.3 Cloud Infrastructure Detection
- [ ] AWS S3 bucket enumeration and permission testing
- [ ] Azure blob storage misconfiguration check
- [ ] GCP bucket and metadata endpoint testing
- [ ] Cloud metadata SSRF exploitation (169.254.169.254)
- [ ] Terraform/CloudFormation state file exposure detection

---

## Phase 3: Engine Intelligence (v7.5)
**Priority:** MEDIUM-HIGH | **ETA:** 3 weeks

### 3.1 Multi-Agent Architecture
- [ ] Specialized sub-agents: ReconAgent, ExploitAgent, ReportAgent
- [ ] Agent-to-agent communication protocol
- [ ] Shared finding database with real-time sync
- [ ] Dynamic task allocation based on discovered attack surface
- [ ] Parallel execution with dependency-aware scheduling

### 3.2 RAG Knowledge Base Enhancement
- [ ] NVD auto-update mechanism (daily CVE sync)
- [ ] HackerOne public disclosure corpus integration
- [ ] Custom technique knowledge base (payloads, bypasses per WAF)
- [ ] Retrieval-augmented exploit generation (past PoCs → new targets)
- [ ] Context window management for very large scans

### 3.3 Adaptive Scanning Intelligence
- [ ] Technology fingerprint → attack priority matrix
- [ ] WAF-specific evasion payload selection (per WAF vendor)
- [ ] Scan depth auto-adjustment based on response analysis
- [ ] False positive learning (user feedback → model tuning)
- [ ] Scan resume capability (checkpoint/restore)

### 3.4 Verification Engine V2
- [ ] Blind verification improvements (OOB timing analysis)
- [ ] Multi-step vulnerability chain verification
- [ ] Environment-specific verification (staging vs prod detection)
- [ ] Confidence scoring calibration from historical data
- [ ] Screenshot evidence capture for visual vulnerabilities

---

## Phase 4: Platform & Integration (v7.6)
**Priority:** MEDIUM | **ETA:** 2 weeks

### 4.1 Bug Bounty Platform Enhancements
- [ ] HackerOne auto-triage based on response patterns
- [ ] BugCrowd VRT (Vulnerability Rating Taxonomy) auto-mapping
- [ ] Intigriti platform integration
- [ ] YesWeHack platform integration
- [ ] Duplicate detection via platform search API
- [ ] Bounty estimation based on historical payouts

### 4.2 CI/CD Pipeline Integration
- [ ] GitHub Actions workflow template
- [ ] GitLab CI/CD pipeline integration
- [ ] Jenkins plugin skeleton
- [ ] SARIF output format for GitHub Code Scanning
- [ ] DAST-in-pipeline mode (fast scan profile)

### 4.3 Compliance & Reporting
- [ ] PCI DSS compliance mapping for findings
- [ ] SOC 2 control mapping
- [ ] ISO 27001 Annex A mapping
- [ ] Executive PDF report with charts (matplotlib/plotly)
- [ ] Trend analysis across multiple scans of same target
- [ ] JIRA/ServiceNow ticket creation for findings

---

## Phase 5: Robustness & Reliability (v8.0)
**Priority:** HIGH | **ETA:** 3 weeks

### 5.1 Error Handling & Resilience
- [ ] Tool crash isolation (process-level sandboxing)
- [ ] SSH connection pool health monitoring with auto-reconnect
- [ ] Graceful degradation when tools are unavailable
- [ ] Scan state persistence to disk (resume after crash)
- [ ] Memory usage monitoring and automatic pagination

### 5.2 Security Hardening
- [ ] All subprocess calls audited for injection (complete shell_arg sanitization)
- [ ] API key encryption at rest (keyring/vault integration)
- [ ] Audit logging for all tool executions
- [ ] Network egress controls (prevent scanning non-targets)
- [ ] Rate limiting per target to avoid detection

### 5.3 Test Infrastructure
- [ ] Integration test suite with Docker Compose (DVWA, Juice Shop, WebGoat)
- [ ] Fuzzing tests for all input parsers (hypothesis, atheris)
- [ ] Performance benchmarks (scan time per target type)
- [ ] Coverage target: 90%+ (currently ~40% estimated)
- [ ] Contract tests for all platform API integrations
- [ ] Load testing for concurrent scan capacity

### 5.4 Performance Optimization
- [ ] Async I/O throughout (replace blocking SSH calls)
- [ ] Connection pooling for all HTTP clients
- [ ] Finding deduplication at stream level (not post-scan)
- [ ] Tool output parsing with streaming (don't wait for full output)
- [ ] Parallel tool execution with configurable concurrency

---

## Phase 6: UI & Observability (v8.1)
**Priority:** LOW-MEDIUM | **ETA:** 4 weeks

### 6.1 Web Dashboard
- [ ] FastAPI backend with WebSocket real-time updates
- [ ] React/Vue frontend with scan progress visualization
- [ ] Finding management (mark as false positive, assign severity)
- [ ] Target management (scope definition, scheduling)
- [ ] Historical scan comparison and trend charts

### 6.2 Observability
- [ ] OpenTelemetry tracing for scan pipeline
- [ ] Prometheus metrics (scan duration, finding counts, tool usage)
- [ ] Structured JSON logging with correlation IDs
- [ ] Alerting on critical findings (Slack, Discord, email)
- [ ] Cost tracking for AI API calls per scan

---

## Bug Fixes Applied in v7.2 (This Session)

| # | File | Bug | Fix |
|---|------|-----|-----|
| 1 | agentic_pentest.py | CVE phase used string "DISCOVERY" | Changed to `ScanPhase.DISCOVERY` enum |
| 2 | agentic_pentest.py | Engine version reported "v5" | Updated to "v7.2" |
| 3 | __init__.py | Version mismatch (1.0.0) | Synced to 7.2.0 |
| 4 | pyproject.toml | Version mismatch (7.0.0) | Synced to 7.2.0 |
| 5 | ssh_executor.py | SSHPool NameError in finally | Added `conn = None` guard |
| 6 | zap_tool.py | Infinite loops in spider/active scan | Added configurable timeouts |
| 7 | osint_tools.py | Shell injection via echo pipe | Applied `shlex.quote()` |
| 8 | provider.py | `BaseException` catch too broad | Narrowed to `Exception` |
| 9 | rate_limiter.py | Cache hash collision (truncated) | Full prompt hash, 32 chars |
| 10 | vuln_db.py | `enrich_finding` ignored severity | Added `severity_override` with `dataclasses.replace()` |
| 11 | deduplicator.py | Title not in fingerprint | Added title to hash key |
| 12 | test_integration.py | LiveKali fixture TypeError | Used `object.__new__()` pattern |
| 13 | rag.py | No fallback when Ollama unavailable | Added sentence-transformers fallback chain |
| 14 | exploit_chain.py | Advisory-only, no execution | Full rewrite with tool call generation + extraction |
| 15 | bounty_report.py | Duplicate CVSS/CWE/remediation data | Replaced with vuln_db.py centralized lookups |
| 16 | registry.py | `asyncio.run()` crash in event loop | Added `_run_async()` with ThreadPoolExecutor fallback |
| 17 | All files | Version strings inconsistent | Unified to v7.2 across 11 files |
| 18 | test_bounty_platforms.py | Weakness assertion used old string | Updated to numeric CWE ID (60) |

---

## Architecture Notes

```
┌──────────────────────────────────────────────────────┐
│                    CLI (cli.py)                       │
├──────────────────────────────────────────────────────┤
│              AgenticPentestEngine                     │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐│
│  │ AI Provider  │  │ RAG Knowledge│  │  Verifier   ││
│  │ (FC-first)   │  │ Base (ChromaDB│  │ (15 types) ││
│  │ Gemini/Groq  │  │ + ST embed)  │  │             ││
│  └─────────────┘  └──────────────┘  └─────────────┘│
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐│
│  │ ToolExecutor │  │ ExploitChain │  │  OOB Server ││
│  │ (53 handlers)│  │ (6 chains)   │  │ (interactsh)││
│  └──────┬──────┘  └──────────────┘  └─────────────┘│
├─────────┼────────────────────────────────────────────┤
│         ▼                                            │
│  ┌─────────────────────────────────────────────────┐│
│  │              SSH Executor (Kali VM)              ││
│  │  nmap • nikto • sqlmap • nuclei • hydra • ...   ││
│  │  gobuster • feroxbuster • subfinder • amass     ││
│  │  wpscan • whatweb • searchsploit • enum4linux   ││
│  └─────────────────────────────────────────────────┘│
├──────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐│
│  │  HackerOne   │  │  BugCrowd    │  │  Report Gen ││
│  │  API Client  │  │  API Client  │  │  HTML/MD/JSON│
│  └─────────────┘  └──────────────┘  └─────────────┘│
└──────────────────────────────────────────────────────┘
```

---

## Metrics Target for v8.0

| Metric | Current (v7.2) | Target (v8.0) |
|--------|---------------|---------------|
| Tests | 203 | 400+ |
| Coverage | ~40% | 90%+ |
| Source Files | 36 | 45+ |
| LOC | ~8,500 | ~15,000 |
| Tool Integrations | 25 | 35+ |
| Vulnerability Categories | 54 | 70+ |
| FC Tool Schemas | 62 | 80+ |
| Platform Integrations | 2 | 4+ |
| Scan Duration (avg) | — | <30min |
