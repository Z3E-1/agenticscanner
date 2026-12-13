# Supported capability matrix

This matrix distinguishes code declaration, local regression evidence, isolated
fixture execution, real platform/lab acceptance and release support. It is a
current product-support view, not a claim that two products have equivalent
performance.

## Status vocabulary

| Status | Meaning |
|---|---|
| `Declared` | A handler, schema or wrapper exists. |
| `Regression` | Offline automated evidence exists; no live target is implied. |
| `Fixture` | Production code executed against a fixed in-memory/local application. |
| `Lab` | Explicit isolated platform/application acceptance was recorded. |
| `Released` | A versioned release note claims the tested capability. |
| `Blocked` | Protected SAFE-1 execution is intentionally unavailable. |

## Product surfaces

| Surface | Current status | Evidence / limits |
|---|---|---|
| Protected CLI admission, budgets, scope and resume | `Regression` | [SAFE-1](EXECUTION_POLICY.md); reviewed native profiles are tested with fake transports. This is not an OS sandbox. |
| RAG in protected scans | `Regression` / `Fixture` | [RAG architecture](RAG_ARCHITECTURE.md); retrieval-only in SAFE-1, 139 local methodology chunks, deterministic ranking benchmark, SQLite fallback. No model-decision A/B claim. |
| Native web audit | `Fixture` + `Lab` | Active families and local cells remain fixture-tested. BlackArch/DVWA legacy lab evidence now covers authenticated crawl, fresh SQLmap confirmation and deterministic SQLi impact proof. This does not establish general live-target precision/recall. |
| Web templates | `Fixture` | 16 pinned generated templates pass isolated fixture contracts. No real-target exploit effectiveness, browser execution or production generated-code runner claim. |
| Authentication and identity planning | `Fixture` | HTML + independent JSON/API in-memory acceptance, checkpoint/history and native planning. OAuth/SSO/MFA, multi-origin semantic authorization and live platform support remain open. |
| API/OpenAPI coverage | `Fixture` | OpenAPI 3/Swagger 2 local fixtures, request-presence and coverage views. YAML/full-schema/semantic business-rule proof remain open. |
| Finding comparison and lifecycle | `Regression` | Stable delta matching, append-only SQLite first/last-seen, open/persistent/resolved/reopened, severity changes and explicit retest outcomes are wired into native report generation. Triage/ownership, crash-recovery stress and real remediation lab acceptance remain open. |
| AI action/reasoning contracts | `Regression` | `evaluate-ai` checks production parser, schema/type/URL validation, duplicate actions, provider absence/empty response, prompt injection and proof quality. Real provider/model decision accuracy and A/B quality remain open. |
| Customer CI gate | `Regression` | Manual self-hosted bounded scan workflow emits redacted JSON/SARIF and separates incomplete from verified findings. The headless default is intentionally GET-oriented; high-impact active tools require an interactive approved-mode workflow and are not silently enabled. |

## Runner and platform support

| Platform/integration | Support level | Honest limit |
|---|---|---|
| Kali SSH profile | `Declared` + `Regression` configuration | No current release/lab certification for every configured tool. Legacy `KALI_SSH_*` aliases remain compatible. |
| BlackArch SSH profile | `Lab` for the exercised path | Authenticated DVWA, SSH, SQLmap, Nikto, Nmap and render-crawl ran in the BlackArch lab. Tool-wide/third-party product compatibility is not certified. |
| Generic Linux SSH | `Declared` | SSH configuration and preflight only; runner must be separately validated. |
| VMware | Not implemented | There is no VMware API integration. |
| Metasploit | `Released` | Full production-ready Metasploit integration: module search, RPC API execution, check-only validation, session management, and direct msfconsole execution. All protected by SAFE-1 approved mode with operator approval and scope validation. |
| Playwright/browser | `Lab` in legacy; `Blocked` in SAFE-1 | Windows `EPERM` fallback and authenticated DVWA render-crawl are exercised in legacy mode. An isolated runner is still required before protected support. |
| Ollama / LM Studio / hosted AI | `Declared` / provider-dependent | The local `gpt-oss-20b-heretic-ara-v3-i1` profile can parse and call tools, but live DVWA runs showed early `finish` decisions and slow/weak generated PoC output. Deterministic planner/proof guards, not model judgment alone, are required. Offline fake-provider acceptance is not model certification. |
| Nessus / Burp / Acunetix / Invicti parity | Not claimed | Capability breadth and local fixtures do not establish equivalent live-target precision, recall, coverage or workflow maturity. |

## Release rule

README and user-facing release notes may move a row beyond `Declared` only after
the matching capability evidence record links a passing result or an explicit
lab/release record. `verify_templates.py`, AST syntax and tool counts are not
execution, detector-accuracy or platform-support evidence.
