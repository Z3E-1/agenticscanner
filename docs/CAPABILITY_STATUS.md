# Capability status and evidence

> Generated from source declarations. This is a code inventory, not a product certification.
> The generator parses source with `ast`; it does not import modules, execute templates, scan targets, or contact systems.

## How to read this catalog

`Declared` means source contains a handler/template. `Prompt catalog` and `Function-call schema` indicate catalog wiring. Evidence links identify source records with an explicit scope. They do not attest that tests passed, a lab succeeded, or a version supports the capability. Empty records mean unknown, not passed or failed. The editable evidence ledger is [capability_evidence.json](capability_evidence.json); [capability_status.json](capability_status.json) is generated for consumers.

## AI tools

| Tool | Executor handler | Prompt catalog | Function-call schema | Policy profile | Exposure | Regression sources | Lab sources | Release sources |
|---|---:|---:|---:|---|---|---|---|---|
| `access_control_test` | Yes | No | No | reviewed_http | Executor only; not advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `ad_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `add_finding` | Yes | Yes | Yes | local | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `add_note` | Yes | Yes | Yes | local | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_audit` | Yes | Yes | Yes | reviewed_http | Advertised | Not recorded | Not recorded | Not recorded |
| `api_bfla` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_bola` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_discover` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-auth-command-policy](#api-auth-command-policy), [api-contract-runtime-coverage](#api-contract-runtime-coverage), [api-readable-operation-coverage](#api-readable-operation-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_full_scan` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-readable-operation-coverage](#api-readable-operation-coverage), [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_mass_assign` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_ratelimit` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `api_spec` | Yes | Yes | Yes | blocked_external_runner | Advertised | [api-contract-runtime-coverage](#api-contract-runtime-coverage), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_2fa_bypass` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_jwt_alg` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_jwt_none` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_oauth_state` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [api-auth-command-policy](#api-auth-command-policy), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_pwd_reset` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `auth_session_fix` | Yes | Yes | Yes | reviewed_wrapper | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `browser_crawl` | Yes | Yes | Yes | blocked_isolated_browser | Advertised | [browser-preflight-and-central-curl](#browser-preflight-and-central-curl), [browser-request-policy](#browser-request-policy), [catalog-contract](#catalog-contract), [experimental-cli-policy-review](#experimental-cli-policy-review), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `browser_scan` | Yes | Yes | Yes | blocked_isolated_browser | Advertised | [browser-preflight-and-central-curl](#browser-preflight-and-central-curl), [browser-request-policy](#browser-request-policy), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `browser_xss` | Yes | Yes | Yes | blocked_isolated_browser | Advertised | [browser-request-policy](#browser-request-policy), [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `burp_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `cache_poison_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `clickjacking_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `cloud_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `cmdi_test` | Yes | No | Yes | reviewed_http | Advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `commix_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `cors_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `crawl_and_extract_params` | Yes | No | No | reviewed_http | Executor only; not advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `crlf_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `csrf_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `curl_get` | Yes | Yes | Yes | reviewed_http | Advertised | [browser-preflight-and-central-curl](#browser-preflight-and-central-curl), [browser-request-policy](#browser-request-policy), [catalog-contract](#catalog-contract), [cli-operator-approval](#cli-operator-approval), [dispatcher-admission](#dispatcher-admission), [durable-admission-review](#durable-admission-review), [experimental-cli-policy-review](#experimental-cli-policy-review), [policy-checkpoint-resume](#policy-checkpoint-resume), [safe-profile-acceptance](#safe-profile-acceptance), [shared-ssh-policy](#shared-ssh-policy), [transport-boundaries](#transport-boundaries) | Not recorded | Not recorded |
| `curl_post` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `dalfox_xss` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `deserialization_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `dirsearch` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `dns_recon` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `execute_exploit_chain` | Yes | Yes | Yes | local | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `fetch_page` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `file_upload_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `finish` | Yes | Yes | Yes | local | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `gobuster_dir` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `graphql_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `grpc_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `host_header_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `http2_check` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `http_methods_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `hydra_brute` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `idor_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `js_analyze` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `jwt_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `ldap_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `lfi_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `login` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [dispatcher-admission](#dispatcher-admission), [protected-login-identity-proof](#protected-login-identity-proof), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `login_and_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [protected-login-identity-proof](#protected-login-identity-proof), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `metasploit_execute` | Yes | Yes | Yes | blocked_external_runner | Advertised | Not recorded | Not recorded | Not recorded |
| `metasploit_search` | Yes | Yes | Yes | blocked_external_runner | Advertised | Not recorded | Not recorded | Not recorded |
| `multi_tool` | No | No | Yes | engine_dispatch | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `net_discover` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `nikto_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `nmap_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `nosqli_test` | Yes | No | Yes | reviewed_http | Advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `nuclei_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `open_redirect_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `privesc_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `race_condition_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `rate_limit_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `recon_async` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `searchsploit` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `security_headers` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `set_auth` | Yes | Yes | Yes | local | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `shodan_search` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `smb_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `smuggling_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `snmp_enum` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `solve_captcha` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `sqli_probe` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `sqli_test` | Yes | No | No | reviewed_http | Executor only; not advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `sqlmap_dump` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance), [sqlmap-finding-link](#sqlmap-finding-link), [sqlmap-ordering](#sqlmap-ordering) | Not recorded | Not recorded |
| `sqlmap_forms` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `sqlmap_post` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `sqlmap_url` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [safe-profile-acceptance](#safe-profile-acceptance), [sqlmap-ordering](#sqlmap-ordering) | Not recorded | Not recorded |
| `ssh_command` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `ssl_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `ssrf_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `ssti_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `stored_xss_test` | Yes | No | Yes | reviewed_http | Advertised | [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `subdomain_takeover_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `subfinder` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `theharvester` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `wafw00f` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `wayback_urls` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `web_audit` | Yes | Yes | Yes | reviewed_http | Advertised | [api-contract-runtime-coverage](#api-contract-runtime-coverage), [api-readable-operation-coverage](#api-readable-operation-coverage), [catalog-contract](#catalog-contract), [finding-lifecycle-journal](#finding-lifecycle-journal), [local-web-detector-applications](#local-web-detector-applications), [native-identity-planner-history](#native-identity-planner-history), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [protected-ci-scan-gate](#protected-ci-scan-gate), [protected-login-identity-proof](#protected-login-identity-proof), [safe-profile-acceptance](#safe-profile-acceptance), [web-audit-incomplete-coverage](#web-audit-incomplete-coverage), [web-audit-policy-review](#web-audit-policy-review), [web-static-analysis-controls](#web-static-analysis-controls) | Not recorded | Not recorded |
| `websocket_test` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `whatweb` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `xss_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `xxe_test` | Yes | Yes | Yes | reviewed_http | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `zap_alerts` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `zap_scan` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |
| `zap_spider` | Yes | Yes | Yes | blocked_external_runner | Advertised | [catalog-contract](#catalog-contract), [safe-profile-acceptance](#safe-profile-acceptance) | Not recorded | Not recorded |

Source counts: 99 executor handlers, 93 prompt-catalog entries, 97 function-call schemas.

Executor-only entries are not automatically exposed by this inventory. Their absence from the AI catalogs does not establish why they were omitted or whether they are ready for public use. `multi_tool` is routed by the engine rather than a `_tool_*` executor handler.

## Exploit template classes

| Class | Declared | Generator dispatch | Regression sources | Lab sources | Release sources |
|---|---:|---:|---:|---:|---:|
| `auth_bypass` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `crlf` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `deserialization` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `file_upload` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `idor` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `jwt` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `lfi` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `nosql_injection` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `open_redirect` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `path_traversal` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `rce` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `sqli` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `ssrf` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `ssti` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `xss` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |
| `xxe` | Yes | Yes | [canonical-template-fixture](#canonical-template-fixture), [template-generation](#template-generation) | Not recorded | Not recorded |

Source count: 16 unique template classes.

## Evidence records

### canonical-template-fixture

Kind: `regression`. Scope: `handler_logic`. Source references only.

Runs pinned generated template main functions against fixed in-memory HTTP-shaped fixtures. All mode covers all 16 registered classes with vulnerable, safe, transport-error and blocked cases; XSS additionally covers reflected, escaped and constant HTML baselines. The adapter enforces fixture origin/path, method, imports and request limits without sockets, subprocesses, providers or target input. This proves narrow trusted-template/fixture execution only: no real application, browser JavaScript, SSH, arbitrary-code sandbox, native policy runner or VM/lab verification.

- [tests/test_template_execution_unit.py::test_generated_canonical_source_executes_and_retains_seven_payloads](../tests/test_template_execution_unit.py#L24)
- [tests/test_template_execution_unit.py::test_constant_page_is_not_mistaken_for_input_dependent_reflection](../tests/test_template_execution_unit.py#L17)
- [tests/test_template_execution_unit.py::test_negative_controls_complete_without_reflection_observations](../tests/test_template_execution_unit.py#L38)
- [tests/test_template_execution_unit.py::test_failed_baseline_is_incomplete_and_does_not_run_payload_loop](../tests/test_template_execution_unit.py#L46)
- [tests/test_template_execution_unit.py::test_partial_probe_failure_keeps_observations_but_marks_coverage_incomplete](../tests/test_template_execution_unit.py#L54)
- [tests/test_template_execution_unit.py::test_template_report_distinguishes_local_execution_from_browser_and_native_runner](../tests/test_template_execution_unit.py#L106)
- [tests/test_template_execution_unit.py::test_all_mode_checks_and_executes_every_template_in_isolated_fixtures](../tests/test_template_execution_unit.py#L122)
- [tests/test_template_execution_unit.py::test_cli_runs_only_fixed_fixture_and_returns_machine_readable_results](../tests/test_template_execution_unit.py#L171)

### api-readable-operation-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

Common API metadata is rendered in native HTML, Markdown and bounty reports; zero-finding native coverage still exports Markdown. Offline CLI reads saved reports and optionally joins an explicitly supplied matching local contract/base for escaped path templates. Counts are recomputed, historical/unmatched/unattempted work remains explicit, display limits are disclosed, invalid API data preserves findings and raw runtime secrets are excluded from this view. Tests cover report/CLI logic only, not target execution, detector accuracy or whole-engine lab support.

- [tests/test_api_coverage_view_unit.py::test_native_zero_finding_report_still_exports_markdown_only](../tests/test_api_coverage_view_unit.py#L163)
- [tests/test_api_coverage_view_unit.py::test_native_template_renders_safe_shared_section](../tests/test_api_coverage_view_unit.py#L153)
- [tests/test_api_coverage_view_unit.py::test_bounty_json_markdown_html_all_keep_coverage_without_raw_secrets](../tests/test_api_coverage_view_unit.py#L142)
- [tests/test_api_coverage_view_unit.py::test_cli_reads_supported_local_report_shapes](../tests/test_api_coverage_view_unit.py#L177)
- [tests/test_api_coverage_view_unit.py::test_local_contract_display_requires_exact_hash_and_base](../tests/test_api_coverage_view_unit.py#L61)
- [tests/test_api_coverage_view_unit.py::test_contract_templates_are_only_in_explicit_view_and_are_escaped](../tests/test_api_coverage_view_unit.py#L77)
- [tests/test_api_coverage_view_unit.py::test_counts_and_attempt_flags_are_recomputed_from_records](../tests/test_api_coverage_view_unit.py#L99)

### api-wrapper-http-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

Existing HTTP API wrapper requests feed common contract coverage with fixed source labels, distinct HTTP status/error outcomes and request-presence assessments. Fake command results exercise actual native handlers, full-scan contract registration before business calls, credential/origin binding, context change, policy propagation, task-local observer cleanup and historical schema 1/2 compatibility. No target/SSH/AI execution, new dispatcher permission, semantic vulnerability confirmation or lab certification.

- [tests/test_api_runtime_unit.py::test_actual_native_handlers_bind_runtime_observations](../tests/test_api_runtime_unit.py#L221)
- [tests/test_api_runtime_unit.py::test_actual_rate_limit_loop_preserves_200_to_429_transition](../tests/test_api_runtime_unit.py#L119)
- [tests/test_api_runtime_unit.py::test_full_scan_registers_contract_before_business_requests_and_keeps_private_data_out](../tests/test_api_runtime_unit.py#L251)
- [tests/test_api_runtime_unit.py::test_native_handler_returns_incomplete_on_transport_failure](../tests/test_api_runtime_unit.py#L235)
- [tests/test_api_runtime_unit.py::test_authenticated_identity_requires_credentials_in_outgoing_request](../tests/test_api_runtime_unit.py#L137)
- [tests/test_api_runtime_unit.py::test_native_rate_limit_handler_forwards_current_session_cookies](../tests/test_api_runtime_unit.py#L172)
- [tests/test_api_runtime_unit.py::test_policy_denial_propagates_and_observer_is_restored](../tests/test_api_runtime_unit.py#L269)
- [tests/test_api_runtime_unit.py::test_concurrent_tasks_do_not_share_observers](../tests/test_api_runtime_unit.py#L290)

### api-contract-runtime-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

OpenAPI/Swagger JSON metadata and native runtime matching: declarations and generated queues are not discovery/tests; baseline methods, identity contexts, missing/405/redirect outcomes and request-requirement presence remain distinct. Required parameter/body presence, bounded local metadata refs, body-shape correlation, unknown metadata and safe historical checkpoints have offline regression evidence. No new method dispatch, full schema validation, external ref resolution, native JSON login, all-wrapper semantic coverage or lab certification.

- [tests/test_api_coverage_integration.py::test_synthetic_queue_does_not_become_runtime_discovery_or_attempt](../tests/test_api_coverage_integration.py#L52)
- [tests/test_api_coverage_integration.py::test_actual_native_baseline_reaches_api_report_and_private_index_is_removed](../tests/test_api_coverage_integration.py#L102)
- [tests/test_api_coverage_integration.py::test_checkpoint_restores_only_safe_historical_api_metadata](../tests/test_api_coverage_integration.py#L243)
- [tests/test_api_coverage_integration.py::test_redirect_followed_to_login_is_not_api_http_success](../tests/test_api_coverage_integration.py#L188)
- [tests/test_api_coverage_integration.py::test_api_acceptance_cli_keeps_missing_method_and_untested_operations_distinct](../tests/test_api_coverage_integration.py#L282)
- [tests/test_api_coverage_integration.py::test_native_request_shapes_keep_missing_body_fields_separate](../tests/test_api_coverage_integration.py#L129)
- [tests/test_api_coverage_integration.py::test_native_ambiguous_body_provenance_stays_unknown](../tests/test_api_coverage_integration.py#L149)
- [tests/test_api_requirements_unit.py::test_fixture_local_schema_refs_expose_required_fields_without_examples](../tests/test_api_requirements_unit.py#L79)
- [tests/test_api_requirements_unit.py::test_version_one_history_remains_readable_without_new_live_checks](../tests/test_api_requirements_unit.py#L137)

### native-identity-planner-history

Kind: `regression`. Scope: `handler_logic`. Source references only.

Native engine identity/method binding, actual baseline access observations, identity-scoped fallback attempts, both checkpoints and JSON history. Resume preserves opaque historical evidence without restoring live authentication; mid-call account changes stay incomplete. Tests use real method bodies, fake transports and temporary local sessions. Single-origin advisory access planning is not semantic authorization, whole-AI enforcement, detector completeness or lab/VM certification.

- [tests/test_engine_identity_integration.py::test_native_planner_attempts_are_scoped_to_identity_and_method](../tests/test_engine_identity_integration.py#L71)
- [tests/test_engine_identity_integration.py::test_real_checkpoint_and_resume_preserve_history_without_restoring_login](../tests/test_engine_identity_integration.py#L146)
- [tests/test_engine_identity_integration.py::test_real_native_audit_binds_identity_and_persists_safe_snapshot](../tests/test_engine_identity_integration.py#L200)
- [tests/test_engine_identity_integration.py::test_real_report_prefix_sanitizes_private_path_parameter](../tests/test_engine_identity_integration.py#L186)

### protected-login-identity-proof

Kind: `regression`. Scope: `handler_logic`. Source references only.

Shared protected-page login proof: anonymous denial plus post-login identity marker, real form companions, independent user/admin in-memory sessions, failure/expiry/public-marker negatives, atomic native session commit and explicit CLI inputs. Native SSH is fake in tests; SAFE-1 login remains blocked. Does not certify browser/OAuth/MFA, whole-app role coverage, VM/lab or AI quality.

- [tests/test_login_verification_integration.py::test_real_async_login_requires_protected_identity_signal](../tests/test_login_verification_integration.py#L22)
- [tests/test_login_verification_integration.py::test_native_login_commits_only_verified_new_identity](../tests/test_login_verification_integration.py#L91)
- [tests/test_login_verification_integration.py::test_roles_do_not_share_sessions_or_administrator_access](../tests/test_login_verification_integration.py#L30)
- [tests/test_login_verification_integration.py::test_session_liveness_rechecks_marker_and_anonymous_access](../tests/test_login_verification_integration.py#L154)

### web-audit-incomplete-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

Offline coverage accounting: crawl, passive/static response analysis and active baseline/detector/transport failures remain distinct. Passive response counts, category totals and bounded errors are recorded; budget omissions and sibling active failures remain incomplete while confirmed findings survive. Native handler returns failure, retains the API queue and copies coverage into the current-run JSON report before AI enrichment. Completed calls are not semantic per-class clean coverage; historical resume/HTML/SARIF and VM/lab acceptance remain separate.

- [tests/test_web_audit_coverage_unit.py::test_run_web_audit_reports_incomplete_and_retains_confirmed_findings](../tests/test_web_audit_coverage_unit.py#L168)
- [tests/test_web_audit_coverage_unit.py::test_executor_returns_incomplete_failure_but_ingests_existing_findings](../tests/test_web_audit_coverage_unit.py#L185)
- [tests/test_web_audit_coverage_unit.py::test_engine_report_includes_native_coverage_before_enrichment](../tests/test_web_audit_coverage_unit.py#L268)
- [tests/test_web_audit_coverage_unit.py::test_passive_analysis_error_is_bounded_and_keeps_active_findings](../tests/test_web_audit_coverage_unit.py#L251)
- [tests/test_web_audit_policy_unit.py::test_real_audit_thread_reports_incomplete_redirect_without_following](../tests/test_web_audit_policy_unit.py#L115)

### local-web-detector-applications

Kind: `regression`. Scope: `handler_logic`. Source references only.

Native SQLi, XSS, LFI, SSTI, command injection, SSRF, open redirect, CRLF, XXE and NoSQL detector methods execute against in-memory application semantics. The 25-cell matrix covers vulnerable, safe and unauthenticated cases across query, JSON and authenticated form surfaces while preserving request context and rejecting out-of-scope transport. Invalid/blocked responses cannot become confirmed results. This is detector fixture regression, not whole-tool crawling/login, browser execution, AI quality, VM compatibility or lab/release acceptance.

- [tests/test_local_evaluation_unit.py::test_local_matrix_scores_real_detectors_and_safe_controls_without_network](../tests/test_local_evaluation_unit.py#L16)
- [tests/test_local_evaluation_unit.py::test_budget_failure_is_error_and_not_clean_or_measured_miss](../tests/test_local_evaluation_unit.py#L55)
- [tests/test_web_audit_response_validity_unit.py::test_sqli_invalid_baseline_cannot_confirm_new_sql_error](../tests/test_web_audit_response_validity_unit.py#L56)
- [tests/test_web_audit_response_validity_unit.py::test_xss_requires_valid_executable_responses_at_baseline_and_confirmation](../tests/test_web_audit_response_validity_unit.py#L88)

### web-static-analysis-controls

Kind: `regression`. Scope: `handler_logic`. Source references only.

Passive static response analysis detects DOM source-to-sink XSS candidates, cross-origin scripts without SRI, source-map disclosure, unsafe null CORS, missing Vary: Origin, weak HSTS, cookie prefix misuse and sensitive authenticated cache exposure. Vulnerable and hardened response controls distinguish high-signal observations from safe configurations. These are heuristics over a response, not runtime browser execution, reachability proof or lab certification.

- [tests/test_passive_static_analysis_unit.py::test_passive_static_analysis_reports_high_signal_client_and_transport_risks](../tests/test_passive_static_analysis_unit.py#L17)
- [tests/test_passive_static_analysis_unit.py::test_passive_static_analysis_does_not_report_hardened_controls](../tests/test_passive_static_analysis_unit.py#L47)
- [tests/test_passive_static_analysis_unit.py::test_cors_specific_origin_without_vary_is_separately_reported](../tests/test_passive_static_analysis_unit.py#L77)

### protected-ci-scan-gate

Kind: `regression`. Scope: `handler_logic`. Source references only.

A manual self-hosted workflow requires explicit authorization, a URL target, allowlisted tools and bounded SAFE-1 budgets. A strict JSON gate emits only aggregate counts and sanitized JSON/SARIF, distinguishes complete/incomplete/verified findings with separate exit codes, and rejects malformed report shapes. The workflow still requires a separately configured authorized runner/provider and does not establish target scan accuracy.

- [tests/test_ci_scan_gate.py::test_complete_scan_without_verified_findings_passes](../tests/test_ci_scan_gate.py#L12)
- [tests/test_ci_scan_gate.py::test_incomplete_policy_coverage_or_cli_exit_is_distinct](../tests/test_ci_scan_gate.py#L30)
- [tests/test_ci_scan_gate.py::test_verified_findings_fail_with_distinct_exit_and_only_counts](../tests/test_ci_scan_gate.py#L40)
- [tests/test_ci_scan_gate.py::test_invalid_report_shapes_are_rejected](../tests/test_ci_scan_gate.py#L66)

### offline-ai-decision-contracts

Kind: `regression`. Scope: `handler_logic`. Source references only.

A deterministic offline AI-loop benchmark exercises the production action parser, function-call schema requirements/types, duplicate normalization, prompt-injection filtering and concrete versus fabricated proof contracts. Weak status/size-only claims now fail closed while concrete database, file, command, SSRF and executable-context proofs remain distinct. No provider/model execution, target access or live decision-quality claim is made.

- [tests/test_ai_acceptance_unit.py::test_ai_acceptance_report_is_offline_and_machine_readable](../tests/test_ai_acceptance_unit.py#L9)
- [tests/test_ai_acceptance_unit.py::test_ai_acceptance_reuses_advertised_tool_schema_for_validation](../tests/test_ai_acceptance_unit.py#L34)
- [tests/test_ai_acceptance_unit.py::test_evaluate_ai_cli_emits_the_same_offline_contract](../tests/test_ai_acceptance_unit.py#L51)
- [tests/test_exploit_guards.py::test_proof_looks_weak](../tests/test_exploit_guards.py#L59)

### finding-lifecycle-journal

Kind: `regression`. Scope: `handler_logic`. Source references only.

An append-only SQLite journal records stable opaque finding signatures, first/last seen, open/persistent/resolved/reopened states, severity transitions, hashed evidence references and explicit retest outcomes. Incomplete/blocked scans cannot turn absence into resolution. Native report generation reconciles and persists the summary, surfacing failures rather than hiding them. Concurrent writers, crash recovery and real-target remediation retests remain outside this evidence.

- [tests/test_finding_lifecycle_unit.py::test_repeated_finding_becomes_persistent_and_uses_stable_signature](../tests/test_finding_lifecycle_unit.py#L35)
- [tests/test_finding_lifecycle_unit.py::test_blocked_or_incomplete_scan_does_not_resolve_absent_finding](../tests/test_finding_lifecycle_unit.py#L87)
- [tests/test_finding_lifecycle_unit.py::test_remediation_retest_records_explicit_resolution_without_raw_evidence](../tests/test_finding_lifecycle_unit.py#L108)
- [tests/test_delta_report_unit.py::test_incomplete_scan_suppresses_false_resolution](../tests/test_delta_report_unit.py#L106)

### catalog-contract

Kind: `regression`. Scope: `catalog_contract`. Source references only.

Tests the advertised name/schema/handler relationship and required schema fields. This does not exercise any tool handler or establish network behavior.

- [tests/test_tool_catalog_unit.py::test_prompt_tools_have_native_schemas_and_executable_handlers](../tests/test_tool_catalog_unit.py#L35)
- [tests/test_tool_catalog_unit.py::test_all_schemas_use_declared_required_fields](../tests/test_tool_catalog_unit.py#L106)

### template-generation

Kind: `regression`. Scope: `template_syntax`. Source references only.

Renders each template with default and escaped inputs and parses generated Python. Generation metadata separates missing/failed providers, invalid responses and template rendering failures from syntax/static checks. Fake providers cover response/context limits, cancellation and detached history; static acceptance never creates execution/lab proof. Generated probes and real providers are never executed by these tests; semantic fixture/lab acceptance remains open.

- [tests/test_template_generation.py::test_every_template_generates_valid_python](../tests/test_template_generation.py#L52)
- [tests/test_exploit_generation_contract_unit.py::test_missing_provider_has_explicit_status_and_no_artifact_checksum](../tests/test_exploit_generation_contract_unit.py#L39)
- [tests/test_exploit_generation_contract_unit.py::test_provider_failure_does_not_appear_in_generated_code_or_logs](../tests/test_exploit_generation_contract_unit.py#L18)
- [tests/test_exploit_generation_contract_unit.py::test_ai_response_can_pass_static_checks_without_execution_proof](../tests/test_exploit_generation_contract_unit.py#L51)
- [tests/test_exploit_generation_contract_unit.py::test_returned_artifact_and_history_cannot_mutate_templates_or_saved_history](../tests/test_exploit_generation_contract_unit.py#L114)
- [tests/test_exploit_generation_contract_unit.py::test_template_render_error_becomes_an_explicit_failure](../tests/test_exploit_generation_contract_unit.py#L130)
- [tests/test_exploit_generation_contract_unit.py::test_all_existing_templates_remain_generated_and_statically_accepted](../tests/test_exploit_generation_contract_unit.py#L180)
- [tests/test_exploit_generation_contract_unit.py::test_single_python_block_with_explanation_remains_supported](../tests/test_exploit_generation_contract_unit.py#L171)

### sqlmap-ordering

Kind: `regression`. Scope: `handler_logic`. Source references only.

Isolated real executor methods with a fake SSH function: confirms ordering, selected-parameter matching, failed confirmation retries, and ambiguous-query rejection. No sqlmap process is launched.

- [tests/test_sqlmap_dump_order_unit.py::SqlmapDumpOrderTests](../tests/test_sqlmap_dump_order_unit.py#L26)

### sqlmap-finding-link

Kind: `regression`. Scope: `handler_logic`. Source references only.

Isolated engine logic checks dump/finding linkage, parameter isolation, finding reuse, and the distinction between database listing and row extraction.

- [tests/test_sqlmap_finding_link_unit.py::SqlmapFindingLinkTests](../tests/test_sqlmap_finding_link_unit.py#L45)

### dispatcher-admission

Kind: `regression`. Scope: `policy_admission`. Source references only.

The real dispatcher and CLI scope/login setup are exercised with fake handlers. Covers denial before handler/registry invocation, live pause/stop and startup scope ordering. Does not execute HTTP, SSH or authenticate a real session.

- [tests/test_execution_policy_unit.py::test_real_dispatcher_denies_before_handler_or_registry_and_honors_live_control](../tests/test_execution_policy_unit.py#L190)
- [tests/test_execution_policy_unit.py::test_real_cli_startup_adds_scope_before_dispatching_login](../tests/test_execution_policy_unit.py#L242)

### transport-boundaries

Kind: `regression`. Scope: `policy_admission`. Source references only.

Real executor method bodies with fake transports check direct handler admission, one-use handoff, central curl destination checks and disabled automatic redirects. This is application admission coverage, not an HTTP/browser sandbox or a live transport test.

- [tests/test_execution_boundary_unit.py::test_dispatcher_handoff_spends_one_call_and_redirect_is_not_followed](../tests/test_execution_boundary_unit.py#L101)
- [tests/test_execution_boundary_unit.py::test_direct_handler_cannot_bypass_scope_or_allowlist](../tests/test_execution_boundary_unit.py#L110)
- [tests/test_execution_boundary_unit.py::test_direct_curl_is_denied_and_admitted_curl_checks_destination](../tests/test_execution_boundary_unit.py#L151)

### browser-request-policy

Kind: `regression`. Scope: `policy_admission`. Source references only.

Fake browser routes and real handler bodies verify single-hop redirects, explicit revocable delegation, separate atomic HTTP-attempt budgets, denied external assets, observation methods and cleanup. No browser, real HTTP request, WebSocket server or target system is used; this is not network sandbox certification.

- [tests/test_browser_policy_unit.py::test_intercepted_request_is_checked_once_before_single_hop_fetch](../tests/test_browser_policy_unit.py#L90)
- [tests/test_browser_policy_unit.py::test_redirect_response_is_never_delivered_to_browser](../tests/test_browser_policy_unit.py#L110)
- [tests/test_browser_policy_unit.py::test_real_browser_handlers_delegate_once_and_close_on_success_or_failure](../tests/test_browser_policy_unit.py#L289)
- [tests/test_browser_policy_unit.py::test_dom_canary_uses_guarded_context_and_closes_it](../tests/test_browser_policy_unit.py#L334)
- [tests/test_execution_boundary_unit.py::test_central_curl_enforces_request_budget_separately_from_tool_calls](../tests/test_execution_boundary_unit.py#L234)

### browser-preflight-and-central-curl

Kind: `regression`. Scope: `policy_admission`. Source references only.

Real preflight/render/curl/SSH adapter bodies use fake urllib, browser and SSH transports. Checks denial before I/O, budgeted single-hop HEAD probes, no ambient legacy fallback, cleanup on failure, deterministic curl configuration and no guarded SSH replay. No live network or detection accuracy evidence is produced.

- [tests/test_browser_preflight_unit.py::test_guarded_preflight_checks_admission_without_probe_or_remote_fallback](../tests/test_browser_preflight_unit.py#L110)
- [tests/test_browser_preflight_unit.py::test_local_probe_counts_one_head_disables_redirect_proxy_and_closes](../tests/test_browser_preflight_unit.py#L80)
- [tests/test_browser_preflight_unit.py::test_render_crawls_close_scanner_on_success_and_failure](../tests/test_browser_preflight_unit.py#L126)
- [tests/test_execution_boundary_unit.py::test_central_curl_uses_reviewed_profile_and_disables_ambient_configuration](../tests/test_execution_boundary_unit.py#L253)
- [tests/test_execution_boundary_unit.py::test_guarded_ssh_failure_is_not_replayed_or_logged_with_private_details](../tests/test_execution_boundary_unit.py#L280)
- [tests/test_browser_policy_unit.py::test_browser_close_always_stops_playwright_and_is_idempotent](../tests/test_browser_policy_unit.py#L360)

### durable-admission-review

Kind: `regression`. Scope: `policy_admission`. Source references only.

Local subprocess crash/ownership and SQLite failure tests cover durable admission counts, exclusive session ownership and uncertain commits. Legacy resume rejects a newly supplied policy instead of using it without a journal. No live target or model is exercised.

- [tests/test_policy_resume_unit.py::test_usage_survives_abrupt_process_exit_without_later_checkpoint](../tests/test_policy_resume_unit.py#L345)
- [tests/test_policy_resume_unit.py::test_second_process_cannot_resume_until_owner_releases](../tests/test_policy_resume_unit.py#L377)
- [tests/test_policy_resume_unit.py::test_uncertain_commit_is_not_refunded_on_resume](../tests/test_policy_resume_unit.py#L423)
- [tests/test_policy_resume_unit.py::test_legacy_resume_cannot_install_policy_without_durable_journal](../tests/test_policy_resume_unit.py#L546)

### web-audit-policy-review

Kind: `regression`. Scope: `policy_admission`. Source references only.

Mock HTTP transports verify scope/method/request budgets, redirects, high-impact approval, cancelled requests and promptly cancelled 429/throttle waits on stop or deadline. This establishes transport control behavior, not live detection accuracy.

- [tests/test_web_audit_policy_unit.py::test_guarded_http_client_enforces_scope_method_budget_and_live_stop](../tests/test_web_audit_policy_unit.py#L61)
- [tests/test_web_audit_policy_unit.py::test_real_executor_handler_passes_permit_and_disables_oob](../tests/test_web_audit_policy_unit.py#L209)
- [tests/test_web_audit_policy_unit.py::test_inflight_http_request_is_cancelled_after_stop](../tests/test_web_audit_policy_unit.py#L139)
- [tests/test_web_audit_policy_unit.py::test_rate_limit_backoff_stops_promptly_without_retry](../tests/test_web_audit_policy_unit.py#L167)

### experimental-cli-policy-review

Kind: `regression`. Scope: `policy_admission`. Source references only.

CLI invocations with a fake engine check explicit observe/bounded/approved scope, budgets and test-window wiring. Approved actions require interactive per-action consent even with --yes; headless approved mode fails closed. No real engine transport, AI connection or scan is started.

- [tests/test_cli_policy_unit.py::test_scan_cli_builds_explicit_policy_before_ssh_and_engine](../tests/test_cli_policy_unit.py#L17)
- [tests/test_cli_policy_unit.py::test_policy_cli_rejects_incomplete_or_unsupported_configuration_before_ssh](../tests/test_cli_policy_unit.py#L65)
- [tests/test_cli_policy_unit.py::test_cli_policy_rejects_expired_window_and_excluded_target](../tests/test_cli_policy_unit.py#L85)

### cli-operator-approval

Kind: `regression`. Scope: `policy_admission`. Source references only.

Fake operator prompts and real dispatcher/handler bodies verify single-use exact-argument consent, nested calls, live pause/stop/deadline rechecks, failed durable admission, serialized budget checks and argument-free decline auditing. CLI resume restores the prompt, not prior consent. No target transport or real interactive input is used.

- [tests/test_operator_approval_unit.py::test_waiting_approval_rechecks_live_state_without_leaving_a_token](../tests/test_operator_approval_unit.py#L59)
- [tests/test_operator_approval_unit.py::test_failed_durable_admission_leaves_no_approval_or_budget_charge](../tests/test_operator_approval_unit.py#L144)
- [tests/test_operator_approval_unit.py::test_concurrent_terminal_requests_recheck_budget_before_another_prompt](../tests/test_operator_approval_unit.py#L108)
- [tests/test_execution_boundary_unit.py::test_real_dispatcher_and_direct_handler_prompt_once_without_double_admission](../tests/test_execution_boundary_unit.py#L301)
- [tests/test_execution_boundary_unit.py::test_nested_handler_requests_its_own_operator_approval](../tests/test_execution_boundary_unit.py#L310)
- [tests/test_cli_policy_unit.py::test_resume_attaches_fresh_operator_prompt_to_restored_approved_policy](../tests/test_cli_policy_unit.py#L109)

### policy-checkpoint-resume

Kind: `regression`. Scope: `policy_admission`. Source references only.

Fake clocks and temporary session files check saved counters/scope, downtime charging, no approval replay, exact-session constructor preflight, real engine checkpoint expressions, CLI resume ordering and atomic replacement failure. This covers last-checkpoint semantics, not a durable admission ledger, live scan or model evaluation.

- [tests/test_policy_resume_unit.py::test_checkpoint_preserves_scope_usage_and_counts_offline_time](../tests/test_policy_resume_unit.py#L48)
- [tests/test_policy_resume_unit.py::test_approval_arguments_and_audit_are_not_saved_or_replayed](../tests/test_policy_resume_unit.py#L64)
- [tests/test_policy_resume_unit.py::test_resume_restores_exact_requested_session_before_constructor](../tests/test_policy_resume_unit.py#L133)
- [tests/test_policy_resume_unit.py::test_real_engine_checkpoint_records_usage_and_pinned_restore_does_not_reload](../tests/test_policy_resume_unit.py#L232)
- [tests/test_policy_resume_unit.py::test_real_cli_resume_does_not_connect_before_policy_preflight](../tests/test_policy_resume_unit.py#L257)
- [tests/test_policy_resume_unit.py::test_atomic_save_failure_preserves_previous_policy](../tests/test_policy_resume_unit.py#L199)

### api-auth-command-policy

Kind: `regression`. Scope: `policy_admission`. Source references only.

Real API discovery/OAuth loops and BaseTool command execution use fake process/SSH responses. Tests cover curl argv admission, shared request budgets, no fallback after guarded failure, fresh permits and sanitized error propagation. No command or target request is executed; detection accuracy is not established.

- [tests/test_guarded_curl_unit.py::test_unreviewed_commands_fail_before_transport_lookup](../tests/test_guarded_curl_unit.py#L82)
- [tests/test_guarded_curl_unit.py::test_request_budget_stops_real_api_discovery_loop](../tests/test_guarded_curl_unit.py#L154)
- [tests/test_guarded_curl_unit.py::test_request_budget_stops_real_oauth_loop_before_false_accepted_result](../tests/test_guarded_curl_unit.py#L162)
- [tests/test_guarded_curl_unit.py::test_dispatcher_returns_failure_without_logging_sensitive_arguments](../tests/test_guarded_curl_unit.py#L242)

### shared-ssh-policy

Kind: `regression`. Scope: `policy_admission`. Source references only.

Real SSH driver source with fake Paramiko clients validates exact one-use command tickets, scoped global calls, native/BaseTool integration, rejected discovery/SFTP/pools and task isolation. Unreviewed registry metadata is never inspected. No TCP/SSH connection, plugin discovery or command execution occurs.

- [tests/test_ssh_policy_unit.py::test_raw_global_execute_connect_and_heartbeat_are_denied_without_ticket](../tests/test_ssh_policy_unit.py#L96)
- [tests/test_ssh_policy_unit.py::test_exact_ticket_is_single_use_and_binds_command_timeout_and_sudo](../tests/test_ssh_policy_unit.py#L104)
- [tests/test_ssh_policy_unit.py::test_validated_base_curl_passes_exact_ticket_to_real_ssh_driver](../tests/test_ssh_policy_unit.py#L298)
- [tests/test_ssh_policy_unit.py::test_native_executor_ssh_adapter_passes_ticket_to_real_driver](../tests/test_ssh_policy_unit.py#L316)
- [tests/test_ssh_policy_unit.py::test_registry_does_not_even_inspect_plugin_metadata](../tests/test_ssh_policy_unit.py#L403)

### safe-profile-acceptance

Kind: `regression`. Scope: `policy_admission`. Source references only.

Offline application-policy acceptance: all 96 native handlers have an explicit reviewed or blocked profile; fake handlers verify the pre-I/O gate, not detector behavior. Real JS/HTTP adapters, persistent argument-free audit and interrupted-result recovery use fake HTTP and temporary files. Browser/external runners without isolation remain disabled in guarded mode; legacy is explicitly outside the contract.

- [tests/test_safe_acceptance_unit.py::test_every_native_handler_has_an_explicit_reviewed_or_blocked_profile](../tests/test_safe_acceptance_unit.py#L28)
- [tests/test_safe_acceptance_unit.py::test_native_profile_gate_blocks_unreviewed_handler_before_any_work](../tests/test_safe_acceptance_unit.py#L38)
- [tests/test_safe_acceptance_unit.py::test_real_js_analysis_uses_guarded_get_for_page_bundle_and_source_map](../tests/test_safe_acceptance_unit.py#L227)
- [tests/test_safe_acceptance_unit.py::test_policy_decisions_and_results_survive_in_argument_free_audit](../tests/test_safe_acceptance_unit.py#L162)
- [tests/test_safe_acceptance_unit.py::test_missing_tool_result_survives_resume_as_incomplete](../tests/test_safe_acceptance_unit.py#L193)
- [tests/test_safe_acceptance_unit.py::test_paused_engine_stops_when_policy_window_or_duration_expires](../tests/test_safe_acceptance_unit.py#L213)
- [tests/test_cli_policy_unit.py::test_target_scanning_commands_cannot_silently_use_legacy](../tests/test_cli_policy_unit.py#L147)
- [tests/test_cli_policy_unit.py::test_cli_startup_and_run_failures_release_target_and_engine_ownership](../tests/test_cli_policy_unit.py#L157)
- [tests/test_ssh_policy_unit.py::test_guarded_output_never_uses_buffered_read_after_exit_status](../tests/test_ssh_policy_unit.py#L441)


## Evidence limits and next work

This inventory proves declarations and static wiring only. A handler or schema may still be unavailable at runtime, fail because of missing remote dependencies, or behave incorrectly. No individual tool runtime/lab result is inferred from its presence in source. Template syntax evidence does not establish safe scope behavior, detection accuracy, or exploitability.

Roadmap: `BASE-1` still requires per-tool and per-class runtime/lab and release evidence. SAFE-1 guarded execution profiles are shown above; blocked profiles need separate runner integration and EVAL-1 laboratory evidence before release support can be claimed.
