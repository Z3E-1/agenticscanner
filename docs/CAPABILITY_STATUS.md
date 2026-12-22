# Capability status and evidence

> Generated from source declarations. This is a code inventory, not a product certification.
> The generator parses source with `ast`; it does not import modules, execute templates, scan targets, or contact systems.

## How to read this catalog

`Declared` means source contains a handler/template. `Prompt catalog` and `Function-call schema` indicate catalog wiring. Evidence links identify source records with an explicit scope. They do not attest that tests passed, a lab succeeded, or a version supports the capability. Empty records mean unknown, not passed or failed. The editable evidence ledger is [capability_evidence.json](capability_evidence.json); [capability_status.json](capability_status.json) is generated for consumers.

## AI tools

| Tool | Executor handler | Prompt catalog | Function-call schema | Exposure | Regression sources | Lab sources | Release sources |
|---|---:|---:|---:|---|---|---|---|
| `access_control_test` | Yes | No | No | Executor only; not advertised | Not recorded | Not recorded | Not recorded |
| `ad_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `add_finding` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `add_note` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_audit` | Yes | Yes | Yes | Advertised | [legacy-execution-regression](#legacy-execution-regression) | Not recorded | Not recorded |
| `api_bfla` | Yes | Yes | Yes | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_bola` | Yes | Yes | Yes | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_discover` | Yes | Yes | Yes | Advertised | [api-contract-runtime-coverage](#api-contract-runtime-coverage), [api-readable-operation-coverage](#api-readable-operation-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_full_scan` | Yes | Yes | Yes | Advertised | [api-readable-operation-coverage](#api-readable-operation-coverage), [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_mass_assign` | Yes | Yes | Yes | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_ratelimit` | Yes | Yes | Yes | Advertised | [api-wrapper-http-coverage](#api-wrapper-http-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `api_spec` | Yes | Yes | Yes | Advertised | [api-contract-runtime-coverage](#api-contract-runtime-coverage), [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `arjun` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `auth_2fa_bypass` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `auth_jwt_alg` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `auth_jwt_none` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `auth_oauth_state` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `auth_pwd_reset` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `auth_session_fix` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `bloodhound` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `browser_crawl` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [legacy-execution-regression](#legacy-execution-regression) | Not recorded | Not recorded |
| `browser_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `browser_xss` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `burp_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `cache_poison_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `certipy` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `clickjacking_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `cloud_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `cmdi_test` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `commix_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `cors_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `crackmapexec` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `crawl_and_extract_params` | Yes | No | No | Executor only; not advertised | Not recorded | Not recorded | Not recorded |
| `crlf_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `csrf_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `curl_get` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `curl_post` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `dalfox_xss` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `dcsync` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `deserialization_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `dirsearch` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `dns_recon` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `execute_exploit_chain` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `fetch_page` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `ffuf` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `file_upload_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `finish` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts) | Not recorded | Not recorded |
| `gobuster_dir` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `graphql_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `grpc_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `host_header_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `http2_check` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `http_methods_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `hydra_brute` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `idor_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `js_analyze` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `jwt_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `katana` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `kerberoast` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `ldap_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `lfi_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `login` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [protected-login-identity-proof](#protected-login-identity-proof) | Not recorded | Not recorded |
| `login_and_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [protected-login-identity-proof](#protected-login-identity-proof) | Not recorded | Not recorded |
| `metasploit_execute` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `metasploit_search` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `multi_tool` | No | No | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `net_discover` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `nikto_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `nmap_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [legacy-execution-regression](#legacy-execution-regression) | Not recorded | Not recorded |
| `nosqli_test` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `ntlm_relay` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `nuclei_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `open_redirect_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `pivot` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `privesc_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `race_condition_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts) | Not recorded | Not recorded |
| `rate_limit_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `recon_async` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `searchsploit` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `security_headers` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `set_auth` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `shodan_search` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `smb_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `smuggling_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `snmp_enum` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `solve_captcha` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `sqli_probe` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `sqli_test` | Yes | No | No | Executor only; not advertised | Not recorded | Not recorded | Not recorded |
| `sqlmap_dump` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [sqlmap-finding-link](#sqlmap-finding-link), [sqlmap-ordering](#sqlmap-ordering) | Not recorded | Not recorded |
| `sqlmap_forms` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `sqlmap_post` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `sqlmap_url` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [sqlmap-ordering](#sqlmap-ordering) | Not recorded | Not recorded |
| `ssh_command` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `ssl_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `ssrf_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `ssti_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `stored_xss_test` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `subdomain_takeover_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `subfinder` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `theharvester` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `wafw00f` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `wayback_urls` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `web_audit` | Yes | Yes | Yes | Advertised | [api-contract-runtime-coverage](#api-contract-runtime-coverage), [api-readable-operation-coverage](#api-readable-operation-coverage), [catalog-contract](#catalog-contract), [finding-lifecycle-journal](#finding-lifecycle-journal), [legacy-ci-scan-gate](#legacy-ci-scan-gate), [legacy-execution-regression](#legacy-execution-regression), [local-web-detector-applications](#local-web-detector-applications), [native-identity-planner-history](#native-identity-planner-history), [offline-ai-decision-contracts](#offline-ai-decision-contracts), [protected-login-identity-proof](#protected-login-identity-proof), [web-audit-incomplete-coverage](#web-audit-incomplete-coverage), [web-static-analysis-controls](#web-static-analysis-controls) | Not recorded | Not recorded |
| `websocket_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `whatweb` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `xss_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `xsstrike` | Yes | Yes | Yes | Advertised | Not recorded | Not recorded | Not recorded |
| `xxe_test` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `zap_alerts` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `zap_scan` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |
| `zap_spider` | Yes | Yes | Yes | Advertised | [catalog-contract](#catalog-contract) | Not recorded | Not recorded |

Source counts: 110 executor handlers, 107 prompt-catalog entries, 108 function-call schemas.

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

### sqlmap-ordering

Kind: `regression`. Scope: `handler_logic`. Source references only.

Isolated real executor methods with a fake SSH function: confirms ordering, selected-parameter matching, failed confirmation retries, and ambiguous-query rejection. No sqlmap process is launched.

- [tests/test_sqlmap_dump_order_unit.py::SqlmapDumpOrderTests](../tests/test_sqlmap_dump_order_unit.py#L26)

### sqlmap-finding-link

Kind: `regression`. Scope: `handler_logic`. Source references only.

Isolated engine logic checks dump/finding linkage, parameter isolation, finding reuse, and the distinction between database listing and row extraction.

- [tests/test_sqlmap_finding_link_unit.py::SqlmapFindingLinkTests](../tests/test_sqlmap_finding_link_unit.py#L45)

### canonical-template-fixture

Kind: `regression`. Scope: `handler_logic`. Source references only.

Runs pinned generated template main functions against fixed in-memory HTTP-shaped fixtures. All mode covers all 16 registered classes with vulnerable, safe, transport-error and blocked cases; XSS additionally covers reflected, escaped and constant HTML baselines. The adapter enforces fixture origin/path, method, imports and request limits without sockets, subprocesses, providers or target input. This proves narrow trusted-template/fixture execution only: no real application, browser JavaScript, SSH, arbitrary-code sandbox, native execution or VM/lab verification.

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

- [tests/test_api_coverage_view_unit.py::test_native_zero_finding_report_still_exports_markdown_only](../tests/test_api_coverage_view_unit.py#L165)
- [tests/test_api_coverage_view_unit.py::test_native_template_renders_safe_shared_section](../tests/test_api_coverage_view_unit.py#L155)
- [tests/test_api_coverage_view_unit.py::test_bounty_json_markdown_html_all_keep_coverage_without_raw_secrets](../tests/test_api_coverage_view_unit.py#L144)
- [tests/test_api_coverage_view_unit.py::test_cli_reads_supported_local_report_shapes](../tests/test_api_coverage_view_unit.py#L179)
- [tests/test_api_coverage_view_unit.py::test_local_contract_display_requires_exact_hash_and_base](../tests/test_api_coverage_view_unit.py#L63)
- [tests/test_api_coverage_view_unit.py::test_contract_templates_are_only_in_explicit_view_and_are_escaped](../tests/test_api_coverage_view_unit.py#L79)
- [tests/test_api_coverage_view_unit.py::test_counts_and_attempt_flags_are_recomputed_from_records](../tests/test_api_coverage_view_unit.py#L101)

### api-wrapper-http-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

Existing HTTP API wrapper requests feed common contract coverage with fixed source labels, distinct HTTP status/error outcomes and request-presence assessments. Fake command results exercise actual native handlers, full-scan contract registration before business calls, credential/origin binding, context change, task-local observer cleanup and historical schema 1/2 compatibility. No target/SSH/AI execution, semantic vulnerability confirmation or lab certification.

- [tests/test_api_runtime_unit.py::test_actual_native_handlers_bind_runtime_observations](../tests/test_api_runtime_unit.py#L220)
- [tests/test_api_runtime_unit.py::test_actual_rate_limit_loop_preserves_200_to_429_transition](../tests/test_api_runtime_unit.py#L118)
- [tests/test_api_runtime_unit.py::test_full_scan_registers_contract_before_business_requests_and_keeps_private_data_out](../tests/test_api_runtime_unit.py#L250)
- [tests/test_api_runtime_unit.py::test_native_handler_returns_incomplete_on_transport_failure](../tests/test_api_runtime_unit.py#L234)
- [tests/test_api_runtime_unit.py::test_authenticated_identity_requires_credentials_in_outgoing_request](../tests/test_api_runtime_unit.py#L136)
- [tests/test_api_runtime_unit.py::test_native_rate_limit_handler_forwards_current_session_cookies](../tests/test_api_runtime_unit.py#L171)
- [tests/test_api_runtime_unit.py::test_concurrent_tasks_do_not_share_observers](../tests/test_api_runtime_unit.py#L277)

### api-contract-runtime-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

OpenAPI/Swagger JSON metadata and native runtime matching: declarations and generated queues are not discovery/tests; baseline methods, identity contexts, missing/405/redirect outcomes and request-requirement presence remain distinct. Required parameter/body presence, bounded local metadata refs, body-shape correlation, unknown metadata and safe historical checkpoints have offline regression evidence. No new method dispatch, full schema validation, external ref resolution, native JSON login, all-wrapper semantic coverage or lab certification.

- [tests/test_api_coverage_integration.py::test_synthetic_queue_does_not_become_runtime_discovery_or_attempt](../tests/test_api_coverage_integration.py#L50)
- [tests/test_api_coverage_integration.py::test_actual_native_baseline_reaches_api_report_and_private_index_is_removed](../tests/test_api_coverage_integration.py#L100)
- [tests/test_api_coverage_integration.py::test_checkpoint_restores_only_safe_historical_api_metadata](../tests/test_api_coverage_integration.py#L241)
- [tests/test_api_coverage_integration.py::test_redirect_followed_to_login_is_not_api_http_success](../tests/test_api_coverage_integration.py#L186)
- [tests/test_api_coverage_integration.py::test_api_acceptance_cli_keeps_missing_method_and_untested_operations_distinct](../tests/test_api_coverage_integration.py#L280)
- [tests/test_api_coverage_integration.py::test_native_request_shapes_keep_missing_body_fields_separate](../tests/test_api_coverage_integration.py#L127)
- [tests/test_api_coverage_integration.py::test_native_ambiguous_body_provenance_stays_unknown](../tests/test_api_coverage_integration.py#L147)
- [tests/test_api_requirements_unit.py::test_fixture_local_schema_refs_expose_required_fields_without_examples](../tests/test_api_requirements_unit.py#L79)
- [tests/test_api_requirements_unit.py::test_version_one_history_remains_readable_without_new_live_checks](../tests/test_api_requirements_unit.py#L137)

### native-identity-planner-history

Kind: `regression`. Scope: `handler_logic`. Source references only.

Native engine identity/method binding, actual baseline access observations, identity-scoped fallback attempts, both checkpoints and JSON history. Resume preserves opaque historical evidence without restoring live authentication; mid-call account changes stay incomplete. Tests use real method bodies, fake transports and temporary local sessions. Single-origin advisory access planning is not semantic authorization, whole-AI enforcement, detector completeness or lab/VM certification.

- [tests/test_engine_identity_integration.py::test_native_planner_attempts_are_scoped_to_identity_and_method](../tests/test_engine_identity_integration.py#L70)
- [tests/test_engine_identity_integration.py::test_real_checkpoint_and_resume_preserve_history_without_restoring_login](../tests/test_engine_identity_integration.py#L145)
- [tests/test_engine_identity_integration.py::test_real_native_audit_binds_identity_and_persists_safe_snapshot](../tests/test_engine_identity_integration.py#L199)
- [tests/test_engine_identity_integration.py::test_real_report_prefix_sanitizes_private_path_parameter](../tests/test_engine_identity_integration.py#L185)

### protected-login-identity-proof

Kind: `regression`. Scope: `handler_logic`. Source references only.

Shared protected-page login proof: anonymous denial plus post-login identity marker, real form companions, independent user/admin in-memory sessions, failure/expiry/public-marker negatives, atomic native session commit and explicit CLI inputs. Native SSH is fake in tests. Does not certify browser/OAuth/MFA, whole-app role coverage, VM/lab or AI quality.

- [tests/test_login_verification_integration.py::test_real_async_login_requires_protected_identity_signal](../tests/test_login_verification_integration.py#L22)
- [tests/test_login_verification_integration.py::test_native_login_commits_only_verified_new_identity](../tests/test_login_verification_integration.py#L91)
- [tests/test_login_verification_integration.py::test_roles_do_not_share_sessions_or_administrator_access](../tests/test_login_verification_integration.py#L30)
- [tests/test_login_verification_integration.py::test_session_liveness_rechecks_marker_and_anonymous_access](../tests/test_login_verification_integration.py#L154)

### web-audit-incomplete-coverage

Kind: `regression`. Scope: `handler_logic`. Source references only.

Offline coverage accounting: crawl, passive/static response analysis and active baseline/detector/transport failures remain distinct. Passive response counts, category totals and bounded errors are recorded; budget omissions and sibling active failures remain incomplete while confirmed findings survive. Native handler returns failure, retains the API queue and copies coverage into the current-run JSON report before AI enrichment. Completed calls are not semantic per-class clean coverage; historical resume/HTML/SARIF and VM/lab acceptance remain separate.

- [tests/test_web_audit_coverage_unit.py::test_run_web_audit_reports_incomplete_and_retains_confirmed_findings](../tests/test_web_audit_coverage_unit.py#L256)
- [tests/test_web_audit_coverage_unit.py::test_executor_returns_incomplete_failure_but_ingests_existing_findings](../tests/test_web_audit_coverage_unit.py#L273)
- [tests/test_web_audit_coverage_unit.py::test_engine_report_includes_native_coverage_before_enrichment](../tests/test_web_audit_coverage_unit.py#L362)
- [tests/test_web_audit_coverage_unit.py::test_passive_analysis_error_is_bounded_and_keeps_active_findings](../tests/test_web_audit_coverage_unit.py#L345)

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

### legacy-ci-scan-gate

Kind: `regression`. Scope: `handler_logic`. Source references only.

A manual self-hosted legacy workflow requires explicit authorization, a URL target and bounded iteration/wall-clock settings. A strict JSON gate emits only aggregate counts and sanitized JSON/SARIF, distinguishes complete/incomplete/verified findings with separate exit codes, and rejects malformed report shapes. The workflow requires a separately configured authorized runner/provider and does not establish target scan accuracy.

- [tests/test_ci_scan_gate.py::test_complete_scan_without_verified_findings_passes](../tests/test_ci_scan_gate.py#L12)
- [tests/test_ci_scan_gate.py::test_verified_findings_fail_with_distinct_exit_and_only_counts](../tests/test_ci_scan_gate.py#L37)
- [tests/test_ci_scan_gate.py::test_invalid_report_shapes_are_rejected](../tests/test_ci_scan_gate.py#L61)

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
- [tests/test_exploit_generation_contract_unit.py::test_returned_artifact_and_history_cannot_mutate_templates_or_saved_history](../tests/test_exploit_generation_contract_unit.py#L127)
- [tests/test_exploit_generation_contract_unit.py::test_template_render_error_becomes_an_explicit_failure](../tests/test_exploit_generation_contract_unit.py#L143)
- [tests/test_exploit_generation_contract_unit.py::test_all_existing_templates_remain_generated_and_statically_accepted](../tests/test_exploit_generation_contract_unit.py#L193)
- [tests/test_exploit_generation_contract_unit.py::test_single_python_block_with_explanation_remains_supported](../tests/test_exploit_generation_contract_unit.py#L184)

### legacy-execution-regression

Kind: `regression`. Scope: `handler_logic`. Source references only.

Legacy CLI and direct handler/registry execution require no admission profile, tool allowlist or per-action approval. Engine OOB/verifier initialization, writable RAG, direct Playwright contexts and legacy reading of older checkpoint fields are covered with fake transports and temporary files. No live target, browser process, SSH server or AI provider is used.

- [tests/test_legacy_execution_regression.py::test_scan_cli_has_no_policy_configuration](../tests/test_legacy_execution_regression.py#L75)
- [tests/test_legacy_execution_regression.py::test_native_handler_runs_without_admission_or_allowlist](../tests/test_legacy_execution_regression.py#L81)
- [tests/test_legacy_execution_regression.py::test_registry_fallback_runs_without_profile_review](../tests/test_legacy_execution_regression.py#L90)
- [tests/test_legacy_execution_regression.py::test_engine_initializes_oob_verifier_and_writable_rag](../tests/test_legacy_execution_regression.py#L126)
- [tests/test_legacy_execution_regression.py::test_browser_uses_direct_playwright_context](../tests/test_legacy_execution_regression.py#L113)
- [tests/test_legacy_execution_regression.py::test_old_policy_checkpoint_is_read_as_legacy_scan_state](../tests/test_legacy_execution_regression.py#L99)


## Evidence limits and next work

This inventory proves declarations and static wiring only. A handler or schema may still be unavailable at runtime, fail because of missing remote dependencies, or behave incorrectly. No individual tool runtime/lab result is inferred from its presence in source. Template syntax evidence does not establish safe scope behavior, detection accuracy, or exploitability.

Roadmap: `BASE-1` still requires per-tool and per-class runtime/lab and release evidence. Every tool uses the legacy execution path; runtime dependencies and EVAL-1 laboratory evidence must be verified before release support can be claimed.
