# Development Plan Checklist
## Quick Reference for Implementation

---

## Phase 0: Stabilization (Week 1) — **DO FIRST**

### FailLoopDetector
- [ ] Create `agenticscanner/agents/fail_loop.py`
- [ ] Track `(tool, canonical_args, error_hash)` signatures
- [ ] Threshold = 3 (env `FAILLOOP_THRESHOLD`)
- [ ] Exclude budget wrap-up refusals from counting
- [ ] Success on same call clears its count
- [ ] Raise `FailLoopError` in `_post_tool_execution`
- [ ] Catch in main loop → `ask_operator` or hard stop

### Hard Per-URL/Tool Caps
- [ ] Add `_url_call_count: Dict[str, int]` in `_engine.py`
- [ ] Add `_tool_call_count: Dict[str, int]`
- [ ] Limits: `MAX_URL_CALLS=3`, `MAX_TOOL_CALLS=10` (env configurable)
- [ ] Block in `_handle_action_routing` before execution
- [ ] Return observation: `"Blocked: per-URL cap reached for {url}"`

### Coverage Gate (Hard)
- [ ] Create `agenticscanner/agents/coverage.py`
- [ ] `CoverageFrontier.get_open_cells()` from KB + web_audit results
- [ ] `CoverageFrontier.blocking_count()` for coverage mode
- [ ] `gate_finish()` raises `HardGateError` if blocking > 0
- [ ] Call in `_can_finish()` before allowing `finish` action
- [ ] Env: `COVERAGE_MODE=true` to enable

### Enforce Supervisor STOP
- [ ] In `_run_supervisor()`: if STOP directive, set `_force_this_action`
- [ ] `_force_this_action = ("wait", {"reason": "supervisor_stop"})`
- [ ] Block the stopped tool for N iterations (`_stop_blocked[tool] = iter + 5`)
- [ ] Remove advisory text from observation

### Confirm→Exploit Ordering
- [ ] In `_dump_action_allowed()`: check `_confirmed_inj_bases` for SQLi
- [ ] Check `_confirmed_exploitable` for LFI/cmdi/SSRF/SSTI
- [ ] Hard block: return `False` if no confirmation exists
- [ ] Observation: `"Confirmation required: run sqlmap_url first"`

### BudgetLedger Basics
- [ ] Create `agenticscanner/agents/budget.py`
- [ ] `BudgetLedger(task_budget, intent_budget)`
- [ ] `IntentMeter` wraps `_ai_think()` call
- [ ] `PlannerMeter` wraps planner round (if separated)
- [ ] Wrap-up reserve: 5% + floors (20k tokens, 2 turns)
- [ ] Refuse tools in `_pre_tool_use` when exhausted (except write-back)

---

## Phase 1: Hardened Orchestration (Weeks 2-3)

### Coverage Frontiers (Full)
- [ ] `CoverageFrontierReport` with cell states
- [ ] Worker gets seeded open cells (must reuse exact values)
- [ ] Planner gets frontier summary + top N uncovered
- [ ] `coverageFrontierBlocker()` for `prove_goal` gate

### Hierarchical Budget (Full)
- [ ] Task budget → Intent budget → Planner round budget
- [ ] `EffectiveBudget(child, parent_remaining)` calculator
- [ ] `Dispatch` blocked when remaining < worker estimate
- [ ] `BeginWrapup()` runs exactly once
- [ ] `HardExhausted` = lifetime spend > task + reserve

### Steer Work
- [ ] Planner tool: `steer_work(intent_id, message)`
- [ ] `steer_box: Dict[intent_id, List[str]]` in Engine
- [ ] Worker `PreToolUse` hook drains steer_box
- [ ] Blocks tool call, hands message to model
- [ ] No kill needed; worker continues with corrected plan

---

## Phase 2: Agent Graph (Weeks 4-6)

### AgentCoordinator
- [ ] `statuses`, `parent_of`, `mailboxes`, `runtimes`
- [ ] `register()`, `send()`, `wait_for_message()`
- [ ] `set_status()` with error
- [ ] Budget stops: `budget_stopped`, `reserve_stopped`
- [ ] Resume epochs, idle resume tracking

### Specialized Agents
| Agent | Tools | Trigger |
|-------|-------|---------|
| ReconAgent | nuclei, nmap, httpx, dns, whatweb, katana | Task start |
| DiscoveryAgent | web_audit, gobuster, api_spec, browser_scan | Recon done |
| AnalysisAgent | semgrep, ghidra, codeql (if source) | Source available |
| ExploitationAgent | sqlmap, curl, custom exploits, sqlmap_dump | Confirmed findings |
| ValidationAgent | replay, retester, ask_operator | Exploitation done |
| ReportingAgent | sarif_export, pdf_gen, markdown_gen | All done |

### Intent Dispatch
- [ ] `Intent` dataclass with prerequisites, asset_ids
- [ ] Frontier queue with `claim_next(worker_id)`
- [ ] Worker loop: claim → execute → write_back → notify_planner
- [ ] Planner reads graphs, dispatches intents, judges goals

---

## Phase 3: Dual-Graph (Weeks 7-9)

### Asset Graph
- [ ] `AssetNode(type, parent_id, attributes, dedup_key)`
- [ ] `AssetGraph.upsert()`, `get_children()`, `find_by_dedup_key()`
- [ ] Types: root_domain → subdomain → ip → service → app → endpoint
- [ ] Program-computed deduplication

### Exploration Graph
- [ ] `ExplorationNode(kind, content, state, content_version)`
- [ ] `ExplorationEdge(from, rel, to)` — rels: spawns/yields/derived_from/proves/covers
- [ ] `ExplorationGraph.add_node()`, `add_edge()`, `get_ancestors()`
- [ ] `get_coverage_frontier()` → `CoverageFrontierReport`

### Anchors
- [ ] `Anchor(exploration_node_id, asset_id)`
- [ ] Query: "Which intents tested this endpoint?"
- [ ] Query: "Which assets does this finding prove?"
- [ ] Coverage graph visualization data

### Cold Graph Compression
- [ ] `hot_set()`: ancestors of live intents + direct children
- [ ] `structural_cold()`: settled facts/intents not hot
- [ ] `eligible_cold()`: cold ≥ R rounds (R=6)
- [ ] `group()`: union-find (real edges + shared-parent singletons)
- [ ] `block_signature()`: hash(members + versions + anchors)
- [ ] `compress()`: create digests, reuse if signature matches

---

## Phase 4: Evidence-Backed Findings (Weeks 10-11)

### Recording MITM Proxy
- [ ] `RecordingProxy` with generated CA
- [ ] Port 8788, scope check before recording
- [ ] Browser extension for authenticated capture
- [ ] TrafficRecord with request/response + metadata

### Finding with Evidence
- [ ] `Finding` with `proof`, `request`, `response`, `traffic_record_id`
- [ ] `status`: candidate/exploited/verified/fixed/false_positive
- [ ] `poe_level`, `verification_note`
- [ ] `retest_history: List[RetestResult]`

### Validation Pipeline
- [ ] Replay request → check proof
- [ ] Re-run exploit → verify impact
- [ ] Update status
- [ ] Preserve original evidence on fix

---

## Phase 5: CI/CD & Reporting (Weeks 12-13)

### SARIF Export
- [ ] `SARIFExporter.export(findings, run_info) -> SARIFReport`
- [ ] Map severity, locations, proofs as artifacts
- [ ] Tool metadata (web_audit, sqlmap, etc.)

### GitHub Action
- [ ] `.github/workflows/agenticscanner.yml`
- [ ] `fail-on-severity` input
- [ ] `upload-sarif: true`
- [ ] Artifacts: reports + logs

### Severity Gate
- [ ] CLI `--fail-on-severity high`
- [ ] Exit 1 if exploited finding severity >= threshold

---

## Phase 6: Platform (Weeks 14-16)

### Database Schema
- [ ] companies, projects, tasks, assets, explorations, findings
- [ ] PostgreSQL with pgx

### Auth & RBAC
- [ ] JWT, roles: admin/pentester/viewer/operator
- [ ] API keys for CI/CD

### Web Dashboard
- [ ] Next.js embedded (go:embed like ARTEX)
- [ ] Task list, exploration graph, asset coverage graph
- [ ] Traffic viewer with replay
- [ ] Finding table with evidence
- [ ] Approval queue (interception gate)

---

## Environment Variables Reference

```bash
# Phase 0
FAILLOOP_THRESHOLD=3
MAX_URL_CALLS=3
MAX_TOOL_CALLS=10
COVERAGE_MODE=false

# Phase 1
TASK_BUDGET_TOKENS=500000
TASK_BUDGET_TURNS=100
INTENT_BUDGET_TOKENS=50000
INTENT_BUDGET_TURNS=10
WRAPUP_RESERVE_PERCENT=5

# Existing (updated)
LMSTUDIO_CTX=16384
LMSTUDIO_MAX_TOKENS=4096
FAST_MODE=false
WEB_AUDIT_AUTORUN_TIMEOUT=180
```

---

## Test Checklist Per Phase

| Phase | Unit Tests | Integration Tests | E2E Tests |
|-------|------------|-------------------|-----------|
| 0 | FailLoopDetector, BudgetLedger, CoverageFrontier | DVWA scan completes | 15-iter DVWA low |
| 1 | Budget hooks, Steer work, Coverage gate | Multi-target scan | DVWA medium/high |
| 2 | Coordinator, Agent registration, Mailboxes | Parallel agent execution | Full pipeline |
| 3 | Asset/Exploration graphs, Anchors, Cold compression | Long-running task | 100+ URL target |
| 4 | Traffic proxy, Finding evidence, Validation | Retest loop | Real app with auth |
| 5 | SARIF export, GitHub Action, Severity gate | CI/CD pipeline | GitHub repo integration |
| 6 | Auth, Multi-tenant, Dashboard | Multi-user | Production deployment |

---

## Definition of Done Per Phase

**Phase 0**: 15-iter DVWA low completes in < 30 min, no stalls, all 1314 tests pass

**Phase 1**: Coverage gate blocks finish, budget wraps up cleanly, steer work corrects worker

**Phase 2**: 3+ agents run in parallel, coordinator manages state, mailboxes deliver messages

**Phase 3**: Asset graph deduplicates, exploration graph tracks lineage, cold compression reduces context 50%

**Phase 4**: Every finding has request/response proof, traffic replay works, retest updates status

**Phase 5**: SARIF uploads to GitHub Code Scanning, severity gate fails pipeline on high

**Phase 6**: Multi-tenant dashboard, role-based access, CI/CD integration documented

---

*Update this checklist as tasks complete. Check off items in your editor or task tracker.*