# AgenticScanner Development Plan
## Synthesizing Best Practices from Shannon, Strix, and ARTEX

> **Goal**: Transform AgenticScanner from a "two-layer advisory system" into a **production-grade autonomous pentesting platform** with hard guarantees, evidence-backed findings, and CI/CD integration.

---

## Executive Summary

| Project | Core Innovation to Adopt |
|---------|-------------------------|
| **ARTEX** | Dual-graph architecture, hierarchical budgets, fail-loop detection, coverage frontiers (hard gates), steer work, cold graph compression |
| **Strix** | Agent graph with Coordinator, mailboxes, parallel sub-agents, budget stops (scan/sub-agent/provider), resume epochs |
| **Shannon** | Source-code-informed pipeline, reconciliation before exploitation, "no exploit no report", SARIF + CI/CD gates |

---

## Phase 0: Immediate Stabilization (Week 1)
**Goal**: Fix the stalling/looping issues WITHOUT architecture change.

### P0 Fixes (Current Codebase)

| # | Fix | Source Pattern | Location |
|---|-----|----------------|----------|
| 1 | **FailLoopDetector**: 3 identical (tool, input, error) = hard error | ARTEX `failloop.go` | `_engine.py` |
| 2 | **Hard per-URL/tool caps**: Block after N calls | ARTEX budget hooks | `_handle_action_routing` |
| 3 | **Coverage gate**: Block `finish` until 0 uncovered cells | ARTEX `coverageFrontierBlocker` | `_run_supervisor` / `_can_finish` |
| 4 | **Enforce Supervisor STOP**: `_force_this_action` override | ARTEX budget hooks | `_run_supervisor` |
| 5 | **Confirm→Exploit ordering**: Block `sqlmap_dump` until `_confirmed_inj_bases` exists | Shannon reconciliation | `_dump_action_allowed` |
| 6 | **BudgetLedger basics**: Task/iteration budget + wrap-up reserve | ARTEX `budget.go` | New `budget.py` |

### Acceptance Criteria
- [ ] 15-iter DVWA scan completes in < 30 min (no stalls)
- [ ] No duplicate tool calls on same URL
- [ ] Supervisor STOP actually stops the action
- [ ] SQLi confirm runs before sqlmap dump
- [ ] Token budget never exceeds context window

---

## Phase 1: Hardened Orchestration (Weeks 2-3)
**Goal**: Replace advisory patterns with enforced guarantees.

### 1.1 Coverage Frontiers (ARTEX)
```python
# New: coverage.py
class CoverageFrontier:
    def __init__(self, kb: KnowledgeBase):
        self.kb = kb
    
    def get_open_cells(self) -> List[CoverageCell]:
        """Cells from web_audit + recon that need testing"""
    
    def blocking_count(self) -> int:
        """Cells that block finish (coverage mode)"""
    
    def gate_finish(self) -> bool:
        """HARD GATE: raise if blocking_count > 0"""
```

**Integration**: Call `coverage_frontier.gate_finish()` in `_can_finish()` before allowing `finish` action.

### 1.2 Hierarchical Budget System (ARTEX)
```python
# New: budget.py
@dataclass
class Budget:
    tokens: int = UNLIMITED
    turns: int = UNLIMITED

@dataclass
class BudgetLedger:
    task: Budget
    intent: Budget
    wrapup_reserve: Budget  # 5% + floors
    
    def can_dispatch_worker(self) -> bool
    def begin_wrapup(self) -> bool  # runs exactly once
    def record_llm_call(self, usage: Usage)
    def state(self) -> BudgetState
```

**Integration**: 
- Wrap `_ai_think()` with `IntentMeter`
- Wrap planner round with `PlannerMeter`
- Refuse tools in `_pre_tool_use` when exhausted (except write-back)

### 1.3 FailLoopDetector (ARTEX)
```python
# New: fail_loop.py
class FailLoopDetector:
    def __init__(self, threshold: int = 3):
        self.threshold = threshold
        self.fails: Dict[str, int] = {}  # signature -> count
    
    def on_result(self, tool: str, args: dict, output: str, is_error: bool) -> Optional[FailLoopError]:
        if is_error:
            sig = self._signature(tool, args, output)
            self.fails[sig] += 1
            if self.fails[sig] >= self.threshold:
                return FailLoopError(tool, self.fails[sig])
        else:
            # Success clears failure count for this signature
            self._clear_success(tool, args)
        return None
```

**Integration**: Call in `_post_tool_execution()`; raise `FailLoopError` → caught in main loop → `ask_operator` or hard stop.

### 1.4 Steer Work (ARTEX)
```python
# Planner tool: steer_work(intent_id: str, message: str)
# Worker hook: before each tool call, drain steer_box
steer_box: Dict[str, List[str]] = {}  # intent_id -> messages

def _pre_tool_use(self, tool: str, args: dict) -> Tuple[bool, str]:
    if msg := self.steer_box.pop(intent_id, None):
        return True, f"[Planner steering] {msg}\n(Adjust your next step)"
    return False, ""
```

**Integration**: Add `steer_work` to planner tool set; worker checks `steer_box` in `_handle_action_routing`.

---

## Phase 2: Agent Graph Architecture (Weeks 4-6)
**Goal**: Replace monolithic ReAct loop with structured agent graph (Strix + ARTEX).

### 2.1 Agent Coordinator (Strix Pattern)
```python
# New: coordinator.py
class AgentCoordinator:
    def __init__(self):
        self.statuses: Dict[str, Status] = {}  # agent_id -> running/waiting/completed/stopped
        self.parent_of: Dict[str, str] = {}
        self.mailboxes: Dict[str, asyncio.Queue] = {}
        self.runtimes: Dict[str, AgentRuntime] = {}
        self.budget_stopped: bool = False
        self.reserve_stopped: bool = False
    
    async def register(self, agent_id: str, name: str, parent_id: Optional[str], ...)
    async def send(self, to: str, message: dict, interrupt: bool = False)
    async def wait_for_message(self, agent_id: str, timeout: float) -> bool
    def set_status(self, agent_id: str, status: Status, error: Optional[str] = None)
```

### 2.2 Specialized Agent Types (Shannon + ARTEX)
| Agent | Responsibility | Tools | Trigger |
|-------|---------------|-------|---------|
| **ReconAgent** | Passive recon, asset discovery | nuclei, nmap, httpx, dns, whatweb | Task start |
| **DiscoveryAgent** | Active discovery, coverage frontier | web_audit, gobuster, katana, api_spec | Recon done |
| **AnalysisAgent** | SAST, attack path mapping | semgrep, ghidra, codeql (if source) | Source available |
| **ExploitationAgent** | Confirm→Exploit, PoC generation | sqlmap, curl, custom exploits | Confirmed findings |
| **ValidationAgent** | Retest, evidence verification | replay, retester | Exploitation done |
| **ReportingAgent** | SARIF, PDF, Markdown, CI/CD gate | report_gen, sarif_export | All done |

### 2.3 Intent Dispatch (ARTEX Pattern)
```python
# Planner dispatches intents to frontier queue
class Intent:
    id: str
    type: Literal["recon", "discovery", "exploit", "validate", "report"]
    asset_ids: List[str]  # anchors to asset graph
    prerequisites: List[str]  # intent_ids that must complete first
    status: Literal["open", "running", "paused", "completed", "blocked"]
    assigned_worker: Optional[str]
```

**Worker Loop**:
```python
async def worker_loop(self, name: str):
    while True:
        intent = await self.frontier.claim_next(self.agent_id)
        if not intent:
            await asyncio.sleep(1)
            continue
        
        # Execute with intent-specific tools + budget
        result = await self.execute_intent(intent)
        
        # Write back to graphs
        await self.write_back(intent, result)
        
        # Notify planner (graph change)
        self.coordinator.notify_planner()
```

---

## Phase 3: Dual-Graph Architecture (Weeks 7-9)
**Goal**: Implement ARTEX's dual-graph for coverage + evidence tracking.

### 3.1 Asset Graph (Global, Shared)
```python
# New: asset_graph.py
class AssetNode:
    id: str
    type: Literal["root_domain", "subdomain", "ip", "service", "app", "endpoint"]
    parent_id: Optional[str]
    attributes: Dict  # tech, version, auth, etc.
    dedup_key: str  # program-computed

class AssetGraph:
    def upsert(self, node: AssetNode) -> str  # returns asset_id
    def get_children(self, asset_id: str) -> List[AssetNode]
    def find_by_dedup_key(self, key: str) -> Optional[AssetNode]
```

### 3.2 Exploration Graph (Per Task)
```python
# New: exploration_graph.py
class ExplorationNode:
    id: str
    kind: Literal["goal", "intent", "fact", "finding", "hint", "digest"]
    content: str
    state: str  # open/running/paused/completed/blocked/verified
    content_version: int  # for cold graph signature

class ExplorationEdge:
    from_id: str
    rel: Literal["spawns", "yields", "derived_from", "proves", "covers"]
    to_id: str

class ExplorationGraph:
    def add_node(self, node: ExplorationNode) -> str
    def add_edge(self, edge: ExplorationEdge)
    def get_ancestors(self, node_id: str) -> List[str]
    def get_coverage_frontier(self) -> CoverageFrontierReport
```

### 3.3 Anchors (Linking Both Graphs)
```python
class Anchor:
    exploration_node_id: str
    asset_id: str
    
# Enables:
# - "Which intents tested this endpoint?"
# - "Which assets does this finding prove?"
# - Coverage graph visualization
```

### 3.4 Cold Graph Compression (ARTEX)
```python
# New: cold_graph.py
class ColdGraphCompressor:
    R = 6  # rounds inactive before cold-eligible
    K = 2  # min block size
    
    def compute_hot_set(self, graph: ExplorationGraph) -> Set[str]:
        """Ancestors of live intents + direct children"""
    
    def group_cold_nodes(self, cold_set: Set[str]) -> List[Block]:
        """Union-find: real edges + shared-parent singletons"""
    
    def block_signature(self, block: Block, content_versions: Dict) -> str:
        """Hash(members + versions + anchors + anchor_versions)"""
    
    def compress(self, graph: ExplorationGraph) -> List[Digest]:
        """Create digest nodes, replace blocks, reuse if signature matches"""
```

**Benefit**: Long-running tasks don't grow context indefinitely; old settled facts folded into digests with LLM reuse.

---

## Phase 4: Evidence-Backed Findings (Weeks 10-11)
**Goal**: Shannon's "no exploit no report" + ARTEX's traffic recording.

### 4.1 Recording MITM Proxy (ARTEX)
```python
# New: traffic_proxy.py
class RecordingProxy:
    def __init__(self, ca_cert: str, ca_key: str):
        self.ca = generate_ca() if not provided
    
    async def start(self, port: int = 8788)
    async def record_request(self, request: HTTPRequest) -> TrafficRecord
    async def record_response(self, response: HTTPResponse) -> TrafficRecord
    
    # Scope check: only record in-scope traffic
    def in_scope(self, url: str) -> bool
```

### 4.2 Finding with Evidence
```python
@dataclass
class Finding:
    id: str
    category: str
    severity: str
    title: str
    url: str
    parameter: str
    technique: str
    
    # Evidence (ARTEX + Shannon)
    proof: str  # verbatim quote from response
    request: HTTPRequest  # full request that triggered
    response: HTTPResponse  # full response with evidence
    traffic_record_id: str  # link to proxy recording
    
    # Validation (Shannon)
    status: Literal["candidate", "exploited", "verified", "fixed", "false_positive"]
    poe_level: int  # Proof of Exploit level
    verification_note: str
    
    # Retest (ARTEX)
    retest_history: List[RetestResult]
```

### 4.3 Validation Pipeline
```python
class ValidationPipeline:
    async def validate(self, finding: Finding) -> Finding:
        # 1. Replay request → check proof still present
        # 2. If exploited: run exploit again → verify impact
        # 3. Update status: exploited/verified/fixed/cannot_confirm
        # 4. If fixed: move to Fixed, preserve original evidence
```

---

## Phase 5: CI/CD & Reporting (Weeks 12-13)
**Goal**: Shannon-level CI/CD integration.

### 5.1 SARIF 2.1.0 Export
```python
# New: sarif_export.py
class SARIFExporter:
    def export(self, findings: List[Finding], run_info: RunInfo) -> SARIFReport:
        # Map severity, add locations, add proofs as artifacts
        # Include tool metadata (web_audit, sqlmap, etc.)
```

### 5.2 GitHub Action
```yaml
# .github/workflows/agenticscanner.yml
name: AgenticScanner Pentest
on: [push, pull_request, workflow_dispatch, schedule]

jobs:
  pentest:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ./action  # custom action
        with:
          target: ${{ secrets.STAGING_URL }}
          fail-on-severity: high
          upload-sarif: true
```

### 5.3 Severity Gate
```python
# CLI: --fail-on-severity high
# Exit code 1 if any finding.status == "exploited" AND severity >= threshold
```

---

## Phase 6: Platform Features (Weeks 14-16)
**Goal**: Multi-tenancy, auth, dashboard (ARTEX web UI level).

### 6.1 Multi-Project / Multi-Tenant
```python
# PostgreSQL schema (ARTEX-style)
companies(id, name, scope_rules)
projects(id, company_id, repo_url, target_url)
tasks(id, project_id, status, budget, llm_profile)
assets(id, project_id, type, parent_id, attributes)
explorations(id, task_id, nodes_json, edges_json)
findings(id, task_id, asset_id, evidence_json, status)
```

### 6.2 Auth & RBAC
```python
# JWT-based, roles: admin, pentester, viewer, operator
# API keys for CI/CD
```

### 6.3 Web Dashboard (Next.js embedded like ARTEX)
- Task list with status
- Exploration graph visualization
- Asset coverage graph
- Traffic viewer with replay
- Finding table with evidence
- Approval queue (interception gate)

---

## Technical Debt & Migration Strategy

### Current → Target Mapping

| Current Component | Phase 0 Fix | Phase 1 Harden | Phase 2 Replace | Phase 3 Enhance |
|-------------------|-------------|----------------|-----------------|-----------------|
| `_engine.py` run() | Fix timeouts, caps | Add BudgetLedger | → Coordinator + Agent loops | Dual-graph integration |
| `_agp_common.py` tools | Add steer_work | Add coverage_next | → Per-agent tool sets | MCP/skill system |
| `web_audit.py` | No change | Seed exploration graph | → DiscoveryAgent tool | Asset graph anchors |
| `sqlmap` tools | Confirm→exploit order | Budget meter | → ExploitationAgent | Traffic recording |
| `KnowledgeBase` | No change | Budget tracking | → ExplorationGraph + AssetGraph | Cold compression |
| `cli.py` | FAST_MODE | Budget flags | → Subcommands per agent | Web UI + API |

### Migration Rules
1. **Never break existing tests** — all 1,314 tests must pass
2. **Feature flags** — new architecture behind `NEW_ARCH=true`
3. **Incremental** — one agent type at a time
4. **Data compatibility** — export/import JSON for findings, KB

---

## Resource Requirements

| Role | Phase 0-1 | Phase 2-3 | Phase 4-6 |
|------|-----------|-----------|-----------|
| Backend (Python/Go) | 1-2 | 2-3 | 3-4 |
| Frontend (Next.js) | 0 | 0 | 1-2 |
| DevOps (Docker/CI) | 0.5 | 1 | 1-2 |
| Security Research | 0.5 | 1 | 1 |

---

## Success Metrics

| Metric | Current | Phase 1 Target | Phase 3 Target | Phase 6 Target |
|--------|---------|----------------|----------------|----------------|
| DVWA Low (15 iter) | Stalls/hrs | < 30 min | < 15 min | < 10 min |
| False Positive Rate | ~40% | < 20% | < 10% | < 5% |
| Coverage Completeness | Unknown | 80% | 95% | 99% |
| CI/CD Integration | Manual | Basic | Full SARIF | Dashboard + Gate |
| Multi-Target | Single | Single | Multi | Multi-tenant |
| Evidence per Finding | Partial | Full request/response | + Traffic replay | + Retest history |

---

## Appendix: Key Files to Create

```
agenticscanner/
├── budget.py              # Phase 1: BudgetLedger, IntentMeter, PlannerMeter
├── fail_loop.py           # Phase 1: FailLoopDetector
├── coverage.py            # Phase 1: CoverageFrontier, gate_finish
├── steer.py               # Phase 1: steer_work tool + steer_box
├── coordinator.py         # Phase 2: AgentCoordinator, mailboxes
├── agents/
│   ├── base.py            # BaseAgent with budget, hooks
│   ├── recon.py           # ReconAgent
│   ├── discovery.py       # DiscoveryAgent
│   ├── exploitation.py    # ExploitationAgent
│   ├── validation.py      # ValidationAgent
│   └── reporting.py       # ReportingAgent
├── graphs/
│   ├── asset_graph.py     # Phase 3: AssetGraph, AssetNode
│   ├── exploration_graph.py  # Phase 3: ExplorationGraph, nodes, edges
│   ├── anchors.py         # Phase 3: Anchor linking
│   └── cold_graph.py      # Phase 3: ColdGraphCompressor
├── evidence/
│   ├── traffic_proxy.py   # Phase 4: RecordingProxy
│   ├── finding.py         # Phase 4: Finding with evidence
│   └── validation.py      # Phase 4: ValidationPipeline
├── reporting/
│   ├── sarif.py           # Phase 5: SARIFExporter
│   ├── pdf.py             # Phase 5: PDFReport
│   └── github_action/     # Phase 5: action.yml, Dockerfile
└── platform/
    ├── models.py          # Phase 6: SQLAlchemy models
    ├── auth.py            # Phase 6: JWT, RBAC
    └── web/               # Phase 6: Next.js embedded
```

---

## Decision Log

| Date | Decision | Rationale |
|------|----------|-----------|
| 2026-12-16 | Phase 0 first, no big refactor | Stabilize before architecture change |
| 2026-12-16 | Adopt ARTEX budget/fail-loop/coverage | Proven in production, solves exact problems |
| 2026-12-16 | Agent graph (Strix) for Phase 2 | Parallel execution, clear separation of concerns |
| 2026-12-16 | Dual-graph (ARTEX) for Phase 3 | Coverage + evidence tracking unified |
| 2026-12-16 | "No exploit no report" (Shannon) | Quality over quantity, CI/CD gateable |

---

*This plan is a living document. Update as phases complete and reality checks occur.*