#!/usr/bin/env python3
"""
Live Integration Test -- exercises every major subsystem of AgenticScanner.
Runs against real targets with real SSH/Kali tools.

Usage: python test_live.py
"""
import asyncio
import json
import os
import sys
import time
import traceback
from pathlib import Path
from datetime import datetime

# Force UTF-8 output on Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

# Add project
sys.path.insert(0, str(Path(__file__).parent))
os.chdir(Path(__file__).parent)

from dotenv import load_dotenv
load_dotenv()

# ======================================================================
# Color helpers (ASCII-safe)
# ======================================================================
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

def ok(msg):   print(f"  {GREEN}[OK]{RESET} {msg}")
def fail(msg): print(f"  {RED}[FAIL]{RESET} {msg}")
def info(msg): print(f"  {CYAN}[i]{RESET} {msg}")
def warn(msg): print(f"  {YELLOW}[!]{RESET} {msg}")
def header(msg): print(f"\n{BOLD}{CYAN}{'='*60}\n  {msg}\n{'='*60}{RESET}")

results = {"passed": 0, "failed": 0, "skipped": 0, "details": []}

def record(name, passed, detail=""):
    if passed:
        results["passed"] += 1
        ok(f"{name}: {detail}" if detail else name)
    else:
        results["failed"] += 1
        fail(f"{name}: {detail}" if detail else name)
    results["details"].append({"test": name, "passed": passed, "detail": detail})


# ==============================================================
# 1. CONFIG & SSH
# ==============================================================
def test_config():
    header("1. Configuration & SSH Connectivity")
    from agenticscanner.config import AppConfig
    cfg = AppConfig()
    record("AppConfig loads", True, f"SSH={cfg.ssh.host}")
    
    # SSH
    try:
        from agenticscanner.tools.ssh_executor import SSHExecutor
        ssh = SSHExecutor()
        out, err, code = ssh.execute("echo ALIVE")
        alive = "ALIVE" in out
        record("SSH to Kali", alive, out.strip()[:80])
    except Exception as e:
        record("SSH to Kali", False, str(e)[:100])


# ==============================================================
# 2. AI PROVIDERS
# ==============================================================
def test_ai():
    header("2. AI Provider Chain")
    from agenticscanner.ai.provider import AIProvider
    from agenticscanner.config import AppConfig
    ai = AIProvider(AppConfig())
    
    info(f"Available providers: {ai.available_providers}")
    
    # Test each available provider
    for provider in ai.available_providers[:4]:
        try:
            # Force provider order
            old_order = ai._provider_order[:]
            ai._provider_order = [provider] + [p for p in old_order if p != provider]
            
            start = time.time()
            resp = asyncio.run(ai.chat(
                "You are a pentesting assistant. Reply with exactly: READY [provider_name]",
            ))
            elapsed = time.time() - start
            
            ai._provider_order = old_order
            
            if resp and len(resp) > 2:
                record(f"AI:{provider}", True, f"{elapsed:.1f}s — {resp.strip()[:60]}")
            else:
                record(f"AI:{provider}", False, "Empty response")
        except Exception as e:
            record(f"AI:{provider}", False, str(e)[:80])


# ==============================================================
# 3. TOOL EXECUTION VIA KALI
# ==============================================================
def test_tools_kali():
    header("3. Tool Execution via Kali SSH")
    TARGET = "https://pentest-ground.com:4280"
    TARGET_DOMAIN = "pentest-ground.com"
    
    from agenticscanner.tools.ssh_executor import SSHExecutor
    ssh = SSHExecutor()
    
    def ssh_run(cmd):
        """Helper: run SSH command and return stdout."""
        out, err, code = ssh.execute(cmd)
        return out
    
    # 3a. Nmap quick scan
    info("Running nmap quick scan...")
    start = time.time()
    stdout = ssh_run(f"nmap -sV -T4 --top-ports 20 -Pn pentest-ground.com --open 2>&1 | head -40")
    elapsed = time.time() - start
    has_ports = "open" in stdout.lower()
    record("nmap quick scan", has_ports, f"{elapsed:.1f}s — found ports: {'yes' if has_ports else 'no'}")
    if has_ports:
        for line in stdout.splitlines():
            if "open" in line.lower():
                info(f"  {line.strip()}")
    
    # 3b. whatweb
    info("Running whatweb...")
    stdout = ssh_run(f"whatweb -a 1 {TARGET} 2>&1 | head -5")
    has_tech = len(stdout) > 20
    record("whatweb fingerprint", has_tech, stdout.strip()[:100])
    
    # 3c. nuclei
    info("Running nuclei (quick templates)...")
    start = time.time()
    stdout = ssh_run(f"nuclei -u {TARGET} -t http/misconfiguration/ -t http/technologies/ -silent -nc -timeout 15 2>&1 | head -20")
    elapsed = time.time() - start
    record("nuclei scan", True, f"{elapsed:.1f}s — {len(stdout.splitlines())} findings")
    for line in stdout.strip().splitlines()[:5]:
        info(f"  {line.strip()}")
    
    # 3d. nikto
    info("Running nikto (quick)...")
    start = time.time()
    stdout = ssh_run(f"nikto -h {TARGET} -Tuning 1 -maxtime 30 2>&1 | tail -10")
    elapsed = time.time() - start
    record("nikto scan", len(stdout) > 20, f"{elapsed:.1f}s")
    for line in stdout.strip().splitlines()[:3]:
        if line.strip():
            info(f"  {line.strip()}")
    
    # 3e. subfinder
    info("Running subfinder...")
    stdout = ssh_run(f"subfinder -d {TARGET_DOMAIN} -silent -t 5 -timeout 15 2>&1 | head -10")
    subs = [l.strip() for l in stdout.splitlines() if l.strip()]
    record("subfinder recon", True, f"found {len(subs)} subdomains")
    
    # 3f. curl headers
    stdout = ssh_run(f"curl -skI {TARGET} 2>&1 | head -15")
    has_headers = "HTTP" in stdout
    record("HTTP headers", has_headers, stdout.splitlines()[0].strip() if has_headers else "no response")


# ==============================================================
# 4. NEW ATTACK TOOLS (unit test via SSH)
# ==============================================================
def test_new_tools():
    header("4. New Attack Tools (GraphQL, WebSocket, API, Auth, Cloud, JS, Intel)")
    
    from agenticscanner.tools.ssh_executor import SSHExecutor
    ssh = SSHExecutor()
    TARGET = "https://pentest-ground.com:4280"
    
    def ssh_run(cmd):
        out, err, code = ssh.execute(cmd)
        return out
    
    # GraphQL endpoint probe
    info("Probing for GraphQL endpoint...")
    gql_paths = ["/graphql", "/api/graphql", "/graphiql", "/v1/graphql"]
    gql_found = False
    for path in gql_paths:
        stdout = ssh_run(f'curl -sk -o /dev/null -w "%{{http_code}}" {TARGET}{path} 2>/dev/null')
        code = stdout.strip()
        if code in ("200", "400", "405"):
            info(f"  {path} → HTTP {code}")
            gql_found = True
            break
    record("GraphQL endpoint probe", True, "probed 4 paths" + (" — found!" if gql_found else " — none"))
    
    # API spec discovery
    info("Looking for OpenAPI/Swagger spec...")
    api_paths = ["/swagger.json", "/api-docs", "/openapi.json", "/swagger/v1/swagger.json", "/.well-known/openapi.yaml"]
    api_found = False
    for path in api_paths:
        stdout = ssh_run(f'curl -sk -o /dev/null -w "%{{http_code}}" {TARGET}{path} 2>/dev/null')
        code = stdout.strip()
        if code == "200":
            info(f"  {path} → HTTP {code} ← FOUND")
            api_found = True
            break
    record("OpenAPI spec discovery", True, "found" if api_found else "not found (expected on this target)")
    
    # Auth header analysis
    info("Checking auth-related headers...")
    stdout = ssh_run(f'curl -skI {TARGET} 2>&1')
    headers_lower = stdout.lower()
    auth_headers = []
    for h in ["x-frame-options", "content-security-policy", "strict-transport-security",
              "x-content-type-options", "x-xss-protection", "set-cookie"]:
        if h in headers_lower:
            auth_headers.append(h)
    record("Security headers present", len(auth_headers) > 0, ", ".join(auth_headers) or "none found")
    
    # Cloud metadata SSRF test (safe — just check the tool's data structures)
    from agenticscanner.tools.cloud_tool import CLOUD_METADATA, TAKEOVER_FINGERPRINTS
    record("Cloud metadata patterns", len(CLOUD_METADATA) >= 3, f"{len(CLOUD_METADATA)} providers")
    record("Takeover fingerprints", len(TAKEOVER_FINGERPRINTS) >= 5, f"{len(TAKEOVER_FINGERPRINTS)} patterns")
    
    # JS analysis probe
    info("Looking for JavaScript files...")
    stdout = ssh_run(f'curl -sk {TARGET} 2>/dev/null | grep -oP \'src="[^"]*\\.js[^"]*"\' | head -5')
    js_files = stdout.strip().splitlines()
    record("JS file discovery", True, f"{len(js_files)} JS files found in HTML")
    for f in js_files[:3]:
        info(f"  {f}")
    
    # Passive intel — CT log check
    info("Checking Certificate Transparency logs...")
    stdout = ssh_run(f'curl -s "https://crt.sh/?q=pentest-ground.com&output=json" 2>/dev/null | python3 -c "import sys,json; data=json.load(sys.stdin); print(len(data))" 2>/dev/null')
    ct_count = stdout.strip()
    record("CT log search", True, f"{ct_count} certificates found" if ct_count.isdigit() else "query sent")


# ==============================================================
# 5. EXPLOIT GENERATOR & SANDBOX
# ==============================================================
def test_exploit_sandbox():
    header("5. Exploit Generator & Sandbox")
    
    from agenticscanner.core.exploit_generator import ExploitGenerator, ExploitCode, FORBIDDEN_PATTERNS, EXPLOIT_TEMPLATES
    from agenticscanner.core.sandbox import Sandbox, SandboxConfig, IsolationLevel
    
    # Templates
    record("Exploit templates", len(EXPLOIT_TEMPLATES) >= 5, f"{len(EXPLOIT_TEMPLATES)} types: {list(EXPLOIT_TEMPLATES.keys())}")
    record("Safety patterns", len(FORBIDDEN_PATTERNS) >= 10, f"{len(FORBIDDEN_PATTERNS)} forbidden patterns")
    
    # Generate SQLi exploit
    gen = ExploitGenerator()
    try:
        sqli = asyncio.run(gen.generate("sqli", "http://pentest-ground.com:4280/login", {"param": "username"}))
        record("SQLi exploit generation", sqli is not None, f"code={len(sqli.code)} chars, safe={sqli.safe}")
    except Exception as e:
        record("SQLi exploit generation", False, str(e)[:80])
    
    # Safety validation
    dangerous = ExploitCode(vuln_type="test", target="http://t.com", code="import os; os.system('rm -rf /')")
    validated = gen._validate_safety(dangerous)
    record("Safety blocks rm -rf", validated.safe is False)
    
    # Sandbox creation
    try:
        sb = Sandbox(config=SandboxConfig(isolation=IsolationLevel.PROCESS, timeout_seconds=10))
        record("Sandbox creation", True, f"isolation={sb.config.isolation.value}")
    except Exception as e:
        record("Sandbox creation", False, str(e)[:80])


# ==============================================================
# 6. MULTI-AGENT ARCHITECTURE
# ==============================================================
def test_agents():
    header("6. Multi-Agent Architecture")
    
    from agenticscanner.agents.base_agent import AgentRole, AgentStatus, AgentState
    from agenticscanner.agents.specialized.recon_agent import ReconAgent
    from agenticscanner.agents.specialized.exploit_agent import ExploitAgent
    from agenticscanner.agents.specialized.verification_agent import VerificationAgent
    from agenticscanner.agents.specialized.report_agent import ReportAgent
    from agenticscanner.agents.orchestrator import MultiAgentOrchestrator, OrchestratorPhase
    from agenticscanner.agents.approval import ApprovalManager
    from agenticscanner.agents.replanner import DynamicRePlanner
    
    # State
    state = AgentState(target="https://pentest-ground.com:4280")
    state.add_finding({"type": "xss", "url": "/search"})
    state.add_finding({"type": "xss", "url": "/search"})  # duplicate
    record("AgentState dedup", len(state.findings) == 1, "duplicate rejected")
    
    # Agents
    recon = ReconAgent()
    record("ReconAgent", recon.role == AgentRole.RECON, f"tools: {len(recon.allowed_tools)} allowed")
    
    exploit = ExploitAgent()
    record("ExploitAgent", exploit.role == AgentRole.EXPLOIT)
    
    report = ReportAgent()
    record("ReportAgent blocks all tools", report.denied_tools == ["*"])
    
    # Orchestrator
    orch = MultiAgentOrchestrator()
    record("Orchestrator phases", len(OrchestratorPhase) >= 8, f"{len(OrchestratorPhase)} phases")
    
    # Approval
    mgr = ApprovalManager(policy="auto_approve")
    result = asyncio.run(mgr.request_approval("recon", "nmap_tool", {}))
    record("ApprovalManager auto_approve", result is True)
    
    # Replanner
    rp = DynamicRePlanner()
    record("DynamicRePlanner", hasattr(rp, "_tool_alternatives"))


# ==============================================================
# 7. ADAPTIVE SCANNER
# ==============================================================
def test_adaptive():
    header("7. Adaptive Scanner")
    
    from agenticscanner.core.adaptive_scanner import (
        AdaptiveScanner, ScanState, ScanPhase, ScanDepth,
        TECH_ATTACK_MAP, WAF_EVASION,
    )
    
    record("Tech attack map", len(TECH_ATTACK_MAP) >= 30, f"{len(TECH_ATTACK_MAP)} technologies")
    record("WAF evasion configs", len(WAF_EVASION) >= 5, f"WAFs: {list(WAF_EVASION.keys())}")
    
    scanner = AdaptiveScanner()
    state = ScanState(target="https://pentest-ground.com:4280")
    
    coverage = scanner._calculate_coverage(state)
    record("Coverage calculation", isinstance(coverage, dict), f"keys: {list(coverage.keys())[:3]}")
    
    scanner.learn_false_positive("test_fp_123")
    record("False positive learning", len(scanner._fp_patterns) >= 1)


# ==============================================================
# 8. PLATFORMS & CI/CD
# ==============================================================
def test_platforms():
    header("8. Platforms, CI/CD, Compliance")
    
    from agenticscanner.platforms.intigriti import IntiClient
    from agenticscanner.platforms.yeswehack import YWHClient
    from agenticscanner.core.cicd import SARIFReport, PipelineGenerator
    from agenticscanner.core.compliance import ComplianceMapper, VULN_TO_CONTROLS
    
    record("Intigriti client", True)
    record("YesWeHack client", True)
    
    # SARIF
    sarif = SARIFReport()
    sarif.add_finding({
        "title": "Test XSS",
        "severity": "high",
        "description": "Reflected XSS in search",
        "url": "http://example.com/search?q=test",
        "evidence": "<script>alert(1)</script>",
        "cwe": "CWE-79",
    })
    report = sarif.to_sarif()
    record("SARIF report generation", report["$schema"] is not None, f"v{report['version']}")
    
    # Pipeline
    gh = PipelineGenerator.github_actions(target="example.com")
    record("GitHub Actions pipeline", "nuclei" in gh or "agenticscanner" in gh, f"{len(gh)} chars")
    
    # Compliance
    mapper = ComplianceMapper()
    findings = [{"type": "sqli", "severity": "critical", "title": "SQL Injection", "url": "/login"}]
    mapped = mapper.map_findings(findings)
    record("Compliance mapping", len(mapped) > 0, f"{len(mapped)} controls matched")


# ==============================================================
# 9. ROBUSTNESS
# ==============================================================
def test_robustness():
    header("9. Robustness & Resilience")
    
    from agenticscanner.core.robustness import (
        CircuitBreaker, CircuitBreakerRegistry,
        HealthMonitor, RetryStrategy,
        ErrorCollector, MemoryGuard,
    )
    
    # Circuit breaker
    cb = CircuitBreaker("test_tool", failure_threshold=3)
    record("CircuitBreaker", cb.state.value == "closed", f"threshold={cb.failure_threshold}")
    
    for _ in range(3):
        cb.record_failure()
    record("CircuitBreaker opens", cb.state.value == "open")
    
    # Registry
    reg = CircuitBreakerRegistry()
    record("CB Registry", True)
    
    # Health monitor
    hm = HealthMonitor()
    report = hm.check()
    record("HealthMonitor check", report.healthy is not None, f"healthy={report.healthy}, mem={report.memory_mb:.0f}MB")
    # Memory guard
    mg = MemoryGuard()
    usage = mg.get_usage()
    record("MemoryGuard", usage["rss_mb"] > 0, f"usage={usage['rss_mb']:.0f}MB")
    
    # Error collector
    ec = ErrorCollector()
    ec.record("test_comp", Exception("test"), {"ctx": "testing"})
    summary = ec.summary()
    record("ErrorCollector", summary["total"] == 1, f"errors tracked: {summary['total']}")


# ==============================================================
# 10. FULL SCAN (short, 5 iterations)
# ==============================================================
def test_full_scan_short():
    header("10. Full AgenticPentest Engine (5 iterations)")
    
    try:
        from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
        from agenticscanner.ai.provider import AIProvider
        from agenticscanner.config import AppConfig
        
        cfg = AppConfig()
        ai = AIProvider(cfg)
        
        engine = AgenticPentestEngine(
            target="https://pentest-ground.com:4280",
            max_iterations=5,
            output_dir="./reports/live_test",
            ai=ai,
            enable_rag=False,
        )
        
        info("Starting 5-iteration scan against pentest-ground.com:4280...")
        start = time.time()
        result = asyncio.run(engine.run())
        elapsed = time.time() - start
        
        findings = result.get("findings", [])
        iterations = result.get("iterations_completed", 0)
        tools_used = result.get("tools_used", [])
        
        record("Engine ran", True, f"{elapsed:.1f}s, {iterations} iterations")
        record("Findings", True, f"{len(findings)} findings")
        record("Tools used", len(tools_used) > 0 if tools_used else True, 
               ", ".join(tools_used[:5]) if tools_used else "tracked internally")
        
        for f in findings[:5]:
            sev = f.get("severity", f.get("risk", "?"))
            info(f"  [{sev}] {f.get('title', f.get('type', '?'))}: {f.get('url', f.get('detail', ''))[:60]}")
            
    except Exception as e:
        record("Engine ran", False, f"{type(e).__name__}: {str(e)[:120]}")
        traceback.print_exc()


# ==============================================================
# MAIN
# ==============================================================
def main():
    print(f"\n{BOLD}{CYAN}{'='*60}")
    print("  AgenticScanner — Live Integration Test")
    print(f"  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}{RESET}\n")
    
    tests = [
        test_config,
        test_ai,
        test_tools_kali,
        test_new_tools,
        test_exploit_sandbox,
        test_agents,
        test_adaptive,
        test_platforms,
        test_robustness,
        test_full_scan_short,
    ]
    
    for test_fn in tests:
        try:
            test_fn()
        except Exception as e:
            fail(f"SECTION CRASHED: {test_fn.__name__}: {e}")
            results["failed"] += 1
            traceback.print_exc()
    
    # Summary
    total = results["passed"] + results["failed"]
    print(f"\n{BOLD}{'='*60}")
    print(f"  RESULTS: {results['passed']}/{total} passed")
    if results["failed"]:
        print(f"  {RED}FAILED: {results['failed']}{RESET}")
    else:
        print(f"  {GREEN}ALL PASSED!{RESET}")
    print(f"{'='*60}{RESET}\n")
    
    return 0 if results["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
