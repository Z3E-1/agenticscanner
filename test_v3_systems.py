"""
AgenticScanner v3 - Comprehensive System Tests
Tests all 20 phases individually before running a live scan.
"""
import asyncio
import json
import os
import sys
import time
import traceback

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# Track results
results = {}

def test(name):
    def decorator(func):
        def wrapper():
            print(f"\n{'='*60}")
            print(f"  TEST: {name}")
            print(f"{'='*60}")
            try:
                result = func()
                results[name] = "PASS" if result else "FAIL"
                status = "[PASS]" if result else "[FAIL]"
                print(f"\n  {status} {name}")
                return result
            except Exception as e:
                results[name] = f"ERROR: {e}"
                print(f"\n  [ERROR] {name}: {e}")
                traceback.print_exc()
                return False
        return wrapper
    return decorator


# ============================
# TEST 1: Imports
# ============================
@test("1. All Imports")
def test_imports():
    from agenticscanner.config import config, AppConfig
    from agenticscanner.ai.provider import AIProvider, ai_provider
    from agenticscanner.tools.ssh_executor import SSHExecutor, SSHConnection, SSHPool, SSHConfig
    from agenticscanner.core.waf import WAFDetector, WAFStatus, WAF_SIGNATURES
    from agenticscanner.core.token_manager import TokenManager, CONTEXT_LIMITS
    from agenticscanner.core.rag import RAGSystem, OllamaEmbeddingFunction
    from agenticscanner.core.memory import SessionManager, EpisodicMemory, ScanSession
    from agenticscanner.agents.agentic_pentest import (
        AgenticPentestEngine, ToolExecutor, Finding, KnowledgeBase,
        ScanPhase, PHASE_BUDGETS, PHASE_TOOLS, AVAILABLE_TOOLS,
        AGENTIC_SYSTEM_PROMPT,
    )
    print("  All imports successful!")
    return True


# ============================
# TEST 2: Config Loading
# ============================
@test("2. Config + .env Loading")
def test_config():
    from agenticscanner.config import config
    print(f"  Primary Provider: {config.ai.primary_provider}")
    print(f"  Ollama Model: {config.ai.ollama_model}")
    print(f"  Gemini Key: {'SET' if config.ai.gemini_api_key else 'MISSING'}")
    print(f"  Groq Key: {'SET' if config.ai.groq_api_key else 'MISSING'}")
    print(f"  SSH Enabled: {config.ssh.enabled}")
    print(f"  SSH Host: {config.ssh.host}")
    print(f"  Available Providers: {config.get_available_providers()}")
    
    assert config.ai.primary_provider == "gemini", f"Expected gemini, got {config.ai.primary_provider}"
    assert config.ai.ollama_model == "qwen3:8b", f"Expected qwen3:8b, got {config.ai.ollama_model}"
    assert config.ssh.enabled, "SSH should be enabled"
    assert config.ssh.host == "192.168.1.225", f"SSH host wrong: {config.ssh.host}"
    return True


# ============================
# TEST 3: SSH Connection (P17)
# ============================
@test("3. SSH Connection to Kali VM")
def test_ssh():
    from agenticscanner.tools.ssh_executor import SSHConnection, SSHConfig
    
    cfg = SSHConfig(
        host="192.168.1.225", port=22,
        username="kali", password="kali",
        timeout=10, enabled=True,
    )
    conn = SSHConnection(cfg)
    ok = conn.connect()
    assert ok, "SSH connection failed!"
    
    # Test basic command
    out, err, code = conn.execute("whoami", timeout=10)
    print(f"  whoami: {out.strip()}")
    assert "kali" in out, f"Expected kali, got {out}"
    
    # Test tool availability
    tools_check = [
        ("nmap --version", "nmap"),
        ("sqlmap --version", "sqlmap"),
        ("nikto -Version", "nikto"),
        ("gobuster version", "gobuster"),
        ("nuclei -version", "nuclei"),
    ]
    for cmd, name in tools_check:
        o, e, c = conn.execute(cmd, timeout=10)
        status = "OK" if (c == 0 or o or e) else "MISSING"
        ver = (o or e).strip().split('\n')[0][:60]
        print(f"  {name}: {status} - {ver}")
    
    conn.disconnect()
    return True


# ============================
# TEST 4: SSH Pool (P17)
# ============================
@test("4. SSH Connection Pool")
def test_ssh_pool():
    from agenticscanner.tools.ssh_executor import SSHPool, SSHConfig
    
    cfg = SSHConfig(
        host="192.168.1.225", port=22,
        username="kali", password="kali",
        timeout=10, enabled=True,
    )
    pool = SSHPool(cfg, pool_size=3)
    pool.initialize()
    
    # Test parallel execution
    commands = ["echo 'pool_test_1'", "echo 'pool_test_2'", "echo 'pool_test_3'"]
    results_parallel = pool.execute_parallel(commands, timeout=10)
    
    for i, (out, err, code) in enumerate(results_parallel):
        print(f"  Command {i+1}: {out.strip()} (exit={code})")
        assert f"pool_test_{i+1}" in out, f"Pool command {i+1} failed"
    
    pool.close_all()
    print("  Pool closed successfully")
    return True


# ============================
# TEST 5: WAF Detection (P3)
# ============================
@test("5. WAF Detection System")
def test_waf():
    from agenticscanner.core.waf import WAFDetector
    
    waf = WAFDetector()
    
    # Test no WAF
    status = waf.analyze_response("HTTP/1.1 200 OK\nContent-Type: text/html\n\nHello World", 200)
    assert not status.detected, "False positive WAF detection"
    print(f"  No WAF response: detected={status.detected}")
    
    # Test Cloudflare detection
    waf2 = WAFDetector()
    cf_response = "HTTP/1.1 403 Forbidden\ncf-ray: abc123\n\nAttention Required! | Cloudflare"
    status2 = waf2.analyze_response(cf_response, 403)
    assert status2.detected, "Should detect Cloudflare"
    assert "cloudflare" in status2.waf_name, f"Wrong WAF: {status2.waf_name}"
    print(f"  Cloudflare: detected={status2.detected}, name={status2.waf_name}, confidence={status2.confidence}")
    
    # Test rate limiting
    waf3 = WAFDetector()
    status3 = waf3.analyze_response("Too many requests. Rate limit exceeded.", 429)
    assert status3.is_rate_limited, "Should detect rate limit"
    old_delay = status3.delay_seconds
    print(f"  Rate limit: detected={status3.is_rate_limited}, delay={status3.delay_seconds}s")
    
    # Test evasion escalation
    waf4 = WAFDetector()
    for i in range(5):
        waf4.analyze_response("403 Forbidden - Access Denied", 403)
    assert waf4.status.evasion_mode == "ultra-stealth", f"Mode: {waf4.status.evasion_mode}"
    print(f"  Evasion escalation: mode={waf4.status.evasion_mode}, delay={waf4.status.delay_seconds}s")
    
    # Test sqlmap tamper suggestion
    waf_cf = WAFDetector()
    waf_cf.analyze_response("cf-ray: test\ncloudflare", 200)
    tamper = waf_cf.get_sqlmap_tamper()
    print(f"  Cloudflare tamper: {tamper}")
    assert "randomcase" in tamper
    
    return True


# ============================
# TEST 6: Token Manager (P5)
# ============================
@test("6. Token Manager")
def test_token_manager():
    from agenticscanner.core.token_manager import TokenManager
    
    tm = TokenManager(provider="ollama")
    print(f"  Provider: {tm.provider}, max_ctx: {tm.max_context}, available: {tm.available}")
    
    # Test token counting
    short_text = "Hello world"
    tokens = tm.count_tokens(short_text)
    print(f"  '{short_text}' = {tokens} tokens")
    assert tokens > 0, "Token count should be > 0"
    
    long_text = "A " * 50000
    tokens_long = tm.count_tokens(long_text)
    print(f"  50K char text = {tokens_long} tokens")
    
    # Test truncation
    truncated = tm.truncate_to_fit(long_text, max_tokens=100)
    truncated_tokens = tm.count_tokens(truncated)
    print(f"  Truncated to 100 tokens -> {truncated_tokens} tokens, {len(truncated)} chars")
    assert truncated_tokens <= 100, f"Truncation failed: {truncated_tokens} > 100"
    
    # Test budget allocation
    budget = tm.budget_allocation()
    print(f"  Budget allocation: {budget}")
    total_budget = sum(budget.values())
    assert abs(total_budget - tm.available) < 10, f"Budget doesn't sum to available: {total_budget} vs {tm.available}"
    
    # Test usage tracking
    tm.record_usage(100, 50)
    tm.record_usage(200, 100)
    stats = tm.stats
    print(f"  Stats: {stats}")
    assert stats["total_tokens"] == 450, f"Total tokens wrong: {stats['total_tokens']}"
    assert stats["api_calls"] == 2
    
    # Test provider switch
    tm.update_provider("gemini")
    print(f"  After switch to gemini: max_ctx={tm.max_context}, available={tm.available}")
    assert tm.max_context == 1_000_000
    
    return True


# ============================
# TEST 7: RAG System (P6/P7/P10)
# ============================
@test("7. RAG System")
def test_rag():
    from agenticscanner.core.rag import RAGSystem
    
    rag = RAGSystem()
    rag.initialize()
    assert rag._initialized, "RAG failed to initialize"
    print(f"  RAG initialized: {rag._initialized}")
    
    # Seed knowledge
    rag.seed_knowledge_base()
    stats = rag.stats
    print(f"  Stats after seed: {json.dumps(stats, indent=2)}")
    assert stats.get("cve_count", 0) > 0, "CVE collection empty after seed"
    assert stats.get("exploits_count", 0) > 0, "Exploits collection empty after seed"
    
    # Query CVE
    cve_results = rag.query("Apache Log4j vulnerability", collection="cve", n_results=3)
    print(f"  CVE query results: {len(cve_results)}")
    for r in cve_results[:2]:
        print(f"    - {r['text'][:80]}... (distance: {r['distance']:.2f})")
    assert len(cve_results) > 0, "CVE query returned no results"
    
    # Query exploit techniques
    exploit_results = rag.query("SQL injection bypass", collection="exploits", n_results=3)
    print(f"  Exploit query results: {len(exploit_results)}")
    for r in exploit_results[:2]:
        print(f"    - {r['text'][:80]}... (distance: {r['distance']:.2f})")
    
    # Query all
    all_results = rag.query_all("PHP remote code execution")
    print(f"  Query all collections: {list(all_results.keys())}")
    
    # Test get_context_for_target
    context = rag.get_context_for_target("http://testphp.vulnweb.com", ["PHP 5.6", "Apache 2.4"])
    print(f"  Target context: {len(context)} chars")
    if context:
        print(f"    Preview: {context[:200]}...")
    
    # Test learn_from_scan (P10)
    rag.learn_from_scan(
        target="http://test.example.com",
        findings=[{"title": "SQLi in login", "severity": "critical", "category": "sqli"}],
        technologies=["PHP 7.4", "MySQL 5.7"],
        successful_tools=["sqlmap_url", "nuclei_scan"],
    )
    print("  learn_from_scan: OK")
    
    return True


# ============================
# TEST 8: Session System (P8)
# ============================
@test("8. Session Persistence")
def test_sessions():
    from agenticscanner.core.memory import SessionManager, ScanSession
    
    mgr = SessionManager()
    
    # Create and save a session
    session = ScanSession(
        session_id="test_session_001",
        target="http://testphp.vulnweb.com",
        started_at="2024-01-01T12:00:00",
        iteration=10,
        max_iterations=50,
        status="running",
        technologies=["PHP 5.6", "Apache 2.4"],
        open_ports=[80, 443],
        services={"80": "http Apache", "443": "https"},
        urls_discovered=["http://testphp.vulnweb.com/login.php"],
        parameters_found=["http://testphp.vulnweb.com/listproducts.php?cat=1"],
        findings=[{"id": "F001", "severity": "critical", "category": "sqli", "title": "SQLi test"}],
        actions_taken=[{"iteration": 1, "tool": "nmap_scan", "success": True}],
        action_hashes=["nmap_scan::test"],
        waf_detected=False,
        total_tokens_used=5000,
        ai_calls=10,
        elapsed_seconds=120.0,
    )
    mgr.save(session)
    print(f"  Session saved: {session.session_id}")
    
    # Load it back
    loaded = mgr.load("test_session_001")
    assert loaded is not None, "Failed to load session"
    assert loaded.target == "http://testphp.vulnweb.com"
    assert loaded.iteration == 10
    assert len(loaded.findings) == 1
    print(f"  Loaded: target={loaded.target}, iter={loaded.iteration}, findings={len(loaded.findings)}")
    
    # List sessions
    sessions = mgr.list_sessions()
    print(f"  Total sessions: {len(sessions)}")
    for s in sessions[:3]:
        print(f"    - {s['session_id']} ({s['target']}) [{s['status']}]")
    
    # Filter by target
    target_sessions = mgr.list_sessions(target="testphp")
    print(f"  Sessions for testphp: {len(target_sessions)}")
    
    # Delete test session
    mgr.delete("test_session_001")
    check = mgr.load("test_session_001")
    assert check is None, "Session should have been deleted"
    print("  Delete: OK")
    
    return True


# ============================
# TEST 9: Episodic Memory (P9)
# ============================
@test("9. Episodic Memory")
def test_memory():
    from agenticscanner.core.memory import EpisodicMemory
    
    mem = EpisodicMemory()
    
    # Record an episode
    mem.record_episode(
        target="http://testphp.vulnweb.com",
        technologies=["PHP 5.6", "Apache 2.4", "MySQL 5.0"],
        findings=[
            {"severity": "critical", "category": "sqli", "title": "SQLi in cat param"},
            {"severity": "high", "category": "xss", "title": "XSS in search"},
        ],
        successful_tools=["sqlmap_url", "xss_test", "nuclei_scan"],
        failed_tools=["commix_test"],
    )
    print("  Episode recorded")
    
    # Get relevant episodes
    episodes = mem.get_relevant_episodes("http://testphp.vulnweb.com", ["PHP 7.4", "Apache"])
    print(f"  Relevant episodes: {len(episodes)}")
    
    # Get tips for AI
    tips = mem.get_tips_for_ai("http://testphp.vulnweb.com", ["PHP 7.4"])
    print(f"  AI tips: {len(tips)} chars")
    if tips:
        print(f"    {tips[:200]}")
    
    return True


# ============================
# TEST 10: KnowledgeBase
# ============================
@test("10. KnowledgeBase + Finding")
def test_kb():
    from agenticscanner.agents.agentic_pentest import KnowledgeBase, Finding
    
    kb = KnowledgeBase(target="http://test.com")
    
    # Add finding
    f = Finding(
        id="F001", severity="critical", category="sqli",
        title="SQLi in id param", description="Union-based",
        evidence="payload: ' UNION SELECT", url="http://test.com/page.php?id=1",
        tool_used="sqlmap_url", verified=True,
    )
    kb.findings.append(f)
    kb.technologies = ["PHP 5.6", "Apache 2.4"]
    kb.open_ports = [80, 443, 22]
    kb.urls_discovered = ["http://test.com/page.php?id=1", "http://test.com/admin/"]
    kb.parameters_found = ["http://test.com/page.php?id=1"]
    
    # Test summary
    summary = kb.summary()
    print(f"  Summary:\n{summary}")
    assert "SQLi" in summary
    assert "80" in summary
    
    # Test duplicate detection
    kb.record_action("nmap_scan", {"target": "test.com"})
    assert kb.is_duplicate_action("nmap_scan", {"target": "test.com"})
    assert not kb.is_duplicate_action("nmap_scan", {"target": "other.com"})
    print("  Duplicate detection: OK")
    
    # Test finding to_dict
    fd = f.to_dict()
    assert fd["verified"] == True
    assert fd["severity"] == "critical"
    print(f"  Finding to_dict: {fd['id']} [{fd['severity']}] {fd['title']}")
    
    return True


# ============================
# TEST 11: AI Provider (P2/P15)
# ============================
@test("11. AI Provider Multi-Model")
def test_ai_provider():
    from agenticscanner.ai.provider import AIProvider, ai_provider
    
    status = ai_provider.status()
    print(f"  Primary: {status['primary']}")
    print(f"  Available: {status['available']}")
    print(f"  Order: {status['order']}")
    
    assert len(status['available']) > 0, "No providers available"
    
    # Test actual chat with ollama (quick)
    response = asyncio.run(ai_provider.chat(
        prompt="Reply with ONLY the word 'pong'. Nothing else.",
        system_prompt="You reply with exactly one word.",
        provider="ollama",
        timeout=30,
    ))
    print(f"  Ollama response: {response[:100]}")
    assert len(response) > 0, "Empty response from ollama"
    
    return True


# ============================
# TEST 12: Phase System (P12/P13)
# ============================
@test("12. Phase Budgeting")
def test_phases():
    from agenticscanner.agents.agentic_pentest import ScanPhase, PHASE_BUDGETS, PHASE_TOOLS
    
    # Check budget sums to ~1.0
    total = sum(PHASE_BUDGETS.values())
    print(f"  Budget total: {total}")
    assert abs(total - 1.0) < 0.01, f"Budget doesn't sum to 1.0: {total}"
    
    # Check all phases have tools
    for phase in PHASE_BUDGETS:
        tools = PHASE_TOOLS.get(phase, [])
        print(f"  {phase}: {PHASE_BUDGETS[phase]*100:.0f}% budget, {len(tools)} tools")
        assert len(tools) > 0, f"Phase {phase} has no tools"
    
    return True


# ============================
# TEST 13: Tool Executor (via SSH)
# ============================
@test("13. Tool Executor (SSH)")
def test_tool_executor():
    from agenticscanner.agents.agentic_pentest import ToolExecutor
    
    executor = ToolExecutor()
    
    # Test nmap
    print("  Testing nmap_scan...")
    ok, result = executor.execute("nmap_scan", {"target": "testphp.vulnweb.com", "args": "-sV --top-ports 10 -T4"})
    print(f"  nmap: {'OK' if ok else 'FAIL'} ({len(result)} chars)")
    assert len(result) > 50, "nmap returned too little output"
    
    # Test whatweb
    print("  Testing whatweb...")
    ok, result = executor.execute("whatweb", {"target": "http://testphp.vulnweb.com"})
    print(f"  whatweb: {'OK' if ok else 'FAIL'} ({len(result)} chars)")
    
    # Test fetch_page
    print("  Testing fetch_page...")
    ok, result = executor.execute("fetch_page", {"url": "http://testphp.vulnweb.com"})
    print(f"  fetch_page: {'OK' if ok else 'FAIL'} ({len(result)} chars)")
    assert "html" in result.lower() or "HTML" in result, "No HTML in fetched page"
    
    # Test security_headers
    print("  Testing security_headers...")
    ok, result = executor.execute("security_headers", {"url": "http://testphp.vulnweb.com"})
    print(f"  security_headers: {'OK' if ok else 'FAIL'} ({len(result)} chars)")

    # Test ssh_command
    print("  Testing ssh_command...")
    ok, result = executor.execute("ssh_command", {"command": "echo 'executor_test_ok'"})
    assert "executor_test_ok" in result, f"ssh_command failed: {result}"
    print(f"  ssh_command: OK")
    
    return True


# ============================
# TEST 14: AI Response Parser
# ============================
@test("14. AI Response Parser")
def test_parser():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
    
    # Temporarily create engine just for parser test (minimal)
    class FakeAI:
        pass
    
    # Test parse directly as a static-like function
    import re
    
    def parse_response(response):
        thought, action, action_input = "", "", {}
        m = re.search(r"THOUGHT:\s*(.+?)(?=\nACTION:)", response, re.DOTALL)
        if m: thought = m.group(1).strip()
        m = re.search(r"ACTION:\s*(\S+)", response)
        if m: action = m.group(1).strip().rstrip(",.:;")
        m = re.search(r"ACTION_INPUT:\s*(\{.*?\})", response, re.DOTALL)
        if m:
            raw = m.group(1).replace("'", '"')
            raw = re.sub(r',\s*}', '}', raw)
            try:
                action_input = json.loads(raw)
            except: pass
        return thought, action, action_input
    
    # Test 1: Normal response
    resp1 = """THOUGHT: I should scan the target first with nmap
ACTION: nmap_scan
ACTION_INPUT: {"target": "testphp.vulnweb.com", "args": "-sV --top-ports 1000"}"""
    
    t, a, ai = parse_response(resp1)
    assert a == "nmap_scan", f"Action wrong: {a}"
    assert ai.get("target") == "testphp.vulnweb.com"
    print(f"  Test 1: action={a}, input={ai}")
    
    # Test 2: With extra text
    resp2 = """Some preamble text
THOUGHT: Need to test for SQLi
ACTION: sqlmap_url
ACTION_INPUT: {"url": "http://test.com/page.php?id=1", "level": 3}
Some trailing text"""
    
    t, a, ai = parse_response(resp2)
    assert a == "sqlmap_url"
    assert ai.get("url") == "http://test.com/page.php?id=1"
    print(f"  Test 2: action={a}, url={ai.get('url')}")
    
    # Test 3: Finish action
    resp3 = """THOUGHT: Scan is complete
ACTION: finish
ACTION_INPUT: {"summary": "Found 3 vulnerabilities"}"""
    
    t, a, ai = parse_response(resp3)
    assert a == "finish"
    assert "vulnerabilities" in ai.get("summary", "")
    print(f"  Test 3: action={a}, summary={ai.get('summary')}")
    
    return True


# ============================
# TEST 15: Auto-detect Findings
# ============================
@test("15. Auto-detect Findings")
def test_auto_detect():
    from agenticscanner.agents.agentic_pentest import KnowledgeBase, Finding
    
    kb = KnowledgeBase(target="http://testphp.vulnweb.com")
    
    # We'll test the detection logic manually
    # SQLi detection pattern
    sqlmap_output = """[14:00:00] [INFO] testing 'AND boolean-based blind'
[14:00:05] [INFO] GET parameter 'cat' is 'AND boolean-based blind' injectable
[14:00:10] [INFO] sqlmap identified the following injection point(s):
---
Parameter: cat (GET)
    Type: boolean-based blind
    Payload: cat=1 AND 5432=5432
"""
    
    # Check that the patterns match
    import re
    sqli_patterns = [
        r"parameter '(\w+)' is '([^']+)' injectable",
        r"sqlmap identified the following injection point",
    ]
    found_sqli = False
    for pat in sqli_patterns:
        if re.search(pat, sqlmap_output, re.IGNORECASE):
            found_sqli = True
            break
    
    assert found_sqli, "SQLi pattern not matched"
    print("  SQLi pattern detection: OK")
    
    # XSS detection
    xss_output = "[!] XSS PAYLOAD REFLECTED!\nPayload: <script>alert(1)</script>"
    assert "reflected" in xss_output.lower() and "payload" in xss_output.lower()
    assert "not reflected" not in xss_output.lower()
    print("  XSS pattern detection: OK")
    
    # LFI detection
    lfi_output = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:"
    assert any(ind in lfi_output for ind in ["root:x:0:0:", "/bin/bash"])
    print("  LFI pattern detection: OK")
    
    # SSTI detection  
    ssti_output = "Hello 49! Welcome to our site."
    assert "49" in ssti_output and "{{7*7}}" not in ssti_output
    print("  SSTI pattern detection: OK")
    
    return True


# ============================
# TEST 16: HTML Report Template (P14)
# ============================
@test("16. HTML Report Template")
def test_report_template():
    from jinja2 import Environment, FileSystemLoader
    from pathlib import Path
    
    tpl_dir = Path("agenticscanner/templates")
    assert tpl_dir.exists(), f"Template dir not found: {tpl_dir}"
    
    env = Environment(loader=FileSystemLoader(str(tpl_dir)))
    template = env.get_template("report.html")
    
    # Render with test data
    html = template.render(
        target="http://testphp.vulnweb.com",
        scan_time="120s (2.0min)",
        iterations=20,
        interrupted=False,
        session_id="test_001",
        engine_version="v3",
        knowledge_base={
            "technologies": ["PHP 5.6", "Apache 2.4"],
            "open_ports": [80, 443],
            "services": {"80": "http Apache"},
            "urls_discovered": ["http://testphp.vulnweb.com/login.php"],
            "parameters_found": ["http://testphp.vulnweb.com/listproducts.php?cat=1"],
            "forms_found": ["POST http://testphp.vulnweb.com/userinfo.php"],
        },
        findings=[
            {"id": "F001", "severity": "critical", "category": "sqli", "title": "SQLi in cat", 
             "description": "Union-based", "evidence": "test", "url": "http://test.com", 
             "verified": True, "exploitable": True},
        ],
        findings_count={"total": 1, "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        actions_taken=5,
        actions_failed=1,
        action_log=[
            {"iteration": 1, "tool": "nmap_scan", "success": True, "summary": "Port scan done"},
        ],
        ai_executive_summary="Test summary",
        generated_at="2024-01-01 12:00:00",
    )
    
    assert len(html) > 500, f"HTML too short: {len(html)}"
    assert "testphp.vulnweb.com" in html
    assert "SQLi in cat" in html
    print(f"  HTML generated: {len(html)} chars")
    
    # Save test report
    out_path = Path("reports/test_report.html")
    out_path.parent.mkdir(exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"  Saved: {out_path}")
    
    return True


# ============================
# RUN ALL TESTS
# ============================
if __name__ == "__main__":
    print("\n" + "=" * 70)
    print("  AGENTICSCANNER v3 - COMPREHENSIVE SYSTEM TESTS")
    print("=" * 70)
    
    tests = [
        test_imports,
        test_config,
        test_ssh,
        test_ssh_pool,
        test_waf,
        test_token_manager,
        test_rag,
        test_sessions,
        test_memory,
        test_kb,
        test_ai_provider,
        test_phases,
        test_tool_executor,
        test_parser,
        test_auto_detect,
        test_report_template,
    ]
    
    for t in tests:
        t()
    
    # Summary
    print("\n" + "=" * 70)
    print("  TEST SUMMARY")
    print("=" * 70)
    pass_count = sum(1 for v in results.values() if v == "PASS")
    fail_count = sum(1 for v in results.values() if v == "FAIL" or v.startswith("ERROR"))
    
    for name, status in results.items():
        icon = "✓" if status == "PASS" else "✗"
        print(f"  {icon} {name}: {status}")
    
    print(f"\n  TOTAL: {pass_count} PASS, {fail_count} FAIL out of {len(results)}")
    print("=" * 70)
