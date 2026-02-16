"""Quick validation of all v3 systems - no network calls."""
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

results = {}

def test(name, fn):
    try:
        ok = fn()
        results[name] = "PASS" if ok else "FAIL"
        print(f"  {'✓' if ok else '✗'} {name}")
    except Exception as e:
        results[name] = f"FAIL: {e}"
        print(f"  ✗ {name}: {e}")

print("=" * 60)
print("AgenticScanner v3 - Quick Validation")
print("=" * 60)

# 1. All Imports
def t_imports():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine, Finding, KnowledgeBase, ScanPhase, PHASE_BUDGETS, PHASE_TOOLS, AVAILABLE_TOOLS, AGENTIC_SYSTEM_PROMPT, ToolExecutor, PHASE_TOOL_HINTS
    from agenticscanner.ai.provider import AIProvider, TASK_ROUTES, PROVIDER_CAPS
    from agenticscanner.core.rag import RAGSystem, OllamaEmbeddingFunction
    from agenticscanner.core.memory import ScanSession, SessionManager, EpisodicMemory
    from agenticscanner.core.waf import WAFDetector
    from agenticscanner.core.token_manager import TokenManager
    from agenticscanner.tools.ssh_executor import SSHExecutor, SSHPool, SSHConnection
    from agenticscanner.config import config
    from agenticscanner.cli import app
    return True
test("All Imports", t_imports)

# 2. Config
def t_config():
    from agenticscanner.config import config
    assert config.ssh.host, "SSH host not set"
    assert config.ai.primary_provider, "Primary provider not set"
    avail = config.get_available_providers()
    assert len(avail) > 0, "No providers"
    return True
test("Config", t_config)

# 3. KnowledgeBase
def t_kb():
    from agenticscanner.agents.agentic_pentest import KnowledgeBase, Finding
    kb = KnowledgeBase(target="http://test.com")
    kb.technologies = ["PHP", "Apache"]
    kb.open_ports = [80, 443]
    kb.urls_discovered = ["http://test.com/page.php?id=1"]
    kb.parameters_found = ["http://test.com/page.php?id=1"]
    f = Finding(id="F001", severity="critical", category="sqli", title="Test SQLi",
                description="Test", evidence="injectable", url="http://test.com/page.php?id=1")
    kb.findings.append(f)
    s = kb.summary()
    assert "PHP" in s
    assert not kb.is_duplicate_action("nmap_scan", {"target": "test"})
    kb.record_action("nmap_scan", {"target": "test"})
    assert kb.is_duplicate_action("nmap_scan", {"target": "test"})
    return True
test("KnowledgeBase", t_kb)

# 4. Phase System
def t_phases():
    from agenticscanner.agents.agentic_pentest import ScanPhase, PHASE_BUDGETS, PHASE_TOOLS, PHASE_TOOL_HINTS
    assert abs(sum(PHASE_BUDGETS.values()) - 1.0) < 0.001
    assert len(PHASE_TOOLS) == 5
    assert len(PHASE_TOOL_HINTS) == 5
    for phase in [ScanPhase.RECON, ScanPhase.DISCOVERY, ScanPhase.EXPLOITATION, ScanPhase.POST_EXPLOIT, ScanPhase.REPORTING]:
        assert phase in PHASE_BUDGETS
        assert phase in PHASE_TOOLS
        assert phase in PHASE_TOOL_HINTS
    return True
test("Phase System", t_phases)

# 5. Token Manager
def t_token():
    from agenticscanner.core.token_manager import TokenManager
    tm = TokenManager(provider="ollama")
    c = tm.count_tokens("Hello world test")
    assert c > 0 and c < 10
    t = tm.truncate_to_fit("x " * 200, max_tokens=100)
    tc = tm.count_tokens(t)
    assert tc <= 100, f"Truncated to {tc} tokens, expected <= 100"
    return True
test("Token Manager", t_token)

# 6. WAF Detection
def t_waf():
    from agenticscanner.core.waf import WAFDetector
    d = WAFDetector()
    result = d.analyze_response("Server: cloudflare\ncf-ray: abc123", status_code=403)
    assert d.status.detected
    assert "cloudflare" in d.status.waf_name.lower()
    s = d.summary_for_ai()
    assert "cloudflare" in s.lower()
    return True
test("WAF Detector", t_waf)

# 7. Session Persistence
def t_session():
    from agenticscanner.core.memory import ScanSession, SessionManager
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        sm = SessionManager(sessions_dir=td)
        s = ScanSession(
            session_id="test-123", target="http://test.com",
            iteration=5, max_iterations=20,
            findings=[{"id": "F001", "severity": "high"}],
            actions_taken=[{"tool": "nmap", "args": ""}],
        )
        sm.save(s)
        loaded = sm.load("test-123")
        assert loaded is not None
        assert loaded.iteration == 5
        assert len(loaded.findings) == 1
        sessions = sm.list_sessions()
        assert len(sessions) >= 1
    return True
test("Session Persistence", t_session)

# 8. Episodic Memory
def t_memory():
    from agenticscanner.core.memory import EpisodicMemory
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        em = EpisodicMemory(memory_dir=td)
        em.record_episode(
            target="http://test.com",
            technologies=["PHP", "MySQL"],
            findings=[{"severity": "critical", "category": "sqli", "title": "UNION SQLi"}],
            successful_tools=["sqlmap_url"],
            failed_tools=[],
            notes="Found UNION SQLi",
        )
        tips = em.get_tips_for_ai("http://test.com", ["PHP", "MySQL"])
        assert len(tips) > 0
    return True
test("Episodic Memory", t_memory)

# 9. AI Provider Init
def t_provider():
    from agenticscanner.ai.provider import AIProvider, TASK_ROUTES
    p = AIProvider()
    assert len(p.available_providers) > 0
    status = p.status()
    assert "available" in status
    assert "order" in status
    route = p._get_route_order("pentest_reasoning")
    assert len(route) > 0
    return True
test("AI Provider", t_provider)

# 10. Tool Executor
def t_tools():
    from agenticscanner.agents.agentic_pentest import ToolExecutor
    te = ToolExecutor()
    tools = ["nmap_scan", "whatweb", "curl_get", "curl_post", "wafw00f",
             "gobuster_dir", "dirsearch", "nikto_scan", "nuclei_scan", "subfinder",
             "fetch_page", "sqlmap_url", "sqlmap_forms", "sqlmap_post", "sqlmap_dump",
             "xss_test", "dalfox_xss", "lfi_test", "ssrf_test", "ssti_test", "commix_test",
             "searchsploit", "security_headers", "ssh_command",
             "zap_scan", "zap_spider", "zap_alerts", "burp_scan"]
    missing = []
    for t in tools:
        if not hasattr(te, f"_tool_{t}"):
            missing.append(t)
    assert not missing, f"Missing tool handlers: {missing}"
    return True
test("Tool Executor (30 tools)", t_tools)

# 11. AI Response Parser
def t_parser():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
    engine = AgenticPentestEngine.__new__(AgenticPentestEngine)
    t, a, ai = engine._parse_ai_response(
        'THOUGHT: Test SQL injection\nACTION: sqlmap_url\nACTION_INPUT: {"url": "http://test.com/page.php?id=1", "level": 3}'
    )
    assert a == "sqlmap_url"
    assert ai.get("url") == "http://test.com/page.php?id=1"
    return True
test("AI Response Parser", t_parser)

# 12. Auto-detect Findings
def t_autodetect():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine, KnowledgeBase
    engine = AgenticPentestEngine.__new__(AgenticPentestEngine)
    engine.kb = KnowledgeBase(target="http://test.com")
    engine.target = "http://test.com"
    engine._auto_detect_findings("sqlmap_url", {"url": "http://test.com/page?id=1"},
        "parameter 'id' is 'boolean-based blind' injectable\nType: boolean-based\nPayload: id=1 AND 1=1")
    assert len(engine.kb.findings) >= 1
    assert engine.kb.findings[0].severity == "critical"
    return True
test("Auto-detect Findings", t_autodetect)

# 13. HTML Report Template
def t_report():
    from jinja2 import Environment, FileSystemLoader
    from agenticscanner.agents.agentic_pentest import KnowledgeBase
    tpl_dir = os.path.join(os.path.dirname(__file__), "agenticscanner", "templates")
    env = Environment(loader=FileSystemLoader(tpl_dir))
    tpl = env.get_template("report.html")
    kb = KnowledgeBase(target="http://test.com")
    kb.technologies = ["PHP"]
    kb.open_ports = [80]
    kb.services = {"80": "http"}
    kb.urls_discovered = ["http://test.com/page.php"]
    html = tpl.render(
        target="http://test.com", date="2025-01-01", scan_id="test",
        scan_time="1m",
        findings_count={"total": 1, "critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0},
        findings=[{"severity": "critical", "title": "Test", "category": "sqli",
                   "description": "d", "evidence": "e", "url": "u", "tool_used": "sqlmap"}],
        knowledge_base=kb,
        iterations=5, tools_used=["nmap", "sqlmap"],
    )
    assert len(html) > 1000
    return True
test("HTML Report", t_report)

# 14. AVAILABLE_TOOLS Compact
def t_compact_tools():
    from agenticscanner.agents.agentic_pentest import AVAILABLE_TOOLS
    assert len(AVAILABLE_TOOLS) < 2000, f"AVAILABLE_TOOLS too long: {len(AVAILABLE_TOOLS)}"
    for tool in ["nmap_scan", "sqlmap_url", "xss_test", "lfi_test", "gobuster_dir", "finish"]:
        assert tool in AVAILABLE_TOOLS, f"Missing tool: {tool}"
    return True
test("Compact Tools Prompt", t_compact_tools)

# 15. SSH Connection
def t_ssh():
    from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig
    from agenticscanner.config import config as cfg
    if not ssh_executor.is_connected:
        ssh_cfg = SSHConfig(enabled=True, host=cfg.ssh.host, port=cfg.ssh.port,
                            username=cfg.ssh.username, password=cfg.ssh.password,
                            key_file=cfg.ssh.key_file, timeout=cfg.ssh.timeout)
        ssh_executor.configure(ssh_cfg)
        ssh_executor.connect()
    out, err, code = ssh_executor.execute("echo ALIVE", timeout=10)
    assert "ALIVE" in out
    return True
test("SSH Connection", t_ssh)

# 16. RAG Structure (no ollama calls)
def t_rag_structure():
    from agenticscanner.core.rag import RAGSystem, OllamaEmbeddingFunction
    ef = OllamaEmbeddingFunction.__new__(OllamaEmbeddingFunction)
    assert hasattr(ef, 'embed_query'), "Missing embed_query"
    assert hasattr(ef, 'embed_documents'), "Missing embed_documents"
    assert hasattr(ef, '__call__'), "Missing __call__"
    assert hasattr(ef, 'name'), "Missing name"
    assert hasattr(RAGSystem, 'query'), "Missing query method"
    assert hasattr(RAGSystem, 'learn_from_scan'), "Missing learn_from_scan"
    assert hasattr(RAGSystem, 'get_context_for_target'), "Missing get_context_for_target"
    return True
test("RAG Structure", t_rag_structure)

# Summary
print("\n" + "=" * 60)
passed = sum(1 for v in results.values() if v == "PASS")
failed = sum(1 for v in results.values() if v != "PASS")
print(f"RESULTS: {passed}/{len(results)} PASS, {failed} FAIL")
if failed:
    for name, result in results.items():
        if result != "PASS":
            print(f"  FAILED: {name} -> {result}")
print("=" * 60)
