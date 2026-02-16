"""Quick re-test of fixed subsystems."""
import os, sys, shutil, json
os.chdir("C:/Users/deniz/OneDrive/Masaüstü/agenticscanner")

# Test 1: Token Manager truncation
print("=== Token Manager Truncation ===")
from agenticscanner.core.token_manager import TokenManager
tm = TokenManager(provider="ollama")
long_text = "A " * 50000
truncated = tm.truncate_to_fit(long_text, max_tokens=100)
tokens = tm.count_tokens(truncated)
status = "PASS" if tokens <= 100 else "FAIL"
print(f"  Truncated to {tokens} tokens (limit=100) -> {status}")

# Test 2: RAG query
print("\n=== RAG System ===")
from agenticscanner.core.rag import RAGSystem

# Fresh RAG DB
if os.path.exists("rag_db_test"):
    shutil.rmtree("rag_db_test")

rag = RAGSystem(persist_dir="rag_db_test")
rag.initialize()
rag.seed_knowledge_base()
stats = rag.stats
print(f"  Stats: cve={stats.get('cve_count',0)}, exploits={stats.get('exploits_count',0)}, tools={stats.get('tools_count',0)}")

cve_results = rag.query("Apache Log4j vulnerability", collection="cve", n_results=3)
print(f"  CVE query: {len(cve_results)} results")
for r in cve_results[:2]:
    dist = r["distance"]
    text = r["text"][:80]
    print(f"    - {text}... (d={dist:.2f})")

exploit_results = rag.query("SQL injection bypass", collection="exploits", n_results=3)
print(f"  Exploit query: {len(exploit_results)} results")
for r in exploit_results[:2]:
    text = r["text"][:80]
    print(f"    - {text}...")

context = rag.get_context_for_target("http://testphp.vulnweb.com", ["PHP 5.6", "Apache 2.4"])
print(f"  Target context: {len(context)} chars")

# Cleanup
shutil.rmtree("rag_db_test", ignore_errors=True)

rag_status = "PASS" if len(cve_results) > 0 else "FAIL"
print(f"\n  RAG System -> {rag_status}")
