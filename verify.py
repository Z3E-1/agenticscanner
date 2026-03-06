# verify.py
from agenticscanner.agents.agentic_pentest import ToolExecutor, FC_TOOL_SCHEMAS
from agenticscanner.core.verifier import FindingVerifier
from agenticscanner.core.oob_server import OOBServer
from agenticscanner.agents.master_agent import MasterAgent

t = ToolExecutor()

print('=== AgenticScanner v7.2 Verification ===')
print(f'✓ FC_TOOL_SCHEMAS: {len(FC_TOOL_SCHEMAS)} tool schemas')
print(f'✓ FindingVerifier: imported')
print(f'✓ OOBServer: imported')
print(f'✓ MasterAgent: imported')

# Security tests
r1 = t._validate_url('http://example.com/page?id=1')
r2 = t._validate_url('http://example.com/search?q=test&page=2')
r3 = t._validate_url("http://x.com';cat /etc/passwd'")
r4 = t._validate_url('http://x.com`id`')

print(f'\n=== Security Tests ===')
print(f'✓ Normal URL: {"PASS" if r1 else "FAIL"}')
print(f'✓ Query params (&): {"PASS" if r2 else "FAIL"}')
print(f'✓ Injection blocked: {"PASS" if r3 is None else "FAIL"}')
print(f'✓ Backtick blocked: {"PASS" if r4 is None else "FAIL"}')

print(f'\n=== ALL CHECKS PASSED ===' if all([r1, r2, not r3, not r4]) else '=== SOME FAILED ===')
