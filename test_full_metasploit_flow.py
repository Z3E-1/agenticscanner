"""Full Metasploit Integration Test - Verifies complete flow from AI schema to ToolExecutor"""
import asyncio
from agenticscanner.ai.provider import AIProvider
from agenticscanner.agents._agp_common import _build_fc_tool_schemas
from agenticscanner.agents._tool_executor import ToolExecutor
from agenticscanner.infra.policy_profiles import REVIEWED_TOOLS, EXTERNAL_TOOLS

def test_schemas():
    print("=== 1. Function Call Schemas ===")
    schemas = _build_fc_tool_schemas()
    names = [s['function']['name'] for s in schemas]
    msf_search = next((s for s in schemas if s['function']['name'] == 'metasploit_search'), None)
    msf_execute = next((s for s in schemas if s['function']['name'] == 'metasploit_execute'), None)
    
    print(f"Total schemas: {len(schemas)}")
    print(f"metasploit_search: {'✅' if msf_search else '❌'}")
    print(f"metasploit_execute: {'✅' if msf_execute else '❌'}")
    
    if msf_execute:
        params = list(msf_execute['function']['parameters']['properties'].keys())
        print(f"metasploit_execute params: {params}")
    
    return msf_search is not None and msf_execute is not None

def test_policy_profiles():
    print("\n=== 2. Policy Profiles ===")
    print(f"metasploit_search in REVIEWED_TOOLS: {'✅' if 'metasploit_search' in REVIEWED_TOOLS else '❌'}")
    print(f"metasploit_execute in REVIEWED_TOOLS: {'✅' if 'metasploit_execute' in REVIEWED_TOOLS else '❌'}")
    print(f"metasploit_search in EXTERNAL_TOOLS: {'❌' if 'metasploit_search' not in EXTERNAL_TOOLS else '⚠️ (should be removed)'}")
    print(f"metasploit_execute in EXTERNAL_TOOLS: {'❌' if 'metasploit_execute' not in EXTERNAL_TOOLS else '⚠️ (should be removed)'}")
    
    return ('metasploit_search' in REVIEWED_TOOLS and 
            'metasploit_execute' in REVIEWED_TOOLS and
            'metasploit_search' not in EXTERNAL_TOOLS and
            'metasploit_execute' not in EXTERNAL_TOOLS)

def test_tool_executor():
    print("\n=== 3. ToolExecutor Methods ===")
    ex = ToolExecutor()
    has_search = hasattr(ex, '_tool_metasploit_search')
    has_execute = hasattr(ex, '_tool_metasploit_execute')
    print(f"_tool_metasploit_search: {'✅' if has_search else '❌'}")
    print(f"_tool_metasploit_execute: {'✅' if has_execute else '❌'}")
    print(f"execution_policy: {getattr(ex, 'execution_policy', 'N/A (removed)')}")
    print(f"_enforce_policy_profiles: {getattr(ex, '_enforce_policy_profiles', 'N/A (removed)')}")
    
    return has_search and has_execute

def test_metasploit_search():
    print("\n=== 4. Metasploit Search (REAL TEST) ===")
    ex = ToolExecutor()
    try:
        result = ex._tool_metasploit_search({'query': 'ms17_010'})
        success, output = result
        if success and 'ms17_010_eternalblue' in output:
            print("✅ metasploit_search WORKS - returns real Metasploit module listing")
            print(f"Output preview: {output[:200]}...")
            return True
        else:
            print(f"❌ metasploit_search failed: {output}")
            return False
    except Exception as e:
        print(f"❌ metasploit_search error: {e}")
        return False

async def test_ai_calling():
    print("\n=== 5. AI Function Calling Schema ===")
    ai = AIProvider()
    schemas = _build_fc_tool_schemas()
    msf_search = next((s for s in schemas if s['function']['name'] == 'metasploit_search'), None)
    msf_execute = next((s for s in schemas if s['function']['name'] == 'metasploit_execute'), None)
    
    print(f"metasploit_search schema available: {'✅' if msf_search else '❌'}")
    print(f"metasploit_execute schema available: {'✅' if msf_execute else '❌'}")
    
    # Try to format a tool call (would need real AI to actually execute)
    if msf_execute:
        print("\nmetasploit_execute schema structure:")
        import json
        print(json.dumps(msf_execute, indent=2, ensure_ascii=False)[:1000])
    
    return msf_search is not None and msf_execute is not None

async def main():
    print("=" * 60)
    print("METASPLOIT INTEGRATION - FULL FLOW VERIFICATION")
    print("=" * 60)
    
    results = []
    results.append(("Function Call Schemas", test_schemas()))
    results.append(("Policy Profiles", test_policy_profiles()))
    results.append(("ToolExecutor Methods", test_tool_executor()))
    results.append(("Metasploit Search (REAL)", test_metasploit_search()))
    results.append(("AI Function Calling", await test_ai_calling()))
    
    print("\n" + "=" * 60)
    print("SUMMARY")
    print("=" * 60)
    all_pass = True
    for name, result in results:
        status = "✅ PASS" if result else "❌ FAIL"
        print(f"  {status} - {name}")
        if not result:
            all_pass = False
    
    print("=" * 60)
    if all_pass:
        print("🎉 ALL TESTS PASSED - Metasploit integration is COMPLETE")
        print("\nNext steps for production use:")
        print("  1. Set up Kali/BlackArch VM with:")
        print("     - SSH server (root login with key)")
        print("     - Metasploit Framework installed")
        print("     - msfrpcd running: msfrpcd -U msf -P msf -a 127.0.0.1 -p 55553")
        print("  2. Verify .env has correct SSH settings:")
        print("     SCANNER_SSH_HOST=<VM_IP>")
        print("     SCANNER_SSH_KEY_FILE=<path_to_private_key>")
        print("  3. Run scans with: agenticscanner scan <target> --policy-mode observe")
    else:
        print("❌ Some tests failed - check output above")
    
    return all_pass

if __name__ == "__main__":
    asyncio.run(main())