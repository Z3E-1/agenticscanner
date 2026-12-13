import asyncio
from agenticscanner.ai.provider import AIProvider
from agenticscanner.agents._agp_common import _build_fc_tool_schemas

async def test():
    ai = AIProvider()
    schemas = _build_fc_tool_schemas()
    msf_search = next((s for s in schemas if s['function']['name'] == 'metasploit_search'), None)
    msf_execute = next((s for s in schemas if s['function']['name'] == 'metasploit_execute'), None)
    print('metasploit_search schema:', msf_search is not None)
    print('metasploit_execute schema:', msf_execute is not None)
    
    # Try calling the tool via AI
    messages = [
        {'role': 'system', 'content': 'You are a security tester. Use the metasploit_search tool to find EternalBlue modules.'},
        {'role': 'user', 'content': 'Search for ms17_010'}
    ]
    tools = [msf_search] if msf_search else []
    try:
        result = await ai.chat_with_tools(messages, tools)
        print('AI response:', result)
    except Exception as e:
        print('Error:', e)

asyncio.run(test())