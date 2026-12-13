from agenticscanner.agents._agp_common import _build_fc_tool_schemas

schemas = _build_fc_tool_schemas()
names = [s['function']['name'] for s in schemas]
for name in ['crackmapexec', 'kerberoast', 'dcsync', 'bloodhound', 'pivot', 'ntlm_relay', 'certipy']:
    s = next((s for s in schemas if s['function']['name'] == name), None)
    if s:
        props = list(s['function']['parameters']['properties'].keys())
        print(f'{name}: {len(props)} params - {props[:5]}...')
    else:
        print(f'{name}: NOT FOUND')
print(f'Total schemas: {len(schemas)}')