with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Find the position after the first batch of tools
marker = '''        }),
    ]'''

idx = content.rfind(marker)
if idx != -1:
    new_tools = '''
        (\"pivot\", \"Network pivot/proxy: Chisel, Ligolo-ng, SSHuttle, SSH dynamic forwarding\", {
            \"mode\": {**_s, \"description\": \"chisel_server|chisel_client|ligolo_agent|sshuttle|ssh_dynamic_forward\"},
            \"port\": {**_si, \"description\": \"Port for chisel_server\"},
            \"server\": {**_s, \"description\": \"Chisel server address\"},
            \"remote_port\": {**_si, \"description\": \"Remote port for chisel_client\"},
            \"local_port\": {**_si, \"description\": \"Local SOCKS port\"},
            \"reverse\": {**_s, \"description\": \"Use reverse connection\"},
            \"key\": {**_s, \"description\": \"Chisel encryption key\"},
            \"connect_url\": {**_s, \"description\": \"Ligolo-ng connect URL\"},
            \"tun_name\": {**_s, \"description\": \"TUN interface name\"},
            \"target_network\": {**_s, \"description\": \"Target network for sshuttle (CIDR)\"},
            \"ssh_user\": {**_s, \"description\": \"SSH username\"},
            \"ssh_host\": {**_s, \"description\": \"SSH host\"},
            \"ssh_port\": {**_si, \"description\": \"SSH port\"},
            \"ssh_key\": {**_s, \"description\": \"SSH private key path\"},
        }),
        (\"ntlm_relay\", \"NTLM Relay via Responder + ntlmrelayx for credential relay and code execution\", {
            \"mode\": {**_s, \"description\": \"responder|ntlmrelayx\"},
            \"interface\": {**_s, \"description\": \"Network interface for Responder\"},
            \"analyze_mode\": {**_s, \"description\": \"Responder analyze mode (no poisoning)\"},
            \"target\": {**_s, \"description\": \"Target for ntlmrelayx\"},
            \"relay_type\": {**_s, \"description\": \"Relay type (smb, http, etc.)\"},
            \"username\": {**_s, \"description\": \"Username for relay auth\"},
            \"password\": {**_s, \"description\": \"Password for relay auth\"},
            \"domain\": {**_s, \"description\": \"Domain for relay auth\"},
            \"command\": {**_s, \"description\": \"Command to execute on relayed session\"},
            \"dump_laps\": {**_s, \"description\": \"Dump LAPS passwords\"},
            \"dump_gmsa\": {**_s, \"description\": \"Dump gMSA passwords\"},
        }),
        (\"certipy\", \"Certipy for ADCS vulnerability scanning and exploitation (ESC1-8, shadow credentials)\", {
            \"mode\": {**_s, \"description\": \"find|req|auth|shadow_auto\"},
            \"target\": {**_s, \"description\": \"Target ADCS server\"},
            \"ca\": {**_s, \"description\": \"CA name for req\"},
            \"template\": {**_s, \"description\": \"Certificate template for req\"},
            \"username\": {**_s, \"description\": \"Username for auth\"},
            \"password\": {**_s, \"description\": \"Password for auth\"},
            \"hash\": {**_s, \"description\": \"NTLM hash for auth\"},
            \"domain\": {**_s, \"description\": \"Domain name\"},
            \"dc_ip\": {**_si, \"description\": \"Domain controller IP\"},
            \"vulnerable_only\": {**_s, \"description\": \"Only show vulnerable (find mode)\"},
            \"json_output\": {**_s, \"description\": \"Output JSON (find mode)\"},
            \"upn\": {**_s, \"description\": \"UPN for req (ESC1)\"},
            \"dns\": {**_s, \"description\": \"DNS name for req (ESC1)\"},
            \"pfx\": {**_s, \"description\": \"PFX file for auth (ESC8)\"},
            \"account\": {**_s, \"description\": \"Account for shadow_auto (ESC8)\"},
        }),
'''
    # Insert before the closing bracket
    new_content = content[:idx] + new_tools + content[idx:]
    
    with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
        f.write(new_content)
    
    print('Added Part 2 tools')
else:
    print('Marker not found')