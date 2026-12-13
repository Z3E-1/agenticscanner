with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# Update AVAILABLE_TOOLS text in the docstring
avail_marker = 'NETWORK: net_discover{"target":"192.168.1.0/24"} (ping/ARP host discovery over a CIDR — Nessus-style internal sweep, RFC1918 only by default) | smb_enum{"target":"IP","mode":"full|shares|users"} | snmp_enum{"target":"IP","community":"public"} | ldap_enum{"target":"IP","base_dn":"DC=domain,DC=com"} | ad_enum{"target":"IP","domain":"domain.com"}'

new_avail = '''NETWORK: net_discover{"target":"192.168.1.0/24"} (ping/ARP host discovery over a CIDR — Nessus-style internal sweep, RFC1918 only by default) | smb_enum{"target":"IP","mode":"full|shares|users"} | snmp_enum{"target":"IP","community":"public"} | ldap_enum{"target":"IP","base_dn":"DC=domain,DC=com"} | ad_enum{"target":"IP","domain":"domain.com"} | crackmapexec{"target":"IP","mode":"smb_enum|smb_spray|smb_pth|ldap_enum|winrm_exec|mssql_enum","username":"u","password":"p","hash":"ntlm_hash","domain":"dom","command":"whoami","exec_method":"smbexec"} | kerberoast{"domain":"corp.local","mode":"get_spns|asrep_roast","username":"user","password":"p","hash":"hash","dc_ip":"1.2.3.4","users_file":"/path/to/users.txt"} | dcsync{"domain":"corp.local","username":"user","password":"p","hash":"hash","dc_ip":"1.2.3.4","mode":"dcsync|dump_local","target":"192.168.1.10"} | bloodhound{"mode":"collect|ingest","domain":"corp.local","username":"u","password":"p","dc_ip":"1.2.3.4","collection_method":"All","data_dir":"/tmp/bh","neo4j_uri":"bolt://localhost:7687"} | pivot{"mode":"chisel_server|chisel_client|ligolo_agent|sshuttle|ssh_dynamic_forward","port":8000,"server":"attacker.com","remote_port":8000,"local_port":1080,"connect_url":"https://attacker:8443","target_network":"10.0.0.0/8","ssh_user":"user","ssh_host":"pivot","ssh_port":22,"ssh_key":"/path/key"} | ntlm_relay{"mode":"responder|ntlmrelayx","interface":"eth0","target":"192.168.1.10","relay_type":"smb","username":"u","password":"p","domain":"dom","command":"whoami"} | certipy{"mode":"find|req|auth|shadow_auto","target":"192.168.1.10","ca":"CA","template":"User","username":"u","password":"p","hash":"hash","domain":"dom","dc_ip":"1.2.3.4","upn":"user@dom","dns":"host.dom","pfx":"cert.pfx","account":"computer$"}'''

content = content.replace(avail_marker, new_avail)

with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Part 3 done')