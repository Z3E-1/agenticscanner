with open('agenticscanner/agents/_agp_common.py', 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Add new tools to the tools list (after privesc_enum) - PART 1
tools_marker = '''        (\"privesc_enum\", \"Post-foothold Linux privesc enumeration on a host via creds\",
          {\"host\": {**_s, \"description\": \"target host/IP\"}, \"user\": _s,
           \"password\": {**_s, \"description\": \"password (or omit if Kali has a key)\"}}),
    ]'''

new_tools_marker = '''        (\"privesc_enum\", \"Post-foothold Linux privesc enumeration on a host via creds\",
          {\"host\": {**_s, \"description\": \"target host/IP\"}, \"user\": _s,
           \"password\": {**_s, \"description\": \"password (or omit if Kali has a key)\"}}),
        # NETWORK POST-EXPLOITATION TOOLS
        (\"crackmapexec\", \"CrackMapExec for SMB/WinRM/LDAP/MSSQL enumeration, credential validation, pass-the-hash, and command execution\", {
            \"target\": {**_s, \"description\": \"Target IP/hostname\"},
            \"mode\": {**_s, \"description\": \"smb_enum|smb_spray|smb_pth|ldap_enum|winrm_exec|mssql_enum\"},
            \"username\": {**_s, \"description\": \"Username for auth\"},
            \"password\": {**_s, \"description\": \"Password for auth\"},
            \"hash\": {**_s, \"description\": \"NTLM hash for pass-the-hash\"},
            \"domain\": {**_s, \"description\": \"Domain name\"},
            \"command\": {**_s, \"description\": \"Command to execute (for winrm_exec, smb_pth)\"},
            \"exec_method\": {**_s, \"description\": \"Execution method for smb_pth (smbexec, wmiexec, etc.)\"},
        }),
        (\"kerberoast\", \"Kerberoasting (SPN scanning) and AS-REP roasting for AD credential access\", {
            \"domain\": {**_s, \"description\": \"Target domain (e.g., corp.local)\"},
            \"mode\": {**_s, \"description\": \"get_spns|asrep_roast\"},
            \"username\": {**_s, \"description\": \"Username for get_spns\"},
            \"password\": {**_s, \"description\": \"Password for auth\"},
            \"hash\": {**_s, \"description\": \"NTLM hash for auth\"},
            \"dc_ip\": {**_s, \"description\": \"Domain controller IP\"},
            \"users_file\": {**_s, \"description\": \"Path to users file for asrep_roast\"},
            \"output_file\": {**_s, \"description\": \"Output file for hashes\"},
        }),
        (\"dcsync\", \"DCSync and secretsdump.py for AD credential dumping\", {
            \"domain\": {**_s, \"description\": \"Target domain\"},
            \"username\": {**_s, \"description\": \"Username with DCSync rights\"},
            \"password\": {**_s, \"description\": \"Password for auth\"},
            \"hash\": {**_s, \"description\": \"NTLM hash for auth\"},
            \"dc_ip\": {**_s, \"description\": \"Domain controller IP\"},
            \"mode\": {**_s, \"description\": \"dcsync|dump_local\"},
            \"target\": {**_s, \"description\": \"Target host for dump_local\"},
            \"just_dc\": {**_s, \"description\": \"Only dump DC (default true)\"},
            \"output_file\": {**_s, \"description\": \"Output file for credentials\"},
        }),
        (\"bloodhound\", \"BloodHound / SharpHound data collection and ingestion for AD attack path analysis\", {
            \"mode\": {**_s, \"description\": \"collect|ingest\"},
            \"domain\": {**_s, \"description\": \"Target domain\"},
            \"username\": {**_s, \"description\": \"Username for auth\"},
            \"password\": {**_s, \"description\": \"Password for auth\"},
            \"dc_ip\": {**_s, \"description\": \"Domain controller IP\"},
            \"collection_method\": {**_s, \"description\": \"Collection method (All, Default, etc.)\"},
            \"data_dir\": {**_s, \"description\": \"Data directory for ingest\"},
            \"neo4j_uri\": {**_s, \"description\": \"Neo4j URI for ingest\"},
            \"neo4j_user\": {**_s, \"description\": \"Neo4j username\"},
            \"neo4j_pass\": {**_s, \"description\": \"Neo4j password\"},
        }),
    ]'''

content = content.replace(tools_marker, new_tools_marker)

with open('agenticscanner/agents/_agp_common.py', 'w', encoding='utf-8') as f:
    f.write(content)

print('Updated tools list Part 1 successfully')