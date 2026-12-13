with open("agenticscanner/agents/_agp_common.py", "r", encoding="utf-8") as f:
    content = f.read()

end_marker = """        ("privesc_enum", "Post-foothold Linux privesc enumeration on a host via creds",
         {"host": {**_s, "description": "target host/IP"}, "user": _s,
          "password": {**_s, "description": "password (or omit if Kali has a key)"}}),
    ]"""

idx = content.find(end_marker)
if idx == -1:
    print("Marker not found!")
    exit(1)
idx = content.find(end_marker)
if idx == -1:
    print("Marker not found!")
    exit(1)

new_tools = """
        ("privesc_enum", "Post-foothold Linux privesc enumeration on a host via creds",
         {"host": {**_s, "description": "target host/IP"}, "user": _s,
          "password": {**_s, "description": "password (or omit if Kali has a key)"}}),
        # NETWORK POST-EXPLOITATION TOOLS
        ("crackmapexec", "CrackMapExec for SMB/WinRM/LDAP/MSSQL enumeration, credential validation, pass-the-hash, and command execution", {
            "target": {**_s, "description": "Target IP/hostname"},
            "mode": {**_s, "description": "smb_enum|smb_spray|smb_pth|ldap_enum|winrm_exec|mssql_enum"},
            "username": {**_s, "description": "Username for auth"},
            "password": {**_s, "description": "Password for auth"},
            "hash": {**_s, "description": "NTLM hash for pass-the-hash"},
            "domain": {**_s, "description": "Domain name"},
            "command": {**_s, "description": "Command to execute (for winrm_exec, smb_pth)"},
            "exec_method": {**_s, "description": "Execution method for smb_pth (smbexec, wmiexec, etc.)"},
        }),"""
