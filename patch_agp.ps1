$ErrorActionPreference = "Stop"

$filePath = "agenticscanner\agents\_agp_common.py"

if (-not (Test-Path $filePath)) {
    Write-Error "Dosya bulunamadi: $filePath (Dogru dizinde oldugunuzdan emin olun)"
    exit 1
}

# Satir sonlarini LF (\n) olarak normalize et
$content = (Get-Content -Path $filePath -Raw -Encoding UTF8) -replace "`r`n", "`n"

$endMarker = @'
        ("privesc_enum", "Post-foothold Linux privesc enumeration on a host via creds",
         {"host": {**_s, "description": "target host/IP"}, "user": _s,
          "password": {**_s, "description": "password (or omit if Kali has a key)"}}),
    ]
'@ -replace "`r`n", "`n"

$idx = $content.IndexOf($endMarker)
if ($idx -eq -1) {
    Write-Error "Marker bulunamadi! Dosya icerigi degismis veya girintiler (bosluklar) farkli olabilir."
    exit 1
}

$newTools = @'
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
        }),
        ("kerberoast", "Kerberoasting (SPN scanning) and AS-REP roasting for AD credential access", {
            "domain": {**_s, "description": "Target domain (e.g., corp.local)"},
            "mode": {**_s, "description": "get_spns|asrep_roast"},
            "username": {**_s, "description": "Username for get_spns"},
            "password": {**_s, "description": "Password for auth"},
            "hash": {**_s, "description": "NTLM hash for auth"},
            "dc_ip": {**_s, "description": "Domain controller IP"},
            "users_file": {**_s, "description": "Path to users file for asrep_roast"},
            "output_file": {**_s, "description": "Output file for hashes"},
        }),
        ("dcsync", "DCSync and secretsdump.py for AD credential dumping", {
            "domain": {**_s, "description": "Target domain"},
            "username": {**_s, "description": "Username with DCSync rights"},
            "password": {**_s, "description": "Password for auth"},
            "hash": {**_s, "description": "NTLM hash for auth"},
            "dc_ip": {**_s, "description": "Domain controller IP"},
            "mode": {**_s, "description": "dcsync|dump_local"},
            "target": {**_s, "description": "Target host for dump_local"},
            "just_dc": {**_s, "description": "Only dump DC (default true)"},
            "output_file": {**_s, "description": "Output file for credentials"},
        }),
        ("bloodhound", "BloodHound / SharpHound data collection and ingestion for AD attack path analysis", {
            "mode": {**_s, "description": "collect|ingest"},
            "domain": {**_s, "description": "Target domain"},
            "username": {**_s, "description": "Username for auth"},
            "password": {**_s, "description": "Password for auth"},
            "dc_ip": {**_s, "description": "Domain controller IP"},
            "collection_method": {**_s, "description": "Collection method (All, Default, etc.)"},
            "data_dir": {**_s, "description": "Data directory for ingest"},
            "neo4j_uri": {**_s, "description": "Neo4j URI for ingest"},
            "neo4j_user": {**_s, "description": "Neo4j username"},
            "neo4j_pass": {**_s, "description": "Neo4j password"},
        }),
        ("pivot", "Network pivot/proxy: Chisel, Ligolo-ng, SSHuttle, SSH dynamic forwarding", {
            "mode": {**_s, "description": "chisel_server|chisel_client|ligolo_agent|sshuttle|ssh_dynamic_forward"},
            "port": {**_si, "description": "Port for chisel_server"},
            "server": {**_s, "description": "Chisel server address"},
            "remote_port": {**_si, "description": "Remote port for chisel_client"},
            "local_port": {**_si, "description": "Local SOCKS port"},
            "reverse": {**_s, "description": "Use reverse connection"},
            "key": {**_s, "description": "Chisel encryption key"},
            "connect_url": {**_s, "description": "Ligolo-ng connect URL"},
            "tun_name": {**_s, "description": "TUN interface name"},
            "target_network": {**_s, "description": "Target network for sshuttle (CIDR)"},
            "ssh_user": {**_s, "description": "SSH username"},
            "ssh_host": {**_s, "description": "SSH host"},
            "ssh_port": {**_si, "description": "SSH port"},
            "ssh_key": {**_s, "description": "SSH private key path"},
        }),
        ("ntlm_relay", "NTLM Relay via Responder + ntlmrelayx for credential relay and code execution", {
            "mode": {**_s, "description": "responder|ntlmrelayx"},
            "interface": {**_s, "description": "Network interface for Responder"},
            "analyze_mode": {**_s, "description": "Responder analyze mode (no poisoning)"},
            "target": {**_s, "description": "Target for ntlmrelayx"},
            "relay_type": {**_s, "description": "Relay type (smb, http, etc.)"},
            "username": {**_s, "description": "Username for relay auth"},
            "password": {**_s, "description": "Password for relay auth"},
            "domain": {**_s, "description": "Domain for relay auth"},
            "command": {**_s, "description": "Command to execute on relayed session"},
            "dump_laps": {**_s, "description": "Dump LAPS passwords"},
            "dump_gmsa": {**_s, "description": "Dump gMSA passwords"},
        }),
        ("certipy", "Certipy for ADCS vulnerability scanning and exploitation (ESC1-8, shadow credentials)", {
            "mode": {**_s, "description": "find|req|auth|shadow_auto"},
            "target": {**_s, "description": "Target ADCS server"},
            "ca": {**_s, "description": "CA name for req"},
            "template": {**_s, "description": "Certificate template for req"},
            "username": {**_s, "description": "Username for auth"},
            "password": {**_s, "description": "Password for auth"},
            "hash": {**_s, "description": "NTLM hash for auth"},
            "domain": {**_s, "description": "Domain name"},
            "dc_ip": {**_si, "description": "Domain controller IP"},
            "vulnerable_only": {**_s, "description": "Only show vulnerable (find mode)"},
            "json_output": {**_s, "description": "Output JSON (find mode)"},
            "upn": {**_s, "description": "UPN for req (ESC1)"},
            "dns": {**_s, "description": "DNS name for req (ESC1)"},
            "pfx": {**_s, "description": "PFX file for auth (ESC8)"},
            "account": {**_s, "description": "Account for shadow_auto (ESC8)"},
        }),
    ]
'@ -replace "`r`n", "`n"

$content = $content.Substring(0, $idx) + $newTools + $content.Substring($idx + $endMarker.Length)

$availMarker = 'NETWORK: net_discover{"target":"192.168.1.0/24"} (ping/ARP host discovery over a CIDR — Nessus-style internal sweep, RFC1918 only by default) | smb_enum{"target":"IP","mode":"full|shares|users"} | snmp_enum{"target":"IP","community":"public"} | ldap_enum{"target":"IP","base_dn":"DC=domain,DC=com"} | ad_enum{"target":"IP","domain":"domain.com"}'

$newAvail = @'
NETWORK: net_discover{"target":"192.168.1.0/24"} (ping/ARP host discovery over a CIDR — Nessus-style internal sweep, RFC1918 only by default) | smb_enum{"target":"IP","mode":"full|shares|users"} | snmp_enum{"target":"IP","community":"public"} | ldap_enum{"target":"IP","base_dn":"DC=domain,DC=com"} | ad_enum{"target":"IP","domain":"domain.com"} | crackmapexec{"target":"IP","mode":"smb_enum|smb_spray|smb_pth|ldap_enum|winrm_exec|mssql_enum","username":"u","password":"p","hash":"ntlm_hash","domain":"dom","command":"whoami","exec_method":"smbexec"} | kerberoast{"domain":"corp.local","mode":"get_spns|asrep_roast","username":"user","password":"p","hash":"hash","dc_ip":"1.2.3.4","users_file":"/path/to/users.txt"} | dcsync{"domain":"corp.local","username":"user","password":"p","hash":"hash","dc_ip":"1.2.3.4","mode":"dcsync|dump_local","target":"192.168.1.10"} | bloodhound{"mode":"collect|ingest","domain":"corp.local","username":"u","password":"p","dc_ip":"1.2.3.4","collection_method":"All","data_dir":"/tmp/bh","neo4j_uri":"bolt://localhost:7687"} | pivot{"mode":"chisel_server|chisel_client|ligolo_agent|sshuttle|ssh_dynamic_forward","port":8000,"server":"attacker.com","remote_port":8000,"local_port":1080,"connect_url":"https://attacker:8443","target_network":"10.0.0.0/8","ssh_user":"user","ssh_host":"pivot","ssh_port":22,"ssh_key":"/path/key"} | ntlm_relay{"mode":"responder|ntlmrelayx","interface":"eth0","target":"192.168.1.10","relay_type":"smb","username":"u","password":"p","domain":"dom","command":"whoami"} | certipy{"mode":"find|req|auth|shadow_auto","target":"192.168.1.10","ca":"CA","template":"User","username":"u","password":"p","hash":"hash","domain":"dom","dc_ip":"1.2.3.4","upn":"user@dom","dns":"host.dom","pfx":"cert.pfx","account":"computer$"}
'@ -replace "`r`n", "`n"

if (-not $content.Contains($availMarker)) {
    Write-Warning "AVAILABLE_TOOLS marker bulunamadi, ikinci bolum guncellenemedi!"
} else {
    $content = $content.Replace($availMarker, $newAvail)
}

# BOM olmadan UTF-8 olarak kaydet
[System.IO.File]::WriteAllText((Resolve-Path $filePath), $content, [System.Text.UTF8Encoding]::new($false))

Write-Host "Updated _agp_common.py successfully" -ForegroundColor Green