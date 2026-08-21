# OSCP methodology — Windows privesc + Active Directory

## Windows local privesc
- Automated: `winPEAS.exe`, `PowerUp.ps1` (`Invoke-AllChecks`), `Seatbelt`.
- Token privileges: `whoami /priv` — `SeImpersonatePrivilege`/`SeAssignPrimaryToken` -> **PrintSpoofer** / **GodPotato** / JuicyPotato -> SYSTEM (common on service accounts / IIS / MSSQL).
- Services: unquoted service paths, weak service permissions (`accesschk`), writable service binary -> replace and restart.
- AlwaysInstallElevated (both HKLM+HKCU set) -> malicious `.msi`.
- Registry autoruns / writable `%PATH%` dir / DLL hijack. Scheduled tasks running as SYSTEM with writable script.
- Creds: `cmdkey /list`, saved RDP, unattend.xml / sysprep, `reg query HKLM ... /f password`, PowerShell history, SAM+SYSTEM (`reg save`, secretsdump).

## Active Directory (assume-breach chain)
- Enumerate: **BloodHound** (`SharpHound`) for attack paths; `net user /domain`, `net group "Domain Admins" /domain`, ldapdomaindump.
- Cred access: **Kerberoasting** (`GetUserSPNs.py -request` -> crack TGS `hashcat -m 13100`), **AS-REP roasting** (`GetNPUsers.py` for users with no preauth -> `-m 18200`), LLMNR/NBT-NS poisoning (**Responder**) -> relay (**ntlmrelayx**).
- Move: **pass-the-hash** (`crackmapexec smb -H hash`, `psexec.py`/`wmiexec.py`/`evil-winrm`), password spraying (`crackmapexec smb -u users.txt -p 'Season2024!'`).
- Dump: **secretsdump.py**, **mimikatz** (`sekurlsa::logonpasswords`, DCSync `lsadump::dcsync`).
- Escalate to DA: DCSync, unconstrained/constrained delegation, ADCS (**Certipy** ESC1-8), GenericAll/WriteDACL ACL abuse.

## Proof
- SYSTEM/DA shell; `type C:\Users\Administrator\Desktop\proof.txt` / domain admin on the DC.
