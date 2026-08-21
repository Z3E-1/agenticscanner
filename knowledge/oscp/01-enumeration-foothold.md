# OSCP methodology — enumeration to foothold

## Enumerate everything (enumeration is 80% of the exam)
- Ports: `nmap -Pn -sV -sC -p- --min-rate 2000 TARGET`, then `-sU --top-ports 100` for UDP. Re-run targeted scripts per service.
- Web (every web port): `whatweb`, `nikto`, `gobuster dir -w common.txt -x php,txt,bak,old,zip`, `feroxbuster`, check `/robots.txt`, `/.git/`, source comments, default creds, vhosts (`ffuf -H "Host: FUZZ.target"`). View source + JS for endpoints/secrets.
- SMB: `smbclient -L //T -N`, `enum4linux-ng`, `crackmapexec smb T -u '' -p ''`; check null sessions and readable shares.
- Other: FTP anon, NFS `showmount -e`, SNMP `snmpwalk -c public -v1`, LDAP, redis (`redis-cli`), rsync.

## Get a shell
- Web -> RCE: LFI->log poisoning/`php://filter`, file upload (bypass extension: `.phtml`, `.php.jpg`, double ext, magic bytes, `.htaccess`), SQLi->`INTO OUTFILE`/xp_cmdshell, command injection, SSTI, known-CVE for the exact app version (`searchsploit <app> <version>`).
- Service exploit: match version to `searchsploit`/exploit-db; prefer non-metasploit manual PoCs (OSCP limits msf). Read the PoC, fix the target IP/port, run it.
- Default/weak creds everywhere; password reuse across services.

## Upgrade the shell
- `python3 -c 'import pty;pty.spawn("/bin/bash")'`, `Ctrl-Z; stty raw -echo; fg`, `export TERM=xterm`. Or `script /dev/null`, or a full reverse shell.

## Always, immediately after foothold
- `id; whoami; hostname; uname -a; ip a; cat /etc/passwd`. Note kernel/distro/arch for privesc.
