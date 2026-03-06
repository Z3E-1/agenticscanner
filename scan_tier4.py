#!/usr/bin/env python3
"""Quick Tier 4 availability + header check (standalone)."""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
os.chdir(os.path.dirname(__file__))
from dotenv import load_dotenv; load_dotenv()

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from agenticscanner.config import AppConfig
from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig as SSHCfg

TIER4 = [
    "speelgoedfolder.kruidvat.nl", "depliantdejouets.kruidvat.be",
    "folder.kruidvat.be", "folder.kruidvat.nl", "speelgoedfolder.kruidvat.be",
    "folder.trekpleister.nl",
    "ecom-static.kruidvat.be", "ecom-static.kruidvat.nl",
    "ecom-data.kruidvat.be", "ecom-data.kruidvat.nl", "ecom-data.trekpleister.nl",
    "campaign.kruidvat.nl", "campaign.kruidvat.be",
    "campaign-uat.kruidvat.nl", "campaign-uat.kruidvat.be",
    "campaign.trekpleister.nl", "campaign-uat.trekpleister.nl",
    "cewe.kruidvat.nl", "cewe.kruidvat.be",
    "cewetest.kruidvat.nl", "cewetest.kruidvat.be",
    "foto.kruidvat.be", "foto.kruidvat.nl",
    "fotoservice.kruidvat.nl", "fotoservice.kruidvat.be", "photo.kruidvat.be",
    "digital.kruidvat.be", "digital.kruidvat.nl",
    "magazine.kruidvat.be",
    "service.kruidvat.be", "service.kruidvat.nl",
    "servicefr.kruidvat.be", "service.trekpleister.nl",
    "www.prijsmepper.nl", "m.prijsmepper.nl",
]

def main():
    cfg = AppConfig()
    ssh_cfg = SSHCfg(enabled=cfg.ssh.enabled, host=cfg.ssh.host, port=cfg.ssh.port,
                     username=cfg.ssh.username, password=cfg.ssh.password,
                     key_file=cfg.ssh.key_file, timeout=cfg.ssh.timeout)
    ssh_executor.configure(ssh_cfg)
    ssh_executor.connect()

    print(f"\n{'='*60}")
    print(f"  TIER 4 QUICK SCAN — {len(TIER4)} targets")
    print(f"{'='*60}\n")

    alive = []
    dead = []
    missing_headers = []

    for domain in TIER4:
        url = f"https://{domain}"
        out, err, code = ssh_executor.execute(
            f"curl -skIL -m 10 -o /dev/null -w '%{{http_code}}' {url} 2>/dev/null",
            timeout=15
        )
        status_code = out.strip().replace("'","")
        is_alive = status_code in ("200", "301", "302", "403")
        
        if is_alive:
            # Check security headers
            hdr_out, _, _ = ssh_executor.execute(
                f"curl -skI -m 10 {url} 2>/dev/null | grep -ciE 'strict-transport|content-security-policy|x-frame-options'",
                timeout=15
            )
            sec = int(hdr_out.strip()) if hdr_out.strip().isdigit() else 0
            color = "\033[92m" if status_code == "200" else "\033[93m"
            print(f"  {color}[{status_code}]\033[0m {domain}  ({sec}/3 sec headers)")
            alive.append(domain)
            if sec < 2:
                missing_headers.append(domain)
        else:
            print(f"  \033[90m[{status_code or '---'}]\033[0m {domain}")
            dead.append(domain)

    print(f"\n{'='*60}")
    print(f"  TIER 4 RESULTS")
    print(f"{'='*60}")
    print(f"  Alive: {len(alive)}/{len(TIER4)}")
    print(f"  Dead/Unreachable: {len(dead)}")
    print(f"  Missing security headers: {len(missing_headers)}")
    if alive:
        print(f"\n  Alive targets:")
        for d in alive:
            print(f"    - {d}")
    if missing_headers:
        print(f"\n  Missing security headers:")
        for d in missing_headers:
            print(f"    ! {d}")

if __name__ == "__main__":
    main()
