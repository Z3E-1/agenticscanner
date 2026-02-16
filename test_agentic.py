"""
Agentic Pentest Runner v2 - Test the truly autonomous AI pentester.

Target: http://testphp.vulnweb.com/ (Acunetix intentionally vulnerable website)
This is a LEGAL test target designed for security testing.

The AI will autonomously:
1. Reconnoiter the target
2. Discover attack surface
3. Find vulnerabilities
4. Attempt exploitation
5. Record findings
6. Generate a report

NO hardcoded pipeline. The AI decides everything.
"""
import asyncio
import sys
import os
import signal

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig
from agenticscanner.config import config


async def main():
    # Configure SSH to Kali VM
    ssh_cfg = SSHConfig(
        enabled=True,
        host=config.ssh.host or "192.168.1.225",
        port=config.ssh.port,
        username=config.ssh.username or "kali",
        password=config.ssh.password or "kali",
        timeout=10,
    )
    ssh_executor.configure(ssh_cfg)
    
    # Test SSH
    if not ssh_executor.connect():
        print("[!] Cannot connect to Kali VM! Check SSH settings.")
        return
    print("[+] Connected to Kali VM")

    # Create and run the agentic engine
    engine = AgenticPentestEngine(
        target="http://testphp.vulnweb.com/",
        max_iterations=50,
        output_dir="reports/agentic_vulnweb",
    )

    # GO! The AI takes over from here.
    try:
        report = await engine.run()
    except KeyboardInterrupt:
        print("\n[!] Interrupted - report should already be saved.")
    
    print("\nDone! Check reports/agentic_vulnweb/ for full results.")


if __name__ == "__main__":
    asyncio.run(main())
