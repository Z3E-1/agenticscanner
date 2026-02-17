"""
AgenticScanner v6 — Bug Bounty Scan Launcher
Usage: python run_scan.py [target_url] [max_iterations]
Default: http://testphp.vulnweb.com, 80 iterations
"""
import asyncio
import os
import sys
import time

os.environ['LOG_LEVEL'] = 'INFO'

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.ai.provider import AIProvider
from agenticscanner.config import AppConfig

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else 'http://testphp.vulnweb.com'
    max_iter = int(sys.argv[2]) if len(sys.argv) > 2 else 80

    print(f"\n{'='*60}")
    print(f"  AgenticScanner v6 — Bug Bounty Edition")
    print(f"  Target: {target}")
    print(f"  Iterations: {max_iter}")
    print(f"{'='*60}\n")

    cfg = AppConfig()
    ai = AIProvider(cfg)

    # Show provider status
    status = ai.status()
    print(f"AI Providers: {status['available']}")
    print(f"Priority Order: {status['order']}")
    print(f"Primary: {status['primary']}\n")

    engine = AgenticPentestEngine(
        target=target,
        max_iterations=max_iter,
        output_dir='./reports',
        ai=ai,
        enable_rag=True,
    )

    start = time.time()
    result = asyncio.run(engine.run())
    duration = time.time() - start

    findings = result.get('findings', [])
    print(f'\n{"="*60}')
    print(f'  SCAN COMPLETE: {len(findings)} findings in {duration:.0f}s')
    print(f'{"="*60}')

    for f in findings:
        if isinstance(f, dict):
            sev = f.get('severity', '?').upper()
            title = f.get('title', '?')
            cat = f.get('category', '?')
            cvss = f.get('cvss_score', '?')
        else:
            sev = getattr(f, 'severity', '?').upper()
            title = getattr(f, 'title', '?')
            cat = getattr(f, 'category', '?')
            cvss = '?'
        print(f'  [{sev}] {title} ({cat}) CVSS: {cvss}')

    print(f'\nReports saved to: ./reports/')
    print(f'AI Stats: {ai.status()["call_counts"]}')

if __name__ == '__main__':
    main()
