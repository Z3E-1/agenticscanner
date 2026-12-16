#!/usr/bin/env python3
"""
Run the deterministic web_audit engine ONLY against testasp.vulnweb.com
No AI orchestration, no SSH, no browser - just the native web audit.
"""
import asyncio
import json
import os
import sys

# Add the project root to the path
sys.path.insert(0, r"C:\Users\deniz\OneDrive\Masaüstü\agenticscanner")

from agenticscanner.scanners.web_audit import run_web_audit_sync


def main():
    # Use login.asp as seed since root returns 500
    target = "http://testasp.vulnweb.com/login.asp"
    
    print(f"[*] Starting deterministic web_audit against: {target}")
    print("[*] This runs crawl -> passive -> active audit with NO AI orchestration")
    print("[*] Press Ctrl+C to cancel\n")
    
    # Run web_audit with reasonable limits for a single target
    # crawl=True (default) - will crawl the site
    # max_pages=25 - limit crawl breadth
    # max_points=60 - limit active audit insertion points
    # time_checks=True - run time-based detection (slower but more thorough)
    # overall_timeout=600 - 10 minute wall clock limit
    
    result = run_web_audit_sync(
        seed=target,
        overall_timeout=600,  # 10 minutes max
        max_pages=25,
        max_points=60,
        time_checks=True,
        crawl=False,  # Skip crawl, just audit the seed URL
    )
    
    # Print summary
    print("\n" + "="*60)
    print("WEB AUDIT RESULTS SUMMARY")
    print("="*60)
    print(f"Seed URL:          {result.get('seed', target)}")
    print(f"Pages crawled:     {result.get('pages', 0)}")
    print(f"Insertion points:  {result.get('insertion_points', 0)}")
    print(f"Findings count:    {len(result.get('findings', []))}")
    
    if result.get('error'):
        print(f"Error:             {result['error']}")
    
    if result.get('incomplete'):
        print(f"Incomplete:        {result['incomplete']}")
    
    if result.get('coverage'):
        cov = result['coverage']
        print(f"Coverage status:   {cov.get('status', 'unknown')}")
        if 'crawl' in cov:
            print(f"  Crawl remaining: {cov['crawl'].get('remaining_urls', 0)}")
        if 'active' in cov:
            active = cov['active']
            print(f"  Active points:   {active.get('completed_calls', 0)} completed, "
                  f"{active.get('findings', 0)} findings, "
                  f"{active.get('error', 0)} errors, "
                  f"{active.get('blocked', 0)} blocked, "
                  f"{active.get('skipped', 0)} skipped, "
                  f"{active.get('not_attempted', 0)} not attempted")
    
    # Print findings
    findings = result.get('findings', [])
    if findings:
        print(f"\n{'='*60}")
        print("FINDINGS")
        print(f"{'='*60}")
        for i, f in enumerate(findings, 1):
            print(f"\n[{i}] {f.get('category', 'unknown').upper()} - {f.get('severity', 'info').upper()}")
            print(f"    URL:      {f.get('url', '')}")
            print(f"    Param:    {f.get('param', '')}")
            print(f"    Technique: {f.get('technique', '')}")
            print(f"    Evidence:  {f.get('evidence', '')[:200]}...")
            print(f"    Verified:  {f.get('verified', False)}")
            print(f"    Confidence: {f.get('confidence', 0)}")
    else:
        print("\n[!] No findings reported")
    
    # Save full results to JSON
    output_file = "web_audit_vulnweb_result.json"
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"\n[*] Full results saved to: {output_file}")
    
    return 0 if not result.get('error') else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Cancelled by user")
        sys.exit(130)
    except Exception as e:
        print(f"\n[!] Error: {type(e).__name__}: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)