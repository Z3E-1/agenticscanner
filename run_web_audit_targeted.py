#!/usr/bin/env python3
"""
Run the deterministic web_audit engine against known vulnerable endpoints
from the TESTASP_ZAFIYET_REFERANSI.md oracle document.
"""
import json
import sys

sys.path.insert(0, r"C:\Users\deniz\OneDrive\Masaüstü\agenticscanner")

from agenticscanner.scanners.web_audit import run_web_audit_sync


def main():
    # Known vulnerable endpoints from the oracle document
    extra_requests = [
        # SQLi auth bypass - POST /Login.asp with tfUName, tfUPass
        {"method": "POST", "url": "http://testasp.vulnweb.com/Login.asp", 
         "body": "tfUName=test&tfUPass=test", "content_type": "form"},
        
        # SQLi - Search.asp (tfSearch parameter) - GET
        {"method": "GET", "url": "http://testasp.vulnweb.com/Search.asp?tfSearch=test", 
         "body": "", "content_type": ""},
        
        # SQLi - showforum.asp (id parameter) - GET
        {"method": "GET", "url": "http://testasp.vulnweb.com/showforum.asp?id=1", 
         "body": "", "content_type": ""},
        
        # SQLi - showthread.asp (id parameter) - GET
        {"method": "GET", "url": "http://testasp.vulnweb.com/showthread.asp?id=1", 
         "body": "", "content_type": ""},
        
        # LFI - Templatize.asp (item parameter) - GET
        {"method": "GET", "url": "http://testasp.vulnweb.com/Templatize.asp?item=test", 
         "body": "", "content_type": ""},
    ]
    
    print("[*] Running targeted web_audit against known vulnerable endpoints")
    print("[*] No crawl - only testing specified endpoints\n")
    
    result = run_web_audit_sync(
        seed="http://testasp.vulnweb.com/",  # seed (won't be crawled since crawl=False)
        overall_timeout=600,
        max_pages=1,
        max_points=100,
        time_checks=True,
        crawl=False,  # Skip crawl, only test extra_requests
        extra_requests=extra_requests,
    )
    
    # Print summary
    print("\n" + "="*60)
    print("TARGETED WEB AUDIT RESULTS")
    print("="*60)
    print(f"Seed URL:          {result.get('seed')}")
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
        if 'active' in cov:
            active = cov['active']
            points = active.get('points', [])
            completed = sum(1 for p in points if p.get('status') == 'completed_calls')
            findings = sum(1 for p in points if p.get('status') == 'findings')
            errors = sum(1 for p in points if p.get('status') == 'error')
            blocked = sum(1 for p in points if p.get('status') == 'blocked')
            print(f"  Active points:   {len(points)} total")
            print(f"    completed:     {completed}")
            print(f"    findings:      {findings}")
            print(f"    errors:        {errors}")
            print(f"    blocked:       {blocked}")
            print(f"    not_attempted: {len(points) - completed - findings - errors - blocked}")
    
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
            print(f"    Evidence:  {f.get('evidence', '')[:300]}...")
            print(f"    Verified:  {f.get('verified', False)}")
            print(f"    Confidence: {f.get('confidence', 0)}")
    else:
        print("\n[!] No findings reported")
    
    # Save full results
    output_file = "web_audit_vulnweb_targeted_result.json"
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