#!/usr/bin/env python3
"""Debug SQLi false positive detection"""
import re

# Simulated sqlmap output for email param (like what the scanner saw)
output = """[13:09:35] [WARNING] heuristic (basic) test shows that GET parameter 'email' might not be injectable
[13:09:36] [WARNING] GET parameter 'email' does not appear to be dynamic
[13:09:37] [INFO] testing for SQL injection on GET parameter 'email'
[13:09:38] [WARNING] GET parameter 'email' does not appear to be injectable
[13:09:39] [CRITICAL] all tested parameters do not appear to be injectable"""

sqli_positive_patterns = [
    r"parameter '(\w+)' is '([^']+)' injectable",
    r"parameter '(\w+)' appears to be '([^']+)' injectable",
    r"GET parameter '(\w+)' is vulnerable",
    r"POST parameter '(\w+)' is vulnerable",
    r"sqlmap identified the following injection point",
    r"Type:\s*(UNION|boolean-based|time-based|error-based|stacked)",
    r"Payload:\s*.+",
]
sqli_negative_patterns = [
    r"might not be injectable",
    r"does not appear to be injectable",
    r"not injectable",
    r"parameter .+ does not appear to be dynamic",
    r"all tested parameters do not appear to be injectable",
    r"tested .+ parameter.+ appear.* not.* injectable",
]

has_positive = False
injection_types, vuln_param = [], ""
for pat in sqli_positive_patterns:
    for m in re.finditer(pat, output, re.IGNORECASE):
        has_positive = True
        print(f"  POSITIVE MATCH: {pat!r}")
        print(f"    matched: {m.group(0)!r}")

has_negative = any(re.search(pat, output, re.IGNORECASE) for pat in sqli_negative_patterns)
sqli_confirmed = has_positive and not (has_negative and not injection_types)
print(f"\nhas_positive={has_positive}, has_negative={has_negative}")
print(f"injection_types={injection_types}")
print(f"sqli_confirmed={sqli_confirmed}")
print()

# Now check what actual sqlmap output might have triggered it
# The evidence field says: "[13:09:35] [WARNING] heuristic (basic) test shows that GET parameter 'email' might not be injectable"
# But the finding says "Types: confirmed" — meaning sqli_confirmed was True
# Let's check if the AI added the finding manually via add_finding instead of auto-detect
print("=== IMPORTANT ===")
print("The report shows F001 with tool_used='sqlmap_url'")
print("Evidence shows 'might not be injectable'")
print("The AI also called add_finding directly at iterations 27-30")
print("So the FALSE POSITIVE was created by the AI via add_finding, not auto-detect!")
