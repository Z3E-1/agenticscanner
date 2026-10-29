#!/usr/bin/env python3
"""Network diagnostics on Kali VM."""
import sys
import io

# Fix emoji encoding on Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

from agenticscanner.tools.ssh_executor import ssh_executor
from agenticscanner.config import config

ssh_executor.configure(config.ssh)
ssh_executor.connect()

print("=" * 60)
print("KALI VM NETWORK DIAGNOSTICS")
print("=" * 60)

# Test 1: Check internet connectivity
print("\n1. Internet connectivity test:")
result = ssh_executor.execute("timeout 5 curl -s -I http://google.com 2>&1 | head -5")
if "200" in result[0] or "301" in result[0] or "302" in result[0] or "Connection refused" not in result[0]:
    print("[OK] Internet accessible")
    print(result[0][:200])
else:
    print("[FAIL] No internet access")
    print(result[0][:300])

# Test 2: Check if curl works
print("\n2. curl binary test:")
result = ssh_executor.execute("which curl && curl --version | head -1")
print(result[0][:200])

# Test 3: Check routing
print("\n3. Network routing:")
result = ssh_executor.execute("ip route 2>/dev/null | head -5")
print(result[0][:300])

# Test 4: Try accessible public targets
print("\n4. Testing accessible targets:")
targets = [
    "http://httpbin.org/get",
    "https://www.google.com",
    "http://example.com",
]
for target in targets:
    result = ssh_executor.execute(f"timeout 3 curl -s -o /dev/null -w 'HTTP %{{http_code}}' {target}")
    status = result[0].strip() or "TIMEOUT"
    print(f"   {target}: {status}")

# Test 5: Alternative - use http.bin.org
print("\n5. Checking httpx binary availability:")
result = ssh_executor.execute("which httpx && httpx -h 2>&1 | head -3")
if result[0]:
    print("[OK] httpx available")
else:
    print("[WARN] httpx not found (using curl fallback)")

print("\n" + "=" * 60)
print("Recommendation: Use local vulnerable app or accessible public target")
print("=" * 60)
