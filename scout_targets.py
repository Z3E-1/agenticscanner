#!/usr/bin/env python3
"""Scout for vulnerable applications on Kali VM."""

from agenticscanner.tools.ssh_executor import ssh_executor
from agenticscanner.config import config

ssh_executor.configure(config.ssh)
ssh_executor.connect()

print("=" * 60)
print("KALI VM TARGET DISCOVERY")
print("=" * 60)

# Check DVWA
result = ssh_executor.execute('which dvwa 2>/dev/null || echo "DVWA not found"')
print("\n1. DVWA check:")
print(result[0][:200])

# Check for PHP
result = ssh_executor.execute('which php')
print("\n2. PHP available:")
print(result[0][:100])

# Check running services
result = ssh_executor.execute('ps aux | grep -E "apache|nginx|http|web|python" | grep -v grep | head -10')
print("\n3. Running web services:")
print(result[0][:400])

# Check web app directories
result = ssh_executor.execute('ls -la /usr/share/ 2>/dev/null | grep -E "web|dvwa|vuln" | head -10')
print("\n4. Available web apps in /usr/share/:")
print(result[0][:300])

# Check /var/www/html
result = ssh_executor.execute('ls -la /var/www/html 2>/dev/null || echo "Directory not found"')
print("\n5. /var/www/html contents:")
print(result[0][:300])

# Try to start a simple HTTP server with vulnerable examples
print("\n6. Testing HTTP connectivity from scanner:")
result = ssh_executor.execute('curl -s -m 5 http://127.0.0.1:8080 2>&1 | head -5 || echo "Port 8080 not responding"')
print(result[0][:200])

print("\n" + "=" * 60)
print("Recommendations:")
print("- Use a publicly known vulnerable target (e.g., DVWA online)")
print("- Or set up a test environment on Kali VM")
print("=" * 60)
