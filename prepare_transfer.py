#!/usr/bin/env python3
"""Transfer exploit to Kali using base64 encoding via webshell approach"""
import subprocess
import base64

# Read the exploit file
with open("imf_root_exploit.py", "rb") as f:
    content = f.read()

# Base64 encode
encoded = base64.b64encode(content).decode()
print(f"File size: {len(content)} bytes")
print(f"Base64 size: {len(encoded)} bytes")

# Write base64 to a temp file
with open("exploit_b64.txt", "w") as f:
    f.write(encoded)

print("Base64 written to exploit_b64.txt")
print("Now transfer to Kali using: type exploit_b64.txt | ssh kali@192.168.1.77 'base64 -d > /tmp/imf_root_exploit.py'")
