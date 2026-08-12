#!/usr/bin/env python3
"""Decode QR code from whiteboard"""
import subprocess, sys, os

# First try to install pyzbar
subprocess.run([sys.executable, '-m', 'pip', 'install', 'pyzbar', 'pillow', '-q'], capture_output=True)

try:
    from pyzbar.pyzbar import decode
    from PIL import Image
    results = decode(Image.open('/tmp/whiteboard.jpg'))
    for r in results:
        print(f"QR [{r.type}]: {r.data.decode()}")
    if not results:
        print("No QR found with pyzbar")
except Exception as e:
    print(f"pyzbar failed: {e}")

# Fallback: try zbarimg
try:
    r = subprocess.run(['zbarimg', '--raw', '-q', '/tmp/whiteboard.jpg'], capture_output=True, text=True)
    if r.stdout.strip():
        print(f"zbarimg: {r.stdout.strip()}")
except FileNotFoundError:
    pass

# Also check with strings for any hidden data
r = subprocess.run(['strings', '/tmp/whiteboard.jpg'], capture_output=True, text=True)
lines = [l for l in r.stdout.split('\n') if len(l) > 8]
print(f"\nAll strings > 8 chars ({len(lines)} found):")
for l in lines[:20]:
    print(f"  {l}")

# Check for base64 patterns
import re, base64
for l in lines:
    if re.match(r'^[A-Za-z0-9+/]{12,}={0,2}$', l):
        try:
            decoded = base64.b64decode(l).decode('utf-8', errors='replace')
            print(f"\n  Base64 decode: {l} -> {decoded}")
        except:
            pass
