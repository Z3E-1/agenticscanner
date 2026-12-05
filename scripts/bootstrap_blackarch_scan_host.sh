#!/usr/bin/env bash
set -euo pipefail

sudo pacman -S --needed --noconfirm python-pip python-playwright chromium seclists sqlmap
python -m playwright install chromium

sudo mkdir -p /usr/share/wordlists/dirb /usr/share/wordlists/amass
sudo ln -sfn /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/dirb/common.txt
sudo ln -sfn /usr/share/seclists/Discovery/Web-Content/common.txt /usr/share/wordlists/amass/common.txt
sudo ln -sfn /usr/share/seclists/Passwords/Leaked-Databases/rockyou.txt /usr/share/wordlists/rockyou.txt

command -v sqlmap
python -c "from playwright.sync_api import sync_playwright; print('playwright: ok')"
for path in \
  /usr/share/wordlists/dirb/common.txt \
  /usr/share/wordlists/amass/common.txt \
  /usr/share/wordlists/rockyou.txt; do
  test -e "$path"
done

echo "BlackArch scan-host preflight passed."
