#!/bin/bash
# ============================================================
# BlackArch VM Setup Script for AgenticScanner
# Run this INSIDE your BlackArch VM
# ============================================================

set -euo pipefail

echo "[*] Updating BlackArch keyring and packages..."
pacman -Sy --noconfirm blackarch-keyring
pacman -Syyu --noconfirm

echo "[*] Installing Metasploit Framework..."
pacman -S --noconfirm metasploit

echo "[*] Installing additional tools for AgenticScanner..."
pacman -S --noconfirm \
    nmap whatweb wafw00f gobuster dirsearch nikto nuclei \
    subfinder amass sqlmap hydra john hashcat \
    smbclient ldap-utils snmp net-tools \
    python-pip python-requests \
    openssh

echo "[*] Initializing Metasploit database..."
msfdb init

echo "[*] Installing msfrpc for RPC API support..."
pip install msfrpc --break-system-packages

echo "[*] Configuring SSH for AgenticScanner..."
systemctl enable sshd --now

# Allow root login with key
sed -i 's/^#PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl restart sshd

echo "[*] Setting up msfrpc service (systemd)..."
install -d -m 700 /etc/agenticscanner
if [ ! -s /etc/agenticscanner/msfrpc.env ]; then
    umask 077
    printf 'MSF_RPC_USER=msf
MSF_RPC_PASSWORD=%s
' "$(openssl rand -hex 32)" > /etc/agenticscanner/msfrpc.env
fi
chmod 600 /etc/agenticscanner/msfrpc.env
cat > /etc/systemd/system/msfrpcd.service << 'EOF'
[Unit]
Description=Metasploit RPC Daemon
After=network.target postgresql.service
Wants=postgresql.service

[Service]
Type=simple
User=root
EnvironmentFile=/etc/agenticscanner/msfrpc.env
ExecStart=/usr/bin/msfrpcd -U ${MSF_RPC_USER} -P ${MSF_RPC_PASSWORD} -a 127.0.0.1 -p 55553 -f
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable msfrpcd --now

echo "[*] Verifying installations..."
echo "  msfconsole version: $(msfconsole -v 2>&1 | head -1)"
echo "  msfrpcd status: $(systemctl is-active msfrpcd)"
echo "  sshd status: $(systemctl is-active sshd)"

echo "[*] Setup complete!"
echo ""
echo "============================================================"
echo "AgenticScanner can now connect to this VM via SSH"
echo "Host: $(ip route get 1.1.1.1 | awk '{print $7}')"
echo "Port: 22"
echo "User: root"
echo ""
echo "Metasploit RPC: 127.0.0.1:55553 (credentials: /etc/agenticscanner/msfrpc.env, mode 0600)"
echo "============================================================"