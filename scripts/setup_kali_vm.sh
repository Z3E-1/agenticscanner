#!/bin/bash
# ============================================================
# Kali/BlackArch VM Setup Script for AgenticScanner
# Run this INSIDE your Kali/BlackArch VM
# ============================================================

set -euo pipefail

echo "[*] Updating package lists..."
apt-get update -y

echo "[*] Installing Metasploit Framework..."
apt-get install -y metasploit-framework

echo "[*] Initializing Metasploit database..."
msfdb init

echo "[*] Installing msfrpc for RPC API support..."
pip3 install msfrpc --break-system-packages 2>/dev/null || pip install msfrpc

echo "[*] Configuring SSH for AgenticScanner..."
# Enable SSH
systemctl enable ssh --now

# Allow root login with key (if using key-based auth)
sed -i 's/^#PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
systemctl restart ssh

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
echo "  ssh status: $(systemctl is-active ssh)"

echo "[*] Opening firewall for SSH (if ufw is active)..."
ufw allow 22/tcp 2>/dev/null || true

echo "[*] Setup complete!"
echo ""
echo "============================================================"
echo "AgenticScanner can now connect to this VM via SSH"
echo "Host: $(hostname -I | awk '{print $1}')"
echo "Port: 22"
echo "User: root (or your user)"
echo ""
echo "Metasploit RPC: 127.0.0.1:55553 (credentials: /etc/agenticscanner/msfrpc.env, mode 0600)"
echo "============================================================"