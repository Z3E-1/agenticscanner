#!/usr/bin/env bash
# AgenticScanner - Quick Setup Script
# Otomatik kurulum scripti

set -e

echo "============================================"
echo "  AgenticScanner - Kurulum Scripti"
echo "============================================"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# Check Python
echo -e "${CYAN}[1/5] Python kontrol ediliyor...${NC}"
if command -v python3 &> /dev/null; then
    PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
    echo -e "${GREEN}  Python $PYTHON_VERSION bulundu${NC}"
else
    echo -e "${RED}  Python 3.10+ gerekli! Lütfen Python yükleyin.${NC}"
    exit 1
fi

# Create virtual environment
echo -e "${CYAN}[2/5] Virtual environment oluşturuluyor...${NC}"
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
    echo -e "${GREEN}  .venv oluşturuldu${NC}"
else
    echo -e "${YELLOW}  .venv zaten mevcut${NC}"
fi

source .venv/bin/activate

# Install dependencies
echo -e "${CYAN}[3/6] Python paketleri yükleniyor...${NC}"
pip install --upgrade pip wheel setuptools > /dev/null 2>&1
pip install -e . 2>&1 | tail -5
echo -e "${GREEN}  Paketler yüklendi${NC}"

# Install Playwright browser
echo -e "${CYAN}[4/6] Playwright browser kuruluyor...${NC}"
playwright install chromium > /dev/null 2>&1 && echo -e "${GREEN}  Chromium yüklendi${NC}" || echo -e "${YELLOW}  Playwright chromium yüklenemedi (opsiyonel)${NC}"

# Create .env
echo -e "${CYAN}[5/6] Konfigürasyon dosyası...${NC}"
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo -e "${YELLOW}  .env dosyası oluşturuldu. API keylerini ekleyin:${NC}"
    echo -e "${YELLOW}    nano .env${NC}"
    echo ""
    echo -e "  ${GREEN}Ücretsiz API Key'ler:${NC}"
    echo -e "    Gemini: ${CYAN}https://aistudio.google.com/app/apikey${NC}"
    echo -e "    Groq:   ${CYAN}https://console.groq.com/keys${NC}"
else
    echo -e "${GREEN}  .env zaten mevcut${NC}"
fi

# Create reports directory
mkdir -p reports

# Check tools
echo -e "${CYAN}[6/6] Sistem araçları kontrol ediliyor...${NC}"

# Check Ollama
if command -v ollama &> /dev/null; then
    echo -e "  ${GREEN}✓ ollama (local AI)${NC}"
else
    echo -e "  ${YELLOW}○ ollama kurulu değil (opsiyonel - https://ollama.ai)${NC}"
fi
TOOLS=(nmap nikto gobuster sqlmap nuclei subfinder hydra john whatweb wpscan amass)
FOUND=0
TOTAL=${#TOOLS[@]}

for tool in "${TOOLS[@]}"; do
    if command -v $tool &> /dev/null; then
        echo -e "  ${GREEN}✓ $tool${NC}"
        ((FOUND++))
    else
        echo -e "  ${RED}✗ $tool (yüklü değil)${NC}"
    fi
done

echo ""
echo -e "${GREEN}================================${NC}"
echo -e "${GREEN}  Kurulum tamamlandı!${NC}"
echo -e "${GREEN}  $FOUND/$TOTAL araç mevcut${NC}"
echo -e "${GREEN}================================${NC}"
echo ""
echo -e "Kullanım:"
echo -e "  ${CYAN}source .venv/bin/activate${NC}"
echo -e "  ${CYAN}agenticscanner status${NC}"
echo -e "  ${CYAN}agenticscanner scan <target>${NC}"
echo -e "  ${CYAN}agenticscanner scan <target> --profile quick${NC}"
echo -e "  ${CYAN}agenticscanner ai${NC}  (interactive AI chat)"
echo ""
echo -e "${YELLOW}Önemli: İlk kullanımdan önce .env dosyasına en az 1 API key ekleyin!${NC}"
