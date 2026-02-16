# AgenticScanner - Autonomous Agentic AI Pentester

<div align="center">

**AI-Powered Automated Penetration Testing & Bug Bounty System**

*LangGraph + CrewAI + Ollama + Gemini + Groq*

</div>

---

## Nedir?

AgenticScanner, tamamen otonom çalışan bir AI pentester sistemidir. Kali Linux araçlarını, yapay zeka modellerini ve agentic workflow'ları birleştirerek:

- **Full Reconnaissance** - Pasif ve aktif keşif
- **Vulnerability Scanning** - Zafiyet tarama
- **Exploit Research & Writing** - Exploit araştırma ve yazma
- **Internet Research** - CVE, ExploitDB, GitHub PoC araştırma
- **Professional Reporting** - Profesyonel rapor oluşturma

işlemlerini otomatik olarak gerçekleştirir.

## Mimari

```
┌─────────────────────────────────────────────────────────┐
│                    CLI Interface                         │
├─────────────────────────────────────────────────────────┤
│              Agent Orchestration Layer                   │
│  ┌──────────────┐  ┌──────────┐  ┌──────────────────┐  │
│  │ LangGraph    │  │ CrewAI   │  │ ReAct Agent      │  │
│  │ Master Agent │  │ Crew     │  │ (Interactive)    │  │
│  └──────────────┘  └──────────┘  └──────────────────┘  │
├─────────────────────────────────────────────────────────┤
│              AI Provider Layer (Auto-Fallback)          │
│  ┌────────┐ ┌──────┐ ┌────────┐ ┌────────┐ ┌────────┐ │
│  │ Gemini │ │ Groq │ │ Ollama │ │HugFace │ │OpenRtr │ │
│  │ (FREE) │ │(FREE)│ │(Local) │ │ (FREE) │ │(FREE)  │ │
│  └────────┘ └──────┘ └────────┘ └────────┘ └────────┘ │
├─────────────────────────────────────────────────────────┤
│                    Modules                              │
│  ┌──────────┐ ┌─────────┐ ┌──────────┐ ┌───────────┐  │
│  │   Recon  │ │ Exploit │ │ Research │ │  Report   │  │
│  └──────────┘ └─────────┘ └──────────┘ └───────────┘  │
├─────────────────────────────────────────────────────────┤
│                Tool Wrappers (25+ tools)                │
│  nmap, nikto, gobuster, sqlmap, nuclei, subfinder,     │
│  hydra, metasploit, wpscan, amass, theharvester...     │
└─────────────────────────────────────────────────────────┘
```

## Kurulum

### 1. Gereksinimler

- Python 3.10+
- Kali Linux (veya pentesting araçları kurulu Linux)
- En az 1 AI API key (Gemini veya Groq ücretsiz)

### 2. Python Kurulumu

```bash
# Projeyi klonla veya indir
cd agenticscanner

# Virtual environment oluştur
python -m venv .venv
source .venv/bin/activate  # Linux/Mac
# .venv\Scripts\activate   # Windows

# Bağımlılıkları yükle
pip install -e .
```

### 3. API Key Ayarları

```bash
# .env dosyasını oluştur
cp .env.example .env

# API keylerini düzenle
nano .env
```

**Ücretsiz API Key'ler:**

| Provider | Ücretsiz | Link |
|----------|----------|------|
| Google Gemini | ✅ 15 RPM, 1M token/gün | https://aistudio.google.com/app/apikey |
| Groq | ✅ 30 RPM, hızlı inference | https://console.groq.com/keys |
| HuggingFace | ✅ Inference API | https://huggingface.co/settings/tokens |
| OpenRouter | ✅ Bazı modeller ücretsiz | https://openrouter.ai/keys |
| Ollama | ✅ Tamamen lokal | https://ollama.ai |

### 4. Ollama Kurulumu (Opsiyonel - Lokal AI)

```bash
# Ollama indir
curl -fsSL https://ollama.ai/install.sh | sh

# Düşük VRAM için önerilen modeller (4GB GTX 1650 Ti):
ollama pull phi3:mini          # 2.3GB - En iyi performans/boyut oranı
ollama pull tinyllama:1.1b     # 637MB - Çok hafif
ollama pull qwen2:1.5b         # 934MB - Çince/İngilizce
```

### 5. Kali Linux Araçları

```bash
# Temel araçlar (çoğu Kali'de varsayılan gelir)
sudo apt update
sudo apt install -y nmap nikto gobuster feroxbuster whatweb sqlmap \
    wpscan hydra john hashcat netcat-openbsd enum4linux smbclient \
    dnsrecon whois theharvester amass

# Go-based araçlar
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/tomnomnom/waybackurls@latest
```

## Kullanım

### Full Otomatik Pentest

```bash
# LangGraph engine ile tam pentest
agenticscanner scan example.com --type full --engine langgraph

# CrewAI multi-agent ile
agenticscanner scan example.com --type full --engine crewai

# Hızlı tarama (sadece pasif recon)
agenticscanner scan example.com --type quick
```

### Sadece Recon

```bash
# Full recon
agenticscanner recon example.com

# Sadece pasif recon
agenticscanner recon example.com --passive
```

### Exploit Araştırma

```bash
# Belirli servis için exploit ara
agenticscanner exploit-research apache 2.4.49
agenticscanner exploit-research openssh 7.6
```

### İnteraktif Chat

```bash
# AI pentester ile sohbet
agenticscanner chat

# Belirli AI provider ile
agenticscanner chat --provider gemini
```

### Sistem Durumu

```bash
# Mevcut tool ve AI durumunu göster
agenticscanner status

# Tüm araçları listele
agenticscanner tools
```

## Agent Motorları

### 1. LangGraph Master Agent (Önerilen)
State graph tabanlı, adım adım ilerleyen otonom agent. Her faz öncekinin sonuçlarına göre karar verir.

```
Planning → Recon → Vuln Scan → Exploit Research → Report
```

### 2. CrewAI Multi-Agent
4 uzman ajanın birlikte çalıştığı ekip modeli:
- **Recon Specialist** - Keşif uzmanı
- **Vulnerability Analyst** - Zafiyet analisti
- **Exploit Developer** - Exploit geliştirici
- **Report Writer** - Rapor yazarı

### 3. ReAct Agent (İnteraktif)
Düşün-Eylem döngüsü ile çalışan interaktif agent. Her adımda ne yapacağını düşünür, tool kullanır, sonucu analiz eder.

## AI Provider Sistemi

Otomatik fallback mekanizması:

```
Gemini (Primary) → Groq → HuggingFace → OpenRouter → Ollama (Local)
```

Bir provider başarısız olursa otomatik olarak bir sonrakine geçer. Minimum 1 API key yeterlidir.

## Düşük Donanım Optimizasyonu

4GB VRAM / GTX 1650 Ti / i5 için:

1. **Primary:** Gemini veya Groq API kullan (ücretsiz, hızlı, güçlü)
2. **Local Backup:** Ollama ile `phi3:mini` veya `tinyllama`
3. **Context:** 4096 token context window (RAM tasarrufu)
4. **Concurrent:** Max 3 eşzamanlı tarama

## Proje Yapısı

```
agenticscanner/
├── agenticscanner/
│   ├── __init__.py
│   ├── config.py              # Yapılandırma sistemi
│   ├── cli.py                 # CLI arayüzü
│   ├── ai/
│   │   ├── __init__.py
│   │   ├── provider.py        # Multi-provider AI yöneticisi
│   │   └── prompts.py         # Agent system promptları
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── master_agent.py    # LangGraph master agent
│   │   ├── react_agent.py     # ReAct interaktif agent
│   │   └── crew_agent.py      # CrewAI multi-agent
│   ├── modules/
│   │   ├── __init__.py
│   │   ├── recon.py           # Full recon modülü
│   │   ├── exploit.py         # Exploit araştırma modülü
│   │   └── report.py          # Rapor oluşturucu
│   └── tools/
│       ├── __init__.py
│       ├── base.py            # Temel tool sınıfı
│       ├── registry.py        # Tool keşif ve kayıt
│       ├── nmap_tool.py       # Nmap wrapper
│       ├── web_tools.py       # Web araçları (nikto, gobuster, sqlmap...)
│       ├── network_tools.py   # Network araçları (hydra, metasploit...)
│       ├── osint_tools.py     # OSINT araçları (subfinder, amass...)
│       └── research_tool.py   # İnternet araştırma (CVE, ExploitDB, GitHub)
├── reports/                   # Oluşturulan raporlar
├── pyproject.toml
├── .env.example
├── .gitignore
└── README.md
```

## Desteklenen Araçlar (25+)

| Kategori | Araçlar |
|----------|---------|
| **Port Scan** | nmap |
| **Web Scan** | nikto, gobuster, feroxbuster, whatweb, wpscan |
| **SQL Injection** | sqlmap |
| **Vuln Scan** | nuclei |
| **OSINT** | subfinder, amass, theHarvester, dnsrecon, whois |
| **Brute Force** | hydra, john, hashcat |
| **Network** | netcat, enum4linux, smbclient |
| **Exploit** | metasploit, searchsploit |
| **Web Recon** | httpx, waybackurls, curl |
| **Research** | CVE/NVD lookup, ExploitDB, GitHub PoC search |

## Yasal Uyarı

⚠️ **Bu araç SADECE yetkilendirilmiş penetrasyon testleri için tasarlanmıştır.**

- Yalnızca test etme izniniz olan hedefleri tarayın
- Tüm yasaları ve düzenlemeleri takip edin
- Sorumlu açıklama (responsible disclosure) ilkelerine uyun
- Yazarlar, aracın kötüye kullanımından sorumlu değildir

## Lisans

MIT License
