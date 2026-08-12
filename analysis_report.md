# AgenticScanner v7.2 — Gerçek Dünya Analiz Raporu

> **Tarih:** 2026-03-19  
> **Kapsam:** Tüm proje dosyaları eksiksiz okunmuştur (70+ kaynak dosya, ~400K satır)  
> **Amaç:** Modern web app, website ve ağlara karşı çalışabilirlik analizi + eksik özellikler

---

## 📊 Genel Değerlendirme

| Alan | Durum | Puan |
|------|-------|------|
| Mimari Tasarım | İyi düşünülmüş ama fazla karmaşık | ⭐⭐⭐⭐ |
| AI Entegrasyonu | Çok iyi, multi-provider | ⭐⭐⭐⭐⭐ |
| Araç Kapsamı | Geniş (60+ tool) ama gerçek çalışmayan var | ⭐⭐⭐ |
| Güvenlik | Ciddi sorunlar var | ⭐⭐ |
| Hata Yönetimi | Kırılganlıklar mevcut | ⭐⭐⭐ |
| Gerçek Dünya Uyumu | Sınırlı | ⭐⭐ |
| Test Kapsam | Mock-based, gerçek entegrasyon testi yok | ⭐⭐ |

---

## 🔴 KRİTİK SORUNLAR (Gerçek Dünyada Çalışmayı Engelleyen)

### 1. SSH Bağımlılığı — Tek Nokta Arıza (Single Point of Failure)

**Sorun:** Tüm tool execution SSH üzerinden Kali VM'e yapılıyor. SSH bağlantısı koparsa TÜĞM tarama durur.

```python
# agentic_pentest.py — ToolExecutor._ssh()
def _ssh(self, cmd, timeout=300):
    for attempt in range(3):
        try:
            out, err, code = ssh_executor.execute(cmd, timeout=timeout)
            return out, err, code
        except Exception as e:
            ...  # 3 retry sonra tamamen durur
```

**Gerçek dünya etkisi:**
- Uzun taramalar (50-100 iterasyon) sırasında SSH timeout çok sık oluşur
- Kali VM reboot olursa tarama tamamen kaybedilebilir
- Ağ kesintilerinde recovery mekanizması yetersiz

**Olması gereken:**
- Local fallback execution (WSL, Docker container)
- SSH connection pooling
- Persistent SSH tunnel (autossh benzeri)
- Remote tool execution API (REST API üzerinden, SSH yerine)

---

### 2. [.env.example](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/.env.example) İçinde Gerçek API Anahtarları

```
# .env.example satır 38 ve 43
NVD_API_KEY=B7943AD3-FB18-F111-8369-0EBF96DE670D
HUNTER_API_KEY=1203f74c20c0b06d0e5c277d1591e0098541d8d0
```

> [!CAUTION]
> Gerçek API anahtarları [.env.example](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/.env.example) dosyasında açık metin olarak bulunuyor! Bu bir güvenlik açığıdır. Bu anahtarlar hemen revoke edilmeli ve [.env.example](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/.env.example) dosyasından kaldırılmalıdır. Git geçmişinden de temizlenmelidir (`git filter-branch` veya `BFG`).

---

### 3. [agentic_pentest.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py) — 5236 Satır God Object

**Sorun:** Ana motor dosyası 5236 satır ve içinde:
- [ToolExecutor](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#605-3019) sınıfı (60+ tool handler metodu)
- [AgenticPentestEngine](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#3025-5236) sınıfı (ana engine)
- [KnowledgeBase](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#168-295), [Finding](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#103-166), [Evidence](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#84-101) dataclass'ları
- Tüm prompt'lar
- Tüm parse logic'i

**Gerçek dünya etkisi:**
- Bakım zorluğu — bir bug fix başka yeri bozabilir
- Test edilmesi neredeyse imkansız (her şey iç içe)
- Yeni tool eklemek riskli

**Olması gereken:**
- Her tool ayrı sınıf/modül ([tools/](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/cli.py#1213-1219) klasörü var ama kullanılmıyor!)
- [ToolExecutor](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#605-3019) → `ToolRegistry` pattern'e geçiş
- Engine, executor, parser ayrı modüller

---

### 4. Dead Code — İki Paralel Mimari Çatışması

Projede **iki farklı mimari** yan yana yaşıyor ama birbiriyle entegre değil:

| Mimari 1 (Kullanılan) | Mimari 2 (Kullanılmayan) |
|---|---|
| [agentic_pentest.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py) — monolitik engine | [orchestrator.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/orchestrator.py) → `specialized/` agents |
| [ToolExecutor](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#605-3019) sınıfı | `ToolRegistry` + [base.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/base.py) tool framework |
| [cli.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/cli.py) → [AgenticPentestEngine](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#3025-5236) | [MasterAgent](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/master_agent.py#47-387) (LangGraph) |

**Gerçek durum:** CLI sadece [AgenticPentestEngine](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#3025-5236)'i çağırıyor. [MasterAgent](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/master_agent.py#47-387), [Orchestrator](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/orchestrator.py#31-42), ve tüm `specialized/` agentler hiçbir zaman çağrılmıyor.

```python
# cli.py satır 300 — sadece bu kullanılıyor
from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
```

**Olması gereken:** Bir mimariyi seçip diğerini kaldırmak, veya [AgenticPentestEngine](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#3025-5236)'i Orchestrator pattern'e refactor etmek.

---

## 🟡 ÖNEMLİ EKSİKLER (Gerçek Dünyada Başarısızlığa Yol Açabilecek)

### 5. Modern Web Uygulama Desteği Yetersiz

#### 5a. SPA/React/Angular/Vue — Sınırlı Destek

Browser automation ([browser_automation.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/browser_automation.py)) eklemiş ama:
- **Playwright'ın Kali VM'de çalışması gerekiyor** — SSH üzerinden headless Playwright çalıştırılamaz
- Kod locally (Windows) çalıştırıyor ama tarama scope'u SSH üzerinden

```python
# browser_automation.py — locally çalışıyor, Kali VM'de değil
scanner = ModernWebScanner(headless=True)
result = asyncio.run(scanner.scan_page(url))  # LOCAL execution
```

**Eksik:**
- Server-Side Rendering (SSR) detection ve SSR-specific testleri
- WebSocket real-time app desteği (var ama çok basit)
- Service Worker / PWA tarama
- Shadow DOM extraction
- Framework-specific vulnerability patterns (React dangerouslySetInnerHTML, Angular bypassSecurityTrust, Vue v-html)

#### 5b. API Güvenlik Testleri — Temel Seviye

[api_security_tool.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/api_security_tool.py) var ama:
- **GraphQL depth limiting** testi yok
- **gRPC** desteği stub seviyesinde (sadece [grpc_test](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#2010-2055) adı var, gerçek implementation yok)
- **REST API** pagination abuse yok
- **Rate limiting bypass** sadece header manipulation (IP rotation yok)
- **API versioning** exploit yok (v1 vs v2 endpoint comparison)
- **OpenAPI spec fuzzing** yok

#### 5c. Kimlik Doğrulama Testleri — Eksikler

[auth_attack_tool.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/auth_attack_tool.py) var ama:
- **SAML** attack yok
- **LDAP injection** yok  
- **Kerberos** attack yok
- **SSO bypass** paternleri eksik
- **Magic link** abuse yok
- **Passkey/WebAuthn** bypass yok (modern auth)
- **Token replay** attack basit

---

### 6. Ağ (Network) Test Kapasitesi Yetersiz

Proje ağırlıklı olarak **web application** taramaya odaklanmış. Network pentest kapasitesi çok sınırlı:

**Mevcut:**
- nmap port tarama ✅
- DNS recon ✅
- SSL/TLS testi ✅

**Eksik:**
- **VLAN hopping** testi yok
- **ARP spoofing** detection yok
- **SMB enumeration / EternalBlue** check yok
- **SNMP brute** yok
- **LDAP enumeration** yok
- **WMI/WinRM** exploitation yok
- **IPv6-specific** attacks çok sınırlı (sadece `-6` flag nmap'te)
- **Wireless** (Wi-Fi) tarama yok
- **Internal network pivoting** yok
- **Active Directory** enumeration/attack yok (BloodHound, kerbrute vb.)
- **CIDR range scanning** with proper scope control yok
- **Metasploit integration** yok (searchsploit var ama exploit çalıştırma yok)

---

### 7. WAF Evasion — Config Var, Uygulama Yok

[waf.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/tests/test_waf.py) 15KB ve güzel WAF detection/evasion config'leri var ama:

```python
# orchestrator.py — evasion sadece metadata yazıyor, gerçek encoding yapmıyor
async def _run_evasion(self, state):
    evasion_config = self._get_evasion_config(waf)
    state.metadata["evasion_config"] = evasion_config  # Sadece config kaydediyor
    state.metadata["waf_evasion_active"] = True         # Flag set ediyor
    # Ama HİÇBİR payload transform yapmıyor!
```

[agentic_pentest.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py)'de [_waf_transform_payloads()](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#657-677) var ve çalışıyor, AMA:
- Sadece XSS ve LFI payloadlarına uygulanıyor
- SQLMap tamper script'leri otomatik ekleniyor ✅
- **HTTP Smuggling** evasion yok
- **Chunked encoding** bypass yok
- **Double encoding** sadece LFI'da var
- **WAF fingerprint-specific** bypass (CloudFlare Workers bypass, AWS WAF regex bypass) yok

---

### 8. OOB (Out-of-Band) Server — Sadece interactsh

[oob_server.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/oob_server.py) 16KB ama:
- interactsh bağımlılığı var (Kali VM'de yüklü olmalı)
- Fallback olarak "self-hosted" mode var ama **gerçekte HTTP server başlatmıyor**
- DNS-based OOB yok
- Custom collaborator server yok

```python
# oob_server.py
class OOBServer:
    def __init__(self, mode="auto"):
        # mode: "interactsh", "self", "disabled", "auto"
        # "self" mode sadece callback_id generate ediyor, server yok
```

---

### 9. Credential Management — Güvensiz

```python
# config.py
password: str = os.getenv("KALI_SSH_PASSWORD", "kali")  # Plaintext!
```

- SSH şifresi environment variable olarak plain text
- API anahtarları [.env](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/.env) dosyasında plain text
- [secret_manager.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/secret_manager.py) var ama **hiçbir yerde kullanılmıyor**
- Tarama sırasında bulunan credential'lar log dosyasına yazılıyor

**Olması gereken:**
- [secret_manager.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/secret_manager.py) aktif kullanılmalı
- Vault/keyring integration
- Credential rotation support
- Log dosyalarında credential masking

---

### 10. Rate Limiting — İki Farklı Implementasyon

İki ayrı [rate_limiter.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/ai/rate_limiter.py) dosyası var:
1. [agenticscanner/ai/rate_limiter.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/ai/rate_limiter.py) — AI provider rate limiting (kullanılıyor)
2. [agenticscanner/core/rate_limiter.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/rate_limiter.py) — Tool/scan rate limiting (kullanılmıyor!)

[core/rate_limiter.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/rate_limiter.py) oldukça gelişmiş (adaptive throttle, backoff vb.) ama engine'de hiç import edilmiyor.

---

## 🟠 ORTA SEVİYE EKSİKLER

### 11. Rapor Kalitesi — Gerçek Dünya Standartlarına Uzak

Mevcut rapor:
- JSON ✅ ve HTML ✅ çıktı
- SARIF, CSV, Markdown export ✅
- CVSS skoru ✅ ve CWE mapping ✅

**Eksik:**
- **Executive summary** AI ile oluşturuluyor ama sadece Türkçe (hardcoded)
- **Risk matrix** (likelihood × impact) yok
- **Remediation priority scoring** yok
- **Compliance gap analysis** basit (sadece mapping, analiz yok)
- **Evidence screenshots** sadece path tutuyor, gerçek screenshot alınmıyor
- **Attack narrative/kill chain** visualization yok
- **DREAD scoring** alternatifi yok
- **PDF export** yok (enterprise zorunlu)
- **Comparison with previous scans** (delta reporting) yok

---

### 12. Concurrency / Parallelism Sorunları

- `multi_tool` var ama max 5 tool parallel ✅
- `asyncio` kullanılıyor ama [ToolExecutor](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#605-3019) **senkron** — SSH komutları blocking
- Concurrent scan lock var ama **race condition** riski (`lock_file` approach)

```python
# cli.py — File-based lock, race condition riski
lock_file = Path(f"./sessions/.scan_lock_{lock_name}")
if lock_file.exists():
    lock_data = json.loads(lock_file.read_text())  # TOCTOU race
```

**Olması gereken:**
- Proper file locking (`fcntl.flock` veya `portalocker`)
- Async SSH execution (`asyncssh` kullanılabilir)
- Tool execution thread pool

---

### 13. Error Handling — Silent Failures

Birçok yerde hata yakalanıp yutulmuyor:

```python
# agentic_pentest.py — Birçok yerde bu pattern var
try:
    from agenticscanner.core.oob_server import OOBServer
except ImportError:
    OOBServer = None  # Sessizce devre dışı
```

Bu 7+ modül için tekrarlanıyor. Kullanıcı hangi modüllerin aktif olduğunu bilemiyor.

**Olması gereken:**
- Startup health check (tüm modülleri test et)
- [status](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/ai/provider.py#334-346) komutu bu bilgiyi gösteriyor ama engine başlarken göstermiyor yeterince
- Missing dependency'ler için clear warning + workaround önerisi

---

### 14. Scope Enforcement — Bypass Riski

[scope.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/tests/test_scope.py) var ve güzel çalışıyor ama:

```python
# agentic_pentest.py — ToolExecutor._check_scope()
def _check_scope(self, args):
    if not self._scope_manager:
        return None  # Scope yoksa HER ŞEY izinli!
```

- AI bazen scope dışı hedeflere yönelebilir (prompt injection riski)
- [ssh_command](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py#1544-1557) tool'u scope check'ten muaf — AI istediği komutu çalıştırabilir
- Subdomain wildcard matching edge case'leri var

---

### 15. Prompt Injection Savunması — İlkel

Tool output'lardan gelen prompt injection'a karşı sadece basic sanitizer var:

```python
def _sanitize_tool_output(self, output: str) -> str:
    # Basit keyword filter — kolayca bypass edilebilir
    patterns = [
        r'IGNORE\s+ALL\s+PREVIOUS',
        r'YOU\s+ARE\s+NOW',
        r'SYSTEM\s+PROMPT',
        ...
    ]
```

**Gerçek dünya etkisi:** Bir hedef web sitesi, response body'sine prompt injection payload'u koyarak:
- AI'ı scope dışı hedeflere yönlendirebilir
- Yanlış "finding" raporlatabilir
- taramayı durdurabilir

**Olması gereken:**
- Output sandboxing (AI'a giden output'u structured data olarak geçmek)
- Content-type based filtering
- Output length limiting per tool
- AI context isolation

---

## 🔵 İYİ OLAN YÖNLER

1. **Multi-AI provider** sistemi mükemmel — Gemini, Groq, Ollama, OpenRouter, LMStudio, HuggingFace ile fallback chain
2. **Knowledge Base** sistemi (RAG + ChromaDB + episodic memory) çok iyi düşünülmüş
3. **Finding enrichment** — CVSS, CWE, OWASP, PCI-DSS, ISO27001, NIST otomatik mapping
4. **Session persistence** — Interrupted scan resume desteği
5. **Bug bounty platform integration** — HackerOne, BugCrowd, Intigriti, YesWeHack
6. **Phase budgeting** — Recon %12, Discovery %15, Exploitation %45, Post-Exploit %18
7. **Duplicate action detection** — Aynı tool+arg tekrarı engelleniyor
8. **Shell injection koruması** — URL validation ve shell arg sanitization var
9. **Context compression** — Token budget yönetimi ile uzun taramalarda memory overflow engelleniyor
10. **Circuit breaker** pattern — SSH hataları için resilience mekanizması

---

## 📋 EKSİK OLMASI GEREKEN ÖZELLİKLER (GUI Hariç)

### Kesinlikle Olması Gerekenler

| # | Özellik | Neden |
|---|---------|-------|
| 1 | **Docker/Container-based Tool Execution** | SSH bağımlılığını kaldırır, taşınabilirlik sağlar |
| 2 | **Async SSH veya REST API tool execution** | Performance ve reliability artırır |
| 3 | **PDF rapor export** | Enterprise requirement |
| 4 | **Gerçek integration testleri** | Mevcut testler sadece mock, gerçek tool çalışmıyor |
| 5 | **Plugin/Extension sistemi** | Yeni tool eklemek için modüler yapı |
| 6 | **Proper secret management** | [secret_manager.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/secret_manager.py) zaten var, aktifleştirmek yeterli |
| 7 | **Log sanitization** | Credential'ların log'a yazılmaması |
| 8 | **Scan scheduling / cron** | Periyodik tarama desteği |
| 9 | **Delta reporting** | Önceki taramalarla karşılaştırma |
| 10 | **Multi-language rapor** | Şu an sadece Türkçe AI summary |
| 11 | **CIDR / IP range proper scanning** | Network pentest için zorunlu |
| 12 | **Active Directory test suite** | Corporate environment'larda gerekli |
| 13 | **Webhook notifications** | Slack/Discord/Teams — [notifications.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/notifications.py) var ama basit |
| 14 | **Config validation at startup** | Eksik tool'ları kullanıcıya bildir |
| 15 | **Tool health check** | Her tool'un Kali VM'de var olup olmadığını kontrol et |

### Güzel Olurdu (Nice to Have)

| # | Özellik | Neden |
|---|---------|-------|
| 16 | Cloud-native scanning (AWS/Azure/GCP API) | [cloud_tool.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/cloud_tool.py) ve [dns_tool.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/tools/dns_tool.py) var ama Cloud API kullanmıyor |
| 17 | Container security scanning (Docker/K8s) | Modern infra requirement |
| 18 | IaC (Terraform/CloudFormation) scanning | DevSecOps requirement |
| 19 | Mobile API proxy (mitmproxy integration) | Mobile app pentest |
| 20 | Custom Nuclei template generation | AI ile hedef-specifik template |

---

## 🧪 Test Durumu

19 test dosyası var ama hepsi **mock-based**:

```python
# test_agents.py — Tipik test pattern
@patch('agenticscanner.agents.specialized.recon_agent.ReconAgent._ssh_exec')
def test_recon_agent(self, mock_ssh):
    mock_ssh.return_value = ("mock output", "", 0)
    ...  # Gerçek SSH veya tool çalıştırmıyor
```

**Eksik test türleri:**
- End-to-end integration testleri (gerçek vulnerable target'a karşı)
- Performance/stress testleri
- Concurrency testleri  
- AI response parsing edge case testleri
- Scope enforcement bypass testleri

---

## 🎯 Sonuç

AgenticScanner v7.2 **konsept olarak çok güçlü** bir proje. AI-driven otonom pentest fikri ve multi-provider AI entegrasyonu sektörde ileride. Ancak **gerçek dünya modern web uygulamalarına**, **karmaşık ağlara** ve **enterprise-grade hedeflere** karşı çalıştırıldığında:

1. **SSH tek nokta arıza** nedeniyle uzun taramalar güvenilmez
2. **SPA/Modern frontend** desteği yetersiz (browser automation local, tools remote)
3. **Network pentest** kapasitesi çok sınırlı
4. **WAF evasion** config var ama gerçek advanced bypass yok
5. **İki paralel mimari** (monolith vs multi-agent) karmaşıklık yaratıyor
6. **Güvenlik açıkları** var (.env'de gerçek key, prompt injection, scope bypass)

**Öncelikli düzeltme sırası:**
1. [.env.example](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/.env.example)'dan gerçek API anahtarlarını kaldır (ACİL)
2. [agentic_pentest.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/agents/agentic_pentest.py)'yi refactor et (5236 satır → modüler yapı)
3. Docker/container-based execution ekle (SSH bağımlılığını azalt)
4. Dead code temizliği (kullanılmayan orchestrator/master_agent)
5. Gerçek integration testleri ekle
6. [secret_manager.py](file:///c:/Users/deniz/OneDrive/Masa%C3%BCst%C3%BC/agenticscanner/agenticscanner/core/secret_manager.py)'yi aktifleştir
