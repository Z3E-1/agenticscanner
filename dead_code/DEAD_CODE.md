# Dead Code — İnceleme Bekleyen Modüller

> **Bunlar SİLİNMEDİ, buraya taşındı.** Her biri `cli.py` entry-point'inden import-BFS ile
> **ulaşılamaz** (canlı bir taramada asla çalışmıyor) olduğu kanıtlandı — yani kaldırılması çalışan
> hiçbir şeyi bozmadı (40 test yeşil kaldı). İleride değerlendirilecek; iyi olanlar tekrar bağlanacak.
>
> **Doğrulama yöntemi:** `agenticscanner.cli` + `agenticscanner.__init__`'ten import grafiği BFS
> (relative-import çözümlü). Ulaşılamayan 25 modül. Ayrıca her biri için "0 canlı importer" grep ile teyit edildi.
>
> **Geri getirme:** ilgili dosyayı `dead_code/<paket>/x.py` → `agenticscanner/<paket>/x.py` taşı,
> onu kullanan çağrı noktasını (aşağıda "bağlanacağı yer") ekle, `pytest` çalıştır.

---

## 1. Eski agent mimarisi ("Architecture 2") — `AgenticPentestEngine` tarafından SÜPERSEDE edildi

`agents/specialized/__init__.py`'nin kendi docstring'i şöyle diyordu:
> *"These agents are part of Architecture 2 (Orchestrator pipeline) and are NOT wired to the CLI. The CLI exclusively uses `AgenticPentestEngine`."*

Yani bu **kasıtlı olarak terk edilmiş** ikinci bir mimari. Canlı motor (`agents/agentic_pentest.py`) recon/exploit/verify/report'un hepsini kendi içinde yapıyor.

| Dosya | Ne işe yarıyordu | Değerlendirme |
|-------|------------------|---------------|
| `agents/master_agent.py` | Eski orkestrasyon (recon→exploit→verify→report), `modules/`'ü sürüyordu | Engine'in `run()` döngüsü bunu değiştirdi. Muhtemelen kalıcı ölü. |
| `agents/orchestrator.py` | Alt-seviye task queue/worker | Engine tek-döngü ReAct kullanıyor. |
| `agents/crew_agent.py` | CrewAI-benzeri çoklu-agent (gerçek CrewAI değil) | Delegation/consensus yok; terk edilmiş. |
| `agents/react_agent.py` | Ayrı ReAct implementasyonu | Engine'in kendi ReAct döngüsü var. |
| `agents/approval.py` | Yüksek-riskli işlem onayı (CLI) | Engine'de `_control`/scan_control var; bu bağlı değil. Onay mantığı iyi olabilir — ileride engine'e taşınabilir. |
| `agents/specialized/recon_agent.py` | Uzman recon agent'ı | Engine'in recon autorun'ı + `_tool_recon_async` değiştirdi. |
| `agents/specialized/exploit_agent.py` | Uzman exploit agent'ı | Engine'in **deterministik sömürü sürücüleri** (`_auto_exploit_*`, `_drive_*`) değiştirdi. |
| `agents/specialized/verification_agent.py` | Bulgu doğrulama agent'ı | Engine `_run_exploit_proof` + `_proof_looks_weak` kullanıyor. |
| `agents/specialized/report_agent.py` | Rapor agent'ı | Engine'in `_generate_report`'u değiştirdi. |
| `modules/recon.py`, `modules/exploit.py`, `modules/report.py` | `master_agent`'ın çağırdığı alt-fonksiyonlar | Sadece `master_agent` import ediyordu (o da ölü). |
| `ai/prompts.py` | 6 rol-prompt'u (MASTER/RECON/EXPLOIT/VULN_SCANNER/REPORT/RESEARCH) | Sadece ölü specialized agent'lar kullanıyordu. Engine kendi inline prompt'larını kullanıyor. **NOT:** prompt-katmanı iyileştirmesi yapılırsa buradaki few-shot içerik başlangıç noktası olabilir. |

---

## 2. Bağlanmamış `core/` özellikleri — yazılmış ama hiçbir yere bağlı değil

| Dosya | Ne işe yarıyordu | İleride bağlanabilir mi? |
|-------|------------------|--------------------------|
| `core/compliance.py` | OWASP/PCI/HIPAA/GDPR eşleme | **Dikkat:** kullanılan `get_compliance_summary` aslında `core/vuln_db.py`'de. Bu dosya onun eski/ayrı kopyası — muhtemelen tam ölü. |
| `core/cicd.py` | GitHub Actions/GitLab CI + SARIF upload | Evet — bir `agenticscanner ci` komutu eklenirse bağlanır. |
| `core/evaluation.py` | Precision/recall/F1 (ground-truth'lu) | Evet — bir benchmark/eval komutu için. |
| `core/proxy_rotation.py` | HTTP proxy rotasyonu (round-robin/health) | Evet — web_audit `HttpClient`'a proxy-rotasyonu eklenirse. |
| `core/sandbox.py` | Docker/subprocess izolasyonlu kod çalıştırma | Exploit-PoC çalıştırma şu an Kali-SSH'ta; sandbox güvenli-yerel çalıştırma için bağlanabilir. |
| `core/state_manager.py` | SQLite tarama-durumu | Engine `core/memory.py` (JSON session) kullanıyor; SQLite'a geçilirse. |

---

## 3. Bağlanmamış platform istemcileri

| Dosya | Not |
|-------|-----|
| `platforms/intigriti.py` | `platforms/__init__` sadece HackerOne+BugCrowd export ediyor. Intigriti bağlanmak istenirse `report_submitter`'a eklenir. |
| `platforms/yeswehack.py` | Aynı — JWT auth'u güncelse bağlanabilir. |

---

## 4. Duplicate tool sınıfları — engine'in `_tool_*` metotları zaten var

Bunlar `tools/` dizinindeki BaseTool-sınıfı sürümler; canlı engine aynı işi kendi metoduyla yapıyor:

| Dosya | Engine'deki canlı karşılığı |
|-------|------------------------------|
| `tools/graphql_tool.py` | `_tool_graphql_test` |
| `tools/websocket_tool.py` | `_tool_websocket_test` |
| `tools/cloud_tool.py` | `_tool_cloud_enum` |
| `tools/passive_intel.py` | (Shodan/Censys — `_tool_shodan_search` kısmen) |

> **Daha geniş not:** `tools/` dizininin TAMAMI (registry + BaseTool framework) büyük ölçüde engine'in
> 90 `_tool_*` metoduyla çakışıyor. Bu 4'ü kesin ölü; kalan `tools/*` sınıfları `tools/__init__` tarafından
> import edilse de çoğu çağrılmıyor. Tools-katmanı tekilleştirmesi ayrı bir refactor konusu.

---

*Üretildi: proje-yapı-refactoru Faz 1-3. Doğrulama: import-BFS + grep, kod-temelli.*
