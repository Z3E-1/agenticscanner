# AgenticScanner — Mimari & Klasör Rehberi (geliştiriciler için)

Bu belge, projeye yeni bakan bir geliştiricinin **kodun nerede olduğunu** ve **nasıl eklendiğini** 5 dakikada anlaması içindir. (2026-09 yapı refactoru sonrası.)

## İki-katmanlı tasarım

```
             cli.py  →  AgenticPentestEngine.run()
                              │
   ┌──────────────────────────┼───────────────────────────┐
   │ 1) DETERMİNİSTİK KATMAN   │  2) AI KATMANI (ReAct)     │
   │    (LLM'siz, güvenilir)   │     (ince orkestratör)     │
   │  • web_audit autorun      │  • THOUGHT/ACTION/INPUT    │
   │  • deterministik sömürü   │  • 90 _tool_* çağırır      │
   │    sürücüleri + login-chain│  • provider'lar ölse bile │
   └──────────────────────────┴────  1. katman iş yapar ───┘
```
**Anahtar ilke:** bulma + sömürü **deterministik** yollarla olur; AI loop yalnızca ekstra orkestrasyon. Tüm AI-provider'lar ölse bile web_audit + sürücüler bulgu üretip impact kanıtlar.

## Klasör haritası — ne nerede

| Paket | Sorumluluk | Anahtar dosyalar |
|-------|-----------|------------------|
| `agents/` | **AI motoru** (eski 9.6k-satır monolit, bölünmüş) | aşağıda ⬇ |
| `ai/` | LLM provider soyutlaması | `provider.py` (çok-provider + fallback), `rate_limiter.py` |
| `scanners/` | **Deterministik güvenlik taraması** | `web_audit.py` (Burp-class: crawl→passive→active→OAST), `waf.py`, `payload_mutations.py` (WAF-evasion), `verifier.py`, `exploit_generator.py`, `exploit_chain.py`, `adaptive_scanner.py` |
| `intel/` | Bilgi & CVE & bellek | `rag.py` (chromadb), `memory.py`, `knowledge_base.py`, `vuln_db.py`, `cve_lookup.py` |
| `reporting/` | Çıktı & rapor | `exporter.py` (JSON/CSV/MD/HTML/SARIF), `bounty_report.py`, `delta_report.py`, `notifications.py` |
| `infra/` | Operasyonel altyapı | `ssh_executor.py`, `oob_server.py` (OAST), `robustness.py`, `rate_limiter.py`, `secret_manager.py`, `scope.py`, `scan_control.py`, `structured_logger.py`, `context_compressor.py`, `token_manager.py`, `captcha_solver.py`, `deduplicator.py`, `pipeline.py` |
| `platforms/` | Bug-bounty platform API'leri | `hackerone.py`, `bugcrowd.py`, `scope_resolver.py`, `report_submitter.py` |
| `tools/` | (Alt-seviye tool framework — çoğu engine'in `_tool_*`'ıyla çakışıyor; bkz. dead_code notu) | — |

## `agents/` — bölünmüş motor

Eski `agentic_pentest.py` (9675 satır, 2 dev sınıf) davranış-birebir 4 modüle bölündü:

| Dosya | İçerik |
|-------|--------|
| `_agp_common.py` | import'lar, `ScanPhase`/`PHASE_TOOLS`, sabitler, helper fn'ler (ortak preamble). Diğer ikisi `from ._agp_common import *` yapar. |
| `_tool_executor.py` | `class ToolExecutor` — **90+ `_tool_*` metodu** (Kali/SSH tool sarmalayıcıları). |
| `_engine.py` | `class AgenticPentestEngine(ExploitationMixin)` — ReAct döngüsü, bilgi tabanı, CVE, supervisor, raporlama. |
| `_engine_exploitation.py` | `class ExploitationMixin` — **deterministik sömürü**: `_drive_{lfi,cmdi,ssti,ssrf}`, `_auto_exploit_*`, exploit-gen (`_run_exploit_*`), proof-guard'lar (`_proof_looks_weak`/`_proof_is_fabricated`), credential ledger (`_harvest_credentials`), auth-bypass login-chain (`_local_login`/`_auto_chain_login`). |
| `agentic_pentest.py` | 13-satır **geriye-uyumluluk shim'i** — `from agenticscanner.agents.agentic_pentest import AgenticPentestEngine, ToolExecutor` hâlâ çalışır. |
| `base_agent.py`, `models.py`, `replanner.py` | temel sınıf, `Finding` veri modeli, plan-revize. |

## "Nasıl X eklerim"

- **Yeni bir Kali tool'u** → `_tool_executor.py`'a `def _tool_<isim>(self, args)` ekle (döner: `(ok, output)`). Motor otomatik keşfeder (`_tool_` öneki).
- **Yeni bir zafiyet tespiti** → `scanners/web_audit.py` `ActiveAuditor`'a `async def _<vuln>(self, ip, base)` ekle (döner: `list[WebFinding]`).
- **Yeni bir deterministik sömürü sürücüsü** → `_engine_exploitation.py`'a `_drive_<cat>` ekle, `_auto_exploit_confirmed_rce`'nin dispatch'ine bağla + `_EXP_FAMILY`'e kategori ekle. Proof yalnızca somut artefaktla (`_proof_looks_weak`'ten geçmeli).
- **Yeni WAF-evasion encoding'i** → `scanners/payload_mutations.py` `_TECHNIQUES`'e ekle.

## `dead_code/` (kök, paket değil)
cli.py'den ulaşılamaz olduğu import-BFS ile kanıtlanan 25 modül — **silinmedi, taşındı**, ileride değerlendirilecek. Detay: `dead_code/DEAD_CODE.md`. Eski agent mimarisi (master/crew/orchestrator/react/specialized/modules), bağlanmamış core özellikleri, duplicate tool sınıfları.

## Test & CI
- `pytest tests/` — 40 test (guard'lar, payload-url, harvest, form-parser, param-mining, stored-XSS, WAF-evasion, ReAct parser).
- `.github/workflows/ci.yml` — her push/PR'da testleri koşar (HF offline, SSH off).

## Referanslar
- Tam fonksiyon envanteri: [`FONKSIYON_ENVANTERI.md`](FONKSIYON_ENVANTERI.md)
- Geliştirme yol haritası: [`GELISTIRME_YOL_HARITASI.md`](GELISTIRME_YOL_HARITASI.md)
