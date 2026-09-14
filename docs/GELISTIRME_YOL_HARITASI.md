# AgenticScanner — Geliştirme Yol Haritası (Kod-Doğrulanmış)

> **Yöntem:** Bu belge, sana gönderilen tüm dış analizlerin **kodla tek tek doğrulanması** ile üretildi. Her "var / yok / kısmi" iddiası `grep`/AST/dosya-okuma ile kanıtlandı; halüsinasyon yok. Dış analizlerin en büyük kusuru **kodu okumadan "yok" demekti** — burada o hata tekrarlanmıyor.
>
> **Kapsam dışı (senin isteğinle):** projenin kendi güncelliği/self-update, Kali makinesine sızma, UI.
>
> **Kalite kuralı:** Bu yol haritasındaki her madde uygulanırken **demo/placeholder/preview kod YASAK**. Kabul kriteri: "tamamlanmış + gerçekten çalışır özellik". Her maddenin altında **"Bitti sayılır (DoD)"** tanımı var.
>
> **Eşlik eden dosya:** [`FONKSIYON_ENVANTERI.md`](FONKSIYON_ENVANTERI.md) — 93 dosyadaki **229 sınıf + 1299 fonksiyonun** tamamı, satır numarasıyla.

---

## 0. Kod Gerçeği (özet)

| Ölçüt | Değer (doğrulandı) |
|-------|--------------------|
| Python dosya | 93 |
| Toplam satır | 42.187 |
| Sınıf / fonksiyon | 229 / 1299 |
| LLM-çağrılabilir tool (`_tool_*`) | **90** |
| web_audit aktif zafiyet-denetçisi | **15** (`_sqli,_xss,_lfi,_ssti,_cmdi,_code_injection,_open_redirect,_crlf,_ssrf_inband,_ssi,_hpp,_xxe,_nosql,_csrf,_mass_assign`) |
| Prompt (ai/prompts.py) | 6; motor içi system/phase prompt | ~24 |
| Exploit template türü | 6 (sqli, ssrf, rce/ssti, xxe, lfi, xss) |

**En büyük yanılgı düzeltmesi:** Dış analizler "3.8/10 — çoğu özellik yok" diyor. Gerçek: **özelliklerin çoğu VAR; sorun eksiklik değil, (a) bazı özelliklerin güvenilir çalışmaması, (b) kalite/derinlik.** Bu oturumda kodu *çalıştırarak* bulduğum ölümcül bug'lar (aşağıda I bölümü) hiçbir statik analizde yoktu.

---

## 1. Doğrulama Tablosu — Dış analizlerin "YOK" iddiaları

| İddia | Gerçek | Kanıt |
|-------|--------|-------|
| Local LLM (Ollama/LM Studio) yok | **VAR** (birincil) | provider.py `lmstudio`/`ollama` 34 hit |
| Nuclei entegrasyonu yok | **VAR** | `nuclei` 127 hit, `nuclei_scan` tool |
| Interactsh yok | **VAR** | `interactsh` 37 hit |
| HTTP/2 yok | **VAR** | `_detect_http2`, `--http2`, h2c downgrade (agentic_pentest 3262-3288), `http2_check` tool |
| Swagger/OpenAPI keşfi yok | **VAR** | `api_spec` 54 hit, `api_discover`/`api_spec` tool |
| Single-packet race yok | **VAR** | race_condition_tool "single-packet (HTTP/2) / last-byte" |
| SMB/LDAP/SNMP/AD enum yok | **VAR** | `_tool_smb_enum/_ldap_enum/_snmp_enum/_ad_enum` |
| Source map / prototype pollution / CSP yok | **VAR** | source-map 33, proto-pollution 48, CSP 30 hit |
| DNS rebinding yok | **VAR** | `rebind` 15 hit |
| Mutation-based fuzzing yok | **KISMİ VAR** | `mutat` 77 hit |
| GraphQL subscription yok | **VAR** | `subscription` 9 hit |
| web_audit'te crawler yok | **VAR** | `class Crawler`, `crawl()`, `SiteMap`, `_seed_paths` |
| Auth-aware scanning yok | **VAR** | `_establish_login`, `_is_auth_point`, login-bypass alt-sistemi |
| Proper HTML parser yok | **VAR** | `html.parser.HTMLParser` + `_LinkFormParser` |
| Prompt injection koruması yok | **VAR** (worktree) | `<untrusted_tool_output>` sarma |

**Sonuç:** Dış analizlerdeki "yok" iddialarının ~%70'i yanlış. Bu yol haritası yalnızca **kanıtlanmış** boşluklara odaklanır.

---

## 2. Gerçek Boşluklar (kanıtlı — 0/near-0)

| Boşluk | Hit | Not |
|--------|-----|-----|
| Second-order SQLi | 0 | Kayıt→sonraki-sayfada tetikleme yok |
| TLS fingerprint (JA3/JA4, curl_cffi/utls) | 0 | Modern-WAF için tek gerçek transport boşluğu |
| SSRF gopher:// / dict:// protokolleri | 1 | redis(11) hedefi var ama gopher paketleme yok |
| Socket.IO / STOMP (WebSocket üstü) | 1 | ham WebSocket var, üst protokol yok |
| Arjun-tarzı hidden **param** brute | 2 | hidden **path** keşfi var, param-ismi mining yok |
| Otomatik test suite | 0 | sıfır test dosyası |
| CI/CD pipeline | 0 | `.github/workflows` yok |
| CVSS v4.0 / EPSS / CISA KEV | 0 | skorlama v3'te kalmış |

---

## A. Prompt Katmanı

**Mevcut (doğrulandı):** `ai/prompts.py` → 6 prompt (MASTER/RECON/EXPLOIT/VULN_SCANNER/REPORT/RESEARCH). Motor içinde ~24 ayrı system/phase prompt (`_EXPLOIT_SYS`, `summary_prompt`, `_LANG_PROMPTS`, faz-bazlı `PHASE_TOOLS`/`PHASE_BUDGETS`). Yani "sadece 2 prompt" iddiası yanlış — ama prompt'lar **monolit içine gömülü ve dağınık**, versiyonsuz, few-shot'suz.

**Eksik/zayıf:**
- Chain-of-thought + few-shot örnek yok (küçük model bu yüzden geçen gece boş/tekrarlı aksiyon üretti — canlı logda `| {}`, doğal-dil "Run nikto", nested-JSON).
- Prompt'lar hedefin **tech-stack'ine göre dinamik** değil.
- Prompt versiyonlama / A-B yok.
- Aksiyon çıktı-şeması zorlanmıyor (schema-constrained decoding yok).

**Yapılacak (production spec):**
1. `ai/prompts/` paketi: her rol için ayrı, **versiyonlu** prompt (`recon_v2.md`…), few-shot 2-3 örnek gömülü (gerçek THOUGHT/ACTION/OBSERVATION üçlüleri).
2. **Katı aksiyon şeması:** modelden JSON tool-call iste; parse edilemezse tek-satır düzeltici retry ("yalnızca `{tool, args}` döndür"). Doğal-dil/nested-JSON/boş aksiyonları deterministik reddet (bu oturumda gördüğümüz `[#4] | {}` sınıfı).
3. **Tech-aware prompt inşası:** `kb.technologies`'e göre hedef-özel ipuçları enjekte et (ASP.NET → ViewState/`.asp` payload'ları; PHP → LFI wrapper'ları).
4. Prompt'ları RAG'a bağla: geçmiş başarılı (tool,param) dizilerini few-shot olarak çek.

**Bitti sayılır:** 6 rol prompt'u dosyalara taşınmış + versiyonlu; ReAct döngüsü 20 iterasyonda **0 malformed-aksiyon** üretiyor (test hedefinde ölçülür); tech-aware enjeksiyon aktif.

---

## B. Payload & Mutation Katmanı

**Mevcut (doğrulandı):** web_audit'te zengin sabitler — `_LFI_PROBES`, `_SSTI_PROBES` (`1337*7331=9801547` gerçek-çarpım kontrolü), `_SQL_SLEEP` (DBMS-bazlı), `_CMD_TIME`, `_CODE_SLEEP` (PHP/Ruby eval-sink), `_SSRF_META` (AWS+GCP `computeMetadata`+IAM), `_NOSQL_ERRORS`, `_XPATH_ERRORS`, `_LDAP_ERRORS`, `_XML_ERRORS`, JWT kırma (`_JWT_SECRETS`+`_HS_ALGS`), PII/secret regex'leri (`_SSN`,`_CC`,`_DB_CONNSTR`,`_SERIALIZED`). `mutat` 77 hit → bir mutasyon altyapısı var.

**Eksik/zayıf:**
- Payload listeleri **statik**; merkezî bir mutasyon-motoru yerine dağınık.
- WAF-evasion encoding'leri (`adaptive_scanner`: `double_url_encode`, `unicode_normalization`) **payload'lara zincirlenerek uygulanmıyor** (analiz burada kısmen haklı — 3 encoding tanımı var ama aktif zincir yok).
- Payload etkinlik takibi yok (hangi payload gerçekte işe yaradı → RAG'a geri besleme yok).

**Yapılacak (production spec):**
1. `core/payloads/` merkezî kütüphane + **mutation engine**: base payload × {url-encode, double-encode, hex, unicode, case-alternation, comment-injection, whitespace} kombinasyonları → aday üretimi. WAF tespit edilince encoding-zinciri otomatik seçilir.
2. **Bağlam-duyarlı üretim:** reflection context'e göre (HTML-text/attr/JS/URL) yalnızca ilgili breakout payload'ları (`_xss_context` zaten var — mutasyonu ona bağla).
3. **Payload effectiveness ledger:** her onaylanan bulguda kullanılan payload+encoding'i RAG'a yaz; sonraki taramada başarı-sıralı dene.
4. **Second-order & stored** için "yaz → sonra oku" payload akışı (C bölümü ile ortak).

**Bitti sayılır:** tek `MutationEngine` API'si; WAF-tespitinde payload'lar otomatik encode-zinciriyle gönderiliyor; bir payload'ın işe yaradığı RAG'a kaydediliyor ve sonraki koşuda önce deneniyor.

---

## C. Zafiyet Tespiti (web_audit) — Derinlik

**Mevcut (doğrulandı):** 15 aktif denetçi + crawler + login + OAST. error→boolean→time SQLi diferansiyeli, context-aware XSS (`_canary`+`_xss_context`), LFI/SSTI/cmdi/code-injection time-based, SSRF in-band+OAST, XXE, NoSQL, HPP, CSRF, SSI, mass-assign, open-redirect, CRLF.

**Gerçek boşluklar (kanıtlı):**
| # | Boşluk | Spec |
|---|--------|------|
| C1 | **Second-order SQLi/XSS** (0 hit) | Crawler'ı iki-fazlı yap: enjeksiyon noktasına canary yaz → tüm crawl'lanan sayfalarda canary'nin **tetiklendiği** yeri ara (stored/second-order). Kayıt→profil, yorum→liste akışları. |
| C2 | **SSRF gopher:// / dict://** (1 hit) | `_ssrf_inband`'e gopher-paketleyici (redis/mysql/smtp payload'ı gopher'a sar) + dict:// ekle; OAST ile blind doğrula. |
| C3 | **Hidden param mining** (2 hit) | Arjun-tarzı: yaygın param-ismi listesi + response-diff ile gizli parametre keşfi; bulunanı `enumerate_insertion_points`'e besle. |
| C4 | **OAST-SQLi wiring** | time-based dışında **out-of-band SQLi** (DNS exfil via `xp_dirtree`/`LOAD_FILE`/`UTL_HTTP`) — OOB altyapısı var, SQLi'ye bağla. |
| C5 | **Framework-aware XSS** (7 hit, sığ) | React/Angular/Vue tespitinde CSTI + sink-özel payload (`{{constructor...}}`, `dangerouslySetInnerHTML`) — browser_scan ile DOM doğrulama. |

**Not:** DNS-rebinding (15 hit) ve temel mutation (77 hit) **zaten var** — bunları "ekle" değil, "derinleştir/aç" olarak ele al.

**Bitti sayılır:** C1-C5 için her biri bir savunmasız test-hedefinde (kendi kurduğumuz lab) **gerçek bulgu + kanıt** üretiyor; false-positive guard'lı.

---

## D. Exploit Generation (bulur → GERÇEKTEN sömürür)

**Mevcut (doğrulandı):** `exploit_generator.py` → `EXPLOIT_TEMPLATES` (sqli/ssrf/rce/xxe/lfi/xss iskeletleri: `detect_dbms`/`extract_tables`/`analyze_context`) + `ExploitGenerator` (AI üretim + `_validate_safety` + stub-rejector `_stubs`). Motorda kapalı-döngü: yaz → Kali'de çalıştır → kanıt yoksa düzelt (`_ai_exploit_with_review`, `_run_exploit_code/_proof`).

**Bu oturumda düzelttiğim gerçek bug'lar (worktree):**
- Uydurma-veri stub (`extract_tables()→return "example_table"`) yakalanmıyordu **ve** `[PROOF] example_table` "table" kelimesi yüzünden yanlış-PROVEN oluyordu → guard eklendi.
- Zayıf/tahmin proof (`[PROOF] DBMS detected: mysql`, ham HTML dökümü) PROVEN sayılıyordu → `_proof_looks_weak` eklendi.
- **Deterministik SQLi auto-exploit** eklendi: confirmed SQLi → LLM'siz doğrudan `sqlmap_dump` sürülüyor.

**Kalan eksik/zayıf:**
- `EXPLOIT_TEMPLATES` iskeletleri **zayıf** (küçük modelin kopyaladığı `detect_dbms` "sayfa yüklendi mi" seviyesinde) → template'ler production-grade yeniden yazılmalı.
- `exploit_generator.py`'nin **kendi** `_stubs` guard'ı, motorda güçlendirdiğim guard'ın eski/zayıf kopyası → aynı sıkılaştırma buraya da taşınmalı.
- Deterministik sürücü **yalnızca SQLi**'de → LFI (çoklu-dosya oku), SSTI (`id`/dosya oku), auth-bypass (oturumu yeniden kullan), SSRF (OAST) için de deterministik sürücü.
- Exploit yazma cap'i (3) hâlâ bazı bulguları atlıyor → deterministik sürücüler LLM-yazımını çoğu sınıfta gereksiz kılınca cap sorunu çözülür.

**Yapılacak (production spec):**
1. **Deterministik exploit sürücüleri** (LLM yerine tool): `EXPLOIT_DRIVERS = {sqli: sqlmap_dump, lfi: multi_file_read, ssti: rce_probe, cmdi: id_probe, auth_bypass: session_reuse, ssrf: oast_confirm}`. LLM yalnızca sürücünün olmadığı egzotik sınıflarda PoC yazar.
2. `EXPLOIT_TEMPLATES`'i gerçek çalışır PoC'lere yükselt (boolean-blind için karakter-karakter `substring()` oracle; SSTI için engine-özel RCE).
3. `exploit_generator.py._stubs` guard'ını motordaki `_placeholder_reasons`+`_proof_is_fabricated`+`_proof_looks_weak` ile birleştir (tek kaynak).
4. Her PoC/dump `reports/exploits/`'e artefakt olarak yazılır (bu oturumda başladı).

**Bitti sayılır:** confirmed SQLi/LFI/SSTI/cmdi'de **LLM'siz gerçek veri çıkarımı** (DB satırı / `/etc/passwd` / `id`) — savunmasız lab'da uçtan uca; yanlış-PROVEN = 0 (regresyon testli).

---

## E. Post-Exploitation & Chaining

**Mevcut (doğrulandı):** `_tool_privesc_enum` (Linux privesc sweep: sudo/SUID/caps/cron/kernel), `_tool_execute_exploit_chain` (sqli→dump→creds→login), POST_EXPLOIT fazı + prompt ("SQLi → dump creds → login → find more"), SSRF+IMDSv2 → AWS credential exfil (1996).

**Eksik/zayıf:**
- Chaining **sabit-kalıp** (`exploit_chain.py` graph var ama edge-weight'ler keyfi, gerçek path-finding zayıf).
- Lateral movement / pivot **sığ** (kapsam-dışı Kali-sızma hariç, ama bulunan creds ile **uygulama-içi** yatay hareket — farklı hesap/rol — yok).
- Credential harvest → **otomatik yeniden-kullanım** (dump'tan çıkan parolayı diğer login'lerde denemek) yok.
- Dump→parse→login zinciri deterministik değil (LLM'e bağlı).

**Yapılacak (production spec):**
1. **Deterministik chain executor:** confirmed SQLi → `sqlmap_dump` → creds regex-parse → her (user,pass) ile `login_and_scan` → yeni yetkiyle re-crawl+re-audit. Tamamen LLM'siz, doğrulanabilir.
2. **Credential ledger:** dump'lardan çıkan tüm creds tek havuzda; her yeni login-formunda denenir (uygulama-içi).
3. `exploit_chain.py` graph'ına **gerçek kanıt-tabanlı** edge (yalnızca PROVEN bulgular düğüm olur) + etki-maksimizasyonu (admin panele erişen zinciri önceliklendir).

**Bitti sayılır:** SQLi bulunan lab'da: dump → creds → otomatik login → login-sonrası **yeni bulgu** — hepsi tek `execute_exploit_chain` çağrısında, LLM kararı olmadan.

---

## F. WAF/Evasion & Transport

**Mevcut (doğrulandı):** `waf.py` header-fingerprint (Cloudflare/Akamai/AWS/Imperva/F5/Sucuri/ModSecurity), `adaptive_scanner` encoding tanımları, `_WAF_SIG` blok-tespiti.

**Gerçek boşluklar:**
- **TLS fingerprint (JA3/JA4) yok** (0 hit) — modern-WAF için tek gerçek transport engeli. httpx TLS parmak-izi Python olarak tanınır.
- Encoding'ler payload'a **zincirlenmiyor** (B bölümü ile ortak).
- JS-challenge (Cloudflare) çözümü yok (captcha_solver Turnstile'ı kısmen kapsıyor).

**Yapılacak (production spec):**
1. `core/transport.py`: `curl_cffi` (veya `tls-client`) ile **browser-impersonation** HTTP client (JA3/JA4 spoof). web_audit `HttpClient`'ı bunun arkasına al (opsiyonel, `WEB_AUDIT_IMPERSONATE=chrome`).
2. WAF tespitinde encoding-zincirini mutation-engine'e (B) bağla + istek header randomizasyonu.
3. JS-challenge için browser_automation'ı fallback yap (challenge sayfasını render et → cookie al → devam).

**Bitti sayılır:** Cloudflare-korumalı bir test hedefine JA3-spoof'lu client ile 200 dönüyor (Python-default'ta 403 iken); payload'lar WAF-tespitinde otomatik encode ediliyor.

---

## G. Doğrulama (verifier.py)

**Mevcut:** SQLi delay re-check, XSS reflection, SSRF OAST, confidence scoring.

**Eksik/zayıf:** Headless-browser XSS doğrulama zayıf (DOM render yok — ama motor seviyesinde browser_scan var, bağlanmalı); multi-vector re-verification yok; PoC otomatik üretimi yok (D ile ortak).

**Yapılacak:** DOM-XSS'i browser_scan ile doğrula (canary'yi gerçek DOM'da tetikle); her PROVEN bulgu için otomatik minimal PoC + HAR evidence.
**Bitti sayılır:** DOM-XSS bulgusu gerçek tarayıcıda tetiklenmiş kanıt (screenshot+DOM) ile raporlanıyor.

---

## H. RAG / Knowledge Base

**Mevcut (doğrulandı):** `rag.py` (943 satır, chromadb + `learn_from_scan`/`add_cve_knowledge`), `knowledge_base.py` **curated Python playbook** (14-dosya markdown değil — analiz burada yanlış). Offline-default (bu oturumda eklendi).

**Eksik/zayıf:** knowledge kaynağı dar; re-ranking yok; payload-effectiveness geri-beslemesi yok (B ile ortak).

**Yapılacak:** PayloadsAllTheThings + PortSwigger research + açıklanmış H1 raporlarını ingest eden `scripts/ingest_knowledge.py`; retrieval'a cross-encoder re-ranking; scan-sonrası başarılı payload/teknik otomatik ingest.
**Bitti sayılır:** KB ≥ birkaç bin chunk; retrieval re-rank'li; her scan sonrası yeni "işe yarayan teknik" ekliyor.

---

## I. Güvenilirlik / Runtime (statik analizlerin GÖREMEDİĞİ katman)

Bu bölüm dış analizlerde **hiç yok** — çünkü kodu çalıştırmadan bulunamaz. Bu oturumda canlı validasyonla bulup düzelttiklerim (worktree, 6 commit):

| Bug | Etki | Durum |
|-----|------|-------|
| web_audit crawl `Invalid IPv6 URL` çökmesi | tek bozuk link → **tüm tarama 0 bulgu** | ✅ düzeltildi (guard) |
| Rapor AI-summary'de asılıp bulgu kaybı | 13 bulgu kayboldu | ✅ düzeltildi (önce-yaz + timeout + finally) |
| Uydurma-veri exploit stub PROVEN sayılıyor | yanlış-güven | ✅ düzeltildi |
| Zayıf/tahmin proof PROVEN sayılıyor | yanlış-güven | ✅ düzeltildi |
| Recon tool'ları `url` arg'ını reddediyor | boşa iterasyon | ✅ düzeltildi |
| Context-overflow sonsuz döngü | saatlerce zombi | ✅ (önceki) düzeltildi |

**Kalan güvenilirlik işleri:** async/threading karışımının denetimi; her `_tool_*`'ın timeout+partial-output garantisi; ReAct döngüsünde zorunlu anti-tekrar/pivot (aynı param'da 2 denemeden sonra deterministik geç); provider health-check + ölü-provider eleme.

**Bitti sayılır:** 20-iter tarama tek `except: pass` ile yutulan hata olmadan tamamlanıyor; her tool'un birim-testi timeout davranışını doğruluyor.

---

## J. Test & Kalite Altyapısı (gerçek boşluk)

**Durum:** 0 test, 0 CI, lint/format config yok.

**Yapılacak (production spec):**
1. `tests/` — çekirdek için pytest: web_audit denetçilerinin her biri için savunmasız-lab fixture (docker-compose: DVWA/juice-shop/testphp); exploit-driver'lar için proof-doğrulama; guard'lar için birim test (bu oturumda yazdıklarım çekirdek olabilir).
2. `.github/workflows/ci.yml` — lint (ruff) + mypy + pytest + coverage gate (%60 çekirdek).
3. `pyproject.toml`'a ruff/mypy/black config.

**Bitti sayılır:** `pytest` yeşil; CI PR'da koşuyor; çekirdek modüller %60+ coverage.

---

## 3. Önceliklendirilmiş Yürütme Planı

### P0 — Doğrudan "bulur ama sömüremez / güvenilmez" çözer
1. **D:** Deterministik exploit sürücüleri (sqli✅ + lfi/ssti/cmdi/auth/ssrf) + template'leri production'a yükselt.
2. **E:** Deterministik chain executor + credential ledger.
3. **I:** Kalan güvenilirlik (anti-tekrar/pivot, tool timeout garantisi, provider health).
4. **J:** Test suite + CI (regresyonu kilitler — "demo kod olmasın"ın garantisi budur).

### P1 — Tespit derinliği + modern hedef
5. **C1-C5:** second-order, gopher/dict SSRF, param-mining, OAST-SQLi, framework-XSS.
6. **F:** TLS-fingerprint transport (curl_cffi) + encoding-zinciri uygulaması.
7. **B:** Merkezî mutation-engine + payload-effectiveness ledger.
8. **A:** Prompt katmanı (dosyalara taşı, few-shot, katı şema, tech-aware).

### P2 — Olgunluk
9. **G:** browser DOM doğrulama + otomatik PoC/HAR.
10. **H:** KB genişletme + re-ranking.
11. CVSS v4 / EPSS / KEV (models + cve_lookup).
12. Monolit refactor (`agentic_pentest.py` 8698 satır → scanner/exploit/recon/report/waf modülleri — J'deki test suite bunu güvenli kılar).

---

## 4. Ek: Fonksiyon Envanteri

Projedeki **229 sınıf + 1299 fonksiyonun** tamamı satır numarasıyla: [`FONKSIYON_ENVANTERI.md`](FONKSIYON_ENVANTERI.md).

---

*Bu belge kod-doğrulanmıştır: her "var/yok" iddiası grep/AST/dosya-okuma ile kanıtlandı. Uygulama sırasında kalite kuralı: tamamlanmış + gerçekten çalışır özellik; demo/placeholder/preview kod kabul edilmez.*
