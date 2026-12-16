# AgenticScanner — Proje Ana Kılavuzu ve Geriye Dönük Çalışma Defteri

> **Amaç:** Farklı AI modelleri veya yeni oturumlar, projeyi yeniden analiz etmek zorunda kalmadan mevcut durumu anlasın; yapılmış işleri kontrol edebilsin ve kalan işleri aynı disiplinle sürdürebilsin.
>
> **Kapsam:** `docs/` altındaki 19 Markdown belgesinin birleştirilmiş ve sınıflandırılmış özetidir. Kaynak kod, canlı hedef, test veya çalışma zamanı bu birleştirme sırasında ayrıca doğrulanmamıştır. Buradaki “yapıldı” ifadeleri **belgelerde kayıtlı durumdur**, bağımsız doğrulama iddiası değildir.
>
> **Ana durum kaynakları:** Güncel tanım ve kanıt için `CAPABILITY_STATUS.md` ve `capability_evidence.json`; destek seviyeleri için `SUPPORT_MATRIX.md`; tarihsel kararlar için ilgili özel belgeler kullanılmalıdır.
>
> **Yalın ürün yönü ve güncel durum:** Kullanıcının açık kararıyla SAFE-1 ve execution-policy 2026-12-16 tarihinde kaldırıldı. CLI, dispatcher, SSH/HTTP, browser, generated PoC, resume ve capability üretimi tek doğrudan legacy çalışma modelini kullanır. Kaldırma öncesi kanıtlar 13. bölümde, uygulanan değişiklikler ve **1304 başarılı test** dahil kapanış doğrulaması **14. bölümde** kayıtlıdır.

## 0. Bu belge nasıl kullanılmalı?

1. Önce **1–4. bölümleri** okuyup ürünün amacını, mimarisini ve destek sınırlarını öğren.
2. Yapılmış bir işi kontrol etmek için **5. bölümdeki** ilgili adımın “Kayıtlı kanıt”, “Geriye dönük kontrol” ve “Hâlâ açık sınır” alanlarına bak.
3. Yeni işe başlamadan önce **6. bölümdeki** öncelikli açık işlerden bir adım seç. Adımın kabul kriterini ve testlerini baştan yaz.
4. **7. bölümdeki** çevrimdışı komutlarla regresyonları çalıştır; **8. bölümdeki** tarihsel lab/oracle kayıtlarını yalnızca yetkili ortamda tekrarla.
5. İş bitince `capability_evidence.json` kaydını güncelle, türetilen katalogları yeniden üret ve bu ana belgedeki **yapıldı / yapılmakta** durumlarını güncelle.

### 0.1 Durum sözlüğü

| Etiket | Anlamı | Olmadığı şey |
|---|---|---|
| `Declared` | Handler, şema, wrapper veya kaynak tanımı var | Runtime veya tespit doğruluğu kanıtı değil |
| `Regression` | Otomatik çevrimdışı test kaynağı var | Testin geçtiği veya canlı hedefin çalıştığı anlamına gelmez |
| `Fixture` | Üretim kodu sabit bellek içi/yerel uygulamada çalıştırıldı | Gerçek uygulama, browser, VM veya genel recall/precision kanıtı değil |
| `Lab` | Yetkili izole platform/uygulama kabulü kaydedildi | Bütün araçların veya bütün hedeflerin desteği değil |
| `Released` | Sürümlü release notu test edilen yeteneği ilan etti | Her ortamda çalışma garantisi değil |
| `Not supported` | Belirtilen ortamda desteklenmiyor veya henüz kanıt yok | Her ortamda kullanılamaz anlamına gelmez |
| `Historical` | Eski hata, analiz, sayım veya lab kaydı | Güncel runtime garantisi değil |
| `Belge çelişkisi` | Belgeler farklı durum veya sayı bildiriyor | Birini sessizce doğru seçme nedeni değil; ayrıca çözümlenmeli |

### 0.2 Okuma kuralı

- Handler/template sayısı **kaynak genişliğini**, tespit kalitesini göstermez.
- `completed_configured_work`, yalnızca seçilen işlerin bitmesidir; uygulamanın tamamının test edilmesi değildir.
- `verified`, `confirmed`, `static_checks_passed`, `fixture execution` ve `lab_verified` birbirinin yerine kullanılmamalıdır.
- Eksik, engelli, hatalı veya denenmemiş iş **temiz** değildir.
- Tarihsel sayımlar (test, satır, fonksiyon, handler) aynı tarihli anlık görüntülerdir; tek bir güncel toplam gibi birleştirilmez.

---

## 1. Proje neyi amaçlıyor?

AgenticScanner; yetkili web, API ve altyapı güvenlik değerlendirmeleri için geliştirilen, kendi kendine barındırılabilen bir güvenlik testi çalışma tezgâhı ve orkestratördür. Temel değer önerisi şudur:

- Kali/SSH ve diğer araç entegrasyonlarıyla geniş keşif ve test yüzeyi,
- Yerel veya barındırılan AI sağlayıcılarıyla esnek çalışma,
- Tekrarlanabilir deterministik tarama ve doğrulama,
- AI destekli ReAct karar/orkestrasyon katmanı,
- Bulguya eşlik eden kanıt, kapsam, eksik iş ve raporlama,
- HackerOne/Bugcrowd scope ve rapor iş akışları,
- Açık hedef kapsamı, ölçülebilir çalışma bütçeleri ve anlaşılır oturum/rapor kayıtları.

### Temel mimari ilke

```text
CLI → AgenticPentestEngine.run()
       ├── Deterministik katman
       │   ├── web_audit autorun
       │   ├── crawl → passive → active → OAST
       │   ├── deterministik exploit/proof sürücüleri
       │   └── login-chain / credential ledger
       └── AI katmanı (ReAct)
           ├── THOUGHT / ACTION / ACTION_INPUT
           ├── tool seçimi ve orkestrasyon
           ├── supervisor/replanner
           └── rapor yardımcısı
```

Amaç, bulma ve impact kanıtını küçük modelin karar kalitesine bağımlı bırakmamaktır. AI kararları; deterministik kapsam ve proof kapılarından geçmelidir. Bu mimari vaadi, bütün hedeflerde aynı kalitenin kanıtı değildir.

### Ürün kapsamı ve sınırları

- Web/API keşfi, pasif ve aktif analiz, OAST, exploit/PoC, rapor ve değerlendirme mevcuttur.
- Kali ve BlackArch SSH profilleri yapılandırılabilir; VMware API entegrasyonu yoktur.
- Burp/Acunetix/Nessus/Invicti eşdeğerliği iddia edilmez.
- Yalın çalışma modeli doğrudan legacy akıştır; ek bir yürütme/yönetim katmanı bulunmaz.
- UI, projenin self-update mekanizması ve Kali makinesine sızma tarihsel yol haritasında açıkça kapsam dışıdır.

---

## 2. Kod ve sorumluluk haritası

Aşağıdaki harita `ARCHITECTURE.md` ve AST envanterinin birleşimidir; geliştirici yönlenmesi içindir, runtime kanıtı değildir.

| Paket | Ana sorumluluk | Önemli modüller |
|---|---|---|
| `agents/` | Motor, ReAct, tool executor, kapsam planlayıcı, exploit | `_engine.py`, `_tool_executor.py`, `_engine_exploitation.py`, `_agp_common.py`, `models.py`, `replanner.py` |
| `ai/` | Provider soyutlaması ve AI rate/cache | `provider.py`, `rate_limiter.py` |
| `scanners/` | Deterministik web/API ve vuln mantığı | `web_audit.py`, `verifier.py`, `exploit_generator.py`, `exploit_chain.py`, `waf.py`, `payload_mutations.py` |
| `infra/` | Scope, HTTP, kimlik, API, oturum, RAG yardımcıları | `scope.py`, `identity_*`, `api_*`, `session_*`, `runner_*` |
| `intel/` | CVE, bellek, RAG, vuln veritabanı | `cve_lookup.py`, `memory.py`, `rag.py`, `vuln_db.py` |
| `reporting/` | JSON/HTML/MD/CSV/SARIF/PDF, delta, lifecycle | `exporter.py`, `delta_report.py`, `finding_lifecycle.py`, `api_coverage.py` |
| `platforms/` | Bug bounty API ve scope/submission | `hackerone.py`, `bugcrowd.py`, `scope_resolver.py`, `report_submitter.py` |
| `tools/` | Alt seviye tool framework ve dış araç adaptörleri | `ssh_executor.py`, `browser_automation.py`, `api_security_tool.py`, `registry.py` |
| `evaluation/` | Çevrimdışı ve bellek içi kabul koşucuları | `local_*`, `auth_*`, `identity_*`, `api_spec_*`, `template_*`, `offline.py` |

### Motor ayrıştırması

Eski monolit motor geriye uyumlu biçimde ayrıştırılmıştır:

- `_agp_common.py`: ortak sabitler, prompt ve şema üretimi.
- `_tool_executor.py`: `_tool_*` handler’ları ve transport çağrıları.
- `_engine.py`: ReAct, KB, coverage, supervisor, rapor.
- `_engine_exploitation.py`: deterministik exploit, proof guard, credential/login zinciri.
- `agentic_pentest.py`: eski import yolunu koruyan shim.

Yeni çalışma yapılırken doğrudan monolit shim’e kod eklemek yerine sorumluluğun ait olduğu modül kullanılmalıdır.

---

## 3. Güncel belge anlık görüntüsü ve destek modeli

### 3.1 Sayımlar nasıl okunmalı?

`CAPABILITY_STATUS.md` içindeki kaynak envanteri:

- **99 executor handler**, 93 prompt-catalog girdisi, 97 function-call şeması.
- **16 exploit template sınıfı**: `auth_bypass`, `crlf`, `deserialization`, `file_upload`, `idor`, `jwt`, `lfi`, `nosql_injection`, `open_redirect`, `path_traversal`, `rce`, `sqli`, `ssrf`, `ssti`, `xss`, `xxe`.
- `multi_tool`, engine tarafından route edilir; `_tool_*` handler sayısına dahil değildir.

`FONKSIYON_ENVANTERI.md` ise **113 canlı dosya, 223 sınıf ve 1.557 üst seviye fonksiyon/metot** listeler. Bu AST üretimidir; kaynak çalıştırılmamıştır. `GELISTIRME_YOL_HARITASI.md` içindeki 93 dosya/90 handler/15 auditor ve `ARCHITECTURE.md` içindeki 40 test gibi sayılar tarihseldir; güncel katalogla aynı anlık görüntü değildir.

### 3.2 Yalın çalışma modeli (legacy)

Aktif ürün yönü, doğrudan tool çalıştıran legacy akıştır:

- Çalışma modeli tektir; ayrıca mod veya profile seçimi yapılmaz.
- Tool profilleri ve per-action operatör onayları yoktur.
- Ek dispatcher veya onay katmanı bulunmaz.
- Browser, external araçlar ve generated PoC doğrudan legacy runtime üzerinden değerlendirilir.
- Çalışma kararı; hedef yetkisi, açık scope, tool bütçeleri, timeout ve mevcut teknik guard’larla sınırlıdır.
- AI seçimleri deterministik kapsam ve proof kontrollerinden geçer; rapor hangi işin yapıldığını veya yapılamadığını gösterir.

Bu, bütün risk veya doğrulama ihtiyacını ortadan kaldırmaz. Yetkisiz hedef kullanımı, kapsam dışı istekler ve üretilen kanıtın doğruluğu ayrı konulardır; ek bir yönetim katmanı oluşturulmaz.

### 3.3 Oturum, browser ve dış araç modeli

- Browser ve dış araçlar legacy runtime üzerinden çalışır; gerçek bağımlılıkların kurulu ve kullanılabilir olması gerekir.
- Generated PoC execution, legacy SSH run/refine yoludur; ayrı onay adımına bağlanmaz.
- Oturum kaydı ve resume teknik devamlılık içindir; onay geçmişi tutulmaz.
- RAG, CVE, OOB, bildirim ve verifier yardımcıları mevcut runtime davranışlarıyla değerlendirilir; ayrı servis politikaları bu rehberin konusu değildir.
- Eksik dependency, timeout, transport hatası veya desteklenmeyen iş açık sonuç olarak raporlanır; başarılı veya temiz tarama gibi sunulmaz.
- GET/HEAD dahil her isteğin sunucuda yan etkisi olabilir; test edilen işlem ve sonuç ayrı tutulur.

### 3.4 Destek seviyeleri

| Alan | Yalın modeldeki seviye | Açık sınır |
|---|---|---|
| Legacy CLI, SSH ve oturum | Regression / runtime-dependent | Gerçek hedef ve SSH ortamı ayrıca doğrulanır |
| Native web audit | Fixture + Lab | Genel canlı hedef precision/recall yok |
| 16 web template | Fixture | Gerçek hedef exploit/browser/generated runner kanıtı yok |
| Authentication ve identity planning | Fixture | OAuth/SSO/MFA, multi-origin semantik yetki açık |
| API/OpenAPI coverage | Fixture | YAML, tam şema ve iş kuralı doğrulaması açık |
| Finding lifecycle | Regression | Triage/owner, crash-stress ve gerçek remediation lab açık |
| AI karar sözleşmeleri | Regression | Gerçek model kalitesi/A-B ölçümü yok |
| Customer CI gate | Regression | Ayrı yetkili self-hosted runner gerekir |
| Kali SSH | Declared + configuration regression | Araçların tamamı için lab/release yok |
| BlackArch SSH | Lab for exercised path | Tool-wide uyumluluk yok |
| Generic Linux SSH | Declared | Ayrıca doğrulanmalı |
| Browser | Legacy Lab / runtime-dependent | Playwright ve gerçek browser ortamı gerekli |

### 3.5 Belge çelişkileri — ayrıca çözümlenmeli

1. **Metasploit:** `docs/README.md` kısmi ve aktif agent tool olmadığını; `SUPPORT_MATRIX.md` ise `Released` ve production-ready olduğunu söyler. `CAPABILITY_STATUS.md`, iki handler’ı advertised olarak gösterir fakat lab/release kanıtı “Not recorded” durumundadır. Bu ana belge Metasploit’i **doğrulanması gereken çelişkili alan** olarak bırakır; release kabulü yapmaz.
2. **Lab/release kanıtı:** `CAPABILITY_EVIDENCE.md`, mevcut kayıtlarda lab/release certification olmadığını söylerken `SUPPORT_MATRIX.md` bazı alanlara Lab/Released der. Sonuç raporları ile evidence ledger eşleştirilmelidir.
3. **Login/identity:** `AUTH_VERIFICATION.md` bazı native geçmiş işlerini açık sayar; daha yeni `IDENTITY_COVERAGE.md` native checkpoint entegrasyonunu anlatır. Native JSON login hâlâ açıktır; tarihsel açıklar yeni entegrasyonla karıştırılmamalıdır.
4. **Test ve fonksiyon sayıları:** README/mimari/yol haritası farklı tarihli sayılar içerir. Güncel kabul, kanıt dosyası ve çalıştırılmış rapor olmadan “toplam test sayısı” ilan edilmemelidir.

---

## 4. Ürün yeteneklerinin ayrıntılı haritası

### 4.1 Native web audit ve keşif

Belgelenen akış `crawl → passive → active → OAST` biçimindedir:

- Crawler; HTML link/form, robots, sitemap, JS/JSON içindeki endpoint ve yaygın API-spec yollarını keşfeder.
- `crawl=False`, yalnız seed ve açıkça verilen ek isteklerle targeted pass yapar; robots/sitemap/link keşfi başlatmaz.
- Query/body/path/header/cookie insertion point türleri ve nested JSON alanları bulunur.
- Hidden parameter mining, yanıt reflection/boyut farkını kullanır ve budget ile sınırlıdır.
- Pasif analiz; SQL hatası, stack trace, secret, header/cookie hijyeni, CORS, source map, SRI, cache, serialized object, bilgi ifşası ve DOM source-to-sink **adayları** üretir.
- Aktif analiz; SQLi, XSS, LFI, SSTI, command/code injection, SSRF, open redirect, CRLF, XXE, NoSQL, HPP, CSRF, mass assignment, BOLA/IDOR, host header, cache ve OAST ailelerini kapsar.
- Stored/second-order XSS için enjeksiyon sonrası yeniden okuma yaklaşımı vardır.
- Statik asset açıkça atlanır; baseline hatalı/engelli ise detector çalıştırılmaz.

Pasif DOM/CORS sonuçları heuristiktir; response varlığı browser execution veya exploit kanıtı değildir. Aktif bulgularda baseline, ikinci kontrol, response validity, reflection yerine üretilmiş kanıt ve OAST korelasyonu kullanılması amaçlanır.

### 4.2 Coverage modeli

Native sonuç `findings` yanında `incomplete` ve `coverage` taşır:

| Alan | Tutulan bilgi |
|---|---|
| `crawl` | Kalan URL, fetch hatası, pending iş |
| `passive` | Yanıtı analiz edilen istek, bulgu/kategori ve güvenli hata türü |
| `active.points` | Request fingerprint, nokta, planlanan/dönen detector çağrısı, durum/neden |
| `stages` | Login, extra request, param mining, stored XSS hataları |
| `transport` | Send hatası ve engellenmiş HTTP; ayrıntı ilk 100 kayıt |
| `operasyon_notları` | Dependency, scope, timeout, redirect ve diğer çalışma sorunları |

Nokta durumları `completed_calls`, `findings`, `error`, `blocked`, `skipped`, `not_attempted` olarak ayrılır. `max_points` nedeniyle çağrılmayan nokta kaybolmaz. Detector hatası diğer bulguları silmez. Araç incomplete olduğunda `success=false` döner ama mevcut bulgular ve API kuyruğu korunur. Snapshot JSON ve checkpoint’e yazılır; resume geçmişi `historical=true` yapar.

Açık sınır: detector içinde yutulan transport-dışı hataların tamamı sınıflandırılmaz; sınıf/rol/parametre semantiği, HTML/SARIF görünümü ve bütün araçlar için ortak kapsam modeli ayrıca geliştirilmelidir.

### 4.3 Login kanıtı ve kimlik kapsamı

Login başarısı için cookie, POST 200 veya redirect yeterli değildir. `login`, `login_and_scan` ve async web-audit login aynı kanıt sözleşmesini kullanır:

1. `url`, `username`, `password`, aynı origin fakat farklı path’te `verify_url` ve literal `success_marker` alınır.
2. Korunan sayfa anonim istenir; 401/403, login redirect veya gerçek parola formu ret kanıtı olabilir. Marker anonim yanıtta varsa doğrulama sayfası kullanılamaz.
3. Gerçek HTML formu; hidden, CSRF, submit ve button alanlarıyla birlikte seçilir. Belirsiz form, mükerrer kontrol ve credential override reddedilir.
4. Login POST sonrası redirect körlemesine izlenmez. Korunan sayfa yeni oturumla tekrar alınır; 2xx, doğru kaynak URL, marker ve login formunun bulunmaması gerekir.
5. Başarısız deneme eski oturumu bozmaz; yeni role ait cookie/Authorization eski kimlikle birleştirilmez. Oturum canlılığı da aynı marker ve anonim ret ile tekrar kontrol edilir.

`role`, operatörün etiketidir; otomatik yetki keşfi değildir. Cookie ayarlamak rol kanıtı değildir. Rapor kimlik bilgisini veya ham korunan sayfayı içermemelidir. CLI login seçenekleri doğrudan legacy akışta kullanılır; ayrı bir profil/onay adımı yoktur.

IdentityCoverage, **kimlik × URL × HTTP metodu** hücreleri kurar:

- Beklenen erişim `allowed`, `denied`, `unknown` olarak operatör/fixture tarafından bildirilir.
- Gözlemler `allowed`, `denied`, `error`, `unverified`, `not_attempted` durumlarındadır.
- Anonim dışında kanıtlanmamış rol çalıştırılabilir listeye girmez; `identity_unverified` olarak kalır.
- HTTP 200, hassas nesnenin gerçekten paylaşıldığını kanıtlamaz. Uyuşmazlıktan otomatik doğrulanmış zafiyet üretilmez.
- Kayıtlar ham URL, credential veya body yerine opaque işlem kimliği taşır.

Native planner; URL’yi GET, formu kendi metoduyla ele alır. Deneme anahtarı kimlik nesli + rol + metot içerir. Aynı roldeki farklı hesaplar ayrılır; çağrı içindeki hesap değişimi sonucu incomplete yapar. Resume eski gözlemleri tarihsel tutar, nesli artırır; cookie, parola veya canlı rol kanıtı yüklemez.

Checkpoint sınırları belgelenmiştir: 5.000 işlem/20.000 erişim gözlemi, 200 web snapshot ve snapshot başına 1.000 nokta. Özel `_identity_operations` indeksi snapshot’a kopyalanmaz.

### 4.4 API/OpenAPI keşfi ve kapsamı

API modeli OpenAPI 3.x veya Swagger 2.0 **JSON** sözleşmesini runtime gözlemleriyle eşleştirir. Sözleşme okumak veya örnek üretmek endpoint’in keşfedildiği, çağrıldığı veya güvenli olduğu anlamına gelmez.

Temel sayaçlar:

- `declared`: sözleşmedeki işlem.
- `discovered`: runtime URL/metot ile eşleşen işlem.
- `attempted`: gerçek baseline çağrısı kaydedilen işlem.
- `declared_not_discovered`, `declared_untested`: görünmeyen/denenmemiş iş.
- `unmatched_runtime`: sözleşme dışı runtime işlemi.

HTTP 2xx `allowed`, 401/403 `denied`, 404 `not_found`, 405 `method_not_allowed`, transport hatası `error`, redirect/belirsiz yanıt `unverified` olur. Login’e gidip sonunda 200 dönen zincirin ilk kodu korunur; API başarısı sayılmaz. Bunlar erişim gözlemleridir, semantik yetki veya zafiyet kanıtı değildir.

Eşleştirmede path segment sınırı ve metot korunur; somut path template’den önce gelir. `/orders/me` DELETE tanımlı değilse `/orders/{id}` DELETE’e düşülmez. Belirsiz eşit template kesin eşleşme sayılmaz. Server/basePath aynı origin ve açık scope base içinde kalmalıdır.

`request_applicability`, HTTP gözleminden ayrı varlık kontrolüdür:

- `requirements_met`: desteklenen zorunlu query/header/cookie/path/body ve medya koşulu sağlandı.
- `requirements_missing`: zorunlu alan/gövde eksik veya medya yanlış.
- `unknown`: metadata eksik, okunamıyor veya kural desteklenmiyor.
- `unmatched`: runtime işlemi sözleşmeyle eşleşmiyor.

Yerel JSON Pointer ref’leri en fazla 16 adımda çözülür. Harici ref, YAML, server değişkeni, karmaşık parametre serileştirmesi, multipart ve bileşik/iç içe şema doğrulaması desteklenmez. Değerin varlığı tip, aralık, format veya iş kuralı geçerliliği değildir.

`api_discover` geçerli sözleşme olmadan başarı dönmez. `api_spec` örnek kuyruğu runtime keşif/deneme sayılmaz. `web_audit` yalnız gerçek baseline istekleri için gereklilik değerlendirmesi yapar; farklı body’lerin metadatası birbirine kullandırılmaz, ayırt edilemeyen kayıt unknown kalır. `api_bola`, `api_bfla`, `api_ratelimit`, `api_mass_assign` ve `api_full_scan` mevcut HTTP sonuçlarını kaynak etiketiyle aynı modele iletir. Bu, yeni dispatcher izni veya semantik bulgu doğrulaması değildir.

Rapor görünümü HTML, Markdown ve bounty formatlarında okunabilir işlem tablosu sunar; bulgu olmasa da kayıtlı API kapsamı varsa Markdown üretilebilir. Sayaçlar saklanan gözlemlerden yeniden hesaplanır; dış `attempted` bayrağına körü körüne güvenilmez. Varsayılan görünüm 200 satır ve işlem başına 20 sonuç varyantıyla sınırlıdır, atlananlar bildirilir. PDF/SARIF/CSV için aynı tablo bu aşamada eklenmemiştir.

### 4.5 Exploit üretimi, PoC ve proof sözleşmesi

16 kayıtlı şablon ve bilinmeyen türler için AI üretim yolu vardır. Üretim ve execution ayrı durumlar olarak ele alınır:

| Alan | Anlamı |
|---|---|
| `generation_status` | `generated`, `unavailable`, `failed`; dış kaynakta `provided` |
| `generation_source` | `template`, `ai`, `none`, dış kayıtta `external` |
| `generation_error` | Sabit hata kodu; başarıda boş |
| `validation_status` | `not_checked`, `not_generated`, `rejected`, `static_checks_passed` |
| `syntax_valid` | AST/syntax sonucu; işlevsel kabul değil |
| `safe` | Eski çağıranlar için statik bayrak; çalıştırma izni değil |
| `execution_verified`, `lab_verified` | Statik kontrolde daima `False` |

Provider yokluğu, provider hatası, geçersiz yanıt, template render hatası ve encoding hatası ayrı kodlardır. Hata yerine `pass` kodu uydurulmaz. Bozuk Python kaynağı korunabilir fakat `rejected` olur. Boş/yalnız yorum/import/pass içeren kaynak kabul edilmez. Forbidden-pattern, placeholder ve fabricated-data kontrolleri yardımcı heuristiktir; tam statik analiz veya sandbox değildir.

Girdi sınırları: tür 128, hedef 8.192 karakter; sonlu JSON context ASCII gösterimi 64.000 bayt; AI yanıtı UTF-8 en fazla 1.000.000 bayt. Ham Python veya tek Python kod çiti kabul edilir. Eksik kapanış, çoklu çit, desteklenmeyen dil ve yanlış tip reddedilir. `CancelledError` yayılır; sahte başarısız koda dönüştürülmez. Ham provider istisnası loglara yazılmaz; kaynak ve hedef için ise genel secret-free garantisi verilmez.

Geçmiş snapshot’ları bağımsızdır; dönen nesne/listeyi değiştirmek saklanan kaydı veya ortak template gereksinimlerini değiştirmez. Checksum kaynak UTF-8 SHA-256’nın ilk 16 hex karakteridir; imza veya execution kanıtı değildir.

Legacy motorda SSH run/refine ve proof yolları vardır. Generated-code execution doğrudan bu legacy akışta değerlendirilir. Enable, kategori, placeholder ve çalışma bütçesi kapıları vardır; gerçek çalışma uygun SSH ortamına bağlıdır. Execution ve lab kanıtı statik üretimden ayrı raporlanır.

#### Canonical template fixture kabulü

`evaluate-template` ve `evaluate-template --kind all` canonical kaynakları sabit SHA-256 ile kontrol eder ve `main()` fonksiyonlarını yalnız in-memory `requests` adaptöründe çalıştırır:

- `xss`: `reflected_html`, `escaped_html`, `constant_html`, `transport_error`, `blocked`.
- `all`: 16 sınıfın her biri için `vulnerable`, `safe`, `transport_error`, `blocked`; XSS ayrıca beş vakalı matrisini kullanır.
- Adapter origin/path, metot, timeout, import ve istek bütçesi uygular; socket, subprocess, gerçek dosya veya AI provider erişimi yoktur.
- Canonical olmayan kaynak yürütülmez; dış hedef/kaynak/provider kabul edilmez.
- Başarılı XSS vakası 1 baseline + 7 probe içerir. Baseline yoksa probe başlamaz; probe hatasında gözlemler korunur ve `_coverage.status=incomplete` olur.

`template_execution_verified=true` yalnız canonical Python/in-memory fixture yürütmesini belirtir. `native_execution_verified`, `browser_execution_verified`, `lab_verified` false kalır. Sonuç input-dependent unescaped reflection gözlemidir; browser JavaScript çalışması veya genel XSS doğruluğu değildir.

### 4.6 RAG ve bilgi katmanı

RAG, karar destek katmanıdır; retrieved metin operatör talimatı veya hedef kanıtı değildir.

- Yalın modelde RAG read/write kullanılır; seed, bootstrap, öğrenme ve sorgulama ayrı bir yönetim moduna bağlı değildir.
- Chroma kullanılamazsa `rag_db/rag_lexical.sqlite3` kalıcı lexical fallback vardır; eski Chroma deposu değiştirilmez ve vector similarity iddia edilmez.
- `rag-bootstrap`, versioned `knowledge/corpus_manifest.json` içeriğini dosya SHA-256, chunk sayısı, sürüm ve trust metadata ile idempotent işler.
- Operatör kontrollü dış kaynaklar: HackTricks, PayloadsAllTheThings, OWASP CheatSheetSeries ve OWASP WSTG. Arşiv SHA-256 tutulur; içerik `untrusted_reference` ve `license=requires_operator_review` olur. Tarama otomatik indirme yapmaz.

Markdown başlıklara göre bölünür; chunk metadata’sı source, title, section, corpus, trust, source type ve vuln kategorisi taşır. Retrieval vector adaylarını lexical overlap, trust, kategori ve kaynak çeşitliliğiyle yeniden sıralar; full BM25/cross-encoder değildir. Çıktı untrusted-reference banner ve citation içerir; aynı kaynaktan en fazla iki snippet bulunur.

Otomatik öğrenme yalnız açıkça `verified=true` veya `confirmed=true` ve incomplete olmayan bulguları kullanır. Unverified bulgular rapordan silinmez, yalnız RAG learning sinyaline alınmaz.

`evaluate-rag` sekiz sınıflı deterministic re-ranking benchmark’tır; Recall@1, Recall@3, MRR ve rank-one prompt injection sayısını verir. Gerçek AI karar kalitesi veya internet-corpus recall’u değildir.

### 4.7 Finding delta ve lifecycle

Delta, aynı normalize hedefin en yeni JSON raporuyla finding setini karşılaştırır:

- Kategori ve etkilenen konum kullanılır; scheme/host casing ve default port normalize edilir, path casing korunur.
- Query değerleri çıkarılır, parametre adları kalır; açık `parameter`/`param` alanı kimliğe eklenir.
- Konum yoksa normalize title fallback olur.
- `new`, `resolved`, `persistent` ve `severity_changes` ayrılır; exact duplicate signature tek delta üretir.

`resolved`, yalnız son karşılaştırma raporunda bulunmamak demektir; fix kanıtı değildir. Incomplete coverage, blocked iş, kimlik veya scope değişimi de aynı görünümü yaratabilir.

Native rapor ayrıca `finding_lifecycle.sqlite3` ile append-only journal tutar:

- Opaque signature, first/last seen, open/persistent/resolved/reopened, severity/status geçişi, timestamp ve hashed evidence reference saklanır.
- Retest sonucu `resolved`, `still vulnerable`, `inconclusive`, `blocked` veya `error` olabilir.
- Incomplete/blocked taramada yokluk otomatik resolution üretmez.
- Store hatası `finding_lifecycle_error` olarak raporlanır.

Bu hâlâ tam iş akışı değildir: triage/owner, kalıcı public finding ID, crash-recovery stress, gerçek remediation retest ve kanıt yönetimi açıktır. Aynı URL’de parametresiz temsil edilen birden fazla sorun signature altında birleşebilir.

### 4.8 AI sağlayıcıları, orkestrasyon ve kanıt kapıları

Mimari; çoklu provider, fallback, rate/cache, ReAct, supervisor ve replanner içerir. Yerel modeller sınırlı function-calling ve rapor yardımı için kullanılabilir; tek orkestrasyon veya proof otoritesi olarak kabul edilmez.

`evaluate-ai`, production parser ve tool şemalarını sahte provider ile sınar:

- şema/type/URL doğrulaması,
- duplicate action,
- provider yokluğu/boş yanıt,
- prompt injection ayrımı,
- concrete proof ile fabricated proof ayrımı.

Bu, gerçek model karar doğruluğu veya A/B kalite kanıtı değildir. Zayıf status/size-only claim fail-closed olmalı; DB, dosya, komut, SSRF ve çalıştırılabilir bağlam kanıtı ayrı tutulmalıdır.

### 4.9 Raporlar, platformlar ve araştırma

- Rapor biçimleri: JSON, HTML, Markdown, CSV, SARIF, PDF ve bounty raporları.
- HackerOne/Bugcrowd scope çözümleme ve dry-run odaklı rapor gönderim yolu belgelenir.
- Araştırma sonucu hedef bulgusu değildir; `search_vulnerability` kaynak bazında `source_status`, toplamda `success|partial|error` döndürür. Geçerli boş sonuç ile kaynak hatası ayrılır.
- Araştırma hatası `ResearchError` ile açıkça döner; query, URL, credential veya ham exception içermez.
- Customer CI gate manuel self-hosted workflow kullanır; redacted JSON/SARIF üretir, incomplete ve verified finding durumlarını ayırır. High-impact işler ayrı onay profiline değil, operatörün seçtiği yetkili legacy çalışma planına bağlıdır.

### 4.10 SSH runner ve değerlendirme profilleri

`SCANNER_RUNNER_PROFILE`: `kali`, `blackarch`, `generic-ssh`. Taşıma SSH’dir; VMware API yoktur. Genel `SCANNER_SSH_*` değişkenleri, geriye uyumlu `KALI_SSH_*` adlarına göre önceliklidir; genel değişkenin boş değeri de override sayılır. BlackArch/generic profil varsayılan olarak kapalı ve credentialsız gelir.

`runner-preflight` hedef taraması veya paket kurulumu yapmaz; os-release, mimari, binary path ve sürüm toplamak için sabit plan üretir. Operatörün kaydettiği gözlemlerle:

- olmayan gözlem `unknown`,
- açık bulunamama `missing`,
- ayrıştırılmış sürüm `observed` olur.

Bunların hiçbiri `lab_verified` veya `compatibility_validated=true` yapmaz. Arch üzerine kurulu BlackArch araçları dağıtımı BlackArch yapmaz.

Offline evaluator, her fixture × profil hücresini ister. `tested` bütün scope birimleri ve gereken araçlar tamamsa TP/FP/missed hesaplar; `skipped`, `blocked`, `error` için neden zorunludur ve beklenen bulgular `unassessed_expected` kalır. Eksik hücre, sürüm uyuşmazlığı, kapsam dışı birim, yinelenen kimlik veya geçersiz maliyet reddedilir. `evidence_kind=saved_observation_replay`, `lab_verified=false`, `platform_execution_verified=false` korunur. CLI 0, raporun üretildiğini; kabulün tamamlandığını göstermez.

### 4.11 Rekabet ve ürünleşme perspektifi

2026-11-21 tarihli rekabet notu, ürünü geniş ve self-hostable bir çalışma tezgâhı olarak konumlar. Temel fırsat tool sayısı değil; ölçülebilir kapsam, kanıt kalitesi, güvenli çalışma, CI, finding lifecycle ve remediation doğrulamasıdır.

İncelenen referanslar: Strix, Shannon, ZAP, PentestGPT, Burp DAST, XBOW ve Horizon3 NodeZero. Bunların özellikleri birincil ürün dokümanlarından alınmış iddialardır; bağımsız head-to-head benchmark değildir. CAI arşiv kabul edilir.

Önerilen yön:

- Çok uygulamalı, tekrarlanabilir precision/recall/coverage/cost ölçümü,
- Birinci sınıf coverage ledger,
- Açık hedef scope ve teknik çalışma sınırları,
- Müşteri CI entegrasyonu,
- Auth/OpenAPI rol ve metot kapsamı,
- Finding ownership/retest,
- Opsiyonel source-to-runtime kanıt döngüsü,
- Tekrarlanabilir deployment, dependency preflight ve run API/dashboard,
- Lisans ve ticari/sivil topluluk sınırlarının açıklığı.

---

## 5. Yapılmış işler — geriye dönük kontrol defteri

Bu bölümdeki her adım belgelerde tamamlanmış veya entegre edilmiş olarak kayıtlıdır. “Kontrol” komutları yeniden çalıştırma rehberidir; bu birleştirme sırasında sonuçları doğrulanmamıştır.

### Adım 5.1 — Motoru sürdürülebilir modüllere ayır ve geriye uyumluluğu koru

**Yapılan:** Monolit motor `_agp_common`, `_tool_executor`, `_engine`, `_engine_exploitation` parçalarına ayrıldı; eski import shim’i korundu. Deterministik katman ile AI orkestrasyonunun sorumlulukları netleştirildi.

**Kayıtlı kanıt:** `ARCHITECTURE.md` ve AST envanteri.

**Geriye dönük kontrol:** Eski `from agenticscanner.agents.agentic_pentest import AgenticPentestEngine, ToolExecutor` kullanımının korunması; yeni handler’ın ilgili modülde bulunması; AST kataloğunun yeniden üretilmesi.

**Açık sınır:** Modül bölünmesi runtime/detect kalitesi kanıtı değildir.

### Adım 5.2 — AI döngüsünü deterministik kapsam ve proof kapılarına bağla

**Yapılan:** Tarihsel DVWA analizindeki supervisor veto, fetch loop, yanlış confirm→dump sırası, zayıf payload ve GET/POST uyuşmazlığına karşı:

- operatör endpoint/parametresine fresh confirmation,
- metot/body-aware coverage hücreleri,
- kalan high-value hücre varken early-finish kapısı,
- parametre anlamına göre LFI/Cmdi/SSRF önceliği,
- supervisor STOP’un binding olması ve tool/URL sınırları,
- confirm → exploit → dump sıralaması,
- deterministik UNION proof ve somut impact artefaktı,
- bulguların passive, active-unconfirmed ve confirmed-exploit ayrımı,
- oturum bilgisinin PoC ve raporlarda maskelenmesi belgelenmiştir.

**Kayıtlı kanıt:** `scanner-dvwa-level-analysis.md` §5 ve `GELISTIRME_YOL_HARITASI.md` runtime düzeltmeleri.

**Geriye dönük kontrol:** `scripts/bench_dvwa.py` harness’ı ve orchestration/sqlmap regression’ları; `reports/dvwa-bench-v9` sonuçlarının incelenmesi. Low seviyede SQLi ve iki kolonlu UNION ile MariaDB version/current database; medium/high/impossible için injectable false positive olmaması beklenir.

**Açık sınır:** Bu, DVWA’daki tek SQLi rotası içindir; bütün DVWA sınıfları veya genel canlı hedef recall’u değildir. Yerel model tek proof otoritesi değildir.

### Adım 5.3 — Web audit hata, pasif analiz ve coverage kaydını oluştur

**Yapılan:** Crawl, passive, active point, stage, transport ve operasyonel hata ayrımları; bütçe nedeniyle denenmeyen noktaların `not_attempted` kalması; sibling bulguların korunması; snapshot/checkpoint/historical kaydı; DOM/CORS/cache/cookie/HSTS/SRI/source-map pasif kontrolleri eklendi.

25 hücrelik gerçek detector fixture matrisi: on ailede açık/güvenli çiftler ve unauthenticated blocked hücre. On iki açık vakada beklenen bulgu, on iki güvenli vakada yanlış pozitif yokluğu, bir blocked hücre; kapsam 24/25 olarak belgelenmiştir.

**Kayıtlı kanıt:** `WEB_AUDIT_COVERAGE.md`, `RUNNER_EVALUATION.md`, `CAPABILITY_STATUS.md` içindeki `web-audit-incomplete-coverage`, `local-web-detector-applications`, `web-static-analysis-controls`.

**Geriye dönük kontrol:**

```powershell
agenticscanner evaluate-local
python -m pytest tests/test_web_audit_coverage_unit.py tests/test_web_audit_response_validity_unit.py tests/test_passive_static_analysis_unit.py
```

Beklenen: regression uyumu; hata/blocked/incomplete hücrelerin clean sayılmaması; transport ve detector hatasında mevcut bulguların korunması.

**Açık sınır:** Crawl/login/browser bütünlüğü ve genel precision/recall ölçülmez. Detector içinde yutulan bütün hatalar sınıflandırılmaz; HTML/SARIF ve tüm araçların ortak coverage modeli açıktır.

### Adım 5.4 — Login ve kimlik × metot kapsamını kur

**Yapılan:** Korunan sayfa kanıtı, gerçek form/CSRF companion alanları, atomik session commit, rol ayrımı, eski oturumu koruma, liveness kontrolü, kimlik nesli/rol/metot deneme anahtarları, opaque checkpoint/history ve native planner entegrasyonu tamamlandı.

İki bağımsız değerlendirme:

- `evaluate-auth`: iki rol × beş senaryo; iki olumlu kanıt, sekiz olumsuz kontrol.
- `evaluate-identities`: anonim/user/admin ile HTML altı hücre + JSON API on iki hücre; toplam 18 hücre, dokuz izin ve dokuz ret. Yanlış login hücreleri denenmemiş bırakır.

**Kayıtlı kanıt:** `AUTH_VERIFICATION.md`, `IDENTITY_COVERAGE.md` ve login/identity evidence kayıtları.

**Geriye dönük kontrol:**

```powershell
agenticscanner evaluate-auth
agenticscanner evaluate-identities
python -m pytest tests/test_login_verification_integration.py tests/test_identity_coverage_unit.py tests/test_identity_planner_unit.py tests/test_engine_identity_integration.py
```

Beklenen çıkış 0 kabul uyumu, 2 regresyon uyuşmazlığı. Raporlarda `lab_verified=false`, `platform_execution_verified=false`; identity için `native_json_login_verified=false`.

**Açık sınır:** Native JSON login, OAuth/SSO/MFA, browser oturumu, multi-origin plan, semantik içerik yetkisi, parametre/gövde varyantları ve bütün araçların ortak muhasebesi açıktır.

### Adım 5.5 — API sözleşmesi, runtime gözlemi ve okunabilir kapsam görünümünü bağla

**Yapılan:** OpenAPI/Swagger JSON eşleştirme, static path önceliği, metot/kimlik ayrımı, baseline attempt ile generated queue ayrımı, request-presence değerlendirmesi, wrapper kaynak etiketleri, 200→429 gibi farklı sonuçların korunması, safe checkpoint/history ve HTML/Markdown/bounty görünümü tamamlandı.

`evaluate-api-spec`: altı işlem; beş deneme, bir unattempted, 404, 405 ve sözleşme dışı runtime ayrımı. OpenAPI 3 ve Swagger 2 varyantları vardır.

**Kayıtlı kanıt:** `API_COVERAGE.md`, `api-contract-runtime-coverage`, `api-wrapper-http-coverage`, `api-readable-operation-coverage`.

**Geriye dönük kontrol:**

```powershell
agenticscanner evaluate-api-spec
agenticscanner evaluate-api-spec --version swagger2
python -m pytest tests/test_api_coverage_integration.py tests/test_api_coverage_unit.py tests/test_api_coverage_view_unit.py tests/test_api_runtime_unit.py
agenticscanner api-coverage-view reports/agentic_report.json
```

Beklenen: unattempted kaybolmaz; 404/405 redirect/error ayrılır; spec örneği gerçek istek sayılmaz; private belge/gövde rapora girmez; bozuk metadata diğer bulguları silmez.

**Açık sınır:** YAML, harici ref, tam şema/type/format/nested validation, multipart, semantik iş kuralı ve diğer tool aileleri açıktır. Native JSON login ve production `api_spec` uyumluluğu ayrıca doğrulanmalıdır.

### Adım 5.6 — Legacy SSH, oturum ve raporlama altyapısını kur

**Yapılan:** Legacy tool executor, SSH bağlantısı, dış araç çağrıları, çalışma bütçeleri, timeout/cancellation, process cleanup, oturum kaydı ve raporlama altyapısı geliştirildi. Kaldırılan yönetim katmanı artık aktif ürün başlığı değildir; bu adım yalnız yalın modele taşınan teknik çalışmaları kapsar.

Teknik devamlılık davranışları:

- SSH ve HTTP timeout’ları, istek sonrası cleanup ve sınırlı output okuma uygulanır.
- Oturum ve rapor yazımı temp write + flush/fsync + atomic replace ile korunur.
- Resume mevcut tarama bilgisini ve çalışma sayaçlarını geri yükler; geçmiş onay kavramı taşınmaz.
- Tool/HTTP hatası boş başarıya çevrilmez; failed ve incomplete işler raporlanır.
- Rapor, AI executive summary öncesinde yazılır; summary hatası bulguları kaybettirmez.
- Araştırma kaynak hatası `ResearchError` olarak açıkça döner; geçerli boş sonuçtan ayrılır.

**Kayıtlı kanıt:** `RUNNER_EVALUATION.md`, `ARCHITECTURE.md`, `WEB_AUDIT_COVERAGE.md`, SSH ve araştırma regresyonları.

**Geriye dönük kontrol:**

```powershell
python -m pytest tests/test_runner_profiles_unit.py tests/test_research_tool_unit.py tests/test_ci_scan_gate.py
```

Beklenen: timeout sonrası cleanup yapılır; retry ve resume mevcut sayaçları korur; transport hatası başarı olmaz; rapor AI özetinden önce kalıcıdır; geçmiş oturum yeni hedefle karışmaz.

**Açık sınır:** Gerçek SSH/hedef/AI ortamı ayrıca doğrulanır. Browser/external/generated-code runtime uyumluluğu ve bütün araçların ortak hata modeli açıktır.

### Adım 5.7 — 16 template’i statik üretimden sabit fixture çalıştırmaya taşı

**Yapılan:** 16 şablon korunarak statik üretim ayrı durum alanlarına kavuşturuldu; canonical hash, AST/static preflight, input sınırları ve bağımsız history eklendi. Ardından 16 şablonun tamamı vulnerable/safe/transport-error/blocked fixture’larda çalıştırıldı. XSS baseline/escaping/constant-page matrisi eklendi; statik sayfa false positive düzeltildi, yedi payload korundu.

**Kayıtlı kanıt:** `EXPLOIT_GENERATION.md`, `canonical-template-fixture`, `template-generation`.

**Geriye dönük kontrol:**

```powershell
agenticscanner evaluate-template
agenticscanner evaluate-template --kind all
python -m pytest tests/test_template_execution_unit.py tests/test_template_generation.py tests/test_exploit_generation_contract_unit.py tests/test_exploit_generator.py tests/test_exploit_guards.py
```

Beklenen: canonical olmayan kaynak çalışmaz; baseline sabit eşleşme bulgu olmaz; transport error ve blocked incomplete olur; çıkış 0 kabul uyumu, 2 regression, 1 geçersiz fixture ayarı.

**Açık sınır:** Gerçek uygulama, browser/DOM, VM ve production generated-code execution uyumluluğu açıktır. Statik preflight güvenlik veya exploit başarısı değildir.

### Adım 5.8 — RAG’i provenance’lı ve verified-learning modeline getir

**Yapılan:** Yalın read/write RAG akışı, mevcut koleksiyonları kullanma, SQLite lexical fallback, manifest provenance, idempotent bootstrap, trust metadata, hybrid rerank, citation/banner, dış kaynak lisans inceleme bayrağı ve yalnız verified/confirmed learning eklendi.

**Kayıtlı kanıt:** `RAG_ARCHITECTURE.md`, destek matrisi ve RAG test kayıtları.

**Geriye dönük kontrol:**

```powershell
agenticscanner rag-bootstrap
agenticscanner evaluate-rag
python -m pytest tests/test_rag.py
```

Beklenen: yazma/seed/öğrenme yolları aynı yalın modelde çalışır; tekrar ingest içerik-idempotent olur; dış içerik untrusted olarak işaretlenir; unverified bulgu learning’e girmez; lexical fallback Chroma dosyasını değiştirmez.

**Açık sınır:** Internet corpus recall, model karar kalitesi, CVE freshness, dış lisans uygunluğu ve release desteği ayrıca değerlendirilmelidir.

### Adım 5.9 — Finding delta’yı append-only lifecycle journal’a genişlet

**Yapılan:** Normalize finding signature, parametre korunumu, new/resolved/persistent/severity delta, append-only SQLite first/last-seen, reopen/severity geçişi, hashed evidence ref ve explicit retest sonuçları native rapora bağlandı. Incomplete/blocked taramada absence resolution olmaz.

**Kayıtlı kanıt:** `FINDING_LIFECYCLE.md`, `finding-lifecycle-journal`.

**Geriye dönük kontrol:**

```powershell
python -m pytest tests/test_delta_report_unit.py tests/test_finding_lifecycle_unit.py
```

Beklenen: aynı bulgu persistent olur; severity değişimi görünür; incomplete/blocked scan eski bulguyu resolve etmez; explicit retest sonucu ayrı kaydolur; store hatası gizlenmez.

**Açık sınır:** Triage/owner, gerçek remediation retest, concurrent writer/crash stress ve kalıcı public finding kimliği açıktır.

### Adım 5.10 — Çevrimdışı değerlendirme ve CI kanıt disiplinini kur

**Yapılan:** Runner preflight, saved observation replay, gerçek detector fixture, auth/identity/API/template matrisleri, AI offline acceptance ve müşteri CI gate eklendi. Capability ledger + AST katalog üretimi, test-source referans doğrulaması ve CI `--check` eklendi.

**Kayıtlı kanıt:** `RUNNER_EVALUATION.md`, `CAPABILITY_EVIDENCE.md`, `CAPABILITY_STATUS.md`, `SUPPORT_MATRIX.md`.

**Geriye dönük kontrol:**

```powershell
python scripts/generate_capability_inventory.py
python scripts/generate_capability_inventory.py --check
agenticscanner evaluate-offline tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json
python scripts/evaluate_offline.py tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json
python -m pytest tests/
```

Beklenen: türetilen katalog stale değil; eksik matris hücresi reddedilir; test-source sembol/path geçerli; evidence kaynağı “passed” diye işaretlenmez; sonuç raporları ayrı tutulur.

**Açık sınır:** Kaynak referansı testin geçtiğini kanıtlamaz. Her araç/sınıf için gerçek runtime/lab/release kanıtı BASE-1’de açıktır.

### Adım 5.11 — Tarihsel tespit ve güvenilirlik hatalarını kapat

**Yapılan:** Belgelerde aşağıdaki somut hataların düzeltildiği kaydedilir:

- bozuk linkin tüm crawl’ı durdurması,
- AI summary beklerken bulguların kaybolması,
- uydurma veri/zayıf proof’un PROVEN sayılması,
- recon URL argümanı uyumsuzluğu,
- context overflow zombi döngüsü,
- SSI ve SSRF’de payload yansımasını execution sanmak,
- DVWA supervisor/fetch/anti-loop ve yanlış dump sırası,
- session yaşam döngüsü ve cookie taşıma hataları.

`TESTASP_ZAFIYET_REFERANSI.md`, SSI/SSRF yanlış pozitiflerinde payload-türevi token yerine reflection-proof değer, baseline farkı veya OAST korelasyonu gerektiğini açıklar.

**Geriye dönük kontrol:** SSI’nin `#exec` metnini yansıtıp çalıştırmadığı ve SSRF fetch sink’i olmayan negatif fixture’larda bulgu üretilmemesi; SQLi quote-diff’in `showforum.asp?id` ve `showthread.asp?id` üzerinde çalışması; raporun AI summary hatasında da diskte kalması.

**Açık sınır:** Bunlar tarihsel hata kayıtlarıdır; her ortamda regression kanıtı ayrıca çalıştırılmalıdır.

---

## 6. Yapılmakta olanlar ve açık işler — öncelikli yürütme planı

Her açık iş aşağıdaki sırayla ele alınmalıdır: **önce güvenli çalışma ve kanıt bütünlüğü → kapsam/semantik → gerçek lab → ürünleşme**.

### Adım 6.1 — BASE-1: Her araç ve sınıf için gerçek kanıt matrisini tamamla

**Neden gerekli:** Katalog 99 handler ve 16 template gösterir; varlık, kullanılabilirlik ve kalite aynı şey değildir. Pek çok tool için lab/release “Not recorded” durumundadır.

**Yapılacak:**

1. Her handler için `declared`, `advertised`, `runner`, `dependency`, `runtime`, `regression`, `lab`, `release` alanlarını doldur.
2. Kali, BlackArch ve generic-ssh için ayrı gözlem topla.
3. Sonuç raporuna komut, ortam, araç sürümü, başlangıç/bitiş, exit, artifact hash ve açık sınırları ekle.
4. Metasploit ve diğer Lab/Released çelişkilerini evidence ledger ile uzlaştır.

**Bitti sayılır (DoD):** Her tool’un sonucu “unknown” dahil açık durumdadır; release iddiası olanların versioned kanıtı vardır; katalog ve support matrix çelişmez.

**Test/kanıt:** `generate_capability_inventory.py --check`, runner gözlem raporları ve yetkili tool-by-tool lab koşuları.

### Adım 6.2 — Browser ve external runner’ları yalın ve öngörülebilir hale getir

**Açık durum:** Playwright legacy lab desteği vardır. Browser, dış araç ve generated PoC çalıştırma yolları ayrı bir yönetim katmanına bağlanmayacak; temel hedef bağımlılıkların gerçekten kurulması ve sonuçların kanıtlanmasıdır.

**Yapılacak:**

- Browser kurulumunu, sayfa/route kapsamını, redirect sınırlarını, per-request bütçeleri ve temiz process cleanup’ı netleştir.
- External runner için allowlisted argv, açık hedef scope, timeout, output bound, process-group kill ve çalışma kaydı sağla.
- OOB/CVE/bildirim/verifier yardımcılarının bağımlılık ve hata davranışlarını görünür yap.
- Metasploit için gerçek execution kanıtı üretmeden production-ready/Release sonucu yazma.
- Eksik dependency veya desteklenmeyen işi açıkça raporla; hatayı başarılı sonuçla maskeleme.

**DoD:** Browser/external senaryoları yetkili lab’da çalışır; redirect, bütçe ve stop testleri geçer; rapor hangi işin yapıldığını veya yapılamadığını gösterir; ek onay gerekmez.

**Test/kanıt:** Gerçek browser/SSH lab, dış asset, background işler, process cleanup, resume ve crash testleri. Fake adapter testleri destekleyici olur, tek başına yeterli değildir.

### Adım 6.3 — Çok uygulamalı, tekrarlanabilir genel değerlendirme paketini kur

**Açık durum:** 25 detector hücresi ve tekil DVWA/TestASP kayıtları genel tespit kalitesini ölçmez.

**Yapılacak:**

- Farklı framework’lerde savunmasız ve güvenli uygulamalar; SPA, HTML form, JSON API ve multi-role akışları ekle.
- Her vuln sınıfı için route/method/parameter/auth-state kapsamını yayınla.
- Precision, recall, run-to-run variance, süre, token/model/tool maliyeti ve incomplete oranını ölç.
- Aynı fixture sürümü, detector hash’i, corpus hash’i ve rapor kimliğiyle tekrar üretilebilirlik sağla.
- Negatif kontrolleri pozitifler kadar birinci sınıf yap; SSI/SSRF reflection ve statik XSS sayfası gibi tarihsel FP örneklerini koru.

**DoD:** En az iki farklı uygulama profili ve her ana aktif aile için vulnerable/safe/blocked/error hücreleri vardır; eksik hücre skoru şişirmez; rapor tekrarlanabilir.

**Test/kanıt:** Versioned corpus + tam matris; aynı koşunun iki tekrarı; bağımsız ground-truth incelemesi; metriklerin yalnız tested hücrelerden hesaplanması.

### Adım 6.4 — COVER-1: Semantik ve bütün araçları kapsayan coverage modelini bitir

**Yapılacak:**

- Sınıf × rol × parametre × metot × origin × hesap hücrelerini genişlet.
- Detector içinde yutulan transport-dışı hataları da sınıflandır.
- `not_applicable`, `unsupported`, `disabled`, `not_attempted`, `blocked`, `error`, `completed_calls` ve `findings` anlamlarını ayrı tut.
- HTML/SARIF/API/bounty görünümlerini ve diğer tool ailelerini aynı modele bağla.
- Tool execution durumu ile route coverage’ı karıştırma.

**DoD:** Her keşfedilen işlem için ne yapıldığı veya neden yapılmadığı görülebilir; sıfır bulgu clean anlamına gelmez; HTML/SARIF/JSON aynı sayaçları verir.

**Test/kanıt:** Budget omission, detector exception, disabled OOB/time, unsupported content, redirect ve blocked durumları; resume’da historical ayrımı.

### Adım 6.5 — Kimlik ve native authentication kapsamını genişlet

**Yapılacak:**

- Native JSON login’i ürün motoruna bağla; fixture yardımcısını native destek sanma.
- Multi-origin kimlik planları ve aynı rolde farklı hesapları yönet.
- Parametre/gövde varyantları ve semantik nesne/iş kuralı doğrulaması ekle.
- OAuth/SSO/MFA ve browser oturumlarını ayrı profillerle destekle.
- Tüm tool seçimlerini ortak kimlik muhasebesine bağla; AI’ın listeye uymasını sağla.
- HTML/SARIF kimlik coverage görünümünü tamamla.

**DoD:** Owner, other-user, admin ve anonim için aynı nesne/metot sonucu anlamlı şekilde farklıdır; 200 tek başına yetki bulgusu üretmez; checkpoint canlı credential taşımaz.

**Test/kanıt:** Cross-account gerçek fixture, role değişimi ortasında request, login expiry, origin değişimi ve resume testleri.

### Adım 6.6 — API şema ve semantik yetki kapsamını genişlet

**Yapılacak:**

- YAML, harici `$ref`, server değişkenleri, daha geniş path/operation ref desteği ekle.
- Nested required, type/format/range, multipart ve parametre serileştirmesini destekle; desteklenmeyeni `unknown` bırak.
- Operation bağımlılıkları ve iş kuralı doğrulaması ekle.
- gRPC, HPP, GraphQL ve diğer tool ailelerini aynı observation modeline al.
- BOLA/BFLA/rate-limit/mass-assignment için semantik kanıtı HTTP varlığından ayır.
- PDF/SARIF/CSV görünümünü tamamla ve ana rapor/checkpoint privacy sınırını koru.

**DoD:** Sözleşme, discovery, attempt, requirement presence ve semantic finding ayrı katmanlardır; eksik metadata yanlış `requirements_met` üretmez.

**Test/kanıt:** YAML/ref/multipart/nested body, iki farklı body aynı URL/metot, identity değişimi, 200→429, redirect-to-login ve unsupported schema kontrolleri.

### Adım 6.7 — Exploit/PoC kalitesini gerçek hedef ve browser kanıtına taşı

**Açık durum:** Canonical template fixture execution tamamlandı; gerçek uygulama, browser ve production generated-code runner açıktır.

**Yapılacak:**

- Şablonları gerçek, sınırlı ve tekrarlanabilir PoC’lere yükselt; zayıf “sayfa yüklendi” oracle’larını kaldır.
- Placeholder/fabricated-data/proof guard’ları tek kaynakta birleştir.
- DOM-XSS’i gerçek browser canary’si, DOM ve mümkünse screenshot ile doğrula.
- Generated code execution akışını sadeleştir; gerçek çalışma sonucu statik kabulden ayrı raporlanır.
- Deterministik SQLi dışındaki LFI/SSTI/cmdi/auth/SSRF sürücülerini ve kanıt tabanlı chain graph’ını güçlendir.
- PoC/HAR evidence’ı gizli veri maskesiyle sakla.

**DoD:** Savunmasız lab’da SQLi/LFI/SSTI/cmdi için gerçek veri/artefakt; yanlış PROVEN=0; DOM-XSS için browser kanıtı; generated-code execution durumu ve bütçesi görünür.

**Test/kanıt:** Gerçek lab uçtan uca proof, sabit sayfa negatif kontrolü, placeholder/stub, unsafe generated source ve kapsam dışı hedef testleri.

### Adım 6.8 — Finding lifecycle’ı operasyonel remediation iş akışına tamamla

**Yapılacak:** Triage/owner, exception, public finding ID, issue entegrasyonu, retest planı, crash recovery ve eşzamanlı yazıcı testlerini ekle. Retest orijinal kanıt ve aynı identity/scope ile yapılmalı; absence tek başına closure olmamalı.

**DoD:** Açık bulgu sahiplenilebilir, retest sonucu kanıtla kapanabilir, incomplete retest eski bulguyu resolve etmez, journal crash sonrası tutarlıdır.

**Test/kanıt:** Concurrent writers, abrupt process exit, reopen, explicit fix retest, blocked/inconclusive retest ve rapor store-error görünürlüğü.

### Adım 6.9 — RAG kalitesini ve corpus yönetimini ölç

**Yapılacak:** Versioned benchmark ile Recall@k/MRR, forbidden-content rate, A/B task success ve hallucinated-action rate ölç. Dış corpus lisans/trust incelemesini tamamla. Hibrit rerank ile full BM25/cross-encoder seçeneklerini karşılaştır; payload effectiveness ledger’ı yalnız verified kanıtla besle.

**DoD:** Aynı corpus’ta karşılaştırılabilir metrikler; untrusted içerik politika değiştiremez; unverified öğrenme yok; dış paketin lisansı açık.

**Test/kanıt:** Injection fixture, source diversity, trust/rank sınırı, verified-only learning ve A/B karar kalitesi raporu.

### Adım 6.10 — Runner/platform uyumluluğunu kanıtla

**Yapılacak:** Kali/BlackArch/generic Linux için araç sürümü ve özellik uyumluluk matrisi, tam crawl/login/rol akışları ve ayrı lab raporları üret. Temporary SSH cookie jar yaşam döngüsünü sertleştir. Docker/WSL/VMware ayrımını açık tut; VMware API entegrasyonu yok demeye devam et.

**DoD:** Desteklenen her profil için tekrarlanabilir OS/tool/version kanıtı ve gerçek tarama sonucu vardır; eksik araç açık durumdadır.

**Test/kanıt:** `runner-preflight` gözlemleri, SSH host-key, timeout/reconnect, tool availability ve gerçek lab koşuları.

### Adım 6.11 — Tarihsel yol haritasındaki teknik derinlik işlerini tamamla

`GELISTIRME_YOL_HARITASI.md` tarihseldir; aşağıdaki işlerin güncel durumu capability/evidence ile yeniden kontrol edilmelidir:

- **Prompt:** Rol prompt’larını dosyalara taşı, versiyonla, few-shot ekle, tech-aware hale getir; 20 iterasyonda 0 malformed action hedefle.
- **Mutation:** Merkezi mutation engine, bağlam-duyarlı payload, WAF encoding zinciri ve verified payload effectiveness ledger kur.
- **Detection:** Second-order SQLi, gopher/dict SSRF, framework-aware XSS ve Socket.IO/STOMP derinliği; her biri için gerçek lab bulgusu ve FP guard ekle.
- **Transport:** TLS impersonation/JA3-JA4 ve JS-challenge fallback’i yetkili hedefte doğrula; WAF atlatmayı yetkisiz kullanım değil, izinli robustness olarak ele al.
- **Runtime:** Her tool için timeout/partial-output garantisi, provider health ve zorunlu pivot/anti-repeat.
- **Skorlama:** CVSS v4, EPSS ve CISA KEV değerlendirmesi.
- **RAG:** Daha geniş curated corpus ve gelişmiş reranking.
- **CI kalitesi:** Tarihsel %60 core coverage hedefini gerçek ölçümle değerlendir; ruff/mypy/black kararlarını netleştir.

**DoD:** Her alt başlık kendi lab/fixture kanıtını üretir; tarihsel “var” iddiası yeterli kabul edilmez.

### Adım 6.12 — Ürünleşme ve açık yönetim işleri

- Müşteri CI deneyimini ve SARIF/JSON artifact kalitesini artır.
- Source-to-runtime kanıtını opsiyonel mod olarak ekle; black-box modu koru.
- Tekrarlanabilir scanner imajı, dependency preflight, run API veya minimal operator dashboard sağla.
- Bulgu ownership, exception, planlı retest ve merkezi run history geliştir.
- Kök lisans dosyasını netleştir; tarihsel rekabet notunda `pyproject.toml`/README MIT derken kök `LICENSE` bulunmadığı belirtilmiştir.
- Topluluk, ticari destek ve barındırılan servis sınırlarını belgele.

**DoD:** Kullanıcı kurulumdan kanıtlı taramaya ve remediation retest’e kadar aynı açık iş akışını izleyebilir; desteklenmeyen özellik kullanıcıya production-ready diye sunulmaz.

---

## 7. Geriye dönük test ve kontrol rehberi

### 7.1 Genel kurallar

- Komutlar depo kökünden çalıştırılır.
- Önce çevrimdışı ve in-memory kabuller, sonra yetkili izole lab, en son release kanıtı çalıştırılır.
- Çıkış kodu 0 her yerde “ürün tamamlandı” demek değildir; komutun kendi sözleşmesi okunur.
- Sonuç raporuna tarih, komut, ortam, kaynak/fixture hash’i ve açık işler eklenir.
- Gerçek hedef/SSH/AI çalıştıran komutlar ayrı yetki gerektirir; bu belgedeki fixture komutları canlı tarama değildir.

### 7.2 Çevrimdışı komut matrisi

| Kontrol | Komut | Beklenen / çıkış |
|---|---|---|
| Capability üretimi | `python scripts/generate_capability_inventory.py` | Kataloglar yeniden üretilir |
| Capability tazeliği | `python scripts/generate_capability_inventory.py --check` | Stale/invalid referans reddedilir |
| Offline replay | `agenticscanner evaluate-offline tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json` | 0 rapor üretimi; başarı/tamlık kanıtı değil |
| Hafif offline replay | `python scripts/evaluate_offline.py tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json` | Aynı rapor sözleşmesi |
| Detector fixture | `agenticscanner evaluate-local` | 0 matris uyumu, 2 regression |
| Auth | `agenticscanner evaluate-auth` | 0 iki olumlu/sekiz olumsuz, 2 uyumsuzluk |
| Identity | `agenticscanner evaluate-identities` | 18 hücre; 0 uyum, 2 uyumsuzluk |
| API OpenAPI | `agenticscanner evaluate-api-spec` | 0 uyum, 2 regression, 1 geçersiz ayar |
| API Swagger2 | `agenticscanner evaluate-api-spec --version swagger2` | Aynı sözleşme |
| Template XSS | `agenticscanner evaluate-template` | Beş vaka; 0/2/1 sözleşmesi |
| Tüm template’ler | `agenticscanner evaluate-template --kind all` | 16 sınıf × fixture türleri |
| RAG | `agenticscanner evaluate-rag` | Recall@1/@3, MRR, rank-one injection |
| AI | `agenticscanner evaluate-ai` | Offline parser/schema/proof sözleşmesi |
| Tam testler | `python -m pytest tests/` | Güncel sonuç ayrı raporlanır |

### 7.3 Kayıtlı raporları çevrimdışı inceleme

```powershell
agenticscanner api-coverage-view reports/agentic_report.json
agenticscanner api-coverage-view reports/agentic_report.json --format html --output api-view.html
agenticscanner api-coverage-view reports/agentic_report.json --format json --row-limit 500
agenticscanner api-coverage-view reports/agentic_report.json --spec contracts/openapi.json --base-url https://api.example.test --output api-paths.md
```

- Giriş motor JSON’u, `api_coverage` nesnesi veya `evaluate-api-spec` çıktısı olabilir.
- Giriş en fazla 20 MB, yerel sözleşme 2 MB; duplicate key ve non-finite sayı reddedilir.
- Çıktı girişin veya mevcut başka dosyanın üzerine yazılmaz.
- Path template yalnız açık `--spec` ve eşleşen hash/base ile eklenir; somut runtime değerleri geri getirilmez.
- Bu komut login, session, SSH, AI, hedef veya referans indirmesi yapmaz.

### 7.4 Runner preflight kontrolü

```powershell
agenticscanner runner-preflight --profile blackarch --tools curl,nmap,sqlmap
agenticscanner runner-preflight --profile blackarch --tools curl --observations observations.json
```

İlk komut yalnız sabit planı üretir. Operatör yetkili ortamda os-release, mimari, path ve sürüm gözlemlerini toplar; ikinci komut bunları raporlar. `unknown`, `missing`, `observed` ayrımları korunur; profil adı veya binary varlığı compatibility/lab kanıtı değildir.

### 7.5 Yalın legacy CLI kontrol örneği

Aşağıdaki örnek yalnız dokümantasyon içindir; rezerve `app.example.test` hedefine karşı çalıştırılmamalıdır:

```powershell
agenticscanner scan https://app.example.test --legacy
```

Kontrol listesi:

- Hedefin yetkili ve açık scope içinde olduğu doğrulandı mı?
- Gerekli SSH ve tool bağımlılıkları kurulu mu?
- Çalışma bütçesi, timeout ve iteration sınırı anlaşılır mı?
- Rapor hangi işlemlerin tamamlandığını, hata aldığını veya denenmediğini gösteriyor mu?
- Resume mevcut oturum ve çalışma sayaçlarını geri yüklüyor mu?
- Browser/external/generated-code sonuçları gerçek execution kanıtından ayrılıyor mu?
- Komutta ayrı bir tool profili veya per-action onay bulunmuyor mu?

### 7.6 Test dosyalarıyla odaklı geriye dönük kontroller

| Alan | Test dosyaları |
|---|---|
| Katalog | `test_tool_catalog_unit.py`, `test_capability_evidence_unit.py` |
| Native detector | `test_local_evaluation_unit.py`, `test_web_audit_response_validity_unit.py`, `test_web_audit_recall.py` |
| Coverage | `test_web_audit_coverage_unit.py`, `test_coverage_history_unit.py`, `test_passive_static_analysis_unit.py` |
| API | `test_api_coverage_unit.py`, `test_api_coverage_integration.py`, `test_api_coverage_view_unit.py`, `test_api_requirements_unit.py`, `test_api_runtime_unit.py`, `test_api_discovery_contract_unit.py`, `test_api_spec_fixture_unit.py` |
| Auth/identity | `test_auth_verification_unit.py`, `test_login_verification_integration.py`, `test_identity_coverage_unit.py`, `test_identity_evaluation_unit.py`, `test_identity_planner_unit.py`, `test_engine_identity_integration.py` |
| Runner ve operasyon | `test_runner_profiles_unit.py`, `test_research_tool_unit.py`, `test_ci_scan_gate.py` |
| Browser | `test_browser_preflight_unit.py`, `test_browser_auth_crawl.py` |
| Exploit | `test_template_generation.py`, `test_template_execution_unit.py`, `test_exploit_generation_contract_unit.py`, `test_exploit_generator.py`, `test_exploit_guards.py`, `test_exploit_execution_routing_unit.py` |
| SQLmap | `test_sqlmap_dump_order_unit.py`, `test_sqlmap_finding_link_unit.py` |
| RAG | `test_rag.py` |
| Lifecycle | `test_delta_report_unit.py`, `test_finding_lifecycle_unit.py` |
| Araştırma | `test_research_tool_unit.py` |
| CI | `test_ci_scan_gate.py` |

Bu liste `CAPABILITY_STATUS.md` içindeki test-source kanıt bağlantılarının pratik karşılığıdır. Testin varlığı, geçtiği anlamına gelmez; koşu sonucu ayrı kaydedilmelidir.

---

## 8. Tarihsel laboratuvar ve ground-truth kayıtları

### 8.1 DVWA — eski başarısızlık ve sonraki düzeltme

**Eski kayıt (2026-10-29):** BlackArch VM üzerinde DVWA v1.10, authenticated admin/password, her seviyede bir 30-iterasyon koşusu:

| Seviye | Eski bulgu | Eski confirmed injectable |
|---|---:|---:|
| low | 27 | 0 |
| medium | 27 | 0 |
| high | 27 | 0 |
| impossible | 37 | 0 ve false positive yok |

Kök nedenler: supervisor’ın confirming tool’u veto etmesi, binding olmayan direktifler, GET/POST/form uyarlamasızlığı, dump’ın confirm’den önce gelmesi, tetiklemeyen payload’lar, duplicate perimeter bulguları, Playwright eksikliği ve etkisiz anti-loop.

**Sonraki kayıt (2026-12-05):** `reports/dvwa-bench-v9`:

| Seviye | Bulgu | Confirmed exploit | Confirmed injectable |
|---|---:|---|---:|
| low | 16 | 1 SQLi | 1 |
| medium | 15 | 0 | 0 |
| high | 15 | 0 | 0 |
| impossible | 12 | 0 | 0 |

Low kanıtı MariaDB version ve current database değerini iki kolonlu UNION ile çıkarır. Bu, tarihsel “her seviyede aynı perimeter-only sonuç” regresyonunu test edilen SQLi rotasında kapatır; diğer vuln sınıflarını veya genel recall’u kanıtlamaz.

**Geriye dönük tekrar:** Yalnız yetkili DVWA’da `scripts/bench_dvwa.py` kullanılmalı. Oturum, low/medium/high/impossible, fresh confirmation ve proof ayrıca kaydedilmelidir. Eski 0 bulgu kaydı ile yeni sonuç karşılaştırılmalı; bulgu toplamı değil confirmed kanıt esas alınmalıdır.

### 8.2 TestASP — elle doğrulanmış tarihsel oracle

`TESTASP_ZAFIYET_REFERANSI.md`, 2026-09-15’te canlı hedefe curl ile elle doğrulanmış bir ground-truth kaydıdır; otomatik/tekrarlanabilir ürün kabul ortamı değildir. Hedef Classic ASP, IIS 8.5, MSSQL ve yalnız HTTP’dir.

Pozitif kontroller:

- `POST /Login.asp` `tfUName/tfUPass`: auth-bypass; başarı gerçek oturum ve korunan sayfa ile kanıtlanır.
- `GET /Search.asp?tfSearch`: tek tırnak 500, çift tırnak 200 quote-diff; reflected XSS’de ham `<b>`.
- `GET /showforum.asp?id` ve `/showthread.asp?id`: SQLi; sadece IDOR adayı değildir.
- `GET /Templatize.asp?item`: `win.ini` içeriğiyle LFI/path traversal.
- Cleartext password POST, token’sız Login/Register POST formları ve eksik security header’lar.

Aday kontroller: forum post → refetch stored XSS, `RetURL` open redirect/HPP, cookie flags, iki kimlikle gerçek IDOR. ID sayısı değişince farklı içerik gelmesi tek başına IDOR değildir.

Negatif kontroller:

- SSI: `<!--#exec ...-->` yalnız yansıyor, komut çıktısı yok → **bulgu yok**.
- SSRF: parametre yok sayılıyor/fetch sink yok, yanıt baseline → **bulgu yok**.

Tarihsel skor: yaklaşık TP 10, FP 28 (SSI 23 + SSRF 5), FN 5; precision ≈0,26 ve recall ≈0,67. Bunlar güncel ürün metrikleri değildir. Regression amacı, yansıma ile execution’ı ayırmak ve 28 FP sınıfının tekrarını önlemektir.

### 8.3 Tarihsel false-positive kuralları

1. Enjekte edilen string’in yansıması execution kanıtı değildir.
2. Oracle, payload’ın literalinde bulunmayan hesaplanmış/üretilmiş değer veya bağımsız OAST olmalıdır.
3. Mined parametre için parametrenin yanıtı anlamlı ve parametreye bağlı değiştirdiği gösterilmelidir.
4. SSRF’de enjekte edilen URL yanıttan çıkarılmalı; `computeMetadata` gibi payload-türevi token’lar kanıt olmamalıdır.
5. Login başarısı oturum + korumalı sayfa; LFI gerçek dosya içeriği; IDOR ikinci kimlikle cross-account erişim gerektirir.
6. Rapor bulgu toplamına göre değil, passive/candidate/confirmed/proven sınıflarına göre değerlendirilmelidir.

---

## 9. Yeni oturum / farklı AI için standart çalışma prosedürü

### 9.1 Başlangıç kaydı

Yeni oturum aşağıdaki bilgileri yazarak başlamalıdır:

```text
Seçilen adım:
İlgili kaynak belge(ler):
Mevcut durum (Declared/Regression/Fixture/Lab/Not supported/Belge çelişkisi):
Kapsam dışı olanlar:
Kabul kriteri:
Çalıştırılacak çevrimdışı testler:
Gerekirse yetkili lab:
Beklenen yeni kanıt dosyaları:
```

Ardından ilgili özel belge ve `CAPABILITY_STATUS.md` kaydı okunmalıdır. Sayıların veya destek seviyesinin güncel olduğu varsayılmamalıdır.

### 9.2 Uygulama disiplini

1. Küçük ve yerel bir adım seç; tüm ürünü yeniden yazma.
2. Mevcut modül ve sözleşmeyi koru; shim’e yeni mimari kurma.
3. Negatif ve hata kontrollerini pozitif testle birlikte yaz.
4. Eksik/hatalı/engelli/denenmemiş işi `clean` veya `completed` gösterme.
5. Hedef yetkisi, scope, credential ve output privacy sınırlarını değiştirme gerekiyorsa önce açıkça belgele.
6. Statik üretim, fixture, lab ve release kanıtını birbirine karıştırma.
7. Canlı hedef yalnız açık yetki ve belirlenmiş süre/bütçe ile kullanılmalıdır.
8. Yeni tool/handler eklenirse runner ve capability identifier da eklenmelidir.

### 9.3 Kapanış ve geriye dönük kabul

İş bitmeden önce:

- [ ] İlgili odaklı testler çalıştırıldı ve gerçek sonuç kaydedildi.
- [ ] Vulnerable ve safe kontroller var.
- [ ] Transport error, blocked, unsupported ve unattempted davranışları var.
- [ ] Önceki bulgular hata halinde korunuyor.
- [ ] Kimlik/scope/credential sızıntısı kontrol edildi.
- [ ] Rapor ve checkpoint güvenli; ham secret yok veya sınırı açıkça yazıldı.
- [ ] Test-source kanıtı ile execution/lab kanıtı ayrıldı.
- [ ] Açık kalan işler listelendi.

Sonra:

1. `capability_evidence.json` içine yeni kanıt kaydını ekle; generated Markdown/JSON’u elle düzenleme.
2. `python scripts/generate_capability_inventory.py` çalıştır.
3. `python scripts/generate_capability_inventory.py --check` ile tazeliği doğrula.
4. Sonuç raporunu ve artifact yolunu kaydet.
5. Bu ana belgede ilgili adımı **yapılmakta → yapıldı** taşı; açık sınırı silme.
6. `SUPPORT_MATRIX.md` ve kullanıcı belgeleriyle durum çelişkisini gider.

### 9.4 Oturum kapanış notu şablonu

```text
Tamamlanan adım:
Değiştirilen sözleşme/davranış:
Yapılmayanlar ve nedenleri:
Çalıştırılan komutlar ve gerçek sonuçlar:
Yeni regresyon kanıtı:
Yeni fixture/lab kanıtı:
Rapor/artifact yolu:
Capability evidence değişikliği:
Kalan açık işler:
Sonraki önerilen adım:
```

---

## 10. Hızlı durum panosu

### Belgelere göre yapılmış ana başlıklar

- [x] Motor ayrıştırması ve geriye uyumlu shim.
- [x] Deterministik coverage/exploit/proof kapıları.
- [x] Native web audit ve hata/kapsam raporu.
- [x] 25 hücrelik detector fixture matrisi.
- [x] Korunan sayfa login kanıtı ve identity worklist/checkpoint.
- [x] OpenAPI/Swagger JSON runtime coverage ve okunabilir görünüm.
- [x] Legacy SSH, oturum ve raporlama altyapısı.
- [x] 16 canonical template’in in-memory fixture çalışması.
- [x] Read/write RAG, lexical fallback ve verified learning.
- [x] Finding delta + append-only lifecycle journal.
- [x] Offline AI/eval/runner/CI kanıt altyapısı.
- [x] DVWA tarihsel SQLi regresyonunun kapatılması.

### Açık ana başlıklar

- [ ] Her araç ve sınıf için gerçek runtime/lab/release matrisi.
- [ ] Browser/external/generated-code runtime uyumluluğu ve kanıtı.
- [ ] Çok uygulamalı genel precision/recall/cost değerlendirmesi.
- [ ] Bütün araçlar için semantik coverage ve HTML/SARIF ortak görünümü.
- [ ] Native JSON login, OAuth/SSO/MFA ve multi-origin semantik yetki.
- [ ] YAML/ref/tam şema ve semantik API doğrulaması.
- [ ] Gerçek hedef/browser exploit kanıtı.
- [ ] Triage/ownership/remediation retest/crash-stress.
- [ ] RAG A/B görev kalitesi ve dış corpus lisans süreci.
- [ ] Tool-wide Kali/BlackArch/generic runner uyumluluğu.
- [ ] Tarihsel prompt/mutation/detection/transport derinlik işleri.
- [ ] Lisans ve ürün operasyon sınırlarının netleştirilmesi.
- [ ] Metasploit ve diğer belge çelişkilerinin çözümü.

---

## 11. Kaynak belge kapsamı ve izlenebilirlik

Bu ana belge `docs/` altındaki 19 Markdown dosyasının tamamını kapsar. Ayrıntı gerektiğinde aşağıdaki özgün belgelere dönülmelidir; bu dosya onların yerine geçen tek çalışma rehberidir, kanıtın kendisi değildir.

| Kaynak belge | Ana belgede karşılığı |
|---|---|
| `README.md` | Belge hiyerarşisi, destek sınırları, Metasploit çelişkisi: §0, §3.5, §11 |
| `ARCHITECTURE.md` | İki katman, paket haritası, motor ayrışması, tarihsel sayımlar: §1–3, §5.1 |
| `AUTH_VERIFICATION.md` | Korunan sayfa login kanıtı, form kanıtı, auth matrisi ve açık işler: §4.3, §5.4, §6.5 |
| `CAPABILITY_EVIDENCE.md` | Evidence ledger, kaynak/kanıt türleri, regeneration ve “passed” yasağı: §0, §5.10, §9 |
| `CAPABILITY_STATUS.md` | 99 handler, 16 template, çalışma/evidence kayıtları, test bağlantıları: §3, §5, §7.6 |
| `COMPETITIVE_CAPABILITY_REVIEW.md` | Rekabet konumu, ölçüm/CI/workflow/ürünleşme öncelikleri ve lisans notu: §4.11, §6.3, §6.12 |
| `EXECUTION_POLICY.md` | Kaldırılan yaklaşımın tarihsel belgesi; yalın modelde aktif ürün kapsamı değil |
| `EXPLOIT_GENERATION.md` | 16 template, üretim/statik/execution ayrımı, canonical fixture: §4.5, §5.7, §6.7 |
| `FINDING_LIFECYCLE.md` | Delta, signature, resolved sınırı, lifecycle journal ve açık işler: §4.7, §5.9, §6.8 |
| `FONKSIYON_ENVANTERI.md` | AST kaynak envanteri, modül sorumlulukları ve sayım uyarısı: §2–3.1 |
| `GELISTIRME_YOL_HARITASI.md` | Tarihsel mevcut/boşluk analizi, runtime düzeltmeleri ve teknik açık işler: §5.2, §5.11, §6.11 |
| `IDENTITY_COVERAGE.md` | Kimlik × endpoint × metot, native planner, checkpoint ve açık işler: §4.3, §5.4, §6.5 |
| `RAG_ARCHITECTURE.md` | Read/write RAG, corpus, fallback, ranking, learning ve ölçüm sınırları: §4.6, §5.8, §6.9 |
| `RUNNER_EVALUATION.md` | SSH profilleri, preflight, offline/local eval, 25 hücre ve açık lab işleri: §4.10, §5.3, §5.10, §7.4 |
| `scanner-dvwa-level-analysis.md` | Eski DVWA kök nedenleri, sonraki düzeltme ve v9 sonucu: §5.2, §8.1 |
| `SUPPORT_MATRIX.md` | Declared/Regression/Fixture/Lab/Released/Not supported seviyeleri ve release kuralı: §0, §3.4–3.5 |
| `TESTASP_ZAFIYET_REFERANSI.md` | Tarihsel ground-truth, TP/FP/FN, SSI/SSRF negatif kontrolleri: §5.11, §8.2–8.3 |
| `WEB_AUDIT_COVERAGE.md` | Native coverage alanları, incomplete davranışı, pasif analiz ve araştırma sınırları: §4.1–4.2, §5.3, §6.4 |
| `API_COVERAGE.md` | Sözleşme/runtime eşleştirme, gereklilikler, wrapper gözlemleri, görünüm ve açık işler: §4.4, §5.5, §6.6, §7.3 |

### 11.1 Korunması gereken belge hiyerarşisi

- **Bu dosya:** Günlük çalışma ve oturum devri için tek ana rehber.
- **`capability_evidence.json`:** İnsan tarafından düzenlenen kanıt defteri.
- **`CAPABILITY_STATUS.md` / `capability_status.json` / `FONKSIYON_ENVANTERI.md`:** Üretilen kaynak ve kanıt katalogları; elle düzenlenmez.
- **Özel sözleşme belgeleri:** Coverage, API, auth, RAG ve generation ayrıntılarının açıklamaları. `EXECUTION_POLICY.md` ise yalnız kaldırılan yaklaşımın tarihsel kaydıdır; aktif rehber değildir.
- **Tarihsel belgeler:** Eski hata/lab/rekabet kanıtı; güncel destek iddiası olarak kullanılmaz.

---

## 12. Sonuç — projenin açık durumu

AgenticScanner belgelere göre yalnızca tool wrapper koleksiyonu değildir. Deterministik tarama, AI orkestrasyonu, legacy tool execution, kimlik/API kapsamı, canonical fixture çalıştırma, RAG, lifecycle ve değerlendirme altyapıları önemli ölçüde kurulmuştur. Bununla birlikte proje **genel olarak tamamlanmış veya release-certified bir ürün değildir**. Aktif ürün yönü ek onay katmanları olmadan yalın legacy çalışma modelidir.

En doğru çalışma çerçevesi şudur:

> **Geniş kaynak envanteri mevcut; güçlü dar regresyon ve fixture kanıtları mevcut; sınırlı tarihsel lab kanıtları mevcut; bütün araçlar ve genel hedefler için runtime/lab/release kanıtı ve bazı belge çelişkilerinin çözümü devam etmektedir.**

Bir sonraki oturum için önerilen ilk iş **6.1 BASE-1 kanıt matrisini düzeltmek ve belge çelişkilerini gidermek**, ardından **6.2 browser/external runner’ı sadeleştirmek ve 6.3 çok uygulamalı değerlendirmeyi kurmaktır**. Her yeni çalışma, kanıt seviyesini yükseltirken mevcut açık sınırları ve negatif kontrolleri korumalıdır.

---

## 13. Policy / SAFE-1 kod denetimi — 2026-12-16 (tarihsel, kaldırma öncesi)

> **Tarihsel okuma notu:** Bu bölüm kaldırma öncesi çalışma ağacını belgeler. Burada adı geçen SAFE-1 modülleri ve testler bölüm 14'teki çalışmayla silindi; eski kaynak bağlantılarının bir kısmı bu nedenle artık mevcut değildir. Güncel ürün davranışı için bu bölüm değil, bölüm 14 esas alınmalıdır.

> **Denetim kapsamı:** Bu bölüm doğrudan mevcut çalışma ağacındaki kaynak kod, CLI çağrı yolları, testler, Markdown belgeleri ve Git geçmişi incelenerek yazıldı. Canlı hedef taraması, gerçek browser veya SSH taraması yapılmadı. Denetimde `HEAD=f887484` idi; çalışma ağacında çok sayıda önceden mevcut, commitlenmemiş değişiklik vardı. Bu nedenle aşağıdaki satır numaraları denetim anındaki çalışma ağacını gösterir.
>
> **Yapılan değişiklik:** Bu denetim sırasında ürün kodu değiştirilmedi veya policy kaldırılmadı; yalnızca bu ana kılavuz güncellendi.

### 13.1 Kısa sonuç

1. **Policy yalnızca dokümanda kalmış bir özellik değildir.** CLI, engine, tool dispatcher, HTTP, SSH, browser, generated PoC ve resume yollarında çalışan kontrollerdir.
2. Kullanıcının bildirdiği “bazı fonksiyonlar çalışmıyor, bağlamlar aktif olmuyor” davranışını açıklayan somut kapılar vardır: dış araçların reddi, browser engeli, OOB/verifier'ın başlatılmaması, RAG'in salt-okunur olması, generated PoC erken dönüşleri, HTTP method/bütçe/scope kontrolleri ve per-action onay.
3. Normal CLI'de yalın legacy artık varsayılan değildir. `scan` için açık `--legacy` verilmezse policy modu ve bütçeler istenir. `hunt`, `bounty`, `scope`, `zap`, `burp` ve legacy `resume` da açık `--legacy` ister.
4. **Kasıtlı sabotaj kanıtlanmadı.** Git geçmişi policy'nin eklenmesini, sonra kısmen kaldırılmasını ve mevcut commitlenmemiş değişikliklerle yeniden etkinleştirilmesini gösteriyor. Bu, dağınık ve riskli bir entegrasyon durumudur; tek başına kötü niyet kanıtı değildir.
5. Ana kılavuzun önceki “aktif ürün yalnız legacy” anlatımı mevcut çalışma ağacıyla uyuşmuyordu. Bu bölüm, hedeflenen ürün yönü ile fiilî kod durumunu birbirinden ayırır.

### 13.2 Fiilî çağrı zinciri

```text
agenticscanner scan TARGET
  └─ cli._require_scan_policy()
     ├─ --legacy → execution_policy=None
     └─ policy modu → cli._scan_execution_policy()
        └─ ExecutionPolicy(targets, allowed_tools, mode, budgets, window)
           └─ AgenticPentestEngine(execution_policy=...)
              └─ ToolExecutor(execution_policy=...)
                 └─ execute(tool, args)
                    └─ admit_with_operator()
                       ├─ policy_profiles.profile_error()
                       └─ ExecutionPolicy.admit()
                          ├─ scope / exclude / window / duration
                          ├─ tool allowlist / call budget
                          ├─ observe / bounded / approved kararı
                          └─ gerekirse exact-argument operatör onayı
                             └─ admitted_operation → _tool_* handler
                                ├─ HTTP: TransportPermit + request budget
                                └─ SSH: ssh_command_access + exact-command ticket
```

`@guard_tool_handlers` yalnız `execute()` üzerinden gelen çağrıları değil, doğrudan `_tool_*` çağrılarını da sarar. Böylece engine'in autorun yolları da admission'dan geçebilir. Resume sırasında kayıtlı policy ve harcanmış sayaçlar engine kurulmadan önce geri yüklenir.

### 13.3 Modların gerçek davranışı

| Başlatma biçimi | Fiilî sonuç |
|---|---|
| `scan TARGET` | `--legacy` veya `--policy-mode` yoksa `ValueError`; tarama başlamaz. [`cli.py:153-158`](../agenticscanner/cli.py) |
| `scan TARGET --legacy` | `execution_policy=None`; SAFE-1 admission uygulanmaz. Normal scope, URL doğrulama, kimlik/proof ve teknik bütçeler yine çalışır. |
| `observe` | Yalnız `READ_TOOLS | LOCAL_TOOLS`; entegre HTTP'de yalnız GET/HEAD. Aktif `web_audit` `observation_mode` ile reddedilir. [`execution_policy.py:290-332`](../agenticscanner/infra/execution_policy.py) |
| `bounded` | `HIGH_IMPACT_TOOLS` için `operator_approval_required`; browser/external profiller yine çalışmaz. |
| `approved` | Her tool + normalize argüman birleşimi için tek kullanımlık etkileşimli onay gerekir. Onay, browser/external profil engelini kaldırmaz. [`operator_approval.py:19-55`](../agenticscanner/infra/operator_approval.py) |
| Policy sonucu incomplete | Rapor `execution_policy.status=incomplete`; CLI çıkış kodu 2 olur. [`cli.py:167-170`](../agenticscanner/cli.py) |

**İki ayrı araç listesi çelişiyor:** `READ_TOOLS` dokuz araç içerir; fakat `api_spec`, `browser_crawl`, `http2_check` ve `whatweb` merkezi profil kapısında blocked oldukları için observe modunda fiilen kullanılamaz. Denetimde çalıştırılan saf policy kontrolü `observe_web_audit=False observation_mode` sonucunu verdi.

### 13.4 Aktif kod haritası ve bağlantılar

| Katman | Dosya ve önemli kod | Ne yapıyor? |
|---|---|---|
| CLI zorunluluğu | [`cli.py:147-218`](../agenticscanner/cli.py), [`cli.py:375-469`](../agenticscanner/cli.py) | `--legacy` ayrımı, policy argümanları, zaman penceresi, allowlist ve bütçe zorunluluğu. |
| Diğer CLI komutları | [`cli.py:299`](../agenticscanner/cli.py), [`cli.py:1188`](../agenticscanner/cli.py), [`cli.py:1765`](../agenticscanner/cli.py), [`cli.py:1835`](../agenticscanner/cli.py), [`cli.py:1891`](../agenticscanner/cli.py) | `hunt`, `bounty`, `scope`, `zap`, `burp` için açık legacy şartı. |
| Karar motoru | [`execution_policy.py:92-106`](../agenticscanner/infra/execution_policy.py), [`execution_policy.py:126-389`](../agenticscanner/infra/execution_policy.py) | Modlar, read/high-impact listeleri, scope, allowlist, call/request bütçeleri, süre ve onay kararları. |
| Araç profilleri | [`policy_profiles.py:3-42`](../agenticscanner/infra/policy_profiles.py) | `REVIEWED_TOOLS`, `BROWSER_TOOLS`, `EXTERNAL_TOOLS`; browser/external çağrıyı handler öncesinde reddeder. |
| Dispatcher sınırı | [`execution_boundary.py:87-110`](../agenticscanner/infra/execution_boundary.py), [`execution_boundary.py:179-301`](../agenticscanner/infra/execution_boundary.py) | Admission bağlamı, revocable HTTP permit, direct handler sarmalama, yutulan denial'ı incomplete yapma. |
| Operatör onayı | [`operator_approval.py:12-55`](../agenticscanner/infra/operator_approval.py) | Profil kontrolü, tek argüman kombinasyonuna bağlı prompt ve tek kullanımlık onay. |
| Ana dispatcher | [`_tool_executor.py:47-61`](../agenticscanner/agents/_tool_executor.py), [`_tool_executor.py:451-533`](../agenticscanner/agents/_tool_executor.py) | Executor'a policy taşır; tool admission, registry engeli ve `BLOCKED by execution policy` sonuçları. |
| Merkezi curl | [`_tool_executor.py:4456-4559`](../agenticscanner/agents/_tool_executor.py), [`guarded_curl.py:13-84`](../agenticscanner/infra/guarded_curl.py) | Method/scope/request bütçesi; redirect, proxy, ek curl seçeneği ve dosya giriş/çıkışı sınırları. |
| SSH | [`ssh_policy.py:30-84`](../agenticscanner/infra/ssh_policy.py), [`ssh_executor.py:378-435`](../agenticscanner/tools/ssh_executor.py) | Exact-command, timeout/sudo/thread bağlı tek kullanımlık bilet; izinsiz bağlantı ve komut reddi. |
| BaseTool / registry | [`base.py:61-127`](../agenticscanner/tools/base.py) | Policy altında availability probe, incelenmemiş komut ve korumasız fallback engeli. |
| Native HTTP audit | [`web_audit.py:486-669`](../agenticscanner/scanners/web_audit.py), [`web_audit.py:4173-4207`](../agenticscanner/scanners/web_audit.py) | Request permit, redirect ve header denetimi, policy denial kaydı; korumasız scanner/proxy engeli. |
| TLS / HTTP adapter | [`transport_tls.py:80-253`](../agenticscanner/scanners/transport_tls.py), [`guarded_http.py:11-39`](../agenticscanner/infra/guarded_http.py) | Aynı scope/method/bütçe ve incomplete davranışını yardımcılara taşır. |
| Browser | [`browser_automation.py:175-184`](../agenticscanner/tools/browser_automation.py), [`policy_profiles.py:35-42`](../agenticscanner/infra/policy_profiles.py) | Policy bağlamında doğrudan Chromium `isolated_browser_runner_required` ile durur; merkezi kapı daha önce de reddeder. |
| Engine özellikleri | [`_engine.py:136-167`](../agenticscanner/agents/_engine.py), [`_engine.py:244-266`](../agenticscanner/agents/_engine.py) | OOB ve verifier policy varken kurulmaz; RAG `read_only=True` olur. |
| Generated PoC | [`_engine_exploitation.py:9-20`](../agenticscanner/agents/_engine_exploitation.py), [`_engine_exploitation.py:71-86`](../agenticscanner/agents/_engine_exploitation.py) | Policy aktifse proof ve run/refine execution erken dönüş yapar; kod üretimi bundan ayrıdır. |
| Resume / journal | [`session_policy.py:70-156`](../agenticscanner/infra/session_policy.py), [`memory.py:54-56`](../agenticscanner/intel/memory.py) | Kayıtlı policy'yi ve sayaçları geri yükler; policy'yi `--legacy` ile düşürmeyi reddeder. |
| Research | [`research_tool.py:31-33`](../agenticscanner/tools/research_tool.py) | Aktif policy bağlamında `protected_execution_blocked` üretir. |
| RAG promptu | [`rag.py:1245-1251`](../agenticscanner/intel/rag.py) | AI'a policy/scope/approval kurallarına uyma talimatı verir; runtime engeli değil, prompt etkisidir. |
| Capability üretimi | [`generate_capability_inventory.py:89-145`](../scripts/generate_capability_inventory.py) | Her handler için policy profili ister; kataloğa `policy_profile` yazar. |

API/auth tarafında `api_security_tool.py`, `api_audit.py` ve `auth_attack_tool.py` de `request_guard` alır; bunlar ayrı policy motorları değil, yukarıdaki `TransportPermit` ve `BaseTool` sınırına bağlanan yardımcılardır.

### 13.5 Hangi fonksiyonlar neden çalışmıyor?

- **Dış SSH araçları:** Denetim anında `EXTERNAL_TOOLS` içinde 58 isim vardı. Nmap, sqlmap, nuclei, nikto, gobuster, Metasploit ve benzerleri policy modunda allowlist'e yazılsa ve approved seçilse bile `tool_transport_profile_unreviewed` ile reddedilir.
- **Browser:** Üç browser handler `BROWSER_TOOLS` içindedir ve merkezi kapıdan geçemez. Executor'un browser kurma koduna normal policy dispatcher'ıyla ulaşılamaz.
- **Registry eklentileri:** `registry_plugin_unreviewed`; registry tool'unun kendi `scan/run` metoduna düşülmez.
- **Aktif web audit:** Observe modunda `observation_mode`, bounded modda `operator_approval_required`; yalnız uygun profil + approved + her eylem onayıyla ilerleyebilir.
- **HTTP testleri:** Scope dışılık, süre/pencere, request bütçesi, GET/HEAD dışı observe isteği, redirect, proxy ve incelenmemiş header/curl seçeneği ayrı ret nedenleridir.
- **OOB ve verifier:** Policy nesnesi varken constructor hiç oluşturmaz; bu bağlamların özellik listesinde görünmemesi doğrudan bu koşullardan kaynaklanır.
- **RAG öğrenme/yazma:** Retrieval çalışabilir; fakat policy varken read-only olduğu için seed/learn/write yolları kullanılamaz.
- **Generated exploit execution:** `_run_exploit_proof` boş string, `_run_exploit_code` `(False, "", False)` döner. Bu, “exploit üretilemedi” değil “üretilen kod bu profilde çalıştırılmadı” demektir.
- **Resume:** Policy'li oturum `--legacy` ile açılmaz; harcanan bütçeler yenilenmez ve onaylar resume'da taşınmaz. Eski policy penceresi/bütçesi dolduysa araçlar yeniden engellenebilir.

### 13.6 Somut hata ve tutarsızlıklar

#### POL-1 — `run_scan.py` kendi yapılandırmasıyla aktif audit çalıştıramaz

[`run_scan.py:7-16`](../run_scan.py) `--policy-mode observe --policy-tools web_audit` kullanır. `web_audit`, `READ_TOOLS` içinde değildir ve `HIGH_IMPACT_TOOLS` içindedir. Saf policy kontrolü `False / observation_mode` verdi. Dolayısıyla bu örnek scriptin ana taraması daha handler'a girmeden engellenir.

#### POL-2 — Varsayılan CLI ile ana kılavuzun “legacy tek model” yönü çelişiyor

[`cli.py:153-158`](../agenticscanner/cli.py) açık bayrak yoksa taramayı reddeder. Bu davranış “legacy tek ve doğrudan çalışma modeli” değil, kullanıcıyı SAFE-1 veya açık `--legacy` arasında seçime zorlayan çift modlu ürün davranışıdır.

#### POL-3 — İzole browser runner bağlı ve çalışır durumda değil

- Merkezi profil kapısı browser'ı handler öncesinde reddeder.
- [`_tool_executor.py:1724-1737`](../agenticscanner/agents/_tool_executor.py), [`_tool_executor.py:1826-1839`](../agenticscanner/agents/_tool_executor.py) ve [`_tool_executor.py:1888-1911`](../agenticscanner/agents/_tool_executor.py) `isolated_runner=None` verir.
- [`browser_automation.py:93-106`](../agenticscanner/tools/browser_automation.py) içindeki proxy `evaluate()` için `None`, `content()` ve `title()` için boş string döndürür; bunlar tam browser eşdeğeri değildir.
- [`isolated_runners.py`](../agenticscanner/infra/isolated_runners.py) mevcut olsa da `create_browser_runner` için üretim çağrı sitesi bulunamadı. Bu dosya ayrıca denetimde untracked durumdaydı.

Sonuç: “izole runner dosyası var” ifadesi browser yeteneğinin policy altında kullanılabilir olduğu anlamına gelmez.

#### POL-4 — Autorun'ların policy'de topluca kapalı olduğu dokümanı kodla uyuşmuyor

[`EXECUTION_POLICY.md:48-49`](EXECUTION_POLICY.md) otomatik legacy recon/browser/API/exploitation başlangıç sürücülerinin policy modunda kapalı olduğunu söyler. Mevcut [`_engine.py:4366-4509`](../agenticscanner/agents/_engine.py) autorun koşullarında `execution_policy` kontrolü yoktur; bunlar çalışır ve her direct handler kendi admission kapısında reddedilebilir/onay isteyebilir. `guard_engine_scope` ise yalnız [`execution_boundary.py:52`](../agenticscanner/infra/execution_boundary.py) içinde tanımlıdır; kaynakta gerçek bir dekoratör kullanımı bulunamadı.

#### POL-5 — Yardımcı servislerin kapalı olduğu dokümanı eksik/yanlış

[`EXECUTION_POLICY.md:27-29`](EXECUTION_POLICY.md) RAG, CVE, notification, OOB ve verifier'ın kapalı olduğunu söyler. Kodda OOB/verifier gerçekten kapalı, RAG salt-okunur; fakat CVE [`_engine.py:169-179`](../agenticscanner/agents/_engine.py) ve notifier [`_engine.py:236-242`](../agenticscanner/agents/_engine.py) policy koşulu olmadan başlatılır. Kök README'nin RAG retrieval-only anlatımı kodla daha uyumludur.

#### POL-6 — Yarım kaldırma yorumları ile aktif kod aynı dosyalarda duruyor

Örneğin [`_tool_executor.py:1724-1732`](../agenticscanner/agents/_tool_executor.py) “Policy system removed” derken aynı akış `make_transport_permit(self)` çağırır; [`_engine.py:4968-4982`](../agenticscanner/agents/_engine.py) rapora aktif policy özetini ekledikten hemen sonra “Policy system removed - no execution policy in report” yorumu taşır. Bunlar davranış kanıtı değil, bakım sırasında yanlış yönlendiren kalıntılardır.

#### POL-7 — Capability katalogları kaynakla güncel değil

Denetimde policy profili sayımı **45 reviewed + 3 browser + 58 external = 106 classified** idi. `python scripts/generate_capability_inventory.py --check` şu sonucu verdi:

```text
Stale generated docs: docs/CAPABILITY_STATUS.md, docs/FONKSIYON_ENVANTERI.md, docs/capability_status.json
```

Bu nedenle eski 96/99 handler ve 43/53 profil sayıları güncel kaynakla birlikte kullanılmamalıdır. Generated Markdown/JSON elle düzeltilmemeli; kaynak ve evidence kararı netleştikten sonra üretici çalıştırılmalıdır.

### 13.7 Git geçmişi — kim ekledi, kaldırma neden karışık?

| Tarih / kayıt | Doğrulanan olay |
|---|---|
| `92e5d27`, 2026-12-01 | `execution_policy.py` için görülen ilk ekleme; “Agent host session ... turn 6”. |
| `4199b03`, 2026-12-03 | `feat: add guarded execution, offline evaluation and verified login`; execution boundary, policy profilleri, CLI, SSH, browser, session ve çok sayıda test/dokümanı birlikte ekleyen büyük SAFE-1 entegrasyonu. |
| `4f09651`, 2026-12-13 | Policy çekirdek dosyalarını silen ve bazı kapıları no-op yapan büyük değişiklik; aynı committe çok sayıda başka scanner değişikliği de var. |
| `6052fdd`, 2026-12-13 | Dört policy çekirdek dosyasını geri ekledi ve `.kilo/plans/1797171303181-eradicate-policy-enforcement.md` planını oluşturdu. Plan, eksik modüller/import hataları ve yarım stub durumunu açıkça kaydediyor. |
| Denetimdeki `HEAD=f887484` | HEAD sürümünde CLI `_require_scan_policy`, `_require_legacy_cli` ve `ssh_policy_active()` legacy çalışmayı seçen no-op stub durumundaydı. |
| Commitlenmemiş mevcut çalışma ağacı | `cli.py`, `ssh_policy.py`, engine ve ilgili dosyalardaki diff bu no-op davranışı geri alıp policy kontrollerini yeniden etkinleştiriyor. `git blame` bu satırları `Not Committed Yet` gösteriyor. |

Bu kayıtlar “birden fazla otomasyon geçişi ve eksik entegrasyon” sonucunu destekler. Commitlenmemiş değişikliğin hangi oturum/agent tarafından yapıldığı veya kötü niyet taşıdığı Git kanıtlarından belirlenemez. **Sabotaj yerine doğrulanabilir ifade: policy kaldırma/geri getirme işlemleri tutarsız, doküman ve kod senkronizasyonu bozuk, bazı örnekler kendi policy kurallarına takılıyor.**

### 13.8 İlgili doküman haritası

- [`README.md:239-245`](../README.md): Policy modları ve blocked browser/external/generated PoC davranışını anlatır.
- [`EXECUTION_POLICY.md`](EXECUTION_POLICY.md): SAFE-1'in ayrıntılı sözleşmesi; bazı bölümleri yukarıdaki fiilî kodla çelişir.
- [`TODO-geliştirme.md:43-93`](../TODO-geliştirme.md): SAFE-1'i kod kabulü tamamlanmış ürün adımı olarak kaydeder; ana kılavuzun yalın yönüyle stratejik çelişkiyi gösterir.
- [`SUPPORT_MATRIX.md:17-42`](SUPPORT_MATRIX.md): Protected/Blocked destek seviyeleri.
- [`RAG_ARCHITECTURE.md`](RAG_ARCHITECTURE.md): Policy altında retrieval-only RAG.
- [`EXPLOIT_GENERATION.md:20-27`](EXPLOIT_GENERATION.md): Policy altında generated-code execution olmadığını açıklar.
- [`.kilo/plans/1797171303181-eradicate-policy-enforcement.md`](../.kilo/plans/1797171303181-eradicate-policy-enforcement.md): Önceki kaldırma planı ve yarım kalmış durum notları; hedefin kanıtı değil, tamamlanmış iş kanıtı hiç değildir.
- Policy odaklı testler: `test_browser_policy_unit.py`, `test_cli_policy_unit.py`, `test_execution_policy_unit.py`, `test_guarded_curl_unit.py`, `test_operator_approval_unit.py`, `test_policy_resume_unit.py`, `test_safe_acceptance_unit.py`, `test_ssh_policy_unit.py`, `test_web_audit_policy_unit.py`.

### 13.9 Bu denetimde çalıştırılan kontroller

```powershell
.venv\Scripts\python.exe -m pytest tests/test_execution_policy_unit.py tests/test_execution_boundary_unit.py tests/test_ssh_policy_unit.py tests/test_web_audit_policy_unit.py tests/test_cli_policy_unit.py -q
```

**Gerçek sonuç:** `151 passed, 1 failed in 23.10s`. Başarısız test:

```text
test_unguarded_generated_and_local_fallbacks_fail_closed[_local_login-args3-expected3]
Beklenen: [Errno 11001] getaddrinfo failed
Gelen:    [Errno 11002] getaddrinfo failed
```

Bu fark Windows DNS hata kodunun testte sabit beklenmesidir; bir policy reddi veya diğer 151 kontrolün başarısızlığı değildir. Test sonucunu “tamamen geçti” diye raporlamamak gerekir. Policy koleksiyon kontrolünde 135 test toplandı ve import hatası görülmedi.

Ayrıca saf, hedef bağlantısı olmayan policy kontrolleri:

- `observe_web_audit = False, observation_mode`
- READ listesinde olup profil kapısına takılanlar: `api_spec`, `browser_crawl`, `http2_check`, `whatweb`
- `generate_capability_inventory.py --check`: üç generated katalog stale.

Bu denetim canlı hedef/browser/SSH taraması yapmadı. Policy kaldırma veya çalışma uyumluluğu bu testlerle kanıtlanmış değildir.

### 13.10 Policy kaldırılırken korunması gerekenler

`policy` kelimesini global arayıp her satırı silmek projeyi bozar. Aşağıdakiler SAFE-1 admission ile aynı şey değildir:

- Normal hedef scope ve yetki sınırları,
- URL/shell argümanı doğrulama ve güvenli `shlex` kullanımı,
- Login kanıtı, proof guard, fabricated-data/placeholder kontrolleri,
- Timeout, output sınırı, process cleanup, scan bütçesi ve rate limiting,
- Bulguları hata/blocked/incomplete durumunda koruyan coverage modeli,
- Paramiko `RejectPolicy` / `AutoAddPolicy` — bunlar SSH host-key davranışıdır, SAFE-1 aracı değildir; ayrı operasyonel karardır,
- HTTP `Content-Security-Policy` analizi,
- RAG `approved_methodology` trust etiketi,
- İlk hedef yetkilendirme sorusu — per-action SAFE-1 onayından ayrıdır.

### 13.11 Güvenli kaldırma planı — henüz uygulanmadı

1. **Çalışma ağacını koru:** Mevcut commitlenmemiş değişikliklerin sahipliğini netleştir; `git reset`, `checkout` veya toplu dosya geri alma kullanma. Önce odaklı bir yedek/patch ve temiz karşılaştırma noktası oluştur.
2. **Tek ürün sözleşmesi seç:** Hedef legacy ise varsayılan `scan/resume/hunt/...` davranışını policy olmadan doğrudan çalıştır. CLI, Python API ve örnek scriptleri aynı sözleşmeye getir.
3. **Dispatcher'dan başlayarak küçük adımlarla ayır:** `guard_tool_handlers`, `admit_with_operator`, `profile_error`, `admitted_operation`, `make_transport_permit` ve SSH exact-ticket akışını tek çağrı grafiği olarak ele al. Yalnız CLI bayraklarını silmek alt katman engellerini bırakır.
4. **İkili feature yollarını tekle indir:** OOB, verifier, RAG, browser, external tools, registry ve generated PoC için policy/legacy çatallarını kaldırırken gerçek legacy gövdesini koru. `if execution_policy is None` satırını körlemesine silmek yanlış dalı da silebilir.
5. **Oturum geçişini tasarla:** Eski policy'li checkpoint/journal kayıtlarını bozuk veya yetkisiz yeni çalışma gibi göstermeden, açık bir legacy migration kararıyla ele al. Credential ve onay verisini taşıma.
6. **Testleri yeşile boyamak için silme:** Policy testlerini kaldırmadan önce aynı tool/SSH/browser/PoC yolları için legacy olumlu, hata, timeout, scope ve cleanup regresyonları yaz. Sonra SAFE-1'e özgü test ve generated profil zorunluluğunu bilinçli olarak kaldır.
7. **Katalog ve belgeleri son adımda eşitle:** `policy_profile` üretim bağımlılığını kaldır; README, SUPPORT_MATRIX, EXECUTION_POLICY, TODO ve bu rehberi aynı gerçek davranışa getir. Generated dosyaları üreticiyle yenile ve `--check` çalıştır.
8. **Katmanlı doğrula:** Önce import/collection ve odaklı offline testler; sonra tam testler; en son yalnız açık yetkili labda gerçek SSH, browser, external tool ve generated PoC doğrulaması. Başarısız/blocked/denenmemiş işi temiz sayma.

### 13.12 Sonraki iş için kabul kriteri

Legacy'ye dönüş / policy kaldırma çalışması ancak şu durumda tamamlanmış sayılmalı:

- Kullanıcı `agenticscanner scan TARGET` dediğinde ayrı policy modu/bütçesi istenmeden aynı legacy akış başlar.
- Nmap/sqlmap/nuclei gibi mevcut handler'lar policy allowlist/onayı olmadan kendi normal bağımlılık ve hata sonuçlarına ulaşır.
- Browser, OOB, verifier, RAG ve generated PoC kararları yalnız kendi teknik yapılandırmalarına bağlıdır; SAFE-1 yüzünden sessizce devre dışı kalmaz.
- Kaynakta `BLOCKED by execution policy`, `ssh_policy_active`, `admit_with_operator` ve `profile_error` aktif çağrı yolu kalmaz.
- Normal scope, input validation, proof ve hata raporlama testleri geçer; canlı lab sonucu ayrı raporlanır.
- Dokümanlar ve generated kataloglar aynı kod anlık görüntüsünü anlatır.

**Denetimin ana hükmü:** Mevcut proje policy yüzünden gerçekten kısıtlanıyor; bu kullanıcının hayal ettiği bir durum değil. Ancak çözüm toplu silme değil, mevcut çalışmaları koruyan, testli ve aşamalı bir legacy sadeleştirmesidir.


---

## 14. SAFE-1 / execution-policy kaldırma ve legacy’ye dönüş — 2026-12-16

> **Durum:** Tamamlandı — kullanıcının açık isteğiyle SAFE-1 ve execution-policy aktif ürün kodundan kaldırıldı. Ürün tek doğrudan legacy çalışma modeline döndürüldü. Bu bölümdeki sonuçlar çevrimdışı testler ve kaynak/katalog kontrolleriyle doğrulandı; canlı hedef, gerçek SSH sunucusu veya gerçek browser süreciyle ayrı bir lab kabulü yapılmadı.
>
> **Güvenlik yedeği:** Değişiklik öncesi kaynak/test/belge kopyaları ve çalışma ağacı patch'i `C:\Users\deniz\AppData\Local\Temp\agenticscanner-pre-safe1-removal-20261216-005931` altındadır. Mevcut commitlenmemiş kullanıcı çalışmaları reset/checkout ile geri alınmadı.

### 14.1 Güncel çalışma sözleşmesi

- `agenticscanner scan TARGET` policy modu, tool allowlist'i, UTC penceresi, call/request policy bütçesi veya per-action onay istemeden doğrudan legacy akışı başlatır.
- `--legacy`, mevcut scriptler kırılmasın diye kabul edilen deprecated bir geriye uyumluluk bayrağıdır; gerekli değildir.
- `observe`, `bounded`, `approved`, `--policy-mode`, `--policy-tools` ve diğer `--policy-*` seçenekleri kaldırıldı.
- ToolExecutor native handler'lara ve ToolRegistry fallback'ine admission/profile kontrolü olmadan gider.
- Browser doğrudan Playwright kullanır; izole proxy ve SAFE-1 runner yolu yoktur.
- OOB ve verifier engine constructor'ında yeniden kurulur; RAG legacy read/write ve verified-learning davranışını kullanır.
- Generated PoC run/refine/proof yolları policy erken dönüşü olmadan mevcut enable, kategori, placeholder, proof ve çalışma bütçesi kontrolleriyle çalışır.
- Resume eski policy'li checkpoint'i legacy oturum olarak okur. Bulgular, bilgi tabanı, kimlik/API/coverage geçmişi ve çalışma sayaçları korunur; policy zaman penceresi, allowlist ve onaylar geri yüklenmez.
- Customer CI, açık yetkilendirme ve ayrı iteration/wall-clock bütçeleriyle legacy tarama yapar; JSON/SARIF gate ve ham raporları yüklememe davranışı korunur.

### 14.2 Kaldırılan SAFE-1 altyapısı

Aşağıdaki aktif modüller ve bunlara özel testler silindi:

```text
agenticscanner/infra/execution_policy.py
agenticscanner/infra/execution_boundary.py
agenticscanner/infra/policy_profiles.py
agenticscanner/infra/operator_approval.py
agenticscanner/infra/ssh_policy.py
agenticscanner/infra/guarded_curl.py
agenticscanner/infra/guarded_http.py
agenticscanner/infra/isolated_runners.py
agenticscanner/infra/session_policy.py
agenticscanner/infra/session_journal.py
docs/EXECUTION_POLICY.md
.github/workflows/protected-scan.yml
```

Policy'ye özel `test_execution_policy_unit.py`, `test_execution_boundary_unit.py`, `test_ssh_policy_unit.py`, `test_browser_policy_unit.py`, `test_cli_policy_unit.py`, `test_guarded_curl_unit.py`, `test_operator_approval_unit.py`, `test_policy_resume_unit.py`, `test_safe_acceptance_unit.py` ve `test_web_audit_policy_unit.py` kaldırıldı. Ürün işlevlerini ölçen karma test dosyaları silinmedi; yalnız eski policy beklentileri ayıklandı.

Bunların yerine:

- [`session_runtime.py`](../agenticscanner/infra/session_runtime.py): genel CLI resource ownership, engine yaşam döngüsü ve legacy resume.
- [`target_lock.py`](../agenticscanner/infra/target_lock.py): policy journal olmadan OS tabanlı target/session kilidi.
- [`authorized-scan.yml`](../.github/workflows/authorized-scan.yml): yetkili legacy CI taraması.
- [`test_legacy_execution_regression.py`](../tests/test_legacy_execution_regression.py): policy’siz CLI, handler/registry, OOB/verifier/RAG, browser ve eski checkpoint regresyonları.

### 14.3 Korunan ürün kapasiteleri

Policy ayıklanırken aşağıdakiler bilinçli olarak korundu:

- Bütün mevcut native `_tool_*` handler'ları ve ToolRegistry köprüsü,
- SSH bağlantısı/havuzu, SFTP, tool discovery, timeout ve kısmi komut çıktısı,
- Merkezi curl cookie/auth header, WAF/stealth, HTTP/2 ve retry davranışı,
- Native crawl → passive → active → OAST, detector coverage ve incomplete kayıtları,
- Login protected-page kanıtı, atomik oturum değişimi ve credential ledger,
- Direct Playwright scan/crawl/DOM-XSS/prototype-pollution/dom-clobbering,
- API discovery/audit ve endpoint'in kendi teknik istek bütçesi,
- RAG retrieval/seed/ingest/verified learning ve lexical fallback,
- Generated-code execution, proof guard, placeholder/fabricated-data kontrolleri,
- Normal hedef scope, URL/shell doğrulaması, timeout, rate limit ve process cleanup,
- Finding lifecycle, delta, JSON/HTML/Markdown/SARIF/PDF/bounty raporlama.

`finding_lifecycle.py` içindeki `execution_policy` anahtarı yalnız **eski raporlardaki incomplete durumunu okuyup yanlış `resolved` üretmemek** için tutuldu; bir policy motoru veya execution kapısı değildir.

### 14.4 Capability ve doküman eşitlemesi

- `scripts/generate_capability_inventory.py` artık handler başına `policy_profile` istemiyor ve kataloğa bu alanı yazmıyor.
- Silinen SAFE-1 test/evidence kayıtları defterden ayıklandı; geçerli SQLmap kanıtları korunarak `sqlmap-ordering` ve `sqlmap-finding-link` geri eklendi.
- Yeni `legacy-execution-regression` kaydı direct handler/registry, CLI, OOB/verifier/RAG, browser ve checkpoint testlerini bağlar.
- `README.md`, `docs/README.md`, `SUPPORT_MATRIX.md`, `RAG_ARCHITECTURE.md`, `EXPLOIT_GENERATION.md`, `WEB_AUDIT_COVERAGE.md`, `AUTH_VERIFICATION.md`, `API_COVERAGE.md`, `IDENTITY_COVERAGE.md`, `RUNNER_EVALUATION.md`, TODO dosyaları ve bu rehber tek legacy modele uyarlandı.
- 13. bölümdeki eski denetim tarihseldir; 6.2'deki “policy olmayan runner sadeleştirmesi” hedefi bu bölümdeki çalışmayla karşılanmıştır. Bundan sonraki işler yeniden SAFE-1/policy eklemeyi gerektirmez.

### 14.5 Gerçek doğrulama sonuçları

**Başlangıç tabanı:** `1765 passed, 1 failed`. Tek başarısızlık policy testindeki Windows DNS hata kodu `11001` yerine `11002` gelmesiydi.

**Ara kontroller:**

- SAFE-1 modülleri silindikten sonra `compileall` ve temel engine/CLI/browser importları geçti.
- Tam collection hatasız: `1304 tests collected`.
- Yeni/düzenlenen odaklı testler: `141 passed`, ardından `55 passed`.
- Yanlış browser preflight beklentisi ve üç eski policy test beklentisi güncellendi.

**Son tam regresyon:**

```powershell
.venv\Scripts\python.exe -m pytest tests -q --tb=short
# 1304 passed in 50.80s
```

**Katalog ve statik kontroller:**

```powershell
.venv\Scripts\python.exe scripts/generate_capability_inventory.py
.venv\Scripts\python.exe scripts/generate_capability_inventory.py --check
# Generated Markdown and JSON catalogs are current; evidence references resolve.
```

CLI `scan --help` çıktısında `--policy-*` seçeneği yoktur; yalnız geriye uyumlu `--legacy` bulunur. Aktif kaynakta `execution_boundary`, `ssh_policy`, `request_guard`, `PolicyBlockedError`, `policy_profile`, `isolated_runner` ve `operator_approval` çağrı yolu kalmamıştır.

### 14.6 Açık sınır ve sonraki çalışma kuralı

Bu çalışma policy kısıtlarını kaldırır ve mevcut çevrimdışı ürün regresyonlarının tamamını geçer. Ancak **1304 testin geçmesi canlı hedef/browser/SSH lab kanıtı değildir**. Gerçek Kali/BlackArch SSH araçları, Playwright süreci, generated PoC ve hedef özelindeki tespit kalitesi için BASE-1/EVAL-1 kapsamında ayrı yetkili lab koşuları gerekir.

Yeni geliştirmede:

1. SAFE-1 veya başka bir per-action admission katmanını geri ekleme.
2. Mevcut legacy modül ve tool sözleşmelerini koru; proof/scope/timeout gibi bağımsız teknik kontrolleri policy sanıp silme.
3. Pozitif testlerle birlikte hata, timeout, blocked, unsupported ve unattempted kontrollerini çalıştır.
4. Her yeni handler için capability/evidence ve gereken runner bağımlılığını ekle; generated katalogları yeniden üret ve `--check` çalıştır.
5. Canlı yürütme/lab iddiasını yalnız gerçek koşu raporuyla kaydet; çevrimdışı test sayısını release kanıtı olarak sunma.

