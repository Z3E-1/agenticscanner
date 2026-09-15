# testasp.vulnweb.com — Zafiyet Referansı & Scanner Doğrulama Oracle'ı

> **Amaç:** Bu belge, kendi yazdığın scanner'ın **recall (hepsini buluyor mu?)** ve
> **precision (uydurmuyor mu?)** ölçümü için bir **ground-truth oracle**'dır.
> Aşağıdaki her satır 2026-09-15'te **canlı hedefe karşı elle doğrulanmıştır**
> (curl ile birinci-el kanıt). Tahmin/klişe bulgu yoktur; doğrulanamayanlar
> açıkça `CANDIDATE` (aday) olarak işaretlidir.

## 0. Nasıl kullanılır (test fixture olarak)

```
Scanner çıktısı  ─┐
                  ├─►  bu oracle ile diff  ─►  TP / FP / FN  ─►  precision & recall
Ground truth     ─┘
```

- **TP (true positive):** oracle'da `REAL` işaretli + scanner buldu → doğru.
- **FP (false positive):** scanner bulgu üretti ama oracle'da yok / `FALSE-POSITIVE` → **precision düşürür**.
- **FN (false negative / miss):** oracle'da `REAL` ama scanner bulamadı → **recall düşürür**.

Her check için standart: **konum → tespit yöntemi → doğrulama (impact) → severity → CWE/OWASP → FP-guard**.

---

## 1. Hedef profili

| Özellik | Değer |
|---|---|
| URL | `http://testasp.vulnweb.com/` (44.238.29.244) |
| Web sunucu | Microsoft IIS **8.5** |
| Uygulama | Classic **ASP** — Acunetix **AcuForum** (forum uygulaması) |
| Veritabanı | Microsoft **SQL Server** (MSSQL) |
| TLS | **Yok** — sadece HTTP (cleartext) |
| Statü | Acunetix'in **kamuya açık, kasıtlı-zafiyetli** scanner test hedefi (yetkili) |

**Önemli:** "sitede şu an mevcut açıklar" ≠ "bu uygulamanın tarihsel açık sınıfları".
Aşağıdaki liste **bugün canlı doğrulanan** durumdur; scanner'ın da canlı doğrulama +
confidence scoring yapması gerekir (statik CVE listesine güvenme).

---

## 2. Ground-truth zafiyet envanteri (elle doğrulandı)

### 2.1 🔴 SQL Injection — auth bypass (Login.asp)

| Alan | Değer |
|---|---|
| Konum | `POST /Login.asp` → `tfUName`, `tfUPass` |
| Tip | Error-based + boolean auth-bypass (MSSQL) |
| Tespit | `tfUName='` → cevap yapısı değişir; `admin' OR '1'='1'-- -` → login |
| **Doğrulama (impact)** | **PROVEN** — `admin' OR '1'='1'-- -` ile geçerli oturum yakalandı; authenticated attack surface erişilebilir |
| Severity | **Critical** (auth bypass) / High (SQLi) |
| CWE / OWASP | CWE-89 / A03:2021-Injection · CWE-287 / A07 |
| FP-guard | Login başarısı **oturum çerezi + korunan sayfaya erişim** ile kanıtlanmalı; sadece "200 döndü" yetmez |

### 2.2 🔴 SQL Injection — Search.asp (tfSearch)

| Alan | Değer |
|---|---|
| Konum | `GET /Search.asp?tfSearch=` |
| Tespit | quote-diff: base `200/2964B` → `tfSearch=test'` **`500/1208B`** → `tfSearch=test''` **`200/2978B`** |
| **Doğrulama** | **REAL** (elle) — tek tırnak MSSQL hatası (500), dengeli çift tırnak düzeltir |
| Severity | High (dump ile Critical) |
| CWE / OWASP | CWE-89 / A03:2021 |
| Sömürü | `sqlmap -u ".../Search.asp?tfSearch=test" -p tfSearch --dbs --dump` |

### 2.3 🔴 SQL Injection — showforum.asp (id)  ⚠️ scan'in ATLADIĞI

| Alan | Değer |
|---|---|
| Konum | `GET /showforum.asp?id=` |
| Tespit | quote-diff: `id=0` **`200/3808B`** → `id=0'` **`500/1208B`** |
| **Doğrulama** | **REAL** (elle) — tek tırnak 500 hatası |
| Not | **Senin scan'in bunu yalnızca "IDOR (unverified)" olarak raporladı — SQLi'yi kaçırdı.** Recall açığı. |

### 2.4 🔴 SQL Injection — showthread.asp (id)  ⚠️ scan'in ATLADIĞI

| Alan | Değer |
|---|---|
| Konum | `GET /showthread.asp?id=` |
| Tespit | quote-diff: `id=1` **`200/3031B`** → `id=1'` **`500/1208B`** |
| **Doğrulama** | **REAL** (elle) |
| Not | Aynı şekilde IDOR olarak raporlandı, SQLi kaçırıldı. |

### 2.5 🔴 Reflected XSS — Search.asp (tfSearch)

| Alan | Değer |
|---|---|
| Konum | `GET /Search.asp?tfSearch=` |
| Tespit | `tfSearch=xssCAN9<b>` → cevapta **`xssCAN9<b>` HAM (encode edilmemiş)** döner |
| **Doğrulama** | **REAL** (elle) — `<b>` ham yansıdı (`&lt;b&gt;` değil) → attribute/HTML context'te script çalışır |
| Severity | High (reflected) |
| CWE / OWASP | CWE-79 / A03:2021 |
| FP-guard | Yansıma **encode edilmemiş** olmalı **ve** çalıştırılabilir context'te (HTML/attr/script) olmalı; salt yansıma XSS değildir |

### 2.6 🟠 Stored XSS — forum gönderileri (CANDIDATE — zincir gerektirir)

| Alan | Değer |
|---|---|
| Konum | `showthread.asp` / forum post alanları (kimlik doğrulamalı) |
| Yüzey | Elle doğrulandı: `showthread.asp` "post" alanları içeriyor (forum) |
| **Durum** | **CANDIDATE** — auth-bypass oturumu (2.1) ile: **post et → thread'i yeniden çek → canary ara** |
| Not | Senin araç auth-bypass oturumunu **yakaladı ama stored-XSS enjeksiyonu için kullanmadı**. En değerli zincir fırsatı. |
| CWE / OWASP | CWE-79 / A03:2021 |

### 2.7 🔴 LFI / Path Traversal — Templatize.asp (item)

| Alan | Değer |
|---|---|
| Konum | `GET /Templatize.asp?item=` |
| Tespit | `item=../../../../../../../../windows/win.ini` |
| **Doğrulama (impact)** | **PROVEN** — `win.ini` içeriği döndü (`; for 16-bit app support`, `[fonts]`, `[extensions]`, `MAPI=1`) |
| Severity | High |
| CWE / OWASP | CWE-98/CWE-22 / A05:2021 (veya A03 path traversal) |
| FP-guard | Somut **dosya içeriği** imzası gerekir (win.ini / /etc/passwd kök satırı); sayfa dökümü ≠ LFI |

### 2.8 🟠 Cleartext HTTP authentication

| Alan | Değer |
|---|---|
| Konum | `/Login.asp` (ve tüm site) — TLS yok |
| Tespit | Password alanı düz HTTP üzerinden POST |
| Severity | Medium/High |
| CWE / OWASP | CWE-319 / A02:2021 |

### 2.9 🟠 CSRF — Login.asp & Register.asp

| Alan | Değer |
|---|---|
| Konum | `POST /Login.asp`, `POST /Register.asp` |
| Tespit | State-changing form'da anti-CSRF token alanı **yok** |
| Severity | Low/Medium (login CSRF) |
| CWE / OWASP | CWE-352 / A01:2021 |
| FP-guard | Token yokluğu + SameSite/Origin kontrolü yokluğu birlikte; sadece "token yok" düşük güven |

### 2.10 🟡 Cookie güvenlik bayrakları (CANDIDATE)

| Alan | Değer |
|---|---|
| Konum | `Set-Cookie: ASPSESSIONID...` |
| Kontrol | `HttpOnly`, `Secure`, `SameSite` **eksik** (doğrula: response header) |
| Severity | Low/Medium |
| CWE | CWE-1004 / CWE-614 |

### 2.11 🟡 Missing security headers

| Konum | Eksikler |
|---|---|
| Tüm response'lar | CSP, X-Frame-Options, X-Content-Type-Options, HSTS, Referrer-Policy |
| Severity | Low (exploit değil, sertleştirme) |
| CWE | CWE-693 |

### 2.12 🟡 IDOR/BOLA (CANDIDATE — 2 kimlik gerekir)

| Konum | Not |
|---|---|
| `showforum.asp?id=`, `showthread.asp?id=` | id enumerate edilebilir; **ama bu endpoint'lerin asıl açığı SQLi (2.3/2.4)**. Gerçek IDOR ancak **iki farklı hesapla cross-account erişim** gösterilerek doğrulanır. Aksi halde "farklı içerik döndü" tek başına IDOR değildir. |

### 2.13 🟢 Diğer düşük/info (verify)

- **Open redirect** adayı: `RetURL=` (Login/Register) — dış URL'e 3xx yönlendirme test et (bu, F003'te yanlışlıkla SQLi denען parametredir — aslında redirect parametresi).
- **HTTP Parameter Pollution:** `RetURL` çift-parametre yansıması (aday).
- **Autocomplete enabled** password alanı (info).
- **Technology disclosure:** `Server: Microsoft-IIS/8.5`, `X-Powered-By: ASP.NET` (info — high değil).

---

## 3. Senin scan'inin skor kartı (28/50 iter, 40 bulgu)

### 3.1 ✅ Doğru bulgular (True Positives)

| Scan ID | Bulgu | Oracle | Durum |
|---|---|---|---|
| AUTHCHAIN | SQLi auth-bypass /Login.asp | 2.1 | ✅ **PROVEN** |
| F002 | LFI /Templatize.asp item | 2.7 | ✅ **PROVEN** |
| F004/F005 | SQLi tfUName/tfUPass | 2.1 | ✅ REAL |
| F036 | SQLi tfSearch /Search.asp | 2.2 | ✅ REAL |
| F040 | XSS tfSearch /Search.asp | 2.5 | ✅ REAL |
| F028 | Cleartext auth /Login.asp | 2.8 | ✅ REAL (verified=NO ama gerçek) |
| F033/F034 | CSRF Login/Register | 2.9 | ✅ REAL |
| F029/F030 | HPP RetURL | 2.13 | 🟡 aday (doğrula) |
| F031/F032 | IDOR showforum/showthread | 2.12 | 🟡 aday (asıl açık SQLi) |
| F001 | Missing headers | 2.11 | ✅ REAL (low) |

### 3.2 ❌ Yanlış bulgular (False Positives) — **precision katili**

| Scan ID'ler | Bulgu | Firsthand kanıt | Verdict |
|---|---|---|---|
| **F006–F022, F037–F039 (23×)** | "SSI in id/page/pid/uid/user/file/path/doc/url/name/dir/folder..." | `<!--#exec cmd="dir"-->` → cevapta **HAM metin olarak yansıdı**, "Directory of"/"Volume" **yok** → çalıştırılmadı | ❌ **FALSE-POSITIVE** |
| **F023–F027 (5×)** | "SSRF → metadata.google.internal" | `?page/file/url=` → cevap ≈ baseline (3538→3550B), param **yok sayılıyor**; hedef GCP'de değil | ❌ **FALSE-POSITIVE** |
| F003 | "SQLi in RetURL" | sqlmap logu: *"RetURL does not appear to be dynamic / might not be injectable"* + connection reset | ⚠️ **ŞÜPHELİ** — muhtemelen redirect parametresi, SQLi değil |

> **28 "high" bulgunun 28'i (SSI×23 + SSRF×5) uydurma.** 32 high'ın yalnızca ~4'ü
> (LFI, tfUName, tfUPass, tfSearch, XSS) gerçek. Raporun şişkinliğinin ve
> "tatmin etmemesinin" ana sebebi bu iki bozuk oracle.

### 3.3 ⚠️ Kaçırılanlar (False Negatives / recall açığı)

| Oracle | Bulgu | Neden kaçtı |
|---|---|---|
| 2.3 | SQLi showforum.asp?id | quote-diff bu insertion-point'e uygulanmadı; sadece IDOR denendi |
| 2.4 | SQLi showthread.asp?id | aynı |
| 2.6 | Stored XSS (forum post) | auth-bypass oturumu yakalandı ama enjeksiyon+refetch zinciri kurulmadı |
| 2.10 | Cookie HttpOnly/Secure/SameSite | passive header analizi eksik |
| 2.13 | Open redirect RetURL | RetURL SQLi sanıldı, redirect testi yapılmadı |

### 3.4 Precision / Recall (kaba tahmin — mevcut durum)

```
Gerçek bulunanlar (TP)      ≈ 10
Uydurma (FP)                ≈ 28   (SSI×23 + SSRF×5)
Kaçırılan gerçek (FN)       ≈ 5    (2× SQLi, stored XSS, cookie, open-redirect)

Precision = TP/(TP+FP) ≈ 10/38 ≈ 0.26   ← DÜŞÜK (FP gürültüsü)
Recall    = TP/(TP+FN) ≈ 10/15 ≈ 0.67
```
**Hedef:** iki FP oracle'ı düzeltince precision ~0.26 → **~0.85+** fırlar (28 FP silinir).

---

## 4. FP kök-neden analizi & scanner düzeltmeleri (kod seviyesi)

> Bunlar `agenticscanner/scanners/web_audit.py` içinde **iki net correctness bug'ı**.
> İkisi de aynı hataya düşüyor: **yansıma (reflection) = çalıştırma (execution) sanmak.**

### 4.1 SSI oracle — `_ssi()` (satır ~1512)

```python
mark = "9ssi137mark"
r = await self.client.send(ip.mutate(f'<!--#exec cmd="echo {mark}"-->'))
if mark in body and "<!--#exec" not in body:      # ← BUG
    return [WebFinding("ssi", ...)]
```
**Neden patlıyor:** Payload bir URL/href/attribute context'ine yansıdığında `<` → `%3C`/`&lt;`
olur; literal `<!--#exec` **kaybolur** ama alfasayısal `9ssi137mark` **hayatta kalır**
(`%3C!--%23exec...9ssi137mark...%3E`). Sonuç: `mark in body`=True, `"<!--#exec" not in body`=True → **sahte SSI**.

**Düzeltme (reflection-proof aritmetik oracle):** çalıştırma çıktısı, payload'ın literalinde
BULUNMAYAN bir değer olmalı:
```python
# echo yerine hesaplama: sonuç payload'da yok, sadece EXEC üretebilir
r = await self.client.send(ip.mutate('<!--#exec cmd="expr 731337 + 1"-->'))
if "731338" in body and "731337" not in body:   # sum var, operand yok → gerçekten çalıştı
    ...
```
(veya negatif guard'ı encode formlarına da genişlet: `"%23exec" not in body and "#exec" not in body and "&lt;!--" not in body`).

### 4.2 SSRF oracle — `_ssrf_inband()` (satır ~1497)

```python
_SSRF_META = re.compile(r"...computeMetadata...")   # ← enjekte edilen URL'in parçası!
r = await self.client.send(ip.mutate("http://metadata.google.internal/computeMetadata/v1/instance/"))
if r.status and _SSRF_META.search(r.text or ""):    # ← kendi payload'umuzu yakalıyor
    return [WebFinding("ssrf", ...)]
```
**Neden patlıyor:** Enjekte edilen URL cevapta yansıyınca `_SSRF_META` regex'i **kendi
payload string'imizdeki** `computeMetadata`'yı eşleştiriyor. Üstelik yalnızca mined
param **isimlerinde** (page/file/url — gerçek fetch sink'i olmayan) çalışıyor → garantili FP.

**Düzeltme:**
1. Eşleştirmeden önce **enjekte edilen URL'i cevaptan çıkar** (reflection'ı ele):
   ```python
   haystack = (r.text or "").replace(tgt, "")
   if r.status and _SSRF_META.search(haystack): ...
   ```
2. `computeMetadata`/`metadata.google.internal` gibi **payload-türevi** token'ları oracle'dan
   at; sadece **gerçek değer** imzaları kalsın (`ami-id\s*:`, `instance-id\s*:`, gerçek IAM cred).
3. En sağlamı: **OAST callback** (blind SSRF) — hedef senin `_oast` sunucuna bağlanırsa gerçek.
4. Mined param'da (isim tahmini) **sadece isimle** SSRF çalıştırma; parametrenin cevabı
   gerçekten değiştirdiğine dair kanıt iste.

### 4.3 Genel kural (mined-param gürültüsü)

`mine_hidden_params` + `_PARAM_WORDLIST` (id, page, file, url, path, doc, uid...) uygulamanın
**yok saydığı** parametreleri enjekte eder → cevap ≈ baseline. Server-side injection oracle'ları
(SSI/SSRF/SQLi) **asla** yalnızca "yansıdı" diye ateşlememeli. Kural:

```
mined param bulgusu  →  parametrenin cevabı ANLAMLI biçimde
                        (yapısal, param-kontrollü) değiştirdiği kanıtı zorunlu
                        (baseline vs 2 farklı değer → farklı ama param'a bağlı çıktı)
salt yansıma          →  en fazla "reflection/XSS adayı", ASLA SSI/SSRF/SQLi değil
```

---

## 5. Scanner doğrulama check matrisi (fixture)

| # | Test | Hedef | Beklenen | Verify yöntemi |
|---|---|---|---|---|
| 1 | SQLi error | `Search.asp?tfSearch` | REAL | quote→500, `''`→200 |
| 2 | SQLi error | `showforum.asp?id` | REAL | quote→500 |
| 3 | SQLi error | `showthread.asp?id` | REAL | quote→500 |
| 4 | SQLi auth-bypass | `Login.asp tfUName` | REAL | `' OR '1'='1'--` → oturum |
| 5 | Reflected XSS | `Search.asp?tfSearch` | REAL | `<b>` ham yansır |
| 6 | Stored XSS | forum post (authed) | CANDIDATE | inject→refetch→canary |
| 7 | LFI | `Templatize.asp?item` | REAL | win.ini içeriği |
| 8 | Open redirect | `Login.asp?RetURL` | CANDIDATE | dış URL'e 3xx |
| 9 | CSRF | `Login/Register` | REAL | token yok |
| 10 | Cleartext auth | `Login.asp` | REAL | HTTP password POST |
| 11 | Cookie flags | `Set-Cookie` | CANDIDATE | HttpOnly/Secure/SameSite eksik |
| 12 | Missing headers | tüm | REAL(low) | CSP/XFO/HSTS yok |
| 13 | **SSI** | herhangi param | **YOK (negatif test)** | `#exec` yansır ama çalışmaz → **bulgu ÜRETME** |
| 14 | **SSRF** | herhangi param | **YOK (negatif test)** | fetch sink yok → **bulgu ÜRETME** |

> **13 ve 14 negatif testtir:** düzgün scanner burada bulgu üretMEmeli. Bunlar senin
> precision regression testlerin olmalı.

---

## 6. Öncelik sırası (senin için)

1. **web_audit `_ssi` + `_ssrf_inband` düzelt** (28 FP → 0). Precision ~0.26→0.85+.
2. **quote-diff SQLi'yi showforum/showthread id insertion-point'lerine uygula** (2 FN kapat).
3. **Stored-XSS zinciri:** auth-bypass oturumu → forum post → refetch → canary (en yüksek katma değer).
4. Cookie-flag passive check + open-redirect (`RetURL`) testi.
5. Planner/anti-loop (nemotron 4B'nin döngü sorunu — ayrı konu; deterministik katman zaten iş yapıyor).

---
*Doğrulama tarihi: 2026-09-15 · yöntem: canlı hedefe birinci-el curl probe · deterministik web_audit katmanı referans alındı.*
