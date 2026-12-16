# SSH profilleri ve çevrimdışı kabul değerlendirmesi

Bu aşama RUNNER-1 ve EVAL-1 için **kod altyapısıdır**. Komutlar SSH, VM,
tarayıcı veya AI başlatmaz. Gerçek Linux/araç sürümü uyumluluğu, tespit doğruluğu
ve laboratuvar kabulü bu dosyalardaki sentetik örneklerle kanıtlanmış olmaz.
Bütün araçlar legacy execution kullanır; bağımlılık ve platform kanıtı ayrıdır.

## Genel SSH yapılandırması

`SCANNER_RUNNER_PROFILE`: `kali`, `blackarch` veya `generic-ssh`.
Taşıma SSH'dir; VMware API entegrasyonu yoktur.

| Genel değişken | Geriye uyumlu değişken |
| --- | --- |
| `SCANNER_SSH_ENABLED` | `KALI_SSH_ENABLED` |
| `SCANNER_SSH_HOST` | `KALI_SSH_HOST` |
| `SCANNER_SSH_PORT` | `KALI_SSH_PORT` |
| `SCANNER_SSH_USER` | `KALI_SSH_USER` |
| `SCANNER_SSH_PASSWORD` | `KALI_SSH_PASSWORD` |
| `SCANNER_SSH_KEY_FILE` | `KALI_SSH_KEY_FILE` |
| `SCANNER_SSH_TIMEOUT` | `KALI_SSH_TIMEOUT` |

Genel değişken varsa boş değeri dahil önceliklidir. Yoksa eski değişken
kullanılır. Kali'nin eski varsayılanları geriye uyumluluk için korunur;
BlackArch/genel profil varsayılan olarak kapalıdır ve varsayılan kimlik bilgisi
almaz. Açıkça tanımlı eski değişkenler diğer profillerde de geri dönüş olarak
kullanılır; profil değiştirirken kimlik bilgilerini açıkça yapılandırın.
Profil seçimi, kurulum veya sürüm uyumluluğu doğrulaması değildir.

## Bağlantısız ön kontrol

```powershell
agenticscanner runner-preflight --profile blackarch --tools curl,nmap,sqlmap
```

Bu komut yalnızca sabit komut planını JSON olarak yazdırır. Plan; os-release,
mimari, ikili dosya yolu ve sürüm bilgisini kapsar. Keyfi komut, hedef taraması,
paket kurma veya otomatik komut yürütme yolu içermez. Plandaki metadata
komutlarının çıktıları ayrıca yetkili operatör/lab tarafından toplanmalıdır.

Kaydedilmiş gözlem biçimi (çıktıların doğruluğu operatörün sorumluluğundadır):

```json
{
  "os_release": {"stdout": "ID=blackarch\n", "exit_code": 0},
  "architecture": {"stdout": "x86_64\n", "exit_code": 0},
  "tool:curl:path": {"stdout": "/usr/bin/curl\n", "exit_code": 0},
  "tool:curl:version": {"stdout": "curl 8.10.1 fixture\n", "exit_code": 0}
}
```

```powershell
agenticscanner runner-preflight --profile blackarch --tools curl --observations observations.json
```

Olmayan gözlem `unknown` kalır. Yalnızca açık bulunamama çıktısı `missing`
sayılır. Ayrıştırılmış sürüm `observed` olur; uyumluluk doğrulaması değildir.
Dağıtım eşleşmesi, sürüm veya araç bulunabilirliği `lab_verified` ya da
`compatibility_validated` alanını true yapmaz. BlackArch araçları Arch tabanına
eklenmişse `ID=arch`, BlackArch kimliği olarak kabul edilmez.

## Kabul raporu sözleşmesi

```powershell
agenticscanner evaluate-offline tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json
```

Hafif bağımsız giriş noktası, uygulama CLI'sini yüklemeden aynı raporu üretir:

```powershell
python scripts/evaluate_offline.py tests/fixtures/evaluation/corpus_v1.json tests/fixtures/evaluation/observations_v1.json
```

[Corpus](../tests/fixtures/evaluation/corpus_v1.json) web/API/rol senaryolarını,
sürümü, kapsam birimlerini, beklenen bulgu kimliklerini ve gereken araçları
tanımlar. [Gözlemler](../tests/fixtures/evaluation/observations_v1.json) her
fixture × profil hücresini açıkça içerir. Örnekler sentetik rapor verisidir;
çalışan savunmasız uygulama veya tarayıcı yürütücüsü içermez.

- `tested`: bütün kapsam birimleri ele alınmış ve gereken araçlar mevcut.
  Beklenen/gözlenen kimliklerden TP, FP ve kaçırılan bulgular hesaplanır.
- `skipped`, `blocked`, `error`: neden zorunludur. Kısmi kapsam bilgisi
  saklanabilir; beklenen bulgular `unassessed_expected` olarak kalır.
- Eksik matris hücresi, farklı corpus/fixture sürümü, kapsam dışı birim,
  yinelenen kimlik veya geçersiz maliyet reddedilir.

Rapor kapsam, süre, token/model/araç maliyeti, corpus SHA-256 ve hücre durumlarını
ayrı gösterir. Recall yalnızca tam test edilmiş hücreler içindir; toplam
kapsam ve değerlendirilmemiş bulgularla birlikte okunmalıdır. Bulgu kimliği
eşleştirmesi bağımsız zafiyet doğrulayıcısı değildir; gözlemler bu katmanda
üretilmez veya doğrulanmaz. Gerçek model maliyeti de ölçülmez, verilen değer
raporlanır. `evidence_kind=saved_observation_replay`, `lab_verified=false` ve
`platform_execution_verified=false` korunur. CLI çıkış kodu 0 raporun geçerli
üretildiğini belirtir; kabul matrisinin başarılı veya tamamlanmış olduğunu
belirtmez.

## Açık kabul işleri

Tam crawl/oturum açma/rol değişimi akışları, OpenAPI kapsamı, daha fazla detector,
araç sürümü/özellik uyumluluk matrisi ve ayrı Kali/BlackArch lab raporları hâlâ
gereklidir. Aşağıdaki bellek içi testler bu kabulün yalnız dar bir bölümüdür.

## Gerçek detector'larla bellek içi uygulama değerlendirmesi

```powershell
agenticscanner evaluate-local
```

[Yerel adaptör](../agenticscanner/evaluation/local_runner.py), üretimdeki
`enumerate_insertion_points` ile noktayı bulur; gerçek `ActiveAuditor._sqli` veya
`_xss` metodunu [bellek içi uygulamalara](../agenticscanner/evaluation/local_fixtures.py)
karşı çalıştırır. HTTP istemcisi, socket sunucusu, SSH, AI veya dış süreç başlatmaz.
Fixture'lar payload metinlerine göre hazır başarı cevabı seçmez: SQL sorgusu
yalnız bellek içi SQLite üzerinde yürür; HTML doğrudan ya da `html.escape` ile
üretilir. Veritabanında yalnız sınırlı SELECT işlemleri ve küçük scalar fonksiyonlar
izinlidir; dış dosya ve eklenti erişimi yoktur.

Dokuz hücre: SQLi query, XSS query, SQLi JSON POST ve hazır oturum çerezli SQLi
POST form için açık/güvenli çiftler; ayrıca oturumsuz form. Form mutasyonları
csrf/submit ve Cookie bağlamını korur. Bu, login başarısı veya çoklu rol erişim
doğrulaması değildir. XSS sonucu response içindeki yapısal yansıma oracle'ını
doğrular; JavaScript'in gerçek tarayıcıda çalıştığını doğrulamaz.

Güncel yerel kabul matrisi 25 hücreye genişletilmiştir: SQLi, XSS, LFI, SSTI,
command injection, SSRF, open redirect, CRLF, XXE ve NoSQL için açık/güvenli
kontroller; ayrıca kimliksiz form için engelli hücre bulunur. On iki açık örnekte
beklenen bulgu doğrulanır, güvenli on iki karşı örnek doğrulanmış yanlış pozitif
üretmez ve kimliksiz form 401 ile engellenir. Kapsam 24/25'tir. Bu 25 hücre, genel
uygulama veya bütün zafiyet sınıfları için precision/recall garantisi değildir.

Rapor; detector/fixture kaynak SHA-256 değerleri, yerel Python/platform bilgisi,
gerçek istek sayıları, detector kanıtları ve ölçülen süreyi içerir.
`evidence_kind=local_detector_fixture_execution`, profil `in-memory-python`,
`detector_execution_verified=true`, `lab_verified=false` ve
`platform_execution_verified=false` kullanılır. Kali/BlackArch üzerinde koşmuş
gibi yinelenmez. Model kullanılmadığından model maliyeti sıfırdır.

İstisna, istek bütçesi veya transport error hücreyi hata yapar; test edilmemiş
bulgular kaçırılmış/temiz sayılmaz. Beklenen sonuç veya beklenen hücre durumu
tutmazsa `regression_passed=false` ve CLI çıkış kodu 2 olur. Kod 0, dokuz dar
regresyonun beklenen sonuçlarla eşleştiğini belirtir; genel tarama tamamlanması
veya güvenlik sertifikası değildir. Üretim `audit_point`/crawl çağrılarındaki hata
ve tamamlanma muhasebesi [kapsam raporuna](WEB_AUDIT_COVERAGE.md) bağlanmıştır;
sınıfa özgü uygulanabilirlik ve tam login/rol kapsamı ayrıca genişletilmelidir.
