# Kimlik × endpoint × yöntem kapsamı

[IdentityCoverage](../agenticscanner/infra/identity_coverage.py), açıkça verilen
origin, kimlik kanıtı metadatası ve işlemlerden bir iş listesi üretir. Ağ bağlantısı
kurmaz, politika kapısını değiştirmez veya kendi başına kimlik doğrulamaz.

Her işlem URL + HTTP yöntemidir. Aynı URL'nin GET ve PATCH hücreleri farklıdır.
Her kimlik için beklenen erişim `allowed`, `denied` veya `unknown` olarak açıkça
verilir. Başka origin, tekrar eden işlem/kimlik ve geçersiz yöntem reddedilir.
Anonim kimlik dışında doğrulanmamış roller yürütülebilir listeye girmez;
raporda `not_attempted / identity_unverified` olarak kalır.

Gözlem durumları:

| Durum | Anlam |
| --- | --- |
| `allowed` | HTTP 2xx gözlendi |
| `denied` | Açık HTTP 401/403 reddi gözlendi |
| `error` | İstemci açık hata bildirdi |
| `unverified` | Yönlendirme veya kesin yorumlanamayan HTTP sonucu |
| `not_attempted` | Kimlik doğrulanmadı veya işlem denenmedi |

Bir hücre bir kez kaydedilir; yeni sonuç eskisini sessizce ezmez. Raporlar ham
URL/path/query, çerez, bearer veya gövde yerine opaque işlem kimliği içerir.
Beklenen erişim eşleşmesi, gözlemden ayrı alandır. `denied`, beklenen ret ise
başarısız test değildir. Eksik/engelli/yorumsuz hücre temiz veya eşleşmiş sayılmaz.

Bu HTTP gözlem modelidir: 200 yanıtı tek başına hassas nesnenin gerçekten
paylaşıldığını veya yetkilendirmenin doğru olduğunu kanıtlamaz. Login formu
sunabilen 200 yanıtları için semantik kontrol üretim adaptöründe gereklidir.
Beklenen politika operatör/fixture tarafından bildirilir; model bunu keşfetmez.
Uyuşmazlıktan otomatik doğrulanmış zafiyet bulgusu üretilmez.

## Bağlantısız kabul matrisi

```powershell
agenticscanner evaluate-identities
```

[Yerel adaptör](../agenticscanner/evaluation/identity_runner.py) iki bağımsız
bellek içi uygulamada anonim/user/admin kimliklerini ayrı istemcilerle çalıştırır:

- HTML uygulaması: üretim `_establish_login` form/kanıt kodu; `/account` ve
  `/admin` için GET, altı hücre.
- JSON API uygulaması: fixture'a özel açık bearer login yardımcısı;
  `/api/profile` ve `/api/admin` için GET/PATCH, on iki hücre. PATCH yalnız
  fixture belleğini değiştirir.

Beklenen 18 hücrede dokuz HTTP izin ve dokuz HTTP ret gözlenir. Yanlış giriş
kimliğin hücrelerini denenmemiş bırakır; transport hatası ve beklenmedik erişim
regresyonu başarısız yapar. İstek sayıları yalnız sayı olarak raporlanır; kimlik
bilgileri/opaque token değerleri rapora yazılmaz.

Çıkış kodu 0 beklenen matrise uyum, 2 uyumsuzluk demektir. Rapor açıkça
`local_identity_fixture_execution`, `in-memory-python`, `lab_verified=false`,
`platform_execution_verified=false`, `native_json_login_verified=false` taşır.
JSON fixture yardımcısı ürünün native JSON login desteği değildir.

## Kalan üretim işi

Bu adım, doğrulanmış role göre iş listesi veri modelini ve yerel kabul adaptörünü
tamamlar. Modelin native motor planlayıcısına, bütün keşfedilen form/API
işlemlerine ve rapor/resume geçmişine uçtan uca bağlanması hâlâ açıktır. Parametre
ve gövde varyantları ayrı boyut olarak henüz modellenmez. Native access-control
detector'ının mevcut içerik/yanıt heuristikleri bu yeni matrise taşınmış değildir.
SAFE-1 engelli profilleri açılmamış, gerçek hedef/SSH/AI bağlantısı yapılmamıştır.
