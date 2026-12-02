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

## Native motor ve checkpoint entegrasyonu

[Motor planlayıcısı](../agenticscanner/infra/identity_planner.py), keşfedilmiş
URL'leri GET olarak, form kayıtlarını açık yöntemleriyle alır. Native motor bunu
[kimlik bağlayıcısı](../agenticscanner/infra/identity_session.py) üzerinden
deterministik fallback iş listesine uygular. Cookie/header yapılandırılmış ama
korumalı sayfa kanıtıyla commit edilmiş kimlik yoksa anonim varsayılmaz; bu
fallback yeni iş önermez. Yeni yöntem, rol değişimi veya login başlatılmaz.
PATCH keşfedilmiş olsa da mevcut GET/POST enjeksiyon planlayıcısına yeni PATCH
yürütücüsü eklenmez. AI'ın bütün araç seçimleri bu yeni iş listesine zorlanmış
değildir; mevcut yürütme politikası bağımsız kapı olarak kalır.

Enjeksiyon deneme anahtarı artık kimlik nesli + rol + yöntem taşır. Anonim deneme
ve URL-only eski confirmation, yeni user/admin hücresini tamamlamaz. Aynı rolde
başka hesaba geçişte de gözlemler yeniden ayrılır. Bu deneme anahtarları bir
zafiyet sınıfının gerçekten tamamlandığı anlamına gelmez.

Native web audit, gerçek baseline HTTP kodunu ve yöntemini opaque işlem kimliğiyle
kaydeder. Çağrı başındaki cookie/header kimliği bağlanır; çağrı içinde değişirse
sonuç eksik olur ve eski gözlem yeni hesaba yazılmaz. Başarısız user login eski
admin oturumunu korumuşsa bağlama son denemeyi değil, commit edilmiş admin
kimliğini kullanır. Login kanıtı başka origin'e taşınmaz. HTTP erişim gözlemi,
enjeksiyon testinin bitmesi veya içerik yetkilendirmesinin doğrulanması değildir.
Bu katman her istek öncesi yeni login/liveness isteği üretmez; canlılık kontrolleri
ve taşıyıcı politikası kendi sınırlarını korur.

İki checkpoint yolu `identity_coverage` ve `web_audit_coverage` saklar; JSON raporu
kimlik planını gösterir. Resume eski HTTP gözlemlerini tarihsel olarak tutar,
nesli artırır; cookie, parola veya canlı rol kanıtı bu kayıtlardan yüklenmez.
Önceden verilmiş yeni operatör kimlik bilgileri varsa yapılandırılmış fakat
doğrulanmamış kalır. Eski yöntemsiz snapshot yalnız tarihsel kabul edilir.

Kimlik checkpoint'i sadece hash işlem kimlikleri/yöntem/nesil/gözlem taşır;
istek URL'leri ve kimlik bilgileri içermez. Native response'taki özel
`_identity_operations` indeksi yalnız çalışma anında bağlama için kullanılır,
snapshot'a kopyalanmaz. Web geçmişi şema/mahremiyet doğrulamasından geçer;
uygunsuz parametre/path adları hash'e çevrilir. Bozuk şema veya sınır aşımı hata
verir. Sınırlar: 5.000 işlem/20.000 erişim gözlemi; 200 web snapshot'ı ve
snapshot başına 1.000 nokta. Bütün ScanSession alanlarının credential-free olduğu
iddia edilmez; mevcut KB/rapor alanlarının maskelemesi ayrı konudur.

## Kalan üretim işi

Plan hedefin tek origin'i için kurulur. Ek scope hostları için ayrı origin/kimlik
planları, bütün araçların ortak muhasebesi, semantik role göre içerik doğrulaması,
parametre/gövde varyantları ve HTML/SARIF kapsam görünümü hâlâ açıktır. Native
access-control detector'ının içerik/yanıt heuristikleri bu matrise taşınmış
değildir. SAFE-1 engelli profilleri açılmamış, gerçek hedef/SSH/AI bağlantısı
yapılmamıştır.
