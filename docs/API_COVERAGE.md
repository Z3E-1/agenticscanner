# API sözleşmesi ve runtime kapsamı

[API kapsam modeli](../agenticscanner/infra/api_coverage.py), OpenAPI 3.x veya
Swagger 2.0 **JSON** belgesindeki path/metotları gözlemlerle eşleştirir. Sözleşme
okumak veya örnek üretmek endpoint'in keşfedildiği, gönderildiği ya da güvenli
olduğu anlamına gelmez.

## Durumlar ve eşleştirme

- `declared`: sözleşmede tanımlı işlem sayısı.
- `discovered`: çalışma sırasında görülen URL/yöntemlerin eşleştiği işlemler.
- `attempted`: gerçek baseline çağrısı kaydedilmiş işlemler.
- `declared_not_discovered`, `declared_untested`: görünmeyen/denenmemiş işler.
- `observations`: kimlik ve somut runtime işlemine ait HTTP sonucu.
- `unmatched_runtime`: sözleşmede karşılığı bulunmayan URL/yöntemler.

HTTP 2xx `allowed`, 401/403 `denied`, 404 `not_found`, 405
`method_not_allowed`; transport hatası `error`, redirect veya belirsiz yanıt
`unverified` olarak tutulur. Doğrulanmamış yapılandırılmış kimliğin 2xx yanıtı
doğrulanmış erişime yükseltilmez. Login'e yönlenip en son 200 dönen cevapta ilk
HTTP kodu korunur; API erişimi başarılı sayılmaz. Bunlar erişim gözlemleridir;
veri yetkilendirmesi veya zafiyet kanıtı değildir.

Path segment sınırları ve yöntemler korunur. Somut path, template'den önce
seçilir: `/orders/me` üzerinde DELETE yoksa `/orders/{id}` DELETE'e düşülmez.
Eşit öncelikli belirsiz template kesin eşleşme sayılmaz. Server/basePath
bildirimleri aynı origin ve açık scope base içinde olmalıdır. Harici `$ref`
okunmaz; çözümlenmemiş path/operation ref, server değişkeni, YAML ve karmaşık
schema yürütmesi bu sürümde desteklenmez. Bu tam OpenAPI uyumluluk doğrulayıcısı
değildir; sınırlı operasyon metadata sözleşmesidir.

## Parametre ve gövde uygulanabilirliği

`request_applicability` HTTP erişim gözlemlerinden ayrı bir varlık kontrolüdür.
Zorunlu query/header/cookie/path alanları, zorunlu gövde, bildirilen medya türü
ve JSON/form gövdesinin üst seviyedeki `required` alanları değerlendirilir.
Path seviyesindeki parametreler işlem seviyesinde aynı ad/konumla ezilebilir.
Yerel JSON Pointer referansları parametre, requestBody ve üst seviye gövde
şeması metadata'sı için en fazla 16 adımda çözülür; döngü ve çözülemeyen
referanslar belirsiz kalır. Şema örnekleri çalıştırılmaz.

- `requirements_met`: desteklenen varlık koşulları sağlandı.
- `requirements_missing`: eksik zorunlu alan/gövde veya yanlış medya türü var.
- `unknown`: metadata eksik, gövde okunamıyor veya kural desteklenmiyor.
- `unmatched`: URL/yöntem sözleşmedeki bir işlemle eşleşmiyor.

Bir istekte hem eksik hem belirsiz koşul varsa durum `requirements_missing`
olur; `unknown` sayısı da korunur. Bu kontrol alan değerinin tipini, aralığını,
formatını, iç içe zorunlulukları veya iş kurallarını doğrulamaz. Boş veya null
değer, alanın mevcut olduğu anlamına gelebilir; şema geçerliliği anlamına gelmez.
Multipart, karmaşık parametre serileştirmesi ve bileşik şemalar belirsizdir.

Native audit yalnız gerçekten baseline denenmiş isteklere bu kontrolü uygular.
Gövde yapısı mevcut opaque `request_id` ile eşleştirilir; aynı URL/yöntemin
farklı gövdeleri birbirinin metadata'sını kullanmaz. Ayırt edilemeyen kayıtlar
belirsiz bırakılır. Native header bilgisi kısmi kabul edilir: açıkça görülen
alan var sayılır, görünmeyen header/cookie taşıyıcı varsayımlarıyla eksik
sayılmaz. Cookie jar'daki değerler tahmin edilmez.

Doğrudan `assess_request` kullanımı yalnız metadata değerlendirmesi kaydeder;
keşif, HTTP denemesi veya zafiyet üretmez. Rapor aynı runtime işleminin aynı
güvenli değerlendirme sonucunu tekilleştirir; durum sayıları HTTP çağrı sayısı
değildir. Alan adları/değerleri, header ve gövdeler bu sonuçta saklanmaz.
Checkpoint sürüm 3 bu güvenli sonuçları ve gözlem kaynaklarını korur; eski sürüm
1/2 kayıtları da okunur. Resume sonuçları tarihsel tutar; canlı doğrulama yetkisi
kazandırmaz. Eski gözlemlerde kaynak etiketi bulunmayabilir.

## Native akış

`api_discover` geçerli JSON/operasyon sözleşmesi bulmadan başarı döndürmez.
Boş keşif, taşıyıcı/HTTP hatası ve ayrıştırılamayan belge ayrı durum taşır.
HEAD/OPTIONS dahil bildirilen metot metadata'sı korunur; bu metotlar sırf
bildirildi diye gönderilmez. Native legacy `api_spec` de başarılı HTTP 200 ve
belirsiz olmayan JSON ister; HTTPS endpoint'leri HTTP'ye çevrilmez.

Geçerli belge [native API bağlayıcısına](../agenticscanner/infra/api_session.py)
alınır. Bu kayıt yeni bir tarama başlatmaz. Legacy `api_spec`'in mevcut örnek
istek üretme/kuyruğa alma davranışı devam eder, fakat bu örnekler runtime keşfi
veya denenmiş işlem olarak sayılmaz. Yeni metadata modeli şemadaki örnekleri
yürütmez. SAFE-1'de engelli native `api_spec` profili açılmamıştır.

Native `web_audit` gerçek crawler/baseline gözlemlerini kayıtlı sözleşmeyle
eşleştirir. Aynı roldeki ayrı hesaplar farklı bağlam etiketleri taşır; kimlik
çağrı sırasında değişirse gözlem yeni hesaba aktarılmaz. Private çalışma indeksi
ve ham sözleşme rapora kopyalanmaz. `full_scan` çıktısında da private sözleşme
alanları filtrelenir.

Login kanıtı her işlemin kendi origin'i için kontrol edilir; başka origin'deki
ek istek aynı audit içinde 200 dönse bile doğrulanmış kimliğe yükseltilmez.
Eşdeğer base URL'nin sondaki `/` farkı aynı sözleşmeyi iki kez saydırmaz.

### Diğer HTTP API wrapper'ları

Native `api_bola`, `api_bfla`, `api_ratelimit`, `api_mass_assign` ve
`api_full_scan` mevcut curl çağrılarının somut URL/yöntem, HTTP kodu ve taşıma
sonucunu aynı kapsam modeline iletir. İstek üretimi veya dispatcher izinleri
genişletilmez. BOLA'nın temel ve farklı ID istekleri somut yollarıyla eşleşir;
mass-assignment istekleri kendi gövdeleriyle varlık kontrolüne girer.

Gözlemlerde sabit `source` etiketi vardır. Aynı runtime işlem/kimlik/kaynak için
aynı kod/hata sonucu tekilleştirilir, farklı sonuçlar korunur. Örneğin 200→429
geçişinde iki HTTP kodu raporda kalır; 429 erişim başarısına dönüşmez. Bunlar
benzersiz sonuç varyantlarıdır; toplam istek sayısı veya zaman sıralı trafik
günlüğü değildir. Native web audit kaynağı `web_audit`, doğrudan model kullanımı
`caller` olarak işaretlenir.

İstek göndermek için çağrılan taşıyıcı başarısızsa veya geçerli HTTP kodu
alınamıyorsa `error` kaydedilir. Politika reddi yürütülmüş bir istek sayılmaz ve
normal hata/başarıya çevrilmeden yayılır. Native wrapper taşıma/gözlem hatası,
oturum değişimi veya hiç HTTP kanıtı olmaması durumunda eksik sonuç döndürür.
Login kanıtının origin ve gönderilen kimlik bilgileriyle eşleşmesi gerekir;
eksik/farklı header veya cookie doğrulanmış kimliğe yükseltilmez.
Native rate-limit wrapper'ının oturum cookie'sini atlaması da düzeltildi;
yapılandırılmış cookie diğer HTTP API wrapper'larıyla aynı şekilde iletilir.
Yinelenen `-H` alanları tek bir kesin header değeri gibi değerlendirilmez;
bu alanlar metadata'da belirsiz bırakılır, mevcut istekler değiştirilmez.

`api_full_scan` kendi bulduğu geçerli sözleşmeyi BFLA/rate-limit isteklerinden
önce kaydeder. Sözleşme keşif probu, uygulama operasyonu denemesi sayılmaz.
Ham sözleşme, credential, istek gövdesi ve yanıt metni gözlem raporuna konmaz.
Olay bağlayıcısı çağrı/görev bağlamındadır, iç içe çağrılarda ve istisnada eski
gözlemci geri yüklenir. Rapor metadata'sı yalnız güvenli hash/durum alanlarıdır.

HPP'nin mevcut HTTP metodu aynı olay bağlayıcısını destekler, fakat yeni native
HPP dispatcher aracı eklenmemiştir. gRPC reflection bu HTTP/OpenAPI eşlemesine
dahil değildir. Legacy bulgu heuristikleri bu adımda semantik doğrulamaya
dönüştürülmemiştir; eski `CONFIRMED` metni veya HTTP 2xx tek başına bulgu kanıtı
olarak kabul edilmemelidir. Native legacy `api_spec` GraphQL probu ve diğer
HTTP araç aileleri de bu wrapper kapsamının dışındadır.

JSON motor raporunun `api_coverage.current` alanı güncel kayıtları,
`historical` alanı eski checkpoint'leri içerir. İki checkpoint yolu bu geçmişi
saklar. Resume hash metadata'yı tarihsel tutar; canlı eşleştirici veya kimlik
yetkisi yüklemez. Sözleşme tekrar içe alınmalıdır. Supervisor bağlamına da
tanımlı/denenmemiş işlem sayısı eklenir; bu AI karar kalitesi ölçümü değildir.

Rapor/checkpoint; spec SHA-256, opaque işlem kimlikleri, yöntemler, kimlik
etiketleri ve güvenli durum alanları taşır. Somut path/query değeri, header,
parola, bearer, gövde veya schema örneği içermez. Bir kontratın hash'i ve işlem
kimlikleri orijinal operatör belgesiyle ilişkilendirilir; aşağıdaki çevrimdışı
görünüm bu eşleştirmeyi açıkça verilen yerel sözleşmeyle yapabilir. Ham şema yalnız çalışma
belleğindedir. Mevcut KB/diğer tool çıktılarının tamamen gizli veriden arındığı
iddia edilmez.

## Readable operation view

Native HTML, Markdown export ve bounty HTML/Markdown/JSON raporları API kapsamını
taşır. Native taramada bulgu çıkmasa bile kayıtlı API kapsamı varsa Markdown
üretilir; bu durumda PDF/SARIF/CSV üretimi eklenmez. Bounty üretiminin mevcut
motor tetikleme koşulu değişmemiştir; normalde bulgu gerektirir. Diğer PDF,
SARIF ve CSV yollarına API tablosu bu adımda eklenmemiştir.

Görünüm her işlem için yöntem, güvenli operasyon referansı, keşif ve HTTP deneme
durumu, yanıt kodu/kimlik/kaynak ile istek varlık koşullarını gösterir. Sözleşme
dışı runtime kayıtları da kendi referansı, eşleşmeme nedeni ve HTTP sonuçlarıyla
görünür. Test edilmemiş işlem kaybolmaz; doğrulanmamış kimlik başarı gibi
sunulmaz. Tarihsel satırların durumları ayrıca `Historical:` ile işaretlenir;
sözleşmenin yeniden içe alınması gerektiği gösterilir.

Sayaçlar saklanan gözlemlerden yeniden hesaplanır; dış JSON'daki `attempted`
bayrağı veya özet sayısı doğrudan güvenilir kabul edilmez. Bozuk API metadata'sı
görünümde sabit bir hata bildirimi üretir; rapordaki diğer bulgular korunur.
Varsayılan tablo en fazla 200 işlem/runtime satırı ve işlem başına 20 sonuç
varyantı gösterir. Atlanan satır/varyant sayısı açıkça yazılır; toplam sayaçlar
tüm kayıtları kapsar. Bu bir trafik günlüğü veya şema/zafiyet doğrulaması değildir.

Kaydedilmiş veriyi tarama başlatmadan görüntülemek için:

```powershell
agenticscanner api-coverage-view reports/agentic_report.json
agenticscanner api-coverage-view reports/agentic_report.json --format html --output api-view.html
agenticscanner api-coverage-view reports/agentic_report.json --format json --row-limit 500
```

Komut tam motor JSON'u, `api_coverage` nesnesini veya `evaluate-api-spec` çıktısını
okur. Eski API kapsamı olmayan motor raporu açıkça "kayıt yok" gösterir. JSON
dosyası en fazla 20 MB, yerel sözleşme 2 MB olabilir; yinelenen JSON anahtarları
ve sonlu olmayan sayılar reddedilir. Çıktı dosyası girişin üzerine yazılamaz;
mevcut dosya da sessizce değiştirilmez. Komut oturum yüklemez, login yapmaz,
SSH/AI/hedef çağrısı veya referans indirmesi gerçekleştirmez.

Varsayılan raporlar raw path/query, header, gövde ve örnekleri saklamaz. Endpoint
şablonunu göstermek için operatörün **açıkça** yerel sözleşmeyi vermesi gerekir:

```powershell
agenticscanner api-coverage-view reports/agentic_report.json --spec contracts/openapi.json --base-url https://api.example.test --output api-paths.md
```

Sözleşme SHA-256'sı ve base URL'den türetilen operasyon kimlikleri kayıtla
eşleşmelidir; farklı belge/base ile etiket eklenmez. Yalnız bildirilen path
şablonu eklenir; somut runtime ID/query değerleri geri getirilmez. Şablonlar
HTML/Markdown için escape edilir, otomatik link veya HTML olarak çalıştırılmaz.
Bu açık seçenekle oluşturulan görünüm path şablonları içereceğinden varsayılan
hash-only rapordan farklıdır; ana rapor/checkpoint değiştirilmez.

## Yerel kabul

```powershell
agenticscanner evaluate-api-spec
agenticscanner evaluate-api-spec --version swagger2
```

[Fixture](../agenticscanner/evaluation/api_spec_fixture.py) altı işlem tanımlar.
Yalnız sabit yerel istekler yürütülür; şema örneğiyle istek gönderilmez. Beş
tanımlı işlem denenir, biri denenmemiş kalır; 404, yanlış metot 405 ve sözleşme
dışı runtime yolları ayrı raporlanır. Kimlik kurulumu fixture'a özel JSON
yardımcısıdır; native JSON-login desteği değildir. Çıkış 0 beklenen kabul
matrisine uyum, 2 regresyon uyumsuzluğu, 1 geçersiz fixture ayarıdır.

## Açık işler

YAML ve genel ref/şema genişletme, değer/tip ve iç içe gövde doğrulaması, işlem bağımlılıkları,
çok origin planlama, diğer araç aileleri ve
semantik bulgu kanıtı hâlâ gereklidir. Yukarıdaki HTTP wrapper kapsamının
semantik yetki/iş kuralı kanıtıyla tamamlanması gerekir.
Gerçek servis, hedef, SSH veya AI bağlantısı kullanılmamıştır;
laboratuvar/platform uyumluluğu ve genel tespit doğruluğu kanıtlanmış sayılmaz.
