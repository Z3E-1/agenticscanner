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

JSON motor raporunun `api_coverage.current` alanı güncel kayıtları,
`historical` alanı eski checkpoint'leri içerir. İki checkpoint yolu bu geçmişi
saklar. Resume hash metadata'yı tarihsel tutar; canlı eşleştirici veya kimlik
yetkisi yüklemez. Sözleşme tekrar içe alınmalıdır. Supervisor bağlamına da
tanımlı/denenmemiş işlem sayısı eklenir; bu AI karar kalitesi ölçümü değildir.

Rapor/checkpoint; spec SHA-256, opaque işlem kimlikleri, yöntemler, kimlik
etiketleri ve güvenli durum alanları taşır. Somut path/query değeri, header,
parola, bearer, gövde veya schema örneği içermez. Bir kontratın hash'i ve işlem
kimlikleri orijinal operatör belgesiyle ilişkilendirilir; okunabilir path
görünümü henüz yeni kapsam raporuna eklenmemiştir. Ham şema yalnız çalışma
belleğindedir. Mevcut KB/diğer tool çıktılarının tamamen gizli veriden arındığı
iddia edilmez.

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

YAML ve yerel ref genişletme, parametre/gövde zorunlulukları, işlem bağımlılıkları,
çok origin planlama, okunabilir operasyon görünümü, bütün API wrapper'larının
aynı gözlem hattına bağlanması ve semantik bulgu kanıtı hâlâ gereklidir.
`api_full_scan`/BOLA/BFLA sonuçları bu adımda yeni runtime kapsama tamamen
taşınmış değildir. Gerçek servis, hedef, SSH veya AI bağlantısı kullanılmamıştır;
laboratuvar/platform uyumluluğu ve genel tespit doğruluğu kanıtlanmış sayılmaz.
