# Korumalı sayfa ile login doğrulama

`login`, `login_and_scan` ve async web-audit login yolu aynı
[kanıt sözleşmesini](../agenticscanner/infra/auth_verification.py) kullanır.
Çerez, POST 200 veya yönlendirme tek başına başarı değildir.

Gerekli alanlar: login `url`, `username`, `password`, `verify_url` ve
`success_marker`; isteğe bağlı `role` etiketi. Doğrulama adresi login ile aynı
origin'de, farklı path'te olmalıdır. Marker sabit metindir; regex veya kod çalışmaz.
`role` operatörün verdiği kimlik etiketidir, otomatik yetki keşfi değildir.

1. Doğrulama sayfası anonim oturumla alınır. 401/403, login'e açık yönlendirme
   veya gerçek parola formu erişim reddi sayılabilir. Marker anonim yanıtta varsa
   sayfa oturum kanıtı olamaz.
2. Login formu gerçek HTML parser ile seçilir. Hidden, CSRF ve submit/button
   alanları HTML entity değerleri çözülerek korunur. Belirsiz form, aynı isimli
   mükerrer kontroller ve credential override yapan extra-data reddedilir.
3. POST sonrası yönlendirme körlemesine izlenmez. Aynı korumalı sayfa yeni
   oturumla tekrar alınır; başarılı 2xx, doğru kaynak URL'si, beklenen marker ve
   login formu bulunmaması gerekir.

Native SSH yolunda her denemede ayrı geçici cookie jar kullanılır. Çerezler
yalnız kanıt ve jar okuma başarılı olduğunda değiştirilir; başarısız deneme
mevcut oturumu korur. Başarıda eski role ait cookie/Authorization birleştirilmez.
Geçici jar yaşam döngüsünün sertleştirilmesi RUNNER-2'nin parçası olarak açıktır;
bu adım izole yürütücü sağlamaz ve SAFE-1'de engelli login profilini açmaz.

Async login açıkça yeni kimlik denemesidir: istemcinin eski Cookie/Authorization
başlıkları ve cookie jar'ı önce temizlenir. Özel test istemcisi
`reset_auth_session()` sağlamıyorsa doğrulama yapılmaz. Başarısız login web-audit
raporunda eksik aşamadır. Kimlik doğrulanmamış noktalar doğrulanmış rol gibi
etiketlenmez; salt kullanıcı çerezi ayarlamak da rol kanıtı değildir.

Oturum canlılığı tekrar kontrol edildiğinde HTTP 200 yeterli sayılmaz; korumalı
adresin marker'ı ve anonim reddi yeniden kontrol edilir. JSON motor raporundaki
`authentication`, doğrulama bayrağını, rol etiketini ve son giriş denemesinin
güvenli sonucunu içerir. Kimlik bilgileri/ham doğrulama sayfası bu alana yazılmaz.

## CLI

Scan başlangıcındaki `--login-url`, ek olarak `--login-verify-url` ve
`--login-success-marker` ister; `--login-role` isteğe bağlıdır. Eksik veya farklı
origin'deki doğrulama ayarları bağlantı başlatılmadan reddedilir. Login native
profili denetimli SAFE-1 modunda engelli kalır; bu seçenekler onu açmaz.

Bağlantısız kabul matrisi:

```powershell
agenticscanner evaluate-auth
```

İki bağımsız rol × beş senaryo: doğru giriş, yanlış parola ile misafir çerezi,
süresi dolmuş oturum, herkese açık marker, login'e geri yönlendirme. Gerçek
`_establish_login` ve form/kanıt kodu [bellek içi uygulama](../agenticscanner/evaluation/auth_fixtures.py)
ile çalışır. İki olumlu kanıt doğrulanır; sekiz olumsuz örnek reddedilir.
Ayrı regresyon kullanıcı/admin erişimini ve eski oturumun yeni yanlış parolayı
başarılı göstermemesini denetler. Bu bir auth kabul matrisi; zafiyet tespit
oranı veya canlı uygulama/VM kanıtı değildir. Çıkış 0 beklenen sonuçlar, 2
regresyon uyumsuzluğu demektir.

## Kalan kabul

İkinci bağımsız JSON API fixture'ı ve yerel rol/metot matrisi
[kimlik kapsamı adımında](IDENTITY_COVERAGE.md) eklendi. JSON login ürün motoruna
henüz bağlanmış değildir. Çok adımlı login/OAuth/SSO/MFA, browser
oturumları, path/method/parametre × rol worklist'i ve resume sırasında kimlik/kapsam
geçmişinin güvenilir saklanması hâlâ açıktır. Bu değişiklik AI karar kalitesini veya
canlı sağlayıcı bağlantısını ölçmez. Gerçek ağ/SSH/AI bağlantısı çalıştırılmamıştır.
