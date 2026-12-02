# Web taramasında hata ve kapsam raporu

Native web audit sonucu `findings` yanında `incomplete` ve `coverage` içerir.
Kapsam sonucu bulgu sayısından bağımsızdır; sıfır bulgu tamamlanma veya temizlik
kanıtı değildir.

`coverage.status`: `incomplete` veya `completed_configured_work`. İkinci durum,
yalnız seçilen iş listesi ve yapılandırılmış derinlik için çağrıların bitmesidir;
uygulamanın tamamının veya bütün zafiyet sınıflarının test edildiği anlamına gelmez.

## Kaydedilen işler

- `crawl`: sayfa/istek bütçesinden kalan URL sayısı ve fetch hataları. Ham URL veya
  exception mesajı kaydedilmez. `crawl=False` yalnız seed'i alır; robots/sitemap
  keşfi ve bağlantı takibi başlatmaz.
- `active.points`: request parmak izi, nokta türü/alan adı, planlanan ve dönen
  detector çağrısı sayısı, durum, neden ve güvenli hata sınıfı.
- `stages`: login, extra-request, param-mining ve stored-XSS aşamalarında dışarı
  çıkan hatalar. Bunlar boş başarıya çevrilmez.
- `transport`: yardımcı kod istisnayı yakalasa bile send hataları ve engellenmiş
  HTTP yanıtları kaydedilir. Özet bütün hata sayısını tutar; ayrıntılar ilk 100
  kayıtla sınırlıdır.
- `policy_denials`: denetimli taşıyıcının kapsam/bütçe/redirect ret nedenleri.
  Bunlar önceki bulguları silmeden `incomplete=true` yapar; politika kapısı korunur.

Nokta durumları: `completed_calls`, `findings`, `error`, `blocked`, `skipped` ve
`not_attempted`. Statik asset açıkça atlanır; `max_points` nedeniyle çağrılmayan
noktalar `not_attempted` kalır. Baseline hatalı/engelli ise detector çağrılmaz.
Bir detector istisnası diğer detector bulgularını silmez.

`completed_calls`, metodun döndüğünü belirtir. Bazı detector'lar uygun olmayan
nokta türünde veya devre dışı OOB/time seçeneğinde erken döner; bu durum sınıfa
özgü test uygulanabilirliği veya temiz sonuç olarak yorumlanamaz. Detector'ın
kendi içinde yutulan, transport dışı bütün hataları bu sürüm henüz sınıflandırmaz.
Alan/rol/parametre başına semantik kapsam matrisi COVER-1'in kalan işidir.

## Motor ve rapor

Araç eksik sonuçta `success=false` döner; mevcut bulgular KB'ye aktarılmaya devam
eder. İletilen API istekleri eksik çalışmada kuyruktan çıkarılmaz. Araç, kapsam
snapshot'ını saklar; motor bunu AI rapor zenginleştirmesinden önce JSON içindeki
`web_audit_coverage` alanına koyar. Bu alan checkpoint'e de eklenir; resume edilmiş
eski snapshot'lar `historical=true` taşır. Kimlik/metot kayıtları
[kimlik planında](IDENTITY_COVERAGE.md) açıklanır; geçmiş canlı yetki sağlamaz.
HTML/SARIF görünümü ve bütün araçlar için ortak kapsam modeli ayrıca gereklidir.

## Araştırma araçları

[WebResearchTool](../agenticscanner/tools/research_tool.py) eski registry üzerinden
kullanılır; denetimli native profile dahil değildir. Ayrı kontrol düzlemi hizmet
politikası hazır olana kadar korumalı yürütmede doğrudan çağrı HTTP istemcisi
oluşturulmadan `ResearchError` ile reddedilir.

Başarılı legacy çağrılar mevcut sonuç alanlarını korur. Hata durumunda boş liste
veya hata metni taşıyan içerik yerine `ResearchError` yükselir. `source`, `reason`
ve varsa HTTP durum kodu vardır; sorgu/URL/kimlik bilgisi/ham exception yoktur.
Eski Python çağırıcıları bu istisnayı ele almalıdır.

`search_vulnerability` her kaynak için `source_status`, toplamda
`status=success|partial|error` döndürür. Geçerli boş kaynak sonucu ile ulaşılamayan
veya ayrıştırılamayan kaynak ayrıdır. CVE sorgusu tam kimlik eşleşmesi ister;
sorgular HTTP `params` ile kodlanır. Kaynak HTML/API şemaları mock'larla
doğrulanmıştır; canlı servis erişimi veya güncel site uyumluluğu bu testlerle
kanıtlanmaz. Araştırma sonuçları doğrulanmış hedef bulgusu değildir.

Regresyonlar: [kapsam](../tests/test_web_audit_coverage_unit.py),
[denetimli HTTP](../tests/test_web_audit_policy_unit.py) ve
[araştırma istemcisi](../tests/test_research_tool_unit.py). Gerçek ağ/SSH/AI
bağlantısı kullanılmaz.
