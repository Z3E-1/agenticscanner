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
  keşfi ve bağlantı takibi başlatmaz. HTTP 5xx sayfası aktif audit hedefi yapılmaz;
  varsa link/form action'ları yalnız same-origin keşif için izlenir ve 5xx hatası
  coverage içinde korunur.
- `passive`: response kaydı olan isteklerin kaçında statik/passive analiz
  çalıştığını, analiz sırasında üretilen bulgu/kategori sayısını ve güvenli hata
  türlerini raporlar. Bir yanıtın passive analizi hata verirse sibling bulgular
  silinmez; rapor incomplete olur.
- `active.points`: request parmak izi, nokta türü/alan adı, planlanan ve dönen
  detector çağrısı sayısı, durum, neden ve güvenli hata sınıfı.
- `stages`: login, extra-request, param-mining, stored-XSS ve gelişmiş modüllerin
  (`js_analysis`, `tech_fingerprinting`, API/advanced detector'lar dahil) tamamlanma,
  hata veya engellenme kayıtları. Başarılı stage'ler incomplete sayılmaz; gerçek hata
  ve engeller boş başarıya çevrilmez.
- `transport`: yardımcı kod istisnayı yakalasa bile send hataları ve engellenmiş
  HTTP yanıtları kaydedilir. Özet bütün hata sayısını tutar; ayrıntılar ilk 100
  kayıtla sınırlıdır.

Nokta durumları: `completed_calls`, `findings`, `error`, `blocked`, `skipped` ve
`not_attempted`. Statik asset açıkça atlanır; `max_points` nedeniyle çağrılmayan
noktalar `not_attempted` kalır. Baseline hatalı/engelli ise detector çağrılmaz.
Bir detector istisnası diğer detector bulgularını silmez.

`completed_calls`, metodun döndüğünü belirtir. Bazı detector'lar uygun olmayan
nokta türünde veya devre dışı OOB/time seçeneğinde erken döner; bu durum sınıfa
özgü test uygulanabilirliği veya temiz sonuç olarak yorumlanamaz. Detector'ın
kendi içinde yutulan, transport dışı bütün hataları bu sürüm henüz sınıflandırmaz.
Alan/rol/parametre başına semantik kapsam matrisi COVER-1'in kalan işidir.

Yerel detector kabulü artık 25 hücrelik aç/güvenli matriste SQLi, XSS, LFI,
SSTI, command injection, SSRF, open redirect, CRLF, XXE ve NoSQL için gerçek
`ActiveAuditor` metotlarını çalıştırır. Bu sonuç, izole in-memory profildeki
metot/fixture sözleşmesidir; tarama kapsamının tamamlandığı veya ürünün gerçek
uygulamada aynı recall/precision değerini üreteceği anlamına gelmez.

Statik/passive response analizi ayrıca DOM source-to-sink adayı, cross-origin
script SRI, source-map ifşası, `null` CORS, `Vary: Origin`, HSTS, cookie prefixi ve
hassas authenticated yanıt cache kontrollerini içerir. DOM/CORS satırları
doğrulama gerektiren heuristiklerdir; response varlığı tek başına browser
yürütmesi, sömürüm veya zafiyet kanıtı değildir.

## Motor ve rapor

Senkron `web_audit` çağrısının toplam duvar-saati bütçesi `WEB_AUDIT_MAX_SECONDS`
ile sınırlıdır (varsayılan 900 saniye; açık çevrimdışı kullanım için `0` sınırsız).
Süre dolunca asyncio task iptal edilir ve client kapatma `finally` bloğu çalışır;
istek-başına timeout'un toplam crawl/detector süresini sınırlamadığı durumda araç
süresiz beklemez.

Araç eksik sonuçta `success=false` döner; mevcut bulgular KB'ye aktarılmaya devam
eder. İletilen API istekleri eksik çalışmada kuyruktan çıkarılmaz. Araç, kapsam
snapshot'ını saklar; motor bunu AI rapor zenginleştirmesinden önce JSON içindeki
`web_audit_coverage` alanına koyar. Bu alan checkpoint'e de eklenir; resume edilmiş
eski snapshot'lar `historical=true` taşır. Kimlik/metot kayıtları
[kimlik planında](IDENTITY_COVERAGE.md) açıklanır; geçmiş canlı yetki sağlamaz.
HTML/SARIF görünümü ve bütün araçlar için ortak kapsam modeli ayrıca gereklidir.

## Araştırma araçları

[WebResearchTool](../agenticscanner/tools/research_tool.py) registry üzerinden
kullanılır ve legacy HTTP istemcisiyle çalışır. Başarılı çağrılar mevcut sonuç
alanlarını korur. Hata durumunda boş liste veya hata metni taşıyan içerik yerine
`ResearchError` yükselir. `source`, `reason`
ve varsa HTTP durum kodu vardır; sorgu/URL/kimlik bilgisi/ham exception yoktur.
Eski Python çağırıcıları bu istisnayı ele almalıdır.

`search_vulnerability` her kaynak için `source_status`, toplamda
`status=success|partial|error` döndürür. Geçerli boş kaynak sonucu ile ulaşılamayan
veya ayrıştırılamayan kaynak ayrıdır. CVE sorgusu tam kimlik eşleşmesi ister;
sorgular HTTP `params` ile kodlanır. Kaynak HTML/API şemaları mock'larla
doğrulanmıştır; canlı servis erişimi veya güncel site uyumluluğu bu testlerle
kanıtlanmaz. Araştırma sonuçları doğrulanmış hedef bulgusu değildir.

Regresyonlar: [kapsam](../tests/test_web_audit_coverage_unit.py),
[legacy HTTP ve browser](../tests/test_legacy_execution_regression.py) ve
[araştırma istemcisi](../tests/test_research_tool_unit.py). Gerçek ağ/SSH/AI
bağlantısı kullanılmaz.
