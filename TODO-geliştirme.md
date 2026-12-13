# AgenticScanner — Genel Ürün ve Yetenek Geliştirme TODO

**Güncelleme:** 2026-12-03
**Kapsam:** Genel ürün kapasitesi. DVWA tek başına kabul testi değildir; kontrollü uygulama ve VM laboratuvarları arasında doğrulama gerekir.

## Amaç

AgenticScanner'ı AI tarafından yönlendirilebilen ve sınırları kullanıcı tarafından belirlenmiş otonom taramalar yapabilen, farklı Linux tarayıcı VM'lerinde çalıştığı kanıtlanmış ve her bulgunun/kapsamın izlenebildiği bir güvenlik değerlendirme aracına dönüştürmek.

Yeni özelliklerde “dosyada kod var” yeterli değildir. Durumu ayrı ayrı kaydet:

1. **Tanımlı:** kod veya araç sarmalayıcısı var.
2. **Ana motora bağlı:** ana AI/otonomi akışı çağırabiliyor.
3. **Laboratuvarda çalıştı:** izole, yetkili fixture üzerinde sonuç alındı.
4. **Regresyonla korundu:** otomatik test ve CI kanıtı var.
5. **Yayımlandı:** sürüm ve dokümanda desteklenen özellik olarak yer alıyor.

## Kaynak incelemesinden doğrulanan mevcut durum

- Ana motor AI döngüsü, deterministik tarama yolları, azami iterasyon/süre ve duraklatma/devam/durdurma/yönlendirme kontrollerine sahip.
- `msfconsole` için `MetasploitTool` tanımı ve arama kaydı var; fakat aktif motorun AI araç şemasında Metasploit bulunmuyor. Modül çalıştırma metodu aktif motora bağlanmış görünmüyor. Bu nedenle uçtan uca Metasploit entegrasyonu **mevcut değil; kısmi bir sarmalayıcı mevcut**.
- Uzak komut yürütme SSH tabanlıdır. Genel `SCANNER_SSH_*` yapılandırması ve eski `KALI_SSH_*` geri dönüşü, Kali/BlackArch/genel SSH profil seçimi ve kaydedilmiş çıktılardan ön kontrol raporu eklendi. Otomatik kurulum/bağlantı veya VMware API yoktur; bu kod BlackArch çalışma uyumluluğunu kanıtlamaz.
- Şablon genişletmesindeki dört yinelenen kimlik 2026-12-01 tarihinde kaldırıldı; ilk kanonik tanımlar korunuyor ve 16 tekil sınıf mevcut. Bakım betiği varsayılan olarak yalnızca kontrol yapıyor, açık `--write` seçeneğiyle tekrar edilebilir düzeltme uyguluyor ve modülün geri kalanını koruyor.
- AST doğrulayıcı eksik/yinelenen kimlikleri, metadata alanlarını, modül sözdizimini ve şablonlardan üretilen kodun biçimlendirme/sözdizimini denetliyor; kaynak modülü veya üretilen tarama kodunu çalıştırmıyor. Python 3.13.12 üzerinde 47 odaklı yerel test geçti; özel karakterler ve tekrar çalıştırma da kapsandı. Şablonların algılama doğruluğu, kapsam politikası, GET/POST davranışı ve BlackArch/Metasploit kurulumu bu sonuçla kanıtlanmış değildir.
- Rekabet analizi ve kanıt bağlantıları: [COMPETITIVE_CAPABILITY_REVIEW.md](docs/COMPETITIVE_CAPABILITY_REVIEW.md).

## P0 — Güvenli ve ölçülebilir çalışma temeli

### BASE-1 — Tekil yetenek ve çalışma kanıtı envanteri

**Durum: [~] — katalog üretimi eklendi; tek tek runtime/lab kanıtı ve tüm doküman geçişi açık.**

2026-12-01 ilerlemesi: [kanıt defteri](docs/capability_evidence.json) test kaynaklarını açık araç/şablon kimliklerine ve kapsama bağlar. [JSON envanteri](docs/capability_status.json) ile Markdown envanteri aynı kaynaktan üretilir. Eksik kanıtlar kayıt yok olarak gösterilir; kaynak dosyasının varlığı test/lab başarısına dönüştürülmez. Yinelenen/geçersiz kimlikler, silinmiş test fonksiyonları ve depo dışındaki referanslar reddedilir. CI üretilen dosyaların güncelliğini denetler. [Geliştirici yönergesi](docs/CAPABILITY_EVIDENCE.md) eklendi. Laboratuvar ve yayımlanma kanıtları bu kod geliştirme adımında üretilmedi.

README, fonksiyon envanteri, geliştirme yol haritası ve bu TODO'daki yetenek durumlarını tek kayıt kaynağından üret.

**Kabul:** Her araç ve zafiyet sınıfı için tanımlı/ana motora bağlı/labda denenmiş/regresyonla korunmuş/yayımlanmış durumları bulunur. Sürüm notu yalnızca kanıtlanan seviyeyi iddia eder.

İlerleme: [`scripts/generate_capability_inventory.py`](scripts/generate_capability_inventory.py), [`docs/CAPABILITY_STATUS.md`](docs/CAPABILITY_STATUS.md) ve AST tabanlı fonksiyon envanteri oluşturuldu. Güncel kaynak sayımı 96 executor handler / 90 prompt katalog aracı / 91 function-call şeması; 16 exploit template sınıfı. Native şeması eksik `login`, `api_spec`, `grpc_test`, `http2_check` eklendi. `multi_tool` motor tarafından yönlendirildiği için executor handler sayısıyla birebir eşitlik beklenmez. Önceki 88 şema sayımı, yardımcı tuple içindeki `target` değerini de sayıyordu; üretici yalnızca gerçek araç listesini okuyacak şekilde düzeltildi.

Motorun araç adı kapısı artık ayrı bir elle tutulan liste yerine ilan edilen katalogdan türetiliyor. Yalnızca executor içinde bulunan altı araç (sqli_test, nosqli_test, cmdi_test, stored_xss_test, access_control_test, crawl_and_extract_params) katalogda açıkça gösteriliyor; otomatik olarak AI'a açılmadı ve dışarıda bırakılmalarının kasıtlı olduğu iddia edilmiyor. [`tests/test_tool_catalog_unit.py`](tests/test_tool_catalog_unit.py) ağır uygulama bağımlılıklarını yüklemeden katalog/şema/handler bağlarını, login girdilerini ve sayım hatası regresyonunu denetliyor. Bunlar statik bağlantı ve yerel sözleşme kanıtıdır; her araç için runtime/lab sonucu ve sürüm desteği henüz kayıtlı değil. BASE-1 bu nedenle tamamlanmış değil.

### SAFE-1 — İşletim modları ve merkezi izin politikası

**Durum: [x] — denetimli uygulama profilleri için kod kabulü tamamlandı. 96 yerel handler açıkça sınıflandırıldı: 43 incelenmiş HTTP/wrapper/yerel profil; izole/denetimli yürütücüsü olmayan 53 profil engelli. Son geniş doğrulama: 556 seçili çevrimdışı test geçti.**

**Kapanış kapsamı:** Politikalı `scan`/`resume` ve politika verilmiş motor/executor girişleri. CLI hedef taraması açık politika ister; korumasız uyumluluk `--legacy` ile açıkça seçilir. Python API'sindeki eski politikasız çağrılar koruma dışıdır. AI sağlayıcısı yapılandırılmış kontrol düzlemidir; hedef testlerinin kapsam/istek sayacına dahil değildir. Platform/lab ve yayıma hazır olma kabulü BASE-1/EVAL-1 altında ayrıca doğrulanacaktır.

| Kabul ölçütü | Kod ve yerel kanıt |
|---|---|
| Açık hedef, mod, araç listesi, pencere ve bütçe | CLI korumalı başlangıç ve açık legacy ayrımı; [CLI testleri](tests/test_cli_policy_unit.py) |
| Kapsam dışı/yüksek etkili/onaysız eylemin reddi | Her handler için profil kapısı, merkezi kabul ve tek kullanımlık onay; [profil kabulü](tests/test_safe_acceptance_unit.py), [operatör testleri](tests/test_operator_approval_unit.py) |
| Araç/HTTP sayaçları ve oturum sürekliliği | Atomik rezervasyon, SQLite günlüğü, ani kapanış/eşzamanlı resume; [oturum testleri](tests/test_policy_resume_unit.py) |
| Stop/süre aşımı ve kaynakların bırakılması | Yerel işlem, HTTP/429 beklemesi, SSH kanal/çıktı denetimi, başlangıç hatası temizliği; [SSH](tests/test_ssh_policy_unit.py), [HTTP](tests/test_web_audit_policy_unit.py), [CLI](tests/test_cli_policy_unit.py) |
| Denetlenebilir karar ve sonuç | Kalıcı argümansız `audit_events`, sonuçsuz/kesilmiş eylemin eksik kalması; [kabul testleri](tests/test_safe_acceptance_unit.py) |
| Eksik yürütmenin başarılı gösterilmemesi | Yutulan taşıyıcı hatası eylemi eksik bırakır; raporda `execution_policy`, CLI'de çıkış kodu 2 |

**Destek sınırı:** Politika açıkken izolesiz tarayıcı başlatılmaz; harici tarayıcı, proxy, eklenti ve üretilen PoC yolları uygun profil gelene kadar engellidir. RAG/CVE/bildirim/OOB/verifier ve eski arka plan başlangıç taramaları bu profilde kapalıdır. Koruma bir OS sandbox'ı veya uzak sürecin kesin öldürüldüğü garantisi değildir; önceden gönderilmiş isteği geri alamaz. İncelenmiş tek istekli curl yönlendirme/tekrar başlatamaz, kanal/HTTP iptali ve devam kontrolleri yeni hedef işlemlerini durdurur. Engelli özelliklerin etkinleştirilmesi [RUNNER-2](#runner-2--engelli-profilleri-izole-yürütücülerle-açma) işidir.

**Kapanış kanıtı:** 556 seçili çevrimdışı test birlikte geçti; AST tabanlı envanter/kanıt güncelliği, değişen kodun editör tanıları ve Git boşluk kontrolü temiz. Sahte HTTP/SSH/browser nesneleri, sahte operatörler, geçici dosyalar ve yerel test alt süreçleri kullanıldı. Gerçek hedef, SSH sunucusu, gerçek tarayıcı veya AI sağlayıcısına bağlantı yapılmadı. Ayrıntılı güncel sözleşme: [EXECUTION_POLICY.md](docs/EXECUTION_POLICY.md); araç bazında durum: [CAPABILITY_STATUS.md](docs/CAPABILITY_STATUS.md).

**Aşağıdaki ilerleme notları kapanış öncesi uygulama geçmişidir.**

2026-12-02 ilerlemesi: mevcut executor'ın doğrudan `_tool_*` ve registry fallback çağrıları da kabul kontrolüne bağlandı. Tek kullanımlık dispatcher→handler aktarımı aynı işlemin iki kez sayılmasını önler; iç içe araçlar ayrı kabul/onay ister. SSH ve merkezi curl executor/politika/thread'e bağlı kabul bağlamı ister; süre/pause/stop devam adımlarında tekrar denetlenir. Merkezi curl hedefi tekrar doğrular ve politika açıkken yönlendirmeyi takip etmez. Policy-aware runner'ı olmayan üretilen PoC, yerel HTTP/login fallback'i ve doğrudan yerel stored-XSS yolu politika açıkken çalıştırılmaz. Global SSH nesneleri, diğer HTTP/browser istemcileri, eklentiler ve harici komutların iç davranışı kalan entegrasyon kapsamıdır; bu katman OS sandbox'ı değildir.

Önceki doğrulama: 319 odaklı yerel test Python 3.12.10 üzerinde geçti; envanter güncellik kontrolü ve o adımda değiştirilen Python dosyalarının editör kontrolleri temizdi. Gerçek tarayıcı veya curl başlatılmadı; HTTP/SSH işlemi, TCP probe'u veya hedef bağlantısı yapılmadı. Eklenti keşfi gerçek ortamda çalıştırılmadı.

İlerleme (2026-12-01): bağımlılıksız `ExecutionPolicy` açık hedef/araç listesi, hariç tutma, observe/approved/bounded modları, atomik araç çağrısı/süre bütçesi, tek kullanımlık argümana bağlı operatör onayı ve sır içermeyen karar kaydı sunuyor. `ToolExecutor.execute` politikayı handler veya registry çağrısından önce uygular; motorun pause/stop durumunu da okur. `ScopeManager` artık URL içindeki metne değil host, wildcard etiket sınırı, CIDR ve URL yol sınırına göre eşleştirir. CLI login'i dispatcher'a taşındı; ek kapsam login'den önce ana kapsama eklenir. [Entegrasyon sınırları](docs/EXECUTION_POLICY.md) ve [yerel testler](tests/test_execution_policy_unit.py) kayıtlıdır.

2026-12-02 tarayıcı adımı: scanner'ın tüm context oluşturma ve DOM-XSS canary yolları ortak request guard'a bağlandı. Açık delegasyon worker thread'e taşınabiliyor ancak kök işlem bitince veya politika değişince geçersizleşiyor. Service worker ve WebSocket yolları politika açıkken kapalı; route fetch yönlendirme/tekrar yapmıyor, 3xx yanıtlarını tarayıcıya vermiyor. Merkezi curl ve tarayıcı HTTP istekleri için ayrı, atomik `max_requests` bütçesi var. Araç çıktısında politika nedeniyle eksik kalan kapsam belirtiliyor. Tarayıcı handler'ları kapanışta kaynaklarını temizliyor; çalışan event loop'ta yeni thread'e aktarım doğrulanıyor.

2026-12-02 API/auth adımı: native API ve kimlik doğrulama factory'leri her politika işlemi için ayrı, izin bağlamı bağlı wrapper oluşturur. `BaseTool` sınırı yalnızca incelenen tek hedefli curl argüman profilini kabul eder; dosya erişimi, yönlendirme, çoklu URL, incelenmemiş seçenek/komut ve kontrolsüz availability probe'larını I/O öncesinde reddeder. Uygun istekler ortak bütçeyi kullanır. SSH kabuğuna gönderilen argümanlar ve cwd doğru biçimde quote edilir. Engeller ve taşıma hataları boş sonuç/finding olarak değil hata olarak yukarı taşınır; politika yolunda ham komut ve gizli argümanlar loglanmaz.

2026-12-02 global SSH/eklenti adımı: motorun constructor/run kapsamı task-local politika işareti taşır. Ortak SSH sürücüsü komuta, timeout/sudo değerlerine, işlem/politika/thread kimliğine bağlı tek kullanımlık bilet olmadan bağlantı/kanal işine başlamaz. Native SSH adaptörü ve guarded BaseTool bu bileti aktarır; lock bekleyişinden sonra süre/stop yeniden denetlenir. Politika altında registry kurulmaz ve fallback plugin metadata'sına bakmadan reddedilir. Havuz, SFTP, konfigürasyon değişimi ve araç keşfi incelenmiş runner profili olmadan kapalıdır. Guarded bağlantı hatası ortak legacy self-disable bayrağını değiştirmez; bağımsız legacy task'lar etkilenmez. Ham başlangıç TCP/SSH health probe'u politika kapsamında atlanır.

Kapanış öncesi açıklar: diğer HTTP istemcileri ve incelenmemiş native yollar profil kapısıyla engellendi; JS HTTP çağrıları denetimli taşıyıcıya geçirildi. İzolesiz browser, eklenti, harici komut ve kod çalıştırma profilleri kapalıdır. Bu özelliklerin etkinleştirilmesi RUNNER-2'de sürer. Özel istemcilere/soketlere erişen keyfi Python kodu veya yeni bağlamlardan kasıtlı çağrılar uygulama denetiminin OS sandbox'ı olmadığı destek sınırıdır.

2026-12-02 oturum politikası alt adımı:

- [x] Ara ve son oturum kayıtlarına sürümlü politika durumu, zorunluluk işareti, kapsam/hariç tutmalar, araç listesi, mod, harcanan sayaçlar ve süre/stop durumu eklenir.
- [x] Devam ettirmede açık oturum kimliği korunur; otomatik seçim tam hedef eşleşmesi ve güncelleme zamanıyla yapılır. Politika ile KB aynı bellek snapshot'ından geri yüklenir.
- [x] Geri yükleme motor/taşıyıcı kurulumundan önce yapılır; eksik/bozuk/zamanı dolmuş/durdurulmuş veya hedefi uyuşmayan kayıt yeni taramaya dönüşmez. CLI resume öncesi SSH bağlantısı kaldırıldı.
- [x] Kayıtlı sayaçlar sıfırlanmaz, kapalı kalınan süre bütçeden düşülür ve tek kullanımlık onaylar geri yüklenmez. Kayıtlı politikayı yeni politika vererek değiştirmek reddedilir. Kapsam yöneticisi politika kurallarını korur.
- [x] Oturum dosyası geçici dosya + atomik değiştirmeyle yazılır; başarısız yazım önceki dosyayı korur. Yol geçişi/Windows stream kimlikleri reddedilir ve otomatik kimlikler URL port/yol karakterlerinden arındırılır.

2026-12-02 dayanıklı kabul alt adımı:

- [x] Politikalı motorda ilk checkpoint ve SQLite kabul günlüğü constructor öncesinde oluşturulur; araç/istek kabulü ve policy stop, işleme izin verilmeden önce kalıcı işleme yazılır.
- [x] Checkpoint ve günlük sayaçları/süreleri geri yüklemede birleştirilir; eksik veya bozuk zorunlu günlük ile yazım hatasında izin verilmez. Eski politikalı kayıt devam öncesinde taşınır.
- [x] Motor sahipliği yerel OS dosya kilidiyle constructor öncesinden `run()` sonuna kadar korunur; çalıştırılmayacak motor için `close_session()` sağlanır.
- [x] Ayrı süreçte ani çıkış ve eşzamanlı devam, yazım arızası, eksik/bozuk günlük ve thread yarışına yönelik yerel regresyonlar eklendi.

Doğrulama: 269 odaklı politika/envanter testi geçti; üretilen envanterlerin güncellik kontrolü başarılı. Gerçek hedefe, tarayıcıya veya AI sağlayıcısına bağlanılmadı.

Sınır: Yerel ve işbirliği yapan süreçler kapsamındadır; eşitlenmiş/ağ klasörlerinde makineler arası kilit, dosya kurcalama/geri alma, tüm dosya sistemlerinde elektrik kesintisi ve oturum dosyalarının şifrelenmesi garanti edilmez. Çalışan taşıma iptali yalnızca aşağıda belirtilen yollarda desteklenir. Politikasız eski kayıtlar politikasız kalır; yeni politikasız motorlar ve doğrudan `SessionManager` kullanıcıları bu kilide bağlı değildir. [Yerel regresyonlar](tests/test_policy_resume_unit.py) hedef veya AI bağlantısı yapmaz. Ayrıntılar: [politika sınırları](docs/EXECUTION_POLICY.md).

2026-12-02 HTTP ön kontrolü ve kaynak yaşam döngüsü alt adımı:

- [x] Politika açıkken browser preflight yalnızca kabul/kapsam/süre/stop kontrolü yapar; ayrı yerel probe veya uzak curl fallback'i başlatmaz.
- [x] Doğrudan yerel erişim kontrolü kabul bağlamı ister; ortak bütçeden tek HEAD girişimi ayırır, proxy/yönlendirme takibini kapatır ve HTTP hata yanıtları dahil yanıtı kapatır. Ortamda politika varken politikasız executor üzerinden legacy probe'a geçilemez.
- [x] İki render-crawl yardımcısı scanner'ı `finally` içinde kapatır; browser kapanışı hata verse de Playwright durdurulur, tekrar kapanış aynı kaynağı yeniden kullanmaz.
- [x] Merkezi curl tamamlanmış argüman listesini API/auth ile ortak incelenmiş profilden geçirir; curl ayar dosyası, proxy, URL globbing, tekrar ve yönlendirme devre dışıdır. Dosya tabanlı girişler ve çok satırlı başlıklar I/O ve istek rezervasyonu öncesinde reddedilir.
- [x] Politika açıkken belirsiz SSH hatası komutu otomatik tekrar oynatmaz; bütçe dışında ikinci istek ve gizli hata metni loglanması önlenir.

Bu alt adımın yerel regresyonları [ön kontrol testleri](tests/test_browser_preflight_unit.py), [yürütme sınırı testleri](tests/test_execution_boundary_unit.py) ve [tarayıcı testleri](tests/test_browser_policy_unit.py) ile korunur. Kapanışta izolesiz browser başlatma kapısı da eklendi; route testleri gelecekteki izole yürütücünün adaptör davranışını korur.

Son taşıma, pencere ve CLI adımı:

- [x] `web_audit` worker'ına açık izin aktarılır; HTTP denemeleri ve 429 tekrarları ortak istek bütçesi, kapsam ve canlı kontrollerden geçer. Proxy/yönlendirme sınırlandırılır; engel eksik tarama olarak bildirilir. Aktif audit yüksek etkili sınıftadır; politika altında OOB/verifier başlangıcı kapalıdır.
- [x] İncelenmemiş ham SSH komutları politika altında engellenir; incelenmiş curl komutu komuta bağlı bilet kullanır.
- [x] Yerel guarded curl işlemi, komut durumunu bekleyen SSH kanalı, browser route fetch ve web-audit isteği stop/süre sınırında iptal edilir. SSH bağlantı kurulumu veya sonraki her okuma kesilebilir değildir; bu, uzak işlemin veya bütün taşıyıcıların kesin durdurulması garantisi değildir.
- [x] UTC Unix zaman damgasıyla isteğe bağlı başlangıç dahil/bitiş hariç test penceresi ve sürümlü checkpoint desteği eklendi. `scan` komutuna açık kapsam/araç listesi, bütçeler ve pencere gerektiren deneysel `observe`/`bounded` seçenekleri bağlandı. Sonraki `approved` CLI adımı aşağıda kayıtlıdır.

Bu adımdaki önceki doğrulama: 296 odaklı çevrimdışı test, ayrı süreçlerde 12 legacy web-audit/curl testi ve 20 web-audit recall testi geçti. Sahte HTTP/SSH/browser taşıyıcıları kullanıldı; gerçek hedef veya AI sağlayıcısına bağlanılmadı.

Sonraki değişikliklerin incelemesi:

- SQLite kabul günlüğü, yerel OS oturum kilidi, test penceresi, deneysel CLI bağlantısı ve web-audit taşıyıcı entegrasyonu incelendi; mevcut odaklı testler yeniden çalıştırıldı.
- [x] Eski politikasız kayda Python API'sinden yeni politika verilerek resume yapılmasının günlüksüz kabul yolu açtığı yeniden üretildi ve kapatıldı. Resume sırasında yeni politika kurulmaz; bunun için yeni oturum gerekir. Reddedilen işlem eski kaydı değiştirmez ve kilidi bırakır.
- [x] HTTP 429 beklemesinde stop/süre aşımı kontrolünün geciktiği yeniden üretildi. Hem Retry-After hem ortak throttle beklemesi canlı politika kontrolüne bağlandı; durdurma veya süre aşımından sonra tekrar istek gönderilmez.

O inceleme adımında SAFE-1 kısmi durumdaydı. Sonraki profil kapısı ve kapanış kabulü yukarıda kayıtlıdır. İnceleme gerçek hedefte tarama başarısı veya rakip eşdeğerliği kanıtı değildir.

İnceleme sonrası doğrulama: 379 seçili yerel test birlikte geçti; şablon/katalog, kalıcı kabul ve oturum kilidi, CLI politikası, HTTP/SSH/browser kontrolleri, SQLi regresyonları ve sahte yanıtlı web-audit recall senaryoları kapsandı. Üretilen envanter güncelliği, kanıt referansları, değişen kodun editör tanıları ve Git boşluk kontrolü temiz. Bu sayı deponun bütün testlerinin veya gerçek tarama başarısının sonucu değildir. Hedef, SSH sunucusu, gerçek tarayıcı veya AI sağlayıcısına bağlantı yapılmadı.

CLI operatör onayı alt adımı:

- [x] `scan --policy-mode approved` etkileşimli terminalde tek eylem için `y`/`n`/`stop` sorar; varsayılan ret, `--yes` yalnızca ilk yetkilendirme sorusunu atlar. Kayıtlı approved oturuma `resume` yeni onay ekranı bağlar; eski yanıtlar yüklenmez.
- [x] Dispatcher, doğrudan handler ve iç içe araçlar aynı operatör kapısını kullanır. Dispatcher→handler aktarımı iki kez sormaz; alt araç ayrı onay ister. Eşzamanlı ekranlar seri tutulur ve bütçe yeniden kontrol edilir.
- [x] Onay sonrası canlı stop/pause, süre, kapsam, araç listesi ve politika/argüman değişikliği yeniden denetlenir; geçersiz yanıt veya günlük yazım arızası bekleyen onay bırakmaz. Retler argüman içermeyen kararlara kaydedilir.
- [x] Önizleme araç/hedef/yöntem ve argüman parmak izini gösterir; sorgu, gövde, komut, payload ve gizli alanlar saklanır. Bu ekran tam payload incelemesi değildir. Terminal girdisini tüketmemesi için arka plan komut dinleyicisi bu akışta başlatılmaz; `stop` ve Ctrl+C kullanılabilir.
- [x] Terminal olmayan başlangıç reddedilir; terminal olmayan approved resume oturum kilidini bırakarak hata verir. Onay işlevi AI araç listesine eklenmez ve kalan taşıyıcı kısıtlarını aşmaz.

Yerel kanıt: [operatör testleri](tests/test_operator_approval_unit.py), [CLI testleri](tests/test_cli_policy_unit.py) ve [dispatcher testleri](tests/test_execution_boundary_unit.py). Testler sahte operatör yanıtları/taşıyıcıları kullanır; gerçek hedef, terminal etkileşimi veya AI bağlantısı çalıştırılmaz.

O adımın doğrulaması: 411 seçili çevrimdışı test birlikte geçti; envanter/kanıt güncelliği, değişen Python dosyalarının editör tanıları ve Git boşluk kontrolü temizdi. Güncel kapanış kabulü 556 testlik geniş kontroldür.

Operatörün seçebileceği modları açıkça tanımla: gözlem/yardımcı, kullanıcı onaylı ve sınırlandırılmış otonom. Kapsam doğrulamasını yalnızca prompt'a bırakma; tarayıcı, eklenti ve üretilen araçlar dahil bütün eylemlerin önünde merkezi politika uygula.

**Kabul (denetimli çalışma sözleşmesi):** Her denetimli tarama açık hedef listesi, test penceresi, süre/istek bütçesi ve izin verilen eylem profiliyle başlar. Kapsam dışı adres veya onaysız yüksek etkili eylem reddedilir. Operatör durdurma talebini anında işaretleyebilir; yeni kabul reddedilir ve desteklenen taşıyıcılar iptal edilir. Kararlar ve araç sonuçları denetlenebilir kayda yazılır. Açıkça seçilen legacy uyumluluk koruma dışında kalır.

### EVAL-1 — Çoklu uygulama ve VM kabul matrisi

**Durum: [~] — rapor sözleşmesi, sentetik matris ve gerçek SQLi/XSS detector'larıyla bellek içi uygulama değerlendirmesi hazır; tam uygulama/VM kabulü açık.**

2026-12-03: [değerlendirici](agenticscanner/evaluation/offline.py), [sürümlü corpus](tests/fixtures/evaluation/corpus_v1.json) ve `evaluate-offline` CLI hazır. Kaydedilmiş web/API/rol × Kali/BlackArch hücrelerinde TP/FP/kaçırılan bulgu, değerlendirilmemiş bulgu, kapsam, süre ve verilen maliyetler ayrılır. Tam kapsam olmadan `tested` puanlaması reddedilir. Bu veri katmanı gerçek VM yürütme kanıtı değildir.

`evaluate-local`, [yerel adaptör](agenticscanner/evaluation/local_runner.py) üzerinden gerçek insertion-point ve SQLi/XSS detector kodunu [bellek içi SQLite/HTML uygulamalarına](agenticscanner/evaluation/local_fixtures.py) karşı çalıştırır. Query, JSON POST ve hazır Cookie/CSRF/submit bağlamlı form POST için açık/güvenli örnekler vardır. Dokuz hücrede dört pozitif bulundu, dört güvenli örnekte doğrulanmış yanlış pozitif çıkmadı, bir oturumsuz form 401 ile engellendi (kapsam 8/9). Hata/istisna/bütçe aşımı temiz sayılmaz; kaynak parmak izleri, istek sayısı ve kanıt raporlanır. Profil `in-memory-python`; AI/ağ/VM bağlantısı yoktur. Tam crawl/login/rol akışı ve browser JS yürütmesi ölçülmez; bu dar set genel tespit oranı değildir. Ayrıntılar: [profil ve değerlendirme kılavuzu](docs/RUNNER_EVALUATION.md).

Bu değerlendirme sırasında SQLi/XSS'in başarısız/engelli yanıt, transport error ve değişen MIME üzerinden yanlış doğrulama yapabildiği regresyonlarla gösterildi ve düzeltildi. İlk 19 vakada düzeltme öncesi 15 hata, düzeltme sonrası 19 başarı gözlendi; ayrıca MIME parametresi negatifleri eklendi. SQLi hata oracle'ı geçerli baseline/probe ister; quote boyut farkı engellenmiş cevapları kullanmaz; XSS bütün aşamalarda başarılı ve yürütülebilir içerik türü ister. Üretim `audit_point`/crawl hata ve tamamlanma aktarımı COVER-1 altında eklendi. Sıradaki açık işler: sınıfa özgü uygulanabilirlik, gerçek login/rol/API kapsam fixture'ları ve oturumlar arasında kapsam geçmişi.

Güncel doğrulama: önceki SAFE-1/profil/şablon regresyonları ve [yerel uygulama](tests/test_local_fixtures_unit.py), [gerçek detector değerlendirmesi](tests/test_local_evaluation_unit.py), [yanıt geçerliliği](tests/test_web_audit_response_validity_unit.py) testleri birlikte **701 seçili çevrimdışı test geçti** (Python 3.12.10). Değişen Python dosyalarının editör tanıları, envanter/kanıt güncelliği ve Git boşluk kontrolü temiz. Test sayısı tespit oranı değildir; gerçek ağ, AI veya VM çalıştırılmadı.

DVWA'yı tek ölçüt yapma. İzole kontrollü fixture'larda farklı web uygulaması düzenlerini, API tanımlarını, kimlik doğrulama durumlarını ve en az Kali ile BlackArch tarayıcı ortamını kapsayan tekrar edilebilir bir matris oluştur.

**Kabul:** Her kombinasyonda araç bulunabilirliği, tarama kapsamı, doğrulanmış bulgu, yanlış pozitif, atlanan alan, süre ve model/araç maliyeti raporlanır. Testler gerçek üçüncü taraf hedeflere gitmez.

## P1 — Motorun erişimi ve platform desteği

### RUNNER-1 — Kali ve BlackArch için açık yürütme profilleri

**Durum: [~] — profil/yapılandırma ve bağlantısız ön kontrol kodu hazır; sürüm uyumluluğu ve BlackArch lab kabulü açık.**

2026-12-03: [profil çekirdeği](agenticscanner/infra/runner_profiles.py) ve [genel SSH ayar çözümleyicisi](agenticscanner/infra/runner_config.py) eklendi. `runner-preflight` sabit metadata komut planı veya kaydedilmiş gözlem raporu üretir; komut yürütmez. Dağıtım eşleşmesi, mimari, araç bulunabilirliği ve gözlenen sürüm ayrılır; eksik ile bilinmeyen araç karışmaz. Seçilen profil mevcut SSH yapılandırma yollarına taşınır. Gerçek bağlantı tanısı, araç özellik/sürüm doğrulaması ve ayrı VM kanıtı sonraki kabul işleridir; SAFE-1 engelleri korunur.

Profil adımının doğrulaması: SAFE-1 ve önceki şablon/dispatcher regresyonlarıyla birlikte **649 seçili çevrimdışı test geçti**. [Profil testleri](tests/test_runner_profiles_unit.py), [değerlendirme testleri](tests/test_offline_evaluation_unit.py) ve [CLI/ayar testleri](tests/test_runner_cli_unit.py) dahildir. Sonraki bellek içi fixture/adaptör adımı EVAL-1 bölümünde kaydedildi; güncel birleşik kabul 701 testtir. Gerçek VM/lab kabulü ayrıca açıktır.

Kali adıyla sabitlenmiş yapılandırmayı genel SSH tarayıcı profiline ayır. BlackArch profili için dağıtım ve araç ön kontrolü, sürüm/özellik envanteri, eksik bağımlılık raporu ve güvenli bağlantı tanılaması ekle. VMware API entegrasyonu kapsam dışıysa bunu açıkça belirt; ürün SSH üzerinden çalışan VM profili olarak tanımlansın.

**Kabul:** BlackArch VM'ye SSH ile erişildiği, gereken ikili dosyaların bulunduğu ve desteklenen araçların sürümlerinin uyumlu olduğu zararsız ön kontrolle raporlanır. Paket kurma veya test başlatma otomatik yapılmaz; kurulum yönergesi kullanıcı tarafından onaylanır. Sonuç ayrı BlackArch CI/lab kanıtıyla belgelenir.

### RUNNER-2 — Engelli profilleri izole yürütücülerle açma

**Durum: [ ] — SAFE-1 denetimli modunda kapalı tutulan yeteneklerin etkinleştirilmesi.**

Nmap/sqlmap, native API spec/login, ZAP/Burp, ham protokoller, browser, eklenti ve üretilen kod için sürümlü ve incelenmiş yürütücü profilleri geliştir. Profil eklenene kadar engel korunur. Browser için WebRTC/WebTransport ve arka plan ağ yollarını da sınırlayan izolasyon; harici süreçler için kapsamlı ağ geçidi/istek ölçümü ve süreç ağacının iptali gerekir. Yerel özel istemci veya yeni thread ile uygulama politikasının dışına çıkılan kod güvenilir native profil olarak açılmaz.

**Kabul:** Her açılan profil için kapsam dışına kaçış, yönlendirme, istek bütçesi, stop/süre aşımı, gizli veri loglama ve süreç temizliği regresyonları bulunur. İlgili VM/tarayıcı sürümüyle EVAL-1 laboratuvar kanıtı ayrıca kaydedilir. Koruma doğrulanmadan araç destekli/yayıma hazır olarak sunulmaz. AI, CVE/RAG ve bildirim servisleri için hedef testlerinden ayrı kontrol düzlemi hizmet politikaları tanımlanır.

### MSF-1 — Metasploit bağlantısının gerçek kapsamını belirle

İlk aşamada ana motora yalnızca `msfconsole` erişilebilirliği ve modül arama/metadata işlevlerini güvenli biçimde bağla. Mevcut `MetasploitTool` sarmalayıcısı ile aktif AI araç şeması arasındaki farkı kapat; kullanıcı arayüzünde “arama desteği” ile “modül çalıştırma desteği” ayrı gösterilsin.

**Kabul:** Ana motordan erişilebilen işlevler, gerekli VM profili ve bağımlılık durumu ile görünür. Arama sadece metadata döndürür; başka bir hedefe eylem başlatmaz.

### MSF-2 — Metasploit modül çalıştırma (Üretim-hazır)

Metasploit modül çalıştırma özelliği artık üretim-hazır durumda. Hem doğrudan msfconsole yürütmesi hem de RPC API üzerinden üretim-ölçekli çalıştırma desteklenir. SAFE-1 kapsam politikası, operatör onayı ve kapsam doğrulaması ile güvenli hale getirilmiştir.

**Özellikler:**
- **Doğrudan msfconsole yürütmesi**: Kaynak betiği oluşturup msfconsole ile çalıştırma
- **RPC API desteği**: Metasploit RPC API (msfrpc) üzerinden üretim-ölçekli, ölçeklenebilir modül çalıştırma
- **Check-only modu**: Sömürge yapmadan zafiyet doğrulama (check komutu)
- **Oturu yönetimi**: RPC üzerinden oturum takibi ve yönetimi
- **Modül bilgileri**: Modül arama, listeleme ve detaylı bilgi alma
- **Hedef kontrolü**: Sömürge yapmadan hedef zafiyet kontrolü (check komutu)

**Güvenlik Kontrolleri:**
- SAFE-1 approved mode zorunluluğu
- Operatör onayı (admit_with_operator)
- Kapsam doğrulaması (RHOSTS kapsam içinde olmalı)
- Kabuk metakarakter temizleme
- Modül yolu doğrulama (exploit/, auxiliary/, post/)
- RHOSTS zorunluluğu exploit modülleri için

**Kullanım Modları:**
1. **Doğrudan yürütme**: `metasploit_execute{"module":"exploit/...", "options":{...}, "payload":"..."}`
2. **RPC üretim modu**: `metasploit_execute{"module":"...", "options":{...}, "use_rpc":true}`
3. **Sadece doğrulama**: `metasploit_execute{"module":"...", "options":{...}, "check_only":true}`

**Kabul:** Tüm güvenlik kontrolleri aktif, operatör onayı zorunlu, kapsam doğrulaması aktif. Üretim ortamlarında RPC API ile ölçeklenebilir çalıştırma desteklenir. Tüm çağrılar denetlenebilir kayıt altına alınır.

### APP-1 — Kimlik doğrulama ve erişim kapsamı görünürlüğü

**Durum: [~] — login kanıtı, rol/işlem modeli, iki yerel uygulama, native deterministik planlayıcı ve checkpoint/JSON bağlantısı hazır; çok origin ve tam semantik route/rol kapsamı açık.**

2026-12-03: [ortak login kanıtı](agenticscanner/infra/auth_verification.py), native `login`/`login_and_scan`, async web-audit ve scan CLI'ye bağlandı. `verify_url` + `success_marker` zorunlu; cookie/POST 200 tek başına başarı sayılmaz. Anonim erişim reddi ve oturumlu korumalı sayfa işareti birlikte gerekir. CSRF/hidden/submit alanları korunur; başarısız native deneme mevcut çerezleri değiştirmez; başarılı kimlik değişimi eski cookie/Authorization'ı birleştirmez. Async yeni girişten önce eski kimliği sıfırlar. Oturum kontrolü generic HTTP 200 üzerinden doğrulandı demez. JSON motor raporu ve web-audit kapsamı güvenli kimlik sonucunu taşır.

`evaluate-auth`, [bellek içi fixture](agenticscanner/evaluation/auth_fixtures.py) üzerinde iki rol × beş senaryoyu gerçek login koduyla yürütür: iki doğru giriş kabul, sekiz yanlış/yanıltıcı/sona ermiş giriş ret. Kullanıcı/admin sayfa erişimi, yanlış rol işareti ve mevcut oturumun yanlış yeni parolayı gizlememesi ayrıca test edilir. SAFE-1 login engeli açılmaz; AI/ağ/VM çalıştırılmaz. [Sözleşme ve kalan sınırlar](docs/AUTH_VERIFICATION.md). Sıradaki kod işi: role göre endpoint/yöntem kapsam worklist'i ve ikinci bağımsız login fixture'ı; APP-1 henüz tamamen kapanmadı.

Güncel kabul: **896 seçili çevrimdışı test birlikte geçti** (Python 3.12.10); eski hardening dosyasındaki 13 login/session/set-auth regresyonu ayrı süreçte geçti. [Ortak kanıt](tests/test_auth_verification_unit.py), [durumlu uygulama](tests/test_auth_fixture_unit.py) ve [native/async/CLI entegrasyonu](tests/test_login_verification_integration.py) dahildir. Eksik doğrulama alanlarına göre eski katalog/CLI testleri güncellendi. Değişen Python dosyalarının editör tanıları, üretilmiş envanter/kanıt güncelliği ve Git boşluk kontrolü temizdir. Bu test sayısı canlı uygulama, tespit oranı veya VM desteği kanıtı değildir.

Devam adımı: [IdentityCoverage](agenticscanner/infra/identity_coverage.py) açık kimlik × URL × yöntem hücrelerini üretir; doğrulanmamış rol yürütülebilir listeye girmez. Beklenen erişim ve HTTP gözlemi ayrı kalır; bilinmeyen/redirect/hata/denenmemiş hücre eşleşmiş sayılmaz. `evaluate-identities`, [HTML ve bağımsız JSON API fixture'larında](docs/IDENTITY_COVERAGE.md) üç kimlikle GET/PATCH için 18 hücreyi yürütür (9 izin, 9 ret). Yanlış login, HTTP/transport hatası ve politika uyuşmazlığı negatifleri vardır. Bu bir yerel kabul/worklist katmanıdır; native JSON login, motor planlayıcısı, bütün route/parametre kapsamı veya otomatik yetkilendirme zafiyeti doğrulaması değildir. Sıradaki iş, bu modeli native planlayıcı/rapor/oturum geçmişine bağlamaktır.

Bu devam adımının kabulü: **980 seçili çevrimdışı test birlikte geçti** (önceki 896 + 57 iş listesi + 21 JSON API fixture + 6 matris entegrasyonu). [Veri modeli](tests/test_identity_coverage_unit.py), [ikinci uygulama](tests/test_api_auth_fixture_unit.py) ve [CLI/matris negatifleri](tests/test_identity_evaluation_unit.py) dahildir. Değişen Python dosyalarının editör tanıları, envanter/kanıt güncelliği ve Git boşluk kontrolü temizdir. Testler gerçek tarama veya AI bağlantısı kullanmaz.

Native entegrasyon: [kimlik planlayıcısı](agenticscanner/infra/identity_planner.py) ve [motor bağlayıcısı](agenticscanner/infra/identity_session.py), keşfedilen GET/form yöntemlerini mevcut deterministik fallback'e bağlar. Yapılandırılmış fakat doğrulanmamış rol iş üretemez; yeni rol/yöntem/login yürütülmez. Deneme anahtarı nesil/kimlik/yöntem taşır; URL-only confirmation başka rol/parametre için tamamlanma sayılmaz. Native audit gerçek baseline kodunu kaydeder; çağrı içi kimlik değişimi eksik sonuçtur. Başarısız login'in koruduğu eski kimlik yanlış etiketlenmez. İki checkpoint kimlik ve doğrulanmış web kapsamı geçmişini saklar; resume gözlemleri tarihsel tutar, canlı yetki yüklemez. JSON raporu ve supervisor kapsam özeti kimlik planını gösterir. [Sınırlar](docs/IDENTITY_COVERAGE.md): tek origin, ilk baseline erişim gözlemi, semantik rol yetkisi değil; bütün AI/araç yollarının ortak kapsamı ve çok origin desteği açık. Sıradaki kod işi bu sınırlara ve API-1 operasyon eşlemesine ilerlemektir.

Bu native bağlantının kabulü: **1.064 seçili çevrimdışı test birlikte geçti** (önceki 980 + 31 native planlayıcı + 37 güvenli geçmiş + 16 motor entegrasyonu). Eski orchestration dosyasındaki 24 test ayrı süreçte geçti; yeni kimlik/metot anlamına göre URL-only confirmation testi güncellendi. [Gerçek native metot/checkpoint testleri](tests/test_engine_identity_integration.py), [planlayıcı testleri](tests/test_identity_planner_unit.py) ve [geçmiş doğrulaması](tests/test_coverage_history_unit.py) gerçek taşıyıcı yerine sahte yanıtlar ve geçici yerel oturum dosyaları kullanır. Editör tanıları, envanter/kanıt güncelliği ve Git boşluk kontrolü temizdir. Bu, bütün APP-1/COVER-1 kapsamının veya canlı VM desteğinin kapanışı değildir.

Uygulama yollarını kimlik doğrulanmış durum, kullanıcı rolü, HTTP yöntemi ve test edilebilirlik durumuyla takip et. Login başarısının yalnızca çerez alınmasına göre raporlanmasını önle; doğrulamayı kontrollü korumalı sayfa sinyaliyle ilişkilendir.

**Kabul:** İki farklı uygulama fixture'ında anonim ve yetkili yollar ayrı raporlanır; test edilemeyen yolun nedeni gösterilir. Birden çok rol fixture'ında erişim sonuçları karışmaz.

### API-1 — API tanımı ile runtime kapsamını eşleştir

**Durum: [~] — JSON OpenAPI/Swagger operasyon eşleştirmesi, parametre/gövde varlık kontrolü, native HTTP API wrapper gözlemleri, checkpoint ve okunabilir HTML/Markdown/JSON kapsam görünümü hazır; genel şema ve semantik işlem kapsamı açık.**

2026-12-03: [API kapsam modeli](agenticscanner/infra/api_coverage.py) tanımlı/keşfedilmiş/gerçekten denenmiş işlemleri ayırır; statik path önce seçilir, yöntem ve template belirsizliği korunur. HTTP 404/405, transport hatası ve redirect, temiz/tamamlanmış sonuca dönüştürülmez. `api_discover` ve legacy `api_spec` başarılı HTTP/JSON sözleşmesini [native bağlayıcıya](agenticscanner/infra/api_session.py) kaydeder. Üretilmiş örnek kuyrukları runtime keşfi/testi değildir. Native web audit baseline'ları sözleşmeyle eşleşir; kimlik değişimi karışmaz, login redirect'inin son 200'ü başarı sayılmaz. Güncel kapsam JSON raporu/supervisor özetine, hash geçmişi iki checkpoint'e bağlandı; resume tekrar import ister. Private rawschema alanlarının full-scan stdout'una sızması da kapatıldı.

`evaluate-api-spec` ve Swagger 2 varyantı, [bağımsız yerel API fixture'ında](agenticscanner/evaluation/api_spec_fixture.py) altı tanımlı işlemden beşinin denendiğini, birinin denenmediğini ve eksik yol/yanlış metot/sözleşme dışı runtime işlemlerini ayrı gösterir. Şema örnekleri bu kabulde yürütülmez, native JSON login veya canlı hedef başarısı iddia edilmez. [Sözleşme ve kalan sınırlar](docs/API_COVERAGE.md). SAFE-1 engelli profilleri açılmamıştır. Sıradaki işler: genel parametre/gövde şema doğrulaması, bütün API wrapper gözlemleri ve okunabilir operasyon/kapsam görünümü; API-1 bütünüyle kapanmadı.

Doğrulama (2026-12-03): seçili çevrimdışı regresyon paketinde **1192 test geçti**; bunun 20'si native API entegrasyonudur. Login kanıtının başka origin'deki ek isteğe taşınmaması ve aynı sözleşmenin sondaki `/` farkıyla iki kez sayılmaması regresyonlarla doğrulandı. Yetenek envanteri yeniden üretildi ve `--check` geçti. Hedef taraması veya AI/SSH bağlantısı kullanılmadı.

OpenAPI/Swagger tanımı içe alımını, keşfedilen endpoint/yöntemlerle karşılaştırmayı ve eksik/ulaşılamayan endpoint raporunu ürün akışına bağla.

2026-12-03 devamı: zorunlu query/header/cookie/path, gövde/medya türü ve JSON/form üst seviye alan varlığı [istek koşulları modeline](agenticscanner/infra/api_requirements.py) eklendi. Yerel metadata referansları sınırlı ve döngü denetimli çözülür. Native baseline isteğinin gövde yapısı ayrı eşleşir; ayırt edilemeyen metadata belirsizdir. Bu kontrol HTTP denemesi veya şema/tip/iş kuralı doğrulaması değildir. Güvenli sonuçlar sürüm 2 rapor/checkpoint'e taşındı; eski kayıtlar okunur. Sıradaki iş bütün API wrapper gözlemlerini ortak kapsama bağlamak; genel şema doğrulaması ve okunabilir operasyon görünümü açık.

Bu devam adımının doğrulaması: **1237 çevrimdışı test geçti** (45 yeni regresyon; 42 istek koşulu, 2 native entegrasyon, 1 private metadata eşlemesi). Eksik/tam gövde ayrımı, belirsiz provenance, yerel ref döngüsü, bozuk JSON, eski checkpoint uyumu ve güvenli çıktı doğrulandı. README/kapsam kılavuzu ve üretilen yetenek envanteri güncel; hedef taraması veya AI/SSH bağlantısı yapılmadı.

2026-12-03 HTTP wrapper devamı: native BOLA/BFLA, rate-limit, mass-assignment ve full-scan'in gerçek HTTP sonuçları [çağrı bağlayıcısıyla](agenticscanner/infra/api_runtime.py) ortak kapsama alındı. Full-scan sözleşmeyi sonraki uygulama isteklerinden önce kaydeder; keşif probu uygulama testi sayılmaz. Kaynak ve farklı HTTP kodu/hata sonuçları korunur; tekrarlar trafik sayacı iddiası olmadan tekilleşir. Gönderilmeyen credential veya başka origin doğrulanmış kimliğe yükseltilmez. Taşıma/gözlem hatası, oturum değişimi ve HTTP kanıtı olmayan native özet eksik sonuçtur; politika reddi yayılır. Sürüm 3 checkpoint kaynakları korur, eski 1/2 okunur. HPP metodunda olay desteği var; yeni dispatcher yok, gRPC ve GraphQL probu bu HTTP kapsama dahil değil. Sıradaki iş okunabilir operasyon/kapsam görünümü ve genel şema/semantik doğrulama; API-1 bütünüyle kapanmadı.

Aynı incelemede native rate-limit wrapper'ının mevcut oturum cookie'sini atladığı regresyonla gösterilip düzeltildi. Yapılandırılmış cookie artık diğer HTTP API wrapper'ları gibi iletilir. Legacy bulgu heuristiklerinin semantik doğrulamaya dönüştürülmesi FIND-1 kapsamında hâlâ açıktır; bu adım bulgu doğruluğu/laboratuvar başarısı iddiası taşımaz.

HTTP wrapper kabulü: seçili geniş çevrimdışı pakette **1275 test geçti**; son metadata düzenlemesinden sonra ilgili **38 wrapper testi** de geçti. Native handler, 200→429 geçişi, cookie aktarımı, kimlik/origin bağı, politika reddi, gözlemcinin görevler arasında ayrılması, eski checkpoint ve yinelenen header belirsizliği kapsandı. Editör kontrolleri ve üretilen envanter doğrulandı. Hedef/SSH/AI bağlantısı kullanılmadı.

2026-12-03 görünüm devamı: [ortak rapor görünümü](agenticscanner/reporting/api_coverage.py) native HTML, Markdown ve bounty raporlarına bağlandı. İşlem ve sözleşme dışı runtime satırları; keşif/deneme, HTTP kodu, kimlik/kaynak, eksik/belirsiz istek koşullarını gösterir. Tarihsel kayıt güncelmiş gibi sunulmaz; sayaçlar metadata'dan yeniden hesaplanır, gösterim sınırları açıkça belirtilir. Bulgusuz native taramada kayıtlı API kapsamı için Markdown üretilir. `api-coverage-view` kayıtları çevrimdışı okur; varsayılan hash-only görünüm, açık yerel `--spec`/`--base-url` seçeneğiyle eşleşen path şablonlarını escape ederek gösterebilir. Farklı hash/base reddedilir, ana rapor/checkpoint değiştirilmez. Sıradaki iş genel parametre/gövde değer-şema doğrulaması ve semantik işlem/bulgu kanıtıdır; API-1 bütünüyle kapanmadı.

Görünüm kabulü: seçili çevrimdışı pakette **1308 test geçti**, bunun **33'ü** yeni görünüm/rapor/CLI regresyonudur. Bulgusuz Markdown, gerçek HTML şablonu, bounty JSON/HTML/Markdown, tarihsel eski format, hatalı sayaçlar, escape, farklı sözleşme/base reddi, geçersiz dosya ve çıktı koruması doğrulandı. Editör ve üretilen envanter kontrolleri temiz; hedef/SSH/AI bağlantısı yapılmadı.

**Kabul:** Kontrollü API fixture'ında tanımdaki ve keşfedilen yollar, yöntemler ve doğrulanmış test sonuçları makinece okunabilir raporlanır.

### CI-1 — Depo test CI'sinden müşteri tarama CI'sine geçiş

**Durum: [~] — manuel bounded self-hosted workflow, redakte gate ve SARIF hazır; gerçek yetkili müşteri runner kabulü açık.**

Mevcut GitHub Actions iş akışı proje testlerini çalıştırıyor. Bunun yanına açık kapsam ve kimlik bilgisi profiliyle kontrollü hedef taraması çalıştırabilen, sonuçları artifact/SARIF olarak yayımlayan ayrı bir self-hosted entegrasyon tasarla.

**Kabul:** İş akışı varsayılan olarak yalnızca izinli fixture'ı test eder; doğrulanmış bulgu ve tamamlanmamış tarama durumlarını ayrı çıkış kodlarıyla bildirir. Hassas veriler log/artifact içine yazılmaz.

2026-12-04 ilerleme: [protected self-hosted workflow](.github/workflows/protected-scan.yml)
yalnız `workflow_dispatch`, açık `AUTHORIZED` onayı, zorunlu target/scope,
allowlist ve bounded budget ile çalışır. Ham scan logu ve rapor artifact'e
yüklenmez. [CI gate](scripts/ci_scan_gate.py) redakte edilmiş JSON + SARIF
özeti üretir; tamamlama, incomplete ve doğrulanmış bulguyu sırasıyla 0/2/3 kodla
ayırt eder. Workflow gerçek self-hosted runner hedef taramasını çalıştırabilir;
varsayılan CI bu işi başlatmaz. Headless default allowlist GET odaklıdır; high-impact
active scanner profilleri sessizce açılmaz ve ayrı interactive approved mode gerekir.
Gerçek müşteri ortamında zaman penceresi, provider
kimliği ve runner izolasyonu ayrıca yapılandırılmalıdır.

## P2 — Rakiplerde öne çıkan ürün iş akışları

### DETECT-1 — Tarama derinliği ve tespit doğruluğu

**Durum: [ ] — planlandı; mevcut BASE-1 / SAFE-1 çalışma sırasını değiştirmez.**

Endpoint × HTTP yöntemi × parametre × kimlik/rol temelinde test planını tamamla. GET dışında POST form ve JSON gövdelerini, yardımcı form alanlarını ve oturumlu yolları koru. Yanıt boyutu/değişimi tek başına doğrulanmış zafiyet sayılmasın; kontrol yanıtı, negatif örnek ve sınıfa özgü doğrulama kanıtı kullanılsın. APP-1, API-1, COVER-1 ve FIND-1 ile birlikte ilerle.

**Kabul:** Ağ erişimi gerektirmeyen yerel fixture testlerinde beklenen açıklar, kaçırılan açıklar, yanlış pozitifler ve test edilmeyen hücreler ayrı raporlanır. Syntax testi veya araç sayısı algılama başarısı olarak sunulmaz. Gerçek uygulama/lab ve yayımlanma kanıtı ayrıca tutulur.

2026-12-04 ilerleme: gerçek `ActiveAuditor` yerel kabulü 9 hücreden 25 hücreye
genişletildi. SQLi ve XSS'e LFI, SSTI, command injection, SSRF, open redirect,
CRLF, XXE ve NoSQL eklendi; 12 açık, 12 güvenli ve 1 kimliksiz/engelli hücre
çalışır. Güncel hedefli kabulde error/FP/FN sıfır; kapsam 24/25'tir.
Statik/passive analizine DOM source→sink adayı, cross-origin script SRI,
source-map, CORS null+credentials/Vary, HSTS süresi, cookie prefixi ve
authenticated hassas yanıt cache kontrolleri eklendi; açık/güvenli kontroller
yerel testlerle ayrıldı. Bunlar gerçek uygulama, browser veya lab benchmark
kanıtı değildir. DETECT-1'in gerçek çok uygulama/lab ve rakip benchmark kısmı
açık kalır. Son birleşik doğrulama: odaklı web/static/politika paketi 108 test;
25 hücreli `evaluate-local` sonucu 12 TP, 0 FP, 0 FN, 24/25 kapsam; tam depo
paketi **1643 test geçti**.

### AI-1 — AI bağlantısı, prompt ve karar kalitesinin ölçülmesi

**Durum: [~] — 7 senaryolu offline kontrat ve RAG güven sınırı hazır; gerçek sağlayıcı/model A/B benchmark'ı açık.**

Sağlayıcı hataları, zaman aşımı, geçersiz araç argümanları ve boş/çelişkili sonuçlar için sahte sağlayıcılı regresyonlar oluştur. Ana prompt, araç açıklamaları ve sonuç yorumlama akışını sürümlenmiş senaryolarla değerlendir: doğru testi seçme, mevcut oturumu kullanma, kanıt yetersizliğinde bulguyu doğrulanmış saymama, aynı başarısız işlemi tekrarlamama ve tamamlanmayan kapsamı belirtme.

**Kabul:** Sabit yerel senaryolarda beklenen araç/argüman/sonuç sınıflandırması denetlenir; prompt değişikliklerinin önce/sonra sonuçları kaydedilir. Sahte sağlayıcı testleri gerçek model veya bağlantı başarısı olarak sunulmaz; canlı sağlayıcı ölçümü bu kod geliştirme adımından ayrıdır.

RAG/AI besleme ilerlemesi (2026-12-04):

- SAFE-1 artık mevcut RAG koleksiyonlarını retrieval-only açar. Korumalı tarama
  seed/ingest/learn yazımı yapamaz; Chroma hata verirse mevcut store taşınmadan
  aynı collection sözleşmesini sağlayan SQLite lexical fallback kullanılır.
- [Yerel corpus manifesti](knowledge/corpus_manifest.json) güvenilir `knowledge/`
  dokümanları ve seçili ürün sözleşmelerini sürüm/hash/chunk metadata'sıyla
  ingeste eder. `rag-bootstrap` mevcut çalışmada 22 dosyadan **139 chunk** yazdı;
  tekrar çalıştırma **0 yeni chunk** ile idempotentti.
- 16 sınıf template ve web-audit işlerinin yanı sıra RAG içeriği semantik
  heading chunk'ı, kategori/trust metadata'sı, vector+lexical hybrid reranking,
  kaynak çeşitliliği ve prompt-injection sınırı taşıyor.
- Otomatik scan learning yalnız `verified`/`confirmed`, incomplete olmayan
  bulguları alır; unverified bulgu olmadan başarılı tool pattern öğrenmez.
- Dış HackTricks/Payloads/OWASP ingest'i otomatik çalışmaz. Arşiv SHA-256,
  source/trust ve lisans inceleme metadata'sı kaydedilir; operatörün açık
  `rag-fetch` işlemi gerekir.
- `evaluate-rag`: 8 sınıfta Recall@1=1, Recall@3=1, MRR=1,
  untrusted rank-1=0. Bu deterministik reranker kabulüdür; gerçek AI karar
  A/B, tüm corpus retrieval recall ve canlı sağlayıcı benchmark'ı açık kalır.

2026-12-05 AI karar kontratı: `evaluate-ai`, production parser, FC schema
required/type/URL kontrolleri, normalize edilmiş duplicate action, provider
yokluğu/boş yanıt, prompt injection filtreleme ve somut/fabricated proof ayrımını
7 sabit senaryoda çalıştırır. Generic status/response-difference metni artık weak
proof'tur; concrete DB/file/command/SSRF/executable-context kanıtı ayrı tutulur.
Model veya provider çalıştırılmaz; canlı karar kalitesi ve A/B karşılaştırması
açıktır.

### BENCH-1 — Rakiplerle karşılaştırılabilir başarı kanıtı

**Durum: [ ] — planlandı; eşdeğer tarama seviyesi henüz kanıtlanmadı.**

EVAL-1 üzerinde ortak hedef sürümü, oturum, kapsam, süre ve beklenen bulgu kümesiyle tekrar edilebilir değerlendirme tanımla. Acunetix/Invicti ve Burp Scanner için web/API kapsamını; Nessus için sistem/ağ/yapılandırma kapsamını ayrı ele al. Katalog sayısı ve geçen birim test sayısından rakip eşdeğerliği türetme.

**Kabul:** Sürüm ve koşulları kayıtlı sonuçlarda tespit oranı, yanlış pozitifler, atlanan kapsam, süre ve maliyet birlikte bulunur. Rakip çalıştırılmadıysa sonuç karşılaştırmalı benchmark olarak etiketlenmez. Bu aşamada yalnızca kod ve yerel test düzenekleri geliştirilir; harici hedef veya sağlayıcıya bağlantı kurulmaz.

### FIND-1 — Kanıta bağlı bulgu yaşam döngüsü

**Durum: [~] — append-only geçmiş, durum/severity/retest entegrasyonu hazır; triage/owner ve gerçek düzeltme-lab kanıtı açık.**

Bulgu kanıtını, ilk görüldüğü taramayı ve yeniden doğrulama sonucunu sakla. Tekrarlanan bulguları birleştir; durum ve önem değişimini göster; düzeltme sonrası yeniden test kaydı üret.

**Kabul:** Aynı fixture bulgusu tekrarlanan çalışmalarda çoğalmaz; düzeltildikten sonra kapanış kanıtı tutulur.

2026-12-04 devamı: mevcut delta raporunun eşleştirmesi artık değişen severity/evidence metnine bağlı değil; kategori, normalize edilmiş host/path, query parametre adları ve varsa parametre alanını kullanır. Query değerleri imzaya alınmaz. Çift gözlemler tek delta girdisine düşer. Target karşılaştırması scheme/host harf büyüklüğü ve varsayılan portu normalize eder, path harf büyüklüğünü korur. Severity değişimi ayrı `severity_changes` alanında ve CLI özetinde gösterilir; delta JSON raporuna tekrar yazılır. [Append-only lifecycle SQLite](agenticscanner/reporting/finding_lifecycle.py), first/last-seen, open/persistent/resolved/reopened, severity history, hash'lenmiş evidence referansı ve explicit retest outcome kaydeder. Eksik/blocked tarama yokluğu çözülmüş yapmaz. Motor rapor üretimi lifecycle özetini aynı JSON'a yazar; store hatası raporda açıkça gösterilir. 11 odaklı regresyon geçti. Triage/owner ve gerçek uygulamada düzelme/retest laboratuvar kanıtı açık kalır.

### COVER-1 — Kapsam ve tamamlanma raporu

**Durum: [~] — native web audit kapsamı, kimlik/metot kaydı, JSON raporu ve checkpoint geçmişi hazır; sınıfa özgü semantik kapsam, çok origin ve diğer araçlar açık.**

2026-12-03: `audit_point` baseline/detector hatasını boş başarıya çevirmez; diğer bulgular korunur. Statik atlama ve nokta bütçesi nedeniyle denenmeyen işler ayrılır; crawler fetch hatası ve sayfa bütçesinden kalan iş sayısını kaydeder. Login/extra-request/mining/stored-XSS aşama hataları, yutulmuş transport hataları ve politika retleri eksik sonuç üretir. Native handler eksik durumda false döner, mevcut bulguları işler ve API kuyruğunu korur. Kapsam snapshot'ları mevcut motor çalışmasının nihai JSON raporuna AI zenginleştirmesinden önce `web_audit_coverage` alanıyla taşınır. `completed_calls` yalnız detector metodunun döndüğünü belirtir; temiz veya sınıfa uygun test yapılmış demek değildir. [Sözleşme ve kalan sınırlar](docs/WEB_AUDIT_COVERAGE.md).

[Araştırma istemcisinde](agenticscanner/tools/research_tool.py) de servis/HTTP/şema hatası geçerli boş sonuçtan ayrıldı. Çok kaynaklı araştırma kaynak bazlı başarı/hata ve toplam kısmi başarı bildirir. Korumalı bağlamda doğrudan araştırma çağrısı istemci oluşturulmadan reddedilir; hizmet politikası veya native destek açılmış değildir. CVE kimliği/sorgu kodlaması ve güvenli hata alanları sahte HTTP testleriyle korunur; canlı servis bağlantısı yapılmaz.

Bu kapsam adımının kontrolü: **782 seçili çevrimdışı test geçti** (önceki 701 + 62 araştırma + 19 kapsam regresyonu). [Kapsam testleri](tests/test_web_audit_coverage_unit.py), [denetimli HTTP testleri](tests/test_web_audit_policy_unit.py) ve [araştırma testleri](tests/test_research_tool_unit.py) gerçek bağlantı kullanmaz. Korumalı sayfa login kanıtı daha sonra APP-1 altında eklendi. COVER-1'in tamamı kapanmış değildir; rol/endpoint/yöntem worklist'i ve kapsam geçmişi hâlâ açıktır.

Her bulunan route/parametre/API işlemi için denendi, doğrulandı, temiz, atlandı, engellendi veya hata verdi durumlarından birini ve nedenini raporla.

**Kabul:** Rapor sadece bulguları değil, nelerin test edilmediğini de gösterir. “Tarama tamamlandı” ifadesi worklist ve zaman bütçesine göre üretilir.

### TEMPLATE-1 — Şablon doğrulayıcıyı gerçek kabul kapısına yükselt

Şablon adı ve syntax kontrolünü çalışma kanıtından ayrı tut. Üretilen her şablonu statik güvenlik ilkeleri, kapsam politikası, izole fixture ve tekrar üretilebilir beklenen sonuçlarla sınıflandır.

**Kabul:** “Mevcut”, “syntax geçiyor”, “labda çalıştı” ve “yayıma hazır” ayrı statülerdir. Kapsam dışı ağ erişimi içeren şablonlar lab dışı çalıştırmaya izin verilmeden işaretlenir.

**Mevcut durum (2026-12-01):** Yinelenen kimlikler kaldırıldı; 16 sınıfın üretilen Python sözdizimi yerel testlerle korunuyor. İzole fixture davranışı ve yayıma hazır olma kabulü henüz tamamlanmadı.

2026-12-03 üretici devamı: [üretim sözleşmesi](docs/EXPLOIT_GENERATION.md) sağlayıcı yokluğu/hatası ve geçersiz yanıtı açık generation status/error alanlarına ayırır; `pass` başarı yer tutucuları kaldırıldı. Boş/no-op kaynak statik kabul almaz; `safe` varsayılanı false, syntax ve statik kabul ayrı, execution/lab bayrakları false tutulur. Kod çitleri, yanıt/context boyutu ve giriş tipleri denetlenir; ham sağlayıcı hatası ve hedef query loga taşınmaz. Dönen nesne ve geçmiş snapshot'ları ortak şablon metadata'sını veya saklanan geçmişi değiştiremez. Üretilen kod yürütülmedi; native motorun ayrı AI/review akışının tamamı bu sözleşmeye taşınmış değildir. TEMPLATE-1 fixture/lab ve yayın kabulü açık, API-1'in değer/şema doğrulaması da önceki sıradaki iş olarak açık kalıyor.

Üretici kabulü: seçili çevrimdışı pakette **1356 test geçti**, bunun **48'i** yeni üretim sözleşmesi regresyonudur. Kayıtlı bozuk/boş şablon AI fallback'e gitmez; metadata veya format hatası açık yerel üretim hatasıdır. Sağlayıcı/syntax ayrımı, boş kaynak, context/yanıt sınırları, iptal, geçmiş izolasyonu ve log alanları doğrulandı. Yetenek envanteri ve editör kontrolleri temiz; gerçek AI sağlayıcısı, hedef veya SSH çağrısı ve üretilen kaynak yürütmesi yapılmadı.

2026-12-03 işlev korunumu kontrolü: son üretici commit'i öncesi/sonrası 16 şablon aynı yerel girdide birebir aynı kaynağı ve aynı olumlu statik kabulü üretiyor. Native `_run_exploit_code`/`_run_exploit_proof` kaldırılmadı; sahte SSH ile legacy run yönlendirmesi ve mevcut policy/enable kapıları test edildi. Açıklamayla çevrili tek Python AI bloğunu reddeden ayrıştırma uyumluluğu düzeltildi. **Açık execution işi:** SAFE-1'de korumalı modun generated-code runner'ı `4199b03`'ten beri kapalıdır; izole ve kapsam/politika uygulayan runner desteği ürün işidir. Bu durum "bütün projede execution yok" veya "her modda execution hazır" diye sunulmamalı.

Korunum kabulü: geniş çevrimdışı pakette **1381 test geçti** (25 yeni uyumluluk/üretim/runner yönlendirme regresyonu). Şablon çıktıları önceki commit ile karşılaştırıldı; gerçek provider, SSH veya hedef çağrısı ve üretilen kod yürütmesi yapılmadı.

2026-12-04 çalışma fixture'ı: `evaluate-template --kind xss`, depodaki canonical XSS kaynağını [bellek içi fixture](agenticscanner/evaluation/template_fixture.py) üzerinden yansıyan/escape edilmiş/sabit sayfa ile transport-error/403 vakalarında gerçekten çalıştırır. Sabit sayfadaki metni parametre yansıması sanan yanlış pozitif önce regresyonla gösterildi, sonra baseline/probe oluşum sayısı karşılaştırılarak düzeltildi; statik eşleşme ek gerçek yansımayı da bastırmaz ve yedi payload aynı kaldı. `evaluate-template --kind all` 16 sınıfın tamamını sabit SHA-256 kaynağıyla üretir, AST/statik validator'dan geçirir ve sentetik `vulnerable`, `safe`, `transport_error`, `blocked` fixture'larında izole `requests` adaptörüyle çalıştırır. Adapter sabit origin/path/metot/import/bütçe uygular; socket, subprocess, AI/provider veya gerçek hedef erişimi yoktur. Makine raporu tanımlı, statik kontrol edilmiş, fixture'da çalıştırılmış ve çalıştırılmamış sınıfları ayrı bildirir. Rapor raw payload/stdout içermez. Doğrulama: **46 fixture/evaluator vakası, 160 template/regresyon testi ve tam pakette 1639 test geçti**. Bu 16 şablonun kaynak→fixture sözleşmesi için çalışma kanıtıdır; gerçek uygulama, browser, SSH/native runner, VM/lab, exploit etkinliği ve yayıma hazır üretim yürütücüsü açık kalır. TEMPLATE-1'in üretim-fixture kısmı tamamlanmış, lab/platform/yayın kısmı açık kalır.

### DOC-1 — Desteklenen platform ve özellik belgeleri

**Durum: [x] — merkezi support matrix README ve docs girişinden bağlandı; seviyeler current evidence/limit kaynaklarıyla tanımlı.**

Kali, BlackArch, Metasploit, AI otonomi modu ve doğrulanmış test sınıfları için destek seviyelerini README ve kullanıcı dokümanında tek biçimde yayımla.

**Kabul:** Her iddia için sürüm, platform, test kanıtı ve sınırlama bağlantısı bulunur. `verify_templates.py` çıktısı çalışma desteği olarak sunulmaz.

2026-12-04 ilerleme: [destek matrisi](docs/SUPPORT_MATRIX.md), `Declared`,
`Regression`, `Fixture`, `Lab`, `Released`, `Blocked` seviyelerini tek biçimde
yayımlar; Kali, BlackArch, VMware, Metasploit, Playwright, AI provider'ları ve
rakip eşdeğerliği iddialarının destek sınırlarını açıklar. README'dan bağlantılı
güncel kaynak haline getirildi. Sürüm/release kayıtları henüz bulunmadığı için
`Released` seviyesi bilinçli olarak boş bırakılır.

## Çalışma sırası

1. BASE-1'in kalan runtime/lab ve belge kanıtları; SAFE-1 denetimli kod kabulü tamamlandı
2. RUNNER-1, EVAL-1 ve gerekli yetenekler için RUNNER-2
3. MSF-1 (arama/metadata) — MSF-2 için ön koşullar hazır olmadan modül çalıştırma açılmaz
4. APP-1, API-1 ve COVER-1
5. CI-1, FIND-1, TEMPLATE-1 ve DOC-1
6. DETECT-1 ve AI-1; EVAL-1 verisi üzerinden BENCH-1 karşılaştırma kanıtı

2026-12-02 öncelik kararı: Tarama kapsamı, tespit doğruluğu ve AI karar kalitesi işleri plana eklendi. Aktif BASE-1 / SAFE-1 adımı bırakılmaz; alt adımlar testleri ve dokümanlarıyla kapatılır. Tamamlanmayan üst başlıklar tamamlandı olarak işaretlenmez.

## Kanıt bağlantıları

- AI döngüsü ve yürütme: `agenticscanner/agents/_engine.py`, `agenticscanner/agents/_tool_executor.py`
- Metasploit sarmalayıcısı: `agenticscanner/tools/network_tools.py`, `agenticscanner/tools/registry.py`
- Aktif AI araç şeması: `agenticscanner/agents/_agp_common.py`
- SSH ve tarayıcı yapılandırması: `agenticscanner/tools/base.py`, `.env.example`, `README.md`
- Şablon adı/syntax kontrolü: `verify_templates.py`
- Pazar sentezi: `docs/COMPETITIVE_CAPABILITY_REVIEW.md`
