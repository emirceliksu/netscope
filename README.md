# netscope

Kurumsal ağlar için nmap tabanlı **keşif, zafiyet takibi, trafik ve Wi-Fi analizi**. Sonuçları tek komutla gezilebilir bir **rapor sitesine**, yönetici için **PDF'e** ve sürekli izleme için **canlı panele** çevirir. Çekirdek yalnızca Python standart kütüphanesiyle çalışır.

![Özet sayfası](docs/images/ozet.png)

## Neler var

| Alan | Ne yapar |
|---|---|
| **Tarama** | nmap profilleri: `quick`, `vuln`, `defaults`, `full`, `stealth`, `udp`; halka açık IP koruması |
| **Zafiyet** | `vulners` çıktısından CVE + CVSS; MS17-010, SMB imzalama, anonim FTP, eski TLS, zayıf şifre, sertifika süresi |
| **Önceliklendirme** | **CISA KEV** (aktif sömürülen) ve **EPSS** ile bulguları yeniden derecelendirir |
| **MITRE ATT&CK** | Bulguları tekniklere eşler, matris görünümü sunar |
| **Geçmiş ve SLA** | SQLite geçmişi, A–F notu, trend; bulgu ömrü, ortalama kapanma süresi, SLA ihlalleri |
| **Politika** | Onaylı envanter (rogue cihaz, MAC değişimi), bölge kuralları (kamera sunucu VLAN'ında mı?), **VLAN segmentasyon testi** |
| **Trafik analizi** | pcap/pcapng (Wireshark, tcpdump): protokoller, DNS, TLS SNI, açık metin parola, ARP sahteciliği, port taraması, DNS tünelleme |
| **Wi-Fi** | WEP, açık ağ, WPA/TKIP, evil twin şüphesi, kanal çakışması |
| **TLS ve e-posta** | Canlı sertifika denetimi; SPF, DKIM, DMARC denetimi |
| **Cihaz türleri** | Kamera, yazıcı, sunucu, ağ cihazı vb. otomatik sınıflandırma |
| **Çıktılar** | HTML sitesi, PDF, CSV, JSON, **SARIF**, **CEF/Syslog** (SIEM) |
| **Bildirim** | Slack, Teams, Telegram, e-posta, genel webhook |
| **Çoklu lokasyon** | Şubeleri tek yönetici panosunda toplar |
| **Genişletilebilir** | Kendi kontrollerinizi `.py` eklentisi olarak ekleyin |
| **CI** | `--fail-on high` ile bulgu varsa çıkış kodu 2 |

## Kurulum

```bash
git clone https://github.com/emirceliksu/netscope.git
cd netscope
python3 -m netscope --help        # ya da: pip install .
```

Gereksinimler: Python 3.11+. Gerçek tarama için `nmap`, PDF için Chromium/Chrome, Wi-Fi taraması için `nmcli`. Rapor üretimi, pcap analizi ve dışa aktarma için bunlar gerekmez.

**Docker:** `docker build -t netscope .` (PDF için `--build-arg WITH_PDF=1`). Canlı panel için `docker compose up -d`.

## Hızlı başlangıç

Repodaki kurgusal ağ verisiyle (5 haftalık tarama, pcap, Wi-Fi, iki VLAN'dan tarama) her şeyi görmek için:

```bash
make demo          # report/ klasörüne tam rapor sitesini üretir
xdg-open report/index.html
```

## Gerçek ağda kullanım

```bash
# 1) tara (yalnızca yetkiniz olan ağlar). XML kaydedilir, geçmiş veritabanına eklenir
netscope scan 192.168.1.0/24 -p vuln

# 2) ilk temiz taramayı onaylı envanter yap
netscope baseline create scans/latest.xml

# 3) rapor: geçmiş, KEV/EPSS, trafik, Wi-Fi, TLS, politika hepsi tek komutta
netscope site --db scans/netscope.db --enrich --tls \
    --pcap capture.pcap --wifi live --corporate-ssid "Sirket-WiFi" \
    --baseline scans/baseline.json -o report --pdf rapor.pdf --notify

# 4) CI ya da zamanlanmış görev: kritik bulgu varsa hata ver
netscope site --db scans/netscope.db -o report --fail-on critical
```

### Canlı panel

```bash
netscope serve --db scans/netscope.db --target 192.168.1.0/24
# → http://127.0.0.1:8765/live.html
```

![Canlı panel](docs/images/canli.png)

Arayüzden tarama başlatır, ilerlemeyi gösterir ve tamamlanınca raporu yeniler. Güvenlik önlemleri: yalnızca `127.0.0.1`'e bağlanır (`--allow-remote` ile bilerek açılır), tarama isteği rastgele token ve özel başlık ister, yalnızca özel ağ hedeflerini kabul eder, aynı anda tek tarama çalışır.

### Diğer komutlar

```bash
netscope profiles                          # profiller ve nmap bayrakları
netscope history                           # tarama geçmişi
netscope diff eski.xml yeni.xml            # taramalar arası fark (yeni/çözülen bulgular dahil)
netscope sla --db scans/netscope.db        # bulgu ömrü, MTTR, SLA ihlalleri
netscope segments --vantage guest=guest.xml --vantage users=users.xml
netscope tls scans/latest.xml              # TLS uçlarını canlı denetle
netscope mail example.com                  # SPF/DKIM/DMARC (DNS-over-HTTPS sorgusu yapar)
netscope traffic capture.pcap              # pcap özeti
netscope wifi --file samples/wifi.txt      # Wi-Fi değerlendirmesi
netscope pdf report -o rapor.pdf           # üretilmiş siteden PDF
netscope sites sites.toml -o report-sites  # çoklu lokasyon panosu
```

### SIEM ve diğer araçlara aktarma

```bash
netscope export scans/latest.xml -f csv -o bulgular.csv
netscope export scans/latest.xml -f sarif -o bulgular.sarif        # GitHub code scanning, DefectDojo vb.
netscope export scans/latest.xml -f cef --syslog siem.local:514    # Wazuh, Graylog, Splunk
```

## Rapor sayfaları

| | |
|---|---|
| ![Ağ haritası](docs/images/ag-haritasi.png) | ![Bulgular](docs/images/bulgular.png) |
| **Ağ haritası ve envanter.** Cihaz türleri, düğüme tıklayınca cihaz sayfası. | **Bulgular.** KEV/EPSS etiketleri, düzeltme önerisi, standart ve ATT&CK referansı. |
| ![ATT&CK](docs/images/mitre.png) | ![SLA](docs/images/sla.png) |
| **MITRE ATT&CK.** Bulguların taktik ve tekniklere dağılımı. | **SLA.** Bulgu ömrü, ortalama kapanma süresi, ihlaller. |
| ![Segmentasyon](docs/images/segmentasyon.png) | ![Trafik](docs/images/trafik.png) |
| **Segmentasyon.** VLAN'lar arası erişilebilirlik matrisi ve ihlaller. | **Trafik analizi.** Protokoller, DNS/TLS, davranışsal tespitler. |
| ![Wi-Fi](docs/images/wifi.png) | ![Trend](docs/images/trend.png) |
| **Kablosuz ağ.** AP listesi, kanal kullanımı, sahte AP şüphesi. | **Trend.** Risk puanı ve bulgu sayıları zaman içinde. |
| ![Uyum](docs/images/uyum.png) | ![Lokasyonlar](docs/images/lokasyonlar.png) |
| **Standartlar.** CIS ve ISO 27001 maddelerine göre. | **Çoklu lokasyon.** Şubelerin karşılaştırmalı özeti. |

PDF raporu kapak sayfası ve tüm bölümlerle tek belge olarak üretilir:

![PDF](docs/images/pdf.png)

## Yapılandırma

`netscope.example.toml` dosyasını `netscope.toml` olarak kopyalayın. Şunları yönetebilirsiniz: kurum adı, port kuralları, bilinçli kabul edilen riskler (`ignore`), bölge kuralları (`[zones]`), segmentasyon yasakları (`[[segmentation.deny]]`), SLA hedefleri, kurumsal SSID'ler, eklenti klasörü ve bildirim kanalları. Parolalar ve token'lar dosyaya yazılmaz, ortam değişkeninden okunur (`smtp_password_env`, `telegram_token_env`).

Çoklu lokasyon için `sites.example.toml` örneğine bakın.

## Eklenti yazma

`plugins` klasöründeki her `.py` dosyası bir `check(host)` fonksiyonu tanımlar:

```python
from netscope.risk import Finding

def check(host):
    if "hikvision" not in host.vendor.lower():
        return []
    return [Finding(host.ip, host.hostname, p.number, "medium", "Kamera SDK portu açık", "config")
            for p in host.open_ports if p.number == 8000]
```

Örnek: [`examples/plugins/`](examples/plugins/). **Eklentiler tam yetkiyle çalışır**; yalnızca kendi yazdığınız ya da incelediğiniz dosyaları kullanın. Bir eklentinin hatası raporu bozmaz, bilgi bulgusu olarak görünür.

## Nasıl çalışır

```
nmap XML ─┐
pcap     ─┤
nmcli    ─┼─► parser · traffic · wifi · tlscheck · maildns ─► bulgular
VLAN taramaları ─┤                                              │
eklentiler ──────┘     KEV/EPSS ─► enrich ─────────────────────┤
                       SQLite geçmişi ─► sla ──────────────────┤
                                                                ▼
                workflow ─► site (HTML) · pdf · exporters · notify · serve · multisite
```

```
netscope/
  scanner.py  parser.py  model.py        tarama ve veri modeli
  vulns.py  checks.py  risk.py           CVE, yapılandırma kontrolleri, puan
  enrich.py   attack.py                  KEV/EPSS, MITRE ATT&CK
  policy.py  segmentation.py  classify.py   baseline, VLAN testi, cihaz türleri
  pcap.py  traffic.py  wifi.py           trafik ve Wi-Fi
  tlscheck.py  maildns.py                TLS ve e-posta denetimi
  store.py  sla.py  diff.py              geçmiş, bulgu ömrü, fark
  site.py  charts.py  style.py  pdf.py  rapor çıktıları
  exporters.py  notify.py                CSV/SARIF/CEF, bildirimler
  serve.py  multisite.py  workflow.py    canlı panel, çoklu lokasyon, ortak akış
  plugins.py  config.py  cli.py
tools/           örnek veri üreticileri (kurgusal ağ)
examples/        örnek eklenti
```

## Sınırlar

- Risk puanı, ATT&CK ve standart eşlemeleri **yol göstericidir**; resmi sızma testi ya da uyumluluk denetimi yerine geçmez.
- Zafiyet tespiti nmap betiklerine dayanır; yanlış pozitif/negatif olabilir, kritik bulguları elle doğrulayın.
- Trafik tespitleri sezgiseldir (ör. port taraması eşiği 15 port).
- `--enrich`, `--mail-domain` ve `mail` komutu dış servislere (CISA, FIRST, Cloudflare DNS) istek yapar; yalnızca siz istediğinizde çalışır. Çevrimdışı için `--kev-file`/`--epss-file` kullanın.
- `--tls` keşfedilen uçlara gerçek bağlantı kurar (saldırı yapmaz).
- `stealth`/`standard`/`udp` profilleri root yetkisi ister.
- Repodaki `samples/kev-sample.json` ve `epss-sample.json` yalnızca demo içindir; temsilî değerler taşır.

## Geliştirme

```bash
make test          # birim testleri (60 test)
make lint          # ruff
make integration   # gerçek nmap ile localhost taraması (~30 sn)
```

## Yasal not

Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız ağları tarayın ve trafiğini inceleyin. `scan` ve canlı panel, `--allow-public` verilmedikçe özel ağ dışındaki hedefleri reddeder.

## Lisans

MIT
