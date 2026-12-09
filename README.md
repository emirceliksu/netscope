# netscope

Kurumsal ağlar için nmap tabanlı **keşif, zafiyet takibi, trafik ve Wi-Fi analizi**. Tüm sonuçları tek komutla gezilebilir, yazdırılabilir bir **HTML rapor sitesine** çevirir. Python standart kütüphanesiyle çalışır; ek paket gerekmez.

![Özet sayfası](docs/images/ozet.png)

## Neler var

| Alan | Ne yapar |
|---|---|
| **Tarama** | nmap profilleri (`quick`, `vuln`, `full`, `stealth`, `udp`), halka açık IP koruması |
| **Zafiyet** | `vulners` çıktısından CVE + CVSS, MS17-010, SMB imzalama, anonim FTP, eski TLS/zayıf şifre, sertifika süresi |
| **Geçmiş** | SQLite'ta tarama geçmişi, risk puanı ve not (A–F), zaman içinde trend |
| **Değişiklik** | yeni/kaybolan cihaz, açılan/kapanan port, **yeni ve çözülen bulgular** |
| **Kurumsal politika** | onaylı envanter (baseline): rogue cihaz, MAC değişimi (ARP sahteciliği), izinli alt ağ dışı cihaz |
| **Trafik analizi** | pcap/pcapng (Wireshark, tcpdump): protokol dağılımı, DNS, TLS SNI, açık metin parola, ARP sahteciliği, port taraması, DNS tünelleme |
| **Wi-Fi** | çevredeki AP'ler: WEP, açık ağ, WPA/TKIP, evil twin şüphesi, kanal çakışması |
| **Standart eşleme** | bulgular CIS Controls ve ISO/IEC 27001:2022 maddelerine bağlanır |
| **Öneriler** | her bulgu için somut düzeltme adımı |
| **CI** | `--fail-on high` ile bulgu varsa çıkış kodu 2 |

## Kurulum

```bash
git clone https://github.com/emirceliksu/netscope.git
cd netscope
python3 -m netscope --help        # ya da: pip install .
```

Gereksinimler: Python 3.11+, gerçek tarama için `nmap`, Wi-Fi taraması için `nmcli` (NetworkManager). Pcap analizi ve rapor üretimi için ikisi de gerekmez.

## Hızlı başlangıç

Repodaki kurgusal ağ verisiyle (5 haftalık tarama, pcap, Wi-Fi) raporu hemen görebilirsiniz:

```bash
python3 -m netscope import samples/scan-*.xml --db scans/demo.db
python3 -m netscope baseline create samples/scan-1.xml -f scans/baseline.json
python3 -m netscope site --db scans/demo.db \
    --pcap samples/traffic.pcap --wifi samples/wifi.txt \
    --corporate-ssid Kurum-WiFi --baseline scans/baseline.json -o report
xdg-open report/index.html
```

## Gerçek ağda kullanım

```bash
# 1) zafiyet profiliyle tara (yalnızca yetkiniz olan ağlar). Sonuç XML + geçmiş DB'ye yazılır
netscope scan 192.168.1.0/24 -p vuln -o scans/2025-12-01.xml

# 2) ilk temiz taramayı onaylı envanter olarak kaydet
netscope baseline create scans/2025-12-01.xml

# 3) trafik yakalaması al (Wireshark ya da `tcpdump -i eth0 -w capture.pcap`) ve raporu üret
netscope site --db scans/netscope.db --pcap capture.pcap --wifi live \
    --corporate-ssid "Sirket-WiFi" --baseline scans/baseline.json -o report

# 4) CI ya da zamanlanmış görevde: kritik bulgu varsa hata ver
netscope site --db scans/netscope.db -o report --fail-on critical
```

Diğer komutlar:

```bash
netscope profiles                         # tarama profilleri ve nmap bayrakları
netscope history                          # tarama geçmişi tablosu
netscope diff eski.xml yeni.xml           # terminalde fark
netscope baseline check yeni.xml          # onaylı envanterden sapmalar
netscope traffic capture.pcap             # pcap özeti
netscope wifi --file samples/wifi.txt     # Wi-Fi güvenlik değerlendirmesi
netscope export tarama.xml > envanter.json
```

## Rapor sayfaları

| | |
|---|---|
| ![Ağ haritası](docs/images/ag-haritasi.png) | ![Bulgular](docs/images/bulgular.png) |
| **Ağ haritası ve envanter.** Düğüm rengi en yüksek bulgu seviyesidir; tıklayınca cihaz sayfası açılır. | **Bulgular.** Önem filtresi, düzeltme önerisi ve standart referansıyla. |
| ![Trafik](docs/images/trafik.png) | ![Wi-Fi](docs/images/wifi.png) |
| **Trafik analizi.** Protokoller, konuşmalar, DNS/TLS ve davranışsal tespitler. | **Kablosuz ağ.** AP listesi, kanal kullanımı, sahte AP şüphesi. |
| ![Trend](docs/images/trend.png) | ![Uyum](docs/images/uyum.png) |
| **Trend.** Risk puanı ve bulgu sayısı zaman içinde. | **Standartlar.** CIS ve ISO 27001 maddelerine göre. |

Cihaz sayfaları (`hosts/`) her portun servis sürümünü ve ham nmap betik çıktısını gösterir. Raporlar yazdırılabilir (tarayıcıdan PDF olarak kaydedilebilir).

## Yapılandırma

`netscope.example.toml` dosyasını `netscope.toml` olarak kopyalayın: kurum adı, izinli alt ağlar, port kuralları ve bilinçli olarak kabul edilen riskler (`ignore`) buradan yönetilir.

## Nasıl çalışır

```
nmap XML ─┐
pcap     ─┼─► parser / traffic / wifi ─► bulgular (risk, vulns, checks, policy)
nmcli    ─┘                                   │
                  SQLite geçmişi ◄────────────┤
                                              ▼
                              site.py ─► index, ağ, bulgular, uyum, trafik, Wi-Fi, trend, cihazlar
```

```
netscope/
  scanner.py   nmap profilleri ve hedef koruması
  parser.py    nmap XML → model (betik çıktıları dahil)
  vulns.py     CVE/CVSS çıkarma
  checks.py    SMB, FTP, TLS, sertifika kontrolleri
  risk.py      port kuralları, puan, not
  policy.py    baseline / rogue cihaz denetimi
  pcap.py      pcap + pcapng okuyucu
  traffic.py   trafik analizi ve tespitler
  wifi.py      Wi-Fi güvenlik değerlendirmesi
  store.py     SQLite geçmişi
  diff.py      taramalar arası fark
  charts.py    SVG grafikler
  site.py      rapor sitesi
  cli.py       komut satırı
tools/         örnek veri üreticileri (kurgusal ağ)
```

## Sınırlar

- Risk puanı ve standart eşlemesi **yol göstericidir**, resmi bir sızma testi ya da uyumluluk denetimi yerine geçmez.
- Zafiyet tespiti nmap betiklerine dayanır; yanlış pozitif/negatif olabilir, kritik bulguları elle doğrulayın.
- Trafik tespitleri sezgiseldir (ör. port taraması eşiği 15 port).
- `stealth`/`standard`/`udp` profilleri root yetkisi ister.

## Testler

```bash
python3 -m unittest -v
```

## Yasal not

Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız ağları tarayın ve trafiğini inceleyin. `scan` komutu, `--allow-public` verilmedikçe özel ağ dışındaki hedefleri reddeder.

## Lisans

MIT
