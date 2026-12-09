# netscope

Küçük ve orta ölçekli ağlar için nmap tabanlı envanter, değişiklik takibi ve görsel rapor aracı. Harici Python paketi gerektirmez; rapor tek bir HTML dosyasıdır.

![Rapor genel görünüm](docs/images/report-overview.png)

## Ne yapar

- **Tarar:** nmap'i çalıştırır, sonucu XML olarak saklar.
- **Envanter çıkarır:** cihaz, MAC/üretici, işletim sistemi, açık port ve servis sürümü.
- **Farkı gösterir:** iki tarama arasında ağa katılan/ayrılan cihazlar, açılan/kapanan portlar.
- **Risk işaretler:** Telnet, VNC, RDP, SMB gibi portlar için önem derecesi ve basit risk puanı.
- **Rapor üretir:** alt ağ haritası, port dağılımı, bulgu tablosu ve envanter; koyu temalı, tek dosya.

## Kurulum

```bash
git clone https://github.com/emirceliksu/netscope.git
cd netscope
python3 -m netscope --help      # ya da: pip install .
```

Gereksinimler: Python 3.10+ ve gerçek tarama için `nmap`.

## Kullanım

```bash
# 1) tara (yalnızca yetkiniz olan ağları tarayın)
netscope scan 192.168.1.0/24 -o scans/bugun.xml

# 2) rapor üret, istersen eski taramayla karşılaştır
netscope report scans/bugun.xml --against scans/gecen-hafta.xml -o rapor.html

# 3) terminalde fark
netscope diff scans/gecen-hafta.xml scans/bugun.xml

# 4) JSON çıktı (başka araçlara aktarmak için)
netscope export scans/bugun.xml > envanter.json
```

Denemek için `samples/` altında kurgusal bir ağın iki taraması var:

```bash
netscope report samples/scan-2.xml --against samples/scan-1.xml -o rapor.html
```

![Tam rapor](docs/images/report-full.png)

## Proje yapısı

```
netscope/
  parser.py    nmap XML -> model
  scanner.py   nmap çalıştırma
  diff.py      iki tarama arası fark
  risk.py      port kuralları ve puan
  report.py    HTML/SVG rapor
  cli.py       komut satırı
```

## Risk kuralları

Kurallar `netscope/risk.py` içindeki `RULES` sözlüğündedir; kendi ağınıza göre port ekleyip çıkarabilirsiniz. Puan basit bir ağırlıklı toplamdır (yüksek 10, orta 4, düşük 1; üst sınır 100) ve kesin bir güvenlik değerlendirmesi değildir.

## Testler

```bash
python3 -m unittest -v
```

## Yasal not

Yalnızca sahibi olduğunuz ya da yazılı izin aldığınız ağları tarayın.

## Lisans

MIT
