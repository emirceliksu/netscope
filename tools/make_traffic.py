"""Kurgusal ağ için örnek pcap ve Wi-Fi taraması üretir (gerçek veri yok).

Kullanım:  python3 tools/make_traffic.py samples
"""
import random
import struct
import sys

random.seed(7)
MAC = {"10.20.20.5": "3c:52:82:5e:01:05", "10.20.10.10": "00:50:56:aa:10:10", "10.20.10.1": "b4:fb:e4:11:22:01",
       "10.20.20.40": "dc:a6:32:0a:0b:40", "10.20.20.30": "00:1b:a9:44:55:30", "10.20.10.12": "00:50:56:aa:10:12"}


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def ip4(s):
    return bytes(int(x) for x in s.split("."))


def eth(src, dst, etype, payload):
    return mac(MAC[dst]) + mac(MAC[src]) + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, l4):
    return struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(l4), 0, 0, 64, proto, 0) + ip4(src) + ip4(dst) + l4


def tcp(sp, dp, flags, data=b""):
    return struct.pack("!HHIIBBHHH", sp, dp, 1, 1, 0x50, flags, 8192, 0, 0) + data


def udp(sp, dp, data):
    return struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data


def tcp_pkt(src, dst, sp, dp, flags, data=b""):
    return eth(src, dst, 0x0800, ipv4(src, dst, 6, tcp(sp, dp, flags, data)))


def dns_query(name):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", random.randint(1, 65000), 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def arp_reply(ip, hwmac, target_ip):
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 2) + mac(hwmac) + ip4(ip) + mac(MAC[target_ip]) + ip4(target_ip)
    return mac(MAC[target_ip]) + mac(hwmac) + struct.pack("!H", 0x0806) + body


def client_hello(sni, version=0x0303):
    name = sni.encode()
    sn = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    ext = struct.pack("!HH", 0, len(sn)) + sn
    body = struct.pack("!H", version) + b"\0" * 32 + b"\0" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(ext)) + ext
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build():
    t, out = 1764590000.0, []

    def add(frame, dt=0.4):
        nonlocal t
        t += dt + random.random() * 0.3
        out.append((t, frame))

    for _ in range(40):                      # normal ERP trafiği
        add(tcp_pkt("10.20.20.5", "10.20.10.10", 50000 + random.randint(0, 99), 443, 0x18, client_hello("erp.lan")), 0.2)
        add(tcp_pkt("10.20.10.10", "10.20.20.5", 443, 50000, 0x18, b"x" * random.randint(300, 1300)), 0.1)
    for name in ["erp.lan", "update.microsoft.com", "time.windows.com", "erp.lan", "ntp.ubuntu.com"]:
        add(eth("10.20.20.5", "10.20.10.1", 0x0800, ipv4("10.20.20.5", "10.20.10.1", 17, udp(53000, 53, dns_query(name)))))
    add(tcp_pkt("10.20.20.5", "10.20.10.1", 50111, 443, 0x18, client_hello("legacy-portal.lan", 0x0301)))
    add(tcp_pkt("10.20.20.5", "10.20.10.12", 50201, 80, 0x18, b"GET /panel HTTP/1.1\r\nHost: yonetim.lan\r\nAuthorization: Basic YWRtaW46MTIzNDU2\r\n\r\n"))
    add(tcp_pkt("10.20.20.5", "10.20.10.12", 50202, 21, 0x18, b"USER yedek\r\n"))
    add(tcp_pkt("10.20.20.30", "10.20.10.12", 50203, 23, 0x18, b"admin\r\n"))
    tun = "a9f3kd82hs7dj2ks9a0dkf83jd92kd8fj2.exfil-test.example"
    for i in range(3):
        add(eth("10.20.20.40", "10.20.10.1", 0x0800, ipv4("10.20.20.40", "10.20.10.1", 17, udp(41000 + i, 53, dns_query(tun)))))
    for port in range(20, 60):               # port taraması
        add(tcp_pkt("10.20.20.40", "10.20.10.10", 40000, port, 0x02), 0.05)
    add(arp_reply("10.20.10.1", "b4:fb:e4:11:22:01", "10.20.20.5"))
    add(arp_reply("10.20.10.1", "dc:a6:32:0a:0b:40", "10.20.20.5"))   # aynı IP, farklı MAC
    return out


def write_pcap(path):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in build():
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(frame), len(frame)) + frame)


WIFI = """\
Kurum-WiFi:B4\\:FB\\:E4\\:AA\\:01\\:01:6:2437 MHz:88:WPA2 802.1X
Kurum-WiFi:B4\\:FB\\:E4\\:AA\\:01\\:02:36:5180 MHz:74:WPA2 802.1X
Kurum-Misafir:B4\\:FB\\:E4\\:AA\\:02\\:01:11:2462 MHz:70:WPA2
Kurum-WiFi:DC\\:A6\\:32\\:0A\\:0B\\:99:6:2437 MHz:64:--
Uretim-Eski:00\\:1B\\:A9\\:77\\:88\\:01:3:2422 MHz:52:WEP
Kamera-AP:EC\\:71\\:DB\\:90\\:30\\:AA:1:2412 MHz:58:WPA1 WPA2
Komsu-Ofis:AA\\:BB\\:CC\\:00\\:11\\:22:1:2412 MHz:41:WPA2
Printer-Direct:00\\:1B\\:A9\\:44\\:55\\:31:9:2452 MHz:35:--
"""

if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "samples"
    write_pcap(f"{root}/traffic.pcap")
    open(f"{root}/wifi.txt", "w", encoding="utf-8").write(WIFI)
    print("traffic.pcap, wifi.txt yazıldı")
