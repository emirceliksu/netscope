"""Kurgusal bir ağın haftalık 5 nmap taramasını (XML) üretir.

Gerçek veri içermez. Kullanım:  python3 tools/make_samples.py samples
"""
import sys
from xml.sax.saxutils import quoteattr as q

VULN_SSH_89 = "\n  cpe:/a:openbsd:openssh:8.9p1:\n\tCVE-2023-38408\t9.8\thttps://vulners.com/cve/CVE-2023-38408\n\tCVE-2023-48795\t5.9\thttps://vulners.com/cve/CVE-2023-48795"
VULN_SSH_79 = "\n  cpe:/a:openbsd:openssh:7.9:\n\tCVE-2019-6111\t5.9\thttps://vulners.com/cve/CVE-2019-6111\n\tCVE-2021-41617\t7.0\thttps://vulners.com/cve/CVE-2021-41617"
VULN_HIK = "\n  cpe:/a:hikvision:ds-2cd:\n\tCVE-2021-36260\t9.8\thttps://vulners.com/cve/CVE-2021-36260"
SMB_SIGN = "\n  account_used: guest\n  authentication_level: user\n  challenge_response: supported\n  message_signing: disabled (dangerous, but default)"
MS17 = "\n  VULNERABLE:\n  Remote Code Execution vulnerability in Microsoft SMBv1 servers (ms17-010)\n    State: VULNERABLE"
TLS_OLD = "\n  TLSv1.0:\n    ciphers:\n      TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A\n    least strength: C\n  TLSv1.2:\n    least strength: A"
TLS_OK = "\n  TLSv1.2:\n    ciphers:\n      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 - A\n    least strength: A"
FTP_ANON = "\n  Anonymous FTP login allowed (FTP code 230)"


def cert(date):
    return f"\nSubject: commonName=fw-core.lan\nNot valid before: 2024-12-20T10:00:00\nNot valid after:  {date}T10:00:00"


def P(n, svc, prod="", ver="", **scripts):
    return (n, svc, prod, ver, {k.replace("_", "-"): v for k, v in scripts.items()})


def H(ip, name, mac, vendor, os, ports, hostscripts=None):
    return dict(ip=ip, name=name, mac=mac, vendor=vendor, os=os, ports=ports, hs=hostscripts or {})


def base():
    return [
        H("10.20.10.1", "fw-core", "B4:FB:E4:11:22:01", "Ubiquiti", "Linux 5.4",
          [P(22, "ssh", "OpenSSH", "8.9"), P(443, "https", "nginx", "1.24.0", ssl_cert=cert("2025-12-20"), ssl_enum_ciphers=TLS_OK)]),
        H("10.20.10.2", "sw-core", "B4:FB:E4:11:22:02", "Ubiquiti", "Linux 4.19",
          [P(22, "ssh", "Dropbear sshd", "2020.81"), P(80, "http")]),
        H("10.20.10.10", "srv-erp", "00:50:56:AA:10:10", "VMware", "Ubuntu 22.04",
          [P(22, "ssh", "OpenSSH", "8.9p1", vulners=VULN_SSH_89), P(443, "https", "nginx", "1.24.0", ssl_enum_ciphers=TLS_OK),
           P(5432, "postgresql", "PostgreSQL DB", "14.9")]),
        H("10.20.10.11", "srv-backup", "00:50:56:AA:10:11", "VMware", "Debian 12",
          [P(22, "ssh", "OpenSSH", "9.2p1"), P(873, "rsync")]),
        H("10.20.10.12", "srv-files", "00:50:56:AA:10:12", "VMware", "Windows Server 2019",
          [P(135, "msrpc"), P(445, "microsoft-ds"), P(3389, "ms-wbt-server")],
          {"smb-security-mode": SMB_SIGN, "smb-vuln-ms17-010": MS17}),
        H("10.20.20.5", "pc-uretim-01", "3C:52:82:5E:01:05", "HP", "Windows 10", [P(445, "microsoft-ds"), P(3389, "ms-wbt-server")]),
        H("10.20.20.6", "pc-uretim-02", "3C:52:82:5E:01:06", "HP", "Windows 10", [P(445, "microsoft-ds")]),
        H("10.20.20.7", "pc-planlama", "A4:BB:6D:7F:02:07", "Dell", "Windows 11", [P(445, "microsoft-ds")]),
        H("10.20.20.30", "yazici-uretim", "00:1B:A9:44:55:30", "Brother", "",
          [P(23, "telnet"), P(80, "http", "Brother HL-L2350DW http config"), P(9100, "jetdirect")]),
        H("10.20.30.10", "kamera-01", "EC:71:DB:90:30:10", "Hikvision", "Linux 3.10",
          [P(80, "http", "Hikvision camera httpd", vulners=VULN_HIK), P(554, "rtsp"), P(8000, "http-alt")]),
        H("10.20.30.11", "kamera-02", "EC:71:DB:90:30:11", "Hikvision", "Linux 3.10", [P(80, "http", "Hikvision camera httpd"), P(554, "rtsp")]),
        H("10.20.30.20", "nas-arsiv", "24:5E:BE:12:30:20", "QNAP", "Linux 5.10",
          [P(21, "ftp", ftp_anon=FTP_ANON), P(22, "ssh", "OpenSSH", "7.9", vulners=VULN_SSH_79),
           P(443, "https", "QNAP NAS httpd", ssl_enum_ciphers=TLS_OLD), P(445, "microsoft-ds"), P(8080, "http-proxy")]),
    ]


def snapshots():
    """Beş haftalık olay akışı: yeni cihazlar, yama, kapanan servisler."""
    hosts = base()
    out = [("2025-11-01", [h for h in hosts])]

    def by(ip, hs):
        return next(h for h in hs if h["ip"] == ip)

    import copy
    s = copy.deepcopy(hosts)
    s.append(H("10.20.30.30", "kamera-03", "EC:71:DB:90:30:30", "Hikvision", "Linux 3.10", [P(80, "http", "Hikvision camera httpd", vulners=VULN_HIK), P(554, "rtsp")]))
    out.append(("2025-11-08", copy.deepcopy(s)))

    s.append(H("10.20.20.40", "pc-misafir", "DC:A6:32:0A:0B:40", "Raspberry Pi", "Linux 6.1", [P(22, "ssh", "OpenSSH", "9.2p1"), P(5900, "vnc", "VNC", "protocol 3.8")]))
    out.append(("2025-11-15", copy.deepcopy(s)))

    by("10.20.10.12", s)["hs"].pop("smb-vuln-ms17-010")        # yama uygulandı
    by("10.20.20.30", s)["ports"] = [p for p in by("10.20.20.30", s)["ports"] if p[0] != 23]   # telnet kapatıldı
    by("10.20.30.20", s)["ports"] = [p for p in by("10.20.30.20", s)["ports"] if p[0] != 21]   # anonim ftp kapatıldı
    out.append(("2025-11-22", copy.deepcopy(s)))

    s = [h for h in s if h["ip"] not in ("10.20.20.7", "10.20.30.11")]
    by("10.20.10.10", s)["ports"].append(P(9090, "zeus-admin", "Zeus admin console"))
    nas = by("10.20.30.20", s)
    nas["ports"] = [P(22, "ssh", "OpenSSH", "8.4p1") if p[0] == 22 else p for p in nas["ports"]]
    out.append(("2025-12-01", copy.deepcopy(s)))
    return out


def to_xml(hosts, date):
    import datetime
    ts = int(datetime.datetime.strptime(date + " 14:40", "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc).timestamp())
    o = ['<?xml version="1.0"?>', f'<nmaprun scanner="nmap" args="nmap -sV -O --script vulners,ssl-cert,ssl-enum-ciphers,smb-security-mode,smb-vuln-ms17-010,ftp-anon 10.20.0.0/16" start="{ts}" version="7.95">']
    for h in hosts:
        o.append(f'<host><status state="up"/><address addr="{h["ip"]}" addrtype="ipv4"/><address addr="{h["mac"]}" addrtype="mac" vendor={q(h["vendor"])}/>')
        o.append(f'<hostnames><hostname name={q(h["name"] + ".lan")} type="PTR"/></hostnames><ports>')
        for n, svc, prod, ver, scripts in h["ports"]:
            o.append(f'<port protocol="tcp" portid="{n}"><state state="open"/><service name={q(svc)} product={q(prod)} version={q(ver)}/>')
            for sid, out in scripts.items():
                o.append(f'<script id={q(sid)} output={q(out)}/>')
            o.append('</port>')
        o.append('</ports>')
        if h["os"]:
            o.append(f'<os><osmatch name={q(h["os"])} accuracy="95"/></os>')
        if h["hs"]:
            o.append('<hostscript>' + "".join(f'<script id={q(k)} output={q(v)}/>' for k, v in h["hs"].items()) + '</hostscript>')
        o.append('</host>')
    o.append('</nmaprun>')
    return "\n".join(o)


def vantages(final):
    """İki farklı VLAN'dan (misafir, kullanıcı) alınmış taramalar."""
    import copy
    keep = {"guest": {"10.20.20.30": [80], "10.20.10.10": [443], "10.20.30.10": [80]},
            "users": {"10.20.10.10": [443], "10.20.10.12": [445], "10.20.10.1": [443], "10.20.30.20": [443]}}
    out = {}
    for name, rules in keep.items():
        hosts = copy.deepcopy([h for h in final if h["ip"] in rules])
        for h in hosts:
            h["ports"] = [p for p in h["ports"] if p[0] in rules[h["ip"]]]
            h["hs"] = {}
        out[name] = hosts
    return out


if __name__ == "__main__":
    root = sys.argv[1] if len(sys.argv) > 1 else "samples"
    snaps = snapshots()
    for name, hosts in vantages(snaps[-1][1]).items():
        open(f"{root}/vantage-{name}.xml", "w", encoding="utf-8").write(to_xml(hosts, "2025-12-01"))
    for i, (date, hosts) in enumerate(snapshots(), 1):
        open(f"{root}/scan-{i}.xml", "w", encoding="utf-8").write(to_xml(hosts, date))
        print(f"scan-{i}.xml  {date}  {len(hosts)} cihaz")
