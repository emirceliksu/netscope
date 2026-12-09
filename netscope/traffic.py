"""Yakalanmış ağ trafiğinden istatistik ve güvenlik bulguları çıkarır."""
from __future__ import annotations

import math
import re
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from . import pcap
from .risk import Finding

TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
SERVICES = {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP",
            143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL"}


@dataclass
class Report:
    packets: int = 0
    bytes: int = 0
    start: float = 0.0
    end: float = 0.0
    protocols: Counter = field(default_factory=Counter)        # protokol -> byte
    talkers: Counter = field(default_factory=Counter)          # ip -> byte
    conversations: Counter = field(default_factory=Counter)    # (a,b) -> byte
    dns_queries: Counter = field(default_factory=Counter)
    sni: Counter = field(default_factory=Counter)
    tls_versions: Counter = field(default_factory=Counter)
    timeline: Counter = field(default_factory=Counter)         # saniye dilimi -> byte
    findings: list[Finding] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(self.end - self.start, 0.0)


def _ip(b: bytes) -> str:
    return ".".join(str(x) for x in b)


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def _entropy(s: str) -> float:
    c = Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0.0


def _dns_name(data: bytes, off: int = 12) -> str:
    labels = []
    while off < len(data) and data[off]:
        ln = data[off]
        if ln & 0xC0:
            break
        labels.append(data[off + 1:off + 1 + ln].decode("ascii", "replace"))
        off += 1 + ln
    return ".".join(labels)


def _tls_hello(payload: bytes) -> tuple[str, str] | None:
    """ClientHello'dan (sürüm, SNI) çıkarır."""
    if len(payload) < 48 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    ver = TLS_VERSIONS.get(struct.unpack("!H", payload[9:11])[0], "?")
    try:
        pos = 43 + payload[43] + 1                                   # session id
        pos += 2 + struct.unpack("!H", payload[pos:pos + 2])[0]      # cipher suites
        pos += 1 + payload[pos]                                      # compression
        end = pos + 2 + struct.unpack("!H", payload[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[pos:pos + 4])
            if etype == 0:
                n = struct.unpack("!H", payload[pos + 7:pos + 9])[0]
                return ver, payload[pos + 9:pos + 9 + n].decode("ascii", "replace")
            pos += 4 + elen
    except (IndexError, struct.error):
        pass
    return ver, ""


def analyze(path: str) -> Report:
    r = Report()
    arp_map: dict[str, set[str]] = defaultdict(set)
    syn_targets: dict[str, set[tuple[str, int]]] = defaultdict(set)
    seen: set[tuple] = set()

    def add(sev, ip, port, msg, cat="traffic", ref=""):
        key = (ip, port, msg)
        if key not in seen:
            seen.add(key)
            r.findings.append(Finding(ip, "", port, sev, msg, cat, ref=ref))

    for pkt in pcap.read(path):
        d = pkt.data
        r.packets += 1
        r.bytes += pkt.wire_len
        r.start = pkt.ts if r.packets == 1 else min(r.start, pkt.ts)
        r.end = max(r.end, pkt.ts)
        r.timeline[int(pkt.ts)] += pkt.wire_len
        if pkt.linktype != 1 or len(d) < 14:
            r.protocols["Diğer"] += pkt.wire_len
            continue
        etype = struct.unpack("!H", d[12:14])[0]
        off = 14
        if etype == 0x8100 and len(d) >= 18:
            etype = struct.unpack("!H", d[16:18])[0]
            off = 18

        if etype == 0x0806 and len(d) >= off + 28:            # ARP
            r.protocols["ARP"] += pkt.wire_len
            if struct.unpack("!H", d[off + 6:off + 8])[0] == 2:
                ip, mac = _ip(d[off + 14:off + 18]), _mac(d[off + 8:off + 14])
                arp_map[ip].add(mac)
            continue
        if etype != 0x0800 or len(d) < off + 20:
            r.protocols["Diğer"] += pkt.wire_len
            continue

        ihl = (d[off] & 0x0F) * 4
        proto = d[off + 9]
        src, dst = _ip(d[off + 12:off + 16]), _ip(d[off + 16:off + 20])
        l4 = off + ihl
        r.talkers[src] += pkt.wire_len
        r.conversations[tuple(sorted((src, dst)))] += pkt.wire_len

        if proto == 1:
            r.protocols["ICMP"] += pkt.wire_len
            continue
        if proto not in (6, 17) or len(d) < l4 + 8:
            r.protocols["Diğer"] += pkt.wire_len
            continue

        sport, dport = struct.unpack("!HH", d[l4:l4 + 4])
        if proto == 6:
            hdr = ((d[l4 + 12] >> 4) * 4) if len(d) > l4 + 12 else 20
            flags = d[l4 + 13] if len(d) > l4 + 13 else 0
            payload = d[l4 + hdr:]
            if flags & 0x02 and not flags & 0x10:
                syn_targets[src].add((dst, dport))
        else:
            payload = d[l4 + 8:]

        svc = SERVICES.get(dport) or SERVICES.get(sport) or ("TCP" if proto == 6 else "UDP")
        r.protocols[svc] += pkt.wire_len
        text = payload[:600].decode("latin-1", "replace") if payload else ""

        if proto == 17 and 53 in (sport, dport) and len(payload) > 12 and dport == 53:
            name = _dns_name(payload)
            if name:
                r.dns_queries[name] += 1
                first = name.split(".")[0]
                if len(first) >= 30 and _entropy(first) > 3.5:
                    add("high", src, 53, f"Şüpheli DNS sorgusu (tünelleme olabilir): {name[:48]}…", ref="ISO 27001 A.8.16")
        if proto == 6 and dport == 443 or sport == 443:
            hello = _tls_hello(payload)
            if hello:
                r.tls_versions[hello[0]] += 1
                if hello[1]:
                    r.sni[hello[1]] += 1
                if hello[0] in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
                    add("medium", src, 443, f"Eski TLS sürümüyle bağlantı: {hello[0]}", "tls", "CIS 3.10")
        if proto == 6 and dport == 80:
            if re.search(r"^Authorization:\s*Basic\s+\S+", text, re.I | re.M):
                add("high", src, 80, f"HTTP üzerinde Basic kimlik doğrulama ({dst}) — parola açık metin", ref="CIS 3.10 · ISO 27001 A.8.24")
            if re.search(r"(passw(or)?d|pwd)=[^&\s]+", text, re.I):
                add("high", src, 80, f"HTTP formunda açık metin parola gönderimi ({dst})", ref="CIS 3.10 · ISO 27001 A.8.24")
        if proto == 6 and dport == 21 and re.match(r"(USER|PASS)\s", text):
            add("high", src, 21, f"FTP oturumu açık metin kimlik bilgisi taşıyor ({dst})", ref="CIS 3.10")
        if proto == 6 and dport == 23 and payload:
            add("high", src, 23, f"Telnet oturumu gözlendi ({dst})", ref="CIS 4.8")

    for ip, macs in arp_map.items():
        if len(macs) > 1:
            add("critical", ip, 0, f"ARP sahteciliği şüphesi: {ip} için {len(macs)} farklı MAC ({', '.join(sorted(macs))})", "traffic", "CIS 13.3")
    for src, targets in syn_targets.items():
        ports = {p for _, p in targets}
        if len(ports) >= 15:
            add("high", src, 0, f"Port taraması davranışı: {len(ports)} farklı porta SYN ({len({t for t, _ in targets})} hedef)", "traffic", "CIS 13.3")
    return r
