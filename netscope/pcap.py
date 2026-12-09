"""pcap ve pcapng dosyaları için bağımlılıksız okuyucu (Wireshark/tcpdump çıktıları)."""
from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass


@dataclass
class Packet:
    ts: float
    data: bytes
    wire_len: int
    linktype: int = 1


def read(path: str) -> Iterator[Packet]:
    with open(path, "rb") as f:
        blob = f.read()
    magic = blob[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        yield from _classic(blob)
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(blob)
    else:
        raise ValueError("Tanınmayan yakalama biçimi (pcap ya da pcapng bekleniyordu)")


def _classic(blob: bytes) -> Iterator[Packet]:
    little = blob[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
    nano = blob[:4] in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    e = "<" if little else ">"
    linktype = struct.unpack(e + "I", blob[20:24])[0]
    div = 1e9 if nano else 1e6
    pos = 24
    while pos + 16 <= len(blob):
        sec, frac, incl, orig = struct.unpack(e + "IIII", blob[pos:pos + 16])
        pos += 16
        yield Packet(sec + frac / div, blob[pos:pos + incl], orig, linktype)
        pos += incl


def _pcapng(blob: bytes) -> Iterator[Packet]:
    e = "<" if blob[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
    pos, ifaces = 0, []
    while pos + 12 <= len(blob):
        btype, blen = struct.unpack(e + "II", blob[pos:pos + 8])
        if blen < 12:
            break
        body = blob[pos + 8:pos + blen - 4]
        if btype == 1:      # Interface Description
            link = struct.unpack(e + "H", body[:2])[0]
            ifaces.append((link, 1e6))
            # if_tsresol seçeneğini ara
            opt = 8
            while opt + 4 <= len(body):
                code, ln = struct.unpack(e + "HH", body[opt:opt + 4])
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    v = body[opt + 4]
                    ifaces[-1] = (link, 10.0 ** (v & 0x7F) if not v & 0x80 else 2.0 ** (v & 0x7F))
                opt += 4 + ((ln + 3) & ~3)
        elif btype == 6 and ifaces:   # Enhanced Packet
            iid, hi, lo, cap, orig = struct.unpack(e + "IIIII", body[:20])
            link, res = ifaces[min(iid, len(ifaces) - 1)]
            yield Packet(((hi << 32) | lo) / res, body[20:20 + cap], orig, link)
        pos += blen
