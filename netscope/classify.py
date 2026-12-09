"""Cihazları üretici, port, işletim sistemi ve ada göre türlere ayırır."""
from __future__ import annotations

from .model import Host

TYPES = ["sunucu", "iş istasyonu", "kamera", "yazıcı", "ağ cihazı", "depolama", "IoT/SBC", "bilinmiyor"]


def classify(h: Host) -> str:
    vendor, os_, name = h.vendor.lower(), h.os.lower(), h.hostname.lower()
    ports = {p.number for p in h.open_ports}
    prods = " ".join(p.product.lower() for p in h.open_ports)
    if "hikvision" in vendor or "dahua" in vendor or 554 in ports or "camera" in prods or name.startswith("kamera"):
        return "kamera"
    if 9100 in ports or 515 in ports or 631 in ports or vendor in ("brother", "canon", "epson") or name.startswith("yazici"):
        return "yazıcı"
    if vendor in ("qnap", "synology") or "nas" in name:
        return "depolama"
    if "raspberry" in vendor or "espressif" in vendor:
        return "IoT/SBC"
    if vendor in ("ubiquiti", "cisco", "mikrotik", "tp-link", "netgear") or name.startswith(("sw-", "fw-", "ap-")) or "dropbear" in prods:
        return "ağ cihazı"
    if "server" in os_ or 5432 in ports or 3306 in ports or name.startswith("srv") or vendor == "vmware":
        return "sunucu"
    if "windows 1" in os_ or "windows 7" in os_ or "macos" in os_ or name.startswith("pc"):
        return "iş istasyonu"
    if "linux" in os_:
        return "sunucu"
    return "bilinmiyor"
