"""Örnek eklenti: kameralarda yönetim/SDK portu açıksa uyarır."""
from netscope.risk import Finding


def check(host):
    if "hikvision" not in (host.vendor or "").lower():
        return []
    return [
        Finding(host.ip, host.hostname, p.number, "medium", "Kamera SDK/yönetim portu açık", "config", ref="CIS 4.4")
        for p in host.open_ports if p.number in (8000, 8200)
    ]
