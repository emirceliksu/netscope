"""Ağ bölümleme (segmentasyon) denetimi.

1) Bölge kuralları: hangi alt ağda hangi cihaz türleri bulunabilir ([zones] yapılandırması).
2) Erişilebilirlik testi: farklı VLAN'lardan alınan taramalar karşılaştırılır; yasak yönde
   erişilebilen hedef varsa bulgu üretilir ([[segmentation.deny]] yapılandırması).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass

from .classify import classify
from .model import Scan
from .risk import Finding


def _in(ip: str, cidr: str) -> bool:
    return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)


def zone_findings(scan: Scan, zones: dict[str, dict]) -> list[Finding]:
    out = []
    for h in scan.hosts:
        for cidr, zone in zones.items():
            if _in(h.ip, cidr):
                kind = classify(h)
                if zone.get("allow") and kind not in zone["allow"]:
                    out.append(Finding(h.ip, h.hostname, 0, "medium", f"'{zone.get('name', cidr)}' bölgesinde beklenmeyen cihaz türü: {kind}", "policy", ref="CIS 12.2 · ISO 27001 A.8.22"))
    return out


@dataclass
class Matrix:
    vantages: list[str]
    subnets: list[str]
    cells: dict[tuple[str, str], int]       # (vantage, subnet) -> erişilebilen açık port sayısı


def reachability(vantages: dict[str, Scan]) -> Matrix:
    subnets = sorted({h.subnet for s in vantages.values() for h in s.hosts})
    cells = {(v, sn): sum(len(h.open_ports) for h in s.hosts if h.subnet == sn) for v, s in vantages.items() for sn in subnets}
    return Matrix(list(vantages), subnets, cells)


def deny_findings(vantages: dict[str, Scan], rules: list[dict]) -> list[Finding]:
    out = []
    for r in rules:
        scan = vantages.get(r["from"])
        if scan is None:
            continue
        only = set(r.get("ports", []))
        for h in scan.hosts:
            if not _in(h.ip, r["to"]):
                continue
            for p in h.open_ports:
                if only and p.number not in only:
                    continue
                out.append(Finding(h.ip, h.hostname, p.number, "high",
                                   f"'{r['from']}' VLAN'ından {r['to']} ağına erişilebiliyor (port {p.number}) — segmentasyon ihlali",
                                   "policy", ref="CIS 12.2 · ISO 27001 A.8.22"))
    return out
