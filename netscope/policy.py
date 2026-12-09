from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from .model import Scan
from .risk import Finding


def create_baseline(scan: Scan, path: str) -> int:
    """Mevcut taramayı 'onaylı envanter' olarak kaydeder."""
    data = {
        "created": scan.started,
        "hosts": {h.ip: {"name": h.hostname, "mac": h.mac, "ports": sorted(p.number for p in h.open_ports)} for h in scan.hosts},
    }
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return len(data["hosts"])


def check(scan: Scan, baseline_path: str, allowed_subnets: list[str] | None = None) -> list[Finding]:
    """Onaylı envanterden sapmaları bulur: tanınmayan cihaz, MAC değişimi, beklenmeyen port."""
    base = json.loads(Path(baseline_path).read_text(encoding="utf-8"))["hosts"]
    nets = [ipaddress.ip_network(n) for n in (allowed_subnets or [])]
    out: list[Finding] = []
    seen = set()
    for h in scan.hosts:
        seen.add(h.ip)
        if nets and not any(ipaddress.ip_address(h.ip) in n for n in nets):
            out.append(Finding(h.ip, h.hostname, 0, "high", "İzinli alt ağ dışında cihaz", "policy", ref="ISO 27001 A.8.22"))
        known = base.get(h.ip)
        if known is None:
            out.append(Finding(h.ip, h.hostname, 0, "high", "Onaylı envanterde olmayan cihaz (rogue device)", "policy", ref="CIS 1.2 · ISO 27001 A.5.9"))
            continue
        if known["mac"] and h.mac and known["mac"].lower() != h.mac.lower():
            out.append(Finding(h.ip, h.hostname, 0, "critical", f"MAC adresi değişti: {known['mac']} → {h.mac} (ARP sahteciliği olabilir)", "policy", ref="CIS 1.2"))
        for p in sorted({x.number for x in h.open_ports} - set(known["ports"])):
            out.append(Finding(h.ip, h.hostname, p, "medium", "Baseline'da olmayan yeni açık port", "policy", ref="CIS 4.4"))
    for ip, info in base.items():
        if ip not in seen:
            out.append(Finding(ip, info.get("name", ""), 0, "low", "Onaylı cihaz bu taramada görünmüyor", "policy", ref="CIS 1.1"))
    return out
