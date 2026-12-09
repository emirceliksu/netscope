"""Bulguları CSV, SARIF, CEF ve Syslog olarak dışa aktarır."""
from __future__ import annotations

import csv
import io
import json
import socket
import zlib
from datetime import datetime, timezone

from . import __version__
from .attack import techniques
from .risk import Finding

CEF_SEV = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def to_csv(findings: list[Finding]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(["severity", "category", "host", "hostname", "port", "finding", "cve", "cvss", "kev", "epss", "reference", "attack"])
    for f in findings:
        w.writerow([f.severity, f.category, f.ip, f.hostname, f.port, f.message, f.cve, f.cvss or "", int(f.kev), f.epss or "",
                    f.ref, ";".join(t[0] for t in techniques(f))])
    return out.getvalue()


def to_sarif(findings: list[Finding]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f.cve or f"{f.category}/{zlib.crc32(f.message.split(':')[0].encode()) % 10000:04d}"
        rules.setdefault(rid, {"id": rid, "shortDescription": {"text": f.message}, "properties": {"tags": [t[0] for t in techniques(f)]}})
        results.append({
            "ruleId": rid, "level": SARIF_LEVEL[f.severity], "message": {"text": f.message},
            "locations": [{"logicalLocations": [{"name": f"{f.ip}:{f.port}" if f.port else f.ip, "kind": "host"}]}],
            "properties": {"severity": f.severity, "kev": f.kev, "epss": f.epss, "cvss": f.cvss, "reference": f.ref},
        })
    doc = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
           "runs": [{"tool": {"driver": {"name": "netscope", "version": __version__, "rules": list(rules.values())}}, "results": results}]}
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _cef_esc(v: str, header: bool = False) -> str:
    v = str(v).replace("\\", "\\\\")
    return v.replace("|", "\\|") if header else v.replace("=", "\\=").replace("\n", " ")


def to_cef(findings: list[Finding]) -> list[str]:
    lines = []
    for f in findings:
        sig = f.cve or f.category
        ext = f"src={_cef_esc(f.ip)} dpt={f.port} cat={_cef_esc(f.category)} cs1Label=reference cs1={_cef_esc(f.ref)}"
        if f.cve:
            ext += f" cs2Label=cve cs2={f.cve} cfp1Label=cvss cfp1={f.cvss}"
        lines.append(f"CEF:0|netscope|netscope|{__version__}|{_cef_esc(sig, True)}|{_cef_esc(f.message, True)}|{CEF_SEV[f.severity]}|{ext}")
    return lines


def send_syslog(lines: list[str], target: str, proto: str = "udp", host_name: str = "netscope") -> int:
    """RFC 5424 sarmalıyla CEF satırlarını gönderir. target: 'host:port'."""
    host, _, port = target.rpartition(":")
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    msgs = [f"<134>1 {ts} {host_name} netscope - - - {line}" for line in lines]
    if proto == "tcp":
        with socket.create_connection((host, int(port)), timeout=5) as s:
            for m in msgs:
                s.sendall(m.encode() + b"\n")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            for m in msgs:
                s.sendto(m.encode(), (host, int(port)))
    return len(msgs)
