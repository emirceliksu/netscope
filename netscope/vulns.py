from __future__ import annotations

import re

from .model import Host
from .risk import Finding

CVE_LINE = re.compile(r"(CVE-\d{4}-\d{4,7})\s+(\d{1,2}\.\d)")


def severity_for(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    return "low"


def cve_findings(host: Host) -> list[Finding]:
    """vulners / vuln betiklerinin çıktısından CVE listesi çıkarır."""
    out: list[Finding] = []
    for p in host.open_ports:
        seen: set[str] = set()
        for script_id in ("vulners", "vulscan", "vuln"):
            text = p.scripts.get(script_id, "")
            for cve, score in CVE_LINE.findall(text):
                if cve in seen:
                    continue
                seen.add(cve)
                cvss = float(score)
                product = p.label
                out.append(
                    Finding(host.ip, host.hostname, p.number, severity_for(cvss),
                            f"{cve} ({product})", "vulnerability", cve, cvss, "CIS 7.1 · ISO 27001 A.8.8")
                )
    return out
