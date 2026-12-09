from __future__ import annotations

from dataclasses import dataclass

from .model import Host

# port -> (önem, açıklama, standart referansı)
RULES: dict[int, tuple[str, str, str]] = {
    23: ("high", "Telnet şifresiz iletişim kullanır", "CIS 4.8 · ISO 27001 A.8.20"),
    21: ("medium", "FTP şifresiz iletişim kullanır", "CIS 4.8 · ISO 27001 A.8.20"),
    445: ("medium", "SMB yalnızca ihtiyacı olan segmentlere açık olmalı", "CIS 12.2 · ISO 27001 A.8.22"),
    3389: ("medium", "RDP açık; VPN ya da 2FA arkasında olmalı", "CIS 6.5 · ISO 27001 A.8.5"),
    5900: ("high", "VNC çoğu zaman zayıf parolayla çalışır", "CIS 6.5 · ISO 27001 A.8.5"),
    873: ("medium", "rsync kimlik doğrulamasız olabilir", "CIS 3.3 · ISO 27001 A.8.3"),
    5432: ("low", "Veritabanı portu yalnızca uygulama sunucusuna açık olmalı", "CIS 12.2"),
    3306: ("low", "Veritabanı portu yalnızca uygulama sunucusuna açık olmalı", "CIS 12.2"),
    8080: ("low", "Alternatif HTTP yönetim arayüzü", "CIS 4.1"),
    9090: ("low", "Yönetim konsolu olabilecek port", "CIS 4.1"),
}

ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
WEIGHT = {"critical": 15, "high": 10, "medium": 4, "low": 1, "info": 0}


@dataclass
class Finding:
    ip: str
    hostname: str
    port: int
    severity: str
    message: str
    category: str = "exposure"   # exposure | vulnerability | config | tls
    cve: str = ""
    cvss: float = 0.0
    ref: str = ""
    kev: bool = False       # CISA KEV listesinde (aktif sömürülüyor)
    epss: float = 0.0       # önümüzdeki 30 günde sömürülme olasılığı (0-1)

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.ip, self.port, self.cve or self.message)


def port_findings(hosts: list[Host], rules: dict | None = None) -> list[Finding]:
    rules = rules or RULES
    found: list[Finding] = []
    for h in hosts:
        for p in h.open_ports:
            rule = rules.get(p.number)
            if rule:
                found.append(Finding(h.ip, h.hostname, p.number, rule[0], rule[1], ref=rule[2] if len(rule) > 2 else ""))
    return found


def assess(hosts: list[Host], rules: dict | None = None, now=None) -> list[Finding]:
    """Tüm kaynaklardan bulguları toplar ve önem sırasına dizer."""
    from .checks import script_findings
    from .vulns import cve_findings

    found = port_findings(hosts, rules)
    for h in hosts:
        found += cve_findings(h)
        found += script_findings(h, now)
    found.sort(key=lambda f: (ORDER[f.severity], -f.cvss, f.ip, f.port))
    return found


def score(findings: list[Finding]) -> int:
    """0-100 arası; yüksek olan daha riskli. Ham toplam doygunluğa yumuşakça yaklaşır."""
    raw = sum(WEIGHT[f.severity] for f in findings)
    return round(100 * raw / (raw + 80))


def grade(points: int) -> str:
    for limit, letter in ((10, "A"), (25, "B"), (45, "C"), (65, "D")):
        if points <= limit:
            return letter
    return "F"
