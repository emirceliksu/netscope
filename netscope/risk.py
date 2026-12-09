from __future__ import annotations

from dataclasses import dataclass

from .model import Host

# port -> (önem, açıklama)
RULES: dict[int, tuple[str, str]] = {
    23: ("high", "Telnet şifresiz iletişim kullanır"),
    21: ("medium", "FTP şifresiz iletişim kullanır"),
    445: ("medium", "SMB internete ya da yanlış VLAN'a açılırsa risklidir"),
    3389: ("medium", "RDP açık; 2FA ya da VPN arkasında olmalı"),
    5900: ("high", "VNC çoğu zaman zayıf parolayla çalışır"),
    873: ("medium", "rsync kimlik doğrulamasız olabilir"),
    5432: ("low", "Veritabanı portu yalnızca uygulama sunucusuna açık olmalı"),
    3306: ("low", "Veritabanı portu yalnızca uygulama sunucusuna açık olmalı"),
    8080: ("low", "Alternatif HTTP yönetim arayüzü"),
    9090: ("low", "Yönetim konsolu olabilecek port"),
}

ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class Finding:
    ip: str
    hostname: str
    port: int
    severity: str
    message: str


def assess(hosts: list[Host]) -> list[Finding]:
    found: list[Finding] = []
    for h in hosts:
        for p in h.open_ports:
            rule = RULES.get(p.number)
            if rule:
                found.append(Finding(h.ip, h.hostname, p.number, rule[0], rule[1]))
    found.sort(key=lambda f: (ORDER[f.severity], f.ip, f.port))
    return found


def score(findings: list[Finding]) -> int:
    """0-100 arası; yüksek olan daha riskli."""
    weight = {"high": 10, "medium": 4, "low": 1}
    return min(100, sum(weight[f.severity] for f in findings))
