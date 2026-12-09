from __future__ import annotations

import re
from datetime import datetime

from .model import Host, Port
from .risk import Finding


def _f(host: Host, port: int, sev: str, msg: str, cat: str, ref: str) -> Finding:
    return Finding(host.ip, host.hostname, port, sev, msg, cat, ref=ref)


def _smb(host: Host) -> list[Finding]:
    out = []
    text = host.host_scripts.get("smb-security-mode", "") + host.host_scripts.get("smb2-security-mode", "")
    if re.search(r"signing:?\s*(disabled|not required)", text, re.I) or "not required" in text:
        out.append(_f(host, 445, "high", "SMB imzalama zorunlu değil (relay saldırısına açık)", "config", "CIS 4.1 · ISO 27001 A.8.9"))
    ms17 = host.host_scripts.get("smb-vuln-ms17-010", "")
    if "VULNERABLE" in ms17.upper() and "NOT VULNERABLE" not in ms17.upper():
        out.append(_f(host, 445, "critical", "MS17-010 (EternalBlue) yaması eksik", "vulnerability", "CIS 7.3 · ISO 27001 A.8.8"))
    return out


def _ftp(host: Host, p: Port) -> list[Finding]:
    if "anonymous ftp login allowed" in p.scripts.get("ftp-anon", "").lower():
        return [_f(host, p.number, "high", "Anonim FTP girişine izin veriliyor", "config", "CIS 5.2 · ISO 27001 A.8.2")]
    return []


def _tls(host: Host, p: Port, now: datetime | None) -> list[Finding]:
    out = []
    ciphers = p.scripts.get("ssl-enum-ciphers", "")
    for old in ("SSLv3", "TLSv1.0", "TLSv1.1"):
        if old in ciphers:
            out.append(_f(host, p.number, "medium", f"Eski protokol destekleniyor: {old}", "tls", "CIS 3.10 · ISO 27001 A.8.24"))
            break
    if re.search(r"least strength:\s*[DEF]", ciphers):
        out.append(_f(host, p.number, "medium", "Zayıf şifre paketleri etkin", "tls", "CIS 3.10 · ISO 27001 A.8.24"))
    cert = p.scripts.get("ssl-cert", "")
    m = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", cert)
    if m and now:
        left = (datetime.strptime(m.group(1), "%Y-%m-%d") - now).days
        if left < 0:
            out.append(_f(host, p.number, "high", f"TLS sertifikasının süresi {-left} gün önce doldu", "tls", "ISO 27001 A.8.24"))
        elif left <= 30:
            out.append(_f(host, p.number, "medium", f"TLS sertifikası {left} gün içinde bitiyor", "tls", "ISO 27001 A.8.24"))
    return out


def script_findings(host: Host, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now()
    out = _smb(host)
    for p in host.open_ports:
        out += _ftp(host, p)
        out += _tls(host, p, now)
        if "default" in p.scripts.get("http-default-accounts", "").lower():
            out.append(_f(host, p.number, "critical", "Varsayılan hesap bilgileri geçerli", "config", "CIS 5.2 · ISO 27001 A.8.5"))
    return out
