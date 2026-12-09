"""Canlı TLS denetimi: sertifika geçerliliği, güvenilirlik, protokol sürümü (yalnızca bağlanır, saldırı yapmaz)."""
from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime

from .model import Scan
from .risk import Finding

TLS_PORTS = {443, 8443, 465, 636, 993, 995}
REF = "CIS 3.10 · ISO 27001 A.8.24"


@dataclass
class Result:
    ip: str
    port: int
    version: str = ""
    cipher: str = ""
    error: str = ""          # 'expired' | 'self-signed' | 'untrusted' | 'hostname' | 'unreachable' | 'verify:<mesaj>'
    days_left: int | None = None
    subject: str = ""
    issuer: str = ""


def _name(rdns) -> str:
    return ", ".join(v for rdn in rdns for k, v in rdn if k in ("commonName", "organizationName"))


def check(ip: str, port: int, hostname: str = "", timeout: float = 5.0) -> Result:
    r = Result(ip, port)
    server_name = hostname or None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, port), timeout=timeout) as raw, ctx.wrap_socket(raw, server_hostname=server_name or ip) as s:
            r.version, r.cipher = s.version() or "", (s.cipher() or ("",))[0]
            cert = s.getpeercert()
            end = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
            r.days_left = (end - datetime.now(UTC)).days
            r.subject, r.issuer = _name(cert.get("subject", ())), _name(cert.get("issuer", ()))
        return r
    except ssl.SSLCertVerificationError as exc:
        code = exc.verify_code
        r.error = {10: "expired", 18: "self-signed", 19: "self-signed", 20: "untrusted", 21: "untrusted", 62: "hostname"}.get(code, f"verify:{exc.verify_message}")
    except (OSError, ssl.SSLError):
        r.error = "unreachable"
        return r
    try:   # doğrulamasız ikinci bağlantı: yalnızca sürüm/şifre bilgisi için
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((ip, port), timeout=timeout) as raw, ctx.wrap_socket(raw) as s:
            r.version, r.cipher = s.version() or "", (s.cipher() or ("",))[0]
    except (OSError, ssl.SSLError):
        pass
    return r


def targets(scan: Scan) -> list[tuple[str, int, str]]:
    return [(h.ip, p.number, h.hostname) for h in scan.hosts for p in h.open_ports
            if p.number in TLS_PORTS or p.service in ("https", "ssl", "imaps", "pop3s", "ldaps")]


def findings(results: list[Result], hostnames: dict[str, str] | None = None) -> list[Finding]:
    out: list[Finding] = []

    def add_for(r: Result, sev: str, msg: str) -> None:
        out.append(Finding(r.ip, (hostnames or {}).get(r.ip, ""), r.port, sev, msg, "tls", ref=REF))

    for r in results:
        def add(sev: str, msg: str, r: Result = r) -> None:
            add_for(r, sev, msg)

        if r.error == "expired" or (r.days_left is not None and r.days_left < 0):
            add("high", "TLS sertifikasının süresi dolmuş")
        elif r.error == "self-signed":
            add("medium", "Kendinden imzalı TLS sertifikası")
        elif r.error == "untrusted":
            add("low", "Sertifika güvenilir bir CA'dan değil (iç CA olabilir)")
        elif r.error == "hostname":
            add("medium", "Sertifika ad uyuşmazlığı (hostname mismatch)")
        elif r.days_left is not None and r.days_left <= 30:
            add("medium", f"TLS sertifikası {r.days_left} gün içinde bitiyor")
        if r.version in ("TLSv1", "TLSv1.1", "SSLv3"):
            add("medium", f"Eski protokol müzakere edildi: {r.version}")
    return out
