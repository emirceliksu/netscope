"""Bulguları MITRE ATT&CK tekniklerine eşler (yol gösterici)."""
from __future__ import annotations

import re
from collections import defaultdict

from .risk import Finding

# (regex, teknik kimliği, teknik adı, taktik)
MAP: list[tuple[str, str, str, str]] = [
    (r"Port taraması", "T1046", "Network Service Discovery", "Discovery"),
    (r"ARP sahteciliği|MAC adresi değişti", "T1557.002", "ARP Cache Poisoning", "Credential Access"),
    (r"Basic kimlik|açık metin parola|FTP oturumu", "T1040", "Network Sniffing", "Credential Access"),
    (r"Telnet", "T1021", "Remote Services", "Lateral Movement"),
    (r"VNC|RDP", "T1021.001", "Remote Desktop Protocol / VNC", "Lateral Movement"),
    (r"SMB imzalama", "T1557.001", "LLMNR/NBT-NS Poisoning and SMB Relay", "Credential Access"),
    (r"MS17-010", "T1210", "Exploitation of Remote Services", "Lateral Movement"),
    (r"CVE-", "T1190", "Exploit Public-Facing Application", "Initial Access"),
    (r"tünelleme", "T1071.004", "Application Layer Protocol: DNS", "Command and Control"),
    (r"Anonim FTP|Varsayılan hesap", "T1078", "Valid Accounts", "Initial Access"),
    (r"WEP|evil twin|Şifresiz \(açık\)|TKIP", "T1465", "Rogue Wi-Fi Access Points", "Credential Access"),
    (r"rogue|envanterde olmayan", "T1200", "Hardware Additions", "Initial Access"),
    (r"Eski (TLS|protokol)|SSL 3|TLS 1\.[01]|Zayıf şifre|sertifika", "T1557", "Adversary-in-the-Middle", "Credential Access"),
    (r"rsync|SPF|DMARC", "T1048", "Exfiltration Over Alternative Protocol", "Exfiltration"),
]

TACTICS = ["Initial Access", "Discovery", "Credential Access", "Lateral Movement", "Command and Control", "Exfiltration"]


def techniques(f: Finding) -> list[tuple[str, str, str]]:
    return [(tid, name, tac) for pat, tid, name, tac in MAP if re.search(pat, f.message, re.I)]


def matrix(findings: list[Finding]) -> dict[str, dict[tuple[str, str], int]]:
    """taktik -> {(kimlik, ad): bulgu sayısı}"""
    out: dict[str, dict[tuple[str, str], int]] = defaultdict(lambda: defaultdict(int))
    for f in findings:
        for tid, name, tac in techniques(f):
            out[tac][(tid, name)] += 1
    return out
