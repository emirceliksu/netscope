"""Çevredeki kablosuz ağların güvenlik taraması (nmcli çıktısı üzerinden)."""
from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass

from .risk import Finding

NMCLI = ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "yes"]


@dataclass
class AP:
    ssid: str
    bssid: str
    channel: int
    freq: str
    signal: int
    security: str

    @property
    def band(self) -> str:
        return "5 GHz" if self.channel > 14 else "2.4 GHz"

    @property
    def kind(self) -> str:
        s = self.security.upper()
        if not s or s == "--":
            return "open"
        if "WEP" in s:
            return "wep"
        if "WPA3" in s or "SAE" in s:
            return "wpa3"
        if "WPA2" in s and "WPA1" not in s:
            return "wpa2"
        return "wpa1"


def _split(line: str) -> list[str]:
    # nmcli -t, ':' karakterlerini '\:' ile kaçırır (BSSID içinde)
    return [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line)]


def parse(text: str) -> list[AP]:
    out = []
    for line in text.splitlines():
        parts = _split(line.strip())
        if len(parts) < 6 or not parts[2].isdigit():
            continue
        out.append(AP(parts[0], parts[1].upper(), int(parts[2]), parts[3], int(parts[4] or 0), parts[5]))
    return sorted(out, key=lambda a: -a.signal)


def survey() -> list[AP]:
    if shutil.which("nmcli") is None:
        raise RuntimeError("nmcli bulunamadı; Wi-Fi taraması için NetworkManager gerekir.")
    return parse(subprocess.run(NMCLI, capture_output=True, text=True, check=True).stdout)


def assess(aps: list[AP], corporate: list[str] | None = None) -> list[Finding]:
    """corporate: kurumun bilinen SSID listesi; bu adı taşıyıp farklı güvenlik/yayıncı kullananlar sahte AP adayıdır."""
    out: list[Finding] = []
    ref = "CIS 12.6 · ISO 27001 A.8.20"
    secure_by_ssid: dict[str, set[str]] = {}
    for a in aps:
        secure_by_ssid.setdefault(a.ssid, set()).add(a.kind)

    for a in aps:
        name = a.ssid or "(gizli ağ)"
        if a.kind == "wep":
            out.append(Finding(a.bssid, name, a.channel, "critical", f"WEP şifreleme dakikalar içinde kırılabilir: {name}", "wifi", ref=ref))
        elif a.kind == "open" and (corporate is None or a.ssid in (corporate or [])):
            out.append(Finding(a.bssid, name, a.channel, "high", f"Şifresiz (açık) ağ: {name}", "wifi", ref=ref))
        elif a.kind == "wpa1":
            out.append(Finding(a.bssid, name, a.channel, "medium", f"WPA/TKIP desteği zayıf: {name}", "wifi", ref=ref))
        if a.ssid in (corporate or []) and a.kind == "open" and len(secure_by_ssid[a.ssid]) > 1:
            out.append(Finding(a.bssid, name, a.channel, "critical", f"Kurumsal SSID'yi şifresiz yayınlayan AP (evil twin şüphesi): {name}", "wifi", ref=ref))
        if a.band == "2.4 GHz" and a.channel not in (1, 6, 11):
            out.append(Finding(a.bssid, name, a.channel, "info", f"2.4 GHz kanal {a.channel} komşu kanallarla çakışır (1/6/11 önerilir)", "wifi"))
    return out
