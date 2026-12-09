from __future__ import annotations

import ipaddress
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .model import Scan
from .parser import parse_file

VULN_SCRIPTS = "vulners,ssl-cert,ssl-enum-ciphers,smb-security-mode,smb-vuln-ms17-010,ftp-anon"

# profil -> (açıklama, nmap argümanları, root gerekir mi)
PROFILES: dict[str, tuple[str, list[str], bool]] = {
    "quick": ("Sık kullanılan 100 port, servis sürümü", ["-F", "-sV", "-T4"], False),
    "standard": ("Servis sürümü ve işletim sistemi tahmini", ["-sV", "-O", "-T4"], True),
    "vuln": ("Standart + zafiyet ve yapılandırma betikleri", ["-sV", "-T4", "--script", VULN_SCRIPTS], False),
    "defaults": ("Web arayüzlerinde varsayılan hesap denetimi (nmap http-default-accounts)", ["-sV", "-T4", "--script", "http-default-accounts"], False),
    "full": ("Tüm 65535 TCP portu", ["-p-", "-sV", "-T4"], False),
    "stealth": ("SYN taraması, yavaş ve düşük gürültülü", ["-sS", "-T2", "--max-retries", "1"], True),
    "udp": ("En sık 50 UDP port", ["-sU", "--top-ports", "50", "-T4"], True),
}


def check_target(target: str, allow_public: bool = False) -> None:
    try:
        nets = [ipaddress.ip_network(t, strict=False) for t in target.split(",")]
    except ValueError:
        sys.exit(f"Geçersiz hedef: {target} (örnek: 192.168.1.0/24)")
    if not allow_public and any(not (n.is_private or n.is_loopback) for n in nets):
        sys.exit("Hedef özel ağ dışında. Yalnızca sahibi olduğunuz/izinli olduğunuz bir ağsa --allow-public ile onaylayın.")


def build_command(target: str, profile: str, out: Path, ports: str | None = None, exclude: str | None = None) -> list[str]:
    if profile not in PROFILES:
        sys.exit(f"Bilinmeyen profil: {profile}. Seçenekler: {', '.join(PROFILES)}")
    args = ["nmap", *PROFILES[profile][1], "-oX", str(out)]
    if ports:
        args += ["-p", ports]
    if exclude:
        args += ["--exclude", exclude]
    return args + target.split(",")


def run_nmap(target: str, save_to: str | None = None, profile: str = "quick", ports: str | None = None,
             exclude: str | None = None, allow_public: bool = False) -> Scan:
    """Hedefi nmap ile tarar ve sonucu Scan olarak döner."""
    check_target(target, allow_public)
    if shutil.which("nmap") is None:
        sys.exit("nmap bulunamadı. Önce kurun (ör. pacman -S nmap).")
    if PROFILES[profile][2] and hasattr(os, "geteuid") and os.geteuid() != 0:
        sys.exit(f"'{profile}' profili root yetkisi ister (sudo ile çalıştırın).")

    out = Path(save_to) if save_to else Path(tempfile.mkdtemp()) / "scan.xml"
    out.parent.mkdir(parents=True, exist_ok=True)
    cmd = build_command(target, profile, out, ports, exclude)
    print(f"$ {' '.join(cmd)}", file=sys.stderr)
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    return parse_file(str(out))
