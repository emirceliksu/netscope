from __future__ import annotations

import ipaddress
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .parser import parse_file
from .model import Scan


def _check_target(target: str) -> None:
    try:
        ipaddress.ip_network(target, strict=False)
    except ValueError:
        sys.exit(f"Geçersiz hedef: {target} (örnek: 192.168.1.0/24)")


def run_nmap(target: str, save_to: str | None = None, fast: bool = False) -> Scan:
    """Hedefi nmap ile tarar ve sonucu Scan olarak döner."""
    _check_target(target)
    if shutil.which("nmap") is None:
        sys.exit("nmap bulunamadı. Önce kurun (ör. pacman -S nmap).")

    out = Path(save_to) if save_to else Path(tempfile.mkdtemp()) / "scan.xml"
    out.parent.mkdir(parents=True, exist_ok=True)
    args = ["nmap", "-sV", "-T4", "-oX", str(out), target]
    if fast:
        args.insert(1, "-F")
    print(f"$ {' '.join(args)}", file=sys.stderr)
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
    return parse_file(str(out))
