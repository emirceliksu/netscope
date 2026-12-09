"""Kullanıcının kendi kontrollerini ekleyebileceği basit eklenti sistemi.

Bir eklenti, yapılandırmada gösterilen klasörde duran `.py` dosyasıdır ve şunu tanımlar:

    def check(host) -> list[Finding]

Dikkat: eklentiler tam yetkiyle çalışır; yalnızca kendi yazdığınız/incelediğiniz dosyaları kullanın.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

from .model import Host
from .risk import Finding


def load(directory: str) -> list[ModuleType]:
    mods = []
    for path in sorted(Path(directory).glob("*.py")):
        if path.name.startswith("_"):
            continue
        spec = importlib.util.spec_from_file_location(f"netscope_plugin_{path.stem}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        if callable(getattr(mod, "check", None)):
            mods.append(mod)
    return mods


def run(hosts: list[Host], mods: list[ModuleType]) -> list[Finding]:
    out: list[Finding] = []
    for mod in mods:
        for h in hosts:
            try:
                out += list(mod.check(h))
            except Exception as exc:  # bir eklentinin hatası raporu bozmasın
                out.append(Finding(h.ip, h.hostname, 0, "info", f"Eklenti hatası ({mod.__name__}): {exc}", "config"))
    return out
