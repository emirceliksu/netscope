from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from .risk import RULES

DEFAULT_NAMES = ("netscope.toml", ".netscope.toml")


@dataclass
class Config:
    org: str = "Kurum"
    rules: dict = field(default_factory=lambda: dict(RULES))
    ignore: set[str] = field(default_factory=set)       # "ip:port" biçiminde bilinçli kabul edilen bulgular
    baseline: str = ""
    allowed_subnets: list[str] = field(default_factory=list)
    raw: dict = field(default_factory=dict)             # ham TOML; modüller kendi bölümünü okur

    def section(self, name: str) -> dict:
        return self.raw.get(name, {})


def load(path: str | None = None) -> Config:
    cfg = Config()
    file = Path(path) if path else next((Path(n) for n in DEFAULT_NAMES if Path(n).exists()), None)
    if file is None:
        return cfg
    data = tomllib.loads(file.read_text(encoding="utf-8"))

    cfg.raw = data
    cfg.org = data.get("org", {}).get("name", cfg.org)
    cfg.baseline = data.get("policy", {}).get("baseline", "")
    cfg.allowed_subnets = data.get("policy", {}).get("allowed_subnets", [])
    cfg.ignore = set(data.get("ignore", {}).get("findings", []))
    for port, r in data.get("rules", {}).items():
        cfg.rules[int(port)] = (r.get("severity", "medium"), r.get("message", f"Port {port} açık"), r.get("ref", ""))
    return cfg
