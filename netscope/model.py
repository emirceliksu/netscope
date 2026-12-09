from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Port:
    number: int
    proto: str = "tcp"
    state: str = "open"
    service: str = ""
    product: str = ""
    version: str = ""
    scripts: dict[str, str] = field(default_factory=dict)

    @property
    def label(self) -> str:
        parts = [self.product, self.version]
        text = " ".join(p for p in parts if p)
        return text or self.service or "?"


@dataclass
class Host:
    ip: str
    hostname: str = ""
    mac: str = ""
    vendor: str = ""
    os: str = ""
    ports: list[Port] = field(default_factory=list)
    host_scripts: dict[str, str] = field(default_factory=dict)

    @property
    def open_ports(self) -> list[Port]:
        return [p for p in self.ports if p.state == "open"]

    @property
    def subnet(self) -> str:
        return ".".join(self.ip.split(".")[:3]) + ".0/24"


@dataclass
class Scan:
    started: str = ""
    when: datetime | None = None
    command: str = ""
    hosts: list[Host] = field(default_factory=list)

    def by_ip(self) -> dict[str, Host]:
        return {h.ip: h for h in self.hosts}
