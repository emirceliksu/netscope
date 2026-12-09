from __future__ import annotations

from dataclasses import dataclass, field

from .model import Scan


@dataclass
class Change:
    new_hosts: list[str] = field(default_factory=list)
    gone_hosts: list[str] = field(default_factory=list)
    opened: list[tuple[str, int]] = field(default_factory=list)
    closed: list[tuple[str, int]] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.new_hosts or self.gone_hosts or self.opened or self.closed)


def compare(old: Scan, new: Scan) -> Change:
    a, b = old.by_ip(), new.by_ip()
    ch = Change()
    ch.new_hosts = sorted(set(b) - set(a))
    ch.gone_hosts = sorted(set(a) - set(b))
    for ip in sorted(set(a) & set(b)):
        before = {p.number for p in a[ip].open_ports}
        after = {p.number for p in b[ip].open_ports}
        ch.opened += [(ip, n) for n in sorted(after - before)]
        ch.closed += [(ip, n) for n in sorted(before - after)]
    return ch
