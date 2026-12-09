from __future__ import annotations

from dataclasses import dataclass, field

from .model import Scan
from .risk import Finding


@dataclass
class Change:
    new_hosts: list[str] = field(default_factory=list)
    gone_hosts: list[str] = field(default_factory=list)
    opened: list[tuple[str, int]] = field(default_factory=list)
    closed: list[tuple[str, int]] = field(default_factory=list)
    new_findings: list[Finding] = field(default_factory=list)
    resolved_findings: list[Finding] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        return not (self.new_hosts or self.gone_hosts or self.opened or self.closed or self.new_findings or self.resolved_findings)


def compare(old: Scan, new: Scan, old_findings: list[Finding] | None = None,
            new_findings: list[Finding] | None = None) -> Change:
    a, b = old.by_ip(), new.by_ip()
    ch = Change()
    ch.new_hosts = sorted(set(b) - set(a))
    ch.gone_hosts = sorted(set(a) - set(b))
    for ip in sorted(set(a) & set(b)):
        before = {p.number for p in a[ip].open_ports}
        after = {p.number for p in b[ip].open_ports}
        ch.opened += [(ip, n) for n in sorted(after - before)]
        ch.closed += [(ip, n) for n in sorted(before - after)]
    if old_findings is not None and new_findings is not None:
        before = {f.key for f in old_findings}
        after = {f.key for f in new_findings}
        ch.new_findings = [f for f in new_findings if f.key not in before]
        ch.resolved_findings = [f for f in old_findings if f.key not in after]
    return ch
