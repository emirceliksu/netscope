"""Bulguların ömrü: ilk görülme, kapanma süresi (MTTR) ve SLA ihlalleri."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from statistics import mean

from .risk import ORDER, Finding, assess

DEFAULT_TARGETS = {"critical": 7, "high": 30, "medium": 90, "low": 180}


@dataclass
class Life:
    finding: Finding
    first: datetime
    last: datetime
    closed: datetime | None = None      # ilk kez görülmediği tarama

    def age(self, now: datetime) -> int:
        return ((self.closed or now) - self.first).days


@dataclass
class Summary:
    lives: list[Life]
    now: datetime
    targets: dict[str, int]

    def open(self) -> list[Life]:
        return [x for x in self.lives if x.closed is None]

    def resolved(self) -> list[Life]:
        return [x for x in self.lives if x.closed is not None]

    def breaches(self) -> list[Life]:
        return sorted((x for x in self.open() if x.age(self.now) > self.targets.get(x.finding.severity, 10 ** 6)),
                      key=lambda x: (ORDER[x.finding.severity], -x.age(self.now)))

    def mttr(self, severity: str) -> float | None:
        ages = [x.age(self.now) for x in self.resolved() if x.finding.severity == severity]
        return mean(ages) if ages else None

    def open_count(self, severity: str) -> int:
        return sum(x.finding.severity == severity for x in self.open())


def track(scans, rules: dict | None = None, targets: dict[str, int] | None = None) -> Summary:
    """scans: zaman sırasıyla (Scan, ...) ya da (Row, Scan) çiftleri."""
    lives: list[Life] = []
    active: dict[tuple, Life] = {}
    now = None
    for item in scans:
        scan = item[1] if isinstance(item, tuple) else item
        if scan.when is None:
            continue
        now = scan.when
        current = {f.key: f for f in assess(scan.hosts, rules, scan.when)}
        for key, f in current.items():
            if key in active:
                active[key].last, active[key].finding = scan.when, f
            else:   # yeni bulgu ya da kapandıktan sonra yeniden ortaya çıkan bulgu
                active[key] = Life(f, scan.when, scan.when)
                lives.append(active[key])
        for key in [k for k in active if k not in current]:
            active.pop(key).closed = scan.when
    return Summary(lives, now or datetime.now(), {**DEFAULT_TARGETS, **(targets or {})})
