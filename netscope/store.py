from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from .model import Scan
from .parser import parse_string
from .risk import assess, grade, score

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  started TEXT NOT NULL UNIQUE,
  hosts INTEGER, open_ports INTEGER,
  critical INTEGER, high INTEGER, medium INTEGER, low INTEGER,
  risk INTEGER, grade TEXT,
  raw TEXT NOT NULL
);
"""


@dataclass
class Row:
    id: int
    started: str
    hosts: int
    open_ports: int
    critical: int
    high: int
    medium: int
    low: int
    risk: int
    grade: str


class Store:
    def __init__(self, path: str = "scans/netscope.db"):
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def add(self, xml_text: str, rules: dict | None = None) -> tuple[int, bool]:
        """Taramayı geçmişe ekler. (id, yeni_mi) döner; aynı zamanlı tarama tekrar eklenmez."""
        scan = parse_string(xml_text)
        found = assess(scan.hosts, rules, scan.when)
        count = lambda sev: sum(f.severity == sev for f in found)  # noqa: E731
        pts = score(found)
        cur = self.db.execute(
            "INSERT OR IGNORE INTO scans(started,hosts,open_ports,critical,high,medium,low,risk,grade,raw) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (scan.started, len(scan.hosts), sum(len(h.open_ports) for h in scan.hosts),
             count("critical"), count("high"), count("medium"), count("low"), pts, grade(pts), xml_text),
        )
        self.db.commit()
        if cur.rowcount:
            return cur.lastrowid, True
        row = self.db.execute("SELECT id FROM scans WHERE started=?", (scan.started,)).fetchone()
        return row[0], False

    def add_file(self, path: str, rules: dict | None = None) -> tuple[int, bool]:
        return self.add(Path(path).read_text(encoding="utf-8"), rules)

    def history(self) -> list[Row]:
        cols = "id,started,hosts,open_ports,critical,high,medium,low,risk,grade"
        return [Row(*r) for r in self.db.execute(f"SELECT {cols} FROM scans ORDER BY started")]

    def load(self, scan_id: int) -> Scan:
        row = self.db.execute("SELECT raw FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError(scan_id)
        return parse_string(row[0])

    def iter_scans(self):
        """Zaman sırasıyla (Row, Scan) çiftleri."""
        for r in self.history():
            yield r, self.load(r.id)

    def latest_two(self) -> tuple[Scan | None, Scan | None]:
        ids = [r[0] for r in self.db.execute("SELECT id FROM scans ORDER BY started DESC LIMIT 2")]
        if not ids:
            return None, None
        new = self.load(ids[0])
        return (self.load(ids[1]) if len(ids) > 1 else None), new
