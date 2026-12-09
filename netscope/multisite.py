"""Birden fazla lokasyonu (şube/tesis) tek bir yönetici panosunda toplar."""
from __future__ import annotations

import re
import tomllib
import unicodedata
from dataclasses import dataclass
from html import escape
from pathlib import Path

from . import charts
from .charts import COLOR, LABEL
from .config import load as load_config
from .risk import ORDER, grade, score
from .site import GRADE_COLOR, badge
from .style import CSS
from .workflow import ReportOptions, build_report


@dataclass
class SiteSummary:
    name: str
    slug: str
    hosts: int
    grade: str
    risk: int
    counts: dict[str, int]
    scanned: str
    top: list


def _slug(name: str) -> str:
    ascii_name = unicodedata.normalize("NFKD", name.replace("ı", "i").replace("İ", "I")).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", "-", ascii_name.lower()).strip("-") or "site"


def build(config_path: str, out_dir: str) -> list[SiteSummary]:
    data = tomllib.loads(Path(config_path).read_text(encoding="utf-8"))
    org = data.get("org", {}).get("name", "Kurum")
    base = Path(config_path).parent
    out = Path(out_dir)
    (out / "assets").mkdir(parents=True, exist_ok=True)
    (out / "assets/style.css").write_text(CSS, encoding="utf-8")

    sums: list[SiteSummary] = []
    for s in data.get("site", []):
        slug = _slug(s["name"])
        cfg = load_config(str(base / s["config"])) if s.get("config") else load_config(None)
        cfg.org = f"{org} · {s['name']}"
        opts = ReportOptions(out=str(out / slug), db=str(base / s["db"]), cfg=cfg, pcap=s.get("pcap") and str(base / s["pcap"]))
        res = build_report(opts)
        net = [f for f in res.found if f.category not in ("traffic", "wifi", "policy")]
        pts = score(net)
        counts = {sev: sum(f.severity == sev for f in res.found) for sev in ("critical", "high", "medium", "low")}
        sums.append(SiteSummary(s["name"], slug, len(res.inputs.scan.hosts), grade(pts), pts, counts, res.inputs.scan.started, res.found[:4]))

    cards = "".join(
        f'<a class="card site" href="{x.slug}/index.html" style="display:block;text-decoration:none;color:inherit"><div class="row" style="justify-content:space-between">'
        f'<div><span>{escape(x.name)}</span><b>{x.hosts} cihaz</b></div>'
        f'<div class="grade" style="width:64px;height:64px;font-size:34px;border-radius:14px;background:{GRADE_COLOR[x.grade]}22;color:{GRADE_COLOR[x.grade]};border:2px solid {GRADE_COLOR[x.grade]}">{x.grade}</div></div>'
        f'<small>Risk {x.risk}/100 · {x.counts["critical"]} kritik · {x.counts["high"]} yüksek · tarama {escape(x.scanned)}</small></a>' for x in sums)
    bars = charts.hbar([(x.name, x.risk) for x in sorted(sums, key=lambda y: -y.risk)])
    worst = sorted(((x.name, f) for x in sums for f in x.top if f.severity in ("critical", "high")), key=lambda t: ORDER[t[1].severity])[:10]
    rows = "".join(f'<tr><td>{badge(f.severity)}</td><td>{escape(name)}<div class="ref">{escape(f.ip)}</div></td><td>{escape(f.message)}</td></tr>' for name, f in worst) or '<tr><td class="muted">Kritik bulgu yok.</td></tr>'
    total = {k: sum(x.counts[k] for x in sums) for k in ("critical", "high", "medium", "low")}
    kp = "".join(f'<div class="card"><span>{LABEL[k]}</span><b style="color:{COLOR[k]}">{v}</b></div>' for k, v in total.items())
    body = (f'<h1>{escape(org)} · Lokasyon özeti</h1><p class="sub">{len(sums)} lokasyon. Ayrıntı için karta tıklayın.</p>'
            f'<div class="cards">{kp}</div><div class="cards" style="grid-template-columns:repeat(auto-fit,minmax(300px,1fr))">{cards}</div>'
            f'<div class="grid2"><section><h2>Lokasyona göre risk puanı</h2>{bars}</section><section><h2>Öne çıkan bulgular</h2><table>{rows}</table></section></div>')
    html = (f'<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{escape(org)}</title>'
            f'<link rel="stylesheet" href="assets/style.css"></head><body><nav><div><b>◈ netscope</b><a class="on" href="index.html">Tüm lokasyonlar</a></div></nav>'
            f'<main>{body}<footer>{escape(org)} · netscope ile üretildi</footer></main></body></html>')
    (out / "index.html").write_text(html, encoding="utf-8")
    return sums
