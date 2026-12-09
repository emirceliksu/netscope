"""Raporlarda kullanılan bağımlılıksız SVG/HTML grafikler."""
from __future__ import annotations

import math
from collections import defaultdict
from html import escape

from .model import Host, Scan
from .risk import Finding

SEV = ["critical", "high", "medium", "low", "info"]
COLOR = {"critical": "#ff4d6d", "high": "#f2733b", "medium": "#f2b13b", "low": "#5aa9f6", "info": "#8b96a5", "ok": "#3ecf8e"}
LABEL = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük", "info": "Bilgi", "ok": "Temiz"}


def host_severity(host: Host, findings: list[Finding]) -> str:
    sev = {f.severity for f in findings if f.ip == host.ip}
    return next((s for s in SEV[:4] if s in sev), "ok")


def line_chart(labels: list[str], series: dict[str, list[float]], colors: dict[str, str], height: int = 220) -> str:
    w, h, pl, pr, pt, pb = 760, height, 40, 16, 14, 28
    top = max([1] + [v for vals in series.values() for v in vals])
    top = math.ceil(top / 10) * 10 if top > 10 else top
    n = max(len(labels) - 1, 1)
    x = lambda i: pl + (w - pl - pr) * i / n  # noqa: E731
    y = lambda v: pt + (h - pt - pb) * (1 - v / top)  # noqa: E731
    o = [f'<svg viewBox="0 0 {w} {h}" class="chart" role="img">']
    for k in range(5):
        v = top * k / 4
        o.append(f'<line x1="{pl}" x2="{w - pr}" y1="{y(v):.1f}" y2="{y(v):.1f}" class="grid"/><text x="{pl - 8}" y="{y(v) + 4:.1f}" class="ax" text-anchor="end">{v:g}</text>')
    for i, lab in enumerate(labels):
        o.append(f'<text x="{x(i):.1f}" y="{h - 8}" class="ax" text-anchor="middle">{escape(lab)}</text>')
    for name, vals in series.items():
        pts = " ".join(f"{x(i):.1f},{y(v):.1f}" for i, v in enumerate(vals))
        c = colors[name]
        o.append(f'<polyline points="{pts}" fill="none" stroke="{c}" stroke-width="2.5" stroke-linejoin="round"/>')
        for i, v in enumerate(vals):
            o.append(f'<circle cx="{x(i):.1f}" cy="{y(v):.1f}" r="4" fill="{c}"><title>{escape(name)}: {v:g} ({escape(labels[i])})</title></circle>')
    o.append("</svg>")
    return "".join(o)


def donut(items: list[tuple[str, float, str]], center: str = "") -> str:
    total = sum(v for _, v, _ in items) or 1
    r, c = 52, 2 * math.pi * 52
    o = ['<svg viewBox="0 0 150 150" class="donut"><g transform="rotate(-90 75 75)">']
    off = 0.0
    for name, v, color in items:
        ln = c * v / total
        o.append(f'<circle cx="75" cy="75" r="{r}" fill="none" stroke="{color}" stroke-width="18" stroke-dasharray="{ln:.2f} {c - ln:.2f}" stroke-dashoffset="{-off:.2f}"><title>{escape(name)}: {v:g}</title></circle>')
        off += ln
    o.append(f'</g><text x="75" y="81" text-anchor="middle" class="donut-t">{escape(center)}</text></svg>')
    return "".join(o)


def legend(items: list[tuple[str, float, str]]) -> str:
    return '<div class="legend">' + "".join(f'<span><i style="background:{c}"></i>{escape(n)} <b>{v:g}</b></span>' for n, v, c in items) + "</div>"


def hbar(items: list[tuple[str, float]], fmt=lambda v: f"{v:g}") -> str:
    if not items:
        return '<p class="muted">Veri yok.</p>'
    top = max(v for _, v in items) or 1
    return "".join(
        f'<div class="bar"><span class="bn">{escape(str(n))}</span><div class="track"><div class="fill" style="width:{100 * v / top:.0f}%"></div></div><span class="bc">{escape(fmt(v))}</span></div>'
        for n, v in items
    )


def stacked_hosts(rows: list[tuple[str, str, dict[str, int]]]) -> str:
    """rows: (etiket, bağlantı, {önem: adet})"""
    top = max([sum(c.values()) for _, _, c in rows] + [1])
    o = []
    for name, href, counts in rows:
        segs = "".join(
            f'<span style="width:{100 * counts.get(s, 0) / top:.1f}%;background:{COLOR[s]}" title="{LABEL[s]}: {counts.get(s, 0)}"></span>'
            for s in SEV if counts.get(s)
        )
        o.append(f'<div class="stk"><a href="{escape(href)}">{escape(name)}</a><div class="stkbar">{segs}</div><b>{sum(counts.values()) if (counts := dict(counts)) else 0}</b></div>')
    return "".join(o)


def area(series: list[tuple[float, float]], height: int = 120) -> str:
    """(zaman, değer) noktalarından alan grafiği."""
    if len(series) < 2:
        return '<p class="muted">Yeterli veri yok.</p>'
    w, pad = 760, 6
    t0, t1 = series[0][0], series[-1][0]
    top = max(v for _, v in series) or 1
    pts = [(pad + (w - 2 * pad) * (t - t0) / ((t1 - t0) or 1), height - pad - (height - 2 * pad) * v / top) for t, v in series]
    line = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
    return (f'<svg viewBox="0 0 {w} {height}" class="chart"><polygon points="{pad},{height - pad} {line} {w - pad},{height - pad}" fill="#4f8cff33"/>'
            f'<polyline points="{line}" fill="none" stroke="#4f8cff" stroke-width="2"/></svg>')


def netmap(scan: Scan, findings: list[Finding], link=lambda ip: "") -> str:
    groups: dict[str, list[Host]] = defaultdict(list)
    for h in scan.hosts:
        groups[h.subnet].append(h)
    w, h_ = 940, 520
    cx, cy = w / 2, h_ / 2
    edges, nodes = [], []
    n = len(groups)
    for gi, (subnet, hosts) in enumerate(sorted(groups.items())):
        ang = -math.pi / 2 + 2 * math.pi * gi / max(n, 1)
        gx, gy = cx + 170 * math.cos(ang), cy + 135 * math.sin(ang)
        edges.append(f'<line x1="{cx}" y1="{cy}" x2="{gx:.1f}" y2="{gy:.1f}" class="edge"/>')
        nodes.append(f'<circle cx="{gx:.1f}" cy="{gy:.1f}" r="18" class="subnet"/><text x="{gx:.1f}" y="{gy + 4:.1f}" class="subnet-t">.{subnet.split(".")[2]}</text>')
        for hi, host in enumerate(hosts):
            a = ang + (hi - (len(hosts) - 1) / 2) * (0.62 if len(hosts) > 1 else 0)
            r = 95 + (hi % 2) * 34
            hx = min(max(gx + r * math.cos(a), 50), w - 50)
            hy = min(max(gy + r * math.sin(a), 22), h_ - 28)
            color = COLOR[host_severity(host, findings)]
            nfind = sum(f.ip == host.ip for f in findings)
            edges.append(f'<line x1="{gx:.1f}" y1="{gy:.1f}" x2="{hx:.1f}" y2="{hy:.1f}" class="edge thin"/>')
            circle = (f'<circle cx="{hx:.1f}" cy="{hy:.1f}" r="10" fill="{color}" class="node"/>'
                      f'<text x="{hx:.1f}" y="{hy + 24:.1f}" class="label">{escape(host.hostname.split(".")[0] or host.ip)}</text>')
            title = f'<title>{escape(host.ip)} · {escape(host.vendor)} · {len(host.open_ports)} port · {nfind} bulgu</title>'
            href = link(host.ip)
            nodes.append(f'<a href="{href}">{title}{circle}</a>' if href else f"<g>{title}{circle}</g>")
    core = f'<circle cx="{cx}" cy="{cy}" r="28" class="core"/><text x="{cx}" y="{cy + 4}" class="core-t">ağ</text>'
    return f'<svg viewBox="0 0 {w} {h_}" class="map" role="img" aria-label="Ağ haritası">{"".join(edges)}{core}{"".join(nodes)}</svg>'
