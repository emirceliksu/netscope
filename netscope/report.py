from __future__ import annotations

import math
from collections import Counter, defaultdict
from html import escape

from .diff import Change
from .model import Host, Scan
from .risk import Finding, assess, score

SEV_COLOR = {"high": "#f5586b", "medium": "#f2a93b", "low": "#5aa9f6", "ok": "#3ecf8e"}


def _host_severity(host: Host, findings: list[Finding]) -> str:
    sev = [f.severity for f in findings if f.ip == host.ip]
    for level in ("high", "medium", "low"):
        if level in sev:
            return level
    return "ok"


def _network_map(scan: Scan, findings: list[Finding]) -> str:
    groups: dict[str, list[Host]] = defaultdict(list)
    for h in scan.hosts:
        groups[h.subnet].append(h)

    width, height = 920, 460
    cx, cy = width / 2, height / 2
    parts = [f'<svg viewBox="0 0 {width} {height}" class="map" role="img" aria-label="Ağ haritası">']
    parts.append(f'<circle cx="{cx}" cy="{cy}" r="26" class="core"/>'
                 f'<text x="{cx}" y="{cy + 4}" class="core-t">ağ</text>')

    n = len(groups)
    for gi, (subnet, hosts) in enumerate(sorted(groups.items())):
        ang = -math.pi / 2 + 2 * math.pi * gi / max(n, 1)
        gx, gy = cx + 150 * math.cos(ang), cy + 120 * math.sin(ang)
        parts.append(f'<line x1="{cx}" y1="{cy}" x2="{gx:.1f}" y2="{gy:.1f}" class="edge"/>')
        parts.append(f'<circle cx="{gx:.1f}" cy="{gy:.1f}" r="16" class="subnet"/>')
        parts.append(f'<text x="{gx:.1f}" y="{gy + 4:.1f}" class="subnet-t">{escape(subnet.split("/")[0].rsplit(".", 1)[0].rsplit(".", 1)[1])}</text>')
        for hi, h in enumerate(hosts):
            spread = math.pi * 0.85
            a = ang + (hi - (len(hosts) - 1) / 2) * (spread / max(len(hosts), 1)) * 0.9
            r = 105 + (hi % 2) * 22
            hx, hy = gx + r * math.cos(a), gy + r * math.sin(a)
            hx = min(max(hx, 40), width - 40)
            hy = min(max(hy, 24), height - 24)
            color = SEV_COLOR[_host_severity(h, findings)]
            parts.append(f'<line x1="{gx:.1f}" y1="{gy:.1f}" x2="{hx:.1f}" y2="{hy:.1f}" class="edge thin"/>')
            parts.append(f'<g><title>{escape(h.ip)} · {escape(h.hostname)} · {len(h.open_ports)} açık port</title>'
                         f'<circle cx="{hx:.1f}" cy="{hy:.1f}" r="9" fill="{color}" class="node"/>'
                         f'<text x="{hx:.1f}" y="{hy + 22:.1f}" class="label">{escape(h.hostname.split(".")[0] or h.ip)}</text></g>')
    parts.append("</svg>")
    return "".join(parts)


def _port_bars(scan: Scan) -> str:
    counts = Counter(p.number for h in scan.hosts for p in h.open_ports)
    top = counts.most_common(8)
    if not top:
        return "<p class='muted'>Açık port yok.</p>"
    biggest = top[0][1]
    rows = []
    for port, c in top:
        w = int(100 * c / biggest)
        rows.append(f"<div class='bar'><span class='bn'>{port}</span>"
                    f"<div class='track'><div class='fill' style='width:{w}%'></div></div>"
                    f"<span class='bc'>{c}</span></div>")
    return "".join(rows)


def _changes(ch: Change | None) -> str:
    if ch is None:
        return ""
    if ch.empty:
        return "<section><h2>Değişiklikler</h2><p class='muted'>Önceki taramayla fark yok.</p></section>"
    items = []
    items += [f"<li><b class='tag add'>YENİ</b> {escape(ip)} ağa katıldı</li>" for ip in ch.new_hosts]
    items += [f"<li><b class='tag del'>KAYIP</b> {escape(ip)} artık görünmüyor</li>" for ip in ch.gone_hosts]
    items += [f"<li><b class='tag warn'>AÇILDI</b> {escape(ip)}:{p}</li>" for ip, p in ch.opened]
    items += [f"<li><b class='tag ok'>KAPANDI</b> {escape(ip)}:{p}</li>" for ip, p in ch.closed]
    return f"<section><h2>Önceki taramadan beri</h2><ul class='changes'>{''.join(items)}</ul></section>"


def _host_rows(scan: Scan, findings: list[Finding]) -> str:
    rows = []
    for h in scan.hosts:
        color = SEV_COLOR[_host_severity(h, findings)]
        ports = " ".join(f"<code>{p.number}</code>" for p in h.open_ports)
        rows.append(
            f"<tr><td><span class='dot' style='background:{color}'></span>{escape(h.ip)}</td>"
            f"<td>{escape(h.hostname.split('.')[0])}</td><td>{escape(h.vendor)}</td>"
            f"<td>{escape(h.os)}</td><td>{ports}</td></tr>"
        )
    return "".join(rows)


def _finding_rows(findings: list[Finding]) -> str:
    if not findings:
        return "<tr><td colspan='4' class='muted'>Riskli port bulunmadı.</td></tr>"
    return "".join(
        f"<tr><td><span class='sev {f.severity}'>{f.severity}</span></td>"
        f"<td>{escape(f.ip)}</td><td>{f.port}</td><td>{escape(f.message)}</td></tr>"
        for f in findings
    )


def render(scan: Scan, change: Change | None = None, title: str = "Ağ Raporu") -> str:
    findings = assess(scan.hosts)
    total_open = sum(len(h.open_ports) for h in scan.hosts)
    risk = score(findings)
    risk_color = SEV_COLOR["high"] if risk >= 40 else SEV_COLOR["medium"] if risk >= 15 else SEV_COLOR["ok"]
    return TEMPLATE.format(
        title=escape(title),
        started=escape(scan.started or "-"),
        hosts=len(scan.hosts),
        open_ports=total_open,
        risk=risk,
        risk_color=risk_color,
        n_high=sum(f.severity == "high" for f in findings),
        netmap=_network_map(scan, findings),
        bars=_port_bars(scan),
        changes=_changes(change),
        host_rows=_host_rows(scan, findings),
        finding_rows=_finding_rows(findings),
    )


TEMPLATE = """<!doctype html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#0e1116;--card:#161b22;--line:#252c36;--text:#e6edf3;--mut:#8b96a5;--acc:#4f8cff}}
*{{box-sizing:border-box}}
body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 Inter,system-ui,sans-serif}}
main{{max-width:1040px;margin:0 auto;padding:36px 20px 60px}}
header h1{{margin:0;font-size:26px;letter-spacing:-.02em}}
header p{{margin:4px 0 0;color:var(--mut)}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}}
.card{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}}
.card b{{display:block;font-size:30px;letter-spacing:-.03em}}
.card span{{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}}
section{{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin-bottom:16px}}
h2{{margin:0 0 14px;font-size:15px}}
.map{{width:100%;height:auto}}
.core{{fill:var(--acc)}} .core-t{{fill:#fff;font-size:11px;text-anchor:middle}}
.subnet{{fill:#222b38;stroke:var(--acc);stroke-width:1.5}} .subnet-t{{fill:var(--text);font-size:11px;text-anchor:middle}}
.edge{{stroke:#34404f;stroke-width:1.4}} .edge.thin{{stroke-width:1}}
.node{{stroke:#0e1116;stroke-width:2}} .label{{fill:var(--mut);font-size:10px;text-anchor:middle}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
.bar{{display:flex;align-items:center;gap:10px;margin:7px 0}}
.bn{{width:44px;color:var(--mut);font-variant-numeric:tabular-nums}} .bc{{width:20px;text-align:right}}
.track{{flex:1;height:8px;background:#222b38;border-radius:4px;overflow:hidden}}
.fill{{height:100%;background:linear-gradient(90deg,#4f8cff,#7aa7ff);border-radius:4px}}
table{{width:100%;border-collapse:collapse}}
th{{text-align:left;color:var(--mut);font-weight:500;font-size:12px;padding:8px;border-bottom:1px solid var(--line)}}
td{{padding:8px;border-bottom:1px solid var(--line)}}
tr:last-child td{{border-bottom:0}}
code{{background:#222b38;padding:1px 6px;border-radius:5px;font-size:12px;margin-right:3px}}
.dot{{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:8px}}
.sev{{padding:2px 8px;border-radius:99px;font-size:11px;font-weight:600}}
.sev.high{{background:#f5586b22;color:#f5586b}} .sev.medium{{background:#f2a93b22;color:#f2a93b}} .sev.low{{background:#5aa9f622;color:#5aa9f6}}
.changes{{list-style:none;margin:0;padding:0}} .changes li{{padding:6px 0}}
.tag{{font-size:11px;padding:2px 7px;border-radius:5px;margin-right:8px}}
.tag.add{{background:#3ecf8e22;color:#3ecf8e}} .tag.del{{background:#f5586b22;color:#f5586b}}
.tag.warn{{background:#f2a93b22;color:#f2a93b}} .tag.ok{{background:#5aa9f622;color:#5aa9f6}}
.muted{{color:var(--mut)}}
.legend{{display:flex;gap:16px;color:var(--mut);font-size:12px;margin-top:6px}}
.legend i{{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px}}
@media(max-width:720px){{.cards{{grid-template-columns:1fr 1fr}}.grid{{grid-template-columns:1fr}}}}
</style></head><body><main>
<header><h1>{title}</h1><p>Tarama zamanı: {started}</p></header>
<div class="cards">
 <div class="card"><b>{hosts}</b><span>Aktif cihaz</span></div>
 <div class="card"><b>{open_ports}</b><span>Açık port</span></div>
 <div class="card"><b style="color:#f5586b">{n_high}</b><span>Yüksek risk</span></div>
 <div class="card"><b style="color:{risk_color}">{risk}</b><span>Risk puanı / 100</span></div>
</div>
<section><h2>Ağ haritası</h2>{netmap}
<div class="legend"><span><i style="background:#3ecf8e"></i>temiz</span><span><i style="background:#5aa9f6"></i>düşük</span><span><i style="background:#f2a93b"></i>orta</span><span><i style="background:#f5586b"></i>yüksek</span></div></section>
{changes}
<div class="grid">
<section><h2>En çok açık olan portlar</h2>{bars}</section>
<section><h2>Bulgular</h2><table><tr><th>Önem</th><th>Cihaz</th><th>Port</th><th>Açıklama</th></tr>{finding_rows}</table></section>
</div>
<section><h2>Cihaz envanteri</h2><table><tr><th>IP</th><th>Ad</th><th>Üretici</th><th>İşletim sistemi</th><th>Açık portlar</th></tr>{host_rows}</table></section>
</main></body></html>
"""
