"""Tarama verisinden çok sayfalı, statik HTML rapor sitesi üretir."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from html import escape
from pathlib import Path

from . import attack, charts, classify, enrich
from .advice import for_message
from .charts import COLOR, LABEL, SEV
from .config import Config
from .diff import Change, compare
from .model import Scan
from .risk import Finding, ORDER, assess, grade, score
from .style import CSS

CATEGORY = {"exposure": "Maruziyet", "vulnerability": "Zafiyet", "config": "Yapılandırma", "tls": "TLS",
            "policy": "Politika", "traffic": "Trafik", "wifi": "Wi-Fi", "mail": "E-posta"}
GRADE_COLOR = {"A": "#3ecf8e", "B": "#8fd14f", "C": "#f2b13b", "D": "#f2733b", "F": "#ff4d6d"}


@dataclass
class Inputs:
    scan: Scan
    prev: Scan | None = None
    history: list = field(default_factory=list)
    traffic: object | None = None
    aps: list = field(default_factory=list)
    cfg: Config = field(default_factory=Config)
    policy: list[Finding] = field(default_factory=list)
    wifi_findings: list[Finding] = field(default_factory=list)
    extra: list[Finding] = field(default_factory=list)      # eklenti, TLS, e-posta denetimi bulguları
    kev: set[str] = field(default_factory=set)
    epss: dict[str, float] = field(default_factory=dict)
    sla: object | None = None                              # sla.Summary
    vantages: dict = field(default_factory=dict)           # ad -> Scan (segmentasyon testi)
    tls_results: list = field(default_factory=list)


def badge(sev: str) -> str:
    return f'<span class="sev" style="background:{COLOR[sev]}22;color:{COLOR[sev]}">{LABEL[sev]}</span>'


def slug(ip: str) -> str:
    return "host-" + re.sub(r"[^0-9a-zA-Z]+", "-", ip)


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def collect(inp: Inputs) -> list[Finding]:
    found = assess(inp.scan.hosts, inp.cfg.rules, inp.scan.when) + inp.policy + inp.wifi_findings + inp.extra
    if inp.traffic is not None:
        found += inp.traffic.findings
    if inp.kev or inp.epss:
        enrich.apply(found, inp.kev, inp.epss)
    found = [f for f in found if f"{f.ip}:{f.port}" not in inp.cfg.ignore]
    found.sort(key=lambda f: (ORDER[f.severity], -f.cvss, f.ip, f.port))
    return found


def page(title: str, active: str, body: str, inp: Inputs, nav: list[tuple[str, str, str]], root: str = "") -> str:
    links = "".join(f'<a href="{root}{href}" class="{"on" if key == active else ""}">{escape(label)}</a>' for key, href, label in nav)
    return (f'<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{escape(title)} · {escape(inp.cfg.org)}</title><link rel="stylesheet" href="{root}assets/style.css"></head><body>'
            f'<nav><div><b>◈ netscope</b>{links}</div></nav><main>{body}'
            f'<footer>{escape(inp.cfg.org)} · tarama: {escape(inp.scan.started or "-")} · netscope ile üretildi</footer></main></body></html>')


def sev_counts(found: list[Finding]) -> Counter:
    return Counter(f.severity for f in found)


def finding_table(found: list[Finding], inp: Inputs, root: str = "", advice: bool = True, host_col: bool = True) -> str:
    known = {h.ip for h in inp.scan.hosts}
    if not found:
        return '<p class="muted">Bulgu yok.</p>'
    rows = []
    for f in found:
        host = escape(f.ip)
        if f.ip in known:
            host = f'<a href="{root}hosts/{slug(f.ip)}.html">{escape(f.ip)}</a>'
        name = f' <span class="muted">{escape(f.hostname.split(".")[0])}</span>' if f.hostname else ""
        extra = f'<div class="adv">→ {escape(for_message(f.message))}</div>' if advice else ""
        tags = ""
        if f.kev:
            tags += ' <span class="pill kev" title="CISA Known Exploited Vulnerabilities listesinde">KEV</span>'
        if f.epss:
            tags += f' <span class="pill" title="30 günlük sömürülme olasılığı (EPSS)">EPSS %{f.epss * 100:.0f}</span>'
        ids = ", ".join(t[0] for t in attack.techniques(f))
        ref = f'<div class="ref">{escape(f.ref)}{" · ATT&amp;CK " + ids if ids else ""}</div>' if (f.ref or ids) else ""
        rows.append(f'<tr data-sev="{f.severity}"><td>{badge(f.severity)}</td><td><span class="pill">{CATEGORY.get(f.category, f.category)}</span></td>'
                    + (f"<td>{host}{name}</td>" if host_col else "")
                    + f'<td>{f.port or ""}</td><td>{escape(f.message)}{tags}{extra}{ref}</td></tr>')
    head = "<tr><th>Önem</th><th>Tür</th>" + ("<th>Cihaz</th>" if host_col else "") + "<th>Port</th><th>Bulgu</th></tr>"
    return f"<table>{head}{''.join(rows)}</table>"


def change_list(ch: Change | None) -> str:
    if ch is None:
        return ""
    if ch.empty:
        return '<p class="muted">Önceki taramaya göre değişiklik yok.</p>'
    li = [f'<li><b class="tag add">YENİ</b>{escape(i)} ağa katıldı</li>' for i in ch.new_hosts]
    li += [f'<li><b class="tag del">KAYIP</b>{escape(i)} artık görünmüyor</li>' for i in ch.gone_hosts]
    li += [f'<li><b class="tag warn">AÇILDI</b>{escape(i)}:{p}</li>' for i, p in ch.opened]
    li += [f'<li><b class="tag ok">KAPANDI</b>{escape(i)}:{p}</li>' for i, p in ch.closed]
    li += [f'<li><b class="tag warn">YENİ BULGU</b>{badge(f.severity)} {escape(f.ip)} — {escape(f.message)}</li>' for f in ch.new_findings[:12]]
    li += [f'<li><b class="tag add">ÇÖZÜLDÜ</b>{escape(f.ip)} — {escape(f.message)}</li>' for f in ch.resolved_findings[:12]]
    return f'<ul class="ch">{"".join(li)}</ul>'


def build_index(inp, found, change, nav):
    counts = sev_counts(found)
    pts = score([f for f in found if f.category not in ("traffic", "wifi", "policy")])   # geçmişle karşılaştırılabilir ağ puanı
    g = grade(pts)
    hosts, ports = inp.scan.hosts, sum(len(h.open_ports) for h in inp.scan.hosts)
    items = [(LABEL[s], counts[s], COLOR[s]) for s in SEV if counts[s]]
    prev_pts = inp.history[-2].risk if len(inp.history) >= 2 else None
    delta = f'<small>{"▲" if pts > prev_pts else "▼" if pts < prev_pts else "="} önceki: {prev_pts}</small>' if prev_pts is not None else ""
    top = [f for f in found if f.severity in ("critical", "high")][:6]
    todo = "".join(
        f'<tr><td>{badge(f.severity)}</td><td>{escape(f.ip)}</td><td>{escape(f.message)}<div class="adv">→ {escape(for_message(f.message))}</div></td></tr>' for f in top
    ) or '<tr><td class="muted">Kritik veya yüksek bulgu yok.</td></tr>'
    by_host = {}
    for f in found:
        by_host.setdefault(f.ip, Counter())[f.severity] += 1
    rows = sorted(((ip, c) for ip, c in by_host.items() if any(h.ip == ip for h in hosts)),
                  key=lambda t: (-t[1]["critical"], -t[1]["high"], -sum(t[1].values())))[:10]
    stacked = charts.stacked_hosts([(next((h.hostname.split(".")[0] for h in hosts if h.ip == ip), ip) or ip, f"hosts/{slug(ip)}.html", dict(c)) for ip, c in rows])
    verdict = {"A": "Genel görünüm iyi.", "B": "Büyük sorun yok, birkaç iyileştirme gerekiyor.", "C": "Dikkat gerektiren bulgular var.",
               "D": "Ciddi bulgular var; öncelikli aksiyon gerekir.", "F": "Acil müdahale gerektiren riskler var."}[g]
    trend = ""
    if len(inp.history) >= 2:
        labels = [r.started[5:10] for r in inp.history]
        trend = (f'<section><h2>Risk puanı trendi</h2>{charts.line_chart(labels, {"Risk": [r.risk for r in inp.history]}, {"Risk": "#4f8cff"}, 190)}</section>')
    body = f"""
<h1>{escape(inp.cfg.org)} · Ağ güvenlik özeti</h1><p class="sub">Tarama: {escape(inp.scan.started or '-')} · {len(hosts)} cihaz, {ports} açık port</p>
<section class="hero"><div class="grade" style="background:{GRADE_COLOR[g]}22;color:{GRADE_COLOR[g]};border:2px solid {GRADE_COLOR[g]}">{g}</div>
<div><h2 style="font-size:19px;margin-bottom:4px">{verdict}</h2><div class="muted">Ağ risk puanı {pts}/100 (düşük olan iyi). {counts['critical']} kritik, {counts['high']} yüksek, {counts['medium']} orta bulgu.</div></div></section>
<div class="cards">
<div class="card"><span>Cihaz</span><b>{len(hosts)}</b></div><div class="card"><span>Açık port</span><b>{ports}</b></div>
<div class="card"><span>Kritik</span><b style="color:{COLOR['critical']}">{counts['critical']}</b></div><div class="card"><span>Yüksek</span><b style="color:{COLOR['high']}">{counts['high']}</b></div>
<div class="card"><span>Risk puanı</span><b style="color:{GRADE_COLOR[g]}">{pts}</b>{delta}</div></div>
<div class="grid2"><section><h2>Bulgu dağılımı</h2><div class="row">{charts.donut(items, str(len(found)))}{charts.legend(items)}</div></section>
<section><h2>En riskli cihazlar</h2>{stacked}</section></div>
<section style="margin-top:16px"><h2>Önce bunları düzeltin</h2><table>{todo}</table><p style="margin:12px 0 0"><a href="findings.html">Tüm bulgular →</a></p></section>
{trend}
{'<section><h2>Önceki taramadan beri</h2>' + change_list(change) + '</section>' if change is not None else ''}"""
    return page("Özet", "index", body, inp, nav)


def build_network(inp, found, nav):
    hosts = inp.scan.hosts
    rows = "".join(
        f'<tr><td><span class="dot" style="background:{COLOR[charts.host_severity(h, found)]}"></span><a href="hosts/{slug(h.ip)}.html">{escape(h.ip)}</a></td>'
        f'<td>{escape(h.hostname.split(".")[0])}</td><td><span class="pill">{classify.classify(h)}</span></td><td>{escape(h.vendor)}</td><td>{escape(h.os)}</td><td>{"".join(f"<code>{p.number}</code>" for p in h.open_ports)}</td></tr>'
        for h in hosts)
    types = Counter(classify.classify(h) for h in hosts)
    palette = ["#4f8cff", "#3ecf8e", "#f2b13b", "#f2733b", "#b08cff", "#5aa9f6", "#ff4d6d", "#8b96a5"]
    titems = [(k, v, palette[i % 8]) for i, (k, v) in enumerate(types.most_common())]
    leg = charts.legend([(LABEL[s], 0, COLOR[s]) for s in ("ok", "low", "medium", "high", "critical")]).replace(" <b>0</b>", "")
    body = f"""<h1>Ağ haritası ve envanter</h1><p class="sub">Düğüm rengi en yüksek bulgu seviyesini gösterir. Düğüme tıklayarak cihaz sayfasına gidin.</p>
<section>{charts.netmap(inp.scan, found, lambda ip: f"hosts/{slug(ip)}.html")}{leg}</section>
<section><h2>Cihaz türleri</h2><div class="row">{charts.donut(titems, str(len(hosts)))}{charts.legend(titems)}</div></section>
<section><h2>Cihaz envanteri</h2><table><tr><th>IP</th><th>Ad</th><th>Tür</th><th>Üretici</th><th>İşletim sistemi</th><th>Açık portlar</th></tr>{rows}</table></section>"""
    return page("Ağ", "network", body, inp, nav)


def build_findings(inp, found, nav):
    counts = sev_counts(found)
    btns = '<button class="on" data-f="all">Tümü ' + str(len(found)) + "</button>" + "".join(
        f'<button data-f="{s}">{LABEL[s]} {counts[s]}</button>' for s in SEV if counts[s])
    js = ("<script>document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{document.querySelectorAll('.filters button').forEach(x=>x.classList.remove('on'));b.classList.add('on');"
          "document.querySelectorAll('tr[data-sev]').forEach(r=>r.style.display=(b.dataset.f==='all'||r.dataset.sev===b.dataset.f)?'':'none')})</script>")
    body = f'<h1>Bulgular</h1><p class="sub">Önem sırasına göre; her bulgunun altında önerilen düzeltme ve standart referansı var.</p><div class="filters">{btns}</div><section>{finding_table(found, inp)}</section>{js}'
    return page("Bulgular", "findings", body, inp, nav)


def build_host(inp, found, host, nav):
    mine = [f for f in found if f.ip == host.ip]
    ports = ""
    for p in host.open_ports:
        scripts = "".join(f"<details><summary>{escape(k)}</summary><pre>{escape(v.strip())}</pre></details>" for k, v in p.scripts.items())
        ports += f"<tr><td><code>{p.number}/{p.proto}</code></td><td>{escape(p.service)}</td><td>{escape(p.label if p.product or p.version else '')}</td><td>{scripts}</td></tr>"
    hs = "".join(f"<details><summary>{escape(k)}</summary><pre>{escape(v.strip())}</pre></details>" for k, v in host.host_scripts.items())
    sev = charts.host_severity(host, found)
    body = f"""<p><a href="../network.html">← Ağ</a></p><h1>{escape(host.hostname.split('.')[0] or host.ip)}</h1>
<p class="sub">{escape(host.ip)} · {escape(host.vendor or 'üretici bilinmiyor')} · {escape(host.mac)} · {escape(host.os or 'işletim sistemi bilinmiyor')} · {badge(sev) if sev != 'ok' else '<span class="sev" style="background:#3ecf8e22;color:#3ecf8e">Temiz</span>'}</p>
<section><h2>Bulgular ({len(mine)})</h2>{finding_table(mine, inp, '../', host_col=False)}</section>
<section><h2>Açık portlar</h2><table><tr><th>Port</th><th>Servis</th><th>Ürün / sürüm</th><th>Betik çıktıları</th></tr>{ports}</table>{('<h3>Cihaz betikleri</h3>' + hs) if hs else ''}</section>"""
    return page(host.ip, "network", body, inp, nav, "../")


def build_compliance(inp, found, nav):
    controls: dict[str, list[Finding]] = {}
    for f in found:
        for c in (f.ref or "").split(" · "):
            if c.strip():
                controls.setdefault(c.strip(), []).append(f)
    rows = ""
    for name, fs in sorted(controls.items(), key=lambda t: (min(ORDER[f.severity] for f in t[1]), -len(t[1]))):
        worst = min(fs, key=lambda f: ORDER[f.severity]).severity
        rows += f'<tr><td><b>{escape(name)}</b></td><td>{badge(worst)}</td><td>{len(fs)}</td><td class="adv">{escape(fs[0].message)}</td></tr>'
    cats = Counter(CATEGORY.get(f.category, f.category) for f in found)
    palette = ["#4f8cff", "#f2733b", "#f2b13b", "#3ecf8e", "#b08cff", "#ff4d6d", "#5aa9f6"]
    items = [(k, v, palette[i % 7]) for i, (k, v) in enumerate(cats.most_common())]
    body = f"""<h1>Standartlara göre bulgular</h1><p class="sub">Bulgular CIS Controls ve ISO/IEC 27001:2022 Annex A maddelerine eşlenir. Bu eşleme yol göstericidir, resmi bir uyumluluk değerlendirmesi değildir.</p>
<div class="grid2"><section><h2>Bulgu türleri</h2><div class="row">{charts.donut(items, str(len(found)))}{charts.legend(items)}</div></section>
<section><h2>Özet</h2><p>{len(controls)} farklı kontrol maddesiyle ilişkili {len(found)} bulgu var.</p><p class="muted">Kontrol maddelerini kapatmak için ilgili bulguların önerilen düzeltmelerini uygulayın ve taramayı tekrarlayın.</p></section></div>
<section style="margin-top:16px"><table><tr><th>Kontrol</th><th>En yüksek önem</th><th>Bulgu</th><th>Örnek</th></tr>{rows}</table></section>"""
    return page("Uyum", "compliance", body, inp, nav)


def build_traffic(inp, nav):
    t = inp.traffic
    top = t.talkers.most_common(1)
    cards = (f'<div class="cards"><div class="card"><span>Paket</span><b>{t.packets:,}</b></div><div class="card"><span>Veri</span><b>{human(t.bytes)}</b></div>'
             f'<div class="card"><span>Süre</span><b>{t.duration:.0f} sn</b></div><div class="card"><span>En çok gönderen</span><b style="font-size:20px">{escape(top[0][0] if top else "-")}</b></div></div>')
    palette = ["#4f8cff", "#3ecf8e", "#f2b13b", "#f2733b", "#b08cff", "#5aa9f6", "#ff4d6d", "#8b96a5"]
    items = [(k, v, palette[i % 8]) for i, (k, v) in enumerate(t.protocols.most_common(8))]
    series = sorted(t.timeline.items())
    body = f"""<h1>Ağ trafiği analizi</h1><p class="sub">Wireshark/tcpdump ile alınmış yakalamadan çıkarıldı.</p>{cards}
<div class="grid2"><section><h2>Protokol dağılımı (bayt)</h2><div class="row">{charts.donut(items, human(t.bytes))}{charts.legend([(n, round(v / 1024, 1), c) for n, v, c in items]).replace('<b>', '<b>').replace('</b>', ' KB</b>')}</div></section>
<section><h2>En çok veri gönderenler</h2>{charts.hbar(t.talkers.most_common(7), human)}</section></div>
<section style="margin-top:16px"><h2>Zaman içinde trafik</h2>{charts.area([(a, b) for a, b in series])}</section>
<div class="grid2"><section><h2>En çok konuşan çiftler</h2>{charts.hbar([(f"{a} ↔ {b}", v) for (a, b), v in t.conversations.most_common(6)], human)}</section>
<section><h2>DNS sorguları ve TLS</h2>{charts.hbar(t.dns_queries.most_common(5))}<h3>TLS sürümleri</h3>{charts.hbar(t.tls_versions.most_common())}<h3>SNI</h3>{charts.hbar(t.sni.most_common(5))}</section></div>
<section style="margin-top:16px"><h2>Trafik bulguları ({len(t.findings)})</h2>{finding_table(sorted(t.findings, key=lambda f: ORDER[f.severity]), inp)}</section>"""
    return page("Trafik", "traffic", body, inp, nav)


def build_wifi(inp, nav):
    rows = "".join(
        f'<tr><td>{escape(a.ssid or "(gizli)")}</td><td><code>{escape(a.bssid)}</code></td><td>{a.channel} <span class="muted">{a.band}</span></td>'
        f'<td><div class="track" style="width:90px"><div class="fill" style="width:{a.signal}%"></div></div></td>'
        f'<td>{badge({"open": "high", "wep": "critical", "wpa1": "medium"}.get(a.kind, "info")) if a.kind in ("open", "wep", "wpa1") else "<span class=pill>" + escape(a.security) + "</span>"}</td></tr>'
        for a in inp.aps)
    ch = Counter(a.channel for a in inp.aps)
    body = f"""<h1>Kablosuz ağ taraması</h1><p class="sub">{len(inp.aps)} erişim noktası görüldü.</p>
<div class="grid2"><section><h2>Erişim noktaları</h2><table><tr><th>SSID</th><th>BSSID</th><th>Kanal</th><th>Sinyal</th><th>Güvenlik</th></tr>{rows}</table></section>
<section><h2>Kanal kullanımı</h2>{charts.hbar([(f"Kanal {c}", n) for c, n in sorted(ch.items())])}</section></div>
<section style="margin-top:16px"><h2>Bulgular ({len(inp.wifi_findings)})</h2>{finding_table(inp.wifi_findings, inp)}</section>"""
    return page("Wi-Fi", "wifi", body, inp, nav)


def build_trends(inp, nav):
    h = inp.history
    labels = [r.started[5:10] for r in h]
    sev_series = {LABEL[s]: [getattr(r, s) for r in h] for s in ("critical", "high", "medium", "low")}
    colors = {LABEL[s]: COLOR[s] for s in ("critical", "high", "medium", "low")}
    rows = "".join(f"<tr><td>{escape(r.started)}</td><td>{r.hosts}</td><td>{r.open_ports}</td><td>{r.critical}</td><td>{r.high}</td><td>{r.medium}</td><td>{r.risk}</td><td><b>{r.grade}</b></td></tr>" for r in reversed(h))
    body = f"""<h1>Zaman içinde değişim</h1><p class="sub">{len(h)} tarama kaydı.</p>
<div class="grid2"><section><h2>Risk puanı</h2>{charts.line_chart(labels, {"Risk": [r.risk for r in h]}, {"Risk": "#4f8cff"}, 200, 380)}</section>
<section><h2>Cihaz sayısı</h2>{charts.line_chart(labels, {"Cihaz": [r.hosts for r in h]}, {"Cihaz": "#3ecf8e"}, 200, 380)}</section></div>
<section style="margin-top:16px"><h2>Önem seviyesine göre bulgular</h2>{charts.line_chart(labels, sev_series, colors, 230)}{charts.legend([(k, 0, c) for k, c in colors.items()]).replace(' <b>0</b>', '')}</section>
<section><h2>Tarama geçmişi</h2><table><tr><th>Tarih</th><th>Cihaz</th><th>Port</th><th>Kritik</th><th>Yüksek</th><th>Orta</th><th>Puan</th><th>Not</th></tr>{rows}</table></section>"""
    return page("Trend", "trends", body, inp, nav)


def build_mitre(inp, found, nav):
    m = attack.matrix(found)
    cols = ""
    for tac in attack.TACTICS:
        cells = "".join(
            f'<div class="tech"><b>{tid}</b> {escape(name)}<span class="pill">{n}</span></div>'
            for (tid, name), n in sorted(m.get(tac, {}).items(), key=lambda kv: -kv[1])
        ) or '<p class="muted">—</p>'
        cols += f'<div class="tcol"><h3>{tac}</h3>{cells}</div>'
    body = f"""<h1>MITRE ATT&amp;CK görünümü</h1><p class="sub">Bulgular, saldırganın kullanabileceği tekniklere eşlenir. Sayı, o tekniğe bağlanan bulgu adedidir. Eşleme yol göstericidir.</p>
<section><div class="matrix">{cols}</div></section>"""
    return page("ATT&CK", "mitre", body, inp, nav)


def build_sla(inp, found, nav):
    s = inp.sla
    sev_rows = ""
    for sev in ("critical", "high", "medium", "low"):
        mttr = s.mttr(sev)
        sev_rows += (f'<tr><td>{badge(sev)}</td><td>{s.targets[sev]} gün</td><td>{s.open_count(sev)}</td>'
                     f'<td>{sum(x.finding.severity == sev for x in s.resolved())}</td><td>{f"{mttr:.0f} gün" if mttr is not None else "—"}</td></tr>')
    br = "".join(f'<tr><td>{badge(x.finding.severity)}</td><td>{escape(x.finding.ip)}</td><td>{escape(x.finding.message)}</td>'
                 f'<td>{x.age(s.now)} gün</td><td>{s.targets[x.finding.severity]} gün</td></tr>' for x in s.breaches()) \
        or '<tr><td colspan="5" class="muted">SLA ihlali yok.</td></tr>'
    body = f"""<h1>Düzeltme süreleri (SLA)</h1><p class="sub">Her bulgunun ilk görüldüğü taramadan bugüne yaşı. MTTR: bulguların ortalama kapanma süresi.</p>
<div class="cards"><div class="card"><span>Açık bulgu</span><b>{len(s.open())}</b></div><div class="card"><span>Kapanan</span><b style="color:#3ecf8e">{len(s.resolved())}</b></div>
<div class="card"><span>SLA ihlali</span><b style="color:{COLOR['critical'] if s.breaches() else '#3ecf8e'}">{len(s.breaches())}</b></div></div>
<section><h2>Önem seviyesine göre</h2><table><tr><th>Önem</th><th>Hedef süre</th><th>Açık</th><th>Kapanan</th><th>Ort. kapanma</th></tr>{sev_rows}</table></section>
<section><h2>SLA'yı aşan açık bulgular</h2><table><tr><th>Önem</th><th>Cihaz</th><th>Bulgu</th><th>Yaş</th><th>Hedef</th></tr>{br}</table></section>"""
    return page("SLA", "sla", body, inp, nav)


def build_segments(inp, found, nav):
    from .segmentation import reachability
    m = reachability(inp.vantages)
    head = "".join(f"<th>{escape(sn)}</th>" for sn in m.subnets)
    rows = ""
    for v in m.vantages:
        cells = "".join(
            f'<td style="text-align:center">{"<span class=pill>—</span>" if not m.cells[(v, sn)] else f"<b>{m.cells[(v, sn)]}</b> port"}</td>' for sn in m.subnets)
        rows += f"<tr><td><b>{escape(v)}</b> VLAN'ından</td>{cells}</tr>"
    seg = [f for f in found if "segmentasyon" in f.message.lower() or "bölgesinde" in f.message]
    body = f"""<h1>Ağ bölümleme (segmentasyon)</h1><p class="sub">Farklı VLAN'lardan alınan taramalarda hangi alt ağların erişilebilir olduğu ve ihlaller.</p>
<section><h2>Erişilebilirlik matrisi</h2><table><tr><th>Başlangıç</th>{head}</tr>{rows}</table></section>
<section><h2>İhlaller ({len(seg)})</h2>{finding_table(seg, inp)}</section>"""
    return page("Segmentasyon", "segments", body, inp, nav)


def build_tls(inp, found, nav):
    rows = "".join(
        f'<tr><td>{escape(r.ip)}:{r.port}</td><td>{escape(r.version or "—")}</td><td>{escape(r.subject or "—")}</td><td>{escape(r.issuer or "—")}</td>'
        f'<td>{"—" if r.days_left is None else str(r.days_left) + " gün"}</td><td>{escape(r.error or "geçerli")}</td></tr>' for r in inp.tls_results)
    tls = [f for f in found if f.category == "tls"]
    body = f"""<h1>TLS sertifikaları</h1><p class="sub">Canlı bağlantıyla doğrulanan sertifika ve protokol bilgisi.</p>
<section><h2>Uç noktalar</h2><table><tr><th>Adres</th><th>Protokol</th><th>Konu</th><th>Veren</th><th>Kalan</th><th>Durum</th></tr>{rows}</table></section>
<section><h2>Bulgular</h2>{finding_table(tls, inp)}</section>"""
    return page("TLS", "tls", body, inp, nav)


def build(out_dir: str, inp: Inputs) -> list[str]:
    out = Path(out_dir)
    (out / "assets").mkdir(parents=True, exist_ok=True)
    (out / "hosts").mkdir(exist_ok=True)
    found = collect(inp)
    change = compare(inp.prev, inp.scan, assess(inp.prev.hosts, inp.cfg.rules, inp.prev.when), [f for f in found if f.category not in ("traffic", "wifi", "policy")]) if inp.prev else None

    nav = [("index", "index.html", "Özet"), ("network", "network.html", "Ağ"), ("findings", "findings.html", "Bulgular"), ("compliance", "compliance.html", "Uyum")]
    if inp.traffic is not None:
        nav.append(("traffic", "traffic.html", "Trafik"))
    if inp.aps:
        nav.append(("wifi", "wifi.html", "Wi-Fi"))
    if inp.tls_results:
        nav.append(("tls", "tls.html", "TLS"))
    if inp.vantages:
        nav.append(("segments", "segments.html", "Segmentasyon"))
    nav.append(("mitre", "mitre.html", "ATT&CK"))
    if inp.sla is not None and inp.sla.lives:
        nav.append(("sla", "sla.html", "SLA"))
    if len(inp.history) >= 2:
        nav.append(("trends", "trends.html", "Trend"))

    files = {"assets/style.css": CSS, "index.html": build_index(inp, found, change, nav), "network.html": build_network(inp, found, nav),
             "findings.html": build_findings(inp, found, nav), "compliance.html": build_compliance(inp, found, nav)}
    if inp.traffic is not None:
        files["traffic.html"] = build_traffic(inp, nav)
    if inp.aps:
        files["wifi.html"] = build_wifi(inp, nav)
    files["mitre.html"] = build_mitre(inp, found, nav)
    if inp.tls_results:
        files["tls.html"] = build_tls(inp, found, nav)
    if inp.vantages:
        files["segments.html"] = build_segments(inp, found, nav)
    if inp.sla is not None and inp.sla.lives:
        files["sla.html"] = build_sla(inp, found, nav)
    if len(inp.history) >= 2:
        files["trends.html"] = build_trends(inp, nav)
    for h in inp.scan.hosts:
        files[f"hosts/{slug(h.ip)}.html"] = build_host(inp, found, h, nav)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8")
    return sorted(files)
