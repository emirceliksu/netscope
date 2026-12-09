from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__, exporters, policy, segmentation, sla, wifi
from .config import load as load_config
from .diff import compare
from .parser import parse_file
from .risk import ORDER, assess, grade, score
from .scanner import PROFILES, run_nmap
from .store import Store
from .workflow import ReportOptions, build_report


def _kv(items: list[str]) -> dict[str, str]:
    out = {}
    for it in items:
        name, sep, path = it.partition("=")
        if not sep:
            sys.exit(f"'ad=dosya' biçiminde olmalı: {it}")
        out[name] = path
    return out


def _add_report_args(p: argparse.ArgumentParser) -> None:
    """`site` ve `serve` komutlarının paylaştığı rapor seçenekleri."""
    p.add_argument("--pcap", help="trafik analizi için .pcap/.pcapng")
    p.add_argument("--wifi", help="nmcli çıktısı dosyası, ya da 'live'")
    p.add_argument("--corporate-ssid", action="append", default=[], help="kurumsal SSID (tekrarlanabilir)")
    p.add_argument("--baseline", help="onaylı envanter JSON'u")
    p.add_argument("--enrich", action="store_true", help="CISA KEV ve EPSS verisini internetten al")
    p.add_argument("--kev-file", help="çevrimdışı KEV JSON'u")
    p.add_argument("--epss-file", help="çevrimdışı EPSS JSON'u")
    p.add_argument("--plugins", help="eklenti klasörü")
    p.add_argument("--mail-domain", action="append", default=[], help="SPF/DKIM/DMARC denetlenecek alan adı (DNS sorgusu yapar)")
    p.add_argument("--tls", action="store_true", help="keşfedilen TLS uçlarına canlı bağlanıp sertifikayı denetle")
    p.add_argument("--vantage", action="append", default=[], metavar="AD=XML", help="farklı VLAN'dan alınmış tarama (segmentasyon testi)")


def _options(args, cfg, out: str, db: str | None, xml: str | None = None, against: str | None = None) -> ReportOptions:
    enrich_mode = "online" if args.enrich else ("file" if (args.kev_file or args.epss_file) else "off")
    return ReportOptions(out=out, xml=xml, against=against, db=db, pcap=args.pcap, wifi=args.wifi, corporate_ssids=args.corporate_ssid,
                         baseline=args.baseline, enrich=enrich_mode, kev_file=args.kev_file, epss_file=args.epss_file, plugins_dir=args.plugins,
                         mail_domains=args.mail_domain, tls=args.tls, vantages=_kv(args.vantage), cfg=cfg)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="netscope", description="Ağ keşfi, zafiyet takibi, trafik ve Wi-Fi analizi; görsel rapor sitesi üretir.")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("-c", "--config", help="netscope.toml yolu")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="nmap ile tara, XML kaydet ve geçmişe ekle")
    sc.add_argument("target", help="örn. 192.168.1.0/24 (virgülle birden fazla)")
    sc.add_argument("-p", "--profile", default="quick", choices=list(PROFILES))
    sc.add_argument("-o", "--out", default="scans/latest.xml")
    sc.add_argument("--ports")
    sc.add_argument("--exclude")
    sc.add_argument("--allow-public", action="store_true", help="özel ağ dışı hedefe izin ver (yetkiniz olmalı)")
    sc.add_argument("--db", default="scans/netscope.db")

    sub.add_parser("profiles", help="tarama profillerini listele")

    im = sub.add_parser("import", help="mevcut nmap XML dosyalarını geçmişe ekle")
    im.add_argument("files", nargs="+")
    im.add_argument("--db", default="scans/netscope.db")

    hi = sub.add_parser("history", help="tarama geçmişini yazdır")
    hi.add_argument("--db", default="scans/netscope.db")

    st = sub.add_parser("site", help="HTML rapor sitesi üret")
    st.add_argument("xml", nargs="?", help="tarama XML'i (verilmezse --db içindeki son tarama)")
    st.add_argument("--against", help="karşılaştırılacak önceki tarama XML'i")
    st.add_argument("--db", help="geçmiş veritabanı (trend ve SLA sayfaları için)")
    _add_report_args(st)
    st.add_argument("--notify", action="store_true", help="yapılandırılmış kanallara bildirim gönder")
    st.add_argument("--pdf", help="ek olarak PDF üret")
    st.add_argument("-o", "--out", default="report")
    st.add_argument("--fail-on", choices=["critical", "high", "medium"], help="bu seviyede bulgu varsa çıkış kodu 2")

    ss = sub.add_parser("sites", help="birden fazla lokasyonu tek panoda topla")
    ss.add_argument("config", help="sites.toml")
    ss.add_argument("-o", "--out", default="report-sites")

    sv = sub.add_parser("serve", help="canlı paneli başlat (tarama başlatma + rapor)")
    sv.add_argument("--db", default="scans/netscope.db")
    sv.add_argument("-o", "--out", default="report")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8765)
    sv.add_argument("--target", default="", help="arayüzde varsayılan hedef")
    sv.add_argument("--allow-remote", action="store_true", help="127.0.0.1 dışına bağlanmaya izin ver (önerilmez)")
    _add_report_args(sv)

    pf = sub.add_parser("pdf", help="üretilmiş rapor klasöründen PDF oluştur")
    pf.add_argument("site_dir")
    pf.add_argument("-o", "--out", default="rapor.pdf")

    df = sub.add_parser("diff", help="iki tarama arasındaki farkı yazdır")
    df.add_argument("old")
    df.add_argument("new")

    ex = sub.add_parser("export", help="envanter ve bulguları dışa aktar")
    ex.add_argument("xml")
    ex.add_argument("-f", "--format", choices=["json", "csv", "sarif", "cef"], default="json")
    ex.add_argument("-o", "--out", help="dosyaya yaz (varsayılan: stdout)")
    ex.add_argument("--syslog", metavar="HOST:PORT", help="CEF satırlarını syslog'a gönder")
    ex.add_argument("--syslog-proto", choices=["udp", "tcp"], default="udp")
    ex.add_argument("--kev-file")
    ex.add_argument("--epss-file")

    bl = sub.add_parser("baseline", help="onaylı envanter oluştur ya da denetle")
    bl.add_argument("action", choices=["create", "check"])
    bl.add_argument("xml")
    bl.add_argument("-f", "--file", default="scans/baseline.json")

    sg = sub.add_parser("segments", help="VLAN'lar arası erişilebilirliği denetle")
    sg.add_argument("--vantage", action="append", required=True, metavar="AD=XML")

    sl = sub.add_parser("sla", help="bulgu ömrü ve SLA özeti")
    sl.add_argument("--db", default="scans/netscope.db")

    ml = sub.add_parser("mail", help="alan adı için SPF/DKIM/DMARC denetimi (DNS sorgusu yapar)")
    ml.add_argument("domain", nargs="+")

    tl = sub.add_parser("tls", help="taramada bulunan TLS uçlarını canlı denetle")
    tl.add_argument("xml")

    tr = sub.add_parser("traffic", help="pcap dosyasını özetle")
    tr.add_argument("pcap")

    wf = sub.add_parser("wifi", help="çevredeki Wi-Fi ağlarını tara ya da dosyadan oku")
    wf.add_argument("--file")
    wf.add_argument("--corporate-ssid", action="append", default=[])
    return ap


def _enriched(found, args, cfg_rules=None):
    from . import enrich
    if getattr(args, "kev_file", None) or getattr(args, "epss_file", None):
        kev = enrich.load_kev(args.kev_file) if args.kev_file else set()
        epss = enrich.load_epss([], args.epss_file) if args.epss_file else {}
        enrich.apply(found, kev, epss)
    return found


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    cfg = load_config(args.config)

    if args.cmd == "scan":
        scan = run_nmap(args.target, args.out, args.profile, args.ports, args.exclude, args.allow_public)
        _, new = Store(args.db).add_file(args.out, cfg.rules)
        found = assess(scan.hosts, cfg.rules, scan.when)
        print(f"{len(scan.hosts)} cihaz, {len(found)} bulgu, not {grade(score(found))} → {args.out}" + ("" if new else " (geçmişte zaten vardı)"))

    elif args.cmd == "profiles":
        for name, (desc, flags, root) in PROFILES.items():
            print(f"{name:9} {desc}{'  [root]' if root else ''}\n          nmap {' '.join(flags)}")

    elif args.cmd == "import":
        store = Store(args.db)
        for f in args.files:
            sid, new = store.add_file(f, cfg.rules)
            print(f"{'eklendi' if new else 'zaten var'}  #{sid}  {f}")

    elif args.cmd == "history":
        print(f"{'Tarih':22}{'Cihaz':>6}{'Port':>6}{'Krit':>6}{'Yük':>5}{'Orta':>6}{'Puan':>6}  Not")
        for r in Store(args.db).history():
            print(f"{r.started:22}{r.hosts:>6}{r.open_ports:>6}{r.critical:>6}{r.high:>5}{r.medium:>6}{r.risk:>6}  {r.grade}")

    elif args.cmd == "site":
        opts = _options(args, cfg, args.out, args.db, args.xml, args.against)
        res = build_report(opts)
        print(f"{len(res.files)} dosya yazıldı → {args.out}/index.html  ({len(res.found)} bulgu, not {grade(score(res.found))})")
        if args.pdf:
            from .pdf import render
            print(f"PDF → {render(args.out, args.pdf)}")
        if args.notify:
            from .notify import notify
            sent = notify(cfg, res.found, res.change, f"file://{Path(args.out).resolve()}/index.html")
            print(f"Bildirim: {', '.join(sent) if sent else 'gönderilecek önemli olay yok'}")
        if args.fail_on and any(ORDER[f.severity] <= ORDER[args.fail_on] for f in res.found):
            return 2

    elif args.cmd == "sites":
        from .multisite import build
        sums = build(args.config, args.out)
        for s in sums:
            print(f"{s.name:20} not {s.grade}  risk {s.risk:>3}  {s.hosts} cihaz")
        print(f"→ {args.out}/index.html")

    elif args.cmd == "serve":
        from .serve import make_server
        if args.host not in ("127.0.0.1", "localhost", "::1") and not args.allow_remote:
            sys.exit("Panel tarama başlatabildiği için varsayılan olarak yalnızca localhost'a bağlanır. Bilerek açmak için --allow-remote verin.")
        srv, ctx = make_server(_options(args, cfg, args.out, args.db), args.host, args.port, args.target)
        print(f"Canlı panel: http://{args.host}:{srv.server_address[1]}/live.html   (Ctrl+C ile durdur)")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nDurduruldu.")

    elif args.cmd == "pdf":
        from .pdf import render
        print(render(args.site_dir, args.out))

    elif args.cmd == "diff":
        a, b = parse_file(args.old), parse_file(args.new)
        ch = compare(a, b, assess(a.hosts, cfg.rules, a.when), assess(b.hosts, cfg.rules, b.when))
        if ch.empty:
            print("Fark yok.")
        for ip in ch.new_hosts:
            print(f"+ yeni cihaz    {ip}")
        for ip in ch.gone_hosts:
            print(f"- kayıp cihaz   {ip}")
        for ip, p in ch.opened:
            print(f"+ port açıldı   {ip}:{p}")
        for ip, p in ch.closed:
            print(f"- port kapandı  {ip}:{p}")
        for f in ch.new_findings:
            print(f"+ yeni bulgu    [{f.severity}] {f.ip} {f.message}")
        for f in ch.resolved_findings:
            print(f"- çözülen bulgu [{f.severity}] {f.ip} {f.message}")

    elif args.cmd == "export":
        scan = parse_file(args.xml)
        found = _enriched(assess(scan.hosts, cfg.rules, scan.when), args)
        if args.format == "csv":
            text = exporters.to_csv(found)
        elif args.format == "sarif":
            text = exporters.to_sarif(found)
        elif args.format == "cef":
            text = "\n".join(exporters.to_cef(found)) + "\n"
        else:
            text = json.dumps({"started": scan.started, "hosts": [asdict(h) for h in scan.hosts], "findings": [asdict(f) for f in found]},
                              indent=2, ensure_ascii=False) + "\n"
        if args.out:
            Path(args.out).write_text(text, encoding="utf-8")
            print(f"{len(found)} bulgu → {args.out}")
        else:
            sys.stdout.write(text)
        if args.syslog:
            n = exporters.send_syslog(exporters.to_cef(found), args.syslog, args.syslog_proto)
            print(f"{n} olay syslog'a gönderildi ({args.syslog})", file=sys.stderr)

    elif args.cmd == "baseline":
        scan = parse_file(args.xml)
        if args.action == "create":
            print(f"{policy.create_baseline(scan, args.file)} cihaz onaylı envantere yazıldı → {args.file}")
        else:
            found = policy.check(scan, args.file, cfg.allowed_subnets)
            for f in found:
                print(f"[{f.severity}] {f.ip} {f.message}")
            print("Sapma yok." if not found else f"{len(found)} sapma.")
            return 2 if found else 0

    elif args.cmd == "segments":
        v = {n: parse_file(p) for n, p in _kv(args.vantage).items()}
        m = segmentation.reachability(v)
        print(f"{'':14}" + "".join(f"{s:>18}" for s in m.subnets))
        for name in m.vantages:
            print(f"{name:14}" + "".join(f"{m.cells[(name, s)]:>12} port  " for s in m.subnets))
        found = segmentation.deny_findings(v, cfg.raw.get("segmentation", {}).get("deny", []))
        for f in found:
            print(f"[{f.severity}] {f.ip}:{f.port} {f.message}")
        return 2 if found else 0

    elif args.cmd == "sla":
        s = sla.track(Store(args.db).iter_scans(), cfg.rules, cfg.section("sla"))
        print(f"Açık {len(s.open())}, kapanan {len(s.resolved())}, SLA ihlali {len(s.breaches())}")
        for sev in ("critical", "high", "medium", "low"):
            m = s.mttr(sev)
            print(f"  {sev:9} hedef {s.targets[sev]:>3} gün · açık {s.open_count(sev):>2} · ort. kapanma {'—' if m is None else f'{m:.0f} gün'}")
        for x in s.breaches():
            print(f"  İHLAL [{x.finding.severity}] {x.finding.ip} {x.finding.message} ({x.age(s.now)} gün)")

    elif args.cmd == "mail":
        from .maildns import audit
        for d in args.domain:
            found = audit(d)
            for f in found:
                print(f"[{f.severity}] {f.message}")
            print(f"{d}: {'sorun yok' if not found else str(len(found)) + ' bulgu'}")

    elif args.cmd == "tls":
        from . import tlscheck
        scan = parse_file(args.xml)
        results = [tlscheck.check(ip, port, host) for ip, port, host in tlscheck.targets(scan)]
        for r in results:
            print(f"{r.ip}:{r.port:<5} {r.version or '—':8} {r.error or 'geçerli':12} {'' if r.days_left is None else str(r.days_left) + ' gün'}")
        for f in tlscheck.findings(results):
            print(f"[{f.severity}] {f.ip}:{f.port} {f.message}")

    elif args.cmd == "traffic":
        from .traffic import analyze
        r = analyze(args.pcap)
        print(f"{r.packets} paket, {r.bytes} bayt, {r.duration:.0f} sn")
        for name, b in r.protocols.most_common(6):
            print(f"  {name:8}{b:>9} bayt")
        for f in sorted(r.findings, key=lambda f: ORDER[f.severity]):
            print(f"[{f.severity}] {f.ip} {f.message}")

    elif args.cmd == "wifi":
        aps = wifi.survey() if not args.file else wifi.parse(Path(args.file).read_text(encoding="utf-8"))
        for a in aps:
            print(f"{a.ssid or '(gizli)':20}{a.bssid}  ch{a.channel:<3}{a.signal:>4}%  {a.security or 'açık'}")
        for f in wifi.assess(aps, args.corporate_ssid or None):
            print(f"[{f.severity}] {f.message}")
    return 0
