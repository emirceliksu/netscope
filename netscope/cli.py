from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__, policy, wifi
from .config import load as load_config
from .diff import compare
from .parser import parse_file
from .risk import ORDER, assess, grade, score
from .scanner import PROFILES, run_nmap
from .site import Inputs, build, collect
from .store import Store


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
    st.add_argument("--db", help="geçmiş veritabanı (trend sayfası için)")
    st.add_argument("--pcap", help="trafik analizi için .pcap/.pcapng")
    st.add_argument("--wifi", help="nmcli çıktısı dosyası, ya da 'live'")
    st.add_argument("--corporate-ssid", action="append", default=[], help="kurumsal SSID (tekrarlanabilir)")
    st.add_argument("--baseline", help="onaylı envanter JSON'u")
    st.add_argument("-o", "--out", default="report")
    st.add_argument("--fail-on", choices=["critical", "high", "medium"], help="bu seviyede bulgu varsa çıkış kodu 2")

    df = sub.add_parser("diff", help="iki tarama arasındaki farkı yazdır")
    df.add_argument("old")
    df.add_argument("new")

    ex = sub.add_parser("export", help="envanter ve bulguları JSON yazdır")
    ex.add_argument("xml")

    bl = sub.add_parser("baseline", help="onaylı envanter oluştur ya da denetle")
    bl.add_argument("action", choices=["create", "check"])
    bl.add_argument("xml")
    bl.add_argument("-f", "--file", default="scans/baseline.json")

    tr = sub.add_parser("traffic", help="pcap dosyasını özetle")
    tr.add_argument("pcap")

    wf = sub.add_parser("wifi", help="çevredeki Wi-Fi ağlarını tara ya da dosyadan oku")
    wf.add_argument("--file")
    wf.add_argument("--corporate-ssid", action="append", default=[])
    return ap


def _fail_code(found, level: str | None) -> int:
    if level and any(ORDER[f.severity] <= ORDER[level] for f in found):
        return 2
    return 0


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
        store = Store(args.db) if args.db else None
        if args.xml:
            scan, prev = parse_file(args.xml), (parse_file(args.against) if args.against else None)
        elif store:
            prev, scan = store.latest_two()
            if scan is None:
                sys.exit("Veritabanında tarama yok.")
        else:
            sys.exit("XML dosyası ya da --db verin.")
        inp = Inputs(scan=scan, prev=prev, history=store.history() if store else [], cfg=cfg)
        if args.pcap:
            from .traffic import analyze
            inp.traffic = analyze(args.pcap)
        if args.wifi:
            inp.aps = wifi.survey() if args.wifi == "live" else wifi.parse(Path(args.wifi).read_text(encoding="utf-8"))
            inp.wifi_findings = wifi.assess(inp.aps, args.corporate_ssid or None)
        base = args.baseline or cfg.baseline
        if base:
            inp.policy = policy.check(scan, base, cfg.allowed_subnets)
        files = build(args.out, inp)
        found = collect(inp)
        print(f"{len(files)} dosya yazıldı → {args.out}/index.html  ({len(found)} bulgu, not {grade(score(found))})")
        return _fail_code(found, args.fail_on)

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
        data = {"started": scan.started, "hosts": [asdict(h) for h in scan.hosts],
                "findings": [asdict(f) for f in assess(scan.hosts, cfg.rules, scan.when)]}
        json.dump(data, sys.stdout, indent=2, ensure_ascii=False)
        print()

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
