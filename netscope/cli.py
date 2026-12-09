from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from . import __version__
from .diff import compare
from .parser import parse_file
from .report import render
from .risk import assess
from .scanner import run_nmap


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="netscope", description="nmap taramalarından envanter ve rapor.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sc = sub.add_parser("scan", help="nmap ile tara ve XML kaydet")
    sc.add_argument("target", help="örn. 192.168.1.0/24")
    sc.add_argument("-o", "--out", default="scans/latest.xml")
    sc.add_argument("--fast", action="store_true", help="yalnızca sık kullanılan portlar")

    rp = sub.add_parser("report", help="XML'den HTML rapor üret")
    rp.add_argument("xml")
    rp.add_argument("--against", help="karşılaştırılacak eski tarama XML'i")
    rp.add_argument("-o", "--out", default="report.html")
    rp.add_argument("--title", default="Ağ Raporu")

    df = sub.add_parser("diff", help="iki tarama arasındaki farkı yazdır")
    df.add_argument("old")
    df.add_argument("new")

    ex = sub.add_parser("export", help="envanteri JSON olarak yazdır")
    ex.add_argument("xml")

    args = ap.parse_args(argv)

    if args.cmd == "scan":
        scan = run_nmap(args.target, args.out, args.fast)
        print(f"{len(scan.hosts)} cihaz bulundu → {args.out}")
    elif args.cmd == "report":
        scan = parse_file(args.xml)
        change = compare(parse_file(args.against), scan) if args.against else None
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(render(scan, change, args.title))
        print(f"Rapor yazıldı: {args.out}")
    elif args.cmd == "diff":
        ch = compare(parse_file(args.old), parse_file(args.new))
        if ch.empty:
            print("Fark yok.")
        for ip in ch.new_hosts:
            print(f"+ yeni cihaz   {ip}")
        for ip in ch.gone_hosts:
            print(f"- kayıp cihaz  {ip}")
        for ip, p in ch.opened:
            print(f"+ port açıldı  {ip}:{p}")
        for ip, p in ch.closed:
            print(f"- port kapandı {ip}:{p}")
    elif args.cmd == "export":
        scan = parse_file(args.xml)
        data = {
            "started": scan.started,
            "hosts": [asdict(h) for h in scan.hosts],
            "findings": [asdict(f) for f in assess(scan.hosts)],
        }
        json.dump(data, sys.stdout, indent=2, ensure_ascii=False)
        print()
    return 0
