"""CLI ve canlı panelin ortak kullandığı rapor üretim akışı."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from . import enrich, maildns, plugins, policy, segmentation, sla, tlscheck, wifi
from .config import Config
from .diff import Change
from .parser import parse_file
from .risk import Finding, assess
from .site import Inputs, build, collect
from .store import Store


@dataclass
class ReportOptions:
    out: str = "report"
    xml: str | None = None
    against: str | None = None
    db: str | None = None
    pcap: str | None = None
    wifi: str | None = None                      # dosya yolu ya da "live"
    corporate_ssids: list[str] = field(default_factory=list)
    baseline: str | None = None
    enrich: str = "off"                          # off | online | file
    kev_file: str | None = None
    epss_file: str | None = None
    plugins_dir: str | None = None
    mail_domains: list[str] = field(default_factory=list)   # DNS sorgusu yapar (isteğe bağlı)
    tls: bool = False                            # keşfedilen TLS uçlarına canlı bağlanır (isteğe bağlı)
    vantages: dict[str, str] = field(default_factory=dict)  # ad -> XML
    cfg: Config = field(default_factory=Config)


@dataclass
class Result:
    inputs: Inputs
    found: list[Finding]
    files: list[str]
    change: Change | None


def make_inputs(o: ReportOptions) -> Inputs:
    cfg = o.cfg
    store = Store(o.db) if o.db else None
    if o.xml:
        scan, prev = parse_file(o.xml), (parse_file(o.against) if o.against else None)
    elif store:
        prev, scan = store.latest_two()
        if scan is None:
            raise SystemExit("Veritabanında tarama yok.")
    else:
        raise SystemExit("XML dosyası ya da --db verin.")
    inp = Inputs(scan=scan, prev=prev, history=store.history() if store else [], cfg=cfg)

    if o.pcap:
        from .traffic import analyze
        inp.traffic = analyze(o.pcap)
    if o.wifi:
        inp.aps = wifi.survey() if o.wifi == "live" else wifi.parse(Path(o.wifi).read_text(encoding="utf-8"))
        inp.wifi_findings = wifi.assess(inp.aps, o.corporate_ssids or cfg.section("wifi").get("corporate_ssids") or None)

    base = o.baseline or cfg.baseline
    if base:
        if not Path(base).exists():
            raise SystemExit(f"Baseline dosyası bulunamadı: {base}. `netscope baseline create <tarama.xml> -f {base}` ile oluşturun.")
        inp.policy += policy.check(scan, base, cfg.allowed_subnets)
    if cfg.section("zones"):
        inp.policy += segmentation.zone_findings(scan, cfg.section("zones"))

    vantages = o.vantages
    if vantages:
        inp.vantages = {name: parse_file(path) for name, path in vantages.items()}
        inp.policy += segmentation.deny_findings(inp.vantages, cfg.raw.get("segmentation", {}).get("deny", []))

    pdir = o.plugins_dir or cfg.section("plugins").get("dir")
    if pdir:
        inp.extra += plugins.run(scan.hosts, plugins.load(pdir))
    domains = o.mail_domains or []
    for d in domains:
        inp.extra += maildns.audit(d)
    if o.tls:
        names = {h.ip: h.hostname for h in scan.hosts}
        inp.tls_results = [tlscheck.check(ip, port, host) for ip, port, host in tlscheck.targets(scan)]
        inp.extra += tlscheck.findings(inp.tls_results, names)

    if o.enrich != "off":
        cves = [f.cve for f in assess(scan.hosts, cfg.rules, scan.when) if f.cve]
        if o.enrich == "file":
            inp.kev = enrich.load_kev(o.kev_file) if o.kev_file else set()
            inp.epss = enrich.load_epss(cves, o.epss_file) if o.epss_file else {}
        else:
            inp.kev, inp.epss = enrich.load_kev(), enrich.load_epss(cves)

    if store:
        inp.sla = sla.track(store.iter_scans(), cfg.rules, cfg.section("sla"))
    return inp


def build_report(o: ReportOptions) -> Result:
    inp = make_inputs(o)
    files = build(o.out, inp)
    from .diff import compare
    change = None
    found = collect(inp)
    if inp.prev:
        change = compare(inp.prev, inp.scan, assess(inp.prev.hosts, o.cfg.rules, inp.prev.when),
                         [f for f in found if f.category not in ("traffic", "wifi", "policy")])
    return Result(inp, found, files, change)
