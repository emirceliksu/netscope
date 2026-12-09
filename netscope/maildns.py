"""E-posta alan adı denetimi: SPF, DKIM, DMARC (DNS-over-HTTPS ile; yalnızca TXT sorgusu)."""
from __future__ import annotations

import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable

from .risk import Finding

DOH = "https://cloudflare-dns.com/dns-query"
DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "mail")
REF = "ISO 27001 A.5.14 · CIS 9.5"


def doh_txt(name: str) -> list[str]:
    req = urllib.request.Request(f"{DOH}?{urllib.parse.urlencode({'name': name, 'type': 'TXT'})}",
                                 headers={"Accept": "application/dns-json", "User-Agent": "netscope"})
    with urllib.request.urlopen(req, timeout=10) as r:   # noqa: S310
        data = json.load(r)
    return [a["data"].strip('"').replace('" "', "") for a in data.get("Answer", []) if a.get("type") == 16]


def audit(domain: str, resolve: Callable[[str], list[str]] = doh_txt, selectors: tuple[str, ...] = DKIM_SELECTORS) -> list[Finding]:
    out: list[Finding] = []

    def add(sev: str, msg: str):
        out.append(Finding(domain, "", 0, sev, msg, "mail", ref=REF))

    spf = next((t for t in resolve(domain) if t.lower().startswith("v=spf1")), None)
    if spf is None:
        add("high", f"{domain}: SPF kaydı yok (sahte gönderici kolaylaşır)")
    else:
        m = re.search(r"([+\-~?]?)all\b", spf)
        qual = m.group(1) if m else ""
        if m is None:
            add("medium", f"{domain}: SPF kaydı 'all' ile bitmiyor")
        elif qual in ("", "+"):
            add("critical", f"{domain}: SPF '+all' tüm göndericilere izin veriyor")
        elif qual == "?":
            add("medium", f"{domain}: SPF '?all' etkisiz (nötr)")
        elif qual == "~":
            add("low", f"{domain}: SPF '~all' yalnızca soft-fail; '-all' önerilir")
        if len(re.findall(r"\b(include:|a\b|mx\b|ptr\b|exists:|redirect=)", spf)) > 10:
            add("medium", f"{domain}: SPF 10 DNS sorgu sınırını aşıyor olabilir")

    dmarc = next((t for t in resolve(f"_dmarc.{domain}") if t.lower().startswith("v=dmarc1")), None)
    if dmarc is None:
        add("high", f"{domain}: DMARC kaydı yok")
    else:
        tags = {k.strip().lower(): v.strip() for k, _, v in (p.partition("=") for p in dmarc.split(";") if "=" in p)}
        policy = tags.get("p", "none").lower()
        if policy == "none":
            add("medium", f"{domain}: DMARC politikası 'none' (yalnızca izliyor, engellemiyor)")
        if int(tags.get("pct", "100") or 100) < 100 and policy != "none":
            add("low", f"{domain}: DMARC yalnızca %{tags['pct']} postaya uygulanıyor")
        if "rua" not in tags:
            add("info", f"{domain}: DMARC raporlama adresi (rua) tanımlı değil")

    if not any(resolve(f"{sel}._domainkey.{domain}") for sel in selectors):
        add("info", f"{domain}: Yaygın DKIM seçicilerinde kayıt bulunamadı (özel seçici kullanılıyor olabilir)")
    return out
