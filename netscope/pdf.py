"""Rapor sitesini tek bir yazdırılabilir sayfaya birleştirir ve (Chromium/Chrome varsa) PDF üretir."""
from __future__ import annotations

import re
import shutil
import subprocess
from html import escape
from pathlib import Path

from .style import CSS

ORDER = ["index", "network", "findings", "compliance", "traffic", "wifi", "tls", "segments", "mitre", "sla", "trends"]
BROWSERS = ("chromium", "google-chrome-stable", "google-chrome", "chromium-browser", "chrome")


def _main(html: str) -> str:
    m = re.search(r"<main>(.*)</main>", html, re.S)
    body = m.group(1) if m else ""
    body = re.sub(r"<footer>.*?</footer>", "", body, flags=re.S)
    return re.sub(r"<script>.*?</script>", "", body, flags=re.S)


def combine(site_dir: str) -> str:
    root = Path(site_dir)
    index = (root / "index.html").read_text(encoding="utf-8")
    title = re.search(r"<title>(.*?)</title>", index, re.S)
    scanned = re.search(r"tarama: ([^<]*?) ·", index)
    org = title.group(1).split(" · ")[-1] if title else "Rapor"
    parts = [f'<section class="cover"><div><p class="muted">AĞ GÜVENLİĞİ DEĞERLENDİRMESİ</p><h1 style="font-size:42px;margin:6px 0">{org}</h1>'
             f'<p class="sub">Tarama zamanı: {escape(scanned.group(1)) if scanned else "-"}</p><p class="muted">netscope ile üretildi</p></div></section>']
    for name in ORDER:
        f = root / f"{name}.html"
        if f.exists():
            parts.append(f'<div class="pg">{_main(f.read_text(encoding="utf-8"))}</div>')
    extra = (".cover{min-height:92vh;display:flex;align-items:center;padding:60px}.pg{break-before:page}"
             "@page{size:A4;margin:14mm}@media print{.cover{border:0}}")
    return f'<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>{org}</title><style>{CSS}{extra}</style></head><body><main>{"".join(parts)}</main></body></html>'


def find_browser() -> str | None:
    return next((b for b in BROWSERS if shutil.which(b)), None)


def render(site_dir: str, out_pdf: str) -> str:
    browser = find_browser()
    if browser is None:
        raise SystemExit("PDF için Chromium/Chrome gerekli. Alternatif: raporu tarayıcıda açıp Yazdır → PDF olarak kaydet.")
    page = Path(site_dir) / "print.html"
    page.write_text(combine(site_dir), encoding="utf-8")
    out = Path(out_pdf).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([browser, "--headless", "--no-sandbox", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={out}", page.resolve().as_uri()],
                   check=True, capture_output=True, timeout=120)
    return str(out)
