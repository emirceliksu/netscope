"""CVE bulgularını CISA KEV listesi ve FIRST EPSS skoruyla zenginleştirir."""
from __future__ import annotations

import json
import time
import urllib.parse
import urllib.request
from pathlib import Path

from .risk import Finding

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",   # CISA'nın resmi yansısı
)
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
MAX_AGE = 24 * 3600


def _get(url: str, timeout: int = 20) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "netscope"})
    with urllib.request.urlopen(req, timeout=timeout) as r:   # noqa: S310 (sabit https adresleri)
        return json.load(r)


def _get_first(urls: tuple[str, ...]) -> dict:
    """Adresleri sırayla dener; biri başarısız olursa (ör. 403) sonrakine geçer."""
    last: Exception | None = None
    for url in urls:
        try:
            return _get(url)
        except (OSError, ValueError) as exc:
            last = exc
    raise RuntimeError(f"KEV listesi alınamadı: {last}")


def _cached(cache: Path, loader):
    if cache.exists() and time.time() - cache.stat().st_mtime < MAX_AGE:
        return json.loads(cache.read_text(encoding="utf-8"))
    data = loader()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(data), encoding="utf-8")
    return data


def load_kev(path: str | None = None, cache_dir: str = "scans/cache") -> set[str]:
    """path verilirse yerel dosyadan (çevrimdışı), yoksa CISA'dan (24 saat önbellekli) okur."""
    data = json.loads(Path(path).read_text(encoding="utf-8")) if path else _cached(Path(cache_dir) / "kev.json", lambda: _get_first(KEV_URLS))
    return {v["cveID"] for v in data.get("vulnerabilities", [])}


def load_epss(cves: list[str], path: str | None = None, cache_dir: str = "scans/cache") -> dict[str, float]:
    """{cve: olasılık}. Dosya biçimi: {"CVE-...": 0.97}. Anahtarı '_' ile başlayanlar yok sayılır."""
    if path:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return {k: float(v) for k, v in raw.items() if not k.startswith("_")}
    out: dict[str, float] = {}
    cache = Path(cache_dir) / "epss.json"
    known = json.loads(cache.read_text(encoding="utf-8")) if cache.exists() else {}
    need = [c for c in sorted(set(cves)) if c not in known or time.time() - known[c][1] > MAX_AGE]
    for i in range(0, len(need), 50):
        chunk = need[i:i + 50]
        data = _get(EPSS_URL + urllib.parse.quote(",".join(chunk)))
        for row in data.get("data", []):
            known[row["cve"]] = [float(row["epss"]), time.time()]
    if need:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text(json.dumps(known), encoding="utf-8")
    for c in set(cves):
        if c in known:
            out[c] = known[c][0]
    return out


def apply(findings: list[Finding], kev: set[str], epss: dict[str, float]) -> None:
    """Bulguları yerinde günceller: KEV → kritik, EPSS ≥ %50 → en az yüksek."""
    for f in findings:
        if not f.cve:
            continue
        f.kev = f.cve in kev
        f.epss = epss.get(f.cve, 0.0)
        if f.kev:
            f.severity = "critical"
        elif f.epss >= 0.5 and f.severity in ("medium", "low"):
            f.severity = "high"
