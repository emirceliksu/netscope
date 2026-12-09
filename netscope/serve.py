"""Canlı panel: raporu sunar, arayüzden tarama başlatmaya ve ilerlemeyi izlemeye izin verir.

Güvenlik: varsayılan olarak yalnızca 127.0.0.1'e bağlanır; tarama başlatan istekler rastgele bir
token ve özel başlık ister (tarayıcıda başka bir sitenin tetiklemesini önler); hedefler yalnızca
özel ağ olabilir (scanner.check_target).
"""
from __future__ import annotations

import hmac
import json
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .scanner import PROFILES, check_target, run_nmap
from .store import Store
from .style import CSS
from .workflow import ReportOptions, build_report

LIVE_PAGE = """<!doctype html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Canlı panel</title><link rel="stylesheet" href="assets/style.css"></head><body>
<nav><div><b>◈ netscope</b><a href="index.html">Rapor</a><a class="on" href="live.html">Canlı</a></div></nav><main>
<h1>Canlı tarama</h1><p class="sub">Özel ağ hedeflerini tarar, sonuç geçmişe eklenir ve rapor otomatik güncellenir.</p>
<section><h2>Yeni tarama</h2>
<div class="row" style="flex-wrap:wrap">
<input id="target" value="__TARGET__" placeholder="192.168.1.0/24" style="flex:1;min-width:220px;padding:9px;background:#0d1117;border:1px solid var(--line);color:var(--text);border-radius:8px;font:inherit">
<select id="profile" style="padding:9px;background:#0d1117;border:1px solid var(--line);color:var(--text);border-radius:8px;font:inherit">__PROFILES__</select>
<button id="go" class="filters" style="background:var(--acc);color:#fff;border:0;border-radius:8px;padding:9px 18px;cursor:pointer;font:inherit">Taramayı başlat</button></div>
<p id="status" class="muted" style="margin:14px 0 0">Hazır.</p></section>
<section><h2>Geçmiş</h2><table id="hist"><tr><th>Tarih</th><th>Cihaz</th><th>Kritik</th><th>Yüksek</th><th>Puan</th><th>Not</th></tr></table></section>
<script>
const TOKEN="__TOKEN__";const $=id=>document.getElementById(id);
async function refresh(){const s=await (await fetch('api/status')).json();
 $('status').textContent=s.running?('Taranıyor: '+s.target+' …'):(s.error?('Hata: '+s.error):(s.last?('Son tamamlanan: '+s.last+' — rapor güncellendi'):'Hazır.'));
 $('go').disabled=s.running;
 const h=await (await fetch('api/history')).json();
 $('hist').innerHTML='<tr><th>Tarih</th><th>Cihaz</th><th>Kritik</th><th>Yüksek</th><th>Puan</th><th>Not</th></tr>'+h.reverse().map(r=>`<tr><td>${r.started}</td><td>${r.hosts}</td><td>${r.critical}</td><td>${r.high}</td><td>${r.risk}</td><td><b>${r.grade}</b></td></tr>`).join('');}
$('go').onclick=async()=>{const r=await fetch('api/scan',{method:'POST',headers:{'Content-Type':'application/json','X-Netscope-Token':TOKEN},body:JSON.stringify({target:$('target').value,profile:$('profile').value})});
 const j=await r.json();if(!r.ok)$('status').textContent='Hata: '+j.error;refresh();};
refresh();setInterval(refresh,2000);
</script></main></body></html>"""


@dataclass
class State:
    running: bool = False
    target: str = ""
    last: str = ""
    error: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class Context:
    options: ReportOptions          # out ve db dolu olmalı
    token: str
    state: State
    default_target: str = ""
    scanner: Callable = run_nmap    # testlerde sahtesi verilir
    scans_dir: str = "scans"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, ctx: Context, **kw):
        self.ctx = ctx
        super().__init__(*a, directory=ctx.options.out, **kw)

    def log_message(self, *a):   # sessiz
        pass

    def _json(self, code: int, payload) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        st = self.ctx.state
        if self.path == "/api/status":
            return self._json(200, {"running": st.running, "target": st.target, "last": st.last, "error": st.error})
        if self.path == "/api/history":
            rows = Store(self.ctx.options.db).history()
            return self._json(200, [r.__dict__ for r in rows])
        super().do_GET()

    def do_POST(self):
        if self.path != "/api/scan":
            return self._json(404, {"error": "bulunamadı"})
        if not hmac.compare_digest(self.headers.get("X-Netscope-Token", ""), self.ctx.token):
            return self._json(HTTPStatus.FORBIDDEN, {"error": "geçersiz token"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = json.loads(self.rfile.read(min(length, 4096)) or b"{}")
            target, profile = str(data.get("target", "")).strip(), str(data.get("profile", "quick"))
        except (ValueError, json.JSONDecodeError):
            return self._json(400, {"error": "geçersiz istek"})
        if profile not in PROFILES:
            return self._json(400, {"error": f"bilinmeyen profil: {profile}"})
        try:
            check_target(target)               # sys.exit ile çıkar; özel ağ ve biçim doğrulaması
        except SystemExit:
            return self._json(400, {"error": "Hedef geçerli bir özel ağ adresi olmalı (örn. 192.168.1.0/24)"})
        if not self.ctx.state.lock.acquire(blocking=False):
            return self._json(409, {"error": "zaten bir tarama çalışıyor"})
        self.ctx.state.running, self.ctx.state.target, self.ctx.state.error = True, target, ""
        threading.Thread(target=_run_scan, args=(self.ctx, target, profile), daemon=True).start()
        self._json(202, {"started": True})


def _run_scan(ctx: Context, target: str, profile: str) -> None:
    st = ctx.state
    try:
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        xml = str(Path(ctx.scans_dir) / f"{stamp}.xml")
        Path(xml).parent.mkdir(parents=True, exist_ok=True)
        ctx.scanner(target, xml, profile)
        Store(ctx.options.db).add_file(xml, ctx.options.cfg.rules)
        build_report(ctx.options)
        write_live_page(ctx)
        st.last = datetime.now().strftime("%H:%M:%S")
    except SystemExit as exc:
        st.error = str(exc)
    except Exception as exc:  # noqa: BLE001 — arayüze hata mesajı döner
        st.error = f"{type(exc).__name__}: {exc}"
    finally:
        st.running = False
        st.lock.release()


def write_live_page(ctx: Context) -> None:
    out = Path(ctx.options.out)
    (out / "assets").mkdir(parents=True, exist_ok=True)
    (out / "assets/style.css").write_text(CSS, encoding="utf-8")
    profiles = "".join(f'<option value="{k}">{k} — {v[0]}</option>' for k, v in PROFILES.items())
    page = LIVE_PAGE.replace("__TOKEN__", ctx.token).replace("__TARGET__", ctx.default_target).replace("__PROFILES__", profiles)
    (out / "live.html").write_text(page, encoding="utf-8")


def make_server(options: ReportOptions, host: str = "127.0.0.1", port: int = 8765, default_target: str = "",
                scanner: Callable = run_nmap, scans_dir: str = "scans") -> tuple[ThreadingHTTPServer, Context]:
    ctx = Context(options, secrets.token_urlsafe(24), State(), default_target, scanner, scans_dir)
    write_live_page(ctx)
    if Store(options.db).history():
        try:
            build_report(options)
        except SystemExit:
            pass
    return ThreadingHTTPServer((host, port), partial(Handler, ctx=ctx)), ctx
