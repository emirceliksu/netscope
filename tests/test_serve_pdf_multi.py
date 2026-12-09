import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from netscope import multisite, pdf
from netscope.config import Config
from netscope.serve import make_server
from netscope.store import Store
from netscope.workflow import ReportOptions, build_report

S = Path(__file__).resolve().parent.parent / "samples"


def fake_scan(target, out, profile):
    Path(out).write_text((S / "scan-2.xml").read_text(encoding="utf-8"), encoding="utf-8")


class ServeTests(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        Store(self.d + "/h.db").add_file(str(S / "scan-1.xml"))
        self.srv, self.ctx = make_server(ReportOptions(out=self.d + "/site", db=self.d + "/h.db", pcap=str(S / "traffic.pcap"), cfg=Config()), port=0,
                                         scanner=fake_scan, scans_dir=self.d + "/scans")
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()

    def req(self, path, data=None, token=""):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", None if data is None else json.dumps(data).encode(),
                                   {"X-Netscope-Token": token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r) as x:
                return x.status, x.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_pages_and_api(self):
        self.assertEqual(self.req("/live.html")[0], 200)
        self.assertEqual(self.req("/index.html")[0], 200)
        self.assertEqual(json.loads(self.req("/api/status")[1])["running"], False)
        self.assertEqual(len(json.loads(self.req("/api/history")[1])), 1)

    def test_scan_requires_token_and_private_target(self):
        self.assertEqual(self.req("/api/scan", {"target": "10.0.0.0/24"})[0], 403)
        self.assertEqual(self.req("/api/scan", {"target": "8.8.8.8"}, self.ctx.token)[0], 400)
        self.assertEqual(self.req("/api/scan", {"target": "10.0.0.0/24", "profile": "yok"}, self.ctx.token)[0], 400)
        self.assertEqual(self.req("/api/scan", {"target": "10.0.0.0/24"}, "x" * 32)[0], 403)

    def test_scan_updates_history_and_report(self):
        self.assertEqual(self.req("/api/scan", {"target": "10.0.0.0/24"}, self.ctx.token)[0], 202)
        for _ in range(100):
            time.sleep(0.1)
            if not self.ctx.state.running:
                break
        self.assertEqual(self.ctx.state.error, "")
        self.assertEqual(len(json.loads(self.req("/api/history")[1])), 2)
        self.assertIn("13 cihaz", self.req("/index.html")[1].decode())
        # yeniden üretilen rapor başlangıçtaki seçenekleri (pcap) korumalı
        self.assertEqual(self.req("/traffic.html")[0], 200)


class PdfTests(unittest.TestCase):
    def test_combine_is_single_document(self):
        d = tempfile.mkdtemp()
        Store(d + "/h.db").add_file(str(S / "scan-5.xml"))
        build_report(ReportOptions(out=d + "/site", db=d + "/h.db", pcap=str(S / "traffic.pcap"), cfg=Config()))
        html = pdf.combine(d + "/site")
        self.assertEqual(html.count("<nav>"), 0)
        self.assertIn("Ağ trafiği analizi", html)
        self.assertIn("Bulgular", html)

    @unittest.skipUnless(pdf.find_browser(), "Chromium yok")
    def test_pdf_is_created(self):
        d = tempfile.mkdtemp()
        Store(d + "/h.db").add_file(str(S / "scan-5.xml"))
        build_report(ReportOptions(out=d + "/site", db=d + "/h.db", cfg=Config()))
        out = pdf.render(d + "/site", d + "/r.pdf")
        self.assertEqual(Path(out).read_bytes()[:5], b"%PDF-")


class MultiSiteTests(unittest.TestCase):
    def test_builds_dashboard_and_site_reports(self):
        d = Path(tempfile.mkdtemp())
        for name, files in (("a", (1, 5)), ("b", (1,))):
            st = Store(str(d / f"{name}.db"))
            for i in files:
                st.add_file(str(S / f"scan-{i}.xml"))
        (d / "sites.toml").write_text('[org]\nname="Grup"\n[[site]]\nname="İstanbul Şube"\ndb="a.db"\n[[site]]\nname="Ankara"\ndb="b.db"\n', encoding="utf-8")
        sums = multisite.build(str(d / "sites.toml"), str(d / "out"))
        self.assertEqual([s.slug for s in sums], ["istanbul-sube", "ankara"])
        self.assertTrue((d / "out/istanbul-sube/index.html").exists())
        self.assertIn("Ankara", (d / "out/index.html").read_text(encoding="utf-8"))
