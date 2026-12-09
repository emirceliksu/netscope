import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

from netscope.cli import main
from netscope.scanner import PROFILES

S = Path(__file__).resolve().parent.parent / "samples"


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main([str(a) for a in argv])
    return code, out.getvalue()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.db = self.d / "h.db"
        run("import", *[S / f"scan-{i}.xml" for i in range(1, 6)], "--db", self.db)

    def test_history_and_diff(self):
        _, out = run("history", "--db", self.db)
        self.assertEqual(out.count("UTC"), 5)
        _, out = run("diff", S / "scan-3.xml", S / "scan-4.xml")
        self.assertIn("çözülen bulgu", out)

    def test_export_formats(self):
        for fmt, marker in (("csv", "severity,category"), ("cef", "CEF:0|netscope"), ("sarif", '"version": "2.1.0"'), ("json", '"findings"')):
            _, out = run("export", S / "scan-5.xml", "-f", fmt)
            self.assertIn(marker, out)
        _, out = run("export", S / "scan-5.xml", "-f", "json", "--kev-file", S / "kev-sample.json")
        self.assertTrue(any(f["kev"] for f in json.loads(out)["findings"]))

    def test_site_fail_on_and_pdf_free_run(self):
        code, out = run("site", "--db", self.db, "--pcap", S / "traffic.pcap", "--wifi", S / "wifi.txt", "-o", self.d / "site", "--fail-on", "critical")
        self.assertEqual(code, 2)
        self.assertTrue((self.d / "site/index.html").exists())
        self.assertIn("dosya yazıldı", out)
        code, _ = run("site", S / "scan-5.xml", "-o", self.d / "s2", "--fail-on", "critical", "--kev-file", S / "kev-sample.json")
        self.assertEqual(code, 2)

    def test_baseline_exit_codes(self):
        bl = self.d / "b.json"
        run("baseline", "create", S / "scan-1.xml", "-f", bl)
        self.assertEqual(run("baseline", "check", S / "scan-1.xml", "-f", bl)[0], 0)
        self.assertEqual(run("baseline", "check", S / "scan-5.xml", "-f", bl)[0], 2)

    def test_segments_exit_code_uses_config(self):
        cfg = self.d / "c.toml"
        cfg.write_text('[[segmentation.deny]]\nfrom="guest"\nto="10.20.10.0/24"\n', encoding="utf-8")
        args = ["segments", "--vantage", f"guest={S / 'vantage-guest.xml'}", "--vantage", f"users={S / 'vantage-users.xml'}"]
        self.assertEqual(run(*args)[0], 0)
        code, out = run("-c", cfg, *args)
        self.assertEqual(code, 2)
        self.assertIn("segmentasyon ihlali", out)

    def test_sla_traffic_wifi_commands(self):
        self.assertIn("SLA ihlali", run("sla", "--db", self.db)[1])
        self.assertIn("ARP sahteciliği", run("traffic", S / "traffic.pcap")[1])
        self.assertIn("WEP", run("wifi", "--file", S / "wifi.txt")[1])

    def test_serve_refuses_remote_bind_by_default(self):
        with self.assertRaises(SystemExit):
            run("serve", "--host", "0.0.0.0", "--db", self.db, "-o", self.d / "x")

    def test_profiles(self):
        self.assertIn("defaults", PROFILES)
        self.assertIn("http-default-accounts", run("profiles")[1])
