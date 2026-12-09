import tempfile
import unittest
from pathlib import Path

from netscope import policy
from netscope.config import load
from netscope.parser import parse_file
from netscope.scanner import PROFILES, build_command, check_target
from netscope.site import Inputs, build
from netscope.store import Store

S = Path(__file__).resolve().parent.parent / "samples"


def scan(n):
    return parse_file(str(S / f"scan-{n}.xml"))


class StoreTests(unittest.TestCase):
    def test_add_is_idempotent_and_ordered(self):
        st = Store(tempfile.mkdtemp() + "/t.db")
        ids = [st.add_file(str(S / f"scan-{i}.xml"))[0] for i in (3, 1, 2)]
        again = st.add_file(str(S / "scan-1.xml"))
        self.assertFalse(again[1])
        self.assertEqual(again[0], ids[1])
        self.assertEqual([r.hosts for r in st.history()], [12, 13, 14])


class PolicyTests(unittest.TestCase):
    def test_baseline_detects_rogue_and_mac_change(self):
        path = tempfile.mkdtemp() + "/b.json"
        policy.create_baseline(scan(1), path)
        msgs = [f.message for f in policy.check(scan(3), path)]
        self.assertTrue(any("rogue" in m for m in msgs))
        changed = scan(1)
        changed.hosts[0].mac = "AA:AA:AA:AA:AA:AA"
        self.assertTrue(any("MAC adresi değişti" in f.message for f in policy.check(changed, path)))

    def test_allowed_subnets(self):
        path = tempfile.mkdtemp() + "/b.json"
        policy.create_baseline(scan(1), path)
        self.assertTrue(any("alt ağ dışında" in f.message for f in policy.check(scan(1), path, ["192.168.0.0/16"])))


class ScannerTests(unittest.TestCase):
    def test_commands(self):
        cmd = build_command("10.0.0.0/24", "vuln", Path("o.xml"), "1-1000", "10.0.0.5")
        self.assertIn("--script", cmd)
        self.assertIn("1-1000", cmd)
        self.assertEqual(cmd[-1], "10.0.0.0/24")
        self.assertIn("full", PROFILES)

    def test_public_targets_need_flag(self):
        check_target("192.168.1.0/24")
        with self.assertRaises(SystemExit):
            check_target("8.8.8.8")
        check_target("8.8.8.8", allow_public=True)
        with self.assertRaises(SystemExit):
            check_target("not-an-ip")


class ConfigTests(unittest.TestCase):
    def test_override_and_ignore(self):
        f = Path(tempfile.mkdtemp()) / "n.toml"
        f.write_text('[org]\nname="Test"\n[rules.8080]\nseverity="high"\nmessage="özel"\n[ignore]\nfindings=["10.0.0.1:23"]\n', encoding="utf-8")
        cfg = load(str(f))
        self.assertEqual(cfg.org, "Test")
        self.assertEqual(cfg.rules[8080][0], "high")
        self.assertIn("10.0.0.1:23", cfg.ignore)


class SiteTests(unittest.TestCase):
    def test_builds_pages_and_escapes(self):
        from netscope import wifi
        from netscope.traffic import analyze
        out = tempfile.mkdtemp()
        st = Store(out + "/h.db")
        for i in range(1, 6):
            st.add_file(str(S / f"scan-{i}.xml"))
        aps = wifi.parse((S / "wifi.txt").read_text(encoding="utf-8"))
        inp = Inputs(scan(5), scan(4), st.history(), analyze(str(S / "traffic.pcap")), aps, load(None), [], wifi.assess(aps, ["Kurum-WiFi"]))
        inp.cfg.org = "<b>X</b>"
        files = build(out + "/site", inp)
        for name in ("index.html", "findings.html", "traffic.html", "wifi.html", "trends.html", "compliance.html", "network.html"):
            self.assertIn(name, files)
        self.assertEqual(sum(f.startswith("hosts/") for f in files), 12)
        html = (Path(out) / "site/index.html").read_text(encoding="utf-8")
        self.assertIn("&lt;b&gt;X&lt;/b&gt;", html)
        self.assertNotIn("<b>X</b>", html)


if __name__ == "__main__":
    unittest.main()
