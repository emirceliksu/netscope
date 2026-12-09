import tempfile
import unittest
from pathlib import Path

from netscope import classify, plugins, segmentation
from netscope.model import Host, Port
from netscope.parser import parse_file

ROOT = Path(__file__).resolve().parent.parent
S = ROOT / "samples"


class ClassifyTests(unittest.TestCase):
    def test_types(self):
        self.assertEqual(classify.classify(Host("1.1.1.1", vendor="Hikvision")), "kamera")
        self.assertEqual(classify.classify(Host("1.1.1.2", ports=[Port(9100)])), "yazıcı")
        self.assertEqual(classify.classify(Host("1.1.1.3", hostname="srv-x.lan", os="Windows Server 2019")), "sunucu")
        self.assertEqual(classify.classify(Host("1.1.1.4", os="Windows 11", hostname="pc-a")), "iş istasyonu")
        self.assertEqual(classify.classify(Host("1.1.1.5")), "bilinmiyor")


class SegmentationTests(unittest.TestCase):
    def test_zone_violation(self):
        scan = parse_file(str(S / "scan-5.xml"))
        zones = {"10.20.30.0/24": {"name": "Kameralar", "allow": ["kamera"]}}
        msgs = [f.message for f in segmentation.zone_findings(scan, zones)]
        self.assertEqual(len(msgs), 1)
        self.assertIn("depolama", msgs[0])

    def test_deny_rules_and_matrix(self):
        v = {"guest": parse_file(str(S / "vantage-guest.xml")), "users": parse_file(str(S / "vantage-users.xml"))}
        found = segmentation.deny_findings(v, [{"from": "guest", "to": "10.20.10.0/24"}, {"from": "guest", "to": "10.20.30.0/24", "ports": [8000]}])
        self.assertEqual([(f.ip, f.port) for f in found], [("10.20.10.10", 443)])
        self.assertEqual(segmentation.reachability(v).cells[("users", "10.20.10.0/24")], 3)
        self.assertEqual(segmentation.deny_findings(v, [{"from": "yok", "to": "10.0.0.0/8"}]), [])


class PluginTests(unittest.TestCase):
    def test_example_plugin_and_error_isolation(self):
        mods = plugins.load(str(ROOT / "examples/plugins"))
        cam = Host("10.0.0.9", vendor="Hikvision", ports=[Port(8000)])
        self.assertEqual(len(plugins.run([cam], mods)), 1)
        d = Path(tempfile.mkdtemp())
        (d / "bad.py").write_text("def check(host):\n    raise RuntimeError('boom')\n")
        (d / "_skip.py").write_text("raise SystemExit\n")
        out = plugins.run([cam], plugins.load(str(d)))
        self.assertEqual(out[0].severity, "info")
        self.assertIn("boom", out[0].message)
