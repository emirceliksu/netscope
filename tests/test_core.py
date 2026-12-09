import unittest
from pathlib import Path

from netscope.diff import compare
from netscope.parser import parse_file
from netscope.report import render
from netscope.risk import assess, score

S = Path(__file__).resolve().parent.parent / "samples"


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.a = parse_file(str(S / "scan-1.xml"))
        self.b = parse_file(str(S / "scan-2.xml"))

    def test_parser_counts_hosts_and_sorts(self):
        self.assertEqual(len(self.a.hosts), 12)
        ips = [h.ip for h in self.a.hosts]
        self.assertEqual(ips, sorted(ips, key=lambda x: tuple(map(int, x.split(".")))))

    def test_parser_reads_services(self):
        erp = self.a.by_ip()["10.20.10.10"]
        self.assertEqual({p.number for p in erp.open_ports}, {22, 443, 5432})

    def test_diff(self):
        ch = compare(self.a, self.b)
        self.assertEqual(ch.new_hosts, ["10.20.20.40", "10.20.30.30"])
        self.assertIn(("10.20.10.10", 9090), ch.opened)
        self.assertIn(("10.20.20.30", 23), ch.closed)

    def test_risk_telnet_is_high(self):
        f = assess(self.a.hosts)
        self.assertTrue(any(x.port == 23 and x.severity == "high" for x in f))
        self.assertLessEqual(score(f), 100)

    def test_report_escapes_and_renders(self):
        html = render(self.b, compare(self.a, self.b), "<x>")
        self.assertIn("&lt;x&gt;", html)
        self.assertIn("<svg", html)


if __name__ == "__main__":
    unittest.main()
