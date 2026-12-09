import unittest
from pathlib import Path

from netscope.diff import compare
from netscope.parser import parse_file
from netscope.risk import assess, grade, score

S = Path(__file__).resolve().parent.parent / "samples"


def load(n):
    return parse_file(str(S / f"scan-{n}.xml"))


class CoreTests(unittest.TestCase):
    def test_parser_counts_hosts_and_sorts(self):
        s = load(1)
        self.assertEqual(len(s.hosts), 12)
        ips = [h.ip for h in s.hosts]
        self.assertEqual(ips, sorted(ips, key=lambda x: tuple(map(int, x.split(".")))))

    def test_parser_reads_services_and_scripts(self):
        erp = load(1).by_ip()["10.20.10.10"]
        self.assertEqual({p.number for p in erp.open_ports}, {22, 443, 5432})
        ssh = next(p for p in erp.ports if p.number == 22)
        self.assertIn("CVE-2023-38408", ssh.scripts["vulners"])

    def test_diff_hosts_ports_and_findings(self):
        a, b = load(3), load(4)
        ch = compare(a, b, assess(a.hosts, now=a.when), assess(b.hosts, now=b.when))
        self.assertIn(("10.20.20.30", 23), ch.closed)
        self.assertTrue(any("MS17-010" in f.message for f in ch.resolved_findings))

    def test_new_hosts(self):
        ch = compare(load(1), load(2))
        self.assertEqual(ch.new_hosts, ["10.20.30.30"])

    def test_severity_and_grade(self):
        s = load(1)
        found = assess(s.hosts, now=s.when)
        sev = {f.severity for f in found}
        self.assertIn("critical", sev)
        self.assertLessEqual(score(found), 100)
        self.assertEqual(grade(5), "A")
        self.assertEqual(grade(90), "F")


if __name__ == "__main__":
    unittest.main()
