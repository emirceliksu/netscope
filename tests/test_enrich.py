import unittest
from pathlib import Path

from netscope import attack, enrich
from netscope.risk import Finding

S = Path(__file__).resolve().parent.parent / "samples"


class EnrichTests(unittest.TestCase):
    def test_kev_forces_critical_and_epss_raises_medium(self):
        fs = [Finding("a", "", 80, "high", "CVE-2021-36260 (x)", "vulnerability", "CVE-2021-36260", 7.0),
              Finding("a", "", 22, "medium", "CVE-2023-48795 (x)", "vulnerability", "CVE-2023-48795", 5.9),
              Finding("a", "", 22, "low", "CVE-2019-6111 (x)", "vulnerability", "CVE-2019-6111", 3.0),
              Finding("a", "", 23, "high", "Telnet")]
        enrich.apply(fs, enrich.load_kev(str(S / "kev-sample.json")), enrich.load_epss([], str(S / "epss-sample.json")))
        self.assertEqual([f.severity for f in fs], ["critical", "high", "low", "high"])
        self.assertTrue(fs[0].kev)
        self.assertAlmostEqual(fs[1].epss, 0.55)

    def test_epss_note_key_ignored(self):
        self.assertNotIn("_note", enrich.load_epss([], str(S / "epss-sample.json")))


class AttackTests(unittest.TestCase):
    def test_mapping(self):
        f = Finding("a", "", 0, "high", "Port taraması davranışı: 40 farklı porta SYN")
        self.assertEqual(attack.techniques(f)[0][0], "T1046")
        m = attack.matrix([f, Finding("a", "", 0, "critical", "ARP sahteciliği şüphesi")])
        self.assertIn("Discovery", m)
        self.assertIn("Credential Access", m)
