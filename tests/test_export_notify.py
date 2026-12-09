import csv
import io
import json
import socket
import threading
import unittest
from pathlib import Path

from netscope import exporters
from netscope.config import Config
from netscope.diff import compare
from netscope.notify import notify, relevant
from netscope.parser import parse_file
from netscope.risk import Finding, assess

S = Path(__file__).resolve().parent.parent / "samples"


def scan(n):
    s = parse_file(str(S / f"scan-{n}.xml"))
    return s, assess(s.hosts, now=s.when)


class ExportTests(unittest.TestCase):
    def setUp(self):
        self.found = scan(5)[1]

    def test_csv_roundtrip(self):
        rows = list(csv.DictReader(io.StringIO(exporters.to_csv(self.found))))
        self.assertEqual(len(rows), len(self.found))
        self.assertIn("critical", {r["severity"] for r in rows})

    def test_sarif_structure_and_stable_ids(self):
        doc = json.loads(exporters.to_sarif(self.found))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertEqual(len(doc["runs"][0]["results"]), len(self.found))
        self.assertEqual(exporters.to_sarif(self.found), exporters.to_sarif(self.found))

    def test_cef_escaping(self):
        line = exporters.to_cef([Finding("1.2.3.4", "", 80, "high", "a|b=c", "config")])[0]
        self.assertTrue(line.startswith("CEF:0|netscope|"))
        self.assertIn("a\\|b=c", line)
        self.assertIn("|8|src=1.2.3.4", line)

    def test_syslog_udp(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))
        srv.settimeout(3)
        got = []
        t = threading.Thread(target=lambda: got.append(srv.recvfrom(4096)[0]))
        t.start()
        exporters.send_syslog(["CEF:0|x"], f"127.0.0.1:{srv.getsockname()[1]}")
        t.join()
        self.assertIn(b"CEF:0|x", got[0])


class NotifyTests(unittest.TestCase):
    def test_only_new_events_notify(self):
        (a, fa), (b, fb) = scan(4), scan(5)
        ch = compare(a, b, fa, fb)
        self.assertTrue(any("9090" in line for line in relevant(ch, fb)))
        same = compare(b, b, fb, fb)
        self.assertEqual(relevant(same, fb), [])

    def test_channels_and_silence(self):
        (a, fa), (b, fb) = scan(4), scan(5)
        cfg = Config()
        cfg.raw = {"notify": {"webhook_url": "https://hooks.example/x", "smtp_host": "smtp.example", "mail_to": ["x@example.com"], "mail_from": "n@example.com"}}
        posts, mails = [], []
        sent = notify(cfg, fb, compare(a, b, fa, fb), post=lambda u, p: posts.append((u, p)), mail=lambda c, s, body: mails.append(s))
        self.assertEqual(sent, ["slack", "e-posta"])
        self.assertIn("text", posts[0][1])
        self.assertEqual(notify(cfg, fb, compare(b, b, fb, fb), post=lambda *a: 1 / 0, mail=lambda *a: 1 / 0), [])
        self.assertEqual(notify(Config(), fb, None), [])
