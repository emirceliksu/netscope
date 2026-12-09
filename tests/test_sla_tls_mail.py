import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime
from pathlib import Path

from netscope import maildns, sla, tlscheck
from netscope.model import Host, Port, Scan
from netscope.store import Store

S = Path(__file__).resolve().parent.parent / "samples"


class SlaTests(unittest.TestCase):
    def test_lifecycle_from_samples(self):
        st = Store(tempfile.mkdtemp() + "/s.db")
        for i in range(1, 6):
            st.add_file(str(S / f"scan-{i}.xml"))
        s = sla.track(st.iter_scans())
        self.assertEqual(len(s.open()) + len(s.resolved()), len(s.lives))
        self.assertTrue(any("MS17-010" in x.finding.message for x in s.resolved()))
        self.assertEqual(s.mttr("critical"), 21)     # MS17-010: 11-01'de görüldü, 11-22'de yoktu
        self.assertTrue(all(x.finding.severity in ("critical", "high") for x in s.breaches()[:3]))

    def test_reopened_finding_is_a_new_life(self):
        def scan(day, ports):
            return Scan(when=datetime(2025, 1, day), hosts=[Host("10.0.0.1", ports=[Port(p) for p in ports])])
        s = sla.track([scan(1, [23]), scan(8, []), scan(15, [23])])
        self.assertEqual(len(s.lives), 2)
        self.assertEqual(s.lives[0].closed, datetime(2025, 1, 8))
        self.assertIsNone(s.lives[1].closed)


class TlsTests(unittest.TestCase):
    def test_findings_mapping(self):
        rs = [tlscheck.Result("a", 443, error="expired"), tlscheck.Result("b", 443, error="self-signed"),
              tlscheck.Result("c", 443, days_left=10, version="TLSv1"), tlscheck.Result("d", 443, days_left=300, version="TLSv1.3")]
        msgs = [f.message for f in tlscheck.findings(rs)]
        self.assertEqual(len(msgs), 4)
        self.assertTrue(any("dolmuş" in m for m in msgs))
        self.assertTrue(any("Kendinden imzalı" in m for m in msgs))

    def test_live_self_signed_server(self):
        d = Path(tempfile.mkdtemp())
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"),
                        "-days", "30", "-subj", "/CN=localhost"], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(d / "c.pem", d / "k.pem")
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(5)

        def serve():
            for _ in range(2):
                try:
                    conn, _ = srv.accept()
                    with ctx.wrap_socket(conn, server_side=True):
                        pass
                except (OSError, ssl.SSLError):
                    pass
        t = threading.Thread(target=serve, daemon=True)
        t.start()
        r = tlscheck.check("127.0.0.1", srv.getsockname()[1])
        t.join(5)
        self.assertEqual(r.error, "self-signed")
        self.assertTrue(r.version.startswith("TLSv1."))

    def test_unreachable(self):
        self.assertEqual(tlscheck.check("127.0.0.1", 1, timeout=1).error, "unreachable")

    def test_targets(self):
        scan = Scan(hosts=[Host("1.1.1.1", ports=[Port(443, service="https"), Port(22)])])
        self.assertEqual(tlscheck.targets(scan), [("1.1.1.1", 443, "")])


class MailTests(unittest.TestCase):
    def audit(self, records):
        return [f.message for f in maildns.audit("example.com", lambda n: records.get(n, []))]

    def test_missing_everything(self):
        msgs = self.audit({})
        self.assertTrue(any("SPF kaydı yok" in m for m in msgs))
        self.assertTrue(any("DMARC kaydı yok" in m for m in msgs))

    def test_good_config_is_quiet(self):
        msgs = self.audit({"example.com": ["v=spf1 include:_spf.google.com -all"],
                           "_dmarc.example.com": ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
                           "google._domainkey.example.com": ["v=DKIM1; k=rsa; p=AAA"]})
        self.assertEqual(msgs, [])

    def test_weak_spf_and_dmarc(self):
        msgs = self.audit({"example.com": ["v=spf1 +all"], "_dmarc.example.com": ["v=DMARC1; p=none"],
                           "default._domainkey.example.com": ["x"]})
        self.assertTrue(any("+all" in m for m in msgs))
        self.assertTrue(any("'none'" in m for m in msgs))
