import unittest
from datetime import datetime

from netscope.checks import script_findings
from netscope.model import Host, Port
from netscope.vulns import cve_findings, severity_for


class ChecksTests(unittest.TestCase):
    def test_cve_extraction_and_severity(self):
        p = Port(22, service="ssh", product="OpenSSH", version="8.9", scripts={"vulners": "\n\tCVE-2023-38408\t9.8\turl\n\tCVE-2023-48795\t5.9\turl"})
        found = cve_findings(Host("10.0.0.1", ports=[p]))
        self.assertEqual([f.severity for f in found], ["critical", "medium"])
        self.assertEqual(severity_for(7.0), "high")
        self.assertEqual(severity_for(3.0), "low")

    def test_smb_signing_and_ms17(self):
        h = Host("10.0.0.2", ports=[Port(445)], host_scripts={"smb-security-mode": "message_signing: disabled", "smb-vuln-ms17-010": "State: VULNERABLE"})
        msgs = [f.message for f in script_findings(h)]
        self.assertTrue(any("SMB imzalama" in m for m in msgs))
        self.assertTrue(any("MS17-010" in m for m in msgs))

    def test_not_vulnerable_is_ignored(self):
        h = Host("10.0.0.2", ports=[Port(445)], host_scripts={"smb-vuln-ms17-010": "NOT VULNERABLE"})
        self.assertFalse(any("MS17" in f.message for f in script_findings(h)))

    def test_cert_expiry_uses_scan_time(self):
        p = Port(443, scripts={"ssl-cert": "Not valid after:  2025-12-20T10:00:00"})
        h = Host("10.0.0.3", ports=[p])
        soon = script_findings(h, datetime(2025, 12, 1))
        later = script_findings(h, datetime(2025, 6, 1))
        self.assertTrue(any("bitiyor" in f.message for f in soon))
        self.assertFalse(any("sertifika" in f.message.lower() for f in later))

    def test_anonymous_ftp(self):
        p = Port(21, scripts={"ftp-anon": "Anonymous FTP login allowed (FTP code 230)"})
        self.assertTrue(any("Anonim FTP" in f.message for f in script_findings(Host("10.0.0.4", ports=[p]))))
