import struct
import tempfile
import unittest
from pathlib import Path

from netscope import wifi
from netscope.traffic import analyze

S = Path(__file__).resolve().parent.parent / "samples"


class TrafficTests(unittest.TestCase):
    def setUp(self):
        self.r = analyze(str(S / "traffic.pcap"))
        self.msgs = [f.message for f in self.r.findings]

    def test_counts(self):
        self.assertEqual(self.r.packets, 134)
        self.assertEqual(self.r.tls_versions["TLS 1.2"], 40)

    def test_detections(self):
        for needle in ("ARP sahteciliği", "Basic kimlik", "FTP oturumu", "Telnet", "tünelleme", "Port taraması", "TLS 1.0"):
            self.assertTrue(any(needle in m for m in self.msgs), needle)

    def test_pcapng_roundtrip(self):
        frame = b"\xff" * 6 + b"\x00" * 6 + b"\x08\x06" + b"\x00" * 28
        def block(t, body):
            pad = body + b"\x00" * (-len(body) % 4)
            return struct.pack("<II", t, len(pad) + 12) + pad + struct.pack("<I", len(pad) + 12)
        shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
        idb = block(1, struct.pack("<HHI", 1, 0, 65535))
        epb = block(6, struct.pack("<IIIII", 0, 0, 1_000_000, len(frame), len(frame)) + frame)
        with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as f:
            f.write(shb + idb + epb)
        self.assertEqual(analyze(f.name).packets, 1)

    def test_rejects_unknown_format(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"not a capture")
        with self.assertRaises(ValueError):
            analyze(f.name)


class WifiTests(unittest.TestCase):
    def setUp(self):
        self.aps = wifi.parse((S / "wifi.txt").read_text(encoding="utf-8"))

    def test_parse_escaped_bssid(self):
        self.assertEqual(len(self.aps), 8)
        self.assertEqual(self.aps[0].bssid.count(":"), 5)

    def test_findings(self):
        msgs = [f.message for f in wifi.assess(self.aps, ["Kurum-WiFi"])]
        self.assertTrue(any("WEP" in m for m in msgs))
        self.assertTrue(any("evil twin" in m for m in msgs))
        self.assertTrue(any("WPA/TKIP" in m for m in msgs))
