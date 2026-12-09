import contextlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from netscope.cli import main
from netscope.store import Store


@unittest.skipUnless(shutil.which("nmap") and os.environ.get("NETSCOPE_INTEGRATION"), "NETSCOPE_INTEGRATION=1 ve nmap gerekir (yaklaşık 30 sn sürer)")
class RealNmapTests(unittest.TestCase):
    def test_scan_localhost_end_to_end(self):
        d = Path(tempfile.mkdtemp())
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main(["scan", "127.0.0.1", "-p", "quick", "-o", str(d / "s.xml"), "--db", str(d / "h.db")])
        self.assertEqual(code, 0)
        self.assertIn("1 cihaz", out.getvalue())
        self.assertEqual(len(Store(str(d / "h.db")).history()), 1)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(["site", "--db", str(d / "h.db"), "-o", str(d / "site")]), 0)
        self.assertTrue((d / "site/index.html").exists())
