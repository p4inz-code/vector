import os
import sys
import subprocess
import unittest
from unittest.mock import patch

ENGINE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from modules.risk import calculate_risk
from modules import port_scan, whois_info


class TestEngineCore(unittest.TestCase):
    def test_main_rejects_flag_target(self):
        res = subprocess.run(
            [sys.executable, os.path.join(ENGINE_DIR, "main.py"), "--target", "-sV"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue("Invalid target" in res.stdout or "expected one argument" in res.stderr)

    def test_main_rejects_whitespace_target(self):
        res = subprocess.run(
            [sys.executable, os.path.join(ENGINE_DIR, "main.py"), "--target", "example.com --help"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(res.returncode, 0)
        self.assertTrue("Invalid target" in res.stdout or "expected one argument" in res.stderr)

    def test_risk_score_bounds(self):
        self.assertEqual(calculate_risk([]), 0)
        findings = [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
        ]
        score = calculate_risk(findings)
        self.assertGreater(score, 0)
        self.assertLessEqual(score, 100)

    def test_nmap_passes_double_dash_before_target(self):
        with patch("modules.port_scan.subprocess.check_output", return_value="") as mock_co:
            port_scan._nmap_scan("example.com", [80, 443])
            args = mock_co.call_args[0][0]
            self.assertIn("--", args)
            self.assertEqual(args[-1], "example.com")
            self.assertEqual(args[-2], "--")

    def test_whois_passes_double_dash_before_target(self):
        with patch("modules.whois_info.subprocess.check_output", return_value="Domain Name: EXAMPLE.COM") as mock_co:
            out = whois_info._whois_raw("example.com")
            args = mock_co.call_args[0][0]
            self.assertEqual(args, ["whois", "--", "example.com"])
            self.assertIn("EXAMPLE.COM", out)


if __name__ == "__main__":
    unittest.main()
