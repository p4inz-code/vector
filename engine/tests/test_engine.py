import os
import sys
import subprocess
import unittest
from unittest.mock import patch

ENGINE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ENGINE_DIR not in sys.path:
    sys.path.insert(0, ENGINE_DIR)

from modules.risk import calculate_risk
from modules import port_scan, whois_info, wayback, js_secrets, cloud_enum, origin_intel, asn_bgp, wellknown_oidc, dns_recon, mx_security
import net_guard
import version as engine_version
import main as engine_main


class _FakeResp:
    def __init__(self, url="https://example.com", status=200, text="", headers=None):
        self.url = url
        self.status_code = status
        self.text = text
        self.content = text.encode("utf-8")
        self.headers = headers or {}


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

    def test_redirect_ssrf_blocks_loopback_and_metadata(self):
        self.assertTrue(engine_main._is_blocked_redirect_host("http://127.0.0.1/admin"))
        self.assertTrue(engine_main._is_blocked_redirect_host("http://169.254.169.254/latest/meta-data/"))
        self.assertTrue(engine_main._is_blocked_redirect_host("http://localhost:8080/"))
        self.assertTrue(net_guard.is_blocked_url("http://10.0.0.5/internal"))
        with patch("net_guard.socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 0))]):
            self.assertFalse(engine_main._is_blocked_redirect_host("https://example.com/login"))

    def test_engine_module_count_and_version_sync(self):
        self.assertEqual(len(engine_main.MODULE_MAP), 36)
        root_ver = os.path.abspath(os.path.join(ENGINE_DIR, "..", "VERSION"))
        with open(root_ver, "r", encoding="utf-8") as fh:
            self.assertEqual(engine_version.__version__, fh.read().strip())

    def test_js_secrets_masks_exposed_key(self):
        emitted = []
        snap = type("Snap", (), {
            "base_url": "https://example.com",
            "html": '<script src="/app.js"></script>',
            "headers": {}, "title": "Example", "body_hash": "x", "status_code": 200
        })()
        ctx = type("Ctx", (), {"allow_private": False, "get_root": lambda self: snap})()
        fake_js = 'const cfg = { key: "AKIAIOSFODNN7EXAMPLE" };'

        def fake_safe_get(url, **kwargs):
            if url.endswith(".map"):
                return _FakeResp(url, 404, "")
            return _FakeResp(url, 200, fake_js)

        with patch("modules.js_secrets.get_context", return_value=ctx), \
             patch("modules.js_secrets.safe_get", side_effect=fake_safe_get):
            out = js_secrets.run("example.com", 1, lambda *a: emitted.append(a))

        self.assertTrue(any(f["severity"] == "high" for f in out))
        joined = " ".join(str(x) for x in emitted)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", joined)
        self.assertIn("AKIA••••MPLE", joined)

    def test_wayback_flags_archived_sensitive_paths(self):
        emitted = []
        cdx = '[["original","statuscode","mimetype"],["https://example.com/.env","200","text/plain"],["https://example.com/swagger.json","200","application/json"]]'
        with patch("modules.wayback.safe_get", return_value=_FakeResp(text=cdx)):
            out = wayback.run("example.com", 1, lambda *a: emitted.append(a))
        self.assertTrue(any(f["severity"] == "high" for f in out))
        self.assertTrue(any(f["severity"] == "medium" for f in out))

    def test_origin_intel_ignores_private_spf_ips(self):
        emitted = []
        snap = type("Snap", (), {"headers": {}, "title": "Example", "html": "hello" * 60})()
        ctx = type("Ctx", (), {"allow_private": False, "get_root": lambda self: snap, "get_ips": lambda self: ["104.21.16.1"]})()
        with patch("modules.origin_intel.get_context", return_value=ctx), \
             patch("modules.origin_intel.subprocess.check_output", return_value='text = "v=spf1 ip4:169.254.169.254 ip4:127.0.0.1 ~all"'):
            out = origin_intel.run("example.com", 1, lambda *a: emitted.append(a))
        self.assertEqual(out, [])

    def test_asn_bgp_flags_invalid_rpki(self):
        emitted = []
        ctx = type("Ctx", (), {"allow_private": False, "get_ips": lambda self: ["93.184.216.34"]})()
        def fake_ripe(ep, res):
            if ep == "network-info":
                return {"asns": ["15133"], "prefix": "93.184.216.0/24"}
            if ep == "rpki-validation":
                return {"status": "invalid"}
            return {"neighbour_counts": {"left": 2, "right": 4}}

        with patch("modules.asn_bgp.get_context", return_value=ctx), \
             patch("modules.asn_bgp._ripestat", side_effect=fake_ripe):
            out = asn_bgp.run("example.com", 1, lambda *a: emitted.append(a))
        self.assertTrue(any("RPKI ROA invalid" in f["title"] for f in out))

    def test_dns_caa_and_mx_mta_sts(self):
        emitted = []
        with patch("modules.dns_recon._socket_resolve", return_value=["93.184.216.34"]), \
             patch("modules.dns_recon._dig", return_value=[]), \
             patch("modules.dns_recon._doh_answers", return_value=[]):
            out = dns_recon.run("example.com", 1, lambda *a: emitted.append(a))
        self.assertTrue(any("Missing CAA record" in f["title"] for f in out))

        emitted_mx = []
        with patch("modules.mx_security._dig", return_value=[]):
            out_mx = mx_security.run("example.com", 1, lambda *a: emitted_mx.append(a))
        self.assertTrue(any("No MTA-STS policy" in f["title"] for f in out_mx))


if __name__ == "__main__":
    unittest.main()
