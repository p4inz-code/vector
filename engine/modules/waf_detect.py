"""
WAF / CDN / Security Layer Detection module — Vector Pro
Fingerprints Web Application Firewalls, CDN providers, DDoS protection layers,
and reverse proxies from headers, cookies, and response behaviour.
Also tests whether the WAF can be trivially bypassed (header injection probes).

Legal use: Only run against targets you own or have written authorisation for.
"""

import urllib.request
import urllib.error
import ssl
import re
from typing import Callable


# ── Signature database ────────────────────────────────────────────────────────
# Format: (header_or_cookie_name, pattern, name, category, security_grade)
# security_grade: A=strong, B=good, C=basic, D=weak/misconfigured
WAF_SIGNATURES = [
    # Headers
    ("server",              r"cloudflare",          "Cloudflare",           "CDN+WAF",     "A"),
    ("server",              r"awselb|aws",          "AWS ALB/CloudFront",   "CDN+WAF",     "A"),
    ("server",              r"AkamaiGHost|akamai",  "Akamai",               "CDN+WAF",     "A"),
    ("server",              r"Sucuri",              "Sucuri WAF",           "WAF",         "A"),
    ("server",              r"nginx",               "Nginx",                "Web Server",  "B"),
    ("server",              r"Apache",              "Apache",               "Web Server",  "B"),
    ("server",              r"Microsoft-IIS",       "IIS",                  "Web Server",  "B"),
    ("x-powered-by",        r"ASP\.NET",            "ASP.NET",              "Framework",   "C"),
    ("x-cache",             r"HIT|MISS",            "Caching Layer",        "CDN",         "B"),
    ("via",                 r"varnish",             "Varnish Cache",        "Cache",       "B"),
    ("x-sucuri-id",         r".*",                  "Sucuri WAF",           "WAF",         "A"),
    ("x-fw-hash",           r".*",                  "Fortinet WAF",         "WAF",         "A"),
    ("x-waf-event-info",    r".*",                  "Barracuda WAF",        "WAF",         "A"),
    ("x-protected-by",      r".*",                  "Custom WAF",           "WAF",         "B"),
    ("x-cdn",               r"Imperva|incapsula",   "Imperva/Incapsula",    "CDN+WAF",     "A"),
    ("x-iinfo",             r".*",                  "Imperva/Incapsula",    "CDN+WAF",     "A"),
    ("x-check-cacheable",   r".*",                  "Fastly CDN",           "CDN",         "B"),
    ("x-fastly-request-id", r".*",                  "Fastly CDN",           "CDN",         "B"),
    ("x-amz-cf-id",         r".*",                  "AWS CloudFront",       "CDN",         "A"),
    ("x-amz-rid",           r".*",                  "AWS",                  "CDN",         "A"),
    ("x-azure-ref",         r".*",                  "Azure Front Door",     "CDN+WAF",     "A"),
    ("cf-ray",              r".*",                  "Cloudflare",           "CDN+WAF",     "A"),
    ("cf-cache-status",     r".*",                  "Cloudflare",           "CDN+WAF",     "A"),
    ("nel",                 r".*",                  "Cloudflare/NEL",       "CDN",         "A"),
    # Cookies
    ("__cfduid",            r".*",                  "Cloudflare",           "CDN+WAF",     "A"),
    ("__cf_bm",             r".*",                  "Cloudflare Bot Mgmt",  "CDN+WAF",     "A"),
    ("incap_ses",           r".*",                  "Imperva/Incapsula",    "CDN+WAF",     "A"),
    ("visid_incap",         r".*",                  "Imperva/Incapsula",    "CDN+WAF",     "A"),
    ("ak_bmsc",             r".*",                  "Akamai Bot Manager",   "CDN+WAF",     "A"),
]

# WAF bypass probe payloads — passive header injection test (read-only, no exploitation)
BYPASS_PROBES = [
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Forwarded-For",  "127.0.0.1"),
    ("X-Remote-IP",      "127.0.0.1"),
    ("X-Remote-Addr",    "127.0.0.1"),
    ("X-Real-IP",        "127.0.0.1"),
]


def _fetch(target: str, ctx: ssl.SSLContext, extra_headers: dict | None = None) -> tuple[dict, list]:
    base = f"https://{target}"
    for scheme in ["https", "http"]:
        url = f"{scheme}://{target}/"
        hdrs = {"User-Agent": "Mozilla/5.0 (Vector/1.0)", "Accept": "*/*"}
        if extra_headers:
            hdrs.update(extra_headers)
        req = urllib.request.Request(url, headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                resp_headers = {k.lower(): v for k, v in r.headers.items()}
                cookies = list(r.headers.get_all("set-cookie") or [])
                return resp_headers, cookies
        except urllib.error.HTTPError as e:
            resp_headers = {k.lower(): v for k, v in e.headers.items()}
            cookies = list(e.headers.get_all("set-cookie") or [])
            return resp_headers, cookies
        except Exception:
            continue
    return {}, []


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings  = []
    detected  = {}

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    headers, cookies = _fetch(target, ctx)
    if not headers:
        emit_finding("waf", "low", "Could not fetch headers for WAF detection",
                     f"Unable to connect to {target}.", "")
        return findings

    cookie_str = " ".join(cookies).lower()

    # Match signatures against headers
    for sig_key, pattern, name, category, grade in WAF_SIGNATURES:
        val = headers.get(sig_key, "")
        # Also check cookies for cookie-based signatures
        if not val and sig_key in ("__cfduid", "__cf_bm", "incap_ses", "visid_incap", "ak_bmsc"):
            val = cookie_str if sig_key.lower() in cookie_str else ""

        if val and re.search(pattern, val, re.IGNORECASE):
            if name not in detected:
                detected[name] = (category, grade)

    if detected:
        for name, (category, grade) in detected.items():
            grade_desc = {"A": "strong", "B": "good", "C": "basic", "D": "weak"}.get(grade, "unknown")
            sev  = "info" if grade in ("A", "B") else "medium"
            title  = f"Detected: {name} ({category})"
            detail = (f"{name} identified via response signatures. "
                      f"Security grade: {grade} ({grade_desc}). "
                      f"Category: {category}.")
            fix = "" if grade in ("A", "B") else f"Verify {name} is correctly configured and up to date."
            emit_finding("waf", sev, title, detail, fix)
            findings.append({"module": "waf", "severity": sev,
                              "title": title, "detail": detail, "fix": fix})
    else:
        emit_finding("waf", "medium", "No WAF or CDN detected",
                     "No Web Application Firewall or CDN signatures found. "
                     "The origin server may be directly exposed to the internet.",
                     "Consider placing the application behind a CDN/WAF like Cloudflare, "
                     "AWS CloudFront, or Akamai for DDoS and application-layer protection.")
        findings.append({"module": "waf", "severity": "medium",
                         "title": "No WAF/CDN detected",
                         "detail": "Origin server appears directly exposed.",
                         "fix": "Add a WAF/CDN layer."})

    # WAF bypass header probe (only in deep scan)
    if depth >= 2:
        emit_finding("waf", "info", "Testing WAF bypass vectors…",
                     "Sending IP-spoofing headers to test if WAF can be confused.", "")

        baseline_status = None
        bypass_success  = []

        # Baseline request
        req0 = urllib.request.Request(f"https://{target}/", headers={"User-Agent": "Vector/1.0"})
        try:
            with urllib.request.urlopen(req0, timeout=8, context=ctx) as r:
                baseline_status = r.status
        except urllib.error.HTTPError as e:
            baseline_status = e.code
        except Exception:
            pass

        for hdr_name, hdr_val in BYPASS_PROBES:
            probe_hdrs, probe_status = _fetch(target, ctx, extra_headers={hdr_name: hdr_val})
            if not probe_hdrs or baseline_status is None:
                continue
            # Only flag bypass if blocked baseline (401/403/406/429) flips to success (2xx/3xx)
            if baseline_status in (401, 403, 406, 429) and 200 <= probe_status < 400:
                bypass_success.append(hdr_name)

        if bypass_success:
            title  = f"WAF may trust injected IP headers: {', '.join(bypass_success)}"
            detail = (f"Server returned different responses when {', '.join(bypass_success)} headers "
                      f"were injected with 127.0.0.1. WAF or rate-limiter may be bypassable via IP spoofing.")
            fix    = ("Configure the WAF/proxy to only trust X-Forwarded-For from known upstream IPs. "
                      "Do not trust client-supplied remote-addr headers.")
            emit_finding("waf", "high", title, detail, fix)
            findings.append({"module": "waf", "severity": "high",
                              "title": title, "detail": detail, "fix": fix})
        else:
            emit_finding("waf", "info", "WAF bypass probes did not alter server behaviour",
                         "IP-injection headers had no detectable effect.", "")

    return findings
