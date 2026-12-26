"""
HTTP security header audit module.
Checks for presence, absence, and misconfiguration of security headers.
"""

import urllib.request
import urllib.error
import ssl
import re
from typing import Callable

REQUIRED_HEADERS = {
    "strict-transport-security": (
        "high",
        "Missing HSTS header",
        "HTTP Strict Transport Security not set. Clients may connect over plain HTTP.",
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
    ),
    "content-security-policy": (
        "medium",
        "Missing Content-Security-Policy",
        "No CSP header. XSS attacks may execute arbitrary scripts.",
        "Add a Content-Security-Policy header restricting script sources."
    ),
    "x-content-type-options": (
        "medium",
        "Missing X-Content-Type-Options",
        "MIME-type sniffing not prevented. Browsers may misinterpret responses.",
        "Add: X-Content-Type-Options: nosniff"
    ),
    "x-frame-options": (
        "medium",
        "Missing X-Frame-Options",
        "Page can be embedded in an iframe. Clickjacking risk.",
        "Add: X-Frame-Options: DENY  (or use CSP frame-ancestors directive)"
    ),
    "referrer-policy": (
        "low",
        "Missing Referrer-Policy",
        "Browser may send full URL in Referer header to third-party sites.",
        "Add: Referrer-Policy: strict-origin-when-cross-origin"
    ),
    "permissions-policy": (
        "low",
        "Missing Permissions-Policy",
        "No feature policy set. Browser APIs (camera, mic, geolocation) not restricted.",
        "Add: Permissions-Policy: geolocation=(), camera=(), microphone=()"
    ),
}

BAD_HEADERS = {
    "x-powered-by": (
        "low",
        "X-Powered-By header exposed",
        "Server is disclosing technology via X-Powered-By. Aids attacker fingerprinting.",
        "Remove the X-Powered-By header in server/framework config."
    ),
    "server": None,  # handled dynamically
}

COOKIE_CHECKS = [
    ("httponly",  "medium", "Cookie missing HttpOnly flag",
     "Cookies without HttpOnly can be accessed via JavaScript (XSS risk).",
     "Set HttpOnly flag on all session cookies."),
    ("secure",    "medium", "Cookie missing Secure flag",
     "Cookies without Secure flag can be transmitted over plain HTTP.",
     "Set Secure flag on all cookies."),
    ("samesite",  "low",    "Cookie missing SameSite attribute",
     "Missing SameSite may expose cookies to CSRF attacks.",
     "Set SameSite=Strict or SameSite=Lax on all cookies."),
]


def _fetch_headers(target: str) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    for scheme in ["https", "http"]:
        url = f"{scheme}://{target}"
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Vector/1.0)"})
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
                return {k.lower(): v for k, v in r.headers.items()}, list(r.headers.get_all("set-cookie") or [])
        except urllib.error.HTTPError as e:
            return {k.lower(): v for k, v in e.headers.items()}, list(e.headers.get_all("set-cookie") or [])
        except Exception:
            continue
    return {}, []


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    headers, cookies = _fetch_headers(target)

    if not headers:
        emit_finding("headers", "low", "Could not fetch HTTP headers",
                     f"Unable to connect to {target}.", "")
        return findings

    # Required headers
    for hdr, (sev, title, detail, fix) in REQUIRED_HEADERS.items():
        if hdr not in headers:
            emit_finding("headers", sev, title, detail, fix)
            findings.append({"module": "headers", "severity": sev,
                              "title": title, "detail": detail, "fix": fix})
        else:
            # Validate HSTS max-age
            if hdr == "strict-transport-security":
                val = headers[hdr]
                m   = re.search(r"max-age=(\d+)", val, re.IGNORECASE)
                if m and int(m.group(1)) < 15552000:
                    emit_finding("headers", "low", "HSTS max-age too short",
                                 f"HSTS max-age is {m.group(1)} seconds (<180 days). Browsers may not enforce it.",
                                 "Set max-age to at least 31536000 (1 year).")
                    findings.append({"module": "headers", "severity": "low",
                                     "title": "HSTS max-age too short", "detail": val,
                                     "fix": "Set max-age=31536000"})

    # Exposed server header
    server_val = headers.get("server", "")
    if server_val and re.search(r"[\d.]", server_val):
        emit_finding("headers", "low", "Server version disclosed",
                     f"Server header reveals version: {server_val}. Aids targeted attacks.",
                     "Configure server to return generic 'Server' value or remove it.")
        findings.append({"module": "headers", "severity": "low",
                         "title": "Server version exposed",
                         "detail": server_val, "fix": "Hide or genericise Server header."})

    # X-Powered-By
    if "x-powered-by" in headers:
        sev, title, detail, fix = BAD_HEADERS["x-powered-by"]
        emit_finding("headers", sev, title,
                     f"Value: {headers['x-powered-by']}. {detail}", fix)
        findings.append({"module": "headers", "severity": sev, "title": title,
                         "detail": headers["x-powered-by"], "fix": fix})

    # Cookie checks
    for cookie_raw in cookies:
        cookie_lower = cookie_raw.lower()
        for flag, sev, title, detail, fix in COOKIE_CHECKS:
            if flag not in cookie_lower:
                short = cookie_raw.split(";")[0][:60]
                emit_finding("headers", sev, title,
                             f"Cookie: {short}… — {detail}", fix)
                findings.append({"module": "headers", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})
                break  # one finding per cookie

    if not findings:
        emit_finding("headers", "info", "HTTP headers look good",
                     "All major security headers are present.", "")

    return findings
