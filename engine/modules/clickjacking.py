"""
Clickjacking & UI Redress Module
Checks if the target can be framed and tests CSP frame-ancestors.
"""
import urllib.request, urllib.error, ssl, re
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

def _fetch_headers(target: str) -> dict:
    for scheme in ["https", "http"]:
        try:
            req = urllib.request.Request(
                f"{scheme}://{target}",
                headers={"User-Agent": "Mozilla/5.0 (Vector/2.0)"}
            )
            with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
                return {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return {k.lower(): v for k, v in e.headers.items()}
        except Exception:
            continue
    return {}

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    headers  = _fetch_headers(target)

    if not headers:
        emit_finding("clickjacking", "low", "Could not fetch headers for clickjacking check",
                     f"Unable to connect to {target}.", "")
        return findings

    xfo = headers.get("x-frame-options", "")
    csp = headers.get("content-security-policy", "")

    # Check X-Frame-Options
    has_xfo_deny    = "DENY"       in xfo.upper()
    has_xfo_same    = "SAMEORIGIN" in xfo.upper()
    has_csp_frame   = "frame-ancestors" in csp.lower()
    csp_wildcard    = bool(re.search(r"frame-ancestors\s+\*", csp, re.IGNORECASE))

    if not xfo and not has_csp_frame:
        emit_finding("clickjacking", "high",
                     "Clickjacking — no frame protection",
                     f"{target} has neither X-Frame-Options nor CSP frame-ancestors. "
                     "The page can be embedded in an attacker-controlled iframe to trick users.",
                     "Add: X-Frame-Options: DENY  OR  Content-Security-Policy: frame-ancestors 'none'")
        findings.append({"module": "clickjacking", "severity": "high",
                         "title": "No clickjacking protection",
                         "detail": "Missing X-Frame-Options and CSP frame-ancestors.",
                         "fix": "Add X-Frame-Options: DENY"})

    elif xfo and not has_xfo_deny and not has_xfo_same:
        emit_finding("clickjacking", "medium",
                     "X-Frame-Options misconfigured",
                     f"X-Frame-Options value is '{xfo}' — not a valid directive. "
                     "Browsers may ignore it.",
                     "Use DENY or SAMEORIGIN as the value.")
        findings.append({"module": "clickjacking", "severity": "medium",
                         "title": "X-Frame-Options invalid value",
                         "detail": f"Value: {xfo}", "fix": "Use DENY or SAMEORIGIN."})

    elif has_csp_frame and csp_wildcard:
        emit_finding("clickjacking", "high",
                     "CSP frame-ancestors set to wildcard (*)",
                     "frame-ancestors * allows any origin to embed the page — provides no protection.",
                     "Change to: frame-ancestors 'none' or frame-ancestors 'self'")
        findings.append({"module": "clickjacking", "severity": "high",
                         "title": "CSP frame-ancestors: *",
                         "detail": "Wildcard allows embedding from any origin.",
                         "fix": "Set frame-ancestors 'none'"})
    else:
        detail = []
        if xfo:        detail.append(f"X-Frame-Options: {xfo}")
        if has_csp_frame: detail.append("CSP frame-ancestors configured")
        emit_finding("clickjacking", "info", "Clickjacking protection present",
                     " | ".join(detail), "")

    return findings
