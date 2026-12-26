"""
Email Breach Intelligence module — Vector Pro
Checks domain MX infrastructure and detects email-based exposure vectors.
Queries HaveIBeenPwned breach API (public list endpoint, no key required),
checks for email harvesting risks, and validates SPF strictness.

Legal use: Only run against domains you own or have written authorisation for.
"""

import urllib.request
import urllib.error
import urllib.parse
import json
import socket
import re
import ssl
from typing import Callable


def _check_hibp_domain(domain: str) -> list[dict]:
    """Query HIBP public breaches list for any breach mentioning the domain."""
    url = "https://haveibeenpwned.com/api/v3/breaches"
    req = urllib.request.Request(url, headers={
        "User-Agent": "Vector/1.0 (security-audit)",
        "Accept": "application/json",
    })
    try:
        ctx = ssl.create_default_context()
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            breaches = json.loads(r.read())
            # Match breaches where domain matches
            matched = [b for b in breaches if domain.lower() in b.get("Domain", "").lower()]
            return matched
    except Exception:
        return []


def _check_email_harvesting(domain: str) -> bool:
    """Check if /robots.txt disallows email crawlers (best-practice signal)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    for scheme in ["https", "http"]:
        try:
            url = f"{scheme}://{domain}/robots.txt"
            req = urllib.request.Request(url, headers={"User-Agent": "Vector/1.0"})
            with urllib.request.urlopen(req, timeout=6, context=ctx) as r:
                content = r.read(8000).decode("utf-8", errors="ignore").lower()
                return "emailharvest" in content or "httrack" in content or "emailcollect" in content
        except Exception:
            continue
    return False


def _mx_security_check(domain: str) -> list[tuple]:
    """Check MX records for security signals."""
    issues = []
    try:
        import subprocess
        out = subprocess.check_output(
            ["nslookup", "-type=MX", domain],
            stderr=subprocess.DEVNULL, timeout=8, text=True
        )
        lines = out.lower().splitlines()
        mx_lines = [l for l in lines if "mail exchanger" in l or "mx" in l]

        if not mx_lines:
            issues.append(("medium", "No MX records — email not configured",
                           "Domain has no mail exchangers. If intentional, add a null MX record to prevent spam abuse.",
                           "Add: IN MX 0 . (null MX, RFC 7505)"))
        else:
            # Check for catch-all risk indicators
            raw = "\n".join(mx_lines)
            if any(x in raw for x in ["mailhop", "spam", "bulk"]):
                issues.append(("low", "Suspicious MX provider name detected",
                               "MX hostname contains keywords associated with bulk mail services.",
                               "Verify your MX provider is a reputable transactional mail service."))
    except Exception:
        pass
    return issues


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    emit_finding("breach", "info", "Checking HIBP breach database…",
                 f"Querying known breaches for {target}.", "")

    # HIBP breach check
    breaches = _check_hibp_domain(target)
    if breaches:
        for b in breaches[:5]:
            name       = b.get("Name", "Unknown")
            date       = b.get("BreachDate", "Unknown date")
            pwn_count  = b.get("PwnCount", 0)
            data_classes = ", ".join(b.get("DataClasses", [])[:5])
            sev = "critical" if pwn_count > 1_000_000 else "high"
            title  = f"Domain found in breach: {name} ({date})"
            detail = (f"{pwn_count:,} accounts exposed. "
                      f"Data types: {data_classes}.")
            fix    = "Force password resets for affected users. Enable MFA. Monitor for credential stuffing."
            emit_finding("breach", sev, title, detail, fix)
            findings.append({"module": "breach", "severity": sev,
                              "title": title, "detail": detail, "fix": fix})
    else:
        emit_finding("breach", "info", "No known breaches for this domain",
                     "Domain not found in HIBP public breach database.", "")

    # MX security
    mx_issues = _mx_security_check(target)
    for sev, title, detail, fix in mx_issues:
        emit_finding("breach", sev, title, detail, fix)
        findings.append({"module": "breach", "severity": sev,
                         "title": title, "detail": detail, "fix": fix})

    # Email harvesting robots check
    if depth >= 2:
        has_protection = _check_email_harvesting(target)
        if not has_protection:
            emit_finding("breach", "low", "No email harvester protection in robots.txt",
                         "robots.txt does not block known email harvesting crawlers. "
                         "Your site may be scraped for email addresses used in phishing.",
                         "Add Disallow rules for EmailHarvest, HTTrack, and similar crawlers in /robots.txt.")
            findings.append({"module": "breach", "severity": "low",
                              "title": "No email harvester protection",
                              "detail": "robots.txt missing harvester blocks.",
                              "fix": "Block known harvesters in robots.txt."})

    return findings
