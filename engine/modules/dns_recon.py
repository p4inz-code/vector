"""
DNS recon module.
Pulls A, MX, TXT, NS, CNAME records. Flags misconfigs.
"""

import socket
import subprocess
import re
from typing import Callable


def _dig(target: str, rtype: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["nslookup", f"-type={rtype}", target],
            stderr=subprocess.DEVNULL, timeout=8, text=True
        )
        return out.splitlines()
    except Exception:
        return []


def _socket_resolve(target: str) -> list[str]:
    try:
        results = socket.getaddrinfo(target, None)
        return list({r[4][0] for r in results})
    except Exception:
        return []


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    # A record
    ips = _socket_resolve(target)
    if ips:
        detail = "Resolves to: " + ", ".join(ips)
        emit_finding("dns", "info", f"A record — {target}", detail, "")
        findings.append({"module": "dns", "severity": "info", "title": f"A: {target}", "detail": detail, "fix": ""})
    else:
        emit_finding("dns", "medium", "DNS — No A record", f"{target} does not resolve. Domain may not exist or DNS is misconfigured.", "Verify domain registration and DNS zone configuration.")
        findings.append({"module": "dns", "severity": "medium", "title": "No A record", "detail": f"{target} does not resolve.", "fix": "Check DNS zone."})
        return findings

    # MX records via nslookup
    mx_lines = _dig(target, "MX")
    mx_found = [l for l in mx_lines if "mail exchanger" in l.lower() or "MX" in l]
    if mx_found:
        detail = " | ".join(mx_found[:5])
        emit_finding("dns", "info", "MX records found", detail, "")
        findings.append({"module": "dns", "severity": "info", "title": "MX records", "detail": detail, "fix": ""})
    else:
        emit_finding("dns", "low", "No MX records", f"{target} has no mail exchanger records. Could indicate no mail service or misconfiguration.", "Add MX records if email is required.")
        findings.append({"module": "dns", "severity": "low", "title": "No MX records", "detail": "No mail exchangers found.", "fix": "Add MX records if email is required."})

    # TXT records (SPF, DMARC)
    txt_lines = _dig(target, "TXT")
    txt_vals  = [l for l in txt_lines if '"' in l]
    spf_found    = any("v=spf1"   in l for l in txt_vals)
    dmarc_found  = any("v=DMARC1" in l for l in txt_vals)

    if not spf_found:
        emit_finding("dns", "medium", "Missing SPF record",
                     "No SPF TXT record found. Domain is vulnerable to email spoofing.",
                     "Add TXT record: v=spf1 include:your-mail-provider.com ~all")
        findings.append({"module": "dns", "severity": "medium", "title": "No SPF record",
                         "detail": "Email spoofing risk.", "fix": "Add SPF TXT record."})

    if not dmarc_found:
        emit_finding("dns", "medium", "Missing DMARC record",
                     "No DMARC policy found. Domain can be abused for phishing campaigns.",
                     "Add _dmarc TXT record: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com")
        findings.append({"module": "dns", "severity": "medium", "title": "No DMARC record",
                         "detail": "Phishing risk via spoofed emails.", "fix": "Add DMARC TXT record."})

    if spf_found and dmarc_found:
        emit_finding("dns", "info", "SPF + DMARC configured", "Email authentication records are present.", "")

    # NS records
    ns_lines = _dig(target, "NS")
    ns_found = [l for l in ns_lines if "nameserver" in l.lower() or "NS" in l]
    if ns_found:
        detail = " | ".join(ns_found[:4])
        emit_finding("dns", "info", "Nameservers", detail, "")
        findings.append({"module": "dns", "severity": "info", "title": "Nameservers", "detail": detail, "fix": ""})

    return findings
