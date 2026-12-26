"""
WHOIS lookup module.
Uses whois CLI or python-whois fallback.
Flags expiring domains and privacy-hidden registrars.
"""

import subprocess
import re
from typing import Callable
from datetime import datetime, timezone


def _whois_raw(target: str) -> str:
    try:
        return subprocess.check_output(
            ["whois", "--", target], stderr=subprocess.DEVNULL, timeout=12, text=True
        )
    except FileNotFoundError:
        pass
    try:
        import whois as pywhois
        w = pywhois.whois(target)
        return str(w)
    except Exception:
        return ""


def _extract(raw: str, keys: list[str]) -> str:
    for key in keys:
        m = re.search(rf"{re.escape(key)}[:\s]+(.+)", raw, re.IGNORECASE)
        if m:
            return m.group(1).strip()
    return "—"


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    raw = _whois_raw(target)

    if not raw:
        emit_finding("whois", "low", "WHOIS unavailable",
                     "Could not retrieve WHOIS data. whois tool may not be installed.",
                     "Install whois: winget install --id MSYS2.MSYS2 or use WSL.")
        return findings

    registrar   = _extract(raw, ["Registrar", "registrar"])
    created     = _extract(raw, ["Creation Date", "created", "Domain Registration Date"])
    expires     = _extract(raw, ["Expiry Date", "Expiration Date", "Registry Expiry Date", "expires"])
    nameservers = _extract(raw, ["Name Server", "nserver"])
    registrant  = _extract(raw, ["Registrant Organization", "Registrant Name", "org"])

    summary = (
        f"Registrar: {registrar}\n"
        f"Created: {created}\n"
        f"Expires: {expires}\n"
        f"Registrant: {registrant}\n"
        f"Nameservers: {nameservers}"
    )
    emit_finding("whois", "info", f"WHOIS — {target}", summary, "")
    findings.append({"module": "whois", "severity": "info", "title": f"WHOIS: {target}", "detail": summary, "fix": ""})

    # Flag expiry within 60 days
    for fmt in ["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d", "%d-%b-%Y", "%Y-%m-%dT%H:%M:%S"]:
        try:
            exp_dt = datetime.strptime(expires.split("T")[0][:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            days   = (exp_dt - datetime.now(timezone.utc)).days
            if 0 < days < 60:
                emit_finding("whois", "high", f"Domain expires in {days} days",
                             f"Domain {target} expires {expires}. Risk of expiry takeover.",
                             "Renew domain immediately to prevent hijacking.")
                findings.append({"module": "whois", "severity": "high",
                                  "title": f"Domain expires in {days} days", "detail": expires,
                                  "fix": "Renew domain immediately."})
            break
        except Exception:
            continue

    # Privacy-protected registrant is notable info
    if any(x in registrant.lower() for x in ["privacy", "redacted", "protected", "whoisguard"]):
        emit_finding("whois", "info", "Registrant privacy enabled",
                     "Registrant details are hidden behind a privacy service.", "")

    return findings
