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


def _rdap_fallback(target: str) -> tuple[str, str, str, str, str]:
    try:
        import requests
        r = requests.get(f"https://rdap.org/domain/{target}", timeout=6)
        if not r.ok:
            return ("—", "—", "—", "—", "—")
        data = r.json()
        registrar = "—"
        for ent in data.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vcard = ent.get("vcardArray", [None, []])[1]
                for item in vcard:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        registrar = str(item[3])
                        break
        created = expires = "—"
        for ev in data.get("events", []):
            act = ev.get("eventAction", "")
            if act == "registration":
                created = ev.get("eventDate", "—")
            elif act == "expiration":
                expires = ev.get("eventDate", "—")
        ns_list = [n.get("ldhName", "") for n in data.get("nameservers", []) if n.get("ldhName")]
        nameservers = ", ".join(ns_list[:4]) if ns_list else "—"
        return (registrar, created, expires, nameservers, "Redacted / RDAP")
    except Exception:
        return ("—", "—", "—", "—", "—")


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    raw = _whois_raw(target)

    registrar   = _extract(raw, ["Registrar", "registrar"]) if raw else "—"
    created     = _extract(raw, ["Creation Date", "created", "Domain Registration Date"]) if raw else "—"
    expires     = _extract(raw, ["Expiry Date", "Expiration Date", "Registry Expiry Date", "expires"]) if raw else "—"
    nameservers = _extract(raw, ["Name Server", "nserver"]) if raw else "—"
    registrant  = _extract(raw, ["Registrant Organization", "Registrant Name", "org"]) if raw else "—"

    if registrar == "—" and created == "—" and expires == "—":
        r_reg, r_cre, r_exp, r_ns, r_own = _rdap_fallback(target)
        if r_reg != "—" or r_cre != "—" or r_exp != "—" or r_ns != "—":
            registrar, created, expires, nameservers, registrant = r_reg, r_cre, r_exp, r_ns, r_own

    if not raw and registrar == "—" and created == "—" and expires == "—":
        emit_finding("whois", "low", "WHOIS unavailable",
                     "Could not retrieve WHOIS or RDAP data for this target.",
                     "Check domain TLD or network connectivity.")
        return findings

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
