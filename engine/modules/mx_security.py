"""
Email / MX Security Module
Deep analysis of SPF, DMARC, DKIM, MX configuration.
"""
import subprocess, re, socket
from typing import Callable

from net_guard import safe_get
from version import USER_AGENT

def _dig(domain: str, rtype: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["nslookup", f"-type={rtype}", domain],
            stderr=subprocess.DEVNULL, timeout=8, text=True
        )
        return out.splitlines()
    except Exception:
        return []

def _txt_records(domain: str) -> list[str]:
    lines = _dig(domain, "TXT")
    return [l for l in lines if '"' in l]

def _spf_analysis(records: list[str]) -> tuple[str, str, str, str]:
    spf = next((r for r in records if "v=spf1" in r.lower()), "")
    if not spf:
        return ("high",
                "No SPF record",
                "Domain has no SPF record. Anyone can send email claiming to be from this domain.",
                "Add TXT record: v=spf1 include:mail-provider.com ~all")

    if "+all" in spf:
        return ("critical",
                "SPF record allows all senders (+all)",
                "SPF ends with +all which means ANY server can send mail for this domain. Completely ineffective.",
                "Change +all to -all (hard fail) or ~all (soft fail).")

    if "?all" in spf:
        return ("medium",
                "SPF uses neutral policy (?all)",
                "?all means receiving servers take no action on SPF failure. Provides no protection.",
                "Change to ~all (soft fail) or -all (hard fail).")

    qualifier = "-all" if "-all" in spf else ("~all" if "~all" in spf else "unknown")
    return ("info",
            f"SPF configured ({qualifier})",
            f"SPF record: {spf[:120]}", "")

def _dmarc_analysis(domain: str) -> tuple[str, str, str, str]:
    records = _txt_records(f"_dmarc.{domain}")
    dmarc   = next((r for r in records if "v=dmarc1" in r.lower()), "")

    if not dmarc:
        return ("high",
                "No DMARC record",
                "No DMARC policy. Domain can be spoofed for phishing without receivers quarantining messages.",
                "Add _dmarc TXT record: v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com")

    if "p=none" in dmarc.lower():
        return ("medium",
                "DMARC policy is none (monitoring only)",
                "DMARC p=none means no action is taken on failures. Only monitoring. No protection.",
                "Upgrade to p=quarantine then p=reject once comfortable with reports.")

    if "p=quarantine" in dmarc.lower():
        return ("low",
                "DMARC policy is quarantine",
                "DMARC set to quarantine. Good — failing emails go to spam. Consider upgrading to reject.",
                "Consider upgrading to p=reject for full protection.")

    if "p=reject" in dmarc.lower():
        return ("info", "DMARC policy is reject (full protection)",
                f"DMARC: {dmarc[:120]}", "")

    return ("low", "DMARC configured (unknown policy)", dmarc[:120], "")

def _dkim_check(domain: str) -> tuple[str, str]:
    selectors = ["default", "google", "k1", "mail", "smtp", "selector1", "selector2", "dkim"]
    for sel in selectors:
        lines = _txt_records(f"{sel}._domainkey.{domain}")
        if any("v=dkim1" in l.lower() for l in lines):
            return ("info", f"DKIM found (selector: {sel})")
    return ("low", "No DKIM found on common selectors")

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    txt_records = _txt_records(target)

    # SPF
    sev, title, detail, fix = _spf_analysis(txt_records)
    emit_finding("mx_security", sev, title, detail, fix)
    if sev not in ("info",):
        findings.append({"module": "mx_security", "severity": sev,
                          "title": title, "detail": detail, "fix": fix})

    # DMARC
    sev, title, detail, fix = _dmarc_analysis(target)
    emit_finding("mx_security", sev, title, detail, fix)
    if sev not in ("info",):
        findings.append({"module": "mx_security", "severity": sev,
                          "title": title, "detail": detail, "fix": fix})

    # DKIM
    dkim_sev, dkim_msg = _dkim_check(target)
    emit_finding("mx_security", dkim_sev, dkim_msg, "", "Add DKIM signing to your mail server." if dkim_sev != "info" else "")
    if dkim_sev != "info":
        findings.append({"module": "mx_security", "severity": dkim_sev,
                          "title": dkim_msg, "detail": "DKIM not found on common selectors.",
                          "fix": "Configure DKIM signing on your email provider."})

    # MX records
    mx_lines = _dig(target, "MX")
    mx = [l for l in mx_lines if "mail exchanger" in l.lower()]
    if mx:
        emit_finding("mx_security", "info", f"MX records ({len(mx)} found)",
                     " | ".join(mx[:3]), "")
    else:
        emit_finding("mx_security", "low", "No MX records", "Domain has no mail server configured.", "")

    # MTA-STS (_mta-sts.<domain> TXT + policy)
    mta_txt = _txt_records(f"_mta-sts.{target}")
    if any("v=stsv1" in r.lower() for r in mta_txt):
        pol = safe_get(
            f"https://mta-sts.{target}/.well-known/mta-sts.txt",
            timeout=5.0,
            max_bytes=16384,
            headers={"User-Agent": USER_AGENT},
        )
        mode_hint = "enforce" if (pol and "mode: enforce" in pol.text.lower()) else "testing/configured"
        emit_finding("mx_security", "info", f"MTA-STS configured ({mode_hint})",
                     " | ".join(mta_txt[:2]), "")
    else:
        emit_finding("mx_security", "low", "No MTA-STS policy (_mta-sts)",
                     "Missing _mta-sts TXT record allows SMTP TLS downgrade on inbound mail delivery.",
                     "Publish _mta-sts TXT (v=STSv1) and https://mta-sts.<domain>/.well-known/mta-sts.txt.")
        findings.append({"module": "mx_security", "severity": "low",
                          "title": "No MTA-STS policy",
                          "detail": "Inbound SMTP transport downgrade risk.",
                          "fix": "Deploy MTA-STS policy."})

    # TLSRPT (_smtp._tls.<domain> TXT)
    tlsrpt = _txt_records(f"_smtp._tls.{target}")
    if any("v=tlsrptv1" in r.lower() for r in tlsrpt):
        emit_finding("mx_security", "info", "SMTP TLS Reporting (TLSRPT) configured",
                     " | ".join(tlsrpt[:2]), "")
    else:
        emit_finding("mx_security", "info", "No SMTP TLSRPT record (_smtp._tls)",
                     "Publishing v=TLSRPTv1 enables visibility into external mail TLS delivery failures.", "")

    # BIMI (default._bimi.<domain> TXT)
    bimi = _txt_records(f"default._bimi.{target}")
    if any("v=bimi1" in r.lower() for r in bimi):
        emit_finding("mx_security", "info", "BIMI record present (default._bimi)",
                     " | ".join(bimi[:2]), "")

    return findings
