"""
DNS Zone Transfer Module
Tests if authoritative nameservers allow zone transfers (AXFR).
A misconfigured zone transfer exposes the entire DNS zone to anyone.
"""
import subprocess, re, socket
from typing import Callable

def _get_ns_records(domain: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=NS", domain],
            stderr=subprocess.DEVNULL, timeout=8, text=True
        )
        ns = re.findall(r"nameserver\s*=\s*(.+)", out, re.IGNORECASE)
        return [n.strip().rstrip(".") for n in ns
                if re.fullmatch(r"[A-Za-z0-9.-]{1,253}", n.strip().rstrip(".")) and not n.strip().startswith("-")]
    except Exception:
        return []

def _test_axfr(domain: str, ns: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=AXFR", domain, ns],
            stderr=subprocess.DEVNULL, timeout=12, text=True
        )
        lines = out.splitlines()
        # AXFR success usually returns more than 5 lines
        if len(lines) > 5 and any(c in out for c in ["Address:", "Name:", "MX", "A\t"]):
            return lines
        return []
    except Exception:
        return []

def _dig_axfr(domain: str, ns: str) -> list[str]:
    """Try dig if available"""
    try:
        out = subprocess.check_output(
            ["dig", "AXFR", domain, f"@{ns}"],
            stderr=subprocess.DEVNULL, timeout=12, text=True
        )
        if "Transfer failed" in out or "connection refused" in out.lower():
            return []
        records = [l for l in out.splitlines() if l and not l.startswith(";")]
        return records if len(records) > 3 else []
    except FileNotFoundError:
        return []
    except Exception:
        return []

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ns_list  = _get_ns_records(target)

    if not ns_list:
        emit_finding("zone_transfer", "info",
                     "No nameservers found for zone transfer test",
                     f"Could not retrieve NS records for {target}.", "")
        return findings

    emit_finding("zone_transfer", "info",
                 f"Nameservers found: {', '.join(ns_list[:4])}",
                 f"{len(ns_list)} nameserver(s) will be tested.", "")

    for ns in ns_list[:4]:
        ns_ip = ns
        try:
            ns_ip = socket.gethostbyname(ns)
        except Exception:
            pass

        # Try dig first, fall back to nslookup
        records = _dig_axfr(target, ns) or _test_axfr(target, ns)

        if records:
            sample = "\n".join(records[:10])
            emit_finding("zone_transfer", "critical",
                         f"Zone transfer allowed by {ns}",
                         f"Nameserver {ns} ({ns_ip}) returned {len(records)} records. "
                         f"Full DNS zone is exposed. Sample:\n{sample}",
                         f"Disable AXFR on {ns}. Restrict zone transfers to authoritative secondaries only. "
                         "Add ACL: allow-transfer {{ none; }}; in BIND config.")
            findings.append({"module": "zone_transfer", "severity": "critical",
                              "title": f"Zone transfer allowed: {ns}",
                              "detail": f"{len(records)} records exposed. {sample[:200]}",
                              "fix": "Disable AXFR. Restrict allow-transfer in DNS config."})
        else:
            emit_finding("zone_transfer", "info",
                         f"Zone transfer denied by {ns}",
                         f"AXFR refused — correctly configured.", "")

    return findings
