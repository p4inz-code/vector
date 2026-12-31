"""
Shodan Passive Intelligence Module
Uses Shodan InternetDB (free, no API key) to pull known open ports,
CVEs, and tags for the target IP.
"""
import socket, json, urllib.request, urllib.error
from typing import Callable
from version import USER_AGENT


def _resolve_ip(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except Exception:
        return ""


def _internetdb(ip: str) -> dict:
    """Shodan InternetDB — free, no key, rate-limited"""
    try:
        url = f"https://internetdb.shodan.io/{ip}"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"not_found": True}
        return {}
    except Exception:
        return {}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ip = _resolve_ip(target)

    if not ip:
        emit_finding("shodan_passive", "info", "Could not resolve IP for Shodan lookup", "", "")
        return findings

    emit_finding("shodan_passive", "info",
                 f"Shodan InternetDB lookup for {ip}", "Querying passive intelligence...", "")

    data = _internetdb(ip)

    if data.get("not_found") or not data:
        emit_finding("shodan_passive", "info",
                     f"No Shodan data for {ip}",
                     "IP not indexed in Shodan InternetDB.", "")
        return findings

    # Open ports
    ports = data.get("ports", [])
    if ports:
        emit_finding("shodan_passive", "info",
                     f"Shodan: {len(ports)} open port(s) detected",
                     f"Ports: {', '.join(str(p) for p in sorted(ports))}",
                     "")

    # Hostnames
    hostnames = data.get("hostnames", [])
    if hostnames:
        emit_finding("shodan_passive", "info",
                     f"Shodan: {len(hostnames)} hostname(s)",
                     f"Hostnames: {', '.join(hostnames[:10])}", "")

    # Tags (cloud, vpn, tor, etc.)
    tags = data.get("tags", [])
    if tags:
        emit_finding("shodan_passive", "info",
                     f"Shodan tags: {', '.join(tags)}", "", "")

    # CVEs
    cves = data.get("vulns", [])
    if cves:
        sev = "critical" if len(cves) >= 5 else "high" if len(cves) >= 2 else "medium"
        detail = (f"Shodan has indexed {len(cves)} CVE(s) for {ip}: "
                  f"{', '.join(cves[:8])}")
        fix = "Review each CVE and patch the relevant services immediately."
        emit_finding("shodan_passive", sev,
                     f"Shodan: {len(cves)} known CVE(s) for this IP",
                     detail, fix)
        findings.append({"module": "shodan_passive", "severity": sev,
                          "title": f"{len(cves)} CVEs indexed by Shodan",
                          "detail": detail, "fix": fix})
    else:
        emit_finding("shodan_passive", "info",
                     "Shodan: No CVEs indexed for this IP", "", "")

    return findings
