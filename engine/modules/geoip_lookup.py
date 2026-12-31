"""
GeoIP & ASN Intelligence Module
Resolves target IP and pulls geolocation, ASN, and hosting provider info.
Useful for understanding target infrastructure and identifying cloud/CDN.
"""
import socket, json, urllib.request, urllib.error
from typing import Callable
from version import USER_AGENT


def _resolve_ip(target: str) -> str:
    try:
        return socket.gethostbyname(target)
    except Exception:
        return ""


def _ipapi(ip: str) -> dict:
    """Query ip-api.com (free, no key required, up to 45 req/min)"""
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,hosting"
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8) as r:
            return json.loads(r.read())
    except Exception:
        return {}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ip = _resolve_ip(target)

    if not ip:
        emit_finding("geoip_lookup", "low", "Could not resolve target IP",
                     f"{target} did not resolve to an IP address.", "")
        return findings

    emit_finding("geoip_lookup", "info", f"Target IP: {ip}", f"{target} → {ip}", "")

    data = _ipapi(ip)
    if data.get("status") != "success":
        emit_finding("geoip_lookup", "info", "GeoIP lookup unavailable", "", "")
        return findings

    country  = data.get("country", "Unknown")
    region   = data.get("regionName", "")
    city     = data.get("city", "")
    isp      = data.get("isp", "Unknown")
    org      = data.get("org", "")
    asn      = data.get("as", "")
    hosting  = data.get("hosting", False)

    location_str = ", ".join(filter(None, [city, region, country]))
    emit_finding("geoip_lookup", "info",
                 f"Location: {location_str}",
                 f"IP {ip} located in {location_str}. ISP: {isp}", "")

    emit_finding("geoip_lookup", "info",
                 f"ASN / Org: {asn}",
                 f"Organisation: {org}\nASN: {asn}", "")

    if hosting:
        emit_finding("geoip_lookup", "info",
                     "Hosted on commercial hosting / cloud",
                     f"{ip} is registered as a hosting/datacenter IP. "
                     "This indicates cloud hosting, CDN, or VPS — not a residential connection.", "")

    # Flag if target is in a high-risk jurisdiction for data residency
    high_risk = ["Russia", "China", "North Korea", "Iran", "Belarus"]
    if any(c in country for c in high_risk):
        emit_finding("geoip_lookup", "medium",
                     f"Server located in {country}",
                     f"Infrastructure in {country} may have data sovereignty and legal implications "
                     "depending on your organisation's compliance requirements.",
                     "Verify compliance requirements for data hosted in this jurisdiction.")
        findings.append({"module": "geoip_lookup", "severity": "medium",
                          "title": f"Server in {country}",
                          "detail": "Data sovereignty concern.",
                          "fix": "Review compliance requirements."})

    return findings
