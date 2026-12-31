"""
ASN, BGP Prefix & RPKI Route Origin Validation Module (Keyless).
Uses RIPEstat public REST APIs to check announced prefixes, RPKI ROA validity, and AS peers.
"""
from __future__ import annotations

import json
from typing import Callable

from context import get_context
from net_guard import is_global_ip, safe_get
from version import USER_AGENT


def _ripestat(endpoint: str, resource: str) -> dict:
    url = f"https://stat.ripe.net/data/{endpoint}/data.json?resource={resource}"
    resp = safe_get(url, timeout=8.0, max_bytes=524_288, headers={"User-Agent": USER_AGENT})
    if resp is None or resp.status_code != 200:
        return {}
    try:
        return json.loads(resp.text).get("data", {}) or {}
    except Exception:
        return {}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ctx = get_context(target)
    if ctx.allow_private:
        emit_finding("asn_bgp", "info", "ASN / BGP lookup skipped for local target", "", "")
        return findings

    global_ips = [ip for ip in ctx.get_ips() if is_global_ip(ip)]
    if not global_ips:
        emit_finding("asn_bgp", "info", "No public IP resolved for BGP inspection", "", "")
        return findings

    ip = global_ips[0]
    net_info = _ripestat("network-info", ip)
    asns = net_info.get("asns") or []
    prefix = net_info.get("prefix") or ""
    if not asns or not prefix:
        emit_finding("asn_bgp", "info", f"RIPEstat returned no BGP prefix for {ip}", "", "")
        return findings

    asn = str(asns[0]).lstrip("AS")
    rpki = _ripestat("rpki-validation", f"{asn}&prefix={prefix}")
    rpki_status = (rpki.get("status") or "unknown").lower()

    neighbours = _ripestat("asn-neighbours", f"AS{asn}")
    ncounts = neighbours.get("neighbour_counts") or {}
    left = ncounts.get("left", 0)
    right = ncounts.get("right", 0)

    summary = f"IP {ip} -> Prefix {prefix} -> AS{asn} (RPKI: {rpki_status}; Peers: {left} upstream / {right} downstream)"

    if rpki_status == "invalid":
        emit_finding(
            "asn_bgp",
            "medium",
            f"RPKI ROA invalid for {prefix} (AS{asn})",
            f"{summary}. Invalid RPKI status exposes traffic to BGP route hijack or prefix drops.",
            "Publish or correct your Route Origin Authorization (ROA) through your RIR portal.",
        )
        findings.append({
            "module": "asn_bgp",
            "severity": "medium",
            "title": f"RPKI ROA invalid (AS{asn})",
            "detail": summary,
            "fix": "Publish a matching ROA in RIR.",
        })
    elif rpki_status == "unknown":
        emit_finding(
            "asn_bgp",
            "low",
            f"RPKI ROA missing/unknown for {prefix} (AS{asn})",
            f"{summary}. Route lacks cryptographic RPKI origin signing.",
            "Ask your hosting provider / LIR to sign an RPKI ROA for this announced prefix.",
        )
        findings.append({
            "module": "asn_bgp",
            "severity": "low",
            "title": f"RPKI ROA missing (AS{asn})",
            "detail": summary,
            "fix": "Enable RPKI ROA signing on the prefix.",
        })
    else:
        emit_finding(
            "asn_bgp",
            "info",
            f"BGP & RPKI valid — AS{asn} ({prefix})",
            summary,
            "",
        )

    if depth >= 2:
        ann = _ripestat("announced-prefixes", f"AS{asn}")
        plist = [p.get("prefix", "") for p in (ann.get("prefixes") or []) if p.get("prefix")]
        if plist:
            emit_finding(
                "asn_bgp",
                "info",
                f"AS{asn} announces {len(plist)} BGP prefix(es)",
                "Sample prefixes: " + ", ".join(plist[:8]),
                "",
            )

    return findings
