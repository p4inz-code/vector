"""
Origin IP Exposure Behind CDN / WAF Module (Keyless).
Checks SPF ip4/ip6, MX records, and direct subdomains; verifies HTML/title parity before confirming.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from typing import Callable

from context import get_context
from net_guard import is_global_ip, safe_get
from version import USER_AGENT

BYPASS_PREFIXES = ("direct", "origin", "origin-www", "cpanel", "webmail", "mail", "ftp", "dev", "staging")


def _txt_spf_ips(target: str) -> list[str]:
    ips: list[str] = []
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=TXT", "--", target],
            stderr=subprocess.DEVNULL,
            timeout=6,
            text=True,
        )
        for m in re.finditer(r"\bip[46]:([0-9a-fA-F.:]+)(?:/(\d+))?", out):
            raw = m.group(1)
            prefix = m.group(2)
            if prefix is None or (":" not in raw and prefix == "32") or (":" in raw and prefix == "128"):
                if is_global_ip(raw) and raw not in ips:
                    ips.append(raw)
    except Exception:
        pass
    return ips


def _mx_hosts(target: str) -> list[str]:
    hosts: list[str] = []
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=MX", "--", target],
            stderr=subprocess.DEVNULL,
            timeout=6,
            text=True,
        )
        for m in re.finditer(r"mail exchanger\s*=\s*([^\s]+)", out, re.IGNORECASE):
            h = m.group(1).strip().rstrip(".")
            if h and h not in hosts:
                hosts.append(h)
    except Exception:
        pass
    return hosts


def _resolve_global(hostname: str) -> list[str]:
    out: list[str] = []
    try:
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0].split("%")[0]
            if is_global_ip(ip) and ip not in out:
                out.append(ip)
    except Exception:
        pass
    return out


def _detect_cdn(headers: dict[str, str]) -> str:
    h = {k.lower(): v.lower() for k, v in headers.items()}
    if "cf-ray" in h or "cloudflare" in h.get("server", ""):
        return "Cloudflare"
    if "x-amz-cf-id" in h or "cloudfront" in h.get("via", ""):
        return "CloudFront"
    if "x-fastly-request-id" in h or "fastly" in h.get("x-served-by", ""):
        return "Fastly"
    if "x-akamai-transformed" in h or "akamai" in h.get("server", ""):
        return "Akamai"
    return ""


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    host = target.split("/")[0].split(":")[0]
    ctx = get_context(target)
    if ctx.allow_private:
        emit_finding("origin_intel", "info", "Origin intel skipped for local target", "", "")
        return findings

    snap = ctx.get_root()
    cdn = _detect_cdn(snap.headers)
    canon_ips = set(ctx.get_ips())

    candidates: dict[str, str] = {}
    for ip in _txt_spf_ips(host):
        if ip not in canon_ips:
            candidates.setdefault(ip, "SPF ip4/ip6")

    for mx in _mx_hosts(host):
        for ip in _resolve_global(mx):
            if ip not in canon_ips:
                candidates.setdefault(ip, f"MX ({mx})")

    limit_subs = BYPASS_PREFIXES if depth >= 2 else BYPASS_PREFIXES[:5]
    for sub in limit_subs:
        fqdn = f"{sub}.{host}"
        for ip in _resolve_global(fqdn):
            if ip not in canon_ips:
                candidates.setdefault(ip, f"Subdomain ({fqdn})")

    if not candidates:
        emit_finding(
            "origin_intel",
            "info",
            "No distinct origin IPs discovered",
            f"SPF, MX, and bypass subdomains did not expose global IPs outside canonical edge ({', '.join(sorted(canon_ips)) or 'none'}).",
            "",
        )
        return findings

    confirmed: list[tuple[str, str]] = []
    for ip, source in list(candidates.items())[:10]:
        if not is_global_ip(ip):
            continue
        # Only confirm real origin if direct IP request with Host header reproduces canonical title or body hash
        url = f"http://{ip}" if ":" not in ip else f"http://[{ip}]"
        resp = safe_get(
            url,
            timeout=5.0,
            max_bytes=65536,
            headers={"Host": host, "User-Agent": USER_AGENT},
            allow_redirects=False,
            allow_private=False,
        )
        if resp is None or not resp.text:
            continue
        m_title = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:30000], re.IGNORECASE | re.DOTALL)
        cand_title = re.sub(r"\s+", " ", m_title.group(1)).strip() if m_title else ""
        title_match = bool(snap.title and cand_title and snap.title.lower() == cand_title.lower())
        body_match = bool(snap.html and len(snap.html) > 200 and snap.html[:400].strip() in resp.text)
        if title_match or body_match:
            confirmed.append((ip, source))

    if confirmed:
        sev = "high" if cdn else "medium"
        summary = ", ".join(f"{ip} via {src}" for ip, src in confirmed[:5])
        emit_finding(
            "origin_intel",
            sev,
            f"Origin IP exposed outside {cdn or 'edge'} ({len(confirmed)})",
            f"Direct host response matched {host} content on non-edge IP(s): {summary}",
            "Allowlist only CDN edge IP ranges at your origin firewall and remove direct bypass DNS records.",
        )
        findings.append({
            "module": "origin_intel",
            "severity": sev,
            "title": f"Origin IP exposed ({len(confirmed)})",
            "detail": summary,
            "fix": "Restrict origin firewall ingress to CDN IP ranges.",
        })
    else:
        emit_finding(
            "origin_intel",
            "info",
            f"Related infrastructure IPs found ({len(candidates)})",
            "Non-edge IPs found in DNS/SPF/MX did not directly serve target web content: "
            + ", ".join(f"{ip} ({src})" for ip, src in list(candidates.items())[:5]),
            "",
        )

    return findings
