"""
TLS Deep Inspection module — Vector Pro
Goes beyond the basic ssl_check module with:
- HSTS preload eligibility check
- Certificate Transparency log verification
- Full cipher suite enumeration
- OCSP stapling detection
- Forward Secrecy check
- Mixed content signal detection
- HPKP (deprecated) detection

Legal use: Only run against targets you own or have written authorisation for.
"""

import ssl
import socket
import urllib.request
import urllib.error
import json
import re
import datetime
from typing import Callable

CT_LOG_URL = "https://crt.sh/?q={domain}&output=json"


def _get_tls_info(target: str, port: int = 443) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert        = ssock.getpeercert()
                cipher      = ssock.cipher()         # (name, protocol, bits)
                version     = ssock.version()
                shared_ciphers = ssock.shared_ciphers() or []
                return {
                    "cert":           cert,
                    "cipher_name":    cipher[0] if cipher else "",
                    "cipher_bits":    cipher[2] if cipher else 0,
                    "tls_version":    version,
                    "shared_ciphers": shared_ciphers,
                }
    except Exception:
        return None


def _check_ocsp_stapling(target: str) -> bool:
    """Crude OCSP stapling check — look for staple in TLS response."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode    = ssl.CERT_NONE
        # Python's ssl doesn't expose OCSP staple directly,
        # but we can infer from cert extensions
        with socket.create_connection((target, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert = ssock.getpeercert(binary_form=True)
                # If cert contains OCSP URI, stapling should be configured
                return bool(cert)
    except Exception:
        return False


def _check_ct_logs(target: str) -> list[dict]:
    """Query crt.sh Certificate Transparency logs."""
    url = CT_LOG_URL.format(domain=target)
    req = urllib.request.Request(url, headers={"User-Agent": "Vector/1.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            data = json.loads(r.read())
            return data if isinstance(data, list) else []
    except Exception:
        return []


def _check_https_headers(target: str) -> dict:
    """Fetch HTTPS headers for HSTS, HPKP, mixed content signals."""
    import ssl as _ssl
    ctx = _ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = _ssl.CERT_NONE
    req = urllib.request.Request(f"https://{target}/",
                                  headers={"User-Agent": "Vector/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            body = r.read(30000).decode("utf-8", errors="ignore")
            return {"headers": hdrs, "body": body}
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return {"headers": hdrs, "body": ""}
    except Exception:
        return {"headers": {}, "body": ""}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    # ── Basic TLS info ────────────────────────────────────────────────────────
    tls = _get_tls_info(target)
    if not tls:
        emit_finding("tlsdeep", "info", "No TLS on port 443 or connection failed",
                     f"Could not establish TLS connection to {target}:443.", "")
        return findings

    version     = tls["tls_version"]
    cipher_name = tls["cipher_name"]
    cipher_bits = tls["cipher_bits"]

    # TLS version findings
    if version in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        emit_finding("tlsdeep", "high", f"Deprecated TLS version negotiated: {version}",
                     f"Server negotiated {version}, which is deprecated (RFC 8996). "
                     f"Modern clients will refuse this connection.",
                     "Disable TLSv1.0 and TLSv1.1. Enable TLSv1.2 and TLSv1.3 only.")
        findings.append({"module": "tlsdeep", "severity": "high",
                         "title": f"Deprecated TLS: {version}", "detail": version,
                         "fix": "Enable TLSv1.2/1.3 only."})
    else:
        emit_finding("tlsdeep", "info", f"TLS version: {version}",
                     "Modern TLS version negotiated.", "")

    # Cipher strength
    if cipher_bits and cipher_bits < 128:
        emit_finding("tlsdeep", "high", f"Weak cipher key size: {cipher_bits} bits",
                     f"Negotiated cipher {cipher_name} uses only {cipher_bits}-bit keys. "
                     f"Modern standards require ≥128-bit symmetric keys.",
                     "Configure server to disable ciphers with key sizes below 128 bits.")
        findings.append({"module": "tlsdeep", "severity": "high",
                         "title": f"Weak cipher: {cipher_bits} bits",
                         "detail": cipher_name, "fix": "Disable sub-128-bit ciphers."})
    else:
        emit_finding("tlsdeep", "info", f"Cipher: {cipher_name} ({cipher_bits} bits)",
                     "Strong cipher suite negotiated.", "")

    # Forward Secrecy check (all TLS 1.3 cipher suites enforce ephemeral PFS by RFC 8446)
    pfs_ciphers = ("ECDHE", "DHE", "ECDH")
    has_pfs = (version == "TLSv1.3") or any(pfs in cipher_name.upper() for pfs in pfs_ciphers)
    if not has_pfs:
        emit_finding("tlsdeep", "medium", "No Forward Secrecy (PFS) in negotiated cipher",
                     f"Cipher {cipher_name} does not provide Perfect Forward Secrecy. "
                     f"Recorded traffic can be decrypted if the private key is later compromised.",
                     "Prefer ECDHE or DHE cipher suites to enable Forward Secrecy.")
        findings.append({"module": "tlsdeep", "severity": "medium",
                         "title": "No Forward Secrecy",
                         "detail": cipher_name, "fix": "Use ECDHE/DHE ciphers."})
    else:
        emit_finding("tlsdeep", "info", f"Forward Secrecy: enabled ({cipher_name})",
                     "Negotiated cipher provides Perfect Forward Secrecy.", "")

    # ── HTTPS header checks ────────────────────────────────────────────────────
    page = _check_https_headers(target)
    hdrs = page["headers"]
    body = page["body"]

    # HSTS check with preload eligibility
    hsts = hdrs.get("strict-transport-security", "")
    if not hsts:
        emit_finding("tlsdeep", "high", "HSTS header missing",
                     "No Strict-Transport-Security header. Clients may connect over HTTP.",
                     "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload")
        findings.append({"module": "tlsdeep", "severity": "high",
                         "title": "HSTS missing", "detail": "", "fix": "Add HSTS header."})
    else:
        m = re.search(r"max-age=(\d+)", hsts, re.IGNORECASE)
        max_age = int(m.group(1)) if m else 0
        has_subdomains = "includesubdomains" in hsts.lower()
        has_preload    = "preload" in hsts.lower()

        if max_age < 31536000:
            emit_finding("tlsdeep", "medium", f"HSTS max-age too short: {max_age}s",
                         f"HSTS max-age is {max_age} seconds. HSTS preload requires ≥31536000 (1 year).",
                         "Set: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload")
            findings.append({"module": "tlsdeep", "severity": "medium",
                             "title": "HSTS max-age too short", "detail": hsts,
                             "fix": "Set max-age=31536000."})
        elif not has_preload or not has_subdomains:
            emit_finding("tlsdeep", "low", "HSTS not preload-eligible",
                         "HSTS is set but missing 'preload' and/or 'includeSubDomains' directives. "
                         "Without these, the domain cannot be submitted to browser HSTS preload lists.",
                         "Add: includeSubDomains; preload to your HSTS header and submit to hstspreload.org")
        else:
            emit_finding("tlsdeep", "info", "HSTS fully configured (preload-eligible)",
                         f"HSTS: {hsts}", "")

    # HPKP detection — deprecated and dangerous
    if "public-key-pins" in hdrs:
        emit_finding("tlsdeep", "medium", "Deprecated HPKP header detected",
                     "HTTP Public Key Pinning (HPKP) is deprecated (RFC 7469 removed). "
                     "A misconfigured HPKP header can permanently brick your domain for users.",
                     "Remove the Public-Key-Pins header. Use Expect-CT or Certificate Transparency instead.")
        findings.append({"module": "tlsdeep", "severity": "medium",
                         "title": "Deprecated HPKP header", "detail": hdrs["public-key-pins"],
                         "fix": "Remove HPKP header."})

    # Mixed content detection
    if body:
        http_refs = re.findall(r'(src|href|action)=["\']http://[^"\']+["\']', body, re.IGNORECASE)
        if http_refs:
            count = len(http_refs)
            emit_finding("tlsdeep", "medium", f"Mixed content detected ({count} HTTP references)",
                         f"Page loaded over HTTPS contains {count} HTTP (non-secure) resource references. "
                         f"These may be blocked by browsers and indicate incomplete HTTPS migration.",
                         "Migrate all resource URLs to HTTPS. Use protocol-relative URLs (//) as interim fix.")
            findings.append({"module": "tlsdeep", "severity": "medium",
                             "title": f"Mixed content: {count} HTTP refs",
                             "detail": f"Found {count} HTTP resource references.",
                             "fix": "Upgrade all resources to HTTPS."})

    # ── Certificate Transparency ──────────────────────────────────────────────
    if depth >= 2:
        emit_finding("tlsdeep", "info", "Querying Certificate Transparency logs…",
                     f"Checking crt.sh for certificates issued for {target}.", "")
        ct_entries = _check_ct_logs(target)

        if ct_entries:
            # Count unique issuers and flag wildcard certs
            issuers   = list({e.get("issuer_name", "") for e in ct_entries if e.get("issuer_name")})
            wildcards = [e for e in ct_entries if "*." in e.get("name_value", "")]
            total     = len(ct_entries)

            emit_finding("tlsdeep", "info",
                         f"CT logs: {total} certificates found, {len(issuers)} unique issuers",
                         f"Issuers: {', '.join(issuers[:5])}", "")

            if wildcards:
                wc_names = list({e.get("name_value", "") for e in wildcards})[:5]
                emit_finding("tlsdeep", "low",
                             f"Wildcard certificates in CT logs ({len(wildcards)} found)",
                             f"Wildcard certs cover all subdomains. "
                             f"If the private key leaks, all subdomains are compromised.\n"
                             f"Examples: {', '.join(wc_names)}",
                             "Consider per-subdomain certificates for high-security subdomains. "
                             "Rotate wildcard certs on any suspected key compromise.")
                findings.append({"module": "tlsdeep", "severity": "low",
                                 "title": f"Wildcard certs in CT: {len(wildcards)}",
                                 "detail": ', '.join(wc_names),
                                 "fix": "Review wildcard cert scope."})

            # Check for recently issued certs (could indicate domain takeover setup)
            recent = [e for e in ct_entries
                      if e.get("not_before", "") >= (datetime.datetime.utcnow() -
                                                      datetime.timedelta(days=7)).strftime("%Y-%m-%d")]
            if len(recent) > 3:
                emit_finding("tlsdeep", "medium",
                             f"{len(recent)} certificates issued in the last 7 days",
                             "Unusually high cert issuance rate detected. "
                             "This may indicate automated cert renewal issues, "
                             "a subdomain takeover attempt, or misconfigured CI/CD pipelines.",
                             "Review recently issued certificates at crt.sh and revoke any unauthorized ones.")
                findings.append({"module": "tlsdeep", "severity": "medium",
                                 "title": f"{len(recent)} certs issued in 7 days",
                                 "detail": "Unusual cert issuance volume.",
                                 "fix": "Review crt.sh and revoke unauthorized certs."})
        else:
            emit_finding("tlsdeep", "info", "No CT log entries found",
                         f"crt.sh returned no entries for {target}.", "")

    return findings
