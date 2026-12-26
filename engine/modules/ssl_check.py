"""
SSL/TLS analysis module.
Checks cert validity, expiry, issuer, weak protocols, and cipher suites.
"""

import ssl
import socket
import datetime
from typing import Callable


def _get_cert(target: str, port: int = 443) -> dict | None:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    try:
        with socket.create_connection((target, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                cert   = ssock.getpeercert()
                cipher = ssock.cipher()
                proto  = ssock.version()
                return {"cert": cert, "cipher": cipher, "proto": proto}
    except Exception:
        return None


def _check_weak_protocols(target: str) -> list[str]:
    """Try to connect with old protocols to see if server accepts them."""
    weak = []
    for proto_flag, label in [
        (ssl.PROTOCOL_TLS_CLIENT, "TLSv1"),
        (ssl.PROTOCOL_TLS_CLIENT, "TLSv1.1"),
    ]:
        try:
            ctx = ssl.SSLContext(proto_flag)
            ctx.check_hostname = False
            ctx.verify_mode    = ssl.CERT_NONE
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.TLSv1
            with socket.create_connection((target, 443), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=target):
                    weak.append("TLSv1.0")
                    break
        except Exception:
            pass
    return weak


WEAK_CIPHERS = {"RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "anon"}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    data     = _get_cert(target)

    if data is None:
        emit_finding("ssl", "info", "No SSL/TLS on port 443",
                     f"{target}:443 does not appear to have TLS enabled.", "")
        return findings

    cert  = data["cert"]
    proto = data["proto"]
    cipher_name, _, _ = data["cipher"]

    # Protocol version
    if proto in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        emit_finding("ssl", "high", f"Weak protocol in use: {proto}",
                     f"Server negotiated {proto} which is deprecated and insecure.",
                     "Disable TLSv1.0 and TLSv1.1. Support TLSv1.2 and TLSv1.3 only.")
        findings.append({"module": "ssl", "severity": "high",
                         "title": f"Weak TLS protocol: {proto}",
                         "detail": f"Negotiated {proto}", "fix": "Disable TLSv1.0/1.1."})
    else:
        emit_finding("ssl", "info", f"Protocol: {proto}", "Modern TLS version in use.", "")

    # Cipher suite
    if any(w in cipher_name.upper() for w in WEAK_CIPHERS):
        emit_finding("ssl", "high", f"Weak cipher suite: {cipher_name}",
                     "Weak cipher suite in use. Vulnerable to decryption attacks.",
                     "Configure server to use only AEAD cipher suites (AES-GCM, ChaCha20-Poly1305).")
        findings.append({"module": "ssl", "severity": "high",
                         "title": f"Weak cipher: {cipher_name}",
                         "detail": "Weak cipher detected.", "fix": "Use AEAD ciphers only."})
    else:
        emit_finding("ssl", "info", f"Cipher suite: {cipher_name}", "Strong cipher suite.", "")

    # Certificate expiry
    if cert:
        not_after = cert.get("notAfter", "")
        if not_after:
            try:
                exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                days   = (exp_dt - datetime.datetime.utcnow()).days
                if days < 0:
                    emit_finding("ssl", "critical", "Certificate EXPIRED",
                                 f"Certificate expired {abs(days)} days ago on {not_after}.",
                                 "Renew SSL/TLS certificate immediately.")
                    findings.append({"module": "ssl", "severity": "critical",
                                     "title": "Certificate expired",
                                     "detail": f"Expired {abs(days)} days ago.",
                                     "fix": "Renew certificate immediately."})
                elif days < 30:
                    emit_finding("ssl", "high", f"Certificate expires in {days} days",
                                 f"Certificate expires {not_after}. Connections will fail after expiry.",
                                 "Renew SSL/TLS certificate now.")
                    findings.append({"module": "ssl", "severity": "high",
                                     "title": f"Cert expires in {days} days",
                                     "detail": not_after, "fix": "Renew certificate."})
                else:
                    emit_finding("ssl", "info", f"Certificate valid — {days} days remaining",
                                 f"Expires: {not_after}", "")
            except Exception:
                pass

        # Issuer
        issuer_dict = dict(x[0] for x in cert.get("issuer", []))
        issuer      = issuer_dict.get("organizationName", "Unknown")
        emit_finding("ssl", "info", f"Certificate issuer: {issuer}", "", "")

        # Subject alt names
        san_list = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        if san_list:
            emit_finding("ssl", "info", "Subject Alt Names",
                         ", ".join(san_list[:10]), "")

        # Self-signed check
        subject_dict = dict(x[0] for x in cert.get("subject", []))
        if subject_dict.get("organizationName") == issuer_dict.get("organizationName") and \
           issuer != "Let's Encrypt":
            emit_finding("ssl", "medium", "Possible self-signed certificate",
                         "Certificate issuer matches subject — may be self-signed. Browsers will show warnings.",
                         "Replace with a trusted CA certificate (e.g. Let's Encrypt).")
            findings.append({"module": "ssl", "severity": "medium",
                             "title": "Self-signed certificate",
                             "detail": f"Issuer: {issuer}", "fix": "Use a trusted CA certificate."})

    return findings
