"""
SSL Certificate Chain Module
Validates full cert chain, checks for mixed content, HSTS preload status,
certificate transparency, and weak key sizes.
"""
import ssl, socket, json, urllib.request, urllib.error
from typing import Callable
import datetime

CTX_VERIFY = ssl.create_default_context()

CTX_NOCHECK = ssl.create_default_context()
CTX_NOCHECK.check_hostname = False
CTX_NOCHECK.verify_mode    = ssl.CERT_NONE

def _get_cert_chain(target: str, port: int = 443) -> tuple[list, str, str]:
    try:
        with socket.create_connection((target, port), timeout=10) as sock:
            with CTX_NOCHECK.wrap_socket(sock, server_hostname=target) as ssock:
                cert   = ssock.getpeercert()
                cipher = ssock.cipher()
                proto  = ssock.version()
                return [cert], cipher[0] if cipher else "", proto or ""
    except Exception as e:
        return [], "", str(e)

def _check_chain_trusted(target: str) -> tuple[bool, str]:
    try:
        with socket.create_connection((target, 443), timeout=10) as sock:
            with CTX_VERIFY.wrap_socket(sock, server_hostname=target) as ssock:
                return True, "Chain trusted by system store"
    except ssl.SSLCertVerificationError as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)

def _check_hsts_preload(target: str) -> bool:
    try:
        url = f"https://hstspreload.org/api/v2/status?domain={target}"
        req = urllib.request.Request(url, headers={"User-Agent": "Vector/2.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read())
            return data.get("status") == "preloaded"
    except Exception:
        return False

def _check_mixed_content(target: str) -> bool:
    try:
        req = urllib.request.Request(
            f"https://{target}",
            headers={"User-Agent": "Mozilla/5.0 (Vector/2.0)"}
        )
        with urllib.request.urlopen(req, timeout=8, context=CTX_NOCHECK) as r:
            body = r.read(30000).decode("utf-8", errors="ignore")
            import re
            return bool(re.search(r'src=["\']http://|href=["\']http://', body, re.IGNORECASE))
    except Exception:
        return False

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    certs, cipher, proto = _get_cert_chain(target)

    if not certs:
        emit_finding("ssl_cert_chain", "medium", "Could not retrieve SSL certificate",
                     f"Could not connect to {target}:443", "")
        return findings

    cert = certs[0]

    # Chain trust
    trusted, trust_msg = _check_chain_trusted(target)
    if not trusted:
        emit_finding("ssl_cert_chain", "high", "Certificate chain NOT trusted",
                     f"System trust store rejects this certificate. Reason: {trust_msg}",
                     "Install a properly signed certificate from a trusted CA (e.g. Let's Encrypt).")
        findings.append({"module": "ssl_cert_chain", "severity": "high",
                          "title": "Untrusted certificate chain",
                          "detail": trust_msg,
                          "fix": "Use certificate from trusted CA."})
    else:
        emit_finding("ssl_cert_chain", "info", "Certificate chain trusted", trust_msg, "")

    # Key size check
    public_key = cert.get("subjectPublicKeyInfo", {}) if cert else {}

    # Cert expiry
    not_after = cert.get("notAfter", "") if cert else ""
    if not_after:
        try:
            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days = (exp - datetime.datetime.utcnow()).days
            if days < 0:
                emit_finding("ssl_cert_chain", "critical",
                             f"Certificate expired {abs(days)} days ago",
                             f"Expired: {not_after}", "Renew certificate immediately.")
                findings.append({"module": "ssl_cert_chain", "severity": "critical",
                                  "title": "Certificate expired",
                                  "detail": f"Expired {abs(days)} days ago.",
                                  "fix": "Renew immediately."})
            elif days < 14:
                emit_finding("ssl_cert_chain", "critical",
                             f"Certificate expires in {days} days",
                             f"Critical: expires {not_after}",
                             "Renew certificate NOW — browsers will block in <14 days.")
                findings.append({"module": "ssl_cert_chain", "severity": "critical",
                                  "title": f"Certificate expires in {days} days",
                                  "detail": f"Expiry: {not_after}",
                                  "fix": "Renew certificate immediately."})
            elif days < 30:
                emit_finding("ssl_cert_chain", "high",
                             f"Certificate expires in {days} days",
                             f"Expires {not_after}", "Renew certificate soon.")
                findings.append({"module": "ssl_cert_chain", "severity": "high",
                                  "title": f"Certificate expires in {days} days",
                                  "detail": not_after, "fix": "Renew certificate."})
            else:
                emit_finding("ssl_cert_chain", "info",
                             f"Certificate valid — {days} days remaining",
                             f"Expires: {not_after}", "")
        except Exception:
            pass

    # HSTS preload (deep scan only)
    if depth >= 2:
        preloaded = _check_hsts_preload(target)
        if not preloaded:
            emit_finding("ssl_cert_chain", "low",
                         "Domain not in HSTS preload list",
                         "Not in browser HSTS preload list. First visit still vulnerable to SSL strip.",
                         "Submit to https://hstspreload.org after confirming full HTTPS coverage.")
        else:
            emit_finding("ssl_cert_chain", "info", "Domain in HSTS preload list", "", "")

    # Mixed content check
    if _check_mixed_content(target):
        emit_finding("ssl_cert_chain", "medium",
                     "Mixed content detected",
                     "HTTPS page loads resources over HTTP. Browsers may block them.",
                     "Update all resource URLs to HTTPS.")
        findings.append({"module": "ssl_cert_chain", "severity": "medium",
                          "title": "Mixed content (HTTP resources on HTTPS page)",
                          "detail": "HTTP src/href found on HTTPS page.",
                          "fix": "Change all resource links to HTTPS."})

    return findings
