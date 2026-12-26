"""
CSP Deep Audit Module
Analyses Content-Security-Policy for unsafe directives and bypasses.
"""
import urllib.request, urllib.error, ssl, re
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

def _fetch_csp(target: str) -> str:
    for scheme in ["https", "http"]:
        try:
            req = urllib.request.Request(
                f"{scheme}://{target}",
                headers={"User-Agent": "Mozilla/5.0 (Vector/2.0)"}
            )
            with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
                return r.headers.get("content-security-policy", "")
        except urllib.error.HTTPError as e:
            return e.headers.get("content-security-policy", "")
        except Exception:
            continue
    return ""

def _parse_directives(csp: str) -> dict[str, str]:
    directives = {}
    for part in csp.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        if tokens:
            directives[tokens[0].lower()] = " ".join(tokens[1:])
    return directives

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    csp      = _fetch_csp(target)

    if not csp:
        emit_finding("csp_audit", "high", "No Content-Security-Policy header",
                     "CSP header missing entirely. XSS attacks can execute arbitrary scripts.",
                     "Add a Content-Security-Policy header. Start with: default-src 'self'")
        findings.append({"module": "csp_audit", "severity": "high",
                          "title": "No CSP header",
                          "detail": "XSS protection missing.",
                          "fix": "Add Content-Security-Policy: default-src 'self'"})
        return findings

    emit_finding("csp_audit", "info", "CSP header present", csp[:200], "")
    d = _parse_directives(csp)

    # Check unsafe-inline in script-src
    script_src = d.get("script-src", d.get("default-src", ""))
    if "'unsafe-inline'" in script_src:
        emit_finding("csp_audit", "high",
                     "CSP: unsafe-inline in script-src",
                     "Allows inline scripts — negates most XSS protection.",
                     "Remove 'unsafe-inline'. Use nonces or hashes for required inline scripts.")
        findings.append({"module": "csp_audit", "severity": "high",
                          "title": "CSP unsafe-inline in script-src",
                          "detail": "Inline scripts allowed.", "fix": "Use nonces instead."})

    # Check unsafe-eval
    if "'unsafe-eval'" in script_src:
        emit_finding("csp_audit", "high",
                     "CSP: unsafe-eval in script-src",
                     "Allows eval() and similar — attackers can execute injected strings.",
                     "Remove 'unsafe-eval'. Refactor code that uses eval().")
        findings.append({"module": "csp_audit", "severity": "high",
                          "title": "CSP unsafe-eval",
                          "detail": "eval() usage allowed.", "fix": "Remove unsafe-eval."})

    # Wildcard sources
    for directive, value in d.items():
        if "*" in value and "nonce" not in value:
            emit_finding("csp_audit", "medium",
                         f"CSP wildcard in {directive}",
                         f"Wildcard (*) in {directive} allows any origin. {directive}: {value[:80]}",
                         f"Replace * in {directive} with specific allowed origins.")
            findings.append({"module": "csp_audit", "severity": "medium",
                              "title": f"CSP wildcard: {directive}",
                              "detail": value[:80], "fix": "Replace * with specific origins."})

    # Missing default-src
    if "default-src" not in d:
        emit_finding("csp_audit", "medium",
                     "CSP: no default-src fallback",
                     "No default-src directive. Unlisted resource types have no restriction.",
                     "Add default-src 'self' as a safe fallback.")
        findings.append({"module": "csp_audit", "severity": "medium",
                          "title": "No CSP default-src",
                          "detail": "Missing fallback directive.",
                          "fix": "Add default-src 'self'"})

    # No report-uri / report-to
    if "report-uri" not in d and "report-to" not in d:
        emit_finding("csp_audit", "low",
                     "CSP: no reporting configured",
                     "No report-uri or report-to directive. CSP violations are silent.",
                     "Add report-uri /csp-report to catch violation attempts.")

    if not findings:
        emit_finding("csp_audit", "info", "CSP looks well-configured",
                     "No major CSP weaknesses detected.", "")

    return findings
