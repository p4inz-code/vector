"""
HTTP Methods Audit Module
Tests for dangerous or misconfigured HTTP methods (PUT, DELETE, TRACE, etc.)
"""
import urllib.request, urllib.error, ssl
from typing import Callable
from version import USER_AGENT

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

DANGEROUS = {
    "TRACE":   ("medium", "TRACE method enabled",
                 "TRACE can be used for Cross-Site Tracing (XST) attacks to steal cookies.",
                 "Disable TRACE in server config. Apache: TraceEnable Off. Nginx: if ($request_method = TRACE) { return 405; }"),
    "PUT":     ("high",   "PUT method enabled on root",
                 "PUT method may allow arbitrary file upload to the web server.",
                 "Disable PUT unless specifically required by your API. Restrict with auth."),
    "DELETE":  ("high",   "DELETE method enabled on root",
                 "DELETE method exposed at root level could allow file/resource deletion.",
                 "Restrict DELETE to authenticated API endpoints only."),
    "CONNECT": ("medium", "CONNECT method enabled",
                 "CONNECT can be abused to proxy requests through the server.",
                 "Disable CONNECT unless you are running a forward proxy."),
    "PATCH":   ("low",    "PATCH method enabled",
                 "PATCH method exposed — verify it requires authentication.",
                 "Ensure PATCH endpoints require authentication and input validation."),
}

def _test_method(base_url: str, method: str) -> int:
    try:
        req = urllib.request.Request(
            base_url,
            method=method,
            headers={"User-Agent": USER_AGENT}
        )
        with urllib.request.urlopen(req, timeout=6, context=CTX) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return 0

def _get_allow_header(base_url: str) -> list[str]:
    try:
        req = urllib.request.Request(base_url, method="OPTIONS",
                                     headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=6, context=CTX) as r:
            allow = r.headers.get("Allow", "")
            return [m.strip().upper() for m in allow.split(",") if m.strip()]
    except urllib.error.HTTPError as e:
        allow = e.headers.get("Allow", "")
        return [m.strip().upper() for m in allow.split(",") if m.strip()]
    except Exception:
        return []

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    base = f"https://{target}"

    # First try OPTIONS to get declared methods
    allowed = _get_allow_header(base)
    if allowed:
        emit_finding("http_methods", "info", "HTTP methods via OPTIONS",
                     f"Server declares: {', '.join(allowed)}", "")

    # Test dangerous methods directly
    for method, (sev, title, detail, fix) in DANGEROUS.items():
        code = _test_method(base, method)
        if code in (200, 201, 204) or (method == "TRACE" and code not in (404, 405, 0)):
            emit_finding("http_methods", sev, title,
                         f"{method} returned HTTP {code}. {detail}", fix)
            findings.append({"module": "http_methods", "severity": sev,
                              "title": title, "detail": detail, "fix": fix})
        elif method in allowed and method in DANGEROUS:
            sev, title, detail, fix = DANGEROUS[method]
            emit_finding("http_methods", sev, f"{method} declared in OPTIONS",
                         f"Server advertises {method} in Allow header. {detail}", fix)
            findings.append({"module": "http_methods", "severity": sev,
                              "title": f"{method} declared in Allow header",
                              "detail": detail, "fix": fix})

    if not findings:
        emit_finding("http_methods", "info", "No dangerous HTTP methods found",
                     "Server does not respond to dangerous methods.", "")
    return findings
