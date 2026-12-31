"""
CORS Policy Audit module — Vector Pro
Tests for Cross-Origin Resource Sharing misconfigurations.
Detects wildcard origins, credential leaks, and origin reflection vulnerabilities.

Legal use: Only run against targets you own or have written authorisation for.
"""

import ssl
import concurrent.futures
from typing import Callable
import requests

TEST_ORIGINS = [
    "https://evil.com",
    "https://attacker.vector.io",
    "null",
    "https://target.evil.com",   # filled in dynamically
]

ENDPOINTS_STD  = ["/", "/api", "/api/v1", "/graphql"]
ENDPOINTS_DEEP = ENDPOINTS_STD + [
    "/api/v2", "/api/user", "/api/admin", "/auth", "/login",
    "/oauth", "/token", "/api/data", "/api/config",
]


def _probe_cors(base_url: str, endpoint: str, origin: str,
                ctx: ssl.SSLContext) -> dict | None:
    url = base_url.rstrip("/") + endpoint
    try:
        r = requests.get(
            url,
            headers={"Origin": origin, "Accept": "application/json, */*"},
            timeout=4,
            allow_redirects=False,
        )
        hdrs = {k.lower(): v for k, v in r.headers.items()}
        return {"status": r.status_code, "headers": hdrs, "endpoint": endpoint, "origin": origin}
    except Exception:
        return None


def _analyse(result: dict, target: str) -> list[tuple]:
    """Returns list of (severity, title, detail, fix) issues."""
    issues = []
    status   = result.get("status", 0)
    hdrs     = result["headers"]
    endpoint = result["endpoint"]
    origin   = result["origin"]

    if status == 404 or status >= 500:
        return []  # Ignore non-existent or errored routes

    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "").lower()

    if not acao:
        return []  # No CORS header — not an issue

    # Wildcard with credentials
    if acao == "*" and acac == "true":
        issues.append(("critical",
            f"CORS: Wildcard + credentials on {endpoint}",
            f"Server returns Access-Control-Allow-Origin: * AND Allow-Credentials: true. "
            f"This is a browser-spec violation but some servers allow it. "
            f"Any origin can send credentialed cross-origin requests.",
            "Remove wildcard ACAO. Explicitly whitelist trusted origins. "
            "Never combine * with Allow-Credentials: true."))

    # Reflected origin
    elif acao == origin and origin != "null":
        msg = (f"Server reflects the Origin header back verbatim on {endpoint}. "
               f"Sent origin: {origin}. Received ACAO: {acao}.")
        if acac == "true":
            issues.append(("critical",
                f"CORS: Origin reflection + credentials on {endpoint}",
                msg + " Credentials allowed — session cookies or tokens leak to attacker origin.",
                "Implement a strict origin whitelist. Do not reflect the Origin header. "
                "Consider removing Access-Control-Allow-Credentials or restricting it."))
        else:
            issues.append(("high",
                f"CORS: Origin reflection on {endpoint}",
                msg + " An attacker can read responses from this endpoint cross-origin.",
                "Implement a strict origin whitelist instead of reflecting the Origin."))

    # Wildcard without credentials — informational on static root, medium on API paths
    elif acao == "*":
        is_api = any(k in endpoint for k in ("api", "graphql", "auth", "user", "admin", "token", "config"))
        sev = "medium" if is_api else "info"
        issues.append((sev,
            f"CORS: Wildcard origin on {endpoint}",
            f"Access-Control-Allow-Origin: * on {endpoint} (without Allow-Credentials). "
            f"Any website can read unauthenticated responses from this endpoint.",
            "Restrict ACAO to trusted origins unless the endpoint serves intentionally public data."))

    # null origin accepted
    elif acao == "null" or (origin == "null" and acao == "null"):
        issues.append(("high",
            f"CORS: null origin accepted on {endpoint}",
            f"Server accepts the null origin on {endpoint}. "
            f"Sandboxed iframes and file:// pages can exploit this to read responses.",
            "Remove null from the allowed origins list."))

    return issues


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    base_url = f"https://{target}"
    try:
        req = urllib.request.Request(f"{base_url}/", headers={"User-Agent": "Vector/1.0"})
        urllib.request.urlopen(req, timeout=5, context=ctx)
    except Exception:
        base_url = f"http://{target}"

    # Add a target-specific subdomain to test subdomain trust
    test_origins = TEST_ORIGINS + [f"https://attacker.{target}"]
    endpoints    = ENDPOINTS_DEEP if depth >= 2 else ENDPOINTS_STD

    emit_finding("cors", "info", f"CORS audit started",
                 f"Testing {len(endpoints)} endpoints × {len(test_origins)} origins on {target}.", "")

    seen_issues = set()
    pairs = [(ep, orig) for ep in endpoints for orig in test_origins]
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(_probe_cors, base_url, ep, orig, ctx) for ep, orig in pairs]
        for fut in concurrent.futures.as_completed(futs):
            result = fut.result()
            if not result:
                continue

            issues = _analyse(result, target)
            for sev, title, detail, fix in issues:
                key = (title, result["endpoint"])
                if key in seen_issues:
                    continue
                seen_issues.add(key)
                emit_finding("cors", sev, title, detail, fix)
                findings.append({"module": "cors", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})
                findings.append({"module": "cors", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})

    if not findings:
        emit_finding("cors", "info", "CORS policy looks secure",
                     "No dangerous CORS misconfigurations detected.", "")

    return findings
