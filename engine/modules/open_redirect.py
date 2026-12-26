"""
Open Redirect Scanner module — Vector Pro
Tests common redirect parameters for open redirect vulnerabilities.
Open redirects are used in phishing, OAuth bypass, and SSRF chaining.

Legal use: Only run against targets you own or have written authorisation for.
"""

import urllib.request
import urllib.error
import ssl
import urllib.parse
from typing import Callable

# Common redirect parameter names
REDIRECT_PARAMS = [
    "redirect", "redirect_uri", "redirect_url", "return", "return_url",
    "returnTo", "return_to", "next", "next_url", "goto", "go",
    "url", "link", "dest", "destination", "target", "to",
    "continue", "checkout_url", "success_url", "cancel_url",
    "callback", "back", "backUrl", "forward", "location",
    "ref", "referrer", "login_redirect",
]

# Endpoints commonly involved in redirects
ENDPOINTS = [
    "/", "/login", "/logout", "/auth", "/oauth", "/sso",
    "/redirect", "/out", "/go", "/r", "/exit",
    "/account/login", "/user/login", "/signin",
    "/checkout", "/callback",
]

CANARY_URL  = "https://sentinel-test.vector.io"  # non-existent canary for detection


def _build_test_urls(base: str, endpoint: str) -> list[str]:
    urls = []
    for param in REDIRECT_PARAMS:
        encoded = urllib.parse.quote(CANARY_URL, safe="")
        urls.append(f"{base}{endpoint}?{param}={CANARY_URL}")
        urls.append(f"{base}{endpoint}?{param}={encoded}")
        # Protocol-relative bypass
        urls.append(f"{base}{endpoint}?{param}=//sentinel-test.vector.io")
    return urls


def _probe(url: str, ctx: ssl.SSLContext) -> tuple[str, int, str] | None:
    """Returns (url, status, location_header) if redirect detected."""
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Vector Security Audit)",
        "Accept": "text/html,*/*",
    })
    try:
        # Don't follow redirects — we want to catch the Location header
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor())
        opener.addheaders = [
            ("User-Agent", "Mozilla/5.0 (Vector Security Audit)"),
        ]
        # Use a no-redirect handler
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        no_follow = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=ctx))
        with no_follow.open(url, timeout=7) as r:
            loc = r.headers.get("Location", "")
            return url, r.status, loc
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location", "")
        if e.code in (301, 302, 303, 307, 308) and loc:
            return url, e.code, loc
        return None
    except Exception:
        return None


def _is_open_redirect(location: str, target: str) -> bool:
    """Check if Location header points to our canary or an external domain."""
    if not location:
        return False
    loc_lower = location.lower()
    # Points to canary
    if "vector.io" in loc_lower:
        return True
    # Protocol-relative to external
    if loc_lower.startswith("//") and target.lower() not in loc_lower:
        return True
    # Absolute URL to different domain
    try:
        parsed = urllib.parse.urlparse(location)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            if target.lower() not in parsed.netloc.lower():
                return True
    except Exception:
        pass
    return False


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

    endpoints = ENDPOINTS if depth >= 2 else ENDPOINTS[:6]

    emit_finding("redirect", "info", "Open redirect scan started",
                 f"Testing {len(endpoints)} endpoints with {len(REDIRECT_PARAMS)} parameter names.", "")

    seen_params = set()

    for endpoint in endpoints:
        test_urls = _build_test_urls(base_url, endpoint)
        for test_url in test_urls:
            result = _probe(test_url, ctx)
            if not result:
                continue

            url, status, location = result

            if _is_open_redirect(location, target):
                # Extract which param triggered it
                parsed     = urllib.parse.urlparse(test_url)
                params_qs  = urllib.parse.parse_qs(parsed.query)
                param_name = list(params_qs.keys())[0] if params_qs else "unknown"

                key = (endpoint, param_name)
                if key in seen_params:
                    continue
                seen_params.add(key)

                title  = f"Open redirect via ?{param_name}= on {endpoint}"
                detail = (f"Parameter '{param_name}' on {endpoint} redirects to attacker-controlled URL.\n"
                          f"Test URL: {test_url}\n"
                          f"Response: {status} → Location: {location}\n"
                          f"This can be used to craft phishing links that appear to originate from {target}.")
                fix    = ("Implement a strict allowlist for redirect destinations. "
                          "Never redirect to URLs from user-controlled input without validation. "
                          "Use relative paths or map values to pre-approved destinations.")

                emit_finding("redirect", "high", title, detail, fix)
                findings.append({"module": "redirect", "severity": "high",
                                  "title": title, "detail": detail, "fix": fix})

    if not findings:
        emit_finding("redirect", "info", "No open redirects detected",
                     "No open redirect vulnerabilities found in tested endpoints and parameters.", "")

    return findings
