"""
Rate Limiting Detection Module
Tests if login/auth endpoints enforce rate limiting to prevent brute-force.
Legal: sends only a small number of identical requests — no actual credentials used.
"""
import urllib.request, urllib.error, ssl, time
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

AUTH_PATHS = [
    "/login", "/signin", "/auth", "/api/login",
    "/api/auth", "/api/v1/login", "/api/v1/auth",
    "/wp-login.php", "/admin/login", "/user/login",
    "/account/login", "/session/new",
]

def _post(url: str) -> tuple[int, dict]:
    try:
        data = b"username=test@vector.test&password=VectorProbe123"
        req  = urllib.request.Request(
            url, data=data, method="POST",
            headers={
                "User-Agent":    "Mozilla/5.0 (Vector/2.0)",
                "Content-Type":  "application/x-www-form-urlencoded",
                "X-Forwarded-For": "192.168.1.1",
            }
        )
        with urllib.request.urlopen(req, timeout=6, context=CTX) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status, hdrs
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs
    except Exception:
        return 0, {}

RATE_LIMIT_HEADERS = [
    "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit-limit",
    "retry-after", "ratelimit-limit", "x-app-rate-limit"
]

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    tested   = []

    for scheme in ["https", "http"]:
        for path in AUTH_PATHS:
            url  = f"{scheme}://{target}{path}"
            code, hdrs = _post(url)

            if code == 0:
                continue

            # Page exists (not 404/405)
            if code in (200, 302, 401, 403, 422, 429):
                tested.append((url, code, hdrs))
                emit_finding("rate_limit", "info",
                             f"Auth endpoint found: {path}",
                             f"Returns HTTP {code}", "")

        if tested:
            break

    for url, first_code, first_hdrs in tested:
        has_rate_limit = any(h in first_hdrs for h in RATE_LIMIT_HEADERS)

        if first_code == 429:
            emit_finding("rate_limit", "info",
                         "Rate limiting active (429 on first probe)",
                         f"{url} returns 429 immediately.", "")
            continue

        if has_rate_limit:
            limit = first_hdrs.get("x-ratelimit-limit",
                    first_hdrs.get("x-rate-limit-limit", "unknown"))
            emit_finding("rate_limit", "info",
                         f"Rate limit headers present ({url})",
                         f"Rate limit headers found. Limit: {limit}", "")
            continue

        # Send 6 rapid requests and track response codes
        codes = [first_code]
        for _ in range(5):
            c, h = _post(url)
            codes.append(c)
            if c == 429:
                break
            time.sleep(0.2)

        if 429 in codes:
            emit_finding("rate_limit", "info",
                         f"Rate limiting triggered at {url}",
                         f"Server returned 429 after {codes.index(429)} requests.", "")
        elif all(c not in (429,) for c in codes) and not has_rate_limit:
            emit_finding("rate_limit", "high",
                         f"No rate limiting on auth endpoint: {path}",
                         f"{url} accepted 6 rapid login attempts with no rate limit response. "
                         "This endpoint is vulnerable to brute-force attacks.",
                         "Implement rate limiting: max 5 attempts per IP per minute. "
                         "Add CAPTCHA after 3 failures. Consider account lockout.")
            findings.append({"module": "rate_limit", "severity": "high",
                              "title": f"No rate limiting: {path}",
                              "detail": f"6 requests accepted. Codes: {codes}",
                              "fix": "Add rate limiting and account lockout."})

    if not tested:
        emit_finding("rate_limit", "info", "No auth endpoints found",
                     "No standard login/auth paths responded to POST requests.", "")
    return findings
