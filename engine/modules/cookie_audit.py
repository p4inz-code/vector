"""
Cookie Security Audit Module
Deep analysis of all cookies — flags missing flags, weak settings, session exposure.
"""
import urllib.request, urllib.error, ssl, re
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

SESSION_NAMES = {"session", "sessid", "phpsessid", "jsessionid", "asp.net_sessionid",
                 "connect.sid", "rack.session", "sid", "auth", "token", "jwt",
                 "_session", "user_session", "login", "remember_me"}

def _fetch_cookies(target: str) -> list[str]:
    for scheme in ["https", "http"]:
        try:
            req = urllib.request.Request(
                f"{scheme}://{target}",
                headers={"User-Agent": "Mozilla/5.0 (Vector/2.0)"}
            )
            with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
                return list(r.headers.get_all("set-cookie") or [])
        except urllib.error.HTTPError as e:
            return list(e.headers.get_all("set-cookie") or [])
        except Exception:
            continue
    return []

def _parse_cookie(raw: str) -> dict:
    parts = [p.strip() for p in raw.split(";")]
    name  = parts[0].split("=")[0].strip().lower() if "=" in parts[0] else parts[0].lower()
    attrs = {p.split("=")[0].strip().lower() for p in parts[1:]}
    same  = next((p for p in parts[1:] if p.lower().startswith("samesite")), "")
    return {
        "name":     name,
        "raw":      raw[:80],
        "attrs":    attrs,
        "samesite": same.split("=")[-1].strip().lower() if "=" in same else "",
    }

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings  = []
    raw_cookies = _fetch_cookies(target)

    if not raw_cookies:
        emit_finding("cookie_audit", "info", "No cookies set",
                     f"{target} does not set any cookies on root request.", "")
        return findings

    emit_finding("cookie_audit", "info",
                 f"{len(raw_cookies)} cookie(s) found",
                 f"Analysing {len(raw_cookies)} Set-Cookie header(s).", "")

    seen_issues = set()

    for raw in raw_cookies:
        c    = _parse_cookie(raw)
        name = c["name"]
        is_session = any(s in name for s in SESSION_NAMES)

        # HttpOnly
        if "httponly" not in c["attrs"]:
            key = f"httponly_{name}"
            if key not in seen_issues:
                seen_issues.add(key)
                sev = "high" if is_session else "medium"
                emit_finding("cookie_audit", sev,
                             f"Cookie missing HttpOnly — {name}",
                             f"Cookie '{name}' can be read via JavaScript. XSS can steal this cookie.",
                             f"Set HttpOnly flag: Set-Cookie: {name}=...; HttpOnly")
                findings.append({"module": "cookie_audit", "severity": sev,
                                  "title": f"Missing HttpOnly: {name}",
                                  "detail": "Cookie accessible via JS.", "fix": "Add HttpOnly flag."})

        # Secure
        if "secure" not in c["attrs"]:
            key = f"secure_{name}"
            if key not in seen_issues:
                seen_issues.add(key)
                sev = "high" if is_session else "medium"
                emit_finding("cookie_audit", sev,
                             f"Cookie missing Secure flag — {name}",
                             f"Cookie '{name}' can be transmitted over plain HTTP. Interception risk.",
                             f"Add Secure flag: Set-Cookie: {name}=...; Secure")
                findings.append({"module": "cookie_audit", "severity": sev,
                                  "title": f"Missing Secure: {name}",
                                  "detail": "Sent over HTTP.", "fix": "Add Secure flag."})

        # SameSite
        ss = c["samesite"]
        if not ss:
            emit_finding("cookie_audit", "medium",
                         f"Cookie missing SameSite — {name}",
                         f"Cookie '{name}' has no SameSite attribute. CSRF risk.",
                         "Add SameSite=Strict or SameSite=Lax.")
            findings.append({"module": "cookie_audit", "severity": "medium",
                              "title": f"Missing SameSite: {name}",
                              "detail": "No SameSite set.", "fix": "Add SameSite=Lax."})
        elif ss == "none":
            if "secure" not in c["attrs"]:
                emit_finding("cookie_audit", "high",
                             f"SameSite=None without Secure — {name}",
                             "SameSite=None requires Secure. Cookie will be rejected by modern browsers.",
                             "Add Secure flag when using SameSite=None.")
                findings.append({"module": "cookie_audit", "severity": "high",
                                  "title": f"SameSite=None without Secure: {name}",
                                  "detail": "Invalid combination.", "fix": "Add Secure."})

    return findings
