"""
Tech stack fingerprinting module.
Detects CMS, server, frameworks, CDN from HTTP headers and body patterns.
"""

import urllib.request
import urllib.error
import re
import ssl
from typing import Callable

SIGNATURES = {
    # (field, pattern, name, category)
    "headers": [
        (r"server",           r"nginx/([\d.]+)",       lambda m: f"Nginx {m.group(1)}",       "Web Server"),
        (r"server",           r"Apache/([\d.]+)",      lambda m: f"Apache {m.group(1)}",      "Web Server"),
        (r"server",           r"Microsoft-IIS/([\d.]+)",lambda m: f"IIS {m.group(1)}",        "Web Server"),
        (r"server",           r"LiteSpeed",            lambda m: "LiteSpeed",                  "Web Server"),
        (r"server",           r"cloudflare",           lambda m: "Cloudflare",                 "CDN"),
        (r"x-powered-by",     r"PHP/([\d.]+)",         lambda m: f"PHP {m.group(1)}",         "Language"),
        (r"x-powered-by",     r"ASP\.NET",             lambda m: "ASP.NET",                    "Framework"),
        (r"x-generator",      r"(.+)",                 lambda m: m.group(1).strip(),           "Generator"),
        (r"x-drupal-cache",   r".+",                   lambda m: "Drupal",                     "CMS"),
        (r"x-pingback",       r".+",                   lambda m: "WordPress",                  "CMS"),
        (r"x-shopify-stage",  r".+",                   lambda m: "Shopify",                    "Ecommerce"),
    ],
    "body": [
        (r"wp-content",             "WordPress",   "CMS"),
        (r"Drupal\.settings",       "Drupal",      "CMS"),
        (r"Joomla!",                "Joomla",      "CMS"),
        (r"<meta name=\"generator\" content=\"([^\"]+)\"", None, "CMS"),
        (r"cdn\.shopify\.com",      "Shopify",     "Ecommerce"),
        (r"static\.squarespace\.com","Squarespace","Website Builder"),
        (r"react",                  "React",       "Frontend"),
        (r"ng-version",             "Angular",     "Frontend"),
        (r"__vue",                  "Vue.js",      "Frontend"),
        (r"jquery[/\-]([\d.]+)",    "jQuery",      "Library"),
        (r"bootstrap",              "Bootstrap",   "CSS Framework"),
        (r"cloudflare",             "Cloudflare",  "CDN"),
        (r"akamai",                 "Akamai",      "CDN"),
    ],
}

OUTDATED = {
    "PHP": ("5.", "medium", "Outdated PHP version detected", "PHP 5.x is end-of-life. Upgrade to PHP 8.x."),
    "Apache": ("2.2.", "medium", "Outdated Apache version", "Apache 2.2.x is end-of-life. Upgrade to 2.4.x."),
    "Nginx": ("1.1", "low", "Potentially outdated Nginx", "Consider upgrading to latest Nginx stable."),
}


def _fetch(url: str) -> tuple[dict, str]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Vector/1.0)"})
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            headers = {k.lower(): v for k, v in r.headers.items()}
            body    = r.read(50000).decode("utf-8", errors="ignore")
            return headers, body
    except urllib.error.HTTPError as e:
        headers = {k.lower(): v for k, v in e.headers.items()}
        return headers, ""
    except Exception:
        return {}, ""


_DETECTED_TECH_CACHE: dict[str, list[str]] = {}

def detect_technologies(target: str) -> list[str]:
    if target in _DETECTED_TECH_CACHE:
        return _DETECTED_TECH_CACHE[target]
    detected = {}
    headers, body = {}, ""
    for scheme in ["https", "http"]:
        headers, body = _fetch(f"{scheme}://{target}")
        if headers:
            break
    if not headers:
        return []
    for field, pattern, name_fn, category in SIGNATURES["headers"]:
        val = headers.get(field, "")
        if not val:
            continue
        m = re.search(pattern, val, re.IGNORECASE)
        if m:
            name = name_fn(m) if callable(name_fn) else name_fn
            detected[name] = category
    for entry in SIGNATURES["body"]:
        pattern, name, category = entry
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            actual_name = m.group(1).strip() if name is None and m.lastindex else name
            if actual_name:
                detected[actual_name] = category
    res = list(detected.keys())
    _DETECTED_TECH_CACHE[target] = res
    return res

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings  = []
    detected  = {}

    for scheme in ["https", "http"]:
        url = f"{scheme}://{target}"
        headers, body = _fetch(url)
        if headers:
            break

    if not headers:
        emit_finding("tech", "low", "Target unreachable via HTTP",
                     f"Could not fetch {target} over HTTP/HTTPS.", "")
        return findings

    # Header signatures
    for field, pattern, name_fn, category in SIGNATURES["headers"]:
        val = headers.get(field, "")
        if not val:
            continue
        m   = re.search(pattern, val, re.IGNORECASE)
        if m:
            name = name_fn(m) if callable(name_fn) else name_fn
            detected[name] = category

    # Body signatures
    for entry in SIGNATURES["body"]:
        pattern, name, category = entry
        m = re.search(pattern, body, re.IGNORECASE)
        if m:
            actual_name = m.group(1).strip() if name is None and m.lastindex else name
            if actual_name:
                detected[actual_name] = category

    _DETECTED_TECH_CACHE[target] = list(detected.keys())

    if detected:
        detail = "\n".join(f"{cat}: {name}" for name, cat in sorted(detected.items(), key=lambda x: x[1]))
        emit_finding("tech", "info", "Tech stack detected", detail, "")
        findings.append({"module": "tech", "severity": "info",
                         "title": "Tech stack detected",
                         "detail": detail, "fix": ""})

        # Check for outdated versions
        for tech, (prefix, sev, title, fix) in OUTDATED.items():
            for name in detected:
                if name.startswith(tech) and prefix in name:
                    emit_finding("tech", sev, title,
                                 f"Detected version: {name} — this version is end-of-life.", fix)
                    findings.append({"module": "tech", "severity": sev,
                                     "title": title, "detail": f"Version: {name}", "fix": fix})
    else:
        emit_finding("tech", "info", "Tech stack not determined",
                     "No recognisable signatures found in headers or body.", "")

    return findings
