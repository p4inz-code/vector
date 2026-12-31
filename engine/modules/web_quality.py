"""
Website Code Quality, Frontend Hygiene, SEO & Standards Audit Module.
Audits SRI, reverse tabnabbing (target=_blank), mixed content, sensitive HTML comments,
compression, meta/viewport hygiene, security.txt, and robots.txt sensitive paths.
"""
import re
import time
from typing import Callable
import requests


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    t0 = time.perf_counter()
    resp = None
    base_url = f"https://{target}"
    try:
        resp = requests.get(base_url, timeout=8)
    except Exception:
        base_url = f"http://{target}"
        try:
            resp = requests.get(base_url, timeout=8)
        except Exception as ex:
            emit_finding("webquality", "info", "Web quality check skipped",
                         f"Could not fetch {target}: {ex}", "")
            return findings

    elapsed_ms = int((time.perf_counter() - t0) * 1000)
    html = resp.text or ""
    is_https = resp.url.lower().startswith("https://")

    # 1. Compression & performance
    enc = resp.headers.get("Content-Encoding", "")
    if not enc and len(html) > 2048:
        emit_finding("webquality", "low", "HTTP compression not enabled",
                     f"Response ({len(html)} bytes, {elapsed_ms} ms) lacks gzip/br Content-Encoding.",
                     "Enable Brotli (br) or gzip compression on your web server or CDN.")
        findings.append({"module": "webquality", "severity": "low", "title": "HTTP compression not enabled"})

    if elapsed_ms > 2000:
        emit_finding("webquality", "low", f"Slow TTFB / response ({elapsed_ms} ms)",
                     f"Root page {resp.url} took {elapsed_ms} ms to respond.",
                     "Enable edge caching, optimize backend queries, or use a CDN.")
        findings.append({"module": "webquality", "severity": "low", "title": "Slow root response"})

    # 2. External scripts without Subresource Integrity (SRI)
    ext_scripts = re.findall(r'<script\b([^>]*\bsrc=["\'](https?://[^"\']+)["\'][^>]*)>', html, re.IGNORECASE)
    no_sri = [url for attrs, url in ext_scripts if "integrity=" not in attrs.lower() and target not in url.lower()]
    if no_sri:
        sample = ", ".join(no_sri[:4])
        emit_finding("webquality", "low", f"External scripts missing SRI ({len(no_sri)})",
                     f"Third-party scripts loaded without integrity= hash verification: {sample}",
                     "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" attributes to third-party scripts.")
        findings.append({"module": "webquality", "severity": "low", "title": "External scripts missing SRI"})

    # 3. Reverse tabnabbing: target="_blank" without rel="noopener"
    blank_links = re.findall(r'<a\b([^>]*target=["\']_blank["\'][^>]*)>', html, re.IGNORECASE)
    unsafe_blank = [a for a in blank_links if "noopener" not in a.lower() and "noreferrer" not in a.lower()]
    if unsafe_blank:
        emit_finding("webquality", "low", f"Links with target=_blank missing rel=noopener ({len(unsafe_blank)})",
                     "External links opening in a new tab without rel=\"noopener noreferrer\" can expose window.opener.",
                     "Add rel=\"noopener noreferrer\" to all target=\"_blank\" links.")
        findings.append({"module": "webquality", "severity": "low", "title": "Missing rel=noopener on target=_blank"})

    # 4. Mixed content on HTTPS pages
    if is_https:
        mixed = re.findall(r'(?:src|href)=["\'](http://[^"\']+)["\']', html, re.IGNORECASE)
        mixed_assets = [u for u in mixed if not u.startswith("http://www.w3.org")]
        if mixed_assets:
            sample = ", ".join(dict.fromkeys(mixed_assets[:4]))
            emit_finding("webquality", "medium", f"Mixed HTTP content on HTTPS page ({len(mixed_assets)})",
                         f"Insecure http:// references found on HTTPS page: {sample}",
                         "Upgrade all asset URLs to https:// or protocol-relative paths.")
            findings.append({"module": "webquality", "severity": "medium", "title": "Mixed HTTP content"})

    # 5. Sensitive HTML comments
    comments = re.findall(r'<!--(.*?)-->', html, re.DOTALL)
    sens_kw = ("todo", "fixme", "password", "secret", "api_key", "apikey", "token", "staging", "debug", "admin")
    flagged_comments = []
    for c in comments:
        cl = c.strip()
        if any(k in cl.lower() for k in sens_kw) and len(cl) < 300:
            flagged_comments.append(cl.replace("\n", " ")[:120])
    if flagged_comments:
        emit_finding("webquality", "medium", f"Sensitive/developer HTML comments ({len(flagged_comments)})",
                     "Developer or sensitive keywords found in public HTML comments: " + " | ".join(flagged_comments[:3]),
                     "Strip internal comments from production HTML builds.")
        findings.append({"module": "webquality", "severity": "medium", "title": "Sensitive HTML comments"})

    # 6. SEO & Responsive Viewport checks
    missing_meta = []
    if not re.search(r'<title\b[^>]*>.+?</title>', html, re.IGNORECASE | re.DOTALL):
        missing_meta.append("<title>")
    if not re.search(r'<meta\b[^>]*name=["\']description["\']', html, re.IGNORECASE):
        missing_meta.append("meta description")
    if not re.search(r'<meta\b[^>]*name=["\']viewport["\']', html, re.IGNORECASE):
        missing_meta.append("meta viewport")
    if missing_meta:
        emit_finding("webquality", "low", f"Missing HTML metadata ({len(missing_meta)})",
                     "Missing standard metadata tags: " + ", ".join(missing_meta),
                     "Add <title>, meta description, and responsive meta viewport tags.")
        findings.append({"module": "webquality", "severity": "low", "title": "Missing HTML metadata"})

    # 7. robots.txt sensitive paths hygiene (security.txt moved to wellknown_oidc)
    try:
        rob_r = requests.get(f"{base_url}/robots.txt", timeout=4)
        if rob_r.status_code == 200 and rob_r.text:
            sens_paths = ("/admin", "/api", "/staging", "/backup", "/internal", "/config", "/.git", "/private")
            hits = [ln.strip() for ln in rob_r.text.splitlines()
                    if ln.lower().startswith("disallow:") and any(p in ln.lower() for p in sens_paths)]
            if hits:
                emit_finding("webquality", "low", f"robots.txt discloses sensitive paths ({len(hits)})",
                             "Sensitive paths listed in robots.txt: " + " | ".join(hits[:5]),
                             "Ensure disallowed admin/staging paths require authentication and are not relied on for secrecy.")
                findings.append({"module": "webquality", "severity": "low", "title": "robots.txt discloses sensitive paths"})
    except Exception:
        pass

    if not findings:
        emit_finding("webquality", "info", "Website hygiene & standards look good",
                     f"Root page responded in {elapsed_ms} ms with clean SRI, links, metadata, and no mixed content.", "")

    return findings
