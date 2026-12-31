"""
Subdomain Takeover Detection Module
Checks for dangling CNAME records pointing to unclaimed cloud services.
"""
import socket, subprocess, re
from typing import Callable

# Service fingerprints for unclaimed resources
TAKEOVER_SIGNATURES = {
    "github.io":           ("There isn't a GitHub Pages site here",
                            "GitHub Pages", "high"),
    "amazonaws.com":       ("NoSuchBucket", "AWS S3", "critical"),
    "s3.amazonaws.com":    ("NoSuchBucket", "AWS S3", "critical"),
    "azurewebsites.net":   ("404 Web Site not found", "Azure Web Apps", "high"),
    "cloudapp.azure.com":  ("404 Not Found", "Azure Cloud", "high"),
    "herokuapp.com":       ("No such app", "Heroku", "high"),
    "herokudns.com":       ("No such app", "Heroku", "high"),
    "zendesk.com":         ("Help Center Closed", "Zendesk", "high"),
    "ghost.io":            ("The thing you were looking for is no longer here",
                            "Ghost", "medium"),
    "helpscoutdocs.com":   ("No settings were found", "HelpScout", "medium"),
    "freshdesk.com":       ("There is no helpdesk here", "Freshdesk", "medium"),
    "unbounce.com":        ("The requested URL was not found", "Unbounce", "medium"),
    "strikingly.com":      ("page not found", "Strikingly", "medium"),
    "shopify.com":         ("Sorry, this shop is currently unavailable", "Shopify", "medium"),
    "tumblr.com":          ("There's nothing here", "Tumblr", "medium"),
    "wordpress.com":       ("Do you want to register", "WordPress.com", "medium"),
    "surge.sh":            ("project not found", "Surge.sh", "medium"),
    "netlify.app":         ("Not Found - Request ID", "Netlify", "medium"),
    "vercel.app":          ("The deployment could not be found", "Vercel", "medium"),
}

import urllib.request, urllib.error, ssl
from version import USER_AGENT
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

def _get_cname(hostname: str) -> str:
    try:
        out = subprocess.check_output(
            ["nslookup", "-type=CNAME", hostname],
            stderr=subprocess.DEVNULL, timeout=6, text=True
        )
        m = re.search(r"canonical name\s*=\s*(.+)", out, re.IGNORECASE)
        return m.group(1).strip().rstrip(".") if m else ""
    except Exception:
        return ""

def _fetch_body(url: str) -> str:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
            return r.read(4096).decode("utf-8", errors="ignore").lower()
    except urllib.error.HTTPError as e:
        try:
            return e.read(4096).decode("utf-8", errors="ignore").lower()
        except Exception:
            return ""
    except Exception:
        return ""

def _resolves(hostname: str) -> bool:
    try:
        socket.gethostbyname(hostname)
        return True
    except Exception:
        return False

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    # Check the main target
    cname = _get_cname(target)
    if cname:
        emit_finding("subdomain_takeover", "info",
                     f"CNAME found: {target} → {cname}", "", "")

    # Check common subdomains for dangling CNAMEs
    check_subs = ["www", "mail", "blog", "shop", "api", "dev", "staging",
                  "help", "support", "docs", "cdn", "static", "assets"]
    if depth < 2:
        check_subs = check_subs[:8]

    for sub in check_subs:
        hostname = f"{sub}.{target}"
        if not _resolves(hostname):
            # Check if CNAME exists but doesn't resolve
            cname = _get_cname(hostname)
            if cname:
                emit_finding("subdomain_takeover", "critical",
                             f"Dangling CNAME: {hostname}",
                             f"CNAME points to {cname} which does not resolve. "
                             "Potential subdomain takeover — attacker could register this service.",
                             f"Remove or update the DNS CNAME record for {hostname}.")
                findings.append({"module": "subdomain_takeover", "severity": "critical",
                                  "title": f"Dangling CNAME: {hostname}",
                                  "detail": f"→ {cname} (does not resolve)",
                                  "fix": "Remove DNS record or claim the service."})
            continue

        # Subdomain resolves — check for takeover signatures
        for scheme in ["https", "http"]:
            body = _fetch_body(f"{scheme}://{hostname}")
            if not body:
                continue
            for svc_domain, (fingerprint, svc_name, sev) in TAKEOVER_SIGNATURES.items():
                if svc_domain in _get_cname(hostname) and fingerprint.lower() in body:
                    emit_finding("subdomain_takeover", sev,
                                 f"Subdomain takeover possible: {hostname}",
                                 f"{hostname} CNAME points to unclaimed {svc_name} resource. "
                                 f"Fingerprint '{fingerprint}' found in response.",
                                 f"Claim the resource on {svc_name} or remove the DNS record.")
                    findings.append({"module": "subdomain_takeover", "severity": sev,
                                      "title": f"Takeover: {hostname} → {svc_name}",
                                      "detail": f"Unclaimed {svc_name} resource.",
                                      "fix": f"Claim or remove {svc_name} resource."})
            break

    if not findings:
        emit_finding("subdomain_takeover", "info",
                     "No subdomain takeover candidates found",
                     "No dangling CNAMEs or unclaimed service fingerprints detected.", "")
    return findings
