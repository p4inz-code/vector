"""
Directory & Endpoint Discovery module — Vector Pro
Bruteforces common sensitive paths using a built-in wordlist.
Detects exposed admin panels, config files, backups, and API endpoints.

Legal use: Only run against targets you own or have written authorisation for.
"""

import urllib.request
import urllib.error
import ssl
import concurrent.futures
import threading
from typing import Callable

# Common sensitive paths — focused on high-value targets for a professional tool
WORDLIST_STD = [
    # Admin panels
    "/admin", "/admin/", "/administrator", "/wp-admin", "/wp-admin/",
    "/cpanel", "/phpmyadmin", "/phpMyAdmin", "/pma",
    "/manager", "/management", "/control", "/controlpanel",
    # Config / backup files
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/config.php", "/config.yaml", "/config.yml", "/config.json",
    "/wp-config.php", "/web.config", "/app.config",
    "/backup.zip", "/backup.sql", "/db.sql", "/database.sql",
    "/site.tar.gz", "/backup.tar.gz",
    # Git / version control exposure
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.hg/hgrc",
    # API endpoints
    "/api", "/api/v1", "/api/v2", "/api/docs", "/swagger",
    "/swagger-ui.html", "/swagger.json", "/openapi.json",
    "/graphql", "/graphiql",
    # Log / debug files
    "/debug", "/debug.log", "/error.log", "/access.log",
    "/logs", "/server.log", "/application.log",
    # Common CMS
    "/wp-login.php", "/xmlrpc.php", "/wp-json/wp/v2/users",
    "/joomla/administrator", "/user/login", "/user/register",
    # Infrastructure
    "/server-status", "/server-info", "/.htaccess",
    "/nginx.conf", "/robots.txt", "/sitemap.xml",
    "/crossdomain.xml", "/clientaccesspolicy.xml",
    # Dev leftovers
    "/test", "/test.php", "/info.php", "/phpinfo.php",
    "/readme.txt", "/README.md", "/CHANGELOG.md", "/VERSION",
    "/.DS_Store", "/Thumbs.db",
]

WORDLIST_DEEP = WORDLIST_STD + [
    "/admin/login", "/admin/dashboard", "/admin/users",
    "/api/admin", "/api/config", "/api/health", "/api/status",
    "/internal", "/private", "/secret", "/hidden",
    "/uploads", "/upload", "/files", "/data",
    "/_admin", "/_debug", "/_profiler",
    "/console", "/shell", "/terminal",
    "/metrics", "/actuator", "/actuator/env", "/actuator/beans",
    "/health", "/status", "/ping", "/version",
    "/.well-known/security.txt",
    "/security.txt",
]

# Severity mapping by path category
def _classify_path(path: str, status: int) -> tuple[str, str]:
    """Returns (severity, reason)"""
    if status == 403:
        return "info", "Path returned 403 Forbidden (blocked by server or WAF)"
    path_l = path.lower()

    if any(x in path_l for x in [".env", "config.php", "wp-config", ".git/", "database.sql", "backup.sql", ".svn"]):
        return ("critical" if status == 200 else "info"), "Sensitive config/secret file exposed"
    if any(x in path_l for x in ["wp-admin", "phpmyadmin", "cpanel", "administrator", "/admin"]):
        return "high", "Admin panel accessible"
    if any(x in path_l for x in ["phpinfo", "server-status", "server-info", "debug", "actuator"]):
        return "high", "Server information disclosure"
    if any(x in path_l for x in ["backup", ".tar", ".zip", ".sql", "dump"]):
        return "high", "Backup or archive file exposed"
    if any(x in path_l for x in ["xmlrpc", "wp-json/wp/v2/users", "graphiql"]):
        return "medium", "Exploitable CMS endpoint"
    if any(x in path_l for x in ["swagger", "openapi", "api/docs", "graphql"]):
        return "medium", "API documentation exposed"
    if status == 200:
        return "low", "Accessible path found"
    return "info", "Redirect or partial access"

_print_lock = threading.Lock()

def _probe(base_url: str, path: str, ctx: ssl.SSLContext, timeout: float = 6.0) -> tuple[str, int, int] | None:
    """Returns (path, status_code, content_length) or None on error."""
    url = base_url.rstrip("/") + path
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (Vector Security Audit)",
        "Accept": "*/*",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            length = int(r.headers.get("Content-Length", 0) or 0)
            return path, r.status, length
    except urllib.error.HTTPError as e:
        if e.code in (200, 301, 302, 403):  # 403 = exists but blocked — still a finding
            return path, e.code, 0
        return None
    except Exception:
        return None


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    wordlist  = WORDLIST_DEEP if depth >= 2 else WORDLIST_STD

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE

    # Try HTTPS first, fall back to HTTP
    base_url = f"https://{target}"
    try:
        req = urllib.request.Request(f"{base_url}/", headers={"User-Agent": "Vector/1.0"})
        urllib.request.urlopen(req, timeout=5, context=ctx)
    except Exception:
        base_url = f"http://{target}"

    emit_finding("dirbrute", "info", f"Directory scan started — {len(wordlist)} paths",
                 f"Scanning {base_url} for exposed endpoints and files.", "")

    hits = []
    workers = 20 if depth >= 2 else 12

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(_probe, base_url, path, ctx): path for path in wordlist}
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result:
                hits.append(result)

    if not hits:
        emit_finding("dirbrute", "info", "No sensitive paths found",
                     f"No accessible sensitive paths detected across {len(wordlist)} probed paths.", "")
        return findings

    # Sort by severity
    for path, status, length in sorted(hits, key=lambda x: x[0]):
        sev, reason = _classify_path(path, status)
        status_label = {200: "200 OK", 301: "301 Redirect", 302: "302 Redirect", 403: "403 Forbidden"}.get(status, str(status))
        title  = f"Path found: {path} [{status_label}]"
        detail = (f"{reason}. URL: {base_url}{path}\n"
                  f"Status: {status_label}" +
                  (f"  |  Content-Length: {length} bytes" if length else ""))
        fix = ("Remove or password-protect this path immediately. "
               "Ensure sensitive files are outside the web root." if sev in ("critical", "high")
               else "Review whether this path should be publicly accessible.")

        emit_finding("dirbrute", sev, title, detail, fix)
        findings.append({"module": "dirbrute", "severity": sev,
                          "title": title, "detail": detail, "fix": fix})

    return findings
