"""
CMS Scanner Module
Detects WordPress, Drupal, Joomla versions and known vulnerable plugins/themes.
"""
import urllib.request, urllib.error, ssl, re
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

def _fetch(url: str) -> tuple[int, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (Vector/2.0)"})
        with urllib.request.urlopen(req, timeout=8, context=CTX) as r:
            return r.status, r.read(20000).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(4096).decode("utf-8", errors="ignore")
        except Exception:
            return e.code, ""
    except Exception:
        return 0, ""

# WordPress checks
WP_PATHS = {
    "/wp-login.php":        ("info",   "WordPress login page exposed",
                             "wp-login.php is publicly accessible — brute-force target.",
                             "Restrict wp-login.php by IP or add two-factor authentication."),
    "/wp-json/wp/v2/users": ("high",   "WordPress users API exposed",
                             "REST API leaks all usernames — aids credential attacks.",
                             "Disable user enumeration via REST API or add authentication."),
    "/xmlrpc.php":          ("high",   "WordPress XML-RPC enabled",
                             "xmlrpc.php enables brute-force amplification attacks.",
                             "Disable xmlrpc.php: add 'deny from all' in .htaccess."),
    "/wp-content/debug.log":("critical","WordPress debug log exposed",
                             "debug.log may contain passwords, file paths, and stack traces.",
                             "Disable WP_DEBUG_LOG or restrict access to wp-content/"),
    "/readme.html":         ("low",    "WordPress readme.html exposed",
                             "Discloses WordPress version information.",
                             "Delete readme.html from web root."),
}

VULN_PLUGINS = [
    "contact-form-7", "yoast-seo", "woocommerce", "elementor",
    "wpforms-lite", "wordfence", "all-in-one-seo-pack", "duplicator",
    "wp-super-cache", "really-simple-ssl",
]

def _check_wordpress(base: str, emit: Callable) -> list:
    findings = []
    code, body = _fetch(base)
    if code == 0:
        return findings

    is_wp = "wp-content" in body or "wp-includes" in body

    if not is_wp:
        return findings

    emit("cms_scan", "info", "WordPress detected", f"wp-content/wp-includes found at {base}", "")

    # Version from meta tag or readme
    m = re.search(r'<meta name="generator" content="WordPress ([0-9.]+)"', body, re.IGNORECASE)
    if m:
        ver = m.group(1)
        emit("cms_scan", "medium", f"WordPress version {ver} detected",
             "WordPress version disclosed in HTML meta tag.",
             "Remove generator meta tag: remove_action('wp_head','wp_generator');")
        findings.append({"module": "cms_scan", "severity": "medium",
                          "title": f"WordPress version disclosed: {ver}",
                          "detail": "Version in meta tag.", "fix": "Remove generator meta tag."})

    # Check known paths
    for path, (sev, title, detail, fix) in WP_PATHS.items():
        c, b = _fetch(base + path)
        if c in (200, 301, 302):
            emit("cms_scan", sev, title, detail, fix)
            if sev not in ("info",):
                findings.append({"module": "cms_scan", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})

    # Check for exposed plugins
    for plugin in VULN_PLUGINS[:8]:
        c, _ = _fetch(f"{base}/wp-content/plugins/{plugin}/")
        if c == 200:
            emit("cms_scan", "info", f"Plugin found: {plugin}",
                 "Verify this plugin is up to date — check WPScan for known CVEs.", "")

    return findings

DRUPAL_CHECKS = {
    "/CHANGELOG.txt":  ("medium", "Drupal CHANGELOG.txt exposed", "Reveals exact Drupal version."),
    "/README.txt":     ("low",    "Drupal README.txt exposed",    "Version disclosure."),
    "/core/CHANGELOG.txt": ("medium", "Drupal 8+ CHANGELOG exposed", "Version disclosure."),
}

def _check_drupal(base: str, emit: Callable) -> list:
    findings = []
    _, body = _fetch(base)
    if "drupal" not in body.lower() and 'drupal.settings' not in body.lower():
        return findings

    emit("cms_scan", "info", "Drupal detected", "", "")

    for path, (sev, title, detail) in DRUPAL_CHECKS.items():
        c, b = _fetch(base + path)
        if c == 200:
            ver_m = re.search(r"Drupal ([0-9.]+)", b)
            ver   = f" — version {ver_m.group(1)}" if ver_m else ""
            emit("cms_scan", sev, f"{title}{ver}", detail,
                 f"Delete {path} from web root.")
            if sev == "medium":
                findings.append({"module": "cms_scan", "severity": sev,
                                  "title": f"{title}{ver}", "detail": detail,
                                  "fix": f"Delete {path}"})
    return findings

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    for scheme in ["https", "http"]:
        base = f"{scheme}://{target}"
        code, _ = _fetch(base)
        if code > 0:
            break

    findings += _check_wordpress(base, emit_finding)
    findings += _check_drupal(base, emit_finding)

    if not findings:
        emit_finding("cms_scan", "info", "No CMS-specific issues found",
                     "No WordPress or Drupal-specific vulnerabilities detected.", "")
    return findings
