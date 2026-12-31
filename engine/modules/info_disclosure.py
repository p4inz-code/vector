"""
Information Disclosure Module
Finds exposed sensitive files: .env, .git, backup files, debug pages, config leaks.
"""
import re, concurrent.futures
from typing import Callable
import requests

SENSITIVE_PATHS = [
    ("/.env",                  "critical", ".env file exposed",       "Environment file may contain DB passwords, API keys, secrets."),
    ("/.env.local",            "critical", ".env.local exposed",      "Local environment file with credentials exposed."),
    ("/.env.production",       "critical", ".env.production exposed",  "Production environment credentials exposed."),
    ("/.git/config",           "critical", "Git config exposed",       ".git directory accessible — full source code may be downloadable."),
    ("/.git/HEAD",             "critical", "Git HEAD exposed",         ".git directory accessible — repository data leaking."),
    ("/config.php",            "high",     "config.php exposed",       "PHP config file may contain DB credentials."),
    ("/wp-config.php",         "high",     "WordPress config exposed",  "WordPress database credentials exposed."),
    ("/config.yml",            "high",     "YAML config exposed",      "Application config with potential secrets."),
    ("/config.yaml",           "high",     "YAML config exposed",      "Application config with potential secrets."),
    ("/database.yml",          "high",     "Database config exposed",  "Rails-style database configuration leaked."),
    ("/phpinfo.php",           "high",     "phpinfo() page exposed",   "PHP configuration, environment, and server info disclosed."),
    ("/info.php",              "high",     "PHP info page",            "PHP environment information disclosure."),
    ("/server-status",         "high",     "Apache server-status",     "Apache mod_status discloses active connections and requests."),
    ("/server-info",           "high",     "Apache server-info",       "Apache mod_info discloses module configuration."),
    ("/debug",                 "medium",   "Debug page exposed",       "Application debug interface may disclose stack traces and config."),
    ("/debug/default/view",    "medium",   "Yii debug toolbar",        "Yii2 debug toolbar exposed in production."),
    ("/_profiler",             "medium",   "Symfony profiler",         "Symfony profiler exposes request/response details and config."),
    ("/trace",                 "medium",   "Trace endpoint",           "Application trace endpoint may expose internals."),
    ("/backup.zip",            "high",     "Backup archive found",     "Application backup file publicly accessible."),
    ("/backup.tar.gz",         "high",     "Backup archive found",     "Application backup file publicly accessible."),
    ("/dump.sql",              "critical", "SQL dump exposed",         "Database dump file publicly accessible."),
    ("/db.sql",                "critical", "SQL dump exposed",         "Database backup file publicly accessible."),
    ("/access.log",            "high",     "Access log exposed",       "Web server access log publicly readable."),
    ("/error.log",             "high",     "Error log exposed",        "Application error log publicly readable — may contain stack traces."),
    ("/crossdomain.xml",       "medium",   "crossdomain.xml found",    "Flash cross-domain policy — check for overly permissive settings."),
    ("/clientaccesspolicy.xml","medium",   "clientaccesspolicy.xml",   "Silverlight policy file — check for wildcards."),
]

CONTENT_LEAKS = [
    (r"password\s*=\s*['\"][^'\"\r\n]{1,128}['\"]",    "critical", "Password in response body"),
    (r"api[_-]?key\s*=\s*['\"][^'\"\r\n]{1,128}['\"]", "critical", "API key in response body"),
    (r"secret\s*=\s*['\"][^'\"\r\n]{1,128}['\"]",      "critical", "Secret in response body"),
    (r"DB_PASSWORD\s*=\s*[^\s\r\n]{1,128}",            "critical", "DB password in env file"),
    (r"mysql://[^:\s]{1,64}:[^@\s]{1,64}@",            "critical", "Database connection string"),
    (r"exception|stack trace|traceback",               "medium",   "Stack trace in response"),
]

def _check(url: str) -> tuple[int, str]:
    try:
        r = requests.get(url, timeout=4, allow_redirects=False)
        return r.status_code, (r.text[:4096] if r.text else "")
    except Exception:
        return 0, ""

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    paths    = SENSITIVE_PATHS if depth >= 2 else SENSITIVE_PATHS[:20]

    base = f"https://{target}"
    root_code, root_body = 0, ""
    for scheme in ["https", "http"]:
        base = f"{scheme}://{target}"
        root_code, root_body = _check(base)
        if root_code > 0:
            break

    is_spa_html = "<html" in root_body.lower()

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(_check, base + p): (p, s, t, d) for p, s, t, d in paths}
        for fut in concurrent.futures.as_completed(futs):
            path, sev, title, detail = futs[fut]
            code, body = fut.result()
            if code in (200, 206):
                # Ignore SPA catch-all HTML fallbacks masquerading as config/secret files
                if is_spa_html and ("<html" in body.lower() or "<!doctype html" in body.lower()):
                    continue
                fix = f"Remove {path} from the web root immediately. Add to .gitignore."
                emit_finding("info_disclosure", sev, title,
                             f"{base}{path} returns HTTP 200. {detail}", fix)
                findings.append({"module": "info_disclosure", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})

                if body:
                    for pattern, leak_sev, leak_title in CONTENT_LEAKS:
                        if re.search(pattern, body, re.IGNORECASE):
                            emit_finding("info_disclosure", leak_sev,
                                         f"{leak_title} in {path}",
                                         f"Pattern matched in response body of {path}.",
                                         "Remove file from public access immediately.")
                            findings.append({"module": "info_disclosure",
                                              "severity": leak_sev,
                                              "title": leak_title,
                                              "detail": f"Found in {path}",
                                              "fix": "Remove file from web root."})
                            break

    if not findings:
        emit_finding("info_disclosure", "info", "No sensitive files found",
                     "Common sensitive paths returned no accessible content.", "")
    return findings
