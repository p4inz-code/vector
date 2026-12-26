"""
Information Disclosure Module
Finds exposed sensitive files: .env, .git, backup files, debug pages, config leaks.
"""
import urllib.request, urllib.error, ssl, re
from typing import Callable

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode    = ssl.CERT_NONE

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
    (r"password\s*=\s*['\"].+['\"]",    "critical", "Password in response body"),
    (r"api[_-]?key\s*=\s*['\"].+['\"]", "critical", "API key in response body"),
    (r"secret\s*=\s*['\"].+['\"]",      "critical", "Secret in response body"),
    (r"DB_PASSWORD\s*=\s*.+",           "critical", "DB password in env file"),
    (r"mysql://[^:\s]+:[^@\s]+@",       "critical", "Database connection string"),
    (r"exception|stack trace|traceback", "medium",  "Stack trace in response"),
]

def _check(url: str) -> tuple[int, str]:
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Vector/2.0"})
        with urllib.request.urlopen(req, timeout=6, context=CTX) as r:
            body = r.read(4096).decode("utf-8", errors="ignore")
            return r.status, body
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return 0, ""

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    paths    = SENSITIVE_PATHS if depth >= 2 else SENSITIVE_PATHS[:20]

    for scheme in ["https", "http"]:
        base = f"{scheme}://{target}"
        code, _ = _check(base)
        if code > 0:
            break

    for path, sev, title, detail in paths:
        code, body = _check(base + path)
        if code in (200, 206):
            fix = f"Remove {path} from the web root immediately. Add to .gitignore."
            emit_finding("info_disclosure", sev, title,
                         f"{base}{path} returns HTTP 200. {detail}", fix)
            findings.append({"module": "info_disclosure", "severity": sev,
                              "title": title, "detail": detail, "fix": fix})

            # Scan body for embedded secrets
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
