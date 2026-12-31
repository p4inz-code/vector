"""
Wayback & Historical URL Intelligence Module.
Queries Internet Archive CDX API (keyless) for historical sensitive paths and query params.
"""
from __future__ import annotations

import json
from typing import Callable
from urllib.parse import quote, urlparse

from net_guard import safe_get
from version import USER_AGENT

SENSITIVE_HIGH = (
    ".env", ".git/", ".htpasswd", ".htaccess", ".sql", ".bak", ".old",
    "id_rsa", "wp-config", "config.json", "secrets.json", "credentials",
    ".ds_store", "docker-compose", ".npmrc", ".pypirc",
)
SENSITIVE_MED = (
    "/swagger", "/openapi", "/graphql", "/graphiql", "/actuator",
    "/admin", "/phpinfo", "/server-status", "/api-docs", "/v1/", "/v2/",
)
PARAM_KEYS = ("redirect=", "next=", "url=", "return=", "returnurl=", "token=", "apikey=", "api_key=", "debug=")


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    host = target.split("/")[0].split(":")[0]
    limit = 300 if depth >= 3 else (150 if depth == 2 else 60)

    cdx_url = (
        f"https://web.archive.org/cdx/search/cdx"
        f"?url={quote(host)}/*"
        f"&output=json&fl=original,statuscode,mimetype"
        f"&filter=statuscode:200|301|302&collapse=urlkey&limit={limit}"
    )

    resp = safe_get(
        cdx_url,
        timeout=12.0,
        max_bytes=1_048_576,
        headers={"User-Agent": USER_AGENT},
    )
    if resp is None or resp.status_code == 429 or resp.status_code >= 500:
        code_txt = f"HTTP {resp.status_code}" if resp else "unreachable"
        emit_finding(
            "wayback",
            "info",
            "Wayback CDX lookup skipped or rate-limited",
            f"Internet Archive CDX returned {code_txt} for {host}.",
            "",
        )
        return findings

    try:
        rows = json.loads(resp.text or "[]")
    except Exception:
        rows = []

    if not isinstance(rows, list) or len(rows) <= 1:
        emit_finding(
            "wayback",
            "info",
            "No archived URLs returned from Wayback CDX",
            f"No indexed historical snapshots matched {host}.",
            "",
        )
        return findings

    urls = [r[0] for r in rows[1:] if isinstance(r, list) and r and isinstance(r[0], str)]
    high_hits: list[str] = []
    med_hits: list[str] = []
    param_hits: list[str] = []
    seen_paths: set[str] = set()

    for raw_url in urls:
        low = raw_url.lower()
        parsed = urlparse(raw_url)
        clean = f"{parsed.path or '/'}{('?' + parsed.query) if parsed.query else ''}"
        if clean in seen_paths:
            continue
        seen_paths.add(clean)

        if any(sig in low for sig in SENSITIVE_HIGH):
            high_hits.append(raw_url)
        elif any(sig in low for sig in SENSITIVE_MED):
            med_hits.append(raw_url)
        if parsed.query and any(pk in parsed.query.lower() for pk in PARAM_KEYS):
            param_hits.append(raw_url)

    emit_finding(
        "wayback",
        "info",
        f"Wayback archived URLs indexed ({len(urls)})",
        f"Retrieved {len(urls)} historical endpoints for {host} from Wayback CDX.",
        "",
    )

    if high_hits:
        ev = "\n".join(high_hits[:10])
        emit_finding(
            "wayback",
            "high",
            f"Archived sensitive file paths ({len(high_hits)})",
            f"Wayback CDX recorded sensitive file paths: {', '.join(high_hits[:4])}",
            "Verify these historical files are purged from origin storage and rotated if once exposed.",
        )
        findings.append({
            "module": "wayback",
            "severity": "high",
            "title": f"Archived sensitive file paths ({len(high_hits)})",
            "detail": ev,
            "fix": "Confirm files return 404/410 and rotate exposed credentials.",
        })

    if med_hits:
        ev = "\n".join(med_hits[:10])
        emit_finding(
            "wayback",
            "medium",
            f"Archived API / admin endpoints ({len(med_hits)})",
            f"Historical admin or schema routes recorded: {', '.join(med_hits[:4])}",
            "Ensure deprecated admin and schema endpoints require auth or are disabled.",
        )
        findings.append({
            "module": "wayback",
            "severity": "medium",
            "title": f"Archived API / admin endpoints ({len(med_hits)})",
            "detail": ev,
            "fix": "Audit access controls on legacy API and admin routes.",
        })

    if param_hits:
        emit_finding(
            "wayback",
            "low",
            f"Archived redirect/token query parameters ({len(param_hits)})",
            "Sample parameters: " + ", ".join(param_hits[:6]),
            "Verify legacy redirect or token parameters are not accepted unvalidated.",
        )
        findings.append({
            "module": "wayback",
            "severity": "low",
            "title": f"Archived query parameters ({len(param_hits)})",
            "detail": ", ".join(param_hits[:6]),
            "fix": "Validate redirect and token parameters strictly.",
        })

    return findings
