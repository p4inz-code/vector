"""
CVE lookup module.
Queries NIST NVD API v2 for known CVEs matching detected software.
Free tier — no API key required (rate limited to 5 req/30s).
"""

import urllib.request
import urllib.error
import urllib.parse
import json
import time
import re
from typing import Callable

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_CVE_PER_PRODUCT = 5
REQUEST_DELAY       = 6.5  # seconds between requests (NVD free rate limit)


def _query_nvd(keyword: str) -> list[dict]:
    params  = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": MAX_CVE_PER_PRODUCT})
    url     = f"{NVD_API}?{params}"
    req     = urllib.request.Request(url, headers={"User-Agent": "Vector/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read())
            return data.get("vulnerabilities", [])
    except Exception:
        return []


def _cvss_to_severity(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    return "low"


def _extract_version(name: str) -> str | None:
    """Extract version from tech name like 'Apache 2.4.51'"""
    m = re.search(r"([\d]+\.[\d]+\.?[\d]*)", name)
    return m.group(1) if m else None


SEARCH_TERMS = {
    "WordPress":   "WordPress",
    "Drupal":      "Drupal",
    "Joomla":      "Joomla",
    "Apache":      "Apache HTTP Server",
    "Nginx":       "Nginx",
    "IIS":         "Microsoft IIS",
    "PHP":         "PHP",
    "jQuery":      "jQuery",
    "OpenSSL":     "OpenSSL",
    "MySQL":       "MySQL",
    "MongoDB":     "MongoDB",
    "Redis":       "Redis",
    "Elasticsearch":"Elasticsearch",
}


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    from modules.tech_fp import detect_technologies
    detected = detect_technologies(target)
    tech_names = []
    for key, term in SEARCH_TERMS.items():
        for d in detected:
            if key.lower() in d.lower():
                # Prefer full versioned name (e.g. "Nginx 1.18.0") when available
                tech_names.append((d if _extract_version(d) else key, d if _extract_version(d) else term))
                break

    if not tech_names:
        emit_finding("cve", "info", "No versioned/CMS product CVEs to query",
                     f"Detected stack ({', '.join(detected) if detected else 'none'}) exposes no vulnerable CMS or backend server version headers.", "")
        return findings

    for idx, (tech_key, search_term) in enumerate(tech_names[:6]):
        if idx > 0:
            time.sleep(REQUEST_DELAY)
        vulns = _query_nvd(search_term)

        if not vulns:
            continue

        for vuln in vulns[:MAX_CVE_PER_PRODUCT]:
            cve_id  = vuln.get("cve", {}).get("id", "Unknown CVE")
            desc_list = vuln.get("cve", {}).get("descriptions", [])
            desc    = next((d["value"] for d in desc_list if d.get("lang") == "en"), "No description.")
            metrics = vuln.get("cve", {}).get("metrics", {})

            # Try CVSS v3.1 first, then v3.0, then v2
            cvss_score = 0.0
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if key in metrics and metrics[key]:
                    try:
                        cvss_score = float(metrics[key][0]["cvssData"]["baseScore"])
                    except Exception:
                        pass
                    break

            severity = _cvss_to_severity(cvss_score)
            title    = f"{cve_id} — {tech_key} (CVSS {cvss_score:.1f})"
            # Truncate description
            short_desc = desc[:200] + "…" if len(desc) > 200 else desc
            fix      = f"Review {cve_id} at https://nvd.nist.gov/vuln/detail/{cve_id} and apply patches."

            emit_finding("cve", severity, title, short_desc, fix)
            findings.append({"module": "cve", "severity": severity,
                              "title": title, "detail": short_desc, "fix": fix})

    if not findings:
        emit_finding("cve", "info", "No CVEs matched",
                     "NVD returned no matching CVEs for detected technologies.", "")

    return findings
