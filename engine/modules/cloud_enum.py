"""
Cloud Storage Bucket & Container Enumeration Module (Keyless).
Checks derived target brand slugs across S3, Azure Blob, GCS, and DO Spaces.
"""
from __future__ import annotations

import concurrent.futures
import re
from typing import Callable

from net_guard import safe_get
from version import USER_AGENT

SUFFIXES = (
    "", "-assets", "-static", "-media", "-uploads", "-backup",
    "-backups", "-dev", "-staging", "-prod", "-public", "-data",
    "-files", "-logs", "-cdn", "-storage", "-web", "-app",
)


def _brand_slugs(target: str, depth: int) -> list[str]:
    host = target.split("/")[0].split(":")[0].lower()
    parts = [p for p in host.split(".") if p and p != "www"]
    base = re.sub(r"[^a-z0-9-]", "-", parts[0]) if parts else "target"
    cap = 18 if depth >= 3 else (12 if depth == 2 else 6)
    slugs = []
    for suf in SUFFIXES[:cap]:
        slug = f"{base}{suf}".strip("-")
        if len(slug) >= 3 and slug not in slugs:
            slugs.append(slug)
    if len(parts) >= 2:
        joined = f"{parts[0]}-{parts[1]}"
        if joined not in slugs:
            slugs.append(joined)
    return slugs


def _probe_bucket(provider: str, url: str, list_marker: str) -> tuple[str, str, str] | None:
    resp = safe_get(
        url,
        timeout=4.0,
        max_bytes=8192,
        headers={"User-Agent": USER_AGENT},
        allow_redirects=False,
    )
    if resp is None:
        return None
    if resp.status_code == 200 and list_marker in resp.text:
        return ("critical", provider, f"Public listable bucket: {url}")
    if resp.status_code == 403:
        return ("info", provider, f"Existing private bucket (403 Forbidden): {url}")
    return None


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    slugs = _brand_slugs(target, depth)

    tasks: list[tuple[str, str, str]] = []
    for slug in slugs:
        tasks.append(("AWS S3", f"https://{slug}.s3.amazonaws.com/", "<ListBucketResult"))
        tasks.append(("Google GCS", f"https://storage.googleapis.com/{slug}/", "<ListBucketResult"))
        tasks.append(("Azure Blob", f"https://{slug}.blob.core.windows.net/assets?restype=container&comp=list", "<EnumerationResults"))
        if depth >= 2:
            tasks.append(("DO Spaces", f"https://{slug}.nyc3.digitaloceanspaces.com/", "<ListBucketResult"))

    open_buckets: list[tuple[str, str]] = []
    private_buckets: list[tuple[str, str]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_probe_bucket, prov, u, mark) for prov, u, mark in tasks]
        for fut in concurrent.futures.as_completed(futs, timeout=20):
            try:
                res = fut.result()
                if res is None:
                    continue
                sev, prov, msg = res
                if sev == "critical":
                    open_buckets.append((prov, msg))
                else:
                    private_buckets.append((prov, msg))
            except Exception:
                continue

    for prov, msg in open_buckets:
        emit_finding(
            "cloud_enum",
            "critical",
            f"Open {prov} storage bucket",
            msg,
            f"Disable public anonymous listing and Block Public Access on this {prov} container.",
        )
        findings.append({
            "module": "cloud_enum",
            "severity": "critical",
            "title": f"Open {prov} storage bucket",
            "detail": msg,
            "fix": "Disable anonymous bucket listing immediately.",
        })

    if private_buckets:
        emit_finding(
            "cloud_enum",
            "info",
            f"Existing private cloud buckets detected ({len(private_buckets)})",
            "Access-controlled (403) endpoints matching target slug:\n" + "\n".join(m for _, m in private_buckets[:6]),
            "",
        )
    elif not open_buckets:
        emit_finding(
            "cloud_enum",
            "info",
            f"Cloud bucket enumeration clear ({len(tasks)} checks)",
            f"No publicly listable S3/GCS/Azure/Spaces containers found for {len(slugs)} target slug(s).",
            "",
        )

    return findings
