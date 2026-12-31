"""
JavaScript Secret, Sourcemap & Endpoint Audit Module.
Inspects external JS bundles with strict size/ReDoS limits and masks secret evidence.
"""
from __future__ import annotations

import math
import re
from typing import Callable
from urllib.parse import urljoin, urlparse

from context import get_context
from net_guard import safe_get
from version import USER_AGENT

MAX_SCRIPT_BYTES = 1_572_864  # 1.5 MB cap

NOISE_DOMAINS = (
    "google-analytics.com", "googletagmanager.com", "doubleclick.net",
    "connect.facebook.net", "static.cloudflareinsights.com",
    "js-agent.newrelic.com", "browser.sentry-cdn.com", "cdn.segment.com",
    "static.hotjar.com", "widget.intercom.io", "cdnjs.cloudflare.com",
    "unpkg.com", "cdn.jsdelivr.net", "code.jquery.com",
)

# Linear regexes (no nested quantifiers) targeting high-specificity credential formats
SECRET_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("high", "AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("high", "Google API Key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("high", "GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,80}\b")),
    ("high", "Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,80}\b")),
    ("high", "Stripe Live Key", re.compile(r"\bsk_live_[0-9a-zA-Z]{20,64}\b")),
    ("critical", "Private Key Material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("high", "Hardcoded Webhook URL", re.compile(r"https://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/[A-Za-z0-9/_-]{16,120}")),
]

INTERNAL_URL_RE = re.compile(
    r"https?://[A-Za-z0-9.-]+\.(?:internal|local|corp|lan|intranet)\b(?::\d+)?(?:/[A-Za-z0-9._/?=-]{0,60})?",
    re.IGNORECASE,
)


def mask_secret(value: str) -> str:
    """Redact middle characters so reports prove exposure without leaking live keys."""
    s = value.strip()
    if len(s) <= 10:
        return s[:2] + "••••" + s[-2:] if len(s) > 4 else "••••"
    return f"{s[:4]}••••{s[-4:]}"


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _is_vendor_noise(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in NOISE_DOMAINS)


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ctx = get_context(target)
    snap = ctx.get_root()
    if not snap.base_url or not snap.html:
        emit_finding(
            "js_secrets",
            "info",
            "JS bundle scan skipped",
            f"Root HTML unavailable for {target}.",
            "",
        )
        return findings

    cap = 45 if depth >= 3 else (25 if depth == 2 else 12)
    raw_srcs = re.findall(r'<script\b[^>]*\bsrc=["\']([^"\']+)["\']', snap.html, re.IGNORECASE)

    bundle_urls: list[str] = []
    seen_u: set[str] = set()
    for src in raw_srcs:
        full = urljoin(snap.base_url + "/", src.strip())
        if full in seen_u or _is_vendor_noise(full):
            continue
        seen_u.add(full)
        bundle_urls.append(full)
        if len(bundle_urls) >= cap:
            break

    if not bundle_urls:
        emit_finding(
            "js_secrets",
            "info",
            "No first-party external JS bundles found",
            "Root page references zero non-vendor external scripts.",
            "",
        )
        return findings

    secret_hits: list[tuple[str, str, str, str]] = []
    internal_hits: list[str] = []
    sourcemap_hits: list[str] = []

    for js_url in bundle_urls:
        resp = safe_get(
            js_url,
            timeout=6.0,
            max_bytes=MAX_SCRIPT_BYTES,
            headers={"User-Agent": USER_AGENT},
            allow_private=ctx.allow_private,
        )
        if resp is None or resp.status_code >= 400 or not resp.text:
            continue
        body = resp.text

        # Check rules with entropy sanity check for token noise
        for sev, label, pattern in SECRET_RULES:
            for m in pattern.finditer(body):
                raw = m.group(0)
                if "KEY-----" not in raw and _shannon_entropy(raw) < 3.0:
                    continue
                secret_hits.append((sev, label, js_url, mask_secret(raw)))
                if len(secret_hits) >= 12:
                    break

        for im in INTERNAL_URL_RE.finditer(body):
            u = im.group(0)
            if u not in internal_hits:
                internal_hits.append(u)
                if len(internal_hits) >= 10:
                    break

        # Check sourcemap disclosure
        map_m = re.search(r"//#\s*sourceMappingURL=([^\s]+)", body[-4096:])
        if map_m or js_url.split("?")[0].endswith(".js"):
            map_url = (
                urljoin(js_url, map_m.group(1).strip())
                if map_m and not map_m.group(1).startswith("data:")
                else js_url.split("?")[0] + ".map"
            )
            if map_url not in sourcemap_hits and len(sourcemap_hits) < 6:
                mresp = safe_get(
                    map_url,
                    timeout=4.0,
                    max_bytes=4096,
                    headers={"User-Agent": USER_AGENT},
                    allow_private=ctx.allow_private,
                    method="HEAD",
                )
                if mresp is not None and mresp.status_code == 200:
                    sourcemap_hits.append(map_url)

    for sev, label, js_url, masked in secret_hits:
        emit_finding(
            "js_secrets",
            sev,
            f"JS secret exposed: {label}",
            f"Detected {label} ({masked}) inside {js_url}",
            "Revoke the exposed secret immediately and move credentials to server-side environment variables.",
        )
        findings.append({
            "module": "js_secrets",
            "severity": sev,
            "title": f"JS secret exposed: {label}",
            "detail": f"{masked} in {js_url}",
            "fix": "Revoke credential and remove from frontend bundle.",
        })

    if sourcemap_hits:
        emit_finding(
            "js_secrets",
            "medium",
            f"Public JavaScript sourcemaps (.js.map) ({len(sourcemap_hits)})",
            "Accessible source maps expose readable TypeScript/JSX source: " + ", ".join(sourcemap_hits[:4]),
            "Strip sourceMappingURL directives and restrict .js.map files in production builds.",
        )
        findings.append({
            "module": "js_secrets",
            "severity": "medium",
            "title": f"Public sourcemaps ({len(sourcemap_hits)})",
            "detail": ", ".join(sourcemap_hits[:4]),
            "fix": "Restrict public access to .js.map files.",
        })

    if internal_hits:
        emit_finding(
            "js_secrets",
            "low",
            f"Internal host references in JS ({len(internal_hits)})",
            "Found internal URLs in frontend code: " + ", ".join(internal_hits[:5]),
            "Remove internal environment hostnames from public client bundles.",
        )
        findings.append({
            "module": "js_secrets",
            "severity": "low",
            "title": f"Internal host references in JS ({len(internal_hits)})",
            "detail": ", ".join(internal_hits[:5]),
            "fix": "Sanitize build-time environment constants.",
        })

    if not findings:
        emit_finding(
            "js_secrets",
            "info",
            f"Inspected {len(bundle_urls)} JS bundle(s) — clean",
            f"No high-confidence secret keys, public .js.map files, or internal host leaks found across {len(bundle_urls)} bundle(s).",
            "",
        )

    return findings
