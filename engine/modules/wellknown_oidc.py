"""
Well-Known Endpoints, OIDC/OAuth Discovery, App Links & security.txt Audit Module.
Inspects /.well-known/ paths passively without modifying or exploiting auth state.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Callable

from context import get_context
from net_guard import safe_get
from version import USER_AGENT


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ctx = get_context(target)
    snap = ctx.get_root()
    base = snap.base_url or f"https://{target}"

    # 1. OIDC / OAuth Authorization Metadata
    for oidc_path in ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"):
        resp = safe_get(
            f"{base}{oidc_path}",
            timeout=6.0,
            max_bytes=262_144,
            headers={"User-Agent": USER_AGENT},
            allow_private=ctx.allow_private,
        )
        if resp is not None and resp.status_code == 200:
            try:
                data = json.loads(resp.text)
            except Exception:
                data = {}
            if isinstance(data, dict) and ("issuer" in data or "authorization_endpoint" in data):
                issuer = str(data.get("issuer", ""))
                resp_types = [str(x).lower() for x in (data.get("response_types_supported") or [])]
                pkce = data.get("code_challenge_methods_supported") or []
                ev = f"Issuer: {issuer} | Response types: {', '.join(resp_types[:6])}"
                emit_finding("wellknown_oidc", "info", f"OAuth/OIDC metadata exposed ({oidc_path})", ev, "")

                if any("token" in rt for rt in resp_types):
                    emit_finding(
                        "wellknown_oidc",
                        "medium",
                        "OIDC supports legacy implicit flow tokens",
                        f"{oidc_path} advertises implicit token response types ({', '.join(resp_types)}).",
                        "Disable implicit grant response types and enforce Authorization Code + PKCE (S256).",
                    )
                    findings.append({
                        "module": "wellknown_oidc",
                        "severity": "medium",
                        "title": "OIDC legacy implicit flow supported",
                        "detail": ev,
                        "fix": "Enforce Authorization Code + PKCE (S256).",
                    })
                if not pkce and "code" in " ".join(resp_types):
                    emit_finding(
                        "wellknown_oidc",
                        "low",
                        "OIDC does not advertise PKCE S256",
                        f"{oidc_path} lacks code_challenge_methods_supported.",
                        "Enable S256 PKCE enforcement in your OIDC identity provider.",
                    )
                    findings.append({
                        "module": "wellknown_oidc",
                        "severity": "low",
                        "title": "OIDC PKCE missing",
                        "detail": ev,
                        "fix": "Advertise and enforce S256 PKCE.",
                    })

    # 2. RFC 9116 security.txt validation (owned by this module)
    sec_resp = safe_get(
        f"{base}/.well-known/security.txt",
        timeout=5.0,
        max_bytes=65536,
        headers={"User-Agent": USER_AGENT},
        allow_private=ctx.allow_private,
    )
    if sec_resp is not None and sec_resp.status_code == 200 and "contact:" in sec_resp.text.lower():
        lines = sec_resp.text.splitlines()
        contact = next((ln.strip() for ln in lines if ln.lower().startswith("contact:")), "Present")
        expires_ln = next((ln.split(":", 1)[1].strip() for ln in lines if ln.lower().startswith("expires:")), "")
        emit_finding("wellknown_oidc", "info", "RFC 9116 security.txt present", f"{contact}", "")
        if expires_ln:
            try:
                exp_dt = datetime.fromisoformat(expires_ln.replace("Z", "+00:00"))
                if exp_dt < datetime.now(timezone.utc):
                    emit_finding(
                        "wellknown_oidc",
                        "low",
                        "security.txt Expires date has passed",
                        f"Expires: {expires_ln}",
                        "Renew the Expires timestamp in /.well-known/security.txt.",
                    )
                    findings.append({
                        "module": "wellknown_oidc",
                        "severity": "low",
                        "title": "security.txt expired",
                        "detail": f"Expires: {expires_ln}",
                        "fix": "Update security.txt Expires header.",
                    })
            except Exception:
                pass
    else:
        emit_finding(
            "wellknown_oidc",
            "info",
            "No RFC 9116 security.txt published",
            "/.well-known/security.txt was not found.",
            "Publish /.well-known/security.txt with Contact and Expires fields.",
        )

    # 3. Mobile app links & WebFinger
    app_paths = [
        ("/.well-known/assetlinks.json", "Android AssetLinks"),
        ("/.well-known/apple-app-site-association", "Apple App Site Association"),
    ]
    if depth >= 2:
        app_paths.append(("/.well-known/change-password", "Change Password Well-Known"))

    for path, label in app_paths:
        r = safe_get(
            f"{base}{path}",
            timeout=5.0,
            max_bytes=65536,
            headers={"User-Agent": USER_AGENT},
            allow_private=ctx.allow_private,
        )
        if r is not None and r.status_code == 200 and len(r.text.strip()) > 2:
            emit_finding(
                "wellknown_oidc",
                "info",
                f"{label} exposed",
                f"Found {base}{path} ({len(r.content)} bytes).",
                "",
            )

    return findings
