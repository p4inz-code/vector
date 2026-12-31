"""
API Endpoint Discovery Module
Finds exposed API endpoints, docs, and admin interfaces.
"""
import json, concurrent.futures
from typing import Callable
import requests

PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/swagger", "/swagger-ui.html", "/swagger/index.html",
    "/swagger.json", "/openapi.json", "/openapi.yaml",
    "/api-docs", "/api/docs", "/docs",
    "/graphql", "/graphiql", "/gql",
    "/rest", "/rest/v1", "/rest/v2",
    "/v1", "/v2", "/v3",
    "/health", "/healthz", "/ping", "/status",
    "/actuator", "/actuator/health", "/actuator/info", "/actuator/env",
    "/metrics", "/prometheus",
    "/.well-known/security.txt",
    "/robots.txt", "/sitemap.xml",
    "/wp-json/wp/v2",
    "/api/users", "/api/user", "/api/admin",
]

RISK_PATHS = {
    "/actuator/env":   ("high",   "Spring Actuator env endpoint exposed", "Leaks environment variables and secrets.", "Disable actuator endpoints or restrict to internal network."),
    "/actuator":       ("high",   "Spring Actuator exposed", "Full actuator surface may leak config, heap dumps, and more.", "Secure or disable Spring Boot actuator endpoints."),
    "/graphql":        ("medium", "GraphQL endpoint found", "GraphQL introspection may expose full schema.", "Disable introspection in production. Add query depth limiting."),
    "/swagger":        ("medium", "Swagger UI exposed", "API documentation publicly accessible — reveals all endpoints.", "Restrict Swagger UI to dev/internal environments."),
    "/swagger-ui.html":("medium", "Swagger UI exposed", "API documentation publicly accessible.", "Restrict to internal network."),
    "/openapi.json":   ("medium", "OpenAPI spec exposed", "Full API contract publicly accessible.", "Restrict spec file to authenticated users."),
    "/swagger.json":   ("medium", "Swagger spec exposed", "API schema publicly readable.", "Restrict access."),
    "/.well-known/security.txt": ("info", "security.txt found", "Security contact file present.", ""),
}

def _check(base_url: str, path: str) -> tuple[int, str]:
    try:
        r = requests.get(base_url + path, timeout=4, allow_redirects=False)
        return r.status_code, r.headers.get("Content-Type", "")
    except Exception:
        return 0, ""

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    paths = PATHS if depth >= 2 else PATHS[:20]

    base = f"https://{target}"
    for scheme in ["https", "http"]:
        base = f"{scheme}://{target}"
        try:
            requests.get(base, timeout=4, allow_redirects=False)
            break
        except Exception:
            continue

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(_check, base, p): p for p in paths}
        for fut in concurrent.futures.as_completed(futs):
            path = futs[fut]
            code, ct = fut.result()
            if code in (200, 201, 204):
                if path in RISK_PATHS:
                    sev, title, detail, fix = RISK_PATHS[path]
                elif "json" in ct or "yaml" in ct:
                    sev, title = "medium", f"API endpoint found: {path}"
                    detail = f"Returns {code} with content-type {ct}"
                    fix = "Verify this endpoint should be publicly accessible."
                else:
                    sev, title = "info", f"Endpoint found: {path}"
                    detail = f"HTTP {code} at {base}{path}"
                    fix = ""

                emit_finding("api_discovery", sev, title, detail, fix)
                findings.append({"module": "api_discovery", "severity": sev,
                                  "title": title, "detail": detail, "fix": fix})

    if not findings:
        emit_finding("api_discovery", "info", "No exposed API endpoints found",
                     f"Standard API paths returned no accessible endpoints on {target}.", "")
    return findings
