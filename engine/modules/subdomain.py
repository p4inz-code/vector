"""
Subdomain enumeration module.
Brute-forces subdomains from wordlist, resolves each, emits live findings.
"""

import socket
import os
import concurrent.futures
from typing import Callable

WORDLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "wordlists", "subdomains.txt")
MAX_WORKERS   = 30


def _resolve(sub: str, domain: str) -> tuple[str, str] | None:
    fqdn = f"{sub}.{domain}"
    try:
        ip = socket.gethostbyname(fqdn)
        return (fqdn, ip)
    except socket.gaierror:
        return None


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []

    if not os.path.exists(WORDLIST_PATH):
        emit_finding("subdomain", "info", "Wordlist missing",
                     f"Wordlist not found at {WORDLIST_PATH}. Skipping subdomain enum.", "")
        return findings

    with open(WORDLIST_PATH, "r", encoding="utf-8", errors="ignore") as f:
        words = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    # depth 1 = first 300 words, depth 2 = full list
    if depth < 2:
        words = words[:300]

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as ex:
        futures = {ex.submit(_resolve, w, target): w for w in words}
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result:
                fqdn, ip = result
                found.append((fqdn, ip))
                emit_finding(
                    "subdomain", "info",
                    f"Subdomain found: {fqdn}",
                    f"Resolves to {ip}",
                    ""
                )
                findings.append({
                    "module": "subdomain", "severity": "info",
                    "title": f"Subdomain: {fqdn}", "detail": f"IP: {ip}", "fix": ""
                })

    if not found:
        emit_finding("subdomain", "info", "No subdomains found",
                     f"Wordlist scan of {len(words)} entries returned no live subdomains.", "")

    return findings
