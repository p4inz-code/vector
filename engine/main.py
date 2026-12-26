#!/usr/bin/env python3
"""
Vector — OSINT Scan Engine v2.0.0
P4inz Interactive Labs | by Atharva Patil (p4inz)

29 intelligence & assessment modules across 4 execution phases.
Emits newline-delimited JSON events to stdout — C# reads in real time.

Event schema:
  {"type": "status",  "module": "<id>", "status": "running|done|error"}
  {"type": "finding", "module": "<id>", "severity": "critical|high|medium|low|info",
                      "title": "...", "detail": "...", "fix": "..."}
  {"type": "risk",    "score": 0-100}
  {"type": "done"}
  {"type": "error",   "detail": "..."}
"""

import argparse, sys, json, threading, concurrent.futures

# ── Core modules (free tier) ──────────────────────────────────────────────────
from modules.subdomain       import run as run_subdomain
from modules.dns_recon       import run as run_dns
from modules.whois_info      import run as run_whois
from modules.port_scan       import run as run_ports
from modules.tech_fp         import run as run_tech
from modules.cve_lookup      import run as run_cve
from modules.hdr_audit       import run as run_headers
from modules.ssl_check       import run as run_ssl

# ── Pro modules v1 ───────────────────────────────────────────────────────────
from modules.email_breach    import run as run_breach
from modules.dir_bruteforce  import run as run_dirbrute
from modules.cors_audit      import run as run_cors
from modules.waf_detect      import run as run_waf
from modules.open_redirect   import run as run_redirect
from modules.tls_deep        import run as run_tlsdeep

# ── Pro modules v2 (new) ──────────────────────────────────────────────────────
from modules.api_discovery   import run as run_api
from modules.http_methods    import run as run_httpmethods
from modules.clickjacking    import run as run_clickjack
from modules.cookie_audit    import run as run_cookies
from modules.info_disclosure import run as run_infodisclosure
from modules.subdomain_takeover import run as run_takeover
from modules.rate_limit      import run as run_ratelimit
from modules.mx_security     import run as run_mx
from modules.network_scan    import run as run_network
from modules.zone_transfer   import run as run_zonetransfer
from modules.cms_scan        import run as run_cms
from modules.ssl_cert_chain  import run as run_certchain
from modules.csp_audit       import run as run_csp
from modules.geoip_lookup    import run as run_geoip
from modules.shodan_passive  import run as run_shodan
from modules.risk            import calculate_risk

# ── Thread-safe stdout ────────────────────────────────────────────────────────
_lock = threading.Lock()

def emit(obj: dict):
    with _lock:
        print(json.dumps(obj), flush=True)

def status(module: str, s: str):
    emit({"type": "status", "module": module, "status": s})

def finding(module: str, severity: str, title: str, detail: str, fix: str = ""):
    emit({"type": "finding", "module": module, "severity": severity,
          "title": title, "detail": detail, "fix": fix})

def error(detail: str):
    emit({"type": "error", "detail": detail})

def run_module(fn, module_id: str, target: str, depth: int, findings: list):
    status(module_id, "running")
    try:
        results = fn(target=target, depth=depth, emit_finding=finding)
        if results:
            findings.extend(results)
        status(module_id, "done")
    except Exception as ex:
        status(module_id, "error")
        error(f"{module_id}: {ex}")

# ── Full module map ───────────────────────────────────────────────────────────
MODULE_MAP = {
    # core
    "subdomain":     ("subdomain",     run_subdomain),
    "dns":           ("dns",           run_dns),
    "whois":         ("whois",         run_whois),
    "ports":         ("ports",         run_ports),
    "tech":          ("tech",          run_tech),
    "cve":           ("cve",           run_cve),
    "headers":       ("headers",       run_headers),
    "ssl":           ("ssl",           run_ssl),
    # pro v1
    "breach":        ("breach",        run_breach),
    "dirbrute":      ("dirbrute",      run_dirbrute),
    "cors":          ("cors",          run_cors),
    "waf":           ("waf",           run_waf),
    "redirect":      ("redirect",      run_redirect),
    "tlsdeep":       ("tlsdeep",       run_tlsdeep),
    # pro v2
    "api":           ("api",           run_api),
    "httpmethods":   ("httpmethods",   run_httpmethods),
    "clickjack":     ("clickjack",     run_clickjack),
    "cookies":       ("cookies",       run_cookies),
    "infodisclosure":("infodisclosure",run_infodisclosure),
    "takeover":      ("takeover",      run_takeover),
    "ratelimit":     ("ratelimit",     run_ratelimit),
    "mx":            ("mx",            run_mx),
    "network":       ("network",       run_network),
    "zonetransfer":  ("zonetransfer",  run_zonetransfer),
    "cms":           ("cms",           run_cms),
    "certchain":     ("certchain",     run_certchain),
    "csp":           ("csp",           run_csp),
    "geoip":         ("geoip",         run_geoip),
    "shodan":        ("shodan",        run_shodan),
}

DEFAULT_MODULES = ",".join(MODULE_MAP.keys())

def main():
    parser = argparse.ArgumentParser(description="Vector scan engine v2.0.0")
    parser.add_argument("--target",  required=True)
    parser.add_argument("--depth",   type=int, default=1)
    parser.add_argument("--modules", default=DEFAULT_MODULES)
    args = parser.parse_args()

    target = args.target.strip().lower() \
             .removeprefix("http://").removeprefix("https://").rstrip("/")
    if not target or target.startswith("-") or any(c.isspace() for c in target):
        error(f"Invalid target: {target}")
        sys.exit(1)
    depth  = args.depth
    mods   = set(args.modules.split(","))

    # ── Phase 1: fast passive (parallel, no active probing) ───────────────────
    phase1 = ["subdomain", "dns", "whois", "ssl", "headers", "waf",
               "breach", "tlsdeep", "mx", "geoip", "shodan", "certchain"]

    # ── Phase 2: active web checks (parallel) ────────────────────────────────
    phase2 = ["cors", "redirect", "clickjack", "cookies", "csp",
               "httpmethods", "api", "cms"]

    # ── Phase 3: active network (parallel) ───────────────────────────────────
    phase3 = ["ports", "network", "zonetransfer", "takeover", "ratelimit"]

    # ── Phase 4: slow/deep (sequential) ──────────────────────────────────────
    phase4 = ["tech", "infodisclosure", "cve", "dirbrute"]

    all_findings = []

    def run_phase(keys: list, workers: int):
        active = [k for k in keys if k in mods and k in MODULE_MAP]
        if not active:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
            futures = [
                ex.submit(run_module, MODULE_MAP[k][1], MODULE_MAP[k][0],
                          target, depth, all_findings)
                for k in active
            ]
            concurrent.futures.wait(futures)

    run_phase(phase1, 8)
    run_phase(phase2, 6)
    run_phase(phase3, 5)

    for key in phase4:
        if key in mods and key in MODULE_MAP:
            mid, fn = MODULE_MAP[key]
            run_module(fn, mid, target, depth, all_findings)

    score = calculate_risk(all_findings)
    emit({"type": "risk",  "score": score})
    emit({"type": "done"})

if __name__ == "__main__":
    try:
        main()
    except Exception as ex:
        error(str(ex))
        sys.exit(1)
