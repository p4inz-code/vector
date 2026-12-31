#!/usr/bin/env python3
"""
Vector — OSINT Scan Engine v2.0.0
P4inz Interactive Labs | by Atharva Patil (p4inz)

36 intelligence & assessment modules across 4 execution phases.
Emits newline-delimited JSON events to stdout — C# reads in real time.

Event schema:
  {"type": "status",  "module": "<id>", "status": "running|done|error"}
  {"type": "finding", "module": "<id>", "severity": "critical|high|medium|low|info",
                      "title": "...", "detail": "...", "fix": "..."}
  {"type": "risk",    "score": 0-100}
  {"type": "done"}
  {"type": "error",   "detail": "..."}
"""

import argparse, sys, json, threading, concurrent.futures, time, socket, ipaddress, re, random
from urllib.parse import urljoin, urlparse
import requests
from requests.adapters import HTTPAdapter

# Fast-fail TCP/TLS sockets so hung hosts don't stall 21s+
socket.setdefaulttimeout(6.0)

# Thread-safe in-memory DNS cache to avoid redundant lookups across 29 modules
_dns_lock = threading.Lock()
_dns_cache: dict = {}
_orig_getaddrinfo = socket.getaddrinfo

def _cached_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    key = (host, port, family, type, proto, flags)
    with _dns_lock:
        if key in _dns_cache:
            return _dns_cache[key]
    res = _orig_getaddrinfo(host, port, family, type, proto, flags)
    with _dns_lock:
        if len(_dns_cache) < 4096:
            _dns_cache[key] = res
    return res

socket.getaddrinfo = _cached_getaddrinfo

# ── Shared engine version & User-Agent ───────────────────────────────────────
from context import reset_context
from net_guard import is_blocked_url
from version import USER_AGENT, __version__ as ENGINE_VERSION

# Thread-local pooled requests.Session so modules reuse TCP/TLS connections
_tls = threading.local()
_orig_request = requests.api.request
_SCAN_USER_AGENT = USER_AGENT
_VERIFY_TLS = True
_ALLOW_REDIRECTS = True
_SCAN_JITTER = False
_SCAN_EXTRA_HEADERS: dict[str, str] = {}

def _get_session() -> requests.Session:
    s = getattr(_tls, "session", None)
    if s is None:
        s = requests.Session()
        adapter = HTTPAdapter(pool_connections=64, pool_maxsize=64)
        s.mount("http://", adapter)
        s.mount("https://", adapter)
        s.headers.update({"User-Agent": _SCAN_USER_AGENT})
        if _SCAN_EXTRA_HEADERS:
            s.headers.update(_SCAN_EXTRA_HEADERS)
        _tls.session = s
    return s

def _is_blocked_redirect_host(url: str) -> bool:
    return is_blocked_url(url, allow_private=False)

def _pooled_request(method, url, **kwargs):
    kwargs.setdefault("timeout", 6)
    if _SCAN_JITTER:
        time.sleep(random.uniform(0.15, 0.45))
    if not _VERIFY_TLS:
        kwargs["verify"] = False
    follow = kwargs.get("allow_redirects", True) and _ALLOW_REDIRECTS
    clean_kw = {k: v for k, v in kwargs.items() if k != "allow_redirects"}
    s = _get_session()
    resp = s.request(method=method, url=url, allow_redirects=False, **clean_kw)
    # Follow up to 3 safe redirects, resolving relative paths and blocking SSRF destinations
    hops = 0
    while resp.is_redirect and hops < 3 and follow:
        raw_loc = resp.headers.get("Location", "")
        loc = urljoin(resp.url or url, raw_loc) if raw_loc else ""
        if not loc or _is_blocked_redirect_host(loc):
            break
        resp = s.request(method=method, url=loc, allow_redirects=False, **clean_kw)
        hops += 1
    return resp

requests.api.request = _pooled_request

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
from modules.web_quality     import run as run_webquality
from modules.wayback         import run as run_wayback
from modules.js_secrets      import run as run_js_secrets
from modules.cloud_enum      import run as run_cloud_enum
from modules.origin_intel    import run as run_origin_intel
from modules.asn_bgp         import run as run_asn_bgp
from modules.wellknown_oidc  import run as run_wellknown_oidc
from modules.risk            import calculate_risk

# ── Thread-safe stdout & deduplication ────────────────────────────────────────
_lock = threading.Lock()
_seen_findings: set[tuple[str, str, str]] = set()

def emit(obj: dict):
    with _lock:
        print(json.dumps(obj), flush=True)

def status(module: str, s: str, elapsed_ms: int = 0, count: int = 0):
    payload = {"type": "status", "module": module, "status": s}
    if elapsed_ms > 0:
        payload["elapsed_ms"] = elapsed_ms
    if count > 0:
        payload["count"] = count
    emit(payload)

def _infer_confidence(module: str, severity: str) -> str:
    if module in ("dns", "whois", "ssl", "certchain", "ssl_cert_chain", "headers", "mx", "mx_security", "geoip", "geoip_lookup", "shodan", "webquality", "asn_bgp", "wellknown_oidc"):
        return "Confirmed"
    if severity in ("critical", "high"):
        return "Confirmed"
    return "Passive" if module in ("subdomain", "breach", "waf", "tlsdeep", "wayback", "cloud_enum", "origin_intel") else "Heuristic"

def finding(module: str, severity: str, title: str, detail: str, fix: str = "", evidence: str = "", confidence: str = ""):
    key = (module.lower(), severity.lower(), title.strip())
    ev = evidence.strip() if evidence else detail.strip()
    conf = confidence.strip() if confidence else _infer_confidence(module.lower(), severity.lower())
    with _lock:
        if key in _seen_findings:
            return
        _seen_findings.add(key)
        print(json.dumps({"type": "finding", "module": module, "severity": severity,
                          "title": title, "detail": detail, "evidence": ev,
                          "confidence": conf, "fix": fix}), flush=True)

def error(detail: str):
    emit({"type": "error", "detail": detail})

def run_module(fn, module_id: str, target: str, depth: int, findings: list):
    t0 = time.perf_counter()
    status(module_id, "running")
    mod_findings = []

    def _emit_proxy(mod: str, sev: str, title: str, detail: str, fix: str = ""):
        mod_findings.append({"module": mod, "severity": sev, "title": title})
        finding(mod, sev, title, detail, fix)

    try:
        results = fn(target=target, depth=depth, emit_finding=_emit_proxy)
        if results:
            with _lock:
                findings.extend(results)
        elapsed = int((time.perf_counter() - t0) * 1000)
        status(module_id, "done", elapsed_ms=elapsed, count=len(mod_findings))
    except Exception as ex:
        elapsed = int((time.perf_counter() - t0) * 1000)
        status(module_id, "error", elapsed_ms=elapsed)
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
    "webquality":    ("webquality",    run_webquality),
    # v2.0 keyless OSINT expansion (36 total)
    "wayback":       ("wayback",       run_wayback),
    "js_secrets":    ("js_secrets",    run_js_secrets),
    "cloud_enum":    ("cloud_enum",    run_cloud_enum),
    "origin_intel":  ("origin_intel",  run_origin_intel),
    "asn_bgp":       ("asn_bgp",       run_asn_bgp),
    "wellknown_oidc":("wellknown_oidc",run_wellknown_oidc),
}

DEFAULT_MODULES = ",".join(MODULE_MAP.keys())

def main():
    parser = argparse.ArgumentParser(description=f"Vector OSINT scan engine v{ENGINE_VERSION}")
    parser.add_argument("--target",  required=True)
    parser.add_argument("--depth",   type=int, default=1)
    parser.add_argument("--modules", default=DEFAULT_MODULES)
    parser.add_argument("--timeout", type=int, default=0, help="Per-module timeout seconds (0=auto)")
    parser.add_argument("--workers", type=int, default=16, help="Max concurrent workers")
    parser.add_argument("--ua", default=USER_AGENT, help="HTTP User-Agent string")
    parser.add_argument("--no-verify-tls", action="store_true", help="Disable TLS verification for broken/self-signed targets")
    parser.add_argument("--no-redirects", action="store_true", help="Do not follow HTTP redirects")
    parser.add_argument("--jitter", action="store_true", help="Add stealth jitter (150-450ms) between HTTP requests")
    parser.add_argument("--header", default="", help="Custom authorized HTTP header (Name: Value)")
    parser.add_argument("--watch", default="", help="Custom regex/keyword pattern to hunt across responses")
    args = parser.parse_args()

    global _SCAN_USER_AGENT, _VERIFY_TLS, _ALLOW_REDIRECTS, _SCAN_JITTER, _SCAN_EXTRA_HEADERS
    if args.ua and args.ua.strip():
        _SCAN_USER_AGENT = args.ua.strip()[:200]
    _VERIFY_TLS = not args.no_verify_tls
    _ALLOW_REDIRECTS = not args.no_redirects
    _SCAN_JITTER = bool(args.jitter)
    if args.header and ":" in args.header:
        k, v = args.header.split(":", 1)
        k, v = k.strip(), v.strip()
        if k and v and "\n" not in k and "\r" not in k and "\n" not in v and "\r" not in v:
            _SCAN_EXTRA_HEADERS[k[:80]] = v[:300]

    target = args.target.strip().lower() \
             .removeprefix("http://").removeprefix("https://").rstrip("/")
    if not target or target.startswith("-") or any(c.isspace() for c in target):
        error(f"Invalid target: {target}")
        sys.exit(1)
    depth  = max(1, min(3, args.depth))
    mods   = set(args.modules.split(","))
    reset_context(target)

    # ── Fast concurrent phases (1..3 run in unified pool, 4 runs after) ──────
    phase1 = ["subdomain", "dns", "whois", "ssl", "headers", "waf",
               "breach", "tlsdeep", "mx", "geoip", "shodan", "certchain",
               "wayback", "cloud_enum", "origin_intel", "asn_bgp"]
    phase2 = ["cors", "redirect", "clickjack", "cookies", "csp",
               "httpmethods", "api", "cms", "webquality", "wellknown_oidc"]
    phase3 = ["ports", "network", "zonetransfer", "takeover", "ratelimit"]
    phase4 = ["tech", "infodisclosure", "cve", "dirbrute", "js_secrets"]

    all_findings = []
    scan_t0 = time.perf_counter()
    mod_timeout = max(5, min(600, args.timeout)) if args.timeout > 0 else (120 if depth >= 3 else (60 if depth == 2 else 25))
    socket.setdefaulttimeout(min(15.0, max(6.0, mod_timeout / 4.0)))
    max_workers = max(4, min(64, args.workers))

    def run_group(keys: list, workers: int):
        active = [k for k in keys if k in mods and k in MODULE_MAP]
        if not active:
            return
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(active)))
        not_done = set()
        try:
            future_map = {
                ex.submit(run_module, MODULE_MAP[k][1], MODULE_MAP[k][0],
                          target, depth, all_findings): k
                for k in active
            }
            done, not_done = concurrent.futures.wait(future_map.keys(), timeout=mod_timeout)
            for fut in not_done:
                k = future_map[fut]
                fut.cancel()
                status(k, "error")
                error(f"{k}: timed out after {mod_timeout}s")
        finally:
            ex.shutdown(wait=(len(not_done) == 0), cancel_futures=True)

    # Run passive + web + network together in one high-concurrency pool for speed
    run_group(phase1 + phase2 + phase3, max_workers)
    # Run deep/slow modules concurrently (scale up on Turbo/AFK)
    run_group(phase4, min(8, max_workers) if depth >= 2 else 4)

    # Custom Watch / IOC Regex Hunter
    watch_raw = (args.watch or "").strip()[:200]
    if watch_raw:
        try:
            rx = re.compile(watch_raw, re.IGNORECASE)
            watch_paths = ["/", "/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]
            if depth >= 2:
                watch_paths.extend(["/security.txt", "/humans.txt", "/swagger.json", "/openapi.json"])
            import hashlib
            seen_hashes = set()
            for path in watch_paths:
                try:
                    r = _pooled_request("GET", f"https://{target}{path}", timeout=min(10, mod_timeout))
                    body = r.text[:500000]
                    bhash = hashlib.sha256(body.encode("utf-8", errors="ignore")).hexdigest()
                    if bhash in seen_hashes:
                        continue
                    seen_hashes.add(bhash)
                    hay = "\n".join(f"{hk}: {hv}" for hk, hv in r.headers.items()) + "\n" + body
                    matches = list(dict.fromkeys(m.group(0) for m in rx.finditer(hay)))[:8]
                    if matches:
                        ev = ", ".join(matches)
                        finding("watch", "medium", f"Watch match on {path}",
                                f"Pattern /{watch_raw}/ matched {len(matches)} item(s) on https://{target}{path}.",
                                "Review matched endpoints or disclosures for unintended exposure.",
                                evidence=ev, confidence="Confirmed")
                        all_findings.append({"module": "watch", "severity": "medium", "title": f"Watch match on {path}"})
                except Exception:
                    continue
        except re.error as rex:
            error(f"watch: invalid regex ({rex})")

    total_ms = int((time.perf_counter() - scan_t0) * 1000)
    score = calculate_risk(all_findings)
    emit({"type": "risk",  "score": score})
    emit({"type": "done",  "elapsed_ms": total_ms, "count": len(all_findings)})

if __name__ == "__main__":
    try:
        main()
    except Exception as ex:
        error(str(ex))
        sys.exit(1)
