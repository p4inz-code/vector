"""
Network Scan Module
Detects open ports beyond web, firewall behaviour, OS fingerprint via TTL,
and common network service misconfigurations.
"""
import socket, subprocess, re, concurrent.futures
from typing import Callable

EXTENDED_PORTS = {
    22:    ("SSH",       "info",   "SSH open", "Ensure key-based auth only. Disable root login."),
    23:    ("Telnet",    "high",   "Telnet open", "Replace with SSH immediately."),
    25:    ("SMTP",      "medium", "SMTP open", "Ensure relay is closed. Require auth."),
    53:    ("DNS",       "medium", "DNS open", "Disable recursive DNS if not a resolver. Test for zone transfer."),
    69:    ("TFTP",      "high",   "TFTP open", "TFTP has no auth. Disable unless required."),
    80:    ("HTTP",      "info",   "HTTP open", "Redirect to HTTPS."),
    110:   ("POP3",      "medium", "POP3 open", "Use POP3S (995) only."),
    111:   ("RPC",       "high",   "RPC portmapper open", "Disable RPC portmapper on public interfaces."),
    135:   ("MSRPC",     "high",   "MSRPC open", "Block on public interfaces. Used in RCE exploits."),
    139:   ("NetBIOS",   "high",   "NetBIOS open", "Block NetBIOS on public interfaces."),
    143:   ("IMAP",      "medium", "IMAP open", "Use IMAPS (993) only."),
    161:   ("SNMP",      "high",   "SNMP open", "Default community strings are guessable. Use SNMPv3."),
    389:   ("LDAP",      "high",   "LDAP open", "Exposed LDAP can leak directory info. Require auth/TLS."),
    443:   ("HTTPS",     "info",   "HTTPS open", ""),
    445:   ("SMB",       "critical","SMB open", "Block on public interfaces. EternalBlue / ransomware vector."),
    512:   ("rexec",     "critical","rexec open", "rexec is legacy and insecure. Disable immediately."),
    513:   ("rlogin",    "critical","rlogin open", "rlogin has no encryption. Disable immediately."),
    514:   ("rsh/syslog","high",   "rsh or syslog open", "rsh has no auth. Disable. Syslog should be internal."),
    1433:  ("MSSQL",     "high",   "MSSQL open", "Restrict database access to internal network."),
    1521:  ("Oracle",    "high",   "Oracle DB open", "Restrict to internal network."),
    2049:  ("NFS",       "high",   "NFS open", "NFS exports may allow unauthorized mounts."),
    3306:  ("MySQL",     "high",   "MySQL open", "Restrict to internal network only."),
    3389:  ("RDP",       "high",   "RDP open", "Restrict behind VPN. Enable NLA. Patch BlueKeep."),
    5432:  ("PostgreSQL","high",   "PostgreSQL open", "Restrict to internal network."),
    5900:  ("VNC",       "high",   "VNC open", "VNC often has weak auth. Restrict to internal."),
    5984:  ("CouchDB",   "critical","CouchDB open", "CouchDB may be accessible without credentials."),
    6379:  ("Redis",     "critical","Redis open", "Redis has no auth by default. Full data access risk."),
    7001:  ("WebLogic",  "critical","WebLogic open", "WebLogic has critical RCE CVEs. Patch immediately."),
    8080:  ("HTTP-alt",  "medium", "HTTP alt port open", "Check if dev server is exposed."),
    8443:  ("HTTPS-alt", "medium", "HTTPS alt port open", "Verify this is intended."),
    8888:  ("Jupyter",   "critical","Jupyter Notebook open", "Jupyter may allow code execution without auth."),
    9200:  ("Elasticsearch","critical","Elasticsearch open","No auth by default. Full data read/write."),
    9300:  ("ES cluster","high",   "Elasticsearch cluster port", "Restrict cluster port to internal."),
    11211: ("Memcached", "high",   "Memcached open", "Memcached has no auth. Cache poisoning/data leak."),
    27017: ("MongoDB",   "critical","MongoDB open", "No auth by default. Full data access."),
    50000: ("SAP",       "high",   "SAP Message Server", "SAP internal port exposed publicly."),
}

def _tcp_connect(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

def _grab_banner(host: str, port: int) -> str:
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.sendall(b"\r\n")
            return s.recv(256).decode("utf-8", errors="ignore").strip()[:80]
    except Exception:
        return ""

def _ttl_os_guess(host: str) -> str:
    try:
        out = subprocess.check_output(
            ["ping", "-n", "1", "-w", "1000", host],
            stderr=subprocess.DEVNULL, timeout=5, text=True
        )
        m = re.search(r"TTL=(\d+)", out, re.IGNORECASE)
        if m:
            ttl = int(m.group(1))
            if ttl <= 64:  return "Linux/Unix"
            if ttl <= 128: return "Windows"
            if ttl <= 255: return "Cisco/Network device"
    except Exception:
        pass
    return "Unknown"

def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings   = []
    ports      = list(EXTENDED_PORTS.keys())
    if depth < 2:
        ports = [p for p in ports if p in (22,23,25,53,80,443,445,3306,3389,
                                            5432,5900,6379,8080,8443,9200,27017)]

    # OS guess
    os_guess = _ttl_os_guess(target)
    if os_guess != "Unknown":
        emit_finding("network_scan", "info", f"OS fingerprint (TTL): {os_guess}",
                     f"TTL-based OS estimation: {os_guess}", "")

    # Port scan
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
        futures = {ex.submit(_tcp_connect, target, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            p = futures[fut]
            if fut.result():
                open_ports.append(p)

    for port in sorted(open_ports):
        if port not in EXTENDED_PORTS:
            emit_finding("network_scan", "info", f"Port {port} open", "", "")
            continue

        svc, sev, title, fix = EXTENDED_PORTS[port]
        banner = _grab_banner(target, port) if depth >= 2 and sev != "info" else ""
        detail = f"Port {port}/{svc} is open."
        if banner:
            detail += f" Banner: {banner}"

        emit_finding("network_scan", sev, f"Port {port} — {title}", detail, fix)
        if sev != "info":
            findings.append({"module": "network_scan", "severity": sev,
                              "title": f"Port {port}: {title}",
                              "detail": detail, "fix": fix})

    if not open_ports:
        emit_finding("network_scan", "info", "No additional open ports found",
                     f"Scanned {len(ports)} ports — all filtered or closed.", "")

    return findings
