"""
Port scan module.
Wraps nmap if available, falls back to raw socket connect scan.
Emits each open port as a finding with service info.
"""

import subprocess
import socket
import concurrent.futures
import re
from typing import Callable

# Top ports to check in fallback mode
TOP_PORTS_STD  = [21,22,23,25,53,80,110,135,139,143,443,445,
                   465,587,993,995,1433,1521,2222,3306,3389,
                   5432,5900,6379,8080,8443,8888,9200,27017]
TOP_PORTS_DEEP = list(range(1, 1025))

SERVICE_MAP = {
    21: "FTP",    22: "SSH",      23: "Telnet",  25: "SMTP",
    53: "DNS",    80: "HTTP",     110: "POP3",   135: "RPC",
    139: "NetBIOS",143: "IMAP",  443: "HTTPS",  445: "SMB",
    465: "SMTPS", 587: "SMTP",   993: "IMAPS",  995: "POP3S",
    1433: "MSSQL",1521: "Oracle",2222: "SSH-alt",3306: "MySQL",
    3389: "RDP",  5432: "PgSQL", 5900: "VNC",   6379: "Redis",
    8080: "HTTP-alt",8443:"HTTPS-alt",9200:"Elasticsearch",27017:"MongoDB",
}

RISKY_PORTS = {
    21: ("medium", "FTP open", "FTP transmits credentials in plaintext.",
         "Disable FTP. Use SFTP/FTPS instead."),
    23: ("high",   "Telnet open", "Telnet is unencrypted. All traffic is visible on the wire.",
         "Disable Telnet immediately. Use SSH."),
    445: ("high",  "SMB open",   "SMB exposed. Potential EternalBlue/ransomware vector.",
          "Restrict SMB to internal networks. Apply all Windows patches."),
    3389: ("high", "RDP exposed","RDP brute-force and BlueKeep risk if unpatched.",
           "Restrict RDP behind VPN. Enable NLA. Apply patches."),
    5900: ("medium","VNC open",  "VNC may allow remote desktop without strong auth.",
           "Restrict VNC to localhost or VPN. Require strong password."),
    6379: ("critical","Redis open","Redis with no auth exposed publicly is critical — full data access.",
           "Bind Redis to 127.0.0.1. Enable requirepass."),
    9200: ("critical","Elasticsearch open","Elasticsearch may expose all indexed data publicly.",
           "Bind to localhost. Enable x-pack security."),
    27017: ("high","MongoDB open","MongoDB without auth can expose all data.",
            "Enable MongoDB auth. Bind to internal interfaces only."),
    1433: ("medium","MSSQL open","Database port exposed publicly.",
           "Restrict MSSQL to internal network. Use firewall rules."),
    3306: ("medium","MySQL open","Database port exposed publicly.",
           "Restrict MySQL to internal network."),
}


def _nmap_scan(target: str, ports: list[int]) -> dict[int, str]:
    port_str = ",".join(str(p) for p in ports)
    try:
        out = subprocess.check_output(
            ["nmap", "-sV", "--open", "-p", port_str, "-T4", "--host-timeout", "30s", "--", target],
            stderr=subprocess.DEVNULL, timeout=90, text=True
        )
        results = {}
        for line in out.splitlines():
            m = re.match(r"(\d+)/tcp\s+open\s+(.+)", line)
            if m:
                port    = int(m.group(1))
                service = m.group(2).strip()
                results[port] = service
        return results
    except FileNotFoundError:
        return {}
    except Exception:
        return {}


def _socket_scan_port(host: str, port: int, timeout: float = 0.45) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False


def _socket_scan(target: str, ports: list[int]) -> dict[int, str]:
    open_ports = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=128) as ex:
        futures = {ex.submit(_socket_scan_port, target, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            port = futures[fut]
            if fut.result():
                open_ports[port] = SERVICE_MAP.get(port, "unknown")
    return open_ports


def run(target: str, depth: int, emit_finding: Callable) -> list:
    findings = []
    ports    = TOP_PORTS_DEEP if depth >= 2 else TOP_PORTS_STD

    # Try nmap first
    open_ports = _nmap_scan(target, ports)

    # Fallback to socket scan if nmap not available or returned nothing
    if not open_ports:
        emit_finding("ports", "info", "nmap not found — using socket scan",
                     "Install nmap for richer service version detection.", "")
        open_ports = _socket_scan(target, ports)

    if not open_ports:
        emit_finding("ports", "info", "No open ports found",
                     f"No open ports detected on {target} from {len(ports)}-port scan.", "")
        return findings

    for port, service in sorted(open_ports.items()):
        if port in RISKY_PORTS:
            sev, title, detail, fix = RISKY_PORTS[port]
            emit_finding("ports", sev, f"Port {port} — {title}", detail, fix)
            findings.append({"module": "ports", "severity": sev,
                              "title": f"Port {port} open — {title}",
                              "detail": detail, "fix": fix})
        else:
            msg = f"Port {port} open ({service})"
            emit_finding("ports", "info", msg, f"Service: {service}", "")
            findings.append({"module": "ports", "severity": "info",
                              "title": msg, "detail": f"Service: {service}", "fix": ""})

    return findings
