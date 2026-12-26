# Vector OSINT

**Vector OSINT** (`VECTOR // OSINT SUITE`) is a local-first Windows desktop OSINT and attack-surface intelligence workbench by **Atharva Patil (p4inz)** — **P4inz Interactive Labs**.

Built with a **C# / WPF (.NET 8)** desktop interface and a **Python 3.10+** multi-phase intelligence engine streaming real-time NDJSON events over stdout.

---

## Key Features

- **29 Intelligence & Assessment Modules** across 4 concurrent execution phases (all unlocked under GPLv3):
  - **Passive & Infrastructure:** Subdomain Enumeration, DNS Recon, WHOIS Lookup, GeoIP & ASN Intel, Shodan Passive Intel, Email/MX Security (SPF/DKIM/DMARC), Email Breach Intel, SSL/TLS & Cert Chain Audit.
  - **Web & Application Intelligence:** Tech Fingerprinting, HTTP Header Audit, CSP Deep Audit, Cookie Security, CORS Policy Audit, WAF/CDN Detection, Info Disclosure, CMS Scanner, API Endpoint Discovery, Subdomain Takeover.
  - **Network & Verification:** Port Scan (`nmap` or raw socket fallback), Network Topology, DNS Zone Transfer, Open Redirect, HTTP Methods, Clickjacking, Rate Limit, CVE Lookup, Directory & File Discovery.
- **Local-First Case Workspaces & History:** SQLite persistence (`ScanDatabase`) and JSON workspace snapshots (`WorkspaceManager`) stored locally.
- **Structured Exports:** JSON, Plain Text, Markdown, and formula-safe CSV IOC reports.

---

## Prerequisites

- **Windows 10 (1903+) / Windows 11**
- **.NET 8 SDK**
- **Python 3.10+** on `PATH`
- **Optional:** `nmap` and `whois` on `PATH` for richer service/registration output (graceful fallbacks included).

---

## Build & Run

```powershell
# 1. Install Python engine dependencies
cd engine
pip install -r requirements.txt

# 2. Build the WPF application
cd ..\Vector
dotnet build
```

Or run the one-shot script from the repository root:

```bat
DEV_BUILD_AND_RUN.bat
```

---

## License

Licensed under the **GNU General Public License v3.0 (GPLv3)** — see [LICENSE](LICENSE).

© 2026 Atharva Patil (p4inz) — P4inz Interactive Labs. All rights reserved.
