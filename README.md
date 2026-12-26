# Vector OSINT

A local-first Windows desktop OSINT and attack-surface intelligence workbench by Atharva Patil (p4inz) at P4inz Interactive Labs.

Vector combines a C# / WPF (.NET 8) desktop app with a Python 3.10+ multi-phase scan engine that streams NDJSON events over stdout.

## What it does

- Runs 29 intelligence and assessment modules across 4 execution phases.
- Covers passive infrastructure recon (subdomains, DNS, WHOIS, GeoIP/ASN, Shodan passive, MX/SPF/DMARC, email breach intel, SSL/TLS and cert chain checks).
- Covers web and network checks (tech fingerprinting, headers, CSP, cookies, CORS, WAF/CDN detection, info disclosure, CMS checks, API discovery, subdomain takeover, port scan with nmap or raw socket fallback, CVE lookup).
- Saves scan history in local SQLite and snapshots in local JSON workspaces.
- Exports findings to JSON, plain text, Markdown, and formula-safe CSV.

## Requirements

- Windows 10 (1903 or later) or Windows 11
- .NET 8 SDK
- Python 3.10 or newer on PATH
- Optional: `nmap` and `whois` on PATH for fuller service and registration output

## Build and run

```powershell
cd engine
pip install -r requirements.txt

cd ..\Vector
dotnet build
```

Or run `DEV_BUILD_AND_RUN.bat` from the repo root.

## Links

- Website: https://atharvapatil.tech
- Security policy: [SECURITY.md](SECURITY.md)
- Support: [SUPPORT.md](SUPPORT.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Standing rules: [P4INZ_RULES.md](P4INZ_RULES.md)

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Atharva Patil (p4inz), P4inz Interactive Labs.
