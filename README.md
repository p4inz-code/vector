# Vector OSINT

A local-first Windows OSINT and attack-surface intelligence workbench by Atharva Patil (p4inz) at P4inz Interactive Labs.

Vector combines a C# / WPF (.NET 8) desktop workbench with a 36-module Python 3.10+ scan engine that streams NDJSON events locally with zero telemetry.

## Key capabilities

- Executes 36 keyless intelligence modules across 4 concurrent phases (Passive Recon, Web & Policy, Network & DNS, Deep Tech & CVE).
- Covers Wayback URL intelligence, redacted JS secret scanning, cloud storage enumeration, CDN origin discovery, BGP/RPKI validation, Well-Known/OIDC discovery, DNS (`CAA`/`DNSKEY`), and mail security (`SPF`/`DMARC`/`DKIM`/`MTA-STS`/`TLSRPT`/`BIMI`).
- Visualizes attack surfaces with a 5-column layered Entity Relationship Graph (`Ctrl+G`) and supports 1-click IOC Pivoting (`Hosts`, `IPs`, `CVEs`, `Emails`).
- Runs background Scheduled Drift Watch intervals (`6h`, `12h`, `24h`, `7d`) backed by SQLite WAL storage and `ScanDiff` baseline comparison.
- Saves password-protected `VECCASE2` encrypted vaults (310,000 PBKDF2-SHA512 iterations, HKDF app binding, AES-256-GCM AAD) and exports SARIF 2.1.0, XML, NDJSON, HTML, JSON, Markdown, TXT, and formula-safe CSV.

## Requirements

- Windows 10 (1903+) or Windows 11 (x64, standard user account, no administrator elevation required)
- .NET 8 Desktop Runtime / SDK (`net8.0-windows`)
- Python 3.10 or newer on `PATH`
- Optional: `nmap` and `whois` on `PATH` for deeper banner and registrar data (built-in socket and RDAP fallbacks run automatically when absent)

## Build and test locally

```powershell
pip install -r engine\requirements.txt
python -m unittest discover -s engine\tests -v

dotnet test Vector.Tests\Vector.Tests.csproj --configuration Release
dotnet publish Vector\Vector.csproj --configuration Release -o Vector\bin\Release\publish
```

Or run `DEV_BUILD_AND_RUN.bat` from the repository root.

## Links

- Documentation & Vector Lite: https://p4inz-code.github.io/vector/
- Author portfolio: https://atharvapatil.tech
- Security policy: [SECURITY.md](SECURITY.md)
- Support: [SUPPORT.md](SUPPORT.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Standing rules: [P4INZ_RULES.md](P4INZ_RULES.md)

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).

Copyright (c) 2026 Atharva Patil (p4inz), P4inz Interactive Labs.
