# Changelog

All notable changes to Vector OSINT are recorded here.

## 2.0.0 (2026-12-31)

- Expanded the keyless scan engine from 30 to 36 modules by adding `wayback`, `js_secrets`, `cloud_enum`, `origin_intel`, `asn_bgp`, and `wellknown_oidc`.
- Extended `dns_recon` with `CAA` and `DNSKEY` (DNSSEC) lookups and `mx_security` with `MTA-STS`, `TLSRPT`, and `BIMI` posture checks.
- Added shared `ScanContext` caching and `net_guard` SSRF redirect/IP protection across HTTP probes, plus masked secret evidence output.
- Added 1-Click IOC Pivoting, a 5-column layered Entity Relationship Graph (`Findings | Graph | IOCs | Chains`), and Scheduled Drift Watch backed by SQLite WAL storage and custom WPF tray alerts.
- Reconciled Light and Dark design tokens across desktop and `site/`, improved keyboard navigation, and established single-source `VERSION` / `Directory.Build.props` packaging.

## 1.0.0 (2026-12-26)

- Rebranded from Vector Offensive Suite to Vector OSINT under P4inz Interactive Labs.
- Licensed the full module suite under GNU GPLv3 and removed ad banners and license locks.
- Added `VECCASE2` app-bound AES-256-GCM archives, `webquality`, batch scanning, triage status/notes, and SARIF/XML/NDJSON exports.
- Hardened `PythonBridge.cs`, `port_scan.py`, `whois_info.py`, SSRF redirect filtering, and formula-safe CSV exports.
