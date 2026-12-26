# Changelog

All notable changes to Vector OSINT are recorded here.

## 1.0.0 (2026-12-26)

- Rebranded from Vector Offensive Suite to Vector OSINT under P4inz Interactive Labs.
- Licensed the full 29-module suite under GNU GPLv3 and removed ad banners and license locks.
- Fixed duplicate `Margin` build error in `FindingDetailDialog.cs`.
- Fixed SQLite `scan_id` constraint bug in `ScanDatabase.cs` and added `CompleteScan`.
- Hardened `PythonBridge.cs` with target validation, `ArgumentList`, and stderr logging.
- Hardened `port_scan.py` and `whois_info.py` against leading-dash option injection.
- Removed UAC elevation (`requireAdministrator`) from `app.manifest` and removed Zone.Identifier stripping and self-relocation from `Program.cs`.
- Added formula-safe CSV export in `ReportExporter.cs` and `ScanPage.xaml`.
