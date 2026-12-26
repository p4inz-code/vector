# Vector Offensive Suite — Project State (Handoff)

**Product:** Vector // Offensive Suite
**Codename:** OBSIDIAN-V
**Studio:** Obsidian Labs (security sub-brand of Northbyte Studios)
**Author:** p4inz (Atharva Patil)
**Version:** 1.0.0
**Stack:** C# / WPF / .NET 8 (frontend) + Python 3.10+ (scan engine)

This file is the single source of truth for picking the project back up
in a new environment (Antigravity or otherwise). Read this before touching code.

---

## 1. What this is

A Windows desktop penetration-testing / attack-surface-intelligence tool.
C# WPF handles the UI and orchestration; a Python subprocess (`engine/main.py`)
runs the actual scan modules and streams newline-delimited JSON events back
to C# over stdout, which `PythonBridge.cs` parses in real time.

Free tier: 8 core modules. Pro tier: 29 total modules, gated by `LicenseEngine`.

## 2. Folder structure

```
vector_v100/
├── Vector/                  — C# WPF project (34 .cs, 10 .xaml)
│   ├── Vector.csproj
│   ├── app.manifest
│   ├── vector.ico           — placeholder, needs a real icon
│   └── *.cs / *.xaml
├── engine/                  — Python scan engine
│   ├── main.py              — entry point, phased module runner
│   ├── requirements.txt
│   ├── modules/             — 29 scan modules (.py)
│   └── wordlists/
│       └── subdomains.txt
├── DEV_BUILD_AND_RUN.bat    — one-shot build + copy engine + launch
├── HOW_TO_BUILD.txt         — full build/run instructions
└── PROJECT_STATE.md         — this file
```

## 3. Build status as of handoff

**Last known build error (FIXED in this package):**
`ScanDatabase.cs` had a misplaced closing brace from an earlier patch —
`GetCriticalCount()` was accidentally declared outside the `ScanDatabase`
class body, and a stray `// Appended method` comment sat after the final
`}`. Both are corrected in this zip. Verify with:

```
cd Vector
dotnet build
```

Expect: `Build succeeded. 0 Warning(s). 0 Error(s).`

If you hit NEW errors after this, they are not something I've seen —
paste the full compiler output when you pick this up again.

## 4. Architecture notes

- **`GlobalUsings.cs`** — this project deliberately disables
  `ImplicitUsings` in the `.csproj` and defines ~70 explicit `global using`
  aliases instead, because `UseWindowsForms=true` (needed for the tray icon
  via `NotifyIcon`) collides with WPF types (`Button`, `Panel`,
  `MessageBox`, `KeyEventArgs`, etc.). Any new file that touches a WPF
  control type should NOT add its own `using System.Windows.Controls;` —
  check `GlobalUsings.cs` first; if the alias isn't there, add it there,
  not locally, or you'll reintroduce CS0104 ambiguous-reference errors.

- **`ScanEngine.cs`** — holds the full `MODULE_DEFS` registry (id, display
  name, icon, `IsPro` flag). `InitModules()` filters by
  `LicenseEngine.HasAccess` so free users only ever see 8 modules.

- **`PythonBridge.cs`** — spawns `python`/`python3`/`py` (auto-detected),
  passes `--target`, `--depth`, `--modules` as CLI args to `engine/main.py`,
  reads stdout line-by-line, parses each line as JSON if it starts with `{`.

- **`engine/main.py`** — runs modules in 4 phases (passive parallel →
  active web parallel → active network parallel → slow/sequential) using
  `ThreadPoolExecutor`. Emits `{"type": "status"|"finding"|"risk"|"done"|"error", ...}`.

## 5. Licensing system (current state)

- **`LicenseEngine.cs`** — core logic. `BetaMode` constant currently
  controls whether everyone gets Pro for free (set `true` during beta).
- **`LicenseStore.cs`** — AES-256-GCM encrypted file in
  `%LOCALAPPDATA%\Vector\.vec_lic` (hidden) + a registry mirror at
  `HKCU\SOFTWARE\ObsidianLabs\Vector` for tamper cross-checking.
- **`MachineID.cs`** — HWID fingerprint from CPU ID + motherboard serial +
  BIOS serial + volume serial, SHA-256 hashed.
- **`IntegrityGuard.cs`** — hashes the running `.exe` on first launch,
  compares on later launches. Deterrent-level only, not real RE protection.
  **Recommendation (not done):** run ConfuserEx or Obfuscar as a post-build
  step before shipping publicly — that's the right tool for binary hardening,
  not something to hand-roll in application code.
- **`KeySystem.cs`** — Firebase Realtime Database validation layer, currently
  unconfigured (`FIREBASE_URL` / `DB_SECRET` are empty strings). Falls back
  to offline acceptance of any correctly-formatted key
  (`XXXX-XXXX-XXXX-XXXX`, hex groups) until Firebase is wired up.
- 7-day trial: one per HWID, started manually from Settings → "Start Trial".

**To go live with real key enforcement:** fill in `FIREBASE_URL` and
`DB_SECRET` in `KeySystem.cs`, set `LicenseEngine.BetaMode = false`, rebuild.

## 6. Known gaps / things not yet done

- No real `.ico` — `vector.ico` is a 1086-byte flat-purple placeholder
  generated programmatically. Needs a proper multi-resolution icon design.
- No automated tests anywhere in the project.
- No CI/CD — all builds are manual via `dotnet build` / `dotnet publish`.
- No code obfuscation applied yet (see IntegrityGuard note above).
- CVE lookup module hits the NVD public API with no key — rate-limited to
  5 requests per 30 seconds, so deep scans with the CVE module take minutes.
- PDF report export was discussed as a roadmap item but never built —
  current export formats are JSON and plain-text only (`ReportExporter.cs`).

## 7. Module list (29 total)

**Free (8):** Subdomain Enum, DNS Recon, WHOIS, Port Scan, Tech Fingerprint,
CVE Lookup, HTTP Header Audit, SSL/TLS Analysis.

**Pro (21):** Email Breach Intel, Dir & File Discovery, CORS Policy Audit,
WAF/CDN Detect, Open Redirect Scan, TLS Deep Inspection, API Endpoint
Discovery, HTTP Methods Audit, Clickjacking Test, Cookie Security Audit,
Info Disclosure Scan, Subdomain Takeover, Rate Limit Test, Email/MX
Security, Network Topology Scan, DNS Zone Transfer Test, CMS Vuln Scanner,
SSL Cert Chain Audit, CSP Deep Audit, GeoIP & ASN Intel, Shodan Passive
Intel.

## 8. Build / run quick reference

```
# One-shot (Windows, run as admin):
DEV_BUILD_AND_RUN.bat

# Manual:
cd engine && pip install -r requirements.txt
cd ../Vector && dotnet build
# copy engine/ next to the built .exe, then run .exe as administrator
```

Prereqs: .NET 8 SDK, Python 3.10+ (PATH), nmap (PATH, optional but
recommended — falls back to raw socket scan without it).
