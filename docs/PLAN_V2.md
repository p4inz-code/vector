# Vector OSINT Master Plan (v2.0 Release)

Status: APPROVED (Building Phases A-E)
Date: 2026-12-29
Owner: Atharva Patil (p4inz), P4inz Interactive Labs
Standing Rules: `P4INZ_RULES.md` (all 29 rules apply)

---

## Stage 1: Technical Architecture and Scope

1. **Desktop Stack**: .NET 8 WPF (`Vector/`) + Python 3.10+ scan engine (`engine/main.py`) over NDJSON stdout.
2. **Custom Installer (`Vector.exe --install` / `--uninstall`)**:
   - Built into the WPF binary (no OS MSI/Inno/NSIS wizard).
   - Installs to `%LOCALAPPDATA%\Programs\Vector`, copies `engine\`, creates Start Menu shortcut, verifies Python 3.10+ and installs `engine/requirements.txt`.
   - Uninstall mode removes installed binaries and shortcut while offering an option to keep or wipe `%LOCALAPPDATA%\Vector` scan data.
3. **Brand System and Asset Kit (`assets/brand/vector-brand-kit.zip`)**:
   - Lock current `Vector/vector.ico` (Zinc-Obsidian + V-Reticle crest).
   - Package `vector-mark.svg` (dark, light, mono), `vector.ico`, PNGs (`16`, `32`, `48`, `128`, `256`, `512`), `tokens.json`, `tokens.css`, and `docs/DESIGN_RULES.md` into `assets/brand/vector-brand-kit.zip`.
4. **Evidence-Backed Engine Findings**:
   - Extend NDJSON `finding` schema with `evidence` (raw proof snippet such as HTTP header value, DNS record, or TLS subject) and `confidence` (`Confirmed`, `Passive`, `Heuristic`).
   - Every module emits verifiable proof rather than generic statements (Rule 5).
5. **GitHub Pages Website and Vector Lite**:
   - Static site hosted on GitHub Pages (`site/` deployed via `.github/workflows/pages.yml`), matching `beamdrop` and `kanvaz` presentation standards.
   - Browser-side **Vector Lite** performs real passive checks via CORS-enabled public APIs:
     - DNS and SPF/DMARC checks (`cloudflare-dns.com/dns-query` / `dns.google/resolve`)
     - RDAP registration lookup (`rdap.org/domain/...`)
     - Certificate Transparency subdomains (`crt.sh`)
     - GeoIP / ASN (`ipwho.is`)
   - Clearly shows which checks require the Desktop App (HTTP headers, TLS handshake, CORS, cookies, ports, local SQLite, 29 modules).

---

## Stage 2: Logical Workflows and Safety

1. **Clear / Reset Current Scan**:
   - Add a `Clear` button in the `ScanPage` toolbar (enabled when not scanning and findings exist) so the user can wipe the current findings list, inspector, and risk score before starting a new scan without overlap.
2. **Unsaved Work Guard on Close**:
   - Track `_hasUnsavedFindings` in `ScanPage` (set `true` on new findings, reset `false` on `WorkspaceManager.Save` or any `ReportExporter` export).
   - On window close (or Exit from tray), if `_hasUnsavedFindings` is `true`, show `VectorDialog` with: `Save Workspace`, `Export TXT`, `Discard & Exit`, or `Cancel`. If `false`, exit immediately without prompting.
3. **Whole-Category Toggle and Collapsible Rail**:
   - Each category header in `MODULES` (`Passive Recon`, `Web & Policy`, `Network & DNS`, `Deep & CVE`) becomes an interactive accordion row with a Lucide `chevron-down` / `chevron-right` icon and a category `CheckBox` that toggles all modules in that group at once.
4. **Multi-Format Shareable Exports**:
   - Keep `JSON`, `CSV` (formula-safe), `MD`, `TXT`, and add `HTML` (standalone dark/light executive report with evidence blocks, printable to PDF).

---

## Stage 3: Design and Visual Fixes (No Layout Redesign)

1. **Keep Current 3-Pane Layout**: Retain the 44px top bar, 3-pane `Scanner` (`Modules` | `Findings` | `Inspector`), and 24px bottom status strip.
2. **Color Grading and Contrast**:
   - Raise small label sizes (`9px-10px` -> `11px` minimum for readable metadata) and brighten `TextMuted` from `#71717A` to `#8E8E98` in Dark mode and `#52525B` in Light mode so all labels pass WCAG AA.
3. **Permanent Caret vs. Placeholder Fix**:
   - Hide the `Placeholder` text block when `IsKeyboardFocused` is `True` (or align `PART_ContentHost` and `Placeholder` with identical `Padding` and `Margin`) so the blinking caret never overlaps the first letter of any `TextBox`.
4. **AuthConsentDialog Redesign**:
   - Align `AuthConsentDialog.xaml` to the Zinc-Obsidian palette, official Lucide `shield-alert` icon, compact risk/scope summary, and clean spacing matching `VectorDialog`.
5. **Lucide-Only Iconography**:
   - Add `chevron-down` and `chevron-right` from official Lucide 24x24 paths; keep zero OS-native controls and zero Unicode symbol icons.

---

## Stage 4: Market and Product Analysis

### Competitor Landscape (Verified Sources)

| Tool | Model / Pricing | Strengths | Key User Complaints |
| --- | --- | --- | --- |
| **Shodan** | Free limited; ~$49 one-time basic; ~$69/mo Freelancer; ~$359/mo Business | Global internet scan index | Expensive API credits; SaaS-only; no local case workflow |
| **Censys** | Free 100-250 queries/mo; ~$62-$79/mo Starter; ~$599/mo Pro | Deep TLS and host history | High pro pricing; no local active/web header checks |
| **SpiderFoot HX** | Free OSS (local web server); paid cloud Freelancer/Business tiers | 200+ automated modules | Heavy false-positive noise; Python dependency issues |
| **Maltego** | Free Community (node-capped); ~$999/user/year Pro | Visual link graph | Steep annual cost; heavy Java client; credit limits |
| **Amass / Recon-ng** | Free CLI | Deep DNS/subdomain discovery | CLI-only; ISP throttling on defaults; module rot |

### How Vector Wins as #1 Free in This Category

1. **Zero-Friction Native Speed**: Opens straight into a native .NET 8 workbench with 1.2s Quick Triage (no Java JVM, no local web server, no CLI setup).
2. **Low-Noise, Evidence-Backed Findings**: Deduplicated results with raw proof snippets (`evidence` field) instead of hundreds of unverified guesses.
3. **Safe Local Defaults**: 6s fast-fail sockets, in-memory DNS cache, and bounded concurrency that won't saturate home routers.
4. **Complete Offline Case Flow**: Local SQLite history, JSON workspaces, and 5 shareable export formats with zero telemetry or paywalls.
5. **Web Companion Funnel**: GitHub Pages `Vector Lite` lets anyone test a domain in 2 seconds in-browser and download the full 29-module Windows desktop app.

---

## Stage 5: Feature Scope for Major Release

### Included in This Release
- Custom WPF Installer / Uninstaller (`VectorSetup.exe` with Doctor & Updater)
- Brand & Design System Kit (`assets/brand/vector-brand-kit.zip`)
- Collapsible Category Headers + Whole-Category Checkbox (`LucideChevronDown` / `LucideChevronRight`)
- `TxtTarget` caret/placeholder fix + contrast/font-size visibility pass
- Redesigned `AuthConsentDialog` (with 24h target remember)
- `Clear` scan reset button + Unsaved Work Guard on close
- Encrypted `.veccase` format (AES-256-GCM + PBKDF2-SHA256)
- Evidence + Confidence fields on findings + standalone `HTML` report export
- **Pillar 1 — Attack-Surface Drift (`ScanDiff.cs`)**: Compares current scan vs. prior SQLite scan of the same target (`New`, `Resolved`, `Persistent`, `Risk Delta`)
- **Pillar 2 — Exposure Chain Correlator (`ExposureCorrelator.cs`)**: Synthesizes compounding multi-signal attack chains (`Email Spoofing`, `Session Exfiltration`, `Transport Downgrade`, `Direct Compromise`)
- GitHub Pages site + `Vector Lite` browser analyzer
- Full Rule 28 repo files (`PRIVACY.md`, `THIRD_PARTY_NOTICES.md`, issue/PR templates, real screenshots, `SHA256SUMS.txt`)

### Explicitly Excluded (Next Version)
- Multi-user cloud sync or team server (Vector stays 100% local-first)
- Custom OS file picker replacement (kept under `P4INZ_RULES.md` Rule 1 exception unless requested now)
- Automated PDF binary dependency (HTML report prints cleanly to PDF via browser without bundling Chromium)

---

## Stage 6: Open Questions for Owner Sign-Off

1. **Target GitHub Pages URL**: Should `Vector Lite` deploy from this same repo (`https://p4inz-code.github.io/vector/`) via GitHub Actions?
2. **Installer Mode**: Should the standalone release ship as a single `VectorSetup.exe` (same binary launched with `--install` by default when not in `Programs\Vector`, or a dedicated `Installer` project)?
3. **Unsaved Work Default**: On closing with unsaved findings, should the default primary action be `Save Workspace` or `Export TXT`?
4. **Auto-Consent Option**: In `AuthConsentDialog`, keep requiring all 3 checkboxes on every scan, or add a `"Remember authorization for this target for 24h"` option?
5. **Module Evidence**: Should we prioritize adding `evidence` proof snippets to the 12 core/passive modules first or all 29 modules in one pass?
