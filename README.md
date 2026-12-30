<p align="right"><strong>English</strong> | <a href="README.pl.md">Polski</a></p>

# bmw-ai-bridge

**Local MCP server for BMW E-Sys, PSdZData, ISTA+, and EDIABAS (Tool32) on Windows x64.**

`bmw-ai-bridge` connects MCP-compatible AI clients (**Claude Desktop, Cursor, Codex, Antigravity**, etc.) directly to your local BMW diagnostic and coding stack. Instead of manually copying fault codes, `.ncd` dumps, torque specs, or wiring diagrams between windows, the assistant can query your offline ISTA+ databases, inspect ECU topology and CAFD files, read live telemetry, build verified backups, and prepare dry-run coding or service plans under local safety interlocks.

It also ships with a local **Zero-Write Web UI Cockpit** (`http://127.0.0.1:8765`, PL / EN) for monitoring AI tool calls, browsing offline ISTA+/E-Sys data, and viewing live read-only telemetry.

- **Stack:** Python 3.11+ · Java 11 PSdZ worker · C# .NET 4.8 x64/x86 worker · Windows x64
- **Surface:** 40 MCP tools · 10 MCP resources · 6 MCP prompts · 2,611 automated tests passing
- **License:** [PolyForm Noncommercial 1.0.0](LICENSE) *(free written permission granted to independent BMW workshops on request — see [License](#license))*

---

## Real-World Testing Status (Read First)

This project is actively developed and tested on real hardware, **but only on the author's own car so far**:

- **Verified live on vehicle (`BMW X1 F48 xDrive28i` — ENET / BN2020):**
  - Environment & discovery: `bridge_doctor`, `vehicle_discover_enet`, `vehicle_connect`, `ista_vin_decode`
  - Diagnostics & telemetry: `vehicle_health_report` (`19/19` ECUs complete), `ediabas_live_telemetry` (road-tested `88/88` reads across presets), `vehicle_pre_purchase_audit`
  - E-Sys / PSdZ live reads & backups: `esys_read_vcm` (`20/20` ECUs SVT, VIN, I-Step, FA), `vehicle_snapshot_backup` (`22× .ncd` + FA/SVT/FP/FSC/I-Step/DTC with SHA-256 manifest)
  - Offline & dry-run workflows: `esys_cafd_inspect_search`, `esys_fdl_patch_ncd` (CPS + BTLD signing), `esys_coding_plan_diff`, `esys_svt_tal_calculate`, `esys_coding_execute` (`dry_run=True` + live `< 12.2 V` SafetyGate block), `ista_calculate_test_plan`, and the Zero-Write Web UI Cockpit.
- **Not yet field-tested everywhere:**
  - Live ECU writing (`dry_run=False`) is the next hardware milestone (planned with an external stabilized power supply).
  - Chassis coverage includes **258 BMW / MINI / Rolls-Royce / Motorrad codes** (23 PSdZ `mainseries`) and **32 universal EDIABAS `.grp` procedures**, but **only F48 has been tested on a real car**. Many vehicle-specific quirks simply cannot be found or confirmed without physical access to other models.
  - **E-Sys `23.10.00`, `24.04.00`, `25.10`, and `26.10.01`** plus **ISTA+ `4.39.20` (x86) and `4.62.11` (x64)** have all been compiled and verified via live local binary/worker simulations on PC, while physical on-car testing so far has been on the reference stack (`E-Sys 25.10`, `PSdZData 4.62.12`, `ISTA+ 4.62.11`, `EDIABAS 7.7.3`).
- **Automated test suite:** `2,611` pytest tests passing, `ruff = 0`, `mypy = 0`, Java 11 bytecode (`v55`), C# `.NET 4.8` (`Release` + `x64\Release` + `x86\Release`, `0` warnings / `0` errors), and `go vet` clean on Windows and Linux.

If you run `bmw-ai-bridge` on another BMW series or software version and hit an edge case, please [open an issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues) with logs — real-world reports from other cars are the main way compatibility gets verified.

---

## What It Can Do

### E-Sys & PSdZData (Coding, VO/FA, TAL, Backups)

| Capability | Details | Main MCP Tools |
|---|---|---|
| **VCM & SVT Read** | Live read of VIN, I-Step, FA, and `SVT_ist` over ENET / ICOM + auto-discovery | `esys_read_vcm`, `vehicle_discover_enet` |
| **FA / VO Editing** | Add/remove SALAPA options (`6CP`, `S06CPA`, etc.), HO-Wort, Zeitkriterium, offline FP criteria decoding, and 1.15M-rule production-window validation | `esys_fa_edit` |
| **SVT_soll & TAL Calculation** | Target topology & filtered TAL generation + XML inspection | `esys_svt_tal_calculate` |
| **CAFD Search & Un-Trimming** | 588 community **OpenCAFDMap** tables (+ versioned ECU maps) + **23 XML Cheat Sheets** | `esys_cafd_inspect_search` |
| **FDL Patching (Coding 1 / 2 / 3)** | Bitmask and symbolic `.ncd` patching, CPS updates, fail-closed BTLD signing, `SubCVN` | `esys_fdl_patch_ncd` |
| **Diff & Dry-Run Coding** | Pre-write NCD / FA / SVT diffs, cryptographic `plan_hash`, and gated live execution | `esys_coding_plan_diff`, `esys_diff_compare`, `esys_coding_execute` |
| **TAL Flashing** | Filtered TAL execution with DME `0x12`/`0x13` protection and `>= 13.2 V` gate | `esys_tal_execute` |
| **Golden Backups** | Full FA + SVT + live `.ncd` snapshots verified with SHA-256 + HMAC manifests | `vehicle_snapshot_backup`, `vehicle_backups_manage` |
| **KIS / ODX Offline Explorer** | Offline I-Step horizons, SWE dependency lookup, ODX inspection | `esys_kis_explorer` |
| **FSC / SWT & Secure Diagnostics** | SWT status, Service 29 auth, KDS checks, Programming Tokens, SFA dictionary | `esys_fsc_swt`, `esys_secure_diagnostics`, `esys_ecu_advanced` |

*Note: Secure Coding 2.0 (NCD 2.0) requires BMW's online backend signing service and is not available offline.*

### ISTA+ & EDIABAS (Diagnostics, Knowledge Base, Wiring, Tool32)

| Capability | Details | Main MCP Tools |
|---|---|---|
| **Offline ISTA+ SQLite KB** | Fast two-phase BM25 FTS5 search across `xmlvalueprimitive` & `streamdataprimitive` | `ista_search_documents`, `ista_get_document` |
| **DTC Lookup & VIN Decoder** | Hex/decimal fault lookup (ISTA+ KB + `.prg` + 90k offline bilingual EN/DE OpenCAFDMap DTC fallback) + ISO 3779 BMW Group VIN decoding | `ista_fault_lookup`, `ista_vin_decode` |
| **SVG Wiring Diagrams (SSP)** | Search, extract, highlight components/pins, and export interactive SVGs | `ista_wiring_diagram`, `ista_component_lookup` |
| **Torques & Fluid Specs** | Structured Nm / angle / replace-bolt specs and oil/fluid requirements | `ista_torques_and_specs` |
| **ISTA+ TestAutomation** | Vehicle test, test plan, and measures plan workflows + XML/JSON/HTML report parsing | `ista_vehicle_test`, `ista_calculate_test_plan`, `ista_measures_plan`, `ista_test_automation_workflow` |
| **ABL Service Functions** | Search, inspect, and run from 23,437 ISTA+ ABL modules | `ista_service_functions_list`, `ista_abl_session` |
| **Native EDIABAS (`api64.dll` / `api32.dll`)** | Direct job execution over ENET, ICOM, and D-CAN (`EdiabasLib` x64 or native `OBD32.dll` x86) | `ediabas_run_job`, `ediabas_clear_faults` |
| **Tool32 BEST/2 Offline Inspector** | Inspect `.prg` and `.grp` files (jobs, parameters, results, tables) without a vehicle | `ediabas_sgbd_catalog`, `ediabas_sgbd_inspect_deep` |
| **Telemetry, Health & Pre-Purchase Audit** | Multi-ECU live telemetry, full Vehicle Health Report, and forensic pre-purchase checks (mileage, flash counters, ACSM EDR, battery) | `ediabas_live_telemetry`, `vehicle_health_report`, `vehicle_pre_purchase_audit` |

---

## How It Works (Architecture)

```mermaid
flowchart LR
    AI["AI Client<br/>Claude / Cursor / Codex / Antigravity"] <-->|MCP stdio| MCP["Python MCP Server<br/>40 Tools · 10 Resources · 6 Prompts"]
    UI["Zero-Write Web UI Cockpit<br/>127.0.0.1:8765 (PL / EN)"] -.->|SSE Read-Only| MCP

    subgraph Guard["Local Safety & Bus Coordination"]
        SG["SafetyGate<br/>Voltage · RPM=0 · 0 km/h<br/>DME Lock · Golden Backup · plan_hash"]
        ARB["VehicleBusArbiter<br/>OS Mutex · External App Guard<br/>Fail-Closed UNKNOWN Latch"]
    end

    MCP --> Guard
    Guard --> JAVA["Java 11 PSdZ Worker<br/>10 Services (E-Sys + PSdZData)"]
    Guard --> DOTNET["C# .NET 4.8 x64/x86 Worker<br/>15 Modules (ISTA+ · EDIABAS · ConWoy)<br/>HMAC-SHA256 WorkerSafetyGuard"]
    MCP --> KB["Offline Knowledge Base<br/>ISTA+ SQLite FTS5 · OpenCAFDMap<br/>23 XML Cheat Sheets"]

    JAVA <-->|ENET / ICOM| CAR["BMW / MINI / RR"]
    DOTNET <-->|ENET / ICOM / D-CAN| CAR
```

### Modular SRP Codebase (v0.3.0)

In `v0.3.0`, the original monolithic files (`server.py` at 13k+ lines and `EsysPsdzWorker.java` at 10k+ lines) were completely broken down under a strict **Single Responsibility Principle (SRP)** structure — **136 production source files, zero files over 1,800 lines**:

```text
src/bmw_ai_bridge/
├── server.py               # Thin MCP entry facade (222 lines)
├── tools/                  # 11 focused MCP tool modules (setup, safety, health, ediabas, esys_*, ista_*)
├── server_helpers/         # Shared server context, telemetry extraction, validation helpers
├── safety/                 # SafetyGate, BackupVerifier (SHA-256 + HMAC), validators
├── arbiter/                # VehicleBusArbiter, cross-process OS mutex, external app detection
├── orchestrator/           # Two-step dry-run/confirm execution engine & file snapshots
├── mcp_helpers/            # Tool observer, TestAutomation & EDIABAS classifiers, responses
├── clients/
│   ├── esys/               # E-Sys batch client, TAL filter, XSD validation
│   ├── esys_java_client.py # Persistent Java 11 NDJSON worker client
│   ├── ista/               # Persistent C# .NET 4.8 NDJSON worker client (ENET + D-CAN)
│   └── ista_kb/            # Offline ISTA+ SQLite FTS5, XML/SVG parsers, VIN decoder
├── opencafdmap/            # CAFD un-trimming, 90k offline DTC index, FA option windows & FP decoder
├── cheatsheets/            # XML Cheat Sheet catalog, parser, and validator
├── diagnostics/            # Deterministic health & pre-purchase verdict engine
└── ui/ + ui_static/        # Zero-Write Cockpit backend (9 modules) + CSP-safe JS/CSS modules

workers/
├── esys-java/              # 10 Java 11 PSdZ service classes (compiled locally against your E-Sys)
└── ista-dotnet/            # 15 C# .NET 4.8 files (Safety/, Ediabas/, Ista/, Db/, Program.cs)
```

---

## Safety Model

Every mutating operation goes through independent **fail-closed** checks before anything touches the vehicle bus:

1. **`SafetyGate` (Python):** Checks fresh measured telemetry — battery voltage (`>= 12.2 V` for coding/service, `>= 13.2 V` for flashing/security lifecycle), engine off (`RPM == 0`), vehicle stationary (`0 km/h`), and explicit stationary confirmation.
2. **DME / DDE Lock (`0x12` / `0x13`):** Engine controllers are locked by default across coding, flashing, FSC, EDIABAS, and ABL. You can unlock them explicitly in `config/bridge.toml` (`[safety] protect_dme = false`) or per call (`allow_dme_flash=True`).
3. **Verified Golden Backup:** Requires a recent, intact backup matching the exact 17-character VIN (SHA-256 file hashes + manifest HMAC).
4. **Two-Step `dry_run=True` -> `confirm_plan_hash`:** Write tools default to `dry_run=True` and emit a single-use `plan_hash` bound to the target VIN, parameters, and immutable artifact snapshots (preventing TOCTOU changes between preview and execution).
5. **`VehicleBusArbiter`:** Cross-process Windows mutex prevents E-Sys, ISTA+, EDIABAS, and the Web UI from colliding on the bus, blocks execution if external BMW apps (`E-Sys.exe`, `ISTAGUI.exe`, `Tool32`) are open, and **never force-kills (`taskkill`) an active ECU write** — if a live write times out or is interrupted, the bus latches `UNKNOWN` until the operator verifies ECU state.
6. **Native Worker Guards:** The C# worker verifies per-process **HMAC-SHA256** tokens, strict read-only job/action allowlists, and reparse/UNC path rules before touching the filesystem or `api64.dll`; the Java worker enforces symmetric 17-char VIN checks, XXE hardening, atomic writes, and fail-closed BTLD signing.
7. **Zero-Write Web UI:** `http://127.0.0.1:8765` exposes zero mutating routes and automatically yields bus polling whenever the AI starts a live tool call.

> **Be realistic about safety:** These interlocks catch bugs, race conditions, and accidental writes, **not human error or a dying battery**. Always review the dry-run diff/plan yourself and connect a stabilized charger before writing to an ECU.

---

## Quick Setup

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

`setup.ps1` detects your local BMW installations, creates `.venv`, compiles both native workers (`BmwIstaBridge.exe` and `workers/esys-java/build/*.class`) against your installed libraries, writes `config/bridge.toml`, runs `doctor`, and prints a ready-to-paste MCP config snippet for Claude Desktop, Cursor, Antigravity, or Codex.

### Useful Commands

```powershell
# Verify environment, paths, workers, and local databases
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Run MCP server over stdio
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Start Zero-Write Web UI Cockpit (http://127.0.0.1:8765)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui

# Install dev dependencies and run the full test suite (2,611 tests)
.\.venv\Scripts\pip.exe install -e ".[dev]"
.\.venv\Scripts\pytest.exe -q
```

---

## Zero-Write Web UI Cockpit

Run `bmw_ai_bridge.cli ui` and open `http://127.0.0.1:8765` (instant **PL / EN** toggle in the top bar):

![BMW AI Bridge — Overview Cockpit](docs/screenshots/cockpit-overview.png)

<details>
<summary><strong>More Screenshots (Live Telemetry &amp; E-Sys Cheat Sheets)</strong></summary>

<br/>

**Live Telemetry Gauges & Real-Time Charts (Desk Simulation / Read-Only EDIABAS)**
![BMW AI Bridge — Live Telemetry](docs/screenshots/cockpit-telemetry.png)

**E-Sys Offline — 23 Searchable XML Cheat Sheets & OpenCAFDMap**
![BMW AI Bridge — E-Sys Offline Cheat Sheets](docs/screenshots/cockpit-esys-cheatsheets.png)

</details>

- **Overview:** Live AI call stream, ECU topology grid, and automatic context spotlight.
- **ISTA+ KB:** Offline DTC lookup, repair manuals with zoomable images, and interactive SVG wiring diagrams.
- **Telemetry:** Live read-only gauges, dual charts, 0–100 km/h timer, desk simulation mode, and CSV export.
- **E-Sys Offline:** SVT viewer, 23 searchable XML Cheat Sheets, OpenCAFDMap browser, Golden Backup inspector, and FSC/SFA dictionaries.
- **Safety:** Live `VehicleBusArbiter` status, `SafetyGate` thresholds, and audit log.

---

## Requirements & Version Compatibility

### Build & Runtime Requirements

| Component | Requirement |
|---|---|
| OS | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK (for Java worker compilation) | JDK 11+ or 21 (e.g. Eclipse Temurin; JDK 17+ required at runtime for E-Sys `26.10+`) |
| .NET SDK (for C# worker compilation) | .NET SDK 8/9 + **.NET Framework 4.8 Developer Pack** |
| BMW PSdZData | **4.62.12** reference (Lite for coding / Full for flashing) |

*No proprietary BMW files are included in this repository — you must use your own local installations.*

### E-Sys Compatibility Matrix

| E-Sys Version | Runtime / Bitness | Status | Notes |
|---|---|---|---|
| **E-Sys `26.10.01`** | Zulu JDK 17 (64-bit, `psdz-api` v61) | **Verified** *(live worker + CLI sim)* | Full 26.10 CLI & PSdZ parity (`FileSearch` / `find_swe_files`, CRL/CA, NCD qual, KDS SP25, `-readVcmVpc`, `-pdxEdit`, `-ncd2Fwl`, TAL preprocessing-only/SMAC/BIP ref); auto JDK 17 detection in `setup.ps1`/`doctor.py` |
| **E-Sys `25.10` (`25.10.03`)** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Verified** *(live BMW F48 + worker + CLI)* | Reference version; full FA/SVT/VCM/CAFD/NCD/TAL/FSC/SecOC/IPsec/CERT support; 26.10-only flags cleanly gated pre-flight |
| **E-Sys `24.04.00`** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Verified** *(live worker + JAR/XSD sim)* | Full PSdZ worker + classic batch support (`-readVcmVcp`, `-addTLSCertificate`, `-service29Csr`); `<sfaDeploy>` & 25.10+ properties auto-omitted |
| **E-Sys `23.10.00`** | Zulu JDK 11 (64-bit, `psdz-api` v52) | **Verified** *(live worker + CLI sim)* | Full PSdZ worker + batch support; `<sfaDeploy>` XSD & 25.10+/26.10+ flags auto-gated cleanly |
| **E-Sys `22.06`** *(and `22.x`)* | Zulu JDK 11 (64-bit, `psdz-api` v52; also community-tested on JDK 21) | **Verified** *(live worker + CLI sim + community)* | Full core PSdZ worker + batch support (`info`, `list_targets`, `inspect_caf`, `kis_lookup`, coding/SVT/TAL/VCM/SFA/FSC); E-Sys 23+/25+/26+-only APIs (`SecureDiagnostics` / SecOC / `FileSearch`) cleanly reflected & gated pre-flight |
| **E-Sys `3.x` (`3.27–3.40`)** | 32-bit Java 8 / legacy PSdZ 4.x | **Not supported in PSdZ worker** | Much older architecture (no `SecureCoding` / NCD 2.0 / SFA / batch server). `setup.ps1` cleanly skips the Java worker while ISTA+, EDIABAS, telemetry, Web UI, and offline OpenCAFDMap still work |

### ISTA+ & EDIABAS Compatibility Matrix

| ISTA+ / EDIABAS Version | Runtime / Bitness | Status | Notes |
|---|---|---|---|
| **ISTA+ `4.62.11`** + **EDIABAS `7.7.3`** | 64-bit x64 (`api64.dll` + `EdiabasLib`) | **Verified** *(live BMW F48 + 88 GB KB + worker)* | Reference version; full `SQLiteDBs` + `ConWoyDb`, 23,437 ABLs, 1,433 `.prg`, `TestAutomation` (23 actions), ENET/ICOM/D-CAN |
| **ISTA+ `4.39.20.24455` Standalone** + **EDIABAS `7.3.0`** | 32-bit x86 (`api32.dll` + native `OBD32.dll`) | **Verified** *(live x86 worker sim)* | `setup.ps1` auto-detects `ISTAGUI.exe` PE bitness and builds the x86 worker (`bin\Release\x86\BmwIstaBridge.exe`); supports `RheingoldDatabaseSQLiteConnector.dll`, `SQLite.Interop.dll` x86, native `OBD32.dll` D-CAN, relative `Logs`/`Print`, and dynamic `TestAutomation` (`GenerateVehicleReportAction`) |
| **ISTA+ `4.57.21`** + **EDIABAS `api64`** | 64-bit x64 | **Community-reported** *(workshop `doctor` OK)* | Confirmed healthy by an active BMW workshop (`TestAutomation` OK, 22,635 ABLs, 2,038 `.prg` / 511 `.grp`, F020) |
| **ISTA+ `4.57.30` – `4.61.40`** *(Standalone & ISPI)* | 64-bit x64 | **Planned / community testing** | Same x64 `.NET 4.8` / `SQLiteDBs` line (`ConWoyDb.sqlite` optional); target versions: `4.61.40`, `4.61.30`, `4.61.20`, `4.61.12`, `4.60.40`, `4.60.30`, `4.60.20`, `4.60.13`, `4.59.12`, `4.58.41`, `4.58.32`, `4.57.30` |

If your E-Sys or ISTA+ version hits a build or runtime issue, open a **[Version Support Issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new?template=version_support.md)** with the plain-text error log and `compat_report.txt` from the template (**never upload proprietary BMW `.jar`, `.dll`, `.exe`, or `.sqlite` files**).

---

## Roadmap

- [x] Full modular SRP refactor across Python, Java 11, C# .NET 4.8, Cockpit UI, and tests (`v0.3.0`, 0 files > 1,800 lines).
- [x] Multi-wave adversarial audits and fixes across safety, IPC, parsers, ISTA+ KB, and native workers (`565/565` tests passing).
- [ ] Live ECU coding write verification (`dry_run=False`) on BMW F48 with external battery maintainer.
- [ ] Field verification on additional BMW chassis (E/F/G/U/I) and D-CAN hardware via community testing.
- [ ] Confirm compatibility across the remaining planned ISTA+ (`4.57`–`4.61`) matrix (all 5 E-Sys `22.06`/`23.10`/`24.04`/`25.10`/`26.10` and ISTA+ `4.39.20` + `4.62.11` verified; `4.57.21` community-reported).
- [ ] Expand model-specific preset packs beyond universal `.grp` presets and F48.

---

## Community Data Attribution

Only open community metadata is bundled in this repository:
- **OpenCAFDMap** (`data/opencafdmap/`) — untrimmed CAFD mapping tables and FA/SA metadata from [OpenCAFDMap](https://github.com/shamair28/OpenCAFDMap) (see `data/opencafdmap/LICENSE`).
- **BMW E-Sys XML Cheat Sheets** (`data/cheatsheets/`) — community FDL XML cheat sheets (Almaretto and E-Sys Launcher / BimmerUtility / Bimmerpost contributors; original author headers preserved).

---

## License

Licensed under **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`PolyForm-Noncommercial-1.0.0`):
- Free for **personal, educational, and non-commercial** use.
- Commercial use requires written permission.
- **Independent BMW workshops:** Open a [GitHub Issue](https://github.com/PolcioHubi/bmw-ai-bridge/issues/new) with your workshop name — I gladly grant **free written permission** for internal workshop diagnostics and coding on customer vehicles (reselling/sublicensing the software or offering it as a paid SaaS remains prohibited).
- Bundled third-party data in `data/opencafdmap/` remains under its upstream license.

---

## Disclaimer

Provided **"AS IS"**, without warranty of any kind. Vehicle diagnostics, coding, and ECU flashing carry real risk. Always use a stabilized battery power supply when writing to a vehicle, verify every dry-run plan before confirming, and use this software strictly at your own risk.

<!-- Keywords: BMW MCP, ISTA MCP, ISTA+ MCP, E-Sys MCP, ESys MCP, EDIABAS MCP, Tool32 MCP, PSdZData MCP, BMW coding AI, BMW programming MCP, BMW diagnostics Model Context Protocol, FDL coding, VO coding, OpenCAFDMap -->
