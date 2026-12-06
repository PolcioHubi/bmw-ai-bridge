<p align="right"><strong>English</strong> | <a href="README.pl.md">Polski</a></p>

# `bmw-ai-bridge` — Native AI MCP Bridge for BMW E-Sys, PSdZData, ISTA+ & EDIABAS

A native **Windows x64 MCP server** (**40 tools**, **10 resources**, **6 prompts**, plus a **Zero-Write Web UI Cockpit** in Polish & English) that connects AI assistants directly to your locally installed BMW engineering & diagnostic suites:

- **E-Sys 25.10 + PSdZData 4.62.12** (native Java 11 PSdZ worker + `E-Sys.bat`)
- **ISTA+ 4.62.11** (native C# `.NET 4.8.1 x64` worker + SQLite knowledge base + `TestAutomation.exe` / ABL)
- **EDIABAS 7.7.3** (native `api64.dll` 64-bit multi-handle ABI + dedicated D-CAN `EdiabasLib` worker + Tool32 BEST/2 offline inspector)

> [!WARNING]
> **Project Status — Pre-Live-Vehicle Testing:**
> This project has passed extensive static analysis, security audits, and automated tests (**73/73 tests**), **but has NOT yet been thoroughly tested on a live vehicle**. Live car testing is planned over the next few days.
>
> Coding, diagnostics, and read-only workflows are designed to be solid, **but if anything crashes, fails to connect, or behaves unexpectedly, please open a GitHub Issue with logs — feedback and bug reports are very welcome!**

> [!NOTE]
> **Code Structure Roadmap:**
> Two main files (`src/bmw_ai_bridge/server.py` and `workers/esys-java/EsysPsdzWorker.java`) are currently large/monolithic. This is temporary — once live vehicle testing confirms everything works smoothly, they will be cleanly split into well-organized modular folders.

---

## What Is Supported

We cover virtually the entire BMW diagnostic, engineering, and coding workflow:

- **E-Sys & PSdZData (13 tools):**
  - Read VCM (`FA`, `SVT_ist`, `I-Step`, `VIN`), edit `FA` / VO (SALAPA / HO-Wort / Zeitkriterium), calculate `SVT_soll` & `TAL`.
  - Inspect & search trimmed/untrimmed `CAFD`s using community **OpenCAFDMap** + **23 XML Cheat Sheets**, generate coding plans & diffs (`NCD`/`FA`/`SVT`), patch FDL `.ncd` (Coding 1/2/3) with **CPS update** & **BTLD signing**, and execute coding or TAL flashing.
  - KIS / ODX offline explorer, FSC/SWT status & operations, Secure Diagnostics (Service 29, KDS, Programming Tokens, SFA).
- **ISTA+ Knowledge Base & Diagnostics (13 tools):**
  - Offline search across local ISTA+ SQLite databases: DTC fault lookup, step-by-step repair manuals with illustrations, interactive **SVG wiring diagrams (SSP)** with pan/zoom & component highlighting, connector pinouts (`PIB`/`CON`/`EBO`), **tightening torques & fluid specs**.
  - Vehicle test, test plan calculation, service functions list (23,437 ABL modules), ABL session runner, `TestAutomation.exe` workflows, and measures plans.
- **EDIABAS 7.7.3 & Tool32 BEST/2 (5 tools):**
  - Native 64-bit `api64.dll` job execution (ENET, ICOM, D-CAN), live telemetry polling, fault clearing, and offline SGBD `.prg`/`.grp` job & table inspection.
- **Vehicle Lifecycle, Backup & Pre-Purchase Audit (9 tools):**
  - ENET/DoIP & D-CAN discovery, vehicle connect, **Golden Backup** (FA + SVT + live NCDs with SHA-256 manifest), safety preflight, full **Vehicle Health Report**, and **Pre-Purchase Forensic Audit** (mileage/tampering indicators, flash counters, ACSM crash data, battery history).
- **Zero-Write Web UI Cockpit (`127.0.0.1:8765`, PL / EN):**
  - Live AI activity stream, ECU topology matrix, offline ISTA+ manual & SVG viewer, live telemetry gauges & CSV export, E-Sys offline browser, and SafetyGate/Arbiter monitor — with **zero write endpoints**.

---

## How Safety Works (Why It Is Designed Not to Brick Your Car)

Every vehicle-mutating action passes through multiple independent, **fail-closed** defense layers:

1. **`SafetyGate` (Python) — Fail-Closed Preflight:**
   - Enforces live battery voltage thresholds (`>= 12.2 V` for coding/service, `>= 13.2 V` for flashing/security lifecycle), **engine off (`RPM == 0`)**, and **vehicle stationary (`0 km/h`)** using fresh measured telemetry.
   - **DME / DDE Protection (`0x12` / `0x13`):** Engine ECUs are protected by default across coding, flashing, FSC, EDIABAS, and ABL unless explicitly overridden.
   - **Verified Golden Backup:** Requires a recent, SHA-256-verified Golden Backup matching the exact 17-character VIN before mutating operations.
   - **Two-Step Confirmation (`dry_run=True` → `confirm_plan_hash`):** Every mutating operation defaults to `dry_run=True` and generates a single-use cryptographic `plan_hash` bound to the exact target VIN and artifact SHA-256 hashes (preventing TOCTOU tampering).
2. **`VehicleBusArbiter` (Cross-Process Mutex):**
   - Prevents E-Sys, ISTA+, EDIABAS, and the UI from talking to the car at the same time, detects external BMW apps (`E-Sys.exe`, `ISTAGUI.exe`, `Tool32`), and **latches the bus in `UNKNOWN` state** if a mutating process ever times out or disconnects — **never force-killing (`taskkill`) a live ECU write**.
3. **Independent Native Worker Guards:**
   - **C# `WorkerSafetyGuard`:** Independently validates every mutating EDIABAS job and `TestAutomation.exe` config with per-process **HMAC-SHA256** tokens and strict read-only allowlists.
   - **Java 11 PSdZ Worker:** Enforces symmetric 17-character live VIN verification, XXE-hardened XML parsing, atomic file writes, write-root isolation, and **RT-3 fail-closed BTLD re-signing** (refuses to emit an unsigned NCD if the input was signed).
4. **Zero-Write UI:**
   - The local Web UI (`127.0.0.1`) has **no write endpoints** and automatically yields the bus whenever AI starts an operation.

---

## Requirements

| Component | Recommended / Tested Version |
|---|---|
| OS | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK (for building Java worker) | JDK 11+ or 21 (e.g. Eclipse Temurin) |
| .NET SDK (for building C# worker) | .NET SDK 8/9 + **.NET Framework 4.8.1 Developer Pack** |
| BMW E-Sys | **25.10** (local installation required) |
| BMW PSdZData | **4.62.12** (Lite for coding / Full for flashing) |
| BMW ISTA+ | **4.62.11** (with `SQLiteDBs` & `Testmodule`) |
| EDIABAS | **7.7.3** (included with ISTA+ or standalone) |

> **No proprietary BMW files are included in this repository.** You must have your own local installations of E-Sys, PSdZData, ISTA+, and EDIABAS.

---

## Quick Setup (One Command)

```powershell
git clone https://github.com/PolcioHubi/bmw-ai-bridge.git
cd bmw-ai-bridge
.\setup.ps1
```

`setup.ps1` automatically:
1. Detects your local E-Sys, PSdZData, ISTA+, and EDIABAS paths (or prompts you if they are in custom folders).
2. Creates a `.venv` and installs `bmw-ai-bridge`.
3. Builds both native workers (`BmwIstaBridge.exe` for `.NET 4.8.1 x64` and `EsysPsdzWorker.class` for Java 11 against your local E-Sys JARs).
4. Generates `config/bridge.toml` from `config/bridge.example.toml`.
5. Runs `bridge doctor` and prints the exact JSON snippet to paste into **Claude Desktop, Cursor, Antigravity, or Codex**.

### Useful CLI Commands

```powershell
# Environment diagnostics
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Run MCP server (stdio)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Start Zero-Write Web UI Cockpit (http://127.0.0.1:8765)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui

# Run automated test suite
.\.venv\Scripts\pytest.exe -q
```

---

## Community Data Credits & Attribution

This repository bundles community-maintained offline coding metadata (no proprietary BMW binaries):
- **OpenCAFDMap** (`data/opencafdmap/`) — untrimmed CAFD mapping tables and FA/SA metadata from the open-source [OpenCAFDMap](https://github.com/d00m2k/OpenCAFDMap) project (see `data/opencafdmap/LICENSE`).
- **BMW E-Sys XML Cheat Sheets** (`data/cheatsheets/`) — community FDL cheat sheet XMLs authored by Almaretto and the BMW coding community (E-Sys Launcher / BimmerUtility / Bimmerpost contributors; individual author credits are preserved inside each XML file).

---

## Disclaimer

This software is provided **"AS IS"**, without warranty of any kind. Vehicle diagnostics, FDL/VO coding, and ECU flashing carry inherent risk. Always use a stabilized battery charger/power supply when coding or flashing, verify every dry-run plan before confirming, and use this tool strictly at your own risk.
