# AGENTS.md — Agent & Contributor Guide

This repository (`bmw-ai-bridge`, v0.4.1) is a native **Windows x64 AI MCP server** for BMW E-Sys 22.06–26.10 / PSdZData 4.62, ISTA+ 4.39–4.62 (x86/x64), and EDIABAS 7.3.0 / 7.7.3. It exposes **exactly 40 MCP tools, 10 resources, and 6 prompts** to MCP clients (Claude Desktop, Cursor, Codex, Antigravity, …) and ships the local, read-only **BMW AI Bridge Cockpit** (`http://127.0.0.1:8765`, PL / EN).

- **Stack:** Python 3.11+ · Java 11 PSdZ worker · C# .NET Framework 4.8 x64 worker · Windows x64
- **License:** PolyForm Noncommercial 1.0.0 (`LICENSE`)
- **No proprietary BMW files are bundled** — users supply their own E-Sys / PSdZData / ISTA+ / EDIABAS installs.

The repository follows strict Single Responsibility Principle (SRP) boundaries established during the Wave 1–4 enterprise modularization:

- **Python 3.11+ MCP Server & Core** (`src/bmw_ai_bridge/`, 138 modular `.py` files): 40 MCP tools across 11 domain modules (`tools/`), 10 resources & 6 prompts (`mcp_resources_prompts.py`), fail-closed `SafetyGate` (`safety/`), cross-process `VehicleBusArbiter` (`arbiter/`), `ExecutionOrchestrator` (`orchestrator/`), diagnostics (`diagnostics/`), MCP helpers (`mcp_helpers/`), server domain helpers (`server_helpers/`), engine clients (`clients/{esys,ista,ista_kb}/`), offline OpenCAFDMap (`opencafdmap/`), and XML Cheat Sheets (`cheatsheets/`).
- **BMW AI Bridge Cockpit** (zero-write web UI, `src/bmw_ai_bridge/ui/`, thin facades `ui_server.py` / `ui_events.py`, `ui_static/`): Local `127.0.0.1:8765` bilingual (PL / EN) SSE read-only companion dashboard with 8 backend Python modules, 9 modular CSP-safe JS files (`ui_static/js/`), and 4 modular CSS stylesheets (`ui_static/css/`).
- **Native Windows x64 Workers**:
  - **C# `.NET Framework 4.8` x64** (`workers/ista-dotnet/`, 19 `.cs` files): `Program.cs` + modular `Safety/` (`WorkerSafetyGuard`, `WorkerAuthHmac`, `TestAutomationClassifier`), `Ediabas/` (`EdiabasBridge.*.cs` partial classes), `Ista/` (`IstaOperationBridge.*.cs` partial classes), and `Db/ConWoyDbBridge.cs`.
  - **Java 11 PSdZ** (`workers/esys-java/`, 14 `.java` files): Default-package `EsysPsdzWorker.java` dispatcher + cohesive `Psdz*.java` service classes (`PsdzSessionManager`, `PsdzSecurityService`, `PsdzPathXmlUtils`, `PsdzFaService`, `PsdzSvtTalKisService`, `PsdzCafdInspector`, `PsdzNcdBlocks`, `PsdzNcdDiffService`, `PsdzFdlDiffHelper`, `PsdzNcdPatcher`, `PsdzLiveVehicleService`).
- **Automated Test & E2E Suites** (`tests/`, 89 Python test modules + `tests/e2e/`): Modular domain `pytest` suites (40-tool safety invariant contracts, wave audits, E-Sys/OCM, UI/HIL, PL/EN i18n structural guards, platform portability) and Go + Playwright browser E2E tests.

Workspace rules and repeatable audit runbooks live alongside this file:
- SRP & modular architecture rule (`always_on`): `.agents/rules/srp-architecture.md`
- Swarm collaboration & zone rule (`always_on`): `.agents/rules/swarm-collaboration.md`
- Audit / Fix / Verify / Integrate skill: `.agents/skills/multi-agent-audit/SKILL.md`
- Git worktree helper (PowerShell 5.1): `scripts/setup-worktrees.ps1`

---

## 1. Repository Architecture Map

```text
src/bmw_ai_bridge/
  config.py, file_io.py, cafd_norm.py, ncd_header.py, xml_namespaces.py, bmw_dictionaries.py, presets.py  # Layer 0: leaf foundation
  operation_outcome.py, vin_policy.py, measurement_policy.py, telemetry_completeness.py, worker_contract.py  # Layer 0: one owner per safety rule
  safety/          (gate, validators, backups, backup_assessment, plans)               # Layer 1: fail-closed SafetyGate
  arbiter/         (bus_arbiter, processes, state_store, win32_sync)     # Layer 1: cross-process bus lock
  diagnostics/     (scanner, dtc, completeness, verdict)                 # Layer 1: DTC & verdict engine
  mcp_helpers/     (responses, observer, ediabas_classifier, ta_classifier)
  clients/         (_worker_ipc.py + thin facades esys_client, esys_java_client, ista_client)
    clients/esys/      (client, constants, properties, tal_filter)       # Layer 2: E-Sys CLI client
    clients/ista/      (client, dcan)                                    # Layer 2: ISTA .NET IPC client
    clients/ista_kb/   (db, parsers, service, svg, vin, xml_decode)      # Layer 2: Offline SQLite KB
  opencafdmap/     (store, models, table, versions, enrichment)          # Layer 2: OpenCAFDMap store
  cheatsheets/     (catalog, models, parser, validator)                  # Layer 2: XML Cheat Sheets
  orchestrator/    (engine, models, snapshots)                           # Layer 3: workflow orchestration
  server_helpers/  (transport, vin_telemetry, svt_fa, ncd_staging, esys_properties)
  tools/           (context.py + 11 domain *_tools.py modules)           # Layer 5: 40 MCP tools
  mcp_resources_prompts.py, server.py, cli.py, doctor.py                 # Layer 5-6: MCP entrypoints
  ui/              (server, routes_live, routes_ista, routes_esys, events, narrator, shield, helpers)
  ui_server.py, ui_events.py                                             # Zero-Write UI facades
  ui_static/       (index.html, boot-lang.js, app.js, styles.css, js/*.js, css/*.css, fonts/*)

workers/
  ista-dotnet/     (Program.cs, BmwIstaBridge.csproj, App.config, Safety/, Ediabas/, Ista/, Db/)
  esys-java/       (EsysPsdzWorker.java + 13 Psdz*.java classes)

contracts/worker/  (commands.json, examples.json, *.schema.json: the message contract of both workers)

tests/
  conftest.py, _helpers.py, _matrix_fixtures.py, test_config_validation.py, test_esys_coding_ocm.py,
  test_i18n.py, test_invariants_contracts.py, test_invariants_waves.py, test_mcp_and_core.py,
  test_platform_portability.py, test_safety_audits_{early,mid,late}.py,
  test_swarm_audit_regressions.py, test_ui_and_hil.py, test_ui_audit_regressions.py,
  test_workers_integration.py, e2e/ (*.go, serve_test_ui.py, ci/Containerfile)
```

Config & data (not code): `config/bridge.example.toml` (template), `config/bridge.toml` (local, untracked), `src/bmw_ai_bridge/default_bridge.toml` (bundled fallback), `data/` (OpenCAFDMap + community cheat sheets, tracked; runtime outputs ignored).

---

## 2. Build, Run & Operate

### 2.1 Prerequisites (Windows target)

| Component | Requirement |
|---|---|
| OS | Windows 10 / 11 (64-bit) |
| Python | 3.11+ (64-bit) |
| JDK | JDK 11+ (JDK 17+ required at runtime for E-Sys 26.10+) |
| .NET | .NET SDK 8/9 + .NET Framework 4.8 Developer Pack |
| BMW software | Local E-Sys, PSdZData, ISTA+, EDIABAS installations |

### 2.2 One-command bootstrap (Windows PowerShell 5.1)

```powershell
powershell -ExecutionPolicy Bypass -File .\setup.ps1
```

`setup.ps1` detects local BMW installs, creates `.venv`, builds both native workers (`BmwIstaBridge.exe` + `workers/esys-java/build/*.class`), writes `config/bridge.toml`, runs `doctor`, and prints an MCP client config snippet. Useful flags: `-SkipVenv`, `-SkipBuild`, `-NonInteractive`, `-ForceConfig`, `-EsysHome`, `-IstaHome`, `-Interface`.

### 2.3 Manual dev setup

```powershell
python -m venv .venv
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

Runtime dependencies are only `mcp`, `pydantic`, `starlette`, `uvicorn` (`pyproject.toml`). On any platform (Linux / macOS / Android Linux userspace) the editable install works the same way with `python3 -m venv .venv` and `.venv/bin/pip install -e ".[dev]"`.

### 2.4 CLI entry points (`bmw_ai_bridge.cli`, installed as the `bmw-ai-bridge` command; `bmw-bridge` stays as an alias)

```powershell
# Verify environment, paths, workers, local databases (exit 1 if unhealthy)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli doctor

# Configure ISTA programming flags, interface mode, data_swi junction
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli setup --interface ENET

# Run the MCP stdio server (what MCP clients launch)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli serve

# Start the read-only BMW AI Bridge Cockpit (http://127.0.0.1:8765, PL / EN)
.\.venv\Scripts\python.exe -X utf8 -m bmw_ai_bridge.cli ui
```

All subcommands accept `--config <path>` and emit JSON on failure (`{"ok": false, "error_code": ..., "error": ...}`).

### 2.5 Configuration resolution (`config.py:load_config`)

Resolved in order: explicit `path`/`--config` argument → `BMW_AI_BRIDGE_CONFIG` env var → `<repo>/config/bridge.toml` → `<cwd>/config/bridge.toml` → bundled `default_bridge.toml`. Unknown keys in any section raise `ValueError` naming the file and section. Offline tests leave `BMW_AI_BRIDGE_CONFIG` unset and use the `cfg` fixture / temp configs so they never touch `data/`.

### 2.6 Native worker builds

```powershell
# C# .NET Framework 4.8 x64 worker (adjust IstaBinDir to your ISTA+ path)
dotnet build workers\ista-dotnet\BmwIstaBridge.csproj -c Release -p:PlatformTarget=x64 -p:IstaBinDir="<ISTA_HOME>\TesterGUI\bin\Release"

# Java 11 PSdZ worker (compiled against the user's E-Sys jars; use an @argfile if the classpath is long)
$jars = (Get-ChildItem "<ESYS_HOME>\lib" -Recurse -File -Filter "*.jar" | ForEach-Object { $_.FullName }) -join ";"
$javaFiles = @(Get-ChildItem workers\esys-java -File -Filter "*.java" | Sort-Object Name | ForEach-Object { $_.FullName })
New-Item -ItemType Directory -Force -Path workers\esys-java\build | Out-Null
javac --release 11 -proc:none -encoding UTF-8 -cp $jars -d workers\esys-java\build @javaFiles
```

Compiled artifacts (`bin/`, `obj/`, `build/`, `*.class`) are gitignored — never commit them.

### 2.7 Running tests

```powershell
# Full suite on Windows (2,611 tests)
.\.venv\Scripts\pytest.exe -q

# Fast cross-platform subset (Linux / macOS / Windows)
.\.venv\Scripts\pytest.exe -q tests/test_i18n.py tests/test_config_validation.py tests/test_platform_portability.py
```

**Off-Windows hosts:** the main Windows suites import `bmw_ai_bridge.server`, which needs Windows hosts (`winreg`, `tasklist`, `BmwIstaBridge.exe`, local config). Only the platform-neutral subset above plus `node --check`, SRP line-count, and `go vet` in `tests/e2e` can run on Linux/macOS. The Go + Playwright browser localization suite (`tests/e2e/`) runs on Linux with Chromium; see `tests/e2e/README.md` and `.github/workflows/ui-localization.yml`.

---

## 3. Coding Conventions

### 3.1 Python (`src/bmw_ai_bridge/**`)

- **Syntax target is Python 3.11** — no 3.12+ f-string nested-quote reuse or backslashes inside f-string expressions.
- **Typing:** every module starts with `from __future__ import annotations`; public functions carry full annotations. `mypy src` runs with `check_untyped_defs`, `no_implicit_optional`, `warn_unused_ignores`, and `disallow_untyped_defs` + `warn_return_any` on `safety`, `orchestrator`, `arbiter`, `diagnostics`, `mcp_helpers`.
- **Lint:** `ruff` with `target-version = "py311"`, `line-length = 140`, rules `E9, F63, F7, F82, F841, F401`. Do not add new `noqa`/`type: ignore` unless required and commented.
- **Tool responses are JSON strings** built from `mcp_helpers`:
  - errors: `err_response(code, message, remediation=..., extra=...)` — always sets `ok=False`, `error_code`, `error` and never lets `extra` overwrite them;
  - payloads: `json_dumps(...)` (`allow_nan=False`), `json_bounded(...)` for size caps. Never call bare `json.dumps` on tool output.
- **Tool registration:** one `register_<domain>_tools(mcp, ctx)` per `tools/<domain>_tools.py`, registered in `tools/__init__.py:register_all_tools` in canonical order. Decorate with `@mcp.tool(annotations=RO_OFFLINE_ANN|RO_LIVE_ANN|WRITE_LOCAL_ANN|MUTATING_VEHICLE_ANN|FLASH_VEHICLE_ANN)` and wrap handlers with `ctx.wrap_tool_errors`. Keep the exact 40-tool surface — add a tool only when asked, and update the invariant tests in the same change.
- **Fail-closed by default:** write tools default to `dry_run=True` and require `confirm_plan_hash`; telemetry freshness, voltage thresholds, RPM/stationary checks, DME `0x12`/`0x13` lock and arbiter `UNKNOWN` latching must never be weakened. When adding a mutating path, it goes through `SafetyGate` and `VehicleBusArbiter`.
- **Lazy platform imports:** never `import winreg` (or other Windows-only modules) at module scope. Reads must degrade gracefully; registry writes must fail loudly (see `doctor.py` and `tests/test_platform_portability.py`).
- **Thin facades:** `clients/*_client.py`, `ui_server.py`, `ui_events.py`, `__init__.py` re-export the public symbols via `__all__` and look up patchable hooks dynamically so `pytest` `monkeypatch` keeps working.
- **Dependencies:** prefer the standard library and what is already installed. `pyproject.toml` is coordinator-owned — do not add dependencies unless asked.
- **Comments/docstrings in English**, one-line module docstrings stating the domain; comments explain "why", not "what".

### 3.2 BMW AI Bridge Cockpit, zero-write (`src/bmw_ai_bridge/ui/**`, `ui_static/**`)

- **CSP `default-src 'self'`** — no inline `<script>`, no remote fonts/CDNs; all assets from `ui_static/`.
- JS modules are `"use strict"` IIFEs registering onto `window.BmwCockpit` (`const C = (window.BmwCockpit = window.BmwCockpit || {})`); `node --check` must pass on `ui_static/app.js`, `ui_static/boot-lang.js`, and every `ui_static/js/*.js`.
- Escape every interpolated value with `esc()`; never inject unescaped server text into HTML.
- **Bilingual PL / EN parity:** every user-facing string goes through `L(...)` / `UI_I18N`; zero untagged Polish literals in `ui_static/js/*.js`; PL and EN dictionaries must have identical keys; preserve the `'pickNarration(data.error, data.error_en)'` literal in `app.js` (asserted by `tests/test_i18n.py`).
- **Read-only side-car:** `ui/**` never imports `server.py`, `tools/`, `server_helpers/`, or `orchestrator/`, never exposes mutating routes. Preserve `"timeout_ms": 3000` in `ui/routes_live.py` live sample calls.

### 3.3 Tests (`tests/**`)

- `pytest` with `testpaths=["tests"]`, `pythonpath=["src"]`; modules start with `from __future__ import annotations` and are named `test_<domain>.py`.
- Use the `cfg` fixture from `tests/conftest.py`: it redirects `data_dir` and the bus mutex/state file into `tmp_path` so tests never pollute live host state. Never touch `data/`, a real vehicle bus, or the network in unit tests.
- **Synthetic ISO 3779 VINs only** (17 chars, valid check digit) — never a real owner/customer VIN.
- Platform-portable tests must stay import-light (touch only the module under test) so they run on Linux and Windows; write subprocess-based guards (see `test_platform_portability.py`) when simulating another platform.
- Structural invariant tests (`test_i18n.py`, `test_invariants_contracts.py`, `test_platform_portability.py`) are updated in the same change set when files are split, moved, or renamed.
- New non-trivial logic (branch, loop, parser, safety rule) leaves a small regression test.

### 3.4 Native workers (`workers/**`)

- C#: `.NET Framework 4.8` x64, flat folders `Safety/`, `Ediabas/`, `Ista/`, `Db/`; partial classes per bridge; 0 warnings / 0 errors. Never weaken `Safety/WorkerSafetyGuard.cs`, `Safety/WorkerAuthHmac.cs`, or `Safety/TestAutomationClassifier.cs`.
- Java: default package, one `Psdz<Domain>.java` service per domain, compiled with `--release 11 -proc:none -encoding UTF-8`, every classfile major version `<= 55`. Never weaken `PsdzSecurityService` / `PsdzLiveVehicleService` VIN verification, `PsdzPathXmlUtils` XXE hardening, atomic writes, or RT-3 fail-closed BTLD signing.

### 3.5 PowerShell 5.1 (`*.ps1`)

- Windows PowerShell 5.1 syntax only: never chain with `&&` or `||`; use `;` and check `$LASTEXITCODE` / `$?`.
- Pass `-c safe.directory='*'` to `git` in sandboxed or cross-user sessions.
- All `.ps1` files must parse with 0 AST errors (`setup.ps1`, `scripts/setup-worktrees.ps1`).

### 3.6 Commits

- Small atomic commits scoped strictly to your zone; separate pure structural moves from behavior changes.
- Stage files explicitly (`git add <file> ...`) — never `git add -A` / `git add .`.
- English commit messages; never push, tag, or release without explicit user approval.

---

## 4. SRP Engineering Standard

All contributions **must** comply with `.agents/rules/srp-architecture.md` (enforced permanently):

- **Single Domain Responsibility**: Each file/class owns one cohesive concern; never mix IPC transport, input validation, business logic, persistence, and UI rendering in one module.
- **File Sizing Caps**: Target **200–1,000 lines** per production file; **soft warning > 1,200 lines**; **hard ban > 1,800 lines** for any new or expanded production file (extract a sibling SRP module first).
- **Flat 1–2 Level Nesting**: Keep hierarchies shallow under `src/bmw_ai_bridge/`, `workers/ista-dotnet/`, `workers/esys-java/`, and `ui_static/`; never introduce deep `a/b/c/d` nesting.
- **Thin Facades & Monkeypatch-Safe Re-exports**: Keep `__init__.py` and root facades (`server.py`, `ui_server.py`, `ui_events.py`, `clients/*_client.py`) thin and resolve patchable hooks dynamically via `sys.modules.get(__package__ or "")` (or facade lookup) so `pytest` `monkeypatch.setattr` stays intact.
- **Acyclic Layers & Zero-Write UI Isolation**: Imports flow strictly downward (`Layer 0 -> Layer 6`); `ui/` is a strictly read-only side-car that **never** imports `server.py`, `tools/`, `server_helpers/`, `orchestrator/`, or any mutating worker/tool callback.
- **Clean Refactor Discipline**: Separate pure structural splits from behavioral changes and update static AST/i18n/contract guards in the same change set.

---

### Who decides what

Ask the owner; never repeat its rule in a tool, helper or client. `tests/test_architecture_guards.py` and the architecture tests in `tests/test_policy_*.py` fail when a second copy appears; an exception needs an allow-list entry with a reason. After changing a rule run `python tests/mutation_check.py`.

| Question | Owner |
|---|---|
| What did the operation do to the vehicle? | `operation_outcome.py` |
| Which car is this VIN, and do several readings agree? | `vin_policy.py` |
| Is this measurement usable, fresh and within limits? | `measurement_policy.py` (completeness of a reply: `telemetry_completeness.py`; standstill: `safety/standstill.py`; limits: `config.py`) |
| May this Golden Backup protect the write? | `safety/backup_assessment.py` on top of `BackupVerifier` |
| Is this plan still valid and unused? | `PlanLedger` in `safety/plans.py` |
| May this message go to this worker, and what does its reply mean? | `worker_contract.py`, repeated on purpose in `PsdzWorkerContract.java`, `Safety/WorkerContract.cs` and `contracts/worker/` |

Both workers keep their own right to refuse. Changing a message means changing all four copies of the contract and raising the protocol version.

---

## 5. Strict Zone Ownership Matrix

Parallel contributors and AI agents **must** operate in strictly disjoint write zones. **Never allow two authors to edit the same file concurrently.**

| Zone / Role | Mode | Exclusive Write Globs | Explicitly Out of Bounds |
| :--- | :--- | :--- | :--- |
| **`collab-setup`** | Write | `AGENTS.md`, `.agents/rules/srp-architecture.md`, `.agents/rules/swarm-collaboration.md`, `.agents/skills/multi-agent-audit/SKILL.md`, `scripts/setup-worktrees.ps1` | `src/**`, `workers/**`, `tests/**`, `pyproject.toml`, `setup.ps1`, `config/**`, `data/**` |
| **`workers-native`** | Write | `workers/ista-dotnet/**/*.cs` (`Program.cs`, `Safety/`, `Ediabas/`, `Ista/`, `Db/`), `workers/ista-dotnet/BmwIstaBridge.csproj`, `workers/ista-dotnet/App.config`, `workers/esys-java/*.java` (`EsysPsdzWorker.java`, `Psdz*.java`) | `src/**`, `tests/**`, `AGENTS.md`, `.agents/**`, `scripts/**`, `setup.ps1`, `pyproject.toml`, `config/**`, `data/**`, compiled `bin/`/`obj/`/`build/`/`*.class` |
| **`core-backend`** | Write | `src/bmw_ai_bridge/*.py` **excluding** `ui_server.py` and `ui_events.py`; `src/bmw_ai_bridge/{arbiter,cheatsheets,clients,diagnostics,mcp_helpers,opencafdmap,orchestrator,safety,server_helpers,tools}/**/*.py` | `src/bmw_ai_bridge/ui_server.py`, `src/bmw_ai_bridge/ui_events.py`, `src/bmw_ai_bridge/ui/**`, `src/bmw_ai_bridge/ui_static/**`, `workers/**`, `tests/**`, `AGENTS.md`, `.agents/**`, `scripts/**`, `pyproject.toml`, `setup.ps1`, `config/**`, `data/**` |
| **`ui-and-tests`** | Write | `src/bmw_ai_bridge/ui_server.py`, `src/bmw_ai_bridge/ui_events.py`, `src/bmw_ai_bridge/ui/**/*.py`, `src/bmw_ai_bridge/ui_static/**`, `tests/**` (including `tests/e2e/**`) | Non-UI `src/bmw_ai_bridge/**`, `workers/**`, `AGENTS.md`, `.agents/**`, `scripts/**`, `pyproject.toml`, `setup.ps1`, `config/**`, `data/**` |
| **`verifier`** | **Read-Only** | **None** (never edits repository files) | All repository files (inspects diffs, checks SRP & invariants, runs gates, routes fixes/test specs) |

### Shared & Release-Controlled Files

Files outside the 4 zones — `pyproject.toml`, `setup.ps1`, `README.md`, `README.pl.md`, `.gitignore`, `.github/**`, `config/bridge.example.toml`, `src/bmw_ai_bridge/default_bridge.toml`, and tracked community assets in `data/` — are **coordinator-controlled**. Do not modify them during parallel multi-agent work unless `@coordinator` explicitly assigns single-owner custody.

### Cross-Zone Dependencies (e.g., Core/Worker Fix Needing a Test)

If a fix in `core-backend` or `workers-native` needs a new regression test in `tests/`:
1. The author commits ONLY changes within their own zone.
2. In their `[ready]` post to `@verifier`, the author includes a concise regression-test spec (target domain test file, inputs, expected behavior/invariant).
3. `@verifier` reviews the fix and routes the exact test spec to `@ui-and-tests`.

---

## 6. Git Worktree & Branch Isolation Workflow

Every write zone runs in its own **git worktree** and **branch**, never inside the main repository checkout (`<root>\bmw-ai-bridge`) and never inside another contributor's worktree.

### One-Command Worktree Setup (`scripts/setup-worktrees.ps1`)

Run from the main repository root (creates sibling `..\worktrees\<zone>` directories on branches `swarm/<zone>`):

```powershell
# Create all 4 isolated zone worktrees from HEAD
powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action create

# Create a specific subset of zones from a given commit/ref
powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action create -BaseRef main -Zones core-backend,ui-and-tests

# Inspect active worktrees and branch mappings
powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action list

# Remove worktrees cleanly after integration (add -DeleteBranches after merge if desired)
powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action remove
```

### Manual Git Worktree Commands (PowerShell 5.1)

```powershell
# Create an isolated worktree and branch
git -c safe.directory='*' worktree add -b swarm/core-backend ..\worktrees\core-backend HEAD

# Check status and diff inside a specific worktree
git -C ..\worktrees\core-backend -c safe.directory='*' status
git -C ..\worktrees\core-backend -c safe.directory='*' diff --stat main..HEAD

# Remove and prune after merge
git -c safe.directory='*' worktree remove ..\worktrees\core-backend
git -c safe.directory='*' worktree prune
```

### Branch Naming Conventions

- Parallel swarm runs: `swarm/<zone>` (e.g., `swarm/collab-setup`, `swarm/workers-native`, `swarm/core-backend`, `swarm/ui-and-tests`)
- Standalone human/agent fixes: `fix/<zone>-<short-topic>` or `feat/<zone>-<short-topic>` (e.g., `fix/core-backend-arbiter-timeout`)

### Critical Worktree Python & Config Isolation

The main repo's `.venv` typically holds an editable install pointing at `<main-repo>\src`. Running `python`, `pytest`, or `mypy` inside a worktree without setting `PYTHONPATH` will silently import the **main repo's** `src/` instead of your worktree's edits.

Always configure the worktree environment before running Python tooling in PowerShell 5.1:

```powershell
$mainRepo = (Resolve-Path "..\bmw-ai-bridge").Path
$wt = (Resolve-Path "..\worktrees\core-backend").Path
$env:PYTHONPATH = "$wt\src"

# Optional: point explicitly at a TOML config (note: config.py reads BMW_AI_BRIDGE_CONFIG, not BMW_BRIDGE_CONFIG)
$env:BMW_AI_BRIDGE_CONFIG = "$mainRepo\config\bridge.toml"

# Run checks using the shared .venv Python against YOUR worktree's src/
$py = "$mainRepo\.venv\Scripts\python.exe"
& $py -m ruff check "$wt\src" "$wt\tests"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $py -m mypy "$wt\src"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

> **Note on `BMW_AI_BRIDGE_CONFIG`:** `src/bmw_ai_bridge/config.py` resolves config in order: explicit `path` argument -> `BMW_AI_BRIDGE_CONFIG` env var -> `<repo>/config/bridge.toml` -> `./config/bridge.toml` -> bundled `default_bridge.toml`. When running offline unit tests, leave `BMW_AI_BRIDGE_CONFIG` unset or point to a temporary test config so tests never mutate local runtime directories.

### Commit, Integration & Cleanup Discipline

1. **Small, atomic commits** scoped strictly to your owned zone (separate pure SRP refactors from behavior changes).
2. **Stage files explicitly** (`git add <file1> <file2>`) — never run `git add -A` or `git add .` blindly (prevents staging compiled binaries, logs, or local configs).
3. **Never push, tag, or release** (`git push`, `git tag`, GitHub releases) without explicit user approval.
4. **Integration (Coordinator / Maintainer only, after `@verifier` green-lights all zones)**:
   - Rebase or cherry-pick verified commits cleanly onto `main` (e.g., `git cherry-pick <sha>` or `git merge --no-ff swarm/<zone>`).
   - Re-run the full verification suite on the integrated `main` working tree.
   - Remove temporary worktrees (`.\scripts\setup-worktrees.ps1 -Action remove`) and run `git worktree prune`.

---

## 7. Inter-Agent Communication & Handoff Protocol

Swarm agents coordinate on the shared message board with minimal token overhead:

1. **Peer-to-Peer Review Loop (`@author <-> @verifier`)**:
   - When an author's zone work is verified locally and committed, post to `@verifier` (do **not** tag `@coordinator`):
     ```text
     @verifier [ready] <zone> | wt=<worktree-path> | branch=<branch> | commit=<short-sha|no-changes>
     Findings: <P0/P1/P2 one-liners or "clean audit">
     Files: <exact committed file list>
     Checks: <ruff/mypy/pytest/node/ps1/dotnet/javac/go-vet/srp pass summary>
     Test requests: <exact spec for ui-and-tests, or "none">
     ```
   - If `@verifier` finds a defect, SRP/invariant violation, or out-of-zone edit, `@verifier` tags **only** `@<author>` with exact `file:line` details. The author fixes, amends/commits, re-verifies, and posts `@verifier [ready]` again.
   - If an author requests a cross-zone regression test, `@verifier` routes the exact spec to `@ui-and-tests`.
2. **Board Hygiene**:
   - Reference earlier posts by sequence number (`#3`, `#12`) — **never** copy-paste long diffs, stack traces, or reports into board posts.
   - No greetings or acknowledgments ("hello", "ready", "ack"). Post claims (only when picking up unassigned work), concrete questions, or results.
   - `@name` is a wakeup doorbell, never a CC. Tag only the next actor.
3. **Escalating to `@coordinator`**:
   - Tag `@coordinator` **only** when:
     - `@verifier` posts the single consolidated `[done]` report after **all** active zones pass with zero collisions, OR
     - Any agent hits a genuine blocker only the coordinator/user can resolve (ownership dispute, destructive git history decision, missing external SDK/hardware).

---

## 8. Hard Project Invariants

Every commit merged into `main` must preserve **all** of the following invariants without exception:

### Architecture, SRP & Safety Invariants

- **Exact 40 MCP Tools**: `server.py` + `tools/*_tools.py` expose exactly **40** tools, **10** resources, and **6** prompts (`tests/test_invariants_contracts.py`, `tests/test_mcp_and_core.py`).
- **SRP Modularity**: No new or expanded production file > 1,800 lines; flat 1–2 level nesting; acyclic dependency layers; monkeypatch-safe package/facade re-exports (`.agents/rules/srp-architecture.md`).
- **Zero-Write Cockpit UI**: No mutating vehicle endpoints, jobs, or mutating backend imports in `ui/**`, `ui_server.py`, or `ui_static/**`.
- **UI Live Sample Timeout**: Preserve `"timeout_ms": 3000` in `src/bmw_ai_bridge/ui/routes_live.py` live sample calls (Wave 28 invariant).
- **Bilingual PL/EN UI Parity & CSP**: `tests/test_i18n.py` must pass — zero untagged Polish literals outside `L(...)` / `UI_I18N` across `ui_static/js/*.js`, preserve `'pickNarration(data.error, data.error_en)'` literal, identical PL/EN dictionary keys, CSP `default-src 'self'` (zero inline `<script>`).
- **Fail-Closed Safety Stack Never Weakened**:
  - `safety/`: live battery voltage (`>= 12.2 V` coding/service, `>= 13.2 V` flash), `RPM == 0`, stationary `0 km/h`, fresh measured telemetry, SHA-256 Golden Backup matching 17-char VIN, `dry_run=True` default, single-use `confirm_plan_hash`.
  - **DME / DDE `0x12` & `0x13` Protection**: Locked by default across coding, flashing, FSC, EDIABAS, and ABL.
  - **`arbiter/` (`VehicleBusArbiter`)**: Cross-process OS mutex, external BMW app detection, **never `taskkill` a live ECU write**, unresolved-bus `UNKNOWN` latching intact.
  - **Native Worker Guards**: C# `Safety/WorkerSafetyGuard.cs`, `Safety/WorkerAuthHmac.cs`, and `Safety/TestAutomationClassifier.cs` HMAC-SHA256 tokens and read-only allowlists intact; Java 11 `PsdzSecurityService` / `PsdzLiveVehicleService` symmetric 17-char live VIN verification, `PsdzPathXmlUtils` XXE-safe XML, atomic writes, and RT-3 fail-closed BTLD signing intact.
- **Python 3.11 & Platform Portability**: No Python 3.12+ f-string backslashes; no module-scope `import winreg` in `doctor.py` (`tests/test_platform_portability.py`).

### Mandatory Verification Commands (PowerShell 5.1 — All Must Exit 0)

Run every gate applicable to your zone (and all gates during final integration):

```powershell
# 1. Python lint & strict type checking (set $env:PYTHONPATH = "<wt>\src" first)
python -m ruff check src tests
python -m mypy src

# 2. Python automated tests (full suite on Windows; fast cross-platform subset on Linux/CI)
python -m pytest -q
# Fast cross-platform subset:
python -m pytest -q tests/test_i18n.py tests/test_config_validation.py tests/test_platform_portability.py

# 3. SRP production file size hard-cap check (<= 1,800 lines)
$over = Get-ChildItem src, workers -Recurse -File |
    Where-Object { $_.FullName -notmatch '\\(__pycache__|bin|obj|build)\\' -and $_.Extension -in @('.py','.cs','.java','.js','.css') } |
    ForEach-Object { $n = (Get-Content $_.FullName | Measure-Object -Line).Lines; if ($n -gt 1800) { "$n $($_.FullName)" } }
if ($over) { $over | ForEach-Object { Write-Error "SRP hard cap (>1800 lines): $_" }; exit 1 }

# 4. Cockpit UI JavaScript syntax check (all modular JS files + manifest/boot shims)
$jsFiles = @("src\bmw_ai_bridge\ui_static\app.js", "src\bmw_ai_bridge\ui_static\boot-lang.js") +
    @(Get-ChildItem "src\bmw_ai_bridge\ui_static\js" -File -Filter "*.js" | Sort-Object Name | ForEach-Object { $_.FullName })
foreach ($jf in $jsFiles) { node --check $jf; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }

# 5. PowerShell 5.1 AST syntax validation (0 parse errors on every .ps1 file)
foreach ($psFile in @(".\setup.ps1", ".\scripts\setup-worktrees.ps1")) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $psFile).Path, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors.Count -ne 0) { $errors | ForEach-Object { Write-Error "$psFile`: $_" }; exit 1 }
}

# 6. C# .NET Framework 4.8 x64 worker (0 warnings, 0 errors; adjust IstaBinDir to your local ISTA+ path)
dotnet build workers\ista-dotnet\BmwIstaBridge.csproj -c Release -p:PlatformTarget=x64 -p:IstaBinDir="<ISTA_HOME>\TesterGUI\bin\Release"

# 7. Java 11 PSdZ worker (all *.java classes, --release 11 -proc:none, verify classfile major version <= 55)
$jars = (Get-ChildItem "<ESYS_HOME>\lib" -Recurse -File -Filter "*.jar" | ForEach-Object { $_.FullName }) -join ";"
$javaFiles = @(Get-ChildItem workers\esys-java -File -Filter "*.java" | Sort-Object Name | ForEach-Object { $_.FullName })
New-Item -ItemType Directory -Force -Path workers\esys-java\build | Out-Null
javac --release 11 -proc:none -encoding UTF-8 -cp $jars -d workers\esys-java\build @javaFiles
python -c "import pathlib, struct; majors = {p.name: struct.unpack('>H', p.read_bytes()[6:8])[0] for p in pathlib.Path('workers/esys-java/build').glob('*.class')}; assert majors and all(v <= 55 for v in majors.values()), majors; print('Java classfile majors OK:', len(majors))"

# 8. Go E2E static vet on BOTH Windows and Linux targets
Push-Location tests\e2e
go vet ./...; if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
$env:GOOS = "linux"; $env:GOARCH = "amd64"
go vet ./...; $rc = $LASTEXITCODE
Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
Pop-Location
if ($rc -ne 0) { exit $rc }
```

*(For very long E-Sys classpaths exceeding Windows' 32 KB command-line limit, write `javac` flags and `*.java` paths to a temporary `@argfile` as in `setup.ps1` and delete the argfile afterward.)*

### Cross-Platform Gates (run on any Linux / macOS host, including CI)

```sh
# Python lint, types, and the platform-neutral test subset
PYTHONPATH=src python3 -m ruff check src tests
PYTHONPATH=src python3 -m mypy src
PYTHONPATH=src python3 -m pytest -q tests/test_i18n.py tests/test_config_validation.py tests/test_platform_portability.py

# SRP hard cap (>1800 lines) across production sources
find src workers -type f \( -name '*.py' -o -name '*.cs' -o -name '*.java' -o -name '*.js' -o -name '*.css' \) \
  -not -path '*/__pycache__/*' -not -path '*/bin/*' -not -path '*/obj/*' -not -path '*/build/*' \
  -exec awk 'END { if (NR > 1800) print NR, FILENAME }' {} +

# Cockpit JS syntax
node --check src/bmw_ai_bridge/ui_static/app.js
node --check src/bmw_ai_bridge/ui_static/boot-lang.js
for f in src/bmw_ai_bridge/ui_static/js/*.js; do node --check "$f" || exit 1; done

# Go E2E vet (Windows + Linux targets); run from tests/e2e
cd tests/e2e && go vet ./... && GOOS=linux GOARCH=amd64 go vet ./...
```

Unavailable off Windows: `dotnet build` of the .NET 4.8 worker (needs Windows + ISTA+ DLLs), `javac` against E-Sys jars (needs the user's E-Sys install), PowerShell AST validation, and the full `pytest` suite.

---

## 9. Forbidden Commits

**Never** stage or commit any of the following — `@verifier` must reject any branch containing them:

| Category | Forbidden Paths / Patterns |
| :--- | :--- |
| Local machine config | `config/bridge.toml` |
| Local runtime / vehicle data | `data/audit/**`, `data/backups/**`, `data/exports/**`, `data/ista_results/**`, `data/opencafdmap/names/my_names.tsv`, `data/cheatsheets/ai_custom.xml`, `data/**/*.lock` (and never touch `data/**` from parallel audit zones) |
| Secrets, keys & private notes | `*.key`, `*.pem`, `*.pfx`, `chybawazne.txt`, `potwierdzone_usterki_*.txt`, `*.log`, `psdz.log` |
| Compiled native binaries | `workers/ista-dotnet/bin/**`, `workers/ista-dotnet/obj/**`, `workers/esys-java/build/**`, `workers/esys-java/*.class`, `*.exe`, `*.dll`, `*.pdb` |
| Proprietary BMW software | Any BMW `.jar`, `.dll`, `.exe`, `.sqlite`, `.prg`, `.grp`, or PSdZData files |
| Real vehicle PII | Real owner/customer VINs in new tests or UI fixtures (use valid synthetic ISO 3779 VINs only) |
