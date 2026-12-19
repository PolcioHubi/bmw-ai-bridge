---
trigger: always_on
description: Enforces permanent Single Responsibility Principle (SRP) modularity, file sizing caps, flat nesting, monkeypatch-safe facades, acyclic dependency layers, and Zero-Write UI boundaries across bmw-ai-bridge.
---

# Single Responsibility Principle (SRP) & Modular Architecture Rules (`bmw-ai-bridge`)

Every production module, class, and test suite in `bmw-ai-bridge` must uphold strict Single Responsibility Principle (SRP) boundaries established by the post-Wave-4 modular architecture (95 Python files, 15 C# `.NET 4.8` files, 10 Java 11 service classes, 9 Cockpit JS modules, 4 Cockpit CSS stylesheets, and 16 modular Python test suites).

---

## 1. Core SRP Mandates

- **One Domain Responsibility per File/Class**: Every file and class owns **one** cohesive reason to change (e.g., validation, IPC transport, XML parsing, bus locking, safety preflight, tool registration, or UI panel rendering).
- **Never Mix Architectural Concerns**: Do **not** combine any two of the following inside the same production file:
  1. Process / IPC / socket / P/Invoke transport
  2. Input validation, VIN/SGBD/XML schema checks, or security classification
  3. Core domain business logic or orchestration state machines
  4. File / SQLite / atomic state persistence
  5. HTTP routing, SSE streaming, HTML/DOM rendering, or i18n copy
- **Pure Entrypoints**: Entrypoint files (`server.py`, `cli.py`, `workers/ista-dotnet/Program.cs`, `workers/esys-java/EsysPsdzWorker.java`, `ui_static/js/boot.js`, `ui_static/styles.css`) wire dependencies, dispatch commands, and re-export public symbols; they must **not** accumulate domain logic.
- **No Speculative Micro-Fragmentation**: Split along real domain seams, not artificial 20-line boilerplate files. Cohesive helpers belonging to one domain stay together until a second distinct responsibility emerges or size limits trigger.

---

## 2. File & Package Sizing Caps

| Threshold | Production Code (`src/`, `workers/`, `ui_static/`) | Required Action |
| :--- | :--- | :--- |
| **Target range** | **200 – 1,000 lines** | Ideal cohesive SRP module size. |
| **Soft warning** | **> 1,200 lines** | Audit for secondary responsibilities; plan a clean sibling split before adding major features. |
| **Hard cap (BAN)** | **> 1,800 lines** | **FORBIDDEN** to create any new production file > 1,800 lines or add net lines to any existing production file that would push it over 1,800 lines. Extract a sibling SRP module first. |

- **Automated tests (`tests/`)**: Organize by domain (`test_mcp_and_core.py`, `test_esys_coding_ocm.py`, `test_ui_and_hil.py`, `test_workers_integration.py`, `test_invariants_contracts.py`, etc.). Never grow a monolithic catch-all test file; new feature or regression tests go into their matching domain test file (or a new focused `test_<domain>.py` when an existing suite exceeds ~1,500 lines).

---

## 3. Flat Enterprise Nesting (Max 1–2 Levels)

Keep directory hierarchies shallow, discoverable, and free of Java-style deep nesting (`a/b/c/d` is **banned**):

- **`src/bmw_ai_bridge/`**: Max **1–2 levels** below `bmw_ai_bridge/`:
  - Level 1 packages: `arbiter/`, `cheatsheets/`, `clients/`, `diagnostics/`, `mcp_helpers/`, `opencafdmap/`, `orchestrator/`, `safety/`, `server_helpers/`, `tools/`, `ui/`, `ui_static/`
  - Level 2 packages (only where multi-engine clients or static asset types require separation): `clients/esys/`, `clients/ista/`, `clients/ista_kb/`, `ui_static/js/`, `ui_static/css/`, `ui_static/fonts/`
  - **Never** create Level 3+ subpackages (e.g., `clients/esys/tal/filters/impl/`).
- **`workers/ista-dotnet/`**: Max **1 level** below `workers/ista-dotnet/` — `Program.cs` at root + domain folders `Safety/`, `Ediabas/`, `Ista/`, `Db/`.
- **`workers/esys-java/`**: Flat **default package** (0 subdirectories) — `EsysPsdzWorker.java` + focused `Psdz<Domain>.java` service classes.
- **`tests/`**: Flat `tests/test_*.py` domain modules + `tests/e2e/` for Go Playwright browser E2E.

---

## 4. Thin Facade & Monkeypatch-Safe Re-Export Pattern (Python)

When a Python module is split into a package (or a helper is moved into a subpackage), backward compatibility for callers and `pytest` `monkeypatch.setattr(...)` hooks is mandatory:

1. **Package `__init__.py` & Thin Facades**:
   - Re-export the public API (and tested internal symbols with explicit `__all__`) in `<pkg>/__init__.py` or thin root facades (`server.py`, `ui_server.py`, `ui_events.py`, `clients/ista_client.py`, `clients/esys_client.py`, `clients/esys_java_client.py`).
   - Thin facades contain **only** imports, `__all__`, and minimal entrypoint wiring — zero duplicated business logic.
2. **Dynamic Package / Facade Lookup for Monkeypatchable Callables**:
   - Never freeze a monkeypatchable symbol via static `from .other import fn` inside a function that tests patch at the package or facade level (`monkeypatch.setattr(arbiter, "_is_pid_alive", ...)` or `monkeypatch.setattr(ui_server, "IstaDotNetClient", ...)`).
   - Resolve patchable dependencies dynamically through `sys.modules`:
     ```python
     def _pkg_fn(name: str, default: Any) -> Any:
         pkg = sys.modules.get(__package__ or "")
         return getattr(pkg, name, default) if pkg is not None else default
     ```
     (See `arbiter/bus_arbiter.py`, `arbiter/processes.py`, `arbiter/state_store.py`, `arbiter/win32_sync.py`, `server_helpers/svt_fa.py`, and `ui/server.py`.)
3. **Never Break `pyproject.toml` Strict Mypy Overrides**:
   - Packages under `[[tool.mypy.overrides]]` (`safety`, `orchestrator`, `arbiter`, `diagnostics`, `mcp_helpers`) require full type annotations (`disallow_untyped_defs = true`, `warn_return_any = true`).

---

## 5. Strict Dependency Direction (Acyclic Layers)

Imports must flow strictly **downward** (zero circular imports, zero upward imports from lower layers to higher layers):

```text
Layer 0 (Leaf Foundation):
  config.py, file_io.py, cafd_norm.py, bmw_dictionaries.py, presets.py
        |
        v
Layer 1 (Core Safety, Bus Locking, Diagnostics & MCP Primitives):
  safety/, arbiter/, diagnostics/, mcp_helpers/
        |
        v
Layer 2 (Engine Clients & Offline Knowledge Stores):
  clients/_worker_ipc.py, clients/esys/, clients/ista/, clients/ista_kb/,
  clients/{esys_client,esys_java_client,ista_client}.py,
  opencafdmap/, cheatsheets/
        |
        v
Layer 3 (Execution Orchestration):
  orchestrator/ (models.py, snapshots.py, engine.py)
        |
        v
Layer 4 (Server Domain Helpers):
  server_helpers/ (transport.py, vin_telemetry.py, svt_fa.py, ncd_staging.py, esys_properties.py)
        |
        v
Layer 5 (MCP Tool Registration & Resources/Prompts):
  tools/context.py, tools/*_tools.py, mcp_resources_prompts.py
        |
        v
Layer 6 (Entrypoints):
  server.py, cli.py, doctor.py
```

### Zero-Write Cockpit UI Isolation (`ui/` & `ui_static/`)
- `ui/` (`events.py`, `helpers.py`, `narrator.py`, `shield.py`, `routes_esys.py`, `routes_ista.py`, `routes_live.py`, `server.py`) and facades (`ui_server.py`, `ui_events.py`) form a **strictly read-only side-car** that may import **only** from Layers 0–2 (`config`, `presets`, `arbiter`, `safety` validators, `diagnostics`, `mcp_helpers`, `cheatsheets`, `opencafdmap`, `clients/ista_kb`, and read-only `clients/ista_client` polling).
- **`ui/` MUST NEVER import** `server.py`, `tools/*`, `server_helpers/*`, `orchestrator/*`, `clients/esys*`, or any mutating ECU/coding/flash/service callback.
- **`ui_events.py` / `ui/events.py` / `ui/narrator.py` must stay import-light** (no `winreg`, no `server.py`, no Windows-only imports) so `tests/test_i18n.py` and `tests/e2e` run on Linux/macOS CI.

---

## 6. Placement Decision Table ("Where Does New Code Go?")

| New Capability / Change | Exact Target Location | Pattern / Rules |
| :--- | :--- | :--- |
| Config schema, atomic I/O, CAFD/ECU dictionaries, telemetry presets | `src/bmw_ai_bridge/{config,file_io,cafd_norm,bmw_dictionaries,presets}.py` | Layer 0 only; zero imports from `clients/`, `tools/`, `server.py`, `ui/`. |
| Safety preflight, VIN/SGBD validators, Golden Backup verify, plan ledger | `src/bmw_ai_bridge/safety/{gate,validators,backups,plans}.py` | Re-export in `safety/__init__.py`; strict mypy typed. |
| Bus lease, Win32 mutex/flock, external BMW process detection, state file | `src/bmw_ai_bridge/arbiter/{bus_arbiter,processes,state_store,win32_sync}.py` | Use `_pkg_fn` dynamic lookup for monkeypatchable hooks; strict mypy typed. |
| DTC scan, completeness scoring, verdict engine | `src/bmw_ai_bridge/diagnostics/{scanner,dtc,completeness,verdict}.py` | Strict mypy typed; no MCP tool registration. |
| MCP response formatting, tool observer, EDIABAS/TA read-vs-write classifiers | `src/bmw_ai_bridge/mcp_helpers/{responses,observer,ediabas_classifier,ta_classifier}.py` | Strict mypy typed; shared by `tools/` and read-only `ui/`. |
| E-Sys CLI / Java PSdZ / ISTA .NET / Offline ISTA SQLite KB clients | `src/bmw_ai_bridge/clients/{esys,ista,ista_kb}/*.py`, `clients/_worker_ipc.py` | Keep thin facades `esys_client.py`, `esys_java_client.py`, `ista_client.py` synced. |
| OpenCAFDMap store / version enrichment / XML Cheat Sheets | `src/bmw_ai_bridge/opencafdmap/*.py`, `src/bmw_ai_bridge/cheatsheets/*.py` | Pure offline parsing/lookup; zero vehicle bus calls. |
| Multi-step execution orchestration & live context snapshots | `src/bmw_ai_bridge/orchestrator/{engine,models,snapshots}.py` | Coordinates clients + `SafetyGate` + `VehicleBusArbiter`; strict mypy typed. |
| Shared MCP server helpers (transport, VIN/telemetry, SVT/FA, NCD staging, `.properties`) | `src/bmw_ai_bridge/server_helpers/*.py` | Pure reusable helpers called by `tools/*`; re-export backward-compat names in `server.py` if tested. |
| New/updated MCP tool logic (preserving exact 40-tool surface unless approved) | `src/bmw_ai_bridge/tools/<domain>_tools.py` + `tools/context.py` | Domain files: `backup_safety`, `ediabas`, `esys_cafd`, `esys_coding_flash`, `esys_fa_svt`, `esys_security`, `esys_vcm_tal`, `health_audit`, `ista_kb`, `ista_live`, `setup`. |
| MCP resources & prompt templates | `src/bmw_ai_bridge/mcp_resources_prompts.py` | Exact 10 resources & 6 prompts contract. |
| Cockpit HTTP routes, SSE live stream, AI shield, PL/EN narrator | `src/bmw_ai_bridge/ui/{server,routes_live,routes_ista,routes_esys,events,narrator,shield,helpers}.py` | **Strictly Zero-Write**; preserve `"timeout_ms": 3000` in `routes_live.py`; sync `ui_server.py` / `ui_events.py` facades. |
| Cockpit frontend JS & CSS | `src/bmw_ai_bridge/ui_static/js/*.js`, `ui_static/css/*.css`, `boot-lang.js`, `index.html` | CSP `default-src 'self'` (zero inline `<script>`); load JS via `<script defer>` in `index.html` and register in `app.js` manifest; all Polish UI strings wrapped in `L(...)` / `UI_I18N` (`js/i18n.js`). |
| C# `.NET Framework 4.8` x64 ISTA / EDIABAS / ConWoy worker | `workers/ista-dotnet/{Safety,Ediabas,Ista,Db}/*.cs`, `Program.cs` | C# 7.3 (`LangVersion=7.3`), `partial class EdiabasBridge` (`Ediabas/`), `partial class IstaOperationBridge` (`Ista/`), dedicated security classes in `Safety/`, SQLite DB in `Db/`. `BmwIstaBridge.csproj` SDK-style auto-includes `**/*.cs`. |
| Java 11 E-Sys PSdZ worker | `workers/esys-java/EsysPsdzWorker.java`, `workers/esys-java/Psdz*.java` | Flat default package; 1 domain per `Psdz<Domain>.java` class (`SessionManager`, `SecurityService`, `PathXmlUtils`, `FaService`, `SvtTalKisService`, `CafdInspector`, `NcdDiffService`, `NcdPatcher`, `LiveVehicleService`). Compile all `*.java` with `--release 11 -proc:none`. |
| Automated Python unit/contract/audit tests & Go E2E | `tests/test_<domain>.py`, `tests/_matrix_fixtures.py`, `tests/e2e/*.go` | Match test domain to code domain; synthetic ISO 3779 VINs only. |

---

## 7. Refactoring & Verification Gate

1. **Separate Structural Moves from Behavior Changes**: Never mix an SRP file split with a behavioral feature or bug fix in the same commit. Land pure structural moves first (with zero behavior delta), verify green, then apply behavior changes.
2. **Update Structural Guards Atomically**: When splitting or moving files, update static AST, i18n, and contract tests (`tests/test_i18n.py`, `tests/test_invariants_contracts.py`, `tests/test_platform_portability.py`) and `pyproject.toml` (`package-data` / `mypy` overrides) if needed in the same change set.
3. **Zero-Regression Gates (All Must Pass)**:
   - Line-count check: no new or expanded production file > 1,800 lines.
   - Python: `python -m ruff check src tests` = 0; `python -m mypy src` = 0; `python -m pytest -q` = 0 failures.
   - Cockpit JS: `node --check` on `ui_static/app.js`, `ui_static/boot-lang.js`, and every `ui_static/js/*.js` = 0; `tests/test_i18n.py` passing.
   - Native workers: C# `.NET 4.8` x64 `dotnet build` = 0 warnings / 0 errors; Java `javac --release 11 -proc:none` across all `workers/esys-java/*.java` with every `.class` major version `<= 55`.
   - Go E2E & PowerShell: `go vet ./...` on Windows + Linux (`GOOS=linux GOARCH=amd64`); PowerShell 5.1 AST 0 errors on all `.ps1` files.
