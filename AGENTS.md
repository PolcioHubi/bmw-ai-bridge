# AGENTS.md — Multi-Agent & Multi-Contributor Collaboration Guide

This repository (`bmw-ai-bridge`, v0.3.4) is a native Windows x64 AI MCP server for BMW E-Sys 22.06–26.10 / PSdZData 4.62, ISTA+ 4.39–4.62 (x86/x64), and EDIABAS 7.3.0 / 7.7.3. Following the Wave 1–4 enterprise modularization, it is organized under strict Single Responsibility Principle (SRP) boundaries:

- **Python 3.11+ MCP Server & Core** (`src/bmw_ai_bridge/`, 95 `.py` files): 40 MCP tools across 11 domain modules (`tools/`), 10 resources & 6 prompts (`mcp_resources_prompts.py`), fail-closed `SafetyGate` (`safety/`), cross-process `VehicleBusArbiter` (`arbiter/`), `ExecutionOrchestrator` (`orchestrator/`), diagnostics (`diagnostics/`), MCP helpers (`mcp_helpers/`), server domain helpers (`server_helpers/`), engine clients (`clients/{esys,ista,ista_kb}/`), offline OpenCAFDMap (`opencafdmap/`), and XML Cheat Sheets (`cheatsheets/`).
- **Zero-Write Web UI Cockpit** (`src/bmw_ai_bridge/ui/`, thin facades `ui_server.py` / `ui_events.py`, `ui_static/`): Local `127.0.0.1:8765` bilingual (PL / EN) SSE read-only companion dashboard with 8 backend Python modules, 9 modular CSP-safe JS files (`ui_static/js/`), and 4 modular CSS stylesheets (`ui_static/css/`).
- **Native Windows x64 Workers**:
  - **C# `.NET Framework 4.8` x64** (`workers/ista-dotnet/`, 15 `.cs` files): `Program.cs` + modular `Safety/` (`WorkerSafetyGuard`, `WorkerAuthHmac`, `TestAutomationClassifier`), `Ediabas/` (`EdiabasBridge.*.cs` partial classes), `Ista/` (`IstaOperationBridge.*.cs` partial classes), and `Db/ConWoyDbBridge.cs`.
  - **Java 11 PSdZ** (`workers/esys-java/`, 10 `.java` files): Default-package `EsysPsdzWorker.java` dispatcher + 9 cohesive `Psdz*.java` service classes (`PsdzSessionManager`, `PsdzSecurityService`, `PsdzPathXmlUtils`, `PsdzFaService`, `PsdzSvtTalKisService`, `PsdzCafdInspector`, `PsdzNcdDiffService`, `PsdzNcdPatcher`, `PsdzLiveVehicleService`).
- **Automated Test & E2E Suites** (`tests/`, 16 Python test modules + `tests/e2e/`): Modular domain `pytest` suites (40-tool safety invariant contracts, wave audits, E-Sys/OCM, UI/HIL, PL/EN i18n structural guards, platform portability) and Go + Playwright browser E2E tests.

Workspace rules and repeatable audit runbooks live alongside this file:
- SRP & modular architecture rule (`always_on`): `.agents/rules/srp-architecture.md`
- Swarm collaboration & zone rule (`always_on`): `.agents/rules/swarm-collaboration.md`
- Audit / Fix / Verify / Integrate skill: `.agents/skills/multi-agent-audit/SKILL.md`
- Git worktree helper (PowerShell 5.1): `scripts/setup-worktrees.ps1`

---

## 1. Repository Architecture Map

```text
src/bmw_ai_bridge/
  config.py, file_io.py, cafd_norm.py, bmw_dictionaries.py, presets.py   # Layer 0: leaf foundation
  safety/          (gate, validators, backups, plans)                    # Layer 1: fail-closed SafetyGate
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
  esys-java/       (EsysPsdzWorker.java + 9 Psdz*.java service classes)

tests/
  conftest.py, _matrix_fixtures.py, test_config_validation.py, test_esys_coding_ocm.py,
  test_i18n.py, test_invariants_contracts.py, test_invariants_waves.py, test_mcp_and_core.py,
  test_platform_portability.py, test_safety_audits_{early,mid,late}.py,
  test_swarm_audit_regressions.py, test_ui_and_hil.py, test_ui_audit_regressions.py,
  test_workers_integration.py, e2e/ (*.go, serve_test_ui.py, ci/Containerfile)
```

---

## 2. SRP Engineering Standard

All contributions **must** comply with `.agents/rules/srp-architecture.md` (enforced permanently):

- **Single Domain Responsibility**: Each file/class owns one cohesive concern; never mix IPC transport, input validation, business logic, persistence, and UI rendering in one module.
- **File Sizing Caps**: Target **200–1,000 lines** per production file; **soft warning > 1,200 lines**; **hard ban > 1,800 lines** for any new or expanded production file (extract a sibling SRP module first).
- **Flat 1–2 Level Nesting**: Keep hierarchies shallow under `src/bmw_ai_bridge/`, `workers/ista-dotnet/`, `workers/esys-java/`, and `ui_static/`; never introduce deep `a/b/c/d` nesting.
- **Thin Facades & Monkeypatch-Safe Re-exports**: Keep `__init__.py` and root facades (`server.py`, `ui_server.py`, `ui_events.py`, `clients/*_client.py`) thin and resolve patchable hooks dynamically via `sys.modules.get(__package__ or "")` (or facade lookup) so `pytest` `monkeypatch.setattr` stays intact.
- **Acyclic Layers & Zero-Write UI Isolation**: Imports flow strictly downward (`Layer 0 -> Layer 6`); `ui/` is a strictly read-only side-car that **never** imports `server.py`, `tools/`, `server_helpers/`, `orchestrator/`, or any mutating worker/tool callback.
- **Clean Refactor Discipline**: Separate pure structural splits from behavioral changes and update static AST/i18n/contract guards in the same change set.

---

## 3. Strict Zone Ownership Matrix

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

## 4. Git Worktree & Branch Isolation Workflow

Every write zone runs in its own **git worktree** and **branch**, never inside the main repository checkout (`<root>\bmw-ai-bridge`) and never inside another contributor's worktree.

### Windows PowerShell 5.1 Shell Rules

This repository targets **Windows PowerShell 5.1** (`powershell.exe`):
- **Never** chain commands with `&&` or `||` (unsupported in PowerShell 5.1). Use `;` and check `$LASTEXITCODE` or `$?`.
- Pass `-c safe.directory='*'` to `git` when running inside sandboxed or cross-user worktree sessions that report dubious ownership.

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

## 5. Inter-Agent Communication & Handoff Protocol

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

## 6. Hard Project Invariants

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
dotnet build workers\ista-dotnet\BmwIstaBridge.csproj -c Release -p:Platform=x64 -p:IstaBinDir="<ISTA_HOME>\TesterGUI\bin\Release"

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

---

## 7. Forbidden Commits

**Never** stage or commit any of the following — `@verifier` must reject any branch containing them:

| Category | Forbidden Paths / Patterns |
| :--- | :--- |
| Local machine config | `config/bridge.toml` |
| Local runtime / vehicle data | `data/audit/**`, `data/backups/**`, `data/exports/**`, `data/ista_results/**`, `data/opencafdmap/names/my_names.tsv`, `data/cheatsheets/ai_custom.xml`, `data/**/*.lock` (and never touch `data/**` from parallel audit zones) |
| Secrets, keys & private notes | `*.key`, `*.pem`, `*.pfx`, `chybawazne.txt`, `potwierdzone_usterki_*.txt`, `*.log`, `psdz.log` |
| Compiled native binaries | `workers/ista-dotnet/bin/**`, `workers/ista-dotnet/obj/**`, `workers/esys-java/build/**`, `workers/esys-java/*.class`, `*.exe`, `*.dll`, `*.pdb` |
| Proprietary BMW software | Any BMW `.jar`, `.dll`, `.exe`, `.sqlite`, `.prg`, `.grp`, or PSdZData files |
| Real vehicle PII | Real owner/customer VINs in new tests or UI fixtures (use valid synthetic ISO 3779 VINs only) |
