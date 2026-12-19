---
name: multi-agent-audit
description: >-
  Repeatable Audit -> Fix -> Verify -> Integrate runbook for running parallel
  multi-agent or multi-contributor audits, bug fixes, and verification waves on
  bmw-ai-bridge using isolated git worktrees and disjoint write zones. Use when
  coordinating or executing a parallel audit/fix swarm, spinning up isolated
  zone worktrees, verifying zone diffs, or integrating verified zone branches.
---

# Multi-Agent Audit Runbook (`bmw-ai-bridge`)

Use this runbook to execute collision-free parallel **Audit -> Fix -> Verify -> Integrate** cycles across `bmw-ai-bridge` without file conflicts or safety regressions. Always follow [AGENTS.md](../../../AGENTS.md) and `.agents/rules/swarm-collaboration.md`.

All shell snippets use **Windows PowerShell 5.1** syntax (`;` and `$LASTEXITCODE`, never `&&` or `||`).

---

## Phase 0 — Bootstrap Isolated Worktrees (Coordinator / Lead)

1. Confirm the main repository working tree is clean on the intended base commit:
   ```powershell
   git -c safe.directory='*' status
   git -c safe.directory='*' rev-parse --short HEAD
   ```
2. Spin up one isolated git worktree and branch (`swarm/<zone>`) per write zone using [setup-worktrees.ps1](../../../scripts/setup-worktrees.ps1):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action create
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action list
   ```
3. Assign each agent or contributor **exactly one** disjoint role:
   - `collab-setup`: `AGENTS.md`, `.agents/rules/swarm-collaboration.md`, `.agents/skills/multi-agent-audit/SKILL.md`, `scripts/setup-worktrees.ps1`
   - `workers-native`: `workers/ista-dotnet/*.cs`, `workers/ista-dotnet/BmwIstaBridge.csproj`, `workers/ista-dotnet/App.config`, `workers/esys-java/EsysPsdzWorker.java`
   - `core-backend`: `src/bmw_ai_bridge/*.py` (excluding `ui_server.py`, `ui_events.py`), `src/bmw_ai_bridge/clients/*.py`
   - `ui-and-tests`: `src/bmw_ai_bridge/ui_server.py`, `src/bmw_ai_bridge/ui_events.py`, `src/bmw_ai_bridge/ui_static/**`, `tests/**`
   - `verifier`: **Read-only** across all worktrees (never edits repository files).

---

## Phase 1 — Zone-Scoped Audit (Parallel Authors)

Each author works **only** inside `..\worktrees\<zone>` and checks only their owned files for **verified, concrete defects** (no speculative refactors):

- **Severity classification**:
  - **P0**: Safety/security bypass, fail-open ECU write path, DME `0x12`/`0x13` lock bypass, VIN/TOCTOU mismatch, data loss/corruption.
  - **P1**: Crash, deadlock, timeout race, handle/process leak, broken IPC/XML/NCD parsing, broken i18n/UI flow.
  - **P2**: Edge-case validation bug, portability defect (e.g., Python 3.11 syntax, non-Windows import), hygiene/tooling bug.

### Zone Audit Checklists
- **`workers-native`**: `WorkerSafetyGuard` HMAC/allowlist edge cases, P/Invoke/x64 ABI marshaling, process/handle leaks, deadlock/timeout races, XML XXE/path canonicalization, NCD/FDL parsing, PSdZ live/offline failures.
- **`core-backend`**: `SafetyGate` fail-open paths, `VehicleBusArbiter` unresolved-bus `UNKNOWN` latching and external-app guards, DME `0x12`/`0x13` enforcement, worker IPC framing/timeouts, config validation, exact 40 MCP tool surface, Python 3.11 compatibility, lazy `winreg` in `doctor.py`.
- **`ui-and-tests`**: Zero-Write Cockpit enforcement, `"timeout_ms": 3000` live sample guard in `ui_server.py`, SSE/DOM races, PL/EN bilingual parity (`tests/test_i18n.py`), accessibility, Go Playwright E2E Windows/Linux portability, synthetic ISO 3779 VIN hygiene.
- **`collab-setup`**: Accuracy of zone globs, PowerShell 5.1 commands, `PYTHONPATH`/`BMW_AI_BRIDGE_CONFIG` isolation, hard invariant checklist, and `scripts/setup-worktrees.ps1` edge cases.

---

## Phase 2 — Isolated Fix & Local Gates (Parallel Authors)

1. Configure Python worktree isolation before running any Python tool:
   ```powershell
   $wt = (Resolve-Path "..\worktrees\<zone>").Path
   $env:PYTHONPATH = "$wt\src"
   # Set $env:BMW_AI_BRIDGE_CONFIG only when a specific config TOML is needed
   ```
2. Apply minimal, targeted fixes exclusively inside your owned files. Never weaken any safety invariant.
3. Run all verification gates for your zone (all must exit `0`):
   - **Python (`core-backend`, `ui-and-tests`)**:
     ```powershell
     python -m ruff check "$wt\src" "$wt\tests"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
     python -m mypy "$wt\src"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
     python -m pytest -q "$wt\tests\test_i18n.py" "$wt\tests\test_config_validation.py" "$wt\tests\test_platform_portability.py"
     ```
   - **Cockpit JS & Go E2E (`ui-and-tests`)**:
     ```powershell
     node --check "$wt\src\bmw_ai_bridge\ui_static\app.js"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
     node --check "$wt\src\bmw_ai_bridge\ui_static\boot-lang.js"; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
     Push-Location "$wt\tests\e2e"
     go vet ./...; if ($LASTEXITCODE -ne 0) { Pop-Location; exit $LASTEXITCODE }
     $env:GOOS = "linux"; $env:GOARCH = "amd64"; go vet ./...; $rc = $LASTEXITCODE
     Remove-Item Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
     Pop-Location; if ($rc -ne 0) { exit $rc }
     ```
   - **C# `.NET 4.8` x64 (`workers-native`)** — 0 warnings, 0 errors:
     ```powershell
     dotnet build "$wt\workers\ista-dotnet\BmwIstaBridge.csproj" -c Release -p:Platform=x64 -p:IstaBinDir="<ISTA_HOME>\TesterGUI\bin\Release"
     ```
   - **Java 11 PSdZ (`workers-native`)** — `--release 11 -proc:none`, classfile major `<= 55`:
     ```powershell
     $jars = (Get-ChildItem "<ESYS_HOME>\lib" -Recurse -File -Filter "*.jar" | ForEach-Object { $_.FullName }) -join ";"
     New-Item -ItemType Directory -Force -Path "$wt\workers\esys-java\build" | Out-Null
     javac --release 11 -proc:none -encoding UTF-8 -cp $jars -d "$wt\workers\esys-java\build" "$wt\workers\esys-java\EsysPsdzWorker.java"
     python -c "import pathlib, struct; majors = {p.name: struct.unpack('>H', p.read_bytes()[6:8])[0] for p in pathlib.Path(r'$wt\workers\esys-java\build').glob('*.class')}; assert majors and all(v <= 55 for v in majors.values()), majors; print('OK:', majors)"
     ```
   - **PowerShell 5.1 AST (`collab-setup`)** — 0 parse errors:
     ```powershell
     $tokens = $null; $errors = $null
     [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path "$wt\scripts\setup-worktrees.ps1").Path, [ref]$tokens, [ref]$errors) | Out-Null
     if ($errors.Count -ne 0) { $errors | ForEach-Object { Write-Error $_.ToString() }; exit 1 }
     ```
4. Inspect `git status` and `git diff --stat` inside `$wt`. Confirm:
   - Only owned files are modified/added.
   - Zero forbidden artifacts (`config/bridge.toml`, `data/`, `*.key`, `chybawazne.txt`, `bin/`, `obj/`, `build/`, `*.class`, `*.exe`).
5. Stage owned files **explicitly** and commit on `swarm/<zone>` (do **not** push):
   ```powershell
   git -C $wt -c safe.directory='*' add -- <owned-file-1> <owned-file-2>
   git -C $wt -c safe.directory='*' commit -m "fix(<zone>): <concise summary>"
   ```
6. Post handoff to `@verifier` (do **not** tag `@coordinator` unless blocked):
   - Start with `@verifier [ready]`, include worktree path, branch, commit hash (or `no-changes`), P0/P1/P2 summary, verification outputs, and any regression-test spec for `ui-and-tests`.

---

## Phase 3 — Independent Read-Only Verification (`@verifier`)

For every `[ready]` post received from an author:
1. Inspect the author's worktree read-only:
   ```powershell
   git -C $wt -c safe.directory='*' status --short
   git -C $wt -c safe.directory='*' log -n 3 --oneline
   git -C $wt -c safe.directory='*' diff --name-only <base-sha>..HEAD
   git -C $wt -c safe.directory='*' diff <base-sha>..HEAD
   ```
2. Verify **zero ownership violations** and **zero forbidden files** staged or committed.
3. Verify **zero file collisions** across the union of changed files from all active zones.
4. Independently review diffs against all Hard Project Invariants (40 MCP tools, `timeout_ms=3000`, SafetyGate/bus-latching/DME `0x12`/`0x13`, PL/EN i18n, PS 5.1 AST, C# 0 warnings/errors, Java major `<= 55`, Go `go vet` Windows+Linux) and re-run applicable static/test commands with `$env:PYTHONPATH = "$wt\src"`.
5. **Loop or route**:
   - If defects or boundary violations exist: tag **only** `@<author>` with exact `file:line` fixes needed.
   - If `core-backend` or `workers-native` requested a regression test: route the exact test spec to `@ui-and-tests`.
6. Once **all** active zones are verified clean with zero collisions, post **one** consolidated `@coordinator [done]` summary containing:
   - Per-zone status (`verified` / `no-changes`), worktree path, branch, commit hash, and exact changed files.
   - Explicit confirmation of zero cross-zone file collisions.
   - All verified findings grouped by P0 / P1 / P2.
   - Exact cherry-pick or merge commands for Phase 4.

---

## Phase 4 — Integration & Cleanup (Coordinator / Maintainer)

1. From the clean main repository checkout (`main`), integrate verified commits in deterministic order:
   ```powershell
   git -c safe.directory='*' status
   git -c safe.directory='*' cherry-pick <sha-collab-setup> <sha-workers-native> <sha-core-backend> <sha-ui-and-tests>
   ```
   *(Skip any zone that reported `no-changes`; alternatively use `git merge --no-ff swarm/<zone>`.)*
2. Run the **full** integrated verification suite on `main`:
   - `python -m ruff check src tests`
   - `python -m mypy src`
   - `node --check src/bmw_ai_bridge/ui_static/app.js` and `boot-lang.js`
   - PowerShell 5.1 AST check on `setup.ps1` and `scripts/setup-worktrees.ps1`
   - `python -m pytest -q` (full Windows suite)
   - Native C# `.NET 4.8` and Java 11 rebuilds (if `workers/` changed)
   - `go vet ./...` in `tests/e2e` (Windows + Linux)
3. Clean up temporary zone worktrees once integration is green:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-worktrees.ps1 -Action remove
   git -c safe.directory='*' worktree prune
   ```
4. **Stop before pushing, tagging, or releasing** — wait for explicit user approval before running `git push` or creating version tags.
