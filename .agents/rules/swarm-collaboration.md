---
trigger: always_on
description: Enforces disjoint zone ownership, git worktree isolation, read-only verifier separation, PowerShell 5.1 syntax, SRP compliance, and mandatory verification gates for multi-agent work on bmw-ai-bridge.
---

# Swarm Collaboration & Zone Isolation Rules (`bmw-ai-bridge`)

Follow these rules whenever multiple agents or contributors operate on `bmw-ai-bridge` (see `AGENTS.md` and `.agents/rules/srp-architecture.md` for full details):

## 1. Strict Zone Boundaries
- Edit **only** files inside your assigned write zone. Never modify another zone's files or coordinator-owned root files (`pyproject.toml`, `setup.ps1`, `README*.md`, `config/`, `data/`):
  - `collab-setup`: `AGENTS.md`, `.agents/rules/srp-architecture.md`, `.agents/rules/swarm-collaboration.md`, `.agents/skills/multi-agent-audit/SKILL.md`, `scripts/setup-worktrees.ps1`
  - `workers-native`: `workers/ista-dotnet/**/*.cs` (`Program.cs`, `Safety/`, `Ediabas/`, `Ista/`, `Db/`), `workers/ista-dotnet/BmwIstaBridge.csproj`, `workers/ista-dotnet/App.config`, `workers/esys-java/*.java` (`EsysPsdzWorker.java`, `Psdz*.java`)
  - `core-backend`: `src/bmw_ai_bridge/*.py` (excluding `ui_server.py`, `ui_events.py`), `src/bmw_ai_bridge/{arbiter,cheatsheets,clients,diagnostics,mcp_helpers,opencafdmap,orchestrator,safety,server_helpers,tools}/**/*.py`
  - `ui-and-tests`: `src/bmw_ai_bridge/ui_server.py`, `src/bmw_ai_bridge/ui_events.py`, `src/bmw_ai_bridge/ui/**/*.py`, `src/bmw_ai_bridge/ui_static/**`, `tests/**`
- Never allow two authors to edit the same file concurrently.
- For cross-zone regression tests (e.g., a `core-backend` or `workers-native` fix needing a test in `tests/`), post the exact test spec in your `[ready]` message to `@verifier` for routing to `@ui-and-tests`.

## 2. Git Worktree & Branch Isolation
- Work **exclusively** inside your assigned git worktree (e.g., `..\worktrees\<zone>`) on your isolated branch (`swarm/<zone>` or `fix/<zone>-<topic>`). Never modify the main checkout or any other worktree.
- Before running `python`, `pytest`, or `mypy` inside a worktree, set `$env:PYTHONPATH = "<worktree>\src"` so Python imports your worktree's `src/` rather than the main repo's editable `.venv` install. Set `$env:BMW_AI_BRIDGE_CONFIG` explicitly if a specific TOML config is required.
- Stage files explicitly by path (`git add <owned-files>`). Never run blind `git add -A` or `git add .`.
- Never commit `config/bridge.toml`, `data/` runtime files, `*.key`, `chybawazne.txt`, or compiled binaries (`workers/ista-dotnet/bin`, `workers/ista-dotnet/obj`, `workers/esys-java/build`, `*.class`, `*.exe`).
- Never `git push`, create tags, or publish releases without explicit user approval.

## 3. Read-Only Verifier Separation
- The `verifier` role is **strictly read-only**: it never writes or edits repository files.
- Authors never self-approve integration. Every author submits commits to `@verifier` (`[ready]`), `@verifier` checks diff scope, SRP rules, invariants, and verification gates, and routes defects back to the owning `@<author>`.

## 4. Windows PowerShell 5.1 Syntax
- All shell commands and scripts must be valid **Windows PowerShell 5.1**:
  - Never use `&&` or `||`; chain with `;` and check `$LASTEXITCODE` or `$?`.
  - Pass `-c safe.directory='*'` to `git` if git reports dubious ownership in worktrees.
  - Validate every modified `.ps1` file with `[System.Management.Automation.Language.Parser]::ParseFile(...)` (0 parse errors).

## 5. Mandatory Verification Gates Before Handoff & Merge
Preserve all hard invariants and SRP standards (`.agents/rules/srp-architecture.md`) and confirm 0 errors on every gate applicable to your zone before posting `[ready]` or merging:
- **SRP Architecture**: No new or expanded production file > 1,800 lines (warn > 1,200); max 1–2 nesting levels; acyclic layer imports; thin monkeypatch-safe facades; Zero-Write `ui/` never imports `server.py`, `tools/`, `server_helpers/`, or `orchestrator/`; structural splits separated from behavior changes.
- **Safety & Surface**: Exact 40 MCP tools across `server.py` + `tools/*_tools.py` (`tests/test_invariants_contracts.py`); `"timeout_ms": 3000` in `src/bmw_ai_bridge/ui/routes_live.py`; Zero-Write Cockpit UI; `safety/`, `arbiter/` unresolved-bus latching, DME `0x12`/`0x13` lock, C# `Safety/WorkerSafetyGuard.cs`, and Java 11 `PsdzSecurityService` VIN/XXE/RT-3 signing never weakened.
- **Python**: `python -m ruff check src tests` = 0; `python -m mypy src` = 0; Python 3.11 syntax compatibility; `pytest` passing (full suite on Windows; `test_i18n.py`, `test_config_validation.py`, `test_platform_portability.py` cross-platform).
- **UI & E2E**: `node --check` = 0 across `ui_static/app.js`, `ui_static/boot-lang.js`, and every `ui_static/js/*.js`; CSP `default-src 'self'` (no inline `<script>`); bilingual PL/EN `tests/test_i18n.py` passing; `go vet ./...` in `tests/e2e` passing for both Windows and Linux (`GOOS=linux GOARCH=amd64`).
- **Native Workers**: C# `.NET 4.8` x64 `dotnet build` = 0 warnings, 0 errors; Java `javac --release 11 -proc:none -encoding UTF-8` across all `workers/esys-java/*.java` with every classfile major version `<= 55`.
- **PowerShell**: 0 AST errors on all `.ps1` files.

## 6. Board Handoff Discipline
- Use peer-to-peer handoffs: `@author` -> `@verifier` (`[ready]`), `@verifier` -> `@author` (fixes) or `@ui-and-tests` (regression test specs).
- Reference prior board posts by `#seq` instead of pasting long logs/diffs.
- Tag `@coordinator` **only** for the final consolidated `@verifier` `[done]` report or genuine blockers.
