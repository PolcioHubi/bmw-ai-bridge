# Architecture

This page shows contributors how BMW AI Bridge is put together and where to start.

[Back to the README](../README.md) | [Polski](pl/architecture.md)

## Overview

```mermaid
flowchart LR
    AI["AI client"] -->|"MCP over stdio"| SRV["MCP server (Python)"]
    WEB["Browser"] -->|"127.0.0.1:8765"| UI["Cockpit (Python, read-only)"]
    SRV --> KB["ISTA+ databases, OpenCAFDMap, cheat sheets"]
    UI --> KB
    SRV --> GUARD["Safety checks and bus lock"]
    UI -->|"live values"| GUARD
    GUARD --> JAVA["Java worker (PSdZ)"]
    GUARD --> BATCH["E-Sys batch"]
    GUARD --> NET["C# worker (EDIABAS, ISTA+)"]
    JAVA --> CAR["Car"]
    BATCH --> CAR
    NET --> CAR
```

## The parts

- The MCP server offers the tools, resources and prompts. The AI client starts it with `bmw-ai-bridge serve` and talks to it over standard input and output.
- The Java worker loads the PSdZ libraries of your E-Sys. It calculates, compares and patches coding data and talks to the car through PSdZ.
- E-Sys itself runs as a batch program for coding, flashing and some reads.
- The C# worker calls EDIABAS and the ISTA+ programs. It is built for 32 or 64 bits, to match the installed ISTA+.
- The Cockpit is a separate process, started with `bmw-ai-bridge ui`. It learns what the assistant does from files in `data/audit`. For live values it starts its own C# worker, uses the same bus lock and stops while the assistant is working. It has no function that writes to the car.
- Both workers are long-running processes. They receive one JSON message per line and answer the same way. The messages are defined in `contracts/worker/`.

## The path of a write

1. A tool in `tools/` describes the operation: target, files, kind of risk.
2. `orchestrator/` makes the preview and asks `safety/` whether the operation is allowed. If it is, the plan gets a one-time code.
3. On the real run `orchestrator/` takes the bus from `arbiter/`, copies the files, checks everything again and uses up the code.
4. The worker or E-Sys runs the operation. Each worker checks the request again and can refuse it.
5. `operation_outcome.py` decides what happened. If it cannot tell, `arbiter/` locks the bus.

Each safety rule has one owner in the code. The table "Who decides what" in [AGENTS.md](../AGENTS.md) lists them. Ask the owner instead of writing the rule a second time. The architecture tests look for copies.

[Safety](safety.md) describes the same rules for users.

## Folders

```text
src/bmw_ai_bridge/
  server.py, cli.py, doctor.py   entry points, environment check
  tools/                         the MCP tools, one module per topic
  mcp_resources_prompts.py       resources and prompts
  server_helpers/                helpers for the tools: transport, backups, coding, TAL
  orchestrator/                  preview, confirmation, execution
  safety/                        checks, backups, plans, standstill
  arbiter/                       bus lock shared by all processes
  diagnostics/                   fault scan and verdicts
  clients/                       E-Sys, Java worker, C# worker, ISTA+ databases
  opencafdmap/, cheatsheets/     readers for the community data
  mcp_helpers/                   tool answers, classification of jobs
  ui/, ui_static/                Cockpit: server and web page
  ui_server.py, ui_events.py     thin entry modules for the Cockpit
  config.py                      settings and limits
  *_policy.py, operation_outcome.py, worker_contract.py   one owner per rule
workers/
  esys-java/                     Java worker
  ista-dotnet/                   C# worker
contracts/worker/                messages between the server and the workers
config/                          bridge.example.toml, your bridge.toml
data/                            community data, and your backups, logs and exports
tests/                           pytest, e2e/ with browser tests in Go
scripts/                         helper for git worktrees
```

Imports go in one direction, from the entry points down to `config.py` and the other base modules. `ui/` must not import the tools, the orchestrator or `server_helpers/`. The layers are listed in [srp-architecture.md](../.agents/rules/srp-architecture.md).

BMW files, your `config/bridge.toml`, backups and logs are never committed.

## Set up and test

Run `setup.ps1` as described in the README, then add the development packages:

```powershell
.\.venv\Scripts\pip.exe install -e ".[dev]"
```

Checks to run before a commit:

```powershell
.\.venv\Scripts\python.exe -m ruff check src tests
.\.venv\Scripts\python.exe -m mypy src
.\.venv\Scripts\python.exe -m pytest -q
```

The full test suite needs Windows. This part also runs on Linux and macOS:

```sh
python3 -m pytest -q tests/test_i18n.py tests/test_config_validation.py tests/test_platform_portability.py
```

The tests do not need a car and must never connect to one. After changing a safety rule, run `python tests/mutation_check.py` as well. It breaks the rules one at a time in a copy and checks that the tests notice.

`setup.ps1` also rebuilds the workers. The single build commands, the browser tests and all project rules are in [AGENTS.md](../AGENTS.md). It is written for AI agents, but it applies to every contributor.
