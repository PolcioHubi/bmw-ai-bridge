#!/usr/bin/env python3
"""Boots the real Zero-Write Cockpit UI server against a throwaway data directory.

Used by the playwright-go localization suite (tests/e2e/localization_test.go). This deliberately
starts the *production* `create_ui_app` / `run_ui_server` code path rather than a stub, so the
assertions in the Go suite cover the shipped `/api/state`, `/api/telemetry/presets` and static-asset
handlers and the shipped `index.html` / `ui_static/js/*.js`.

Usage:
    python3 serve_test_ui.py --port 8799 [--data-dir DIR] [--ui-language pl|en] [--seed-events]

Writes the line `BMW_UI_READY <url>` to stdout once the port accepts connections, then serves until
SIGTERM. The UI server refuses to bind anything but loopback, which is what we want for a test.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

REPO_SRC = Path(__file__).resolve().parents[2] / "src"
if str(REPO_SRC) not in sys.path:
    sys.path.insert(0, str(REPO_SRC))

from bmw_ai_bridge.config import (  # noqa: E402
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    UiConfig,
    WorkersConfig,
)
from bmw_ai_bridge.ui_events import McpUiEventBus, narrate_mcp_event  # noqa: E402

# Fail loudly if `bmw_ai_bridge` resolved to anything other than the working tree. A stray copy of the
# package anywhere on sys.path makes the browser suite assert against stale assets, which looks
# exactly like a product bug and wastes a debugging cycle.
_resolved = Path(McpUiEventBus.__module__ and sys.modules["bmw_ai_bridge"].__file__ or "").resolve().parent
if _resolved != (REPO_SRC / "bmw_ai_bridge").resolve():
    raise SystemExit(
        f"harness: bmw_ai_bridge resolved to {_resolved}, expected {(REPO_SRC / 'bmw_ai_bridge').resolve()}. "
        "A shadowing copy of the package is on sys.path; the suite would test stale assets."
    )


def build_config(data_dir: Path, ui_language: str) -> BridgeConfig:
    """A config whose paths all exist but point at empty throwaway trees.

    The cockpit degrades to its empty states when the ISTA+/E-Sys trees are absent, which is exactly
    the surface this suite needs to assert on: empty-state copy was the single largest block of
    permanently-Polish text (see issue #4).
    """
    stub = data_dir / "stub"
    for sub in ("esys", "psdz", "ista", "ediabas_bin", "ediabas_ecu", "sqlitedbs", "testmodules", "java"):
        (stub / sub).mkdir(parents=True, exist_ok=True)
    (stub / "BmwIstaBridge.exe").touch()
    (stub / "classes").mkdir(parents=True, exist_ok=True)

    return BridgeConfig(
        paths=PathsConfig(
            esys_home=stub / "esys",
            psdz_home=stub / "psdz",
            ista_home=stub / "ista",
            ediabas_bin=stub / "ediabas_bin",
            ediabas_ecu=stub / "ediabas_ecu",
            ista_sqlitedbs=stub / "sqlitedbs",
            ista_testmodules=stub / "testmodules",
            java_home=stub / "java",
            data_dir=data_dir / "data",
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=stub / "BmwIstaBridge.exe",
            esys_java_classes=stub / "classes",
        ),
        safety=SafetyConfig(bus_state_file=str(data_dir / "bus_state.json")),
        ui=UiConfig(language=ui_language),
    )


def seed_mcp_events(cfg: BridgeConfig) -> None:
    """Drives real MCP tool calls through the event bus so the stream and narration strip are populated.

    Covers one read tool, one safety-blocked outcome and one live-flash narration, i.e. the three
    narration shapes that issue #3 showed were untranslatable (plain, error-override, danger).
    """
    bus = McpUiEventBus(cfg.paths.audit_dir)
    scripted = [
        ("ista_fault_lookup", {"fault_code": "8041B6"}, {"ok": True, "fault_hex": "8041B6"}),
        (
            "vehicle_safety_preflight",
            {"vin": "WBXHT3C30G5E48324"},
            {"ok": False, "blocked_by_safety": True, "error": "KL30 below threshold"},
        ),
        ("esys_tal_execute", {"dry_run": False}, {"ok": True}),
    ]
    for tool, kwargs, result in scripted:
        call_id = bus.on_tool_start(tool, kwargs)
        bus.on_tool_end(call_id, tool, kwargs, result)

    # Assert the seed itself is bilingual, so a harness bug cannot masquerade as a UI pass.
    for tool, kwargs, result in scripted:
        narr = narrate_mcp_event(tool, kwargs, stage="end", result=result, duration_ms=5.0)
        for field in ("title_en", "detail_en"):
            if field not in narr:
                raise SystemExit(f"harness: narrate_mcp_event({tool!r}) is missing {field}")


def seed_ai_active(cfg: BridgeConfig) -> None:
    """Leaves a real MCP call open so check_ai_priority_shield() reports AI_ACTIVE.

    This is how a test gets a *genuine* 409 ERR_AI_PRIORITY_YIELD out of /api/live/sample. Faking the
    409 with request interception pins only the client's handling of it -- the pre-fix client already
    rendered an `error_en` correctly when one was present, so an intercepted response passes against
    the very bug it is meant to catch (#9). Only the real server exercises whether `error_en` is
    actually emitted.
    """
    bus = McpUiEventBus(cfg.paths.audit_dir)
    # Deliberately no matching on_tool_end: the shield keys off an in-flight call.
    bus.on_tool_start("esys_coding_write", {"ecu": "FEM_BODY", "dry_run": False})
    state = bus.read_live_state()
    if not (state.get("ai_active") or state.get("ai_live_bus_active")):
        raise SystemExit(
            "harness: --seed-ai-active did not put the bus in an AI-active state; "
            f"read_live_state() gave keys {sorted(state)!r}"
        )


def wait_for_port(host: str, port: int, timeout: float = 25.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            if sock.connect_ex((host, port)) == 0:
                return
        time.sleep(0.15)
    raise SystemExit(f"harness: UI server did not accept connections on {host}:{port} within {timeout}s")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--data-dir", default="")
    ap.add_argument("--ui-language", default="pl", choices=["pl", "en"])
    ap.add_argument("--seed-events", action="store_true")
    ap.add_argument("--seed-ai-active", action="store_true")
    args = ap.parse_args()

    tmp_holder = None
    if args.data_dir:
        data_dir = Path(args.data_dir).resolve()
        data_dir.mkdir(parents=True, exist_ok=True)
    else:
        tmp_holder = tempfile.TemporaryDirectory(prefix="bmw-ui-e2e-")
        data_dir = Path(tmp_holder.name)

    cfg = build_config(data_dir, args.ui_language)
    cfg.ensure_data_dirs()
    if args.seed_events:
        seed_mcp_events(cfg)
    if args.seed_ai_active:
        seed_ai_active(cfg)

    # Record the resolved config so a failing test can be reproduced by hand.
    (data_dir / "harness.json").write_text(
        json.dumps({"port": args.port, "ui_language": args.ui_language, "data_dir": str(data_dir)}, indent=2),
        encoding="utf-8",
    )

    from bmw_ai_bridge.ui_server import STATIC_DIR, run_ui_server

    print(f"BMW_UI_ASSETS {STATIC_DIR}", flush=True)

    def _serve() -> None:
        try:
            run_ui_server(cfg, host=args.host, port=args.port, open_browser=False)
        except SystemExit:
            pass

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_event.set()

    import signal
    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    wait_for_port(args.host, args.port)
    print(f"BMW_UI_READY http://{args.host}:{args.port}/", flush=True)

    try:
        while thread.is_alive() and not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        if tmp_holder is not None and os.environ.get("BMW_UI_E2E_KEEP_DATA") != "1":
            tmp_holder.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
