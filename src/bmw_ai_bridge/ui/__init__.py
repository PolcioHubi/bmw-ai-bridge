"""Modular Zero-Write Cockpit Web UI backend package."""

from __future__ import annotations

from .events import McpUiEventBus, _safe_int, _sanitize_json_strict, _strict_finite_float
from .helpers import STATIC_DIR, UI_GAUGE_PRESETS
from .narrator import HIGH_RISK_MUTATING_TOOLS, LIVE_BUS_TOOLS, narrate_mcp_event
from .server import create_ui_app, run_ui_server
from .shield import check_ai_priority_shield

__all__ = [
    "HIGH_RISK_MUTATING_TOOLS",
    "LIVE_BUS_TOOLS",
    "McpUiEventBus",
    "STATIC_DIR",
    "UI_GAUGE_PRESETS",
    "_safe_int",
    "_sanitize_json_strict",
    "_strict_finite_float",
    "check_ai_priority_shield",
    "create_ui_app",
    "narrate_mcp_event",
    "run_ui_server",
]
