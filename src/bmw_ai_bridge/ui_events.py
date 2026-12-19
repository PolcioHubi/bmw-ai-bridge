"""Backward-compatible facade for the Zero-Write Cockpit event bus, narrator, and AI priority shield."""

from __future__ import annotations

from .ui.events import (
    _KEEP_TAIL_LINES,
    _MAX_LOG_BYTES,
    McpUiEventBus,
    _safe_int,
    _sanitize_json_strict,
    _strict_finite_float,
)
from .ui.narrator import (
    HIGH_RISK_MUTATING_TOOLS,
    LIVE_BUS_TOOLS,
    _extract_snapshot_dtcs,
    _sanitize_kwargs_preview,
    _short_val,
    narrate_mcp_event,
)
from .ui.shield import check_ai_priority_shield

__all__ = [
    "HIGH_RISK_MUTATING_TOOLS",
    "LIVE_BUS_TOOLS",
    "McpUiEventBus",
    "_KEEP_TAIL_LINES",
    "_MAX_LOG_BYTES",
    "_extract_snapshot_dtcs",
    "_safe_int",
    "_sanitize_json_strict",
    "_sanitize_kwargs_preview",
    "_short_val",
    "_strict_finite_float",
    "check_ai_priority_shield",
    "narrate_mcp_event",
]
