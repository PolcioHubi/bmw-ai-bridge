"""Backward-compatible facade for the Zero-Write Cockpit Web UI server."""

from __future__ import annotations

from .clients.ista_client import IstaDotNetClient, normalize_com_port
from .clients.ista_kb import IstaKnowledgeBase
from .ui.events import McpUiEventBus
from .ui.helpers import (
    _ALLOWED_LOOPBACK_HOSTS,
    _ALLOWED_MEDIA_EXTS,
    _ALLOWED_STATIC_FILES,
    _ALLOWED_UI_INTERFACES,
    _SERIAL_UI_INTERFACES,
    STATIC_DIR,
    UI_GAUGE_PRESETS,
    _extract_scalar_reading,
    _is_loopback_host_header,
    _is_same_loopback_origin,
    _parse_host_header,
    _parse_int_qp,
    _parse_scalar_float,
    _read_audit_tail,
    _rel_media_url,
    _safe_path_mtime,
    _safe_resolve_under,
    _sanitize_json_strict,
    _scan_backups,
    _scan_exports,
    _ui_iface_family,
    _validate_ui_enet_target,
)
from .ui.server import _SecurityHeadersMiddleware, create_ui_app, run_ui_server
from .ui.shield import check_ai_priority_shield

__all__ = [
    "IstaDotNetClient",
    "IstaKnowledgeBase",
    "McpUiEventBus",
    "STATIC_DIR",
    "UI_GAUGE_PRESETS",
    "_ALLOWED_LOOPBACK_HOSTS",
    "_ALLOWED_MEDIA_EXTS",
    "_ALLOWED_STATIC_FILES",
    "_ALLOWED_UI_INTERFACES",
    "_SERIAL_UI_INTERFACES",
    "_SecurityHeadersMiddleware",
    "_extract_scalar_reading",
    "_is_loopback_host_header",
    "_is_same_loopback_origin",
    "_parse_host_header",
    "_parse_int_qp",
    "_parse_scalar_float",
    "_read_audit_tail",
    "_rel_media_url",
    "_safe_path_mtime",
    "_safe_resolve_under",
    "_sanitize_json_strict",
    "_scan_backups",
    "_scan_exports",
    "_ui_iface_family",
    "_validate_ui_enet_target",
    "check_ai_priority_shield",
    "create_ui_app",
    "normalize_com_port",
    "run_ui_server",
]
