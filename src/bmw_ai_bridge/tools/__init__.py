"""Domain-grouped MCP tool registration modules."""

from __future__ import annotations

from typing import Any

from .backup_safety_tools import register_backup_safety_tools
from .context import ServerContext, _UnresolvedExecutionAbort
from .ediabas_tools import register_ediabas_tools
from .esys_cafd_tools import register_esys_cafd_tools
from .esys_coding_flash_tools import register_esys_coding_flash_tools
from .esys_fa_svt_tools import register_esys_fa_svt_tools
from .esys_security_tools import register_esys_security_tools
from .esys_vcm_tal_tools import register_esys_vcm_tal_tools
from .health_audit_tools import register_health_audit_tools
from .ista_kb_tools import register_ista_kb_tools
from .ista_live_tools import register_ista_live_tools
from .setup_tools import register_setup_tools


def register_all_tools(mcp: Any, ctx: ServerContext) -> None:
    """Registers all 40 MCP tools in canonical domain order."""
    register_setup_tools(mcp, ctx)
    register_backup_safety_tools(mcp, ctx)
    register_health_audit_tools(mcp, ctx)
    register_esys_vcm_tal_tools(mcp, ctx)
    register_esys_coding_flash_tools(mcp, ctx)
    register_esys_security_tools(mcp, ctx)
    register_esys_fa_svt_tools(mcp, ctx)
    register_esys_cafd_tools(mcp, ctx)
    register_ista_kb_tools(mcp, ctx)
    register_ista_live_tools(mcp, ctx)
    register_ediabas_tools(mcp, ctx)


__all__ = [
    "ServerContext",
    "_UnresolvedExecutionAbort",
    "register_all_tools",
    "register_setup_tools",
    "register_backup_safety_tools",
    "register_health_audit_tools",
    "register_esys_vcm_tal_tools",
    "register_esys_coding_flash_tools",
    "register_esys_security_tools",
    "register_esys_fa_svt_tools",
    "register_esys_cafd_tools",
    "register_ista_kb_tools",
    "register_ista_live_tools",
    "register_ediabas_tools",
]
