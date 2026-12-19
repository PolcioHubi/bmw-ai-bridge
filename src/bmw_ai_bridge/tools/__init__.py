"""Domain-grouped MCP tool registration modules."""

from __future__ import annotations

from typing import Any

from .context import ServerContext, _UnresolvedExecutionAbort
from .ediabas_tools import register_ediabas_tools
from .esys_live_tools import register_esys_live_tools
from .esys_offline_tools import register_esys_offline_tools
from .ista_kb_tools import register_ista_kb_tools
from .ista_live_tools import register_ista_live_tools
from .setup_health import register_setup_health_tools


def register_all_tools(mcp: Any, ctx: ServerContext) -> None:
    """Registers all 40 MCP tools in canonical domain order."""
    register_setup_health_tools(mcp, ctx)
    register_esys_live_tools(mcp, ctx)
    register_esys_offline_tools(mcp, ctx)
    register_ista_kb_tools(mcp, ctx)
    register_ista_live_tools(mcp, ctx)
    register_ediabas_tools(mcp, ctx)


__all__ = [
    "ServerContext",
    "_UnresolvedExecutionAbort",
    "register_all_tools",
    "register_setup_health_tools",
    "register_esys_live_tools",
    "register_esys_offline_tools",
    "register_ista_kb_tools",
    "register_ista_live_tools",
    "register_ediabas_tools",
]
