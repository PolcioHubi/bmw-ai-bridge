from __future__ import annotations

import functools
import sys
import xml.etree.ElementTree as ET
from typing import Any, Callable

from ..arbiter import BusConflictError, UnresolvedExecutionError
from ..enet_link import VehicleUnreachableError
from .responses import err_response

_ACTIVE_TOOL_OBSERVER: Any = None
_LAST_SYNCED_OBSERVER: Any = None


def set_tool_observer(observer: Any) -> None:
    """Registers an optional fail-silent observer (`on_tool_start` / `on_tool_end`) for live UI cockpit telemetry."""
    global _ACTIVE_TOOL_OBSERVER, _LAST_SYNCED_OBSERVER
    _ACTIVE_TOOL_OBSERVER = observer
    _LAST_SYNCED_OBSERVER = observer
    pkg = sys.modules.get(__package__ or "")
    if pkg is not None:
        setattr(pkg, "_ACTIVE_TOOL_OBSERVER", observer)


def _resolve_active_tool_observer() -> Any:
    """Resolves the active observer dynamically, honoring monkeypatches on either `mcp_helpers` or `mcp_helpers.observer`."""
    pkg = sys.modules.get(__package__ or "")
    pkg_obs = getattr(pkg, "_ACTIVE_TOOL_OBSERVER", _ACTIVE_TOOL_OBSERVER) if pkg is not None else _ACTIVE_TOOL_OBSERVER
    if _ACTIVE_TOOL_OBSERVER is not _LAST_SYNCED_OBSERVER:
        return _ACTIVE_TOOL_OBSERVER
    if pkg_obs is not _LAST_SYNCED_OBSERVER:
        return pkg_obs
    return _ACTIVE_TOOL_OBSERVER


_CLEAR_LATCH_HINT = (
    "Verify ECU and fault state before clearing the unresolved bus latch via "
    "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
)


def _exception_response(exc: Exception) -> str:
    """Single source of truth for the MCP error envelope of an exception, including UNKNOWN live outcomes and lost audit records."""
    extra: dict[str, Any] = {}
    audit_error = getattr(exc, "_bmw_audit_write_error", None)
    if audit_error:
        extra.update({"audit_write_ok": False, "audit_write_error": str(audit_error), "do_not_retry_vehicle_operation": True})

    if isinstance(exc, UnresolvedExecutionError):
        extra.update(
            {
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": bool(exc.latch.get("persisted", True)) if isinstance(exc.latch, dict) else True,
                "unresolved_operation": exc.latch,
                **({"failed_call": exc.result} if exc.result else {}),
            }
        )
        return err_response("ERR_EXECUTION_STATE_UNKNOWN", str(exc), remediation=_CLEAR_LATCH_HINT, extra=extra)

    latch = getattr(exc, "_bmw_unresolved_latch", None)
    if isinstance(latch, dict):
        if isinstance(exc, TimeoutError):
            what = f"timed out after execution started ({exc})"
        else:
            what = f"failed after execution started ({exc if isinstance(exc, RuntimeError) else f'{type(exc).__name__}: {exc}'})"
        extra.update(
            {
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": bool(latch.get("persisted", True)),
                "unresolved_operation": latch,
            }
        )
        return err_response(
            "ERR_EXECUTION_STATE_UNKNOWN",
            f"Live operation {what}; execution state is UNKNOWN and vehicle bus is latched safely.",
            remediation=f"Do NOT auto-retry. {_CLEAR_LATCH_HINT}",
            extra=extra,
        )

    remediation = ""
    if isinstance(exc, BusConflictError):
        code, text = "ERR_BUS_CONFLICT", str(exc)
        remediation = "Wait for the active bus operation to finish or close persistent E-Sys server connection via esys_ecu_advanced(batch_command='server_close')."
    elif isinstance(exc, VehicleUnreachableError):
        code, text = "ERR_VEHICLE_UNREACHABLE", str(exc)
        remediation = "Switch the ignition on, check the ENET cable and the address (vehicle_discover_enet), then retry."
    elif isinstance(exc, TimeoutError):
        code, text = "ERR_WORKER_TIMEOUT", str(exc)
        remediation = "Verify vehicle ignition (KL15) and ENET/ICOM link; check worker status before retrying."
    elif isinstance(exc, FileNotFoundError):
        code, text = "ERR_FILE_NOT_FOUND", str(exc)
    elif isinstance(exc, PermissionError):
        code, text = "ERR_PERMISSION_DENIED", str(exc)
    elif isinstance(exc, ET.ParseError):
        code, text = "ERR_INVALID_XML", f"XML parse error: {exc}"
    elif isinstance(exc, ValueError):
        code, text = "ERR_INVALID_INPUT", str(exc)
    elif isinstance(exc, OSError):
        code, text = "ERR_OS_ERROR", str(exc)
    elif isinstance(exc, RuntimeError):
        code, text = "ERR_WORKER_CRASHED", str(exc)
    else:
        code, text = "ERR_INTERNAL", f"{type(exc).__name__}: {exc}"
    return err_response(code, text, remediation=remediation, extra=extra)


def wrap_tool_errors(fn: Callable[..., str] | None = None, *, observer: Any = None) -> Any:
    """Converts unhandled runtime/bus/worker/OS/XML exceptions into clean structured MCP error JSON."""
    if fn is None:
        return lambda f: wrap_tool_errors(f, observer=observer)

    tool_name = getattr(fn, "__name__", "mcp_tool")

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> str:
        obs = observer if observer is not None else _resolve_active_tool_observer()
        call_id = ""
        if obs is not None:
            try:
                call_id = obs.on_tool_start(tool_name, kwargs)
            except Exception:
                call_id = ""
        try:
            out = fn(*args, **kwargs)
        except Exception as e:
            out = _exception_response(e)
        except BaseException as be:
            # Ensure CancelledError / KeyboardInterrupt also clears inflight observer state (#333)
            if obs is not None:
                try:
                    obs.on_tool_end(call_id, tool_name, kwargs, {"ok": False, "error_code": "ERR_CANCELLED", "error": f"{type(be).__name__}: {be}"})
                except Exception:
                    pass
            raise
        if obs is not None:
            try:
                obs.on_tool_end(call_id, tool_name, kwargs, out)
            except Exception:
                pass
        return out
    return wrapper
