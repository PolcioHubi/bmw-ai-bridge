from __future__ import annotations

import functools
import sys
import xml.etree.ElementTree as ET
from typing import Any, Callable

from ..arbiter import BusConflictError, UnresolvedExecutionError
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


def _unresolved_latch_err_response(
    exc: Exception,
    unres_latch: dict[str, Any],
    *,
    timed_out: bool = False,
) -> str:
    """Single source of truth for ERR_EXECUTION_STATE_UNKNOWN MCP error envelopes in wrap_tool_errors."""
    if timed_out:
        msg = f"Live operation timed out after execution started ({exc}); execution state is UNKNOWN and vehicle bus is latched safely."
    else:
        detail = str(exc) if isinstance(exc, RuntimeError) else f"{type(exc).__name__}: {exc}"
        msg = f"Live operation failed after execution started ({detail}); execution state is UNKNOWN and vehicle bus is latched safely."
    return err_response(
        "ERR_EXECUTION_STATE_UNKNOWN",
        msg,
        remediation="Do NOT auto-retry. Verify ECU and fault state before clearing the unresolved bus latch via vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True).",
        extra={
            "execution_state": "UNKNOWN",
            "bus_latched_unresolved": bool(unres_latch.get("persisted", True)),
            "unresolved_operation": unres_latch,
        },
    )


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
        except UnresolvedExecutionError as e:
            out = err_response(
                "ERR_EXECUTION_STATE_UNKNOWN",
                str(e),
                remediation="Verify ECU and fault state before clearing the unresolved bus latch via vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True).",
                extra={
                    "execution_state": "UNKNOWN",
                    "bus_latched_unresolved": bool(e.latch.get("persisted", True)) if isinstance(e.latch, dict) else True,
                    "unresolved_operation": e.latch,
                    **({"failed_call": e.result} if e.result else {}),
                },
            )
        except BusConflictError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response(
                    "ERR_BUS_CONFLICT",
                    str(e),
                    remediation="Wait for the active bus operation to finish or close persistent E-Sys server connection via esys_ecu_advanced(batch_command='server_close').",
                )
        except TimeoutError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch, timed_out=True)
            else:
                out = err_response(
                    "ERR_WORKER_TIMEOUT",
                    str(e),
                    remediation="Verify vehicle ignition (KL15) and ENET/ICOM link; check worker status before retrying.",
                )
        except (FileNotFoundError, PermissionError, ET.ParseError, ValueError, OSError) as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            elif isinstance(e, FileNotFoundError):
                out = err_response("ERR_FILE_NOT_FOUND", str(e))
            elif isinstance(e, PermissionError):
                out = err_response("ERR_PERMISSION_DENIED", str(e))
            elif isinstance(e, ET.ParseError):
                out = err_response("ERR_INVALID_XML", f"XML parse error: {e}")
            elif isinstance(e, ValueError):
                out = err_response("ERR_INVALID_INPUT", str(e))
            else:
                out = err_response("ERR_OS_ERROR", str(e))
        except RuntimeError as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response("ERR_WORKER_CRASHED", str(e))
        except Exception as e:
            unres_latch = getattr(e, "_bmw_unresolved_latch", None)
            if isinstance(unres_latch, dict):
                out = _unresolved_latch_err_response(e, unres_latch)
            else:
                out = err_response("ERR_INTERNAL", f"{type(e).__name__}: {e}")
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
