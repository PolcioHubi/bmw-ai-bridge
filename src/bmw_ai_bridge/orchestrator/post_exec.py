"""Post-execution helpers for ExecutionOrchestrator: session close, unresolved latches, worker detach, and audit."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from ..arbiter import BusOwner, UnresolvedExecutionError, VehicleBusArbiter
from ..clients._worker_ipc import WorkerNotStartedError, requests_sent_count
from ..safety import SafetyGate
from .models import (
    GuardedPlanSpec,
    ResolvedExecutionContext,
    _detect_unresolved_execution,
    _is_serial_interface,
    _valid_pid,
)

_PRE_SEND_READ_KEYS = frozenset({
    "preflight",
    "abl_inspection",
    "previous_unresolved_operation",
    "before",
    "before_is",
    "after",
    "after_is",
})
_POST_SEND_LOSS_TOKENS = frozenset({
    "PARTIAL_READ_LOSS",
    "MISSING_JOB_STATUS",
    "ERR_PARTIAL_READ_LOSS",
    "ERR_MISSING_JOB_STATUS",
    "RESULT_SETS_READ_FAILED",
})
# JOB_STATUS texts that do not prove the ECU refused a write: the reply was missing, still pending or malformed, or the
# ECU failed while already writing. Keep identical to AmbiguousMutatingJobStatusTokens in WorkerSafetyGuard.cs.
_AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS = (
    "NO_RESPONSE", "RESPONSE_PENDING", "INCORRECT_LEN", "INCORRECT_RESPONSE_ID",
    "RESPONSE_NOT_", "ERROR_ECU_RESPONSE_", "PROGRAMMING_FAILURE", "ERROR_VERIFY",
)
_EDIABAS_PRE_SEND_ERROR_CODES = frozenset({92, 95, 110})
_EDIABAS_PRE_SEND_TEXT_MARKERS = (
    "SYS-0002",
    "SYS-0005",
    "OBJECT FILE NOT FOUND",
    "SGBD FILE NOT FOUND",
)


def _is_undocumented_post_dispatch_ediabas_error(obj: dict[str, Any]) -> bool:
    """True when a mutating EDIABAS result failed after dispatch without documented ECU JOB_STATUS or NOT_SENT (#01)."""
    if obj.get("ok") is not False or obj.get("blocked_by_safety") is True:
        return False
    # TestAutomation payloads are classified by _is_unconfirmed_post_launch_ta_result, not EDIABAS JOB_STATUS (#27).
    if (
        "ta_process_launched" in obj
        or "parsed_results" in obj
        or "correlated_report_files" in obj
        or "log_scan_status" in obj
    ):
        return False
    eo = str(obj.get("execution_outcome") or "").strip().upper()
    if eo == "NOT_SENT":
        return False
    if obj.get("job_sent") is False or obj.get("pre_send") is True:
        return False
    js = str(obj.get("job_status") or "").strip()
    js_list = obj.get("job_statuses")
    has_js_list = isinstance(js_list, list) and any(
        str(x or "").strip() and str(x or "").strip().upper() not in _POST_SEND_LOSS_TOKENS for x in js_list
    )
    has_documented_js = bool(js and js.upper() not in _POST_SEND_LOSS_TOKENS) or has_js_list
    if has_documented_js:
        return False
    raw_ec = obj.get("error_code")
    err_txt = f"{obj.get('error_text') or ''} {obj.get('error') or ''}".upper()
    is_prebus_sgbd_missing = (
        obj.get("job_sent") is not True
        and (
            (isinstance(raw_ec, int) and not isinstance(raw_ec, bool) and raw_ec in _EDIABAS_PRE_SEND_ERROR_CODES)
            or any(m in err_txt for m in _EDIABAS_PRE_SEND_TEXT_MARKERS)
        )
    )
    if is_prebus_sgbd_missing:
        return False
    if (
        obj.get("ediabas_error_code") is not None
        or obj.get("api_ok") is False
        or obj.get("job_sent") is True
        or eo == "CONFIRMED_REJECTED"
        or (isinstance(raw_ec, int) and not isinstance(raw_ec, bool))
    ):
        return True
    if ("sgbd" in obj and "job" in obj) and (
        not isinstance(raw_ec, str)
        or not raw_ec.strip().upper().startswith("ERR_")
        or any(tok in err_txt for tok in ("IFH-", "API-", "NET-", "BIP-"))
    ):
        return True
    return False


def _is_ambiguous_mutating_job_status(obj: dict[str, Any]) -> bool:
    """True when a sent write job ended with a JOB_STATUS that leaves open whether the ECU carried it out."""
    if obj.get("ok") is True or "job" not in obj or str(obj.get("execution_outcome") or "").strip().upper() == "NOT_SENT":
        return False
    from ..mcp_helpers.ediabas_classifier import is_ediabas_job_mutating

    if not is_ediabas_job_mutating(str(obj.get("job") or "")):
        return False
    listed = obj.get("job_statuses")
    statuses = [str(s or "").strip().upper() for s in (obj.get("job_status"), *(listed if isinstance(listed, list) else []))]
    # An OKAY next to an error means part of the job was carried out, so it is no clean rejection either. EdiabasBridge.Jobs.cs
    # applies the same rule.
    if "OKAY" in statuses and any(s and s != "OKAY" for s in statuses):
        return True
    return any(tok in s for s in statuses for tok in _AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS)


def _is_unconfirmed_post_launch_ta_result(obj: dict[str, Any]) -> bool:
    """True when a mutating TestAutomation run launched a process and finished without confirmed outcome (#27)."""
    if obj.get("ok") is not False or obj.get("blocked_by_safety") is True:
        return False
    eo = str(obj.get("execution_outcome") or "").strip().upper()
    if eo in ("NOT_SENT", "CONFIRMED_REJECTED", "CONFIRMED_OK"):
        return False
    if obj.get("ta_process_launched") is False:
        return False
    launched = obj.get("ta_process_launched") is True or (
        "exit_code" in obj
        and ("log_scan_status" in obj or "parsed_results" in obj or "result_dir" in obj)
    )
    if not launched:
        return False
    ec = str(obj.get("error_code") or "").strip().upper()
    return (
        obj.get("execution_confirmed") is False
        or str(obj.get("log_scan_status") or "").strip().lower() == "incomplete"
        or obj.get("pre_snapshot_complete") is False
        or obj.get("post_snapshot_complete") is False
        or ec in ("ERR_STALE_OR_MISSING_TA_REPORT", "ERR_TA_SNAPSHOT_INCOMPLETE", "ERR_EXECUTION_STATE_UNKNOWN")
    )


def detect_unresolved_mutating_result(
    res: dict[str, Any],
    *,
    bus_owner: str = "",
    max_depth: int = 12,
) -> dict[str, Any] | None:
    """Detects UNKNOWN / unresolved post-send outcomes including EDIABAS read-loss, missing JOB_STATUS, & unconfirmed post-launch TA (#01, #27)."""
    hit = _detect_unresolved_execution(res, max_depth=max_depth)
    if hit is not None:
        return hit
    is_ed = bus_owner in ("ediabas", "ista_operation")
    seen: set[int] = set()

    def _walk(obj: Any, depth: int, ro: bool) -> dict[str, Any] | None:
        if obj is None or depth > max_depth or id(obj) in seen:
            return None
        if isinstance(obj, dict):
            seen.add(id(obj))
            if (
                obj.get("unresolved") is True
                or str(obj.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
                or obj.get("mutating_read_loss") is True
                or obj.get("broadcast_mutating_missing_status") is True
            ):
                return obj
            if not ro:
                ec = str(obj.get("error_code") or "").strip().upper()
                js = str(obj.get("job_status") or "").strip().upper()
                rlr = str(obj.get("result_loss_reason") or "").strip().upper()
                if (
                    ec in _POST_SEND_LOSS_TOKENS
                    or js in _POST_SEND_LOSS_TOKENS
                    or rlr in _POST_SEND_LOSS_TOKENS
                    or (is_ed and obj.get("partial_read_loss") is True)
                    or (is_ed and _is_undocumented_post_dispatch_ediabas_error(obj))
                    or (is_ed and _is_ambiguous_mutating_job_status(obj))
                    or (bus_owner == "ista_operation" and _is_unconfirmed_post_launch_ta_result(obj))
                ):
                    return obj
            for k, v in obj.items():
                ks = str(k)
                if ks not in ("preflight", "abl_inspection", "previous_unresolved_operation") and isinstance(v, (dict, list)):
                    found = _walk(v, depth + 1, ro or ks in _PRE_SEND_READ_KEYS)
                    if found is not None:
                        return found
        elif isinstance(obj, list):
            seen.add(id(obj))
            for item in obj:
                if isinstance(item, (dict, list)):
                    found = _walk(item, depth + 1, ro)
                    if found is not None:
                        return found
        return None

    return _walk(res, 0, False)


def is_session_close_unresolved(close_status: dict[str, Any] | None) -> bool:
    """True when structured EDIABAS session close status ended in UNKNOWN / latched / surviving-worker state."""
    if not isinstance(close_status, dict):
        return False
    return (
        str(close_status.get("execution_state") or "").strip().upper() == "UNKNOWN"
        or close_status.get("bus_latched_unresolved") is True
        or close_status.get("process_left_running") is True
        or str(close_status.get("error_code") or "") == "ERR_EXECUTION_STATE_UNKNOWN"
    )


def attach_session_close_to_result(res: Any, close_status: dict[str, Any] | None) -> Any:
    """Attaches structured `session_close` status to ANY result type (dict, dataclass/ScanSummary, object) (P1-23).

    Preserves the primary operation outcome separately while surfacing UNKNOWN/failed session close
    and bus-latch metadata so nothing is dropped regardless of result type.
    """
    if close_status is None or res is None:
        return res
    if isinstance(res, dict):
        res["session_close"] = close_status
        if is_session_close_unresolved(close_status):
            res["session_close_unresolved"] = True
            res["do_not_retry_vehicle_operation"] = True
            res["bus_latched_unresolved"] = bool(close_status.get("bus_latched_unresolved", False))
            if close_status.get("bus_latch_persist_failed"):
                res["bus_latch_persist_failed"] = True
                if close_status.get("bus_latch_error"):
                    res["bus_latch_error"] = close_status["bus_latch_error"]
            if isinstance(close_status.get("unresolved_operation"), dict):
                res.setdefault("unresolved_operation", close_status["unresolved_operation"])
            res.setdefault(
                "session_close_warning",
                (
                    "The operation was refused and not sent, but EDIABAS session close (ediabas_end) ended in UNKNOWN state "
                    "and the vehicle bus is latched unresolved. Verify the vehicle state before clearing the latch."
                    if res.get("blocked_by_safety") is True
                    else "Primary operation finished, but EDIABAS session close (ediabas_end) ended in UNKNOWN state "
                    "and the vehicle bus is latched unresolved. Do NOT retry the completed operation."
                ),
            )
        return res
    try:
        setattr(res, "session_close", close_status)
    except Exception:
        pass
    return res


def release_ediabas_session_and_capture(
    ista_net: Any,
    arbiter: VehicleBusArbiter,
    latch_fn: Callable[..., dict[str, Any] | None],
    *,
    owner: BusOwner,
    vin: str = "",
) -> dict[str, Any] | None:
    """Releases EDIABAS session after an op using full `ediabas_end()` and preserves error/UNKNOWN status (P1-23).

    Distinguishes:
      - `not_running` (no worker active — clean no-op)
      - channel error (`ok=False` even when another channel reported `released=True`)
      - exception during close (never silently dropped even without a bus latch)
      - unresolved close (`execution_state=UNKNOWN`, latches bus fail-closed)
    """
    if owner not in ("ediabas", "ista_operation"):
        return None
    end_fn = getattr(ista_net, "ediabas_end", None)
    rel_fn = getattr(ista_net, "release_ediabas_session", None)
    if not callable(end_fn) and not callable(rel_fn):
        return None
    if arbiter.get_unresolved_operation() is not None:
        return None

    rel_exc_msg = ""
    rel_res: Any = None
    try:
        if callable(end_fn):
            rel_res = end_fn()
        elif callable(rel_fn):
            rel_res = rel_fn()
    except Exception as rel_exc:  # noqa: BLE001
        rel_exc_msg = f"{type(rel_exc).__name__}: {rel_exc}"

    after_latch = arbiter.get_unresolved_operation()
    if after_latch is None and isinstance(rel_res, dict) and _detect_unresolved_execution(rel_res) is not None:
        latch_fn(
            rel_res,
            owner=owner,
            operation="ediabas:ediabas_end",
            default_proc="BmwIstaBridge.exe",
            vin_hint=vin,
        )
        after_latch = arbiter.get_unresolved_operation()

    if after_latch is not None and after_latch.get("active"):
        persisted_ok = (
            bool(after_latch["persisted"])
            if isinstance(after_latch.get("persisted"), bool)
            else not bool(getattr(arbiter, "_persist_failure_error", ""))
        )
        out_sc: dict[str, Any] = {
            "ok": False,
            "released": bool(rel_res.get("released")) if isinstance(rel_res, dict) else False,
            "not_running": False,
            "execution_state": "UNKNOWN",
            "bus_latched_unresolved": persisted_ok,
            "unresolved_operation": dict(after_latch),
            "error_code": str(after_latch.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
            "error": str(
                after_latch.get("reason")
                or (rel_res.get("error") if isinstance(rel_res, dict) else "")
                or rel_exc_msg
                or "EDIABAS session close (ediabas_end) ended in UNKNOWN execution state; vehicle bus is latched."
            ),
        }
        if not persisted_ok:
            out_sc["bus_latch_persist_failed"] = True
            out_sc["bus_latch_error"] = str(
                after_latch.get("persist_error")
                or getattr(arbiter, "_persist_failure_error", "")
                or "Failed to persist unresolved bus latch."
            )
        return out_sc

    if rel_exc_msg:
        return {
            "ok": False,
            "released": False,
            "not_running": False,
            "execution_state": "FAILED",
            "error_code": "ERR_SESSION_CLOSE_FAILED",
            "error": rel_exc_msg,
        }

    if isinstance(rel_res, dict):
        if rel_res.get("not_running") is True and rel_res.get("ok") is not False:
            return {
                "ok": True,
                "released": False,
                "not_running": True,
                "execution_state": "NOT_RUNNING",
            }
        if rel_res.get("ok") is False:
            return {
                "ok": False,
                "released": bool(rel_res.get("released")),
                "not_running": False,
                "execution_state": str(rel_res.get("execution_state") or "FAILED"),
                "error_code": str(rel_res.get("error_code") or "ERR_SESSION_CLOSE_FAILED"),
                "error": str(rel_res.get("error") or "EDIABAS session close failed."),
            }
        if rel_res.get("released") is True:
            return {
                "ok": True,
                "released": True,
                "not_running": False,
                "execution_state": "RESOLVED",
            }
        return {
            "ok": True,
            "released": False,
            "not_running": bool(rel_res.get("not_running", False)),
            "execution_state": "RESOLVED",
        }

    if rel_res is True:
        return {"ok": True, "released": True, "not_running": False, "execution_state": "RESOLVED"}
    return None


def require_definite_outcome(res: dict[str, Any]) -> dict[str, Any]:
    """Marks a live reply without a boolean `ok` as UNKNOWN; nobody may read a missing verdict as a clean rejection."""
    if isinstance(res.get("ok"), bool):
        return res
    if res.get("execution_outcome") == "NOT_SENT" or res.get("blocked_by_safety") is True:
        res["ok"] = False
        return res
    res.update(
        {
            "ok": False,
            "unresolved": True,
            "execution_state": "UNKNOWN",
            "reported_ok": repr(res.get("ok"))[:64],
        }
    )
    res.setdefault("error_code", "ERR_EXECUTION_STATE_UNKNOWN")
    res.setdefault("error", "The live operation returned no boolean 'ok', so its effect on the vehicle is unknown.")
    return res


def surface_new_latch(res: Any, arbiter: VehicleBusArbiter) -> None:
    """Shows a latch that appeared during this lease in the reply, even when the operation itself was refused."""
    if not isinstance(res, dict) or isinstance(res.get("unresolved_operation"), dict):
        return
    latch = arbiter.get_unresolved_operation()
    if latch is not None and latch.get("active"):
        res["bus_latched_unresolved"] = True
        res["unresolved_operation"] = dict(latch)
        res["do_not_retry_vehicle_operation"] = True


def _exception_outcome_fields(exc: BaseException | None) -> dict[str, Any]:
    """Outcome fields for the audit record of a live operation that ended with an exception instead of a reply."""
    latch = getattr(exc, "_bmw_unresolved_latch", None)
    if not isinstance(latch, dict):
        if not isinstance(exc, UnresolvedExecutionError):
            return {}
        latch = exc.latch or {}
    fields: dict[str, Any] = {
        "execution_outcome": "UNKNOWN",
        "execution_state": "UNKNOWN",
        "error_code": str(latch.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN")[:128],
        "unresolved": True,
        "do_not_retry_vehicle_operation": True,
    }
    if isinstance(latch.get("completed_steps"), list):
        fields["completed_steps_count"] = len(latch["completed_steps"])
    return fields


def run_live_or_prove_not_sent(live_fn: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    """Runs the live callback and turns "the worker is not installed" into NOT_SENT, but only when nothing had left before.

    Every other exception, and a missing worker after an earlier request, still reaches the caller, which latches the bus.
    """
    sent_before = requests_sent_count()
    try:
        return require_definite_outcome(dict(live_fn()))
    except WorkerNotStartedError as exc:
        if requests_sent_count() != sent_before or getattr(exc, "_bmw_completed_steps", None):
            raise
        return {
            "ok": False,
            "execution_outcome": "NOT_SENT",
            "error_code": "ERR_WORKER_NOT_STARTED",
            "error": f"Nothing was sent to the vehicle: {exc}",
            "remediation": "Build or install the missing worker (run `bmw-bridge doctor`), then create a new plan.",
            "completed_steps": [],
        }


def detach_active_worker_for_latch(
    ista_net: Any,
    esys_java: Any,
    bus_owner: str,
    *,
    interface: str = "",
    default_proc_name: str = "",
    close_stdin: bool = True,
) -> tuple[int | None, str]:
    """Thread-safely captures & detaches the active (or just-detached) worker for the matching transport channel."""
    want_dcan = _is_serial_interface(interface)
    try:
        if bus_owner in ("ediabas", "ista_operation"):
            detach_fn = getattr(ista_net, "detach_active_or_last_worker", None)
            if callable(detach_fn):
                pid, pname = detach_fn(dcan=want_dcan, close_stdin=close_stdin)
                if isinstance(pid, int) and pid > 0:
                    return pid, (str(pname or "").strip() or default_proc_name or "BmwIstaBridge.exe")
            chan_order = (
                ((True, getattr(ista_net, "_dcan_proc", None)), (False, getattr(ista_net, "_proc", None)))
                if want_dcan
                else ((False, getattr(ista_net, "_proc", None)), (True, getattr(ista_net, "_dcan_proc", None)))
            )
            for is_dcan, cand_p in chan_order:
                if cand_p is not None and cand_p.poll() is None and isinstance(getattr(cand_p, "pid", None), int):
                    cleanup_fn = getattr(ista_net, "_cleanup_handles", None)
                    if callable(cleanup_fn):
                        try:
                            cleanup_fn(kill_if_alive=False, dcan=is_dcan, close_stdin=close_stdin)
                        except TypeError:
                            cleanup_fn(kill_if_alive=False, dcan=is_dcan)
                    return int(cand_p.pid), default_proc_name or "BmwIstaBridge.exe"
        elif bus_owner == "esys":
            detach_fn = getattr(esys_java, "detach_active_or_last_worker", None)
            if callable(detach_fn):
                pid, pname = detach_fn()
                if isinstance(pid, int) and pid > 0:
                    return pid, (str(pname or "").strip() or "java.exe")
            jp = getattr(esys_java, "_proc", None)
            if jp is not None and jp.poll() is None and isinstance(getattr(jp, "pid", None), int):
                cleanup_fn = getattr(esys_java, "_cleanup_handles", None)
                if callable(cleanup_fn):
                    cleanup_fn(kill_if_alive=False)
                return int(jp.pid), "java.exe"
    except Exception:
        pass
    return None, default_proc_name


def _latched_process(hit: dict[str, Any], res: dict[str, Any], default_name: str) -> tuple[int | None, str]:
    """PID and name of one and the same process; a PID from one reply is never combined with a name from another."""
    for src in (hit, res):
        pid = _valid_pid(src.get("pid"))
        name = str(src.get("process_name") or "").strip()
        if pid is not None or name:
            return pid, name or default_name
    return None, default_name


def handle_live_unresolved_result(
    res: dict[str, Any],
    unres_hit: dict[str, Any],
    arbiter: VehicleBusArbiter,
    *,
    spec: GuardedPlanSpec,
    ctx: ResolvedExecutionContext,
    default_proc_name: str,
    stage_dir_path: Path | None,
    in_flight_marker_id: str,
) -> None:
    """Latches the vehicle bus persistently for an UNKNOWN live outcome and enriches `res` in-place."""
    if in_flight_marker_id:
        arbiter.release_active_in_flight_owner(in_flight_marker_id)
    cur_latch = arbiter.get_unresolved_operation()
    already_latched = bool(
        cur_latch
        and cur_latch.get("active")
        and (res.get("bus_latched_unresolved") is True or unres_hit.get("bus_latched_unresolved") is True)
    )
    if already_latched and cur_latch is not None:
        if stage_dir_path is not None:
            arbiter.attach_unresolved_stage_dir(str(stage_dir_path))
        res["bus_latched_unresolved"] = True
        res.setdefault("unresolved_operation", cur_latch)
    else:
        pid_int_live, hit_proc = _latched_process(unres_hit, res, default_proc_name)
        latch = arbiter.mark_unresolved_operation(
            operation=spec.bus_operation,
            owner=spec.bus_owner,
            process_name=hit_proc,
            pid=pid_int_live,
            vin=ctx.vin,
            error_code=str(unres_hit.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
            reason=str(unres_hit.get("error") or f"Live operation '{spec.bus_operation}' ended in UNKNOWN execution state."),
            stage_dir_path=str(stage_dir_path) if stage_dir_path is not None else "",
        )
        persisted_ok = bool(latch.get("persisted"))
        res["bus_latched_unresolved"] = persisted_ok
        if not persisted_ok:
            res["bus_latch_persist_failed"] = True
            res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
        res["unresolved_operation"] = latch
    if unres_hit.get("ediabas_error_code") is not None and res.get("ediabas_error_code") is None:
        res["ediabas_error_code"] = unres_hit["ediabas_error_code"]
    elif (
        isinstance(unres_hit.get("error_code"), int)
        and not isinstance(unres_hit.get("error_code"), bool)
        and res.get("ediabas_error_code") is None
    ):
        res["ediabas_error_code"] = unres_hit["error_code"]
    res["execution_state"] = "UNKNOWN"
    res["execution_outcome"] = "UNKNOWN"
    res["unresolved"] = True
    res["do_not_retry_vehicle_operation"] = True
    res["ok"] = False


def handle_clear_in_flight_failure(
    res: dict[str, Any],
    arbiter: VehicleBusArbiter,
    *,
    marker_id: str,
    operation: str,
    owner: BusOwner,
    vin: str,
    ecu_ok: bool,
) -> dict[str, Any]:
    """Surfaces durable in-flight marker clear failure while preserving ECU outcome and bus lock (P1-24)."""
    arbiter.release_active_in_flight_owner(marker_id)
    err_detail = (
        str(getattr(arbiter, "_persist_failure_error", "") or "")
        or str(getattr(arbiter, "_state_corrupt_error", "") or "")
        or f"Failed to clear durable in_flight_operation marker '{marker_id}' in arbiter state."
    )
    info: dict[str, Any] = {
        "ecu_operation_ok": bool(ecu_ok),
        "ecu_outcome": "RESOLVED_OK" if ecu_ok else "RESOLVED_FAILED",
        "arbiter_state_persisted": False,
        "arbiter_clear_failed": True,
        "verification_required": True,
        "bus_lock_retained": True,
        "do_not_retry_vehicle_operation": True,
        "arbiter_in_flight_marker_id": marker_id,
        "arbiter_state_error": err_detail,
        "operation": operation,
        "owner": owner,
        "vin": vin,
    }
    res["ok"] = False
    res["ecu_operation_ok"] = bool(ecu_ok)
    res["ecu_outcome"] = info["ecu_outcome"]
    res["arbiter_state_persisted"] = False
    res["arbiter_clear_failed"] = True
    res["verification_required"] = True
    res["bus_lock_retained"] = True
    res["do_not_retry_vehicle_operation"] = True
    res["arbiter_in_flight_marker_id"] = marker_id
    res["arbiter_state_error"] = err_detail
    res.setdefault("error_code", "ERR_ARBITER_STATE_PERSIST_FAILED")
    res["arbiter_warning"] = (
        f"ECU operation completed ({'ok=True' if ecu_ok else 'ok=False'}), but clearing durable "
        f"in_flight_operation marker '{marker_id}' failed ({err_detail}). "
        "Vehicle bus lock is retained and operator verification is required before the next bus operation. "
        "Do NOT retry the completed vehicle operation."
    )
    return info


def handle_readonly_unresolved_result(
    res: dict[str, Any],
    unres_hit: dict[str, Any],
    arbiter: VehicleBusArbiter,
    *,
    operation: str,
    owner: BusOwner,
    default_proc: str,
    vin: str,
) -> None:
    """Latches the vehicle bus for an UNKNOWN read-only outcome and updates `res` in-place."""
    cur_latch = arbiter.get_unresolved_operation()
    if (
        cur_latch
        and cur_latch.get("active")
        and (res.get("bus_latched_unresolved") is True or unres_hit.get("bus_latched_unresolved") is True)
    ):
        res["bus_latched_unresolved"] = True
        res.setdefault("unresolved_operation", cur_latch)
    else:
        pid_int_ro, hit_proc = _latched_process(unres_hit, res, default_proc)
        latch = arbiter.mark_unresolved_operation(
            operation=operation,
            owner=owner,
            process_name=hit_proc,
            pid=pid_int_ro,
            vin=(vin or "").strip().upper(),
            error_code=str(unres_hit.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
            reason=str(unres_hit.get("error") or f"Read-only operation '{operation}' ended in UNKNOWN execution state."),
        )
        res["bus_latched_unresolved"] = bool(latch.get("persisted"))
        if not latch.get("persisted"):
            res["bus_latch_persist_failed"] = True
            res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
        res["unresolved_operation"] = latch
    res["ok"] = False


def record_live_post_exec_audit(
    safety: SafetyGate,
    *,
    spec: GuardedPlanSpec,
    consumed_hash: str,
    audit_vin: str,
    exec_ok: bool,
    dur_ms: int,
    err_msg: str,
    session_close_info: dict[str, Any] | None,
    arbiter_clear_failed_info: dict[str, Any] | None,
    res: Any,
    exc: BaseException | None = None,
) -> None:
    """Writes structured post-execution audit record including session close and arbiter persistence state."""
    safety.mark_plan_outcome(consumed_hash, ok=exec_ok)
    try:
        audit_payload: dict[str, Any] = {
            "phase": "live",
            "op": spec.op,
            "risk": spec.risk,
            "vin": audit_vin,
            "plan_hash": consumed_hash,
            "ok": exec_ok,
            "duration_ms": dur_ms,
            **({"error": err_msg} if err_msg else {}),
            **_exception_outcome_fields(exc),
        }
        if exc is None and isinstance(res, dict):
            execution = res.get("execution")
            primary = execution if isinstance(execution, dict) else {}
            for field in ("execution_outcome", "execution_state", "error_code", "unresolved", "do_not_retry_vehicle_operation"):
                value = res.get(field, primary.get(field))
                if isinstance(value, (bool, str)):
                    audit_payload[field] = value[:128] if isinstance(value, str) else value
            for field in ("completed_steps", "unexecuted_targets", "attempted_targets"):
                steps = res.get(field, primary.get(field))
                if isinstance(steps, list):
                    audit_payload[field + "_count"] = len(steps)
        if session_close_info is not None:
            audit_payload["session_close_ok"] = bool(session_close_info.get("ok"))
            if session_close_info.get("execution_state"):
                audit_payload["session_close_execution_state"] = session_close_info["execution_state"]
            if "bus_latched_unresolved" in session_close_info:
                audit_payload["session_close_bus_latched"] = bool(session_close_info["bus_latched_unresolved"])
            if session_close_info.get("error"):
                audit_payload["session_close_error"] = str(session_close_info["error"])
        if arbiter_clear_failed_info is not None:
            audit_payload["ecu_operation_ok"] = bool(arbiter_clear_failed_info["ecu_operation_ok"])
            audit_payload["ecu_outcome"] = arbiter_clear_failed_info["ecu_outcome"]
            audit_payload["arbiter_state_persisted"] = False
            audit_payload["arbiter_clear_failed"] = True
            audit_payload["verification_required"] = True
            audit_payload["bus_lock_retained"] = True
            audit_payload["do_not_retry_vehicle_operation"] = True
            audit_payload["arbiter_in_flight_marker_id"] = arbiter_clear_failed_info["arbiter_in_flight_marker_id"]
            audit_payload["arbiter_state_error"] = arbiter_clear_failed_info["arbiter_state_error"]
        safety.write_audit(spec.audit_event, audit_payload)
    except Exception as audit_err:
        if isinstance(res, dict):
            res["audit_write_ok"] = False
            res["do_not_retry_vehicle_operation"] = True
            res["audit_write_error"] = str(audit_err)
            res["post_publish_error"] = {"stage": "audit_log", "error": f"{type(audit_err).__name__}: {audit_err}"}
        if exc is not None:
            setattr(exc, "_bmw_audit_write_error", f"{type(audit_err).__name__}: {audit_err}")


def bus_guard_on_unresolved(
    arbiter: VehicleBusArbiter,
    engine: str,
    cmd: str,
    params: dict[str, Any],
    res: dict[str, Any],
) -> None:
    """By-construction post-call auto-latch: immediately latches the bus on ANY UNKNOWN / detached live outcome."""
    if engine == "ista_net":
        owner: BusOwner = "ista_operation" if cmd in ("ista_test_automation", "ista_run_ta", "ista_run_abl") else "ediabas"
        default_proc = "TestAutomation.exe" if owner == "ista_operation" else "BmwIstaBridge.exe"
    elif engine == "esys_java":
        owner = "esys"
        default_proc = "java.exe"
    else:
        owner = "esys"
        default_proc = "E-Sys.exe"
    pid_int = _valid_pid(res.get("pid"))
    proc_name = str(res.get("process_name") or "").strip() or default_proc
    vin_val = str(params.get("vin") or "").strip().upper()
    if not vin_val:
        try:
            vin_val = str((arbiter.last_vehicle() or {}).get("vin") or "").strip().upper()
        except Exception:
            vin_val = ""
    err_code = str(res.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN")
    reason = str(
        res.get("error")
        or f"Live '{engine}:{cmd}' returned unresolved execution state (execution_state={res.get('execution_state')})."
    )
    latch = arbiter.mark_unresolved_operation(
        operation=f"{engine}:{cmd}",
        owner=owner,
        process_name=proc_name,
        pid=pid_int,
        vin=vin_val,
        error_code=err_code,
        reason=reason,
    )
    persisted_ok = bool(latch.get("persisted"))
    res["bus_latched_unresolved"] = persisted_ok
    if not persisted_ok:
        res["bus_latch_persist_failed"] = True
        res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
    res["unresolved_operation"] = latch
    res["ok"] = False


def latch_unresolved_result(
    arbiter: VehicleBusArbiter,
    res: Any,
    *,
    owner: str,
    operation: str,
    default_proc: str = "",
    vin_hint: str = "",
    stage_dir_path: str = "",
) -> dict[str, Any] | None:
    """Single Source of Truth for latching UNKNOWN/left-running live results without clobbering an existing latch."""
    if not isinstance(res, dict):
        return None
    hit = _detect_unresolved_execution(res)
    if hit is None:
        return None
    existing = arbiter.get_unresolved_operation()
    prev_unres = res.get("unresolved_operation")
    existing_nonce = str((existing or {}).get("latch_nonce") or "")
    res_nonce = str(prev_unres.get("latch_nonce") or "") if isinstance(prev_unres, dict) else ""
    already_latched = bool(
        existing
        and existing.get("active")
        and (
            res.get("bus_latched_unresolved") is True
            or hit.get("bus_latched_unresolved") is True
            or (bool(existing_nonce) and res_nonce == existing_nonce)
        )
    )
    if already_latched and existing is not None:
        if stage_dir_path:
            arbiter.attach_unresolved_stage_dir(stage_dir_path)
            refreshed = arbiter.get_unresolved_operation()
            if refreshed and refreshed.get("active"):
                existing = refreshed
        existing_out = dict(existing)
        if isinstance(prev_unres, dict) and isinstance(prev_unres.get("persisted"), bool):
            persisted_ok = prev_unres["persisted"]
            if not persisted_ok and prev_unres.get("persist_error") and "persist_error" not in existing_out:
                existing_out["persist_error"] = prev_unres["persist_error"]
        elif isinstance(existing_out.get("persisted"), bool):
            persisted_ok = existing_out["persisted"]
        else:
            persisted_ok = not bool(getattr(arbiter, "_persist_failure_error", ""))
        existing_out["persisted"] = persisted_ok
        res.setdefault("bus_latched_unresolved", bool(existing_out["persisted"]))
        res["unresolved_operation"] = existing_out
        return existing_out
    pid_i, proc_name = _latched_process(hit, res, default_proc)
    reason = str(hit.get("error") or hit.get("error_text") or res.get("error") or "Live call returned UNKNOWN/timeout")
    lt = arbiter.mark_unresolved_operation(
        owner=owner,
        operation=operation,
        reason=reason,
        pid=pid_i,
        process_name=proc_name,
        vin=vin_hint,
        stage_dir_path=stage_dir_path,
    )
    res["bus_latched_unresolved"] = bool(lt.get("persisted"))
    res["unresolved_operation"] = lt
    return lt


def handle_dry_run_unresolved_result(
    arbiter: VehicleBusArbiter,
    res: dict[str, Any],
    unresolved_dry: Any,
    *,
    spec: GuardedPlanSpec,
    ctx: ResolvedExecutionContext,
) -> str:
    """Latches an unresolved dry-run result and returns the remediation next_step string."""
    hit_dict = unresolved_dry if isinstance(unresolved_dry, dict) else {}
    existing_latch = arbiter.status().get("unresolved_operation")
    res_unres = res.get("unresolved_operation")
    existing_nonce = str(existing_latch.get("latch_nonce") or "") if isinstance(existing_latch, dict) else ""
    res_nonce = str(res_unres.get("latch_nonce") or "") if isinstance(res_unres, dict) else ""
    already_latched = bool(
        isinstance(existing_latch, dict)
        and existing_latch.get("active")
        and (
            res.get("bus_latched_unresolved") is True
            or hit_dict.get("bus_latched_unresolved") is True
            or (bool(existing_nonce) and res_nonce == existing_nonce)
        )
    )
    if already_latched and isinstance(existing_latch, dict):
        latch_dry = dict(existing_latch)
        if isinstance(res_unres, dict) and isinstance(res_unres.get("persisted"), bool):
            latch_dry["persisted"] = res_unres["persisted"]
            if not res_unres["persisted"] and res_unres.get("persist_error") and "persist_error" not in latch_dry:
                latch_dry["persist_error"] = res_unres["persist_error"]
    else:
        pid_int, proc_nm = _latched_process(hit_dict, res, "")
        latch_dry = arbiter.mark_unresolved_operation(
            owner=spec.bus_owner,
            operation=f"{spec.op}:dry_run",
            reason=f"Dry-run for '{spec.op}' ended in unresolved/timed-out state ({unresolved_dry or 'timed_out'}).",
            vin=ctx.vin,
            pid=pid_int,
            process_name=proc_nm,
        )
    res["bus_latched_unresolved"] = bool(latch_dry.get("persisted", True))
    if latch_dry.get("persisted") is False:
        res["bus_latch_persist_failed"] = True
    res["unresolved_operation"] = latch_dry
    res["execution_state"] = "UNKNOWN"
    res.setdefault("error_code", "ERR_DRY_RUN_UNRESOLVED")
    res.setdefault(
        "error",
        f"Dry-run for '{spec.op}' timed out or ended in an unresolved state ({unresolved_dry or 'timed_out'}); no executable plan_hash was registered and bus is latched.",
    )
    return (
        "Verify ECU/worker state and clear the unresolved bus latch via "
        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True), "
        "then re-run with dry_run=True."
    )
