from __future__ import annotations

import os
import secrets
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .processes import (
    _has_live_esys_java_process,
    _has_live_process_by_name,
    _has_orphaned_process_by_name,
    _is_pid_alive,
)
from .state_store import (
    build_orphaned_in_flight_latch,
    cleanup_deferred_stage_dirs,
)
from .win32_sync import _DEFAULT_MUTEX_NAME

if TYPE_CHECKING:
    from .bus_arbiter import VehicleBusArbiter


def _pkg_fn(name: str, default: Any) -> Any:
    pkg = sys.modules.get(__package__ or "")
    if pkg is not None:
        val = getattr(pkg, name, default)
        if val is not default:
            return val
    bus_mod = sys.modules.get(f"{__package__}.bus_arbiter") if __package__ else None
    if bus_mod is not None:
        return getattr(bus_mod, name, default)
    return default


def make_abandoned_latch(arbiter: VehicleBusArbiter, *, vin: str = "", reason: str = "") -> dict[str, Any]:
    return {
        "active": True,
        "latch_nonce": secrets.token_hex(12),
        "prior_nonces": [],
        "owner": "unknown",
        "operation": "abandoned_os_mutex",
        "reason": reason or (
            f"Previous process holding Windows bus mutex '{arbiter._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
            "Verify no BMW tool/flash is still running and inspect ECU state before clearing."
        ),
        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
        "pid": None,
        "pid_creation_time": None,
        "process_name": "",
        "logical_process_name": "",
        "vin": (vin or "").strip().upper(),
        "marked_at_unix": time.time(),
        "marked_by_pid": os.getpid(),
    }


def detect_orphaned_in_flight_locked(
    arbiter: VehicleBusArbiter,
    *,
    holds_os_mutex: bool = False,
) -> dict[str, Any] | None:
    """Returns a fail-closed UNKNOWN latch dict if disk holds an unowned/orphaned in_flight_operation (B04, #01)."""
    inf = arbiter._in_flight_operation
    if not (isinstance(inf, dict) and inf.get("active")):
        return None
    mid = str(inf.get("marker_id") or "")
    # Preserve owner access while THIS arbiter instance actively holds the bus lease for its own in-flight mutation!
    if mid and mid == arbiter._active_in_flight_marker_id and arbiter._lease is not None:
        return None
    host_pid = inf.get("host_pid") if "host_pid" in inf else inf.get("pid")
    host_ct = inf.get("host_create_time") if "host_create_time" in inf else inf.get("pid_creation_time")
    host_proc = str(inf.get("host_process_name") or inf.get("process_name") or "")
    my_pid = os.getpid()
    if isinstance(host_pid, int) and not isinstance(host_pid, bool) and host_pid == my_pid:
        # Same PID, but not our active marker_id (e.g. unhandled crash or simulated restart in same process).
        orphaned = True
        alive_status: bool | None = False
    elif isinstance(host_pid, int) and not isinstance(host_pid, bool) and host_pid > 0:
        is_alive_fn = _pkg_fn("_is_pid_alive", _is_pid_alive)
        alive_status = is_alive_fn(
            host_pid,
            host_proc,
            expected_creation_time=host_ct if isinstance(host_ct, int) and not isinstance(host_ct, bool) else None,
        )
        orphaned = (alive_status is not True) or holds_os_mutex
    else:
        orphaned = True
        alive_status = None
    if not orphaned:
        return None
    return build_orphaned_in_flight_latch(inf, alive_status=alive_status, my_pid=my_pid)


def _check_entry_child_workers(
    entry: dict[str, Any],
    *,
    proc_name: str,
    owner_str: str,
    force_child_scan: bool,
    include_foreign_active: bool,
    has_live_by_name_fn: Any,
    has_orphaned_by_name_fn: Any,
    has_esys_java_fn: Any,
) -> dict[str, Any] | None:
    """Checks orphaned/child worker processes (C# BmwIstaBridge.exe, named .exe, E-Sys/PSdZ JVM) (#01)."""
    if force_child_scan:
        names_to_check: list[str] = []
        if proc_name.strip():
            names_to_check.append(Path(proc_name.strip()).name)
        if (
            owner_str in ("ediabas", "ista_operation", "unknown", "")
            or owner_str.startswith(("ediabas", "ista"))
        ) and not any(n.lower() == "bmwistabridge.exe" for n in names_to_check):
            names_to_check.append("BmwIstaBridge.exe")
        for chk_img in names_to_check:
            if not chk_img.lower().endswith(".exe"):
                continue
            if chk_img.lower() in ("python.exe", "pythonw.exe", "java.exe", "javaw.exe"):
                continue
            if chk_img.lower() == "bmwistabridge.exe":
                try:
                    by_name_alive = has_orphaned_by_name_fn(
                        chk_img,
                        include_foreign_parent=include_foreign_active,
                    )
                except TypeError:
                    by_name_alive = has_orphaned_by_name_fn(chk_img)
            else:
                by_name_alive = has_live_by_name_fn(chk_img)
            if by_name_alive is True:
                return {
                    "ok": False,
                    "error_code": "ERR_PROCESS_STILL_RUNNING",
                    "error": (
                        f"Process '{chk_img}' is STILL running; "
                        "cannot clear bus lock until all matching worker instances exit."
                    ),
                    "unresolved_operation": entry,
                }
            if by_name_alive is None:
                return {
                    "ok": False,
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": (
                        f"Could not verify whether '{chk_img}' has exited; "
                        "refusing to clear bus lock."
                    ),
                    "unresolved_operation": entry,
                }
    explicit_java_latch = "java" in proc_name.lower() or "esyspsdzworker" in proc_name.lower()
    if (
        owner_str in ("esys", "unknown", "")
        or "e-sys" in proc_name.lower()
        or "esys" in proc_name.lower()
        or explicit_java_latch
    ):
        try:
            esys_java_alive = has_esys_java_fn(
                include_managed_worker=bool(force_child_scan and explicit_java_latch),
                include_orphaned_managed_worker=bool(force_child_scan),
                include_foreign_parent=bool(force_child_scan and include_foreign_active),
            )
        except TypeError:
            try:
                esys_java_alive = has_esys_java_fn(
                    include_managed_worker=bool(force_child_scan and explicit_java_latch),
                    include_orphaned_managed_worker=bool(force_child_scan),
                )
            except TypeError:
                esys_java_alive = has_esys_java_fn()
        if esys_java_alive is True:
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": (
                    "An E-Sys / PSdZ JVM (java.exe/javaw.exe) is STILL running; "
                    "cannot clear bus lock while E-Sys/PSdZ may still be writing."
                ),
                "unresolved_operation": entry,
            }
        if esys_java_alive is None:
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "Could not verify whether child E-Sys/PSdZ java.exe processes have exited; refusing to clear bus lock.",
                "unresolved_operation": entry,
            }
    return None


def clear_unresolved_operation(
    arbiter: VehicleBusArbiter,
    *,
    operator_verified_ecu_state: bool = False,
) -> dict[str, Any]:
    """Clears an unresolved-operation bus latch ONLY after confirming the timed-out process has genuinely exited."""
    if not operator_verified_ecu_state:
        return {
            "ok": False,
            "error_code": "ERR_VERIFICATION_REQUIRED",
            "error": (
                "Refusing to clear unresolved bus lock without explicit operator confirmation "
                "(pass operator_verified_ecu_state=True after verifying ECU/fault state)."
            ),
        }
    # Phase 1: Acquire OS mutex briefly ONLY to snapshot state and immediately persist any WAIT_ABANDONED latch
    # so slow subprocess checks (tasklist / Get-CimInstance) NEVER starve mark_unresolved_operation across processes
    # and early returns/interrupts can NEVER lose Windows WAIT_ABANDONED state.
    os_token = arbiter._os_mutex.acquire(5.0)
    try:
        abandoned = isinstance(os_token, tuple) and os_token[0] == "win_abandoned"
        with arbiter._lock:
            with arbiter._meta_locked(timeout_s=5.0):
                had_persist_failure = bool(arbiter._persist_failure_error)
                pre_local_inf_id = (
                    str(arbiter._in_flight_operation.get("marker_id") or "").strip()
                    if isinstance(arbiter._in_flight_operation, dict) and arbiter._in_flight_operation.get("active")
                    else ""
                )
                _disk_data1, _disk_err1, new_disk_entries1, disk_inf1, phase1_state_gen = (
                    arbiter._sync_union_from_disk_for_reset()
                )
                if had_persist_failure:
                    if new_disk_entries1:
                        newest_disk = new_disk_entries1[-1]
                        return {
                            "ok": False,
                            "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                            "error": (
                                f"Another process persisted a newer unresolved operation '{newest_disk.get('operation')}' "
                                "on disk while local bus state had a prior persistence failure; "
                                "merged into local state — verify ECU state and retry clear_unresolved_operation."
                            ),
                            "unresolved_operation": dict(newest_disk),
                        }
                    if isinstance(disk_inf1, dict) and disk_inf1.get("active"):
                        disk_inf_mid1 = str(disk_inf1.get("marker_id") or "").strip()
                        if disk_inf_mid1 and disk_inf_mid1 != pre_local_inf_id:
                            orphan_new = arbiter._detect_orphaned_in_flight_locked(holds_os_mutex=True)
                            return {
                                "ok": False,
                                "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                                "error": (
                                    f"Another process persisted a newer in-flight operation '{disk_inf1.get('operation')}' "
                                    "on disk while local bus state had a prior persistence failure; "
                                    "verify ECU state and retry clear_unresolved_operation."
                                ),
                                "unresolved_operation": dict(orphan_new or disk_inf1),
                            }
                cur = dict(arbiter._unresolved_operation) if arbiter._unresolved_operation else None
                cur_list = arbiter._merge_unresolved_entries(
                    [*arbiter._unresolved_operations, *([cur] if cur and cur.get("active") else [])]
                )
                orphan_inf = arbiter._detect_orphaned_in_flight_locked(holds_os_mutex=True)
                if orphan_inf is not None:
                    # #01: Always include orphaned in-flight operation in cur_list even when a parallel latch exists!
                    cur_list = arbiter._merge_unresolved_entries([*cur_list, orphan_inf])
                    if not cur or not cur.get("active"):
                        cur = dict(orphan_inf)
                corrupt_err = arbiter._persist_failure_error or arbiter._state_corrupt_error
                if abandoned and (not cur or not cur.get("active")):
                    cur = arbiter._make_abandoned_latch(
                        reason=f"Windows bus mutex '{arbiter._os_mutex.name}' was abandoned (WAIT_ABANDONED) before disk state was written.",
                    )
                    arbiter._unresolved_operation = dict(cur)
                    arbiter._unresolved_operations = arbiter._merge_unresolved_entries([*arbiter._unresolved_operations, cur])
                    cur_list = arbiter._merge_unresolved_entries(
                        [*arbiter._unresolved_operations, *([orphan_inf] if orphan_inf is not None else [])]
                    )
                    arbiter._os_mutex.signal_unresolved()
                    arbiter._write_shared_state(critical=True)
                    phase1_state_gen = int(arbiter._state_generation)
                raw_phase1_inf_id = (
                    str(arbiter._in_flight_operation.get("marker_id") or "").strip()
                    if isinstance(arbiter._in_flight_operation, dict) and arbiter._in_flight_operation.get("active")
                    else ""
                )
        os_ev_signaled = arbiter._os_mutex.is_unresolved_signaled()
        if (not cur or not cur.get("active")) and not corrupt_err and not os_ev_signaled:
            return {"ok": True, "cleared": False, "note": "No unresolved bus operation latch was active."}
    finally:
        arbiter._os_mutex.release(os_token)

    verified_nonces: set[str] = {
        str(entry.get("latch_nonce") or "")
        for entry in cur_list
        if isinstance(entry, dict) and entry.get("latch_nonce")
    }
    verified_inflight_id = (
        raw_phase1_inf_id
        or (
            str((orphan_inf.get("in_flight_operation") or {}).get("marker_id") or "").strip()
            if isinstance(orphan_inf, dict)
            else ""
        )
    )
    verified_state_generation = int(phase1_state_gen)

    def _persist_abandoned_if_blocked() -> None:
        # Abandoned latch was already persisted in Phase 1 before releasing the mutex.
        return

    is_alive_fn = _pkg_fn("_is_pid_alive", _is_pid_alive)
    has_live_by_name_fn = _pkg_fn("_has_live_process_by_name", _has_live_process_by_name)
    has_orphaned_by_name_fn = _pkg_fn("_has_orphaned_process_by_name", _has_orphaned_process_by_name)
    has_esys_java_fn = _pkg_fn("_has_live_esys_java_process", _has_live_esys_java_process)
    include_foreign_active = arbiter._mutex_name == _DEFAULT_MUTEX_NAME or arbiter._mutex_name.startswith("Global\\")

    if cur_list:
        checked_worker_pids: set[int] = set()
        for entry in cur_list:
            if not isinstance(entry, dict) or not entry.get("active"):
                continue
            is_orphan_entry = bool(entry.get("orphaned_in_flight"))
            w_pid = entry.get("worker_pid") if "worker_pid" in entry else entry.get("pid")
            w_ct = entry.get("worker_create_time") if "worker_create_time" in entry else entry.get("pid_creation_time")
            w_proc = str(entry.get("worker_process_name") or entry.get("process_name") or "")
            owner_str = str(entry.get("owner") or "").lower()
            w_pid_int: int | None = (
                int(w_pid) if isinstance(w_pid, int) and not isinstance(w_pid, bool) and w_pid > 0 else None
            )
            has_worker_pid = w_pid_int is not None
            if w_pid_int is not None and w_pid_int not in checked_worker_pids:
                checked_worker_pids.add(w_pid_int)
                alive = is_alive_fn(
                    w_pid_int,
                    w_proc,
                    expected_creation_time=w_ct if isinstance(w_ct, int) and not isinstance(w_ct, bool) else None,
                )
                if alive is True:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": f"Process {w_proc or 'worker'} (PID {w_pid}) is STILL running; cannot clear bus lock until it finishes.",
                        "unresolved_operation": entry,
                    }
                if alive is None:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Could not verify whether {w_proc or 'worker'} (PID {w_pid}) has exited; refusing to clear bus lock.",
                        "unresolved_operation": entry,
                    }
            # #01: For EVERY orphaned in-flight operation (even if worker_pid is populated or a parallel latch exists),
            # AND for any latch without a worker PID, ALWAYS verify child/worker processes!
            force_child_scan = is_orphan_entry or (not has_worker_pid)
            child_block = _check_entry_child_workers(
                entry,
                proc_name=w_proc,
                owner_str=owner_str,
                force_child_scan=force_child_scan,
                include_foreign_active=include_foreign_active,
                has_live_by_name_fn=has_live_by_name_fn,
                has_orphaned_by_name_fn=has_orphaned_by_name_fn,
                has_esys_java_fn=has_esys_java_fn,
            )
            if child_block is not None:
                _persist_abandoned_if_blocked()
                return child_block
            # Check all prior_workers preserved across chained latches (cross-process parity, CORE-01)
            for pw in (entry.get("prior_workers") or []):
                if not isinstance(pw, dict):
                    continue
                pw_pid = pw.get("worker_pid") if "worker_pid" in pw else pw.get("pid")
                if not isinstance(pw_pid, int) or isinstance(pw_pid, bool) or pw_pid <= 0 or pw_pid in checked_worker_pids:
                    continue
                checked_worker_pids.add(int(pw_pid))
                pw_proc = str(pw.get("worker_process_name") or pw.get("process_name") or "")
                pw_ct = pw.get("worker_create_time") if "worker_create_time" in pw else pw.get("pid_creation_time")
                pw_alive = is_alive_fn(
                    int(pw_pid),
                    expected_process=pw_proc,
                    expected_creation_time=pw_ct if isinstance(pw_ct, int) and not isinstance(pw_ct, bool) else None,
                )
                if pw_alive is True:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_PROCESS_STILL_RUNNING",
                        "error": f"Prior latched worker {pw_proc or 'worker'} (PID {pw_pid}) is STILL running; cannot clear bus lock until it exits.",
                        "unresolved_operation": entry,
                    }
                if pw_alive is None:
                    _persist_abandoned_if_blocked()
                    return {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": f"Could not verify whether prior latched worker {pw_proc or 'worker'} (PID {pw_pid}) has exited; refusing to clear bus lock.",
                        "unresolved_operation": entry,
                    }
        # Unconditionally check ALL workers detached by this process (never gated on no_pid, CORE-01)
        det_alive, det_pid, det_proc = arbiter._check_known_detached_workers()
        if det_alive is True:
            _persist_abandoned_if_blocked()
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": f"Detached worker {det_proc or 'worker'} (PID {det_pid}) is STILL running; cannot clear bus lock until it exits.",
                "unresolved_operation": cur,
            }
        if det_alive is None:
            _persist_abandoned_if_blocked()
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": f"Could not verify whether detached worker {det_proc or 'worker'} (PID {det_pid}) has exited; refusing to clear bus lock.",
                "unresolved_operation": cur,
            }
        # Unconditionally verify NO external BMW process (incl. spawned IstaOperation.exe or E-Sys.exe) still holds the bus
        ext = arbiter.external_bus_state()
        if ext.get("state") == "unknown":
            _persist_abandoned_if_blocked()
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": f"External process check failed ({ext.get('error')}); refusing to clear bus lock.",
                "unresolved_operation": cur,
            }
        if ext.get("state") != "clear":
            _persist_abandoned_if_blocked()
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": (
                    f"External BMW process(es) STILL running ({ext.get('processes')}); "
                    "wait for all BMW tools/processes to exit before clearing bus lock."
                ),
                "unresolved_operation": cur,
            }
    prior_corrupt = bool(cur and cur.get("prior_state_corrupt"))
    if corrupt_err or prior_corrupt or (os_ev_signaled and not (cur and cur.get("active"))):
        # Before clearing a corrupt/tampered state (even if stale `cur` also exists) or kernel unresolved latch,
        # ensure NO detached/external/orphaned/peer workers hold the bus.
        det_alive, det_pid, det_proc = arbiter._check_known_detached_workers()
        if det_alive is True:
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": f"Detached worker {det_proc or 'worker'} (PID {det_pid}) is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
            }
        if det_alive is None:
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": f"Could not verify whether detached worker {det_proc or 'worker'} (PID {det_pid}) has exited; refusing to reset corrupt/kernel bus latch.",
            }
        ext = arbiter.external_bus_state()
        if ext.get("state") != "clear":
            return {
                "ok": False,
                "error_code": "ERR_BUS_CONFLICT_EXTERNAL",
                "error": f"Cannot reset bus latch while external BMW bus state is '{ext.get('state')}' ({ext.get('processes') or ext.get('error')}).",
            }
        include_foreign = arbiter._mutex_name == _DEFAULT_MUTEX_NAME or arbiter._mutex_name.startswith("Global\\")
        try:
            orphaned_ista = has_orphaned_by_name_fn(
                "BmwIstaBridge.exe",
                include_foreign_parent=include_foreign,
            )
        except TypeError:
            orphaned_ista = has_orphaned_by_name_fn("BmwIstaBridge.exe")
        if orphaned_ista is True:
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": "An orphaned or peer-owned managed worker 'BmwIstaBridge.exe' is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
            }
        if orphaned_ista is None:
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "Could not verify whether orphaned 'BmwIstaBridge.exe' processes have exited; refusing to reset corrupt/kernel bus latch.",
            }
        try:
            managed_java_alive = has_esys_java_fn(
                include_orphaned_managed_worker=True,
                include_foreign_parent=include_foreign,
            )
        except TypeError:
            try:
                managed_java_alive = has_esys_java_fn(include_orphaned_managed_worker=True)
            except TypeError:
                managed_java_alive = has_esys_java_fn()
        if managed_java_alive is True:
            return {
                "ok": False,
                "error_code": "ERR_PROCESS_STILL_RUNNING",
                "error": "An E-Sys/PSdZ JVM (java.exe) is STILL running; cannot reset corrupt/kernel bus latch until it exits.",
            }
        if managed_java_alive is None:
            return {
                "ok": False,
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": "Could not verify whether E-Sys/PSdZ JVM (java.exe) processes have exited; refusing to reset corrupt/kernel bus latch.",
            }

    # Phase 2: Re-acquire OS mutex + short metadata lock ONLY for the fast atomic TOCTOU nonce-check + clear commit!
    stage_dirs_to_clean: list[str] = []
    os_token_commit = arbiter._os_mutex.acquire(5.0)
    try:
        commit_abandoned = isinstance(os_token_commit, tuple) and os_token_commit[0] == "win_abandoned"
        with arbiter._lock:
            with arbiter._meta_locked(timeout_s=5.0):
                # #03: Read independent disk snapshot even if _persist_failure_error is set locally so a peer process's
                # newly persisted latch or in-flight marker is NEVER silently overwritten!
                _disk_data2, _disk_err2, new_disk_entries2, disk_inf2, phase2_state_gen = (
                    arbiter._sync_union_from_disk_for_reset()
                )
                if commit_abandoned:
                    ab_rec = arbiter._make_abandoned_latch(
                        reason=f"Windows bus mutex '{arbiter._os_mutex.name}' was abandoned (WAIT_ABANDONED) during clear verification.",
                    )
                    arbiter._unresolved_operation = dict(ab_rec)
                    arbiter._unresolved_operations = arbiter._merge_unresolved_entries([*arbiter._unresolved_operations, ab_rec])
                    arbiter._os_mutex.signal_unresolved()
                    arbiter._write_shared_state(critical=True)
                    return {
                        "ok": False,
                        "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                        "error": "Another process abandoned the OS bus mutex while verifying previous latch; verify ECU state and retry.",
                        "unresolved_operation": dict(ab_rec),
                    }
                if new_disk_entries2:
                    newest_disk2 = new_disk_entries2[-1]
                    return {
                        "ok": False,
                        "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                        "error": (
                            f"Another process persisted a newer unresolved operation '{newest_disk2.get('operation')}' "
                            "on disk while verifying previous latch; verify ECU state and retry clear_unresolved_operation."
                        ),
                        "unresolved_operation": dict(newest_disk2),
                    }
                # Guard against TOCTOU corruption/tampering arriving between Phase 1 checks and Phase 2 commit:
                # if state was NOT corrupt in Phase 1 (so orphaned-worker checks were not run) and is corrupt now,
                # refuse to silently wipe the newly corrupt state.
                new_corrupt_err = arbiter._persist_failure_error or arbiter._state_corrupt_error
                if new_corrupt_err and not corrupt_err:
                    return {
                        "ok": False,
                        "error_code": "ERR_BUS_STATE_CORRUPT",
                        "error": (
                            f"Shared bus state became corrupt or tampered while verifying previous latch ({new_corrupt_err}); "
                            "verify all workers have exited and retry clear_unresolved_operation."
                        ),
                    }
                # Guard against TOCTOU race: if ANY newer active unresolved latch or in-flight marker arrived while we ran slow process checks,
                # refuse to wipe it without inspecting its live worker PID.
                live_entries = arbiter._merge_unresolved_entries(
                    [
                        *arbiter._unresolved_operations,
                        *(
                            [arbiter._unresolved_operation]
                            if isinstance(arbiter._unresolved_operation, dict) and arbiter._unresolved_operation.get("active")
                            else []
                        ),
                    ]
                )
                live_now = live_entries[-1] if live_entries else None
                new_unverified = [
                    e for e in live_entries if str(e.get("latch_nonce") or "") not in verified_nonces
                ]
                if new_unverified:
                    newest = new_unverified[-1]
                    return {
                        "ok": False,
                        "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                        "error": (
                            f"A newer unresolved operation '{newest.get('operation')}' was recorded while clearing the previous latch; "
                            "verify ECU state and retry clear_unresolved_operation."
                        ),
                        "unresolved_operation": dict(newest),
                    }
                # #02: Compare marker_id AND state_generation INDEPENDENTLY of old cur.active BEFORE clearing OS event or state!
                if isinstance(disk_inf2, dict) and disk_inf2.get("active"):
                    disk_inf_mid2 = str(disk_inf2.get("marker_id") or "").strip()
                    if disk_inf_mid2 != verified_inflight_id:
                        return {
                            "ok": False,
                            "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                            "error": (
                                f"A newer in-flight operation '{disk_inf2.get('operation')}' appeared on disk while clearing; "
                                "verify ECU state and retry clear_unresolved_operation."
                            ),
                            "unresolved_operation": dict(
                                arbiter._detect_orphaned_in_flight_locked(holds_os_mutex=True) or disk_inf2
                            ),
                        }
                raw_inf_now = (
                    dict(arbiter._in_flight_operation)
                    if isinstance(arbiter._in_flight_operation, dict) and arbiter._in_flight_operation.get("active")
                    else None
                )
                cur_inf_now = arbiter._detect_orphaned_in_flight_locked(holds_os_mutex=True)
                raw_inf_id = str((raw_inf_now or {}).get("marker_id") or "").strip()
                cur_inf_id = (
                    str((cur_inf_now.get("in_flight_operation") or {}).get("marker_id") or "").strip()
                    if isinstance(cur_inf_now, dict)
                    else ""
                )
                eff_inf_id = raw_inf_id or cur_inf_id
                if (raw_inf_now is not None or cur_inf_now is not None) and (
                    eff_inf_id != verified_inflight_id
                    or int(phase2_state_gen) != int(verified_state_generation)
                ):
                    return {
                        "ok": False,
                        "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                        "error": (
                            f"A newer or changed in-flight operation '{(cur_inf_now or raw_inf_now or {}).get('operation')}' "
                            "appeared while clearing; verify ECU state and retry clear_unresolved_operation."
                        ),
                        "unresolved_operation": dict(cur_inf_now or raw_inf_now or {}),
                    }
                if cur is not None and cur.get("active") and not cur.get("orphaned_in_flight") and live_now is None and cur_inf_now is None and raw_inf_now is None:
                    if arbiter._os_mutex.is_unresolved_signaled():
                        return {
                            "ok": False,
                            "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                            "error": (
                                "Previous unresolved operation was cleared by another process, but the OS kernel unresolved event "
                                "is still signaled (possible new unpersisted latch); verify all workers have exited and retry clear_unresolved_operation."
                            ),
                        }
                    return {"ok": True, "cleared": False, "note": "Already cleared by another process."}
                if not os_ev_signaled and arbiter._os_mutex.is_unresolved_signaled():
                    return {
                        "ok": False,
                        "error_code": "ERR_NEW_UNRESOLVED_OPERATION",
                        "error": (
                            "OS kernel unresolved event became signaled while verifying previous latch "
                            "(possible new unpersisted unresolved operation); verify all workers have exited and retry clear_unresolved_operation."
                        ),
                    }
                prev_unres = dict(arbiter._unresolved_operation) if isinstance(arbiter._unresolved_operation, dict) else None
                prev_unres_list = [dict(x) for x in arbiter._unresolved_operations]
                prev_inf = dict(arbiter._in_flight_operation) if isinstance(arbiter._in_flight_operation, dict) else None
                prev_corrupt = arbiter._state_corrupt_error
                prev_persist = arbiter._persist_failure_error
                prev_nonces = list(arbiter._cleared_latch_nonces)
                # Clear OS kernel unresolved event FIRST before mutating _cleared_latch_nonces or bus_state.json
                # so ERR_PERMISSION_DENIED leaves memory, nonces, and on-disk state completely intact.
                if not arbiter._os_mutex.clear_unresolved():
                    return {
                        "ok": False,
                        "error_code": "ERR_PERMISSION_DENIED",
                        "error": (
                            f"Access denied clearing OS kernel unresolved event '{arbiter._os_mutex._unresolved_event_name}'. "
                            "Only the owning user account or an Administrator can clear an active cross-session unresolved bus lock."
                        ),
                    }
                for rec_src in (cur, arbiter._unresolved_operation, *cur_list, *live_entries):
                    if isinstance(rec_src, dict):
                        n0 = str(rec_src.get("latch_nonce") or "")
                        if n0 and n0 not in arbiter._cleared_latch_nonces:
                            arbiter._cleared_latch_nonces.append(n0)
                        for pn in (rec_src.get("prior_nonces") or []):
                            ps = str(pn or "")
                            if ps and ps not in arbiter._cleared_latch_nonces:
                                arbiter._cleared_latch_nonces.append(ps)
                        for sd in (rec_src.get("stage_dirs") or []):
                            if sd and str(sd) not in stage_dirs_to_clean:
                                stage_dirs_to_clean.append(str(sd))
                arbiter._cleared_latch_nonces = arbiter._cleared_latch_nonces[-32:]
                arbiter._unresolved_operation = None
                arbiter._unresolved_operations = []
                arbiter._in_flight_operation = None
                arbiter._active_in_flight_marker_id = ""
                # #03: Do NOT clear _persist_failure_error before _write_shared_state confirms success!
                persisted = arbiter._write_shared_state(critical=False)
                if not persisted:
                    err_msg = arbiter._persist_failure_error or arbiter._state_corrupt_error
                    arbiter._unresolved_operation = prev_unres
                    arbiter._unresolved_operations = prev_unres_list
                    arbiter._in_flight_operation = prev_inf
                    arbiter._cleared_latch_nonces = prev_nonces
                    if not arbiter._state_corrupt_error:
                        arbiter._state_corrupt_error = prev_corrupt
                    if not arbiter._persist_failure_error:
                        arbiter._persist_failure_error = prev_persist
                    arbiter._os_mutex.signal_unresolved()
                    return {
                        "ok": False,
                        "error_code": "ERR_BUS_STATE_UNWRITABLE",
                        "error": err_msg,
                    }
                # Only clear _state_corrupt_error after confirmed successful write (_persist_failure_error already cleared by _write_shared_state).
                arbiter._state_corrupt_error = ""
    finally:
        arbiter._os_mutex.release(os_token_commit)
    cleanup_deferred_stage_dirs(stage_dirs_to_clean)
    return {
        "ok": True,
        "cleared": True,
        "previous_unresolved_operation": cur,
        "cleared_corrupt_state": bool(corrupt_err or prior_corrupt or os_ev_signaled),
    }
