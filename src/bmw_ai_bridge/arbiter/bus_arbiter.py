from __future__ import annotations

import math
import os
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Literal

from .latch_reset import (
    clear_unresolved_operation as _clear_unresolved_operation_impl,
)
from .latch_reset import (
    detect_orphaned_in_flight_locked as _detect_orphaned_in_flight_locked_impl,
)
from .latch_reset import (
    make_abandoned_latch as _make_abandoned_latch_impl,
)
from .processes import (
    _get_process_creation_time,
    _get_process_image_name,
    _is_pid_alive,
    detect_external_bus_state,
)
from .processes import (
    _has_live_esys_java_process as _has_live_esys_java_process,
)
from .processes import (
    _has_live_process_by_name as _has_live_process_by_name,
)
from .processes import (
    _has_orphaned_process_by_name as _has_orphaned_process_by_name,
)
from .state_store import (
    _default_state_file,
    build_in_flight_record,
    build_merged_unresolved_record,
    build_shared_state_payload,
    cross_process_file_lock,
    merge_unresolved_entries,
    meta_lock_path_for,
    read_shared_state_file,
    write_shared_state_file,
)
from .telemetry_context import (
    drop_samples,
    has_unproven_dual_dme_zero,
    interface_family,
    is_unproven_dual_dme_zero,
)
from .win32_sync import _DEFAULT_MUTEX_NAME, _CrossProcessBusMutex

BusOwner = Literal["none", "esys", "ista_operation", "ediabas"]


def _pkg_fn(name: str, default: Any) -> Any:
    pkg = sys.modules.get(__package__ or "")
    return getattr(pkg, name, default) if pkg is not None else default


@dataclass
class BusLease:
    owner: BusOwner
    operation: str
    acquired_at: float
    thread_id: int
    interface: str = "ENET"
    target_ip: str = ""
    vin: str = ""


class BusConflictError(RuntimeError):
    """Raised when two BMW engines or processes attempt to use the vehicle bus simultaneously, or when an unresolved operation is still active."""


class UnresolvedExecutionError(BusConflictError):
    """Raised by client pre-call guards when the vehicle bus is latched in an unresolved UNKNOWN execution state."""

    def __init__(
        self,
        message: str,
        *,
        latch: dict[str, Any] | None = None,
        result: dict[str, Any] | None = None,
        operation: str = "",
    ) -> None:
        super().__init__(message)
        self.latch: dict[str, Any] | None = dict(latch) if isinstance(latch, dict) else None
        self.result: dict[str, Any] | None = dict(result) if isinstance(result, dict) else None
        self.operation: str = operation


class VehicleBusArbiter:
    """Exclusive cross-thread AND cross-process ENET / ICOM / D-CAN lease manager.

    Prevents E-Sys PSdZ, ISTA Operation, TestAutomation, EDIABAS, and multiple
    concurrent MCP server processes from colliding on the same vehicle gateway.
    Uses a Windows Named Mutex (or POSIX flock) plus a shared state file for
    persistent E-Sys Batch Server sessions and unresolved timed-out operations.
    """

    def __init__(
        self,
        *,
        mutex_name: str | None = None,
        state_file: Path | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._lease: BusLease | None = None
        self._last_vehicle: dict[str, Any] = {}
        self._known_dual_dme_vins: set[str] = set()
        self._esys_server_connection_open: bool = False
        self._esys_server_session: dict[str, str] = {}
        self._session_generation: int = 0
        self._state_generation: int = 0
        self._unresolved_operation: dict[str, Any] | None = None
        self._unresolved_operations: list[dict[str, Any]] = []
        self._in_flight_operation: dict[str, Any] | None = None
        self._active_in_flight_marker_id: str = ""
        self._cleared_latch_nonces: list[str] = []
        self._cleared_in_flight_marker_ids: list[str] = []
        self._last_in_flight_clear_error: str = ""
        self._acl_applied: bool = False
        self._state_corrupt_error: str = ""
        # Sticky error set whenever _write_shared_state fails (NEVER cleared by reading an older valid JSON file!)
        self._persist_failure_error: str = ""
        # In-process registry of detached workers (pid -> (process_name, creation_time)) so corrupt/kernel resets cannot ignore them
        self._known_detached_workers: dict[int, tuple[str, int | None]] = {}
        self._mutex_name = _DEFAULT_MUTEX_NAME if mutex_name is None else mutex_name
        default_state_fn = _pkg_fn("_default_state_file", _default_state_file)
        self._state_file = Path(state_file) if state_file is not None else Path(default_state_fn())
        self._meta_lock_file = meta_lock_path_for(self._state_file)
        self._os_mutex = _CrossProcessBusMutex(
            self._mutex_name,
            lock_path=self._state_file.with_suffix(".lock"),
        )
        self._sync_from_disk()

    @contextmanager
    def _meta_locked(self, *, timeout_s: float = 5.0) -> Iterator[None]:
        """Short cross-process metadata file lock independent of the long-held OS bus mutex (always acquired AFTER self._lock)."""
        with cross_process_file_lock(
            self._meta_lock_file,
            timeout_s=timeout_s,
            apply_acl=not self._acl_applied,
        ):
            yield

    def _make_abandoned_latch(self, *, vin: str = "", reason: str = "") -> dict[str, Any]:
        return _make_abandoned_latch_impl(self, vin=vin, reason=reason)

    def _read_shared_state(self) -> dict[str, Any] | None:
        """Reads shared bus state FAIL-CLOSED: corrupt/unreadable or externally deleted latched state sets sticky _state_corrupt_error."""
        has_active = bool(
            (self._unresolved_operation and self._unresolved_operation.get("active"))
            or any(isinstance(u, dict) and u.get("active") for u in self._unresolved_operations)
            or (self._in_flight_operation and self._in_flight_operation.get("active"))
        )
        data, err = read_shared_state_file(self._state_file, has_active_unresolved=has_active)
        if err:
            self._state_corrupt_error = err
        return data

    def _read_independent_disk_snapshot(self) -> tuple[dict[str, Any] | None, str]:
        """Reads bus_state.json independently of _persist_failure_error for reset/merge safety (#03)."""
        has_active = bool(
            (self._unresolved_operation and self._unresolved_operation.get("active"))
            or any(isinstance(u, dict) and u.get("active") for u in self._unresolved_operations)
            or (self._in_flight_operation and self._in_flight_operation.get("active"))
        )
        data, err = read_shared_state_file(self._state_file, has_active_unresolved=has_active)
        if err:
            self._state_corrupt_error = err
        return data, err

    def _sync_union_from_disk_for_reset(
        self,
    ) -> tuple[dict[str, Any] | None, str, list[dict[str, Any]], dict[str, Any] | None, int]:
        """Under lock during reset, reads disk independently even when _persist_failure_error is set (#03).

        Unions local + disk unresolved_operations so a peer process's newly persisted latch is never lost,
        preserves _persist_failure_error until a confirmed write succeeds, and returns:
        (disk_data, disk_err, newly_discovered_disk_entries, disk_in_flight, effective_state_generation).
        """
        if not self._persist_failure_error:
            self._sync_from_disk()
            cur_inf = (
                dict(self._in_flight_operation)
                if isinstance(self._in_flight_operation, dict) and self._in_flight_operation.get("active")
                else None
            )
            return None, self._state_corrupt_error, [], cur_inf, int(self._state_generation)

        data, err = self._read_independent_disk_snapshot()
        if err or data is None or not data:
            cur_inf = (
                dict(self._in_flight_operation)
                if isinstance(self._in_flight_operation, dict) and self._in_flight_operation.get("active")
                else None
            )
            return data, err, [], cur_inf, int(self._state_generation)

        disk_gen = data.get("state_generation")
        if isinstance(disk_gen, int) and not isinstance(disk_gen, bool):
            self._state_generation = max(self._state_generation, int(disk_gen))

        raw_cleared = data.get("cleared_latch_nonces")
        if isinstance(raw_cleared, list):
            for cn in raw_cleared:
                if cn and str(cn) not in self._cleared_latch_nonces:
                    self._cleared_latch_nonces.append(str(cn))
            self._cleared_latch_nonces = self._cleared_latch_nonces[-32:]

        raw_cleared_inf = data.get("cleared_in_flight_marker_ids")
        if isinstance(raw_cleared_inf, list):
            for cm in raw_cleared_inf:
                if cm and str(cm) not in self._cleared_in_flight_marker_ids:
                    self._cleared_in_flight_marker_ids.append(str(cm))
            self._cleared_in_flight_marker_ids = self._cleared_in_flight_marker_ids[-32:]

        local_entries = self._merge_unresolved_entries(
            [
                *self._unresolved_operations,
                *(
                    [self._unresolved_operation]
                    if isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active")
                    else []
                ),
            ]
        )
        local_nonces = {str(e.get("latch_nonce") or "") for e in local_entries if e.get("latch_nonce")}
        cleared_set = set(self._cleared_latch_nonces)

        disk_entries: list[dict[str, Any]] = []
        raw_list = data.get("unresolved_operations")
        if isinstance(raw_list, list):
            for entry in raw_list:
                if isinstance(entry, dict) and entry.get("active"):
                    disk_entries.append(dict(entry))
        unres = data.get("unresolved_operation")
        if isinstance(unres, dict) and unres.get("active"):
            disk_entries.append(dict(unres))
        merged_disk = self._merge_unresolved_entries(disk_entries)

        new_disk_entries = [
            dict(e)
            for e in merged_disk
            if str(e.get("latch_nonce") or "") not in local_nonces
            and str(e.get("latch_nonce") or "") not in cleared_set
        ]
        if merged_disk:
            unioned = self._merge_unresolved_entries([*local_entries, *merged_disk])
            self._unresolved_operations = unioned
            self._unresolved_operation = dict(unioned[-1])

        raw_disk_inf = data.get("in_flight_operation")
        disk_inf = (
            dict(raw_disk_inf)
            if isinstance(raw_disk_inf, dict) and raw_disk_inf.get("active")
            else None
        )
        if disk_inf is not None and not (isinstance(self._in_flight_operation, dict) and self._in_flight_operation.get("active")):
            self._in_flight_operation = dict(disk_inf)

        return data, "", new_disk_entries, disk_inf, int(self._state_generation)

    def _write_shared_state(self, *, critical: bool = False) -> bool:
        """Persists shared bus state atomically with Windows replace-retry; write failure sets sticky _persist_failure_error."""
        next_state_gen = int(self._state_generation) + 1
        payload = build_shared_state_payload(
            esys_server_connection_open=self._esys_server_connection_open,
            esys_server_session=self._esys_server_session,
            session_generation=self._session_generation,
            state_generation=next_state_gen,
            unresolved_operation=self._unresolved_operation,
            unresolved_operations=self._unresolved_operations,
            in_flight_operation=self._in_flight_operation,
            cleared_latch_nonces=self._cleared_latch_nonces,
            cleared_in_flight_marker_ids=self._cleared_in_flight_marker_ids,
        )
        ok, acl_done, err_msg, raw_exc = write_shared_state_file(
            self._state_file,
            payload,
            apply_acl=not self._acl_applied,
            require_fsync=True,
        )
        if acl_done:
            self._acl_applied = True
        if ok:
            self._state_generation = next_state_gen
            self._persist_failure_error = ""
            return True
        self._persist_failure_error = err_msg
        self._state_corrupt_error = err_msg
        if critical:
            raise BusConflictError(err_msg) from raw_exc
        return False

    @staticmethod
    def _merge_unresolved_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return merge_unresolved_entries(entries)

    def _sync_from_disk(self) -> None:
        data = self._read_shared_state()
        if data is None or not data:
            return
        # After a failed write the disk is stale for our own latch, but it may hold a newer latch of another process.
        # Take the union: the next successful write must never drop either of them.
        if self._persist_failure_error:
            self._sync_union_from_disk_for_reset()
            return
        if "esys_server_connection_open" in data:
            self._esys_server_connection_open = bool(data.get("esys_server_connection_open"))
            sess = data.get("esys_server_session")
            self._esys_server_session = dict(sess) if (self._esys_server_connection_open and isinstance(sess, dict)) else {}
        if isinstance(data.get("session_generation"), int) and not isinstance(data.get("session_generation"), bool):
            self._session_generation = int(data["session_generation"])
        if isinstance(data.get("state_generation"), int) and not isinstance(data.get("state_generation"), bool):
            self._state_generation = max(self._state_generation, int(data["state_generation"]))
        raw_cleared = data.get("cleared_latch_nonces")
        disk_cleared_set: set[str] = {str(x) for x in raw_cleared if x} if isinstance(raw_cleared, list) else set()
        if data.get("cleared_latch_nonce"):
            disk_cleared_set.add(str(data.get("cleared_latch_nonce")))
        if disk_cleared_set:
            for cn in disk_cleared_set:
                if cn not in self._cleared_latch_nonces:
                    self._cleared_latch_nonces.append(cn)
            self._cleared_latch_nonces = self._cleared_latch_nonces[-32:]
        raw_cleared_inf = data.get("cleared_in_flight_marker_ids")
        if isinstance(raw_cleared_inf, list):
            for cm in raw_cleared_inf:
                if cm and str(cm) not in self._cleared_in_flight_marker_ids:
                    self._cleared_in_flight_marker_ids.append(str(cm))
            self._cleared_in_flight_marker_ids = self._cleared_in_flight_marker_ids[-32:]
        if "in_flight_operation" in data:
            raw_inf = data.get("in_flight_operation")
            if isinstance(raw_inf, dict) and raw_inf.get("active"):
                self._in_flight_operation = dict(raw_inf)
            else:
                self._in_flight_operation = None
        if "unresolved_operations" in data or "unresolved_operation" in data:
            disk_entries: list[dict[str, Any]] = []
            raw_list = data.get("unresolved_operations")
            if isinstance(raw_list, list):
                for entry in raw_list:
                    if isinstance(entry, dict) and entry.get("active"):
                        disk_entries.append(dict(entry))
            unres = data.get("unresolved_operation")
            if isinstance(unres, dict) and unres.get("active"):
                disk_entries.append(dict(unres))
            merged_disk = self._merge_unresolved_entries(disk_entries)
            if merged_disk:
                self._unresolved_operations = merged_disk
                self._unresolved_operation = dict(merged_disk[-1])
            else:
                # Never allow silent external JSON tampering to clear an active in-memory unresolved latch without matching clear nonce!
                cur_nonces: set[str] = set()
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    cn0 = str(self._unresolved_operation.get("latch_nonce") or "")
                    if cn0:
                        cur_nonces.add(cn0)
                for u_mem in self._unresolved_operations:
                    if isinstance(u_mem, dict) and u_mem.get("active"):
                        cnm = str(u_mem.get("latch_nonce") or "")
                        if cnm:
                            cur_nonces.add(cnm)
                unexplained = {n for n in cur_nonces if n not in disk_cleared_set}
                if unexplained:
                    self._state_corrupt_error = (
                        f"Shared bus state '{self._state_file}' had unresolved_operation cleared externally without a valid arbiter clear nonce."
                    )
                else:
                    if cur_nonces and cur_nonces.issubset(disk_cleared_set):
                        # Legitimate cross-process clear_unresolved_operation with matching clear nonce clears prior tamper error
                        self._state_corrupt_error = ""
                    self._unresolved_operation = None
                    self._unresolved_operations = []
                    self._os_mutex.release_if_unsignaled()

    def _detect_orphaned_in_flight_locked(self, *, holds_os_mutex: bool = False) -> dict[str, Any] | None:
        """Returns a fail-closed UNKNOWN latch dict if disk holds an unowned/orphaned in_flight_operation (B04)."""
        return _detect_orphaned_in_flight_locked_impl(self, holds_os_mutex=holds_os_mutex)

    def begin_in_flight_operation(
        self,
        *,
        owner: BusOwner,
        operation: str,
        plan_hash: str,
        vin: str = "",
        target_ip: str = "",
        interface: str = "",
        active_tal_id: str = "",
        worker_pid: int | None = None,
        worker_create_time: int | None = None,
        worker_process_name: str = "",
    ) -> dict[str, Any]:
        """Atomically persists a durable in_flight_operation marker on disk BEFORE sending any live write (B04, #01)."""
        with self._lock:
            try:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    if self._persist_failure_error or self._state_corrupt_error:
                        err_detail = self._persist_failure_error or self._state_corrupt_error
                        raise BusConflictError(f"Refusing to start live write while bus state is fail-closed: {err_detail}")
                    if self._unresolved_operation and self._unresolved_operation.get("active"):
                        raise BusConflictError(
                            f"Refusing to start live write while unresolved operation '{self._unresolved_operation.get('operation')}' is active."
                        )
                    if self._os_mutex.is_unresolved_signaled():
                        raise BusConflictError("Refusing to start live write while OS kernel unresolved latch is active.")
                    orphan = self._detect_orphaned_in_flight_locked(holds_os_mutex=True)
                    if orphan is not None:
                        raise BusConflictError(str(orphan.get("reason") or "Orphaned in-flight operation exists on disk."))
                    my_pid = os.getpid()
                    ct_raw = _pkg_fn("_get_process_creation_time", _get_process_creation_time)(my_pid)
                    img_raw = _pkg_fn("_get_process_image_name", _get_process_image_name)(my_pid)
                    rec = build_in_flight_record(
                        owner=owner,
                        operation=operation,
                        plan_hash=plan_hash,
                        vin=vin,
                        target_ip=target_ip,
                        interface=interface,
                        session_generation=self._session_generation,
                        host_pid=my_pid,
                        host_create_time=ct_raw if isinstance(ct_raw, int) else None,
                        host_process_name=str(img_raw) if img_raw else "",
                        worker_pid=worker_pid,
                        worker_create_time=worker_create_time,
                        worker_process_name=worker_process_name,
                        active_tal_id=active_tal_id,
                    )
                    marker_id = str(rec["marker_id"])
                    prev_inf, prev_mid = self._in_flight_operation, self._active_in_flight_marker_id
                    self._in_flight_operation = rec
                    self._active_in_flight_marker_id = marker_id
                    try:
                        self._write_shared_state(critical=True)
                    except BaseException:
                        self._in_flight_operation, self._active_in_flight_marker_id = prev_inf, prev_mid
                        raise
                    return dict(rec)
            except (OSError, TimeoutError) as lk_err:
                msg = f"Failed to acquire metadata lock for in-flight mutation marker: {lk_err}"
                self._persist_failure_error = msg
                self._state_corrupt_error = msg
                raise BusConflictError(msg) from lk_err

    def clear_in_flight_operation(self, *, marker_id: str) -> bool:
        """Atomically clears the durable in_flight_operation marker ONLY for a non-empty matching marker_id (#04).

        Returns True ONLY when the active marker matched `marker_id` and was cleared to disk, OR when
        `marker_id` is explicitly recorded in `cleared_in_flight_marker_ids` (confirmed prior completion).
        Returns False (never True) for empty, foreign, or unconfirmed missing markers.
        """
        mid = str(marker_id or "").strip()
        with self._lock:
            if not mid:
                self._last_in_flight_clear_error = (
                    "Refusing to clear in_flight_operation with empty marker_id."
                )
                return False
            try:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    if self._persist_failure_error or self._state_corrupt_error:
                        self._last_in_flight_clear_error = (
                            self._persist_failure_error or self._state_corrupt_error
                        )
                        return False
                    cur_inf = self._in_flight_operation
                    if isinstance(cur_inf, dict) and cur_inf.get("active"):
                        cur_mid = str(cur_inf.get("marker_id") or "").strip()
                        if cur_mid != mid:
                            self._last_in_flight_clear_error = (
                                f"Foreign marker_id '{mid}' does not match active in_flight_operation "
                                f"marker_id '{cur_mid or 'NONE'}'."
                            )
                            return False
                        prev_inf = self._in_flight_operation
                        prev_cleared_ids = list(self._cleared_in_flight_marker_ids)
                        self._in_flight_operation = None
                        if mid not in self._cleared_in_flight_marker_ids:
                            self._cleared_in_flight_marker_ids.append(mid)
                        self._cleared_in_flight_marker_ids = self._cleared_in_flight_marker_ids[-32:]
                        if not self._write_shared_state(critical=False):
                            self._in_flight_operation = prev_inf
                            self._cleared_in_flight_marker_ids = prev_cleared_ids
                            self._last_in_flight_clear_error = (
                                self._persist_failure_error or self._state_corrupt_error
                            )
                            return False
                        if self._active_in_flight_marker_id == mid:
                            self._active_in_flight_marker_id = ""
                        self._last_in_flight_clear_error = ""
                        return True
                    # No active in_flight_operation: distinguish confirmed prior completion from lack of proof (#04).
                    if mid in self._cleared_in_flight_marker_ids:
                        if self._active_in_flight_marker_id == mid:
                            self._active_in_flight_marker_id = ""
                        self._last_in_flight_clear_error = ""
                        return True
                    self._last_in_flight_clear_error = (
                        f"in_flight_operation marker '{mid}' is missing from arbiter state with no proof of prior completion."
                    )
                    return False
            except (OSError, TimeoutError) as lk_err:
                msg = f"Failed to acquire metadata lock to clear in-flight mutation marker: {lk_err}"
                self._persist_failure_error = msg
                self._state_corrupt_error = msg
                self._last_in_flight_clear_error = msg
                return False

    def release_active_in_flight_owner(self, marker_id: str) -> None:
        """Clears only in-memory owner ownership on crash/UNKNOWN so the on-disk in_flight_operation stays latched."""
        mid = str(marker_id or "")
        with self._lock:
            if mid and self._active_in_flight_marker_id == mid:
                self._active_in_flight_marker_id = ""

    def set_esys_server_connection(
        self,
        is_open: bool,
        *,
        vin: str = "",
        target_ip: str = "",
        interface: str = "",
        project: str = "",
        active_tal_id: str = "",
        expected_generation: int | None = None,
    ) -> bool:
        tid = threading.get_ident()
        with self._lock:
            already_holds_os_mutex = self._lease is not None and self._lease.thread_id == tid
        os_token = None
        if not already_holds_os_mutex:
            os_token = self._os_mutex.acquire(2.0)
        try:
            if isinstance(os_token, tuple) and os_token[0] == "win_abandoned":
                with self._lock:
                    with self._meta_locked(timeout_s=5.0):
                        self._sync_from_disk()
                        if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                            ab = self._make_abandoned_latch(vin=vin)
                            self._unresolved_operation = ab
                            self._unresolved_operations = self._merge_unresolved_entries([*self._unresolved_operations, ab])
                            self._os_mutex.signal_unresolved()
                            self._write_shared_state(critical=True)
                raise BusConflictError(
                    f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                    "Bus has been latched fail-closed; refusing to mutate E-Sys server session state until cleared."
                )
            with self._lock:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    if self._persist_failure_error or self._state_corrupt_error:
                        err_detail = self._persist_failure_error or self._state_corrupt_error
                        raise BusConflictError(
                            f"Refusing to mutate E-Sys server session state while bus state is fail-closed: {err_detail}"
                        )
                    if expected_generation is not None and self._session_generation != expected_generation:
                        # Stale background check (e.g. server_check) lost race to a newer server_open/server_close; do NOT overwrite!
                        return False
                    prev_open = self._esys_server_connection_open
                    prev_sess = dict(self._esys_server_session)
                    prev_gen = self._session_generation
                    self._esys_server_connection_open = bool(is_open)
                    if is_open:
                        self._esys_server_session = {
                            "vin": (vin or "").strip().upper(),
                            "target_ip": (target_ip or "").strip(),
                            "interface": (interface or "").strip().upper(),
                            "project": (project or "").strip(),
                            **({"active_tal_id": active_tal_id.strip()} if active_tal_id and active_tal_id.strip() else {}),
                        }
                    else:
                        self._esys_server_session = {}
                    self._session_generation = prev_gen + 1
                    try:
                        persisted = self._write_shared_state(critical=True)
                    except BaseException:
                        # Always roll back in-memory session state if atomic disk persistence fails so memory never diverges from disk
                        self._esys_server_connection_open = prev_open
                        self._esys_server_session = prev_sess
                        self._session_generation = prev_gen
                        raise
                    if not persisted:
                        self._esys_server_connection_open = prev_open
                        self._esys_server_session = prev_sess
                        self._session_generation = prev_gen
                        return False
                    return True
        finally:
            if os_token is not None:
                self._os_mutex.release(os_token)

    def get_esys_server_session_generation(self) -> int:
        with self._lock:
            self._sync_from_disk()
            return int(self._session_generation)

    def get_esys_server_session_snapshot(self) -> tuple[bool, str, str, int, str]:
        """Atomically returns (open, vin, ip, generation, active_tal_id) under a single lock + disk sync (B08)."""
        with self._lock:
            self._sync_from_disk()
            is_open = bool(self._esys_server_connection_open)
            sess = self._esys_server_session if is_open else {}
            vin = str(sess.get("vin") or "").strip().upper()
            ip = str(sess.get("target_ip") or "").strip()
            gen = int(self._session_generation)
            active_tal_id = str(sess.get("active_tal_id") or "").strip()
            if (
                not active_tal_id
                and is_open
                and isinstance(self._in_flight_operation, dict)
                and self._in_flight_operation.get("active")
                and str(self._in_flight_operation.get("owner") or "") == "esys"
            ):
                active_tal_id = str(
                    self._in_flight_operation.get("active_tal_id")
                    or self._in_flight_operation.get("plan_hash")
                    or ""
                ).strip()
            return (is_open, vin, ip, gen, active_tal_id)

    def clear_vehicle_context(self) -> None:
        """Clears cached vehicle identity and telemetry (e.g., before starting a new vehicle_connect attempt)."""
        with self._lock:
            self._last_vehicle.clear()

    def invalidate_measurements(self, *, voltage: bool = True, rpm: bool = True) -> None:
        """Drops cached voltage/RPM before they are measured again, so an aborted refresh leaves no older evidence.

        Vehicle identity, equipment knowledge and samples that are not being refreshed (speed, gear) keep their own time.
        """
        with self._lock:
            drop_samples(self._last_vehicle, voltage=voltage, rpm=rpm)

    def get_esys_server_session(self) -> dict[str, str]:
        with self._lock:
            self._sync_from_disk()
            return dict(self._esys_server_session) if self._esys_server_connection_open else {}

    def verify_state_writable(self) -> tuple[bool, str]:
        """Pre-flight writability check before starting any live mutating operation so bus latches can always be persisted."""
        with self._lock:
            try:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    if self._persist_failure_error or self._state_corrupt_error:
                        return False, self._persist_failure_error or self._state_corrupt_error
                    ok = self._write_shared_state(critical=False)
                    return ok, self._persist_failure_error or self._state_corrupt_error
            except (OSError, TimeoutError) as lk_err:
                msg = f"Failed to acquire metadata lock '{self._meta_lock_file}': {lk_err}"
                self._persist_failure_error = msg
                self._state_corrupt_error = msg
                return False, msg

    def register_detached_worker(
        self,
        pid: int | None,
        *,
        process_name: str = "",
        creation_time: int | None = None,
    ) -> None:
        """Records a detached worker PID so corrupt-state/kernel-event recovery never unlocks while it is still active."""
        if not isinstance(pid, int) or pid <= 0 or pid == os.getpid():
            return
        get_ct_fn = _pkg_fn("_get_process_creation_time", _get_process_creation_time)
        get_img_fn = _pkg_fn("_get_process_image_name", _get_process_image_name)
        ct_raw = creation_time if isinstance(creation_time, int) else get_ct_fn(pid)
        ct: int | None = ct_raw if isinstance(ct_raw, int) else None
        img_raw = get_img_fn(pid)
        img = str(img_raw) if img_raw else process_name
        with self._lock:
            self._known_detached_workers[pid] = (img, ct)

    def _check_known_detached_workers(self) -> tuple[bool | None, int | None, str]:
        """Checks whether any worker detached by this process is still running; prunes exited entries."""
        with self._lock:
            items = list(self._known_detached_workers.items())
        exited: list[int] = []
        is_alive_fn = _pkg_fn("_is_pid_alive", _is_pid_alive)
        for dpid, (dproc, dct) in items:
            alive = is_alive_fn(dpid, dproc, expected_creation_time=dct)
            if alive is True:
                return True, dpid, dproc
            if alive is None:
                return None, dpid, dproc
            exited.append(dpid)
        if exited:
            with self._lock:
                for dpid in exited:
                    self._known_detached_workers.pop(dpid, None)
        return False, None, ""

    def attach_unresolved_stage_dir(self, stage_dir_path: str) -> None:
        """Appends a deferred temp staging directory to an existing unresolved latch without overwriting pid/creation_time/nonce."""
        sd = (stage_dir_path or "").strip()
        if not sd:
            return
        with self._lock:
            try:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    if isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active"):
                        dirs = [str(x) for x in (self._unresolved_operation.get("stage_dirs") or []) if x]
                        if sd not in dirs:
                            dirs.append(sd)
                            self._unresolved_operation["stage_dirs"] = dirs[-16:]
                            if self._unresolved_operations:
                                self._unresolved_operations[-1]["stage_dirs"] = list(dirs[-16:])
                            self._write_shared_state(critical=False)
            except (OSError, TimeoutError) as lk_err:
                msg = f"Failed to acquire metadata lock to attach stage dir: {lk_err}"
                self._persist_failure_error = msg
                self._state_corrupt_error = msg

    def mark_unresolved_operation(
        self,
        *,
        operation: str,
        owner: str = "ista_operation",
        process_name: str = "TestAutomation.exe",
        pid: int | None = None,
        vin: str = "",
        error_code: str = "ERR_EXECUTION_STATE_UNKNOWN",
        reason: str = "",
        stage_dir_path: str = "",
    ) -> dict[str, Any]:
        """Persistently latches the vehicle bus after an indeterminate/timed-out operation (with exact Win32 process creation time).

        Uses the short independent cross-process metadata file lock (B05) and preserves ALL concurrent
        unresolved operations in `unresolved_operations` so parallel UNKNOWN reports never clobber each other.
        """
        clean_pid = int(pid) if isinstance(pid, int) and pid > 0 else None
        get_ct_fn = _pkg_fn("_get_process_creation_time", _get_process_creation_time)
        get_img_fn = _pkg_fn("_get_process_image_name", _get_process_image_name)
        pid_ct_raw = get_ct_fn(clean_pid) if clean_pid is not None else None
        pid_ct: int | None = pid_ct_raw if isinstance(pid_ct_raw, int) else None
        actual_img = get_img_fn(clean_pid) if clean_pid is not None else None
        eff_proc_name = str(actual_img) if actual_img else process_name
        host_pid_now = os.getpid()
        host_ct_raw = get_ct_fn(host_pid_now)
        host_ct: int | None = host_ct_raw if isinstance(host_ct_raw, int) else None
        # Signal kernel unresolved event IMMEDIATELY before acquiring metadata lock (B05)
        self._os_mutex.signal_unresolved()
        with self._lock:
            def _build_and_merge_locked() -> dict[str, Any]:
                existing = [
                    *self._unresolved_operations,
                    *(
                        [self._unresolved_operation]
                        if isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active")
                        else []
                    ),
                ]
                rec, merged_all = build_merged_unresolved_record(
                    existing,
                    operation=operation,
                    owner=owner,
                    eff_proc_name=eff_proc_name,
                    logical_proc_name=process_name,
                    clean_pid=clean_pid,
                    pid_ct=pid_ct,
                    vin=vin,
                    error_code=error_code,
                    reason=reason,
                    stage_dir_path=stage_dir_path,
                    prior_state_corrupt=bool(self._state_corrupt_error or self._persist_failure_error),
                    host_pid=host_pid_now,
                    host_create_time=host_ct,
                )
                self._unresolved_operations = merged_all
                self._unresolved_operation = rec
                if clean_pid is not None and clean_pid != os.getpid():
                    self._known_detached_workers[clean_pid] = (eff_proc_name, pid_ct)
                return rec

            try:
                with self._meta_locked(timeout_s=5.0):
                    self._sync_from_disk()
                    rec = _build_and_merge_locked()
                    persisted = self._write_shared_state(critical=False)
            except (OSError, TimeoutError) as lk_err:
                rec = _build_and_merge_locked()
                msg = f"Failed to acquire metadata lock '{self._meta_lock_file}' while persisting UNKNOWN latch: {lk_err}"
                self._persist_failure_error = msg
                self._state_corrupt_error = msg
                persisted = False
            out = dict(rec)
            out["persisted"] = persisted
            if not persisted:
                out["persist_error"] = self._persist_failure_error or self._state_corrupt_error
            return out

    def get_unresolved_operations(self) -> list[dict[str, Any]]:
        """Returns all active unresolved operations (including orphaned in-flight mutations) persisted on disk."""
        with self._lock:
            self._sync_from_disk()
            entries = self._merge_unresolved_entries(
                [
                    *self._unresolved_operations,
                    *(
                        [self._unresolved_operation]
                        if isinstance(self._unresolved_operation, dict) and self._unresolved_operation.get("active")
                        else []
                    ),
                ]
            )
            if not entries:
                orphan = self._detect_orphaned_in_flight_locked()
                if orphan is not None:
                    return [orphan]
            return [dict(e) for e in entries]

    def get_unresolved_operation(self) -> dict[str, Any] | None:
        with self._lock:
            self._sync_from_disk()
            if not self._unresolved_operation or not self._unresolved_operation.get("active"):
                orphan = self._detect_orphaned_in_flight_locked()
                if orphan is not None:
                    return orphan
                if self._os_mutex.is_unresolved_signaled():
                    return {
                        "active": True,
                        "operation": "kernel_unresolved_latch",
                        "owner": "unknown",
                        "error_code": "ERR_BUS_STATE_TAMPERED",
                        "reason": (
                            f"OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' is STILL signaled "
                            "even though disk bus_state.json has no active unresolved_operation."
                        ),
                        "process_alive": None,
                    }
                if self._state_corrupt_error or self._persist_failure_error:
                    return {
                        "active": True,
                        "operation": "corrupt_bus_state_latch",
                        "owner": "unknown",
                        "error_code": "ERR_BUS_STATE_CORRUPT",
                        "reason": self._state_corrupt_error or self._persist_failure_error,
                        "process_alive": None,
                    }
                return None
            rec = dict(self._unresolved_operation)
            if len(self._unresolved_operations) > 1:
                rec["unresolved_operations"] = [dict(u) for u in self._unresolved_operations]
        pid = rec.get("worker_pid") if "worker_pid" in rec else rec.get("pid")
        proc_name = str(rec.get("worker_process_name") or rec.get("process_name") or "")
        pid_ct = rec.get("worker_create_time") if "worker_create_time" in rec else rec.get("pid_creation_time")
        if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
            is_alive_fn = _pkg_fn("_is_pid_alive", _is_pid_alive)
            rec["process_alive"] = is_alive_fn(
                pid,
                proc_name,
                expected_creation_time=pid_ct if isinstance(pid_ct, int) and not isinstance(pid_ct, bool) else None,
            )
        else:
            rec["process_alive"] = None
        return rec

    def clear_unresolved_operation(self, *, operator_verified_ecu_state: bool = False) -> dict[str, Any]:
        """Clears an unresolved-operation bus latch ONLY after confirming the timed-out process has genuinely exited."""
        return _clear_unresolved_operation_impl(
            self,
            operator_verified_ecu_state=operator_verified_ecu_state,
        )

    @property
    def state_file(self) -> Path:
        return self._state_file

    def last_vehicle(self) -> dict[str, Any]:
        """Thread-safe snapshot of the last verified vehicle context (VIN, IP, telemetry)."""
        with self._lock:
            return dict(self._last_vehicle)

    @property
    def current_lease(self) -> BusLease | None:
        with self._lock:
            return self._lease

    @staticmethod
    def external_bus_state(exclude_esys_pids: set[int] | None = None) -> dict[str, Any]:
        """Tri-state external bus-holder detection: 'clear' | 'present' | 'unknown' (detection failure is NEVER 'clear').

        When `exclude_esys_pids` is supplied, only those exact managed Batch Server PID(s) (and their direct
        child JVM spawned by E-Sys.bat) are excluded; any parallel external E-Sys JVM still triggers 'present'.
        """
        return detect_external_bus_state(exclude_esys_pids=exclude_esys_pids)

    @staticmethod
    def detect_external_bus_holders() -> list[str]:
        """Advisory list of external BMW GUI/CLI processes that may hold ENET/ICOM (see external_bus_state for tri-state)."""
        procs = VehicleBusArbiter.external_bus_state().get("processes")
        return [str(p) for p in procs] if isinstance(procs, list) else []

    def status(self, *, check_external: bool = False) -> dict[str, object]:
        now_mono = time.monotonic()
        with self._lock:
            self._sync_from_disk()
            lease = self._lease
            lv = dict(self._last_vehicle)
            v_ts = lv.get("voltage_updated_mono")
            r_ts = lv.get("rpm_updated_mono")
            s_ts = lv.get("speed_updated_mono")
            gc_ts = lv.get("gear_conflict_updated_mono")
            u_ts = lv.get("updated_mono")
            if isinstance(v_ts, (int, float)):
                lv["voltage_age_s"] = round(max(0.0, now_mono - v_ts), 1)
            if isinstance(r_ts, (int, float)):
                lv["rpm_age_s"] = round(max(0.0, now_mono - r_ts), 1)
            if isinstance(s_ts, (int, float)):
                lv["speed_age_s"] = round(max(0.0, now_mono - s_ts), 1)
            if isinstance(gc_ts, (int, float)):
                lv["gear_conflict_age_s"] = round(max(0.0, now_mono - gc_ts), 1)
            if isinstance(u_ts, (int, float)):
                lv["age_s"] = round(max(0.0, now_mono - u_ts), 1)

            def _on_probe_abandoned() -> None:
                try:
                    with self._meta_locked(timeout_s=2.0):
                        self._sync_from_disk()
                        if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                            ab = self._make_abandoned_latch()
                            self._unresolved_operation = ab
                            self._unresolved_operations = self._merge_unresolved_entries([*self._unresolved_operations, ab])
                            self._write_shared_state(critical=False)
                except (OSError, TimeoutError):
                    pass

            cross_locked = False if lease is not None else self._os_mutex.probe_busy(on_abandoned=_on_probe_abandoned)
            eff_locked = (lease is not None) or cross_locked
            eff_unresolved: dict[str, Any] | None = (
                dict(self._unresolved_operation)
                if (self._unresolved_operation and self._unresolved_operation.get("active"))
                else None
            )
            if eff_unresolved is None:
                eff_unresolved = self._detect_orphaned_in_flight_locked()
            if eff_unresolved is None and self._os_mutex.is_unresolved_signaled():
                eff_unresolved = {
                    "active": True,
                    "operation": "kernel_unresolved_latch",
                    "owner": "unknown",
                    "error_code": "ERR_BUS_STATE_TAMPERED",
                    "reason": (
                        f"OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' is STILL signaled "
                        "even though disk bus_state.json has no active unresolved_operation."
                    ),
                }
            eff_corrupt = self._persist_failure_error or self._state_corrupt_error
            out: dict[str, object] = {
                "locked": eff_locked,
                "cross_process_locked": cross_locked,
                "mutex_name": self._mutex_name,
                "state_file": str(self._state_file),
                "esys_server_connection_open": self._esys_server_connection_open,
                "unresolved_operation": eff_unresolved,
                "unresolved_operations": [dict(u) for u in self._unresolved_operations],
                "in_flight_operation": dict(self._in_flight_operation) if self._in_flight_operation else None,
                "state_corrupt_error": eff_corrupt,
                "owner": lease.owner if lease else ("other_process" if cross_locked else "none"),
                "operation": lease.operation if lease else ("cross_process_os_mutex" if cross_locked else ""),
                "held_seconds": round(max(0.0, now_mono - lease.acquired_at), 2) if lease else 0.0,
                "interface": lease.interface if lease else "",
                "target_ip": lease.target_ip if lease else "",
                "vin": lease.vin if lease else "",
                "last_vehicle": lv,
            }
        ext_state = "not_checked"
        ext_error = ""
        ext_procs: list[str] = []
        if check_external:
            ext = self.external_bus_state()
            out["external_bus_state"] = ext
            ext_procs = [str(p) for p in (ext.get("processes") or [])]
            out["external_bmw_processes"] = ext_procs
            ext_state = str(ext.get("state") or "unknown")
            ext_error = str(ext.get("error") or "")
        out["external_process_detection_status"] = ext_state
        if ext_error:
            out["external_process_detection_error"] = ext_error

        # Compute bus_available + bus_unavailable_reasons without altering `locked` (mutex semantics) (#45)
        reasons: list[str] = []
        hard_blocked = False
        if eff_locked:
            hard_blocked = True
            reasons.append("bus_mutex_locked")
        if eff_corrupt:
            hard_blocked = True
            reasons.append(f"state_corrupt_error: {eff_corrupt}")
        if eff_unresolved:
            hard_blocked = True
            u_op = str(eff_unresolved.get("operation") or eff_unresolved.get("error_code") or "active")
            reasons.append(f"unresolved_operation: {u_op}")
        if out.get("esys_server_connection_open"):
            hard_blocked = True
            reasons.append("esys_server_session_open")
        if check_external:
            if ext_state == "present":
                hard_blocked = True
                reasons.append(f"external_bmw_processes_running: {', '.join(ext_procs) or 'detected'}")
            elif ext_state != "clear":
                reasons.append(f"external_process_detection_failed: {ext_error or ext_state}")
        bus_available: bool | None
        if hard_blocked:
            bus_available = False
        elif check_external and ext_state != "clear":
            bus_available = None
        else:
            bus_available = True
        out["bus_available"] = bus_available
        out["bus_unavailable_reasons"] = reasons
        return out

    def is_known_dual_dme(self, vin: str) -> bool:
        """Returns True if this exact 17-char VIN was previously confirmed as a dual-DME (Bank 1 + Bank 2) vehicle (#09)."""
        clean_vin = (vin or "").strip().upper()
        if len(clean_vin) != 17:
            return False
        with self._lock:
            return clean_vin in self._known_dual_dme_vins

    def record_vehicle_context(
        self,
        *,
        vin: str = "",
        interface: str = "",
        target_ip: str = "",
        voltage_v: float | None = None,
        voltage_min_v: float | None = None,
        voltage_max_v: float | None = None,
        rpm: float | None = None,
        rpm_conflict: str | None = None,
        rpm_conflict_measured_mono: float | None = None,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        gear_conflict: str | list[str] | tuple[str, ...] | None = None,
        voltage_measured_mono: float | None = None,
        rpm_measured_mono: float | None = None,
        speed_measured_mono: float | None = None,
        gear_measured_mono: float | None = None,
        gear_conflict_measured_mono: float | None = None,
        gear_conflict_source: str = "",
        rpm_bank1_measured_mono: float | None = None,
        rpm_bank2_measured_mono: float | None = None,
        series: str = "",
        mainseries: str = "",
        architecture: str = "",
        drivetrain: str = "",
        gateway_prg: str = "",
        discovered_ecus: dict[str, str] | None = None,
        has_egs: bool | None = None,
        dual_dme: bool | None = None,
        telemetry_source: str = "live_ediabas",
        reset_if_vin_missing: bool = False,
        clear_missing_telemetry: bool = False,
        clear_missing_voltage: bool | None = None,
        clear_missing_rpm: bool | None = None,
    ) -> None:
        now_mono = time.monotonic()
        now_wall = time.time()
        clean_gear_conflict: str | None = None
        if isinstance(gear_conflict, str):
            gc_s = gear_conflict.strip()
            clean_gear_conflict = gc_s if gc_s else None
        elif isinstance(gear_conflict, (list, tuple, set)):
            gc_toks = sorted({str(x).strip().upper() for x in gear_conflict if str(x).strip()})
            clean_gear_conflict = ",".join(gc_toks) if gc_toks else None
        clean_rpm_conflict: str | None = None
        if isinstance(rpm_conflict, str):
            rc_s = rpm_conflict.strip()
            clean_rpm_conflict = rc_s if rc_s else None
        with self._lock:
            clean_vin = (vin or "").strip().upper()
            prev_vin = str(self._last_vehicle.get("vin") or "").upper()
            prev_ip = str(self._last_vehicle.get("target_ip") or "").strip()
            new_ip = (target_ip or "").strip()

            prev_if_fam = interface_family(str(self._last_vehicle.get("interface") or ""))
            new_if_fam = interface_family(interface)

            # Prevent cross-vehicle context poisoning when VIN changes, blank VIN acquires a VIN, IP changes,
            # VIN-less call has blank-vs-non-blank IP mismatch or unverified telemetry against VIN-bound context,
            # transport family switches without matching VIN, or VIN read fails
            has_telemetry_update = (
                any(x is not None for x in (voltage_v, voltage_min_v, voltage_max_v, rpm, vehicle_speed_kmh))
                or bool(gear_position)
                or bool(clean_gear_conflict)
                or bool(clean_rpm_conflict)
            )
            vehicle_changed = (
                (bool(clean_vin) and bool(prev_vin) and clean_vin != prev_vin)
                or (bool(clean_vin) and not prev_vin and bool(self._last_vehicle))
                or (bool(new_ip) and bool(prev_ip) and new_ip.lower() != prev_ip.lower() and not clean_vin)
                or (
                    bool(prev_vin)
                    and not clean_vin
                    and (
                        new_ip.lower() != prev_ip.lower()
                        or (not new_ip and not prev_ip and has_telemetry_update)
                    )
                )
                or (bool(new_if_fam) and bool(prev_if_fam) and new_if_fam != prev_if_fam and (not clean_vin or clean_vin != prev_vin))
                or (reset_if_vin_missing and not clean_vin)
            )
            channel_changed = (bool(new_ip) and bool(prev_ip) and new_ip.lower() != prev_ip.lower()) or (
                bool(new_if_fam) and bool(prev_if_fam) and new_if_fam != prev_if_fam
            )
            if vehicle_changed:
                self._last_vehicle.clear()
            elif channel_changed:
                # Same VIN on another transport or address: the samples were read through the previous channel, so
                # keeping them would let the write gate compare them with an address they never came from.
                drop_samples(self._last_vehicle, voltage=True, rpm=True, speed=True, gear=True)

            def _valid_finite_num(val: float | None) -> float | None:
                if val is None or isinstance(val, bool):
                    return None
                try:
                    fv = float(val)
                except (TypeError, ValueError):
                    return None
                return fv if math.isfinite(fv) else None

            eff_v = _valid_finite_num(voltage_v)
            eff_v_min = _valid_finite_num(voltage_min_v)
            eff_v_max = _valid_finite_num(voltage_max_v)
            eff_rpm = _valid_finite_num(rpm)
            eff_spd = _valid_finite_num(vehicle_speed_kmh)

            if clean_vin:
                self._last_vehicle["vin"] = clean_vin
            if interface:
                self._last_vehicle["interface"] = interface
            if new_ip:
                self._last_vehicle["target_ip"] = new_ip
            elif new_if_fam and prev_if_fam and new_if_fam != prev_if_fam:
                # Interface family switched on the same VIN without a new target_ip (e.g. ENET -> DCAN or DCAN -> ENET autodetect):
                # clear the stale previous-interface target_ip so it cannot trigger false ip_mismatch write blocks.
                self._last_vehicle.pop("target_ip", None)
            if series:
                self._last_vehicle["series"] = series.strip().upper()
            if mainseries:
                self._last_vehicle["mainseries"] = mainseries.strip().upper()
            if architecture:
                self._last_vehicle["architecture"] = architecture.strip().upper()
            if drivetrain:
                self._last_vehicle["drivetrain"] = drivetrain.strip().lower()
            if gateway_prg:
                self._last_vehicle["gateway_prg"] = gateway_prg.strip().lower()
            if discovered_ecus is not None:
                self._last_vehicle["discovered_ecus"] = dict(discovered_ecus)
            if has_egs is not None:
                self._last_vehicle["has_egs"] = bool(has_egs)
            confirmed_dual_dme = bool(
                dual_dme is True
                or (drivetrain or "").strip().lower() == "dual_dme"
                or (isinstance(discovered_ecus, dict) and any(k in discovered_ecus for k in ("g_motor2", "d_motor2")))
            )
            eff_vin_for_dme = clean_vin or str(self._last_vehicle.get("vin") or "").strip().upper()
            if confirmed_dual_dme:
                if len(eff_vin_for_dme) == 17:
                    self._known_dual_dme_vins.add(eff_vin_for_dme)
                self._last_vehicle["dual_dme"] = True
            elif len(eff_vin_for_dme) == 17 and eff_vin_for_dme in self._known_dual_dme_vins:
                self._last_vehicle["dual_dme"] = True
            elif dual_dme is False:
                self._last_vehicle["dual_dme"] = False

            def _eff_mono(measured: float | None) -> float:
                m = _valid_finite_num(measured)
                return min(m, now_mono) if (m is not None and m >= 0.0) else now_mono

            eff_clear_v = clear_missing_telemetry if clear_missing_voltage is None else bool(clear_missing_voltage)
            eff_clear_rpm = clear_missing_telemetry if clear_missing_rpm is None else bool(clear_missing_rpm)
            v_pool = [x for x in (eff_v, eff_v_min, eff_v_max) if x is not None]
            if v_pool:
                self._last_vehicle["voltage_v"] = eff_v if eff_v is not None else min(v_pool)
                self._last_vehicle["voltage_min_v"] = min(v_pool)
                self._last_vehicle["voltage_max_v"] = max(v_pool)
                self._last_vehicle["voltage_updated_mono"] = _eff_mono(voltage_measured_mono)
                self._last_vehicle["voltage_source"] = (telemetry_source or "unknown").strip().lower()
            elif eff_clear_v:
                drop_samples(self._last_vehicle, voltage=True)
            if clean_rpm_conflict is not None:
                # Conflicting RPM readings: record conflict and clear any stale RPM until a new consistent reading (#07)
                self._last_vehicle["rpm_conflict"] = clean_rpm_conflict
                self._last_vehicle["rpm_conflict_updated_mono"] = _eff_mono(
                    rpm_conflict_measured_mono if rpm_conflict_measured_mono is not None else rpm_measured_mono
                )
                drop_samples(self._last_vehicle, rpm=True)
            elif eff_rpm is not None and self._last_vehicle.get("dual_dme") is True and is_unproven_dual_dme_zero(
                eff_rpm, rpm_bank1_measured_mono, rpm_bank2_measured_mono
            ):
                # One bank at zero says nothing about the other engine ECU: it neither replaces a zero that both banks
                # confirmed (which keeps its own age) nor lifts an rpm_conflict, and any other older sample is void.
                if (
                    eff_clear_rpm
                    or self._last_vehicle.get("rpm", 0.0) > 0.0
                    or has_unproven_dual_dme_zero(self._last_vehicle)
                ):
                    drop_samples(self._last_vehicle, rpm=True)
            elif eff_rpm is not None:
                rpm_ts_cands = [
                    m
                    for raw_m in (rpm_measured_mono, rpm_bank1_measured_mono, rpm_bank2_measured_mono)
                    if (m := _valid_finite_num(raw_m)) is not None and m >= 0.0
                ]
                eff_rpm_mono = min(min(rpm_ts_cands), now_mono) if rpm_ts_cands else now_mono
                self._last_vehicle["rpm"] = eff_rpm
                self._last_vehicle["rpm_updated_mono"] = eff_rpm_mono
                self._last_vehicle["rpm_source"] = (telemetry_source or "unknown").strip().lower()
                self._last_vehicle.pop("rpm_conflict", None)
                self._last_vehicle.pop("rpm_conflict_updated_mono", None)
                b1_m = _valid_finite_num(rpm_bank1_measured_mono)
                if b1_m is not None and b1_m >= 0.0:
                    self._last_vehicle["rpm_bank1_updated_mono"] = min(b1_m, now_mono)
                else:
                    self._last_vehicle.pop("rpm_bank1_updated_mono", None)
                b2_m = _valid_finite_num(rpm_bank2_measured_mono)
                if b2_m is not None and b2_m >= 0.0:
                    self._last_vehicle["rpm_bank2_updated_mono"] = min(b2_m, now_mono)
                else:
                    self._last_vehicle.pop("rpm_bank2_updated_mono", None)
            elif eff_clear_rpm:
                drop_samples(self._last_vehicle, rpm=True)
            if eff_spd is not None:
                self._last_vehicle["vehicle_speed_kmh"] = eff_spd
                self._last_vehicle["speed_updated_mono"] = _eff_mono(speed_measured_mono)
                self._last_vehicle["speed_source"] = (telemetry_source or "unknown").strip().lower()
            elif clear_missing_telemetry:
                drop_samples(self._last_vehicle, speed=True)
            if clean_gear_conflict is not None:
                # Conflicting gear readings (e.g. P+D, N+R): store conflict and clear stale unambiguous gear (B01).
                self._last_vehicle["gear_conflict"] = clean_gear_conflict
                self._last_vehicle["gear_conflict_updated_mono"] = _eff_mono(
                    gear_conflict_measured_mono if gear_conflict_measured_mono is not None else gear_measured_mono
                )
                self._last_vehicle["gear_conflict_source"] = (gear_conflict_source or telemetry_source or "unknown").strip().lower()
                drop_samples(self._last_vehicle, gear=True)
            elif gear_position and gear_position.strip():
                # Only a fresh unambiguous gear_position clears an active gear_conflict (B01)!
                self._last_vehicle["gear_position"] = gear_position.strip().upper()
                self._last_vehicle["gear_updated_mono"] = _eff_mono(gear_measured_mono)
                self._last_vehicle["gear_source"] = (telemetry_source or "unknown").strip().lower()
                self._last_vehicle.pop("gear_conflict", None)
                self._last_vehicle.pop("gear_conflict_updated_mono", None)
                self._last_vehicle.pop("gear_conflict_source", None)
            elif clear_missing_telemetry:
                drop_samples(self._last_vehicle, gear=True)
            if self._last_vehicle.get("dual_dme") is True and has_unproven_dual_dme_zero(self._last_vehicle):
                # The second engine ECU became known only now; the zero stored earlier came from one bank.
                drop_samples(self._last_vehicle, rpm=True)
            self._last_vehicle["updated_mono"] = now_mono
            self._last_vehicle["updated_at"] = now_wall

    def get_fresh_context(
        self,
        *,
        vin: str = "",
        max_age_s: float = 300.0,
        voltage_max_age_s: float = 15.0,
        rpm_max_age_s: float = 15.0,
    ) -> dict[str, Any]:
        """Return fresh cached vehicle context with independent voltage/RPM/speed TTL and strict VIN binding."""
        with self._lock:
            ctx = dict(self._last_vehicle)
            now_mono = time.monotonic()
        if not ctx:
            return {}
        updated_mono = ctx.get("updated_mono")
        if not isinstance(updated_mono, (int, float)) or (now_mono - updated_mono) > max_age_s:
            return {}
        req_vin = (vin or "").strip().upper()
        ctx_vin = str(ctx.get("vin") or "").strip().upper()
        if req_vin and (not ctx_vin or ctx_vin != req_vin):
            return {}

        out: dict[str, Any] = {
            "vin": ctx_vin,
            "interface": ctx.get("interface", ""),
            "target_ip": ctx.get("target_ip", ""),
            "series": ctx.get("series", ""),
            "mainseries": ctx.get("mainseries", ""),
            "architecture": ctx.get("architecture", ""),
            "drivetrain": ctx.get("drivetrain", ""),
            "gateway_prg": ctx.get("gateway_prg", ""),
            "discovered_ecus": ctx.get("discovered_ecus", {}),
            "has_egs": ctx.get("has_egs"),
            "dual_dme": (
                True
                if (ctx.get("dual_dme") is True or (len(ctx_vin) == 17 and ctx_vin in self._known_dual_dme_vins))
                else ctx.get("dual_dme")
            ),
            "age_s": round(max(0.0, now_mono - updated_mono), 1),
        }
        v_mono = ctx.get("voltage_updated_mono")
        if isinstance(v_mono, (int, float)) and (now_mono - v_mono) <= voltage_max_age_s and "voltage_v" in ctx:
            out["voltage_v"] = ctx["voltage_v"]
            if "voltage_min_v" in ctx:
                out["voltage_min_v"] = ctx["voltage_min_v"]
            if "voltage_max_v" in ctx:
                out["voltage_max_v"] = ctx["voltage_max_v"]
            out["voltage_age_s"] = round(max(0.0, now_mono - v_mono), 1)
            out["voltage_source"] = ctx.get("voltage_source", "live_ediabas")
        rpm_monos = [
            float(ctx[k])
            for k in ("rpm_updated_mono", "rpm_bank1_updated_mono", "rpm_bank2_updated_mono")
            if isinstance(ctx.get(k), (int, float)) and not isinstance(ctx.get(k), bool)
        ]
        r_mono = min(rpm_monos) if rpm_monos else None
        if out["dual_dme"] is True and has_unproven_dual_dme_zero(ctx):
            r_mono = None
        if r_mono is not None and (now_mono - r_mono) <= rpm_max_age_s and "rpm" in ctx:
            out["rpm"] = ctx["rpm"]
            out["rpm_age_s"] = round(max(0.0, now_mono - r_mono), 1)
            out["rpm_source"] = ctx.get("rpm_source", "live_ediabas")
        if ctx.get("rpm_conflict"):
            out["rpm_conflict"] = str(ctx["rpm_conflict"])
            rc_mono = ctx.get("rpm_conflict_updated_mono")
            if isinstance(rc_mono, (int, float)):
                out["rpm_conflict_updated_mono"] = rc_mono
                out["rpm_conflict_age_s"] = round(max(0.0, now_mono - rc_mono), 1)
        s_mono = ctx.get("speed_updated_mono")
        if isinstance(s_mono, (int, float)) and (now_mono - s_mono) <= rpm_max_age_s and "vehicle_speed_kmh" in ctx:
            out["vehicle_speed_kmh"] = ctx["vehicle_speed_kmh"]
            out["speed_age_s"] = round(max(0.0, now_mono - s_mono), 1)
            out["speed_source"] = ctx.get("speed_source", "live_ediabas")
        g_mono = ctx.get("gear_updated_mono")
        if isinstance(g_mono, (int, float)) and (now_mono - g_mono) <= rpm_max_age_s and "gear_position" in ctx:
            out["gear_position"] = ctx["gear_position"]
            out["gear_age_s"] = round(max(0.0, now_mono - g_mono), 1)
            out["gear_source"] = ctx.get("gear_source", "live_ediabas")
        if ctx.get("gear_conflict"):
            out["gear_conflict"] = str(ctx["gear_conflict"])
            gc_mono = ctx.get("gear_conflict_updated_mono")
            if isinstance(gc_mono, (int, float)):
                out["gear_conflict_updated_mono"] = gc_mono
                out["gear_conflict_age_s"] = round(max(0.0, now_mono - gc_mono), 1)
            out["gear_conflict_source"] = ctx.get("gear_conflict_source", "live_ediabas")
        return out

    @contextmanager
    def acquire(
        self,
        owner: BusOwner,
        operation: str,
        *,
        interface: str = "ENET",
        target_ip: str = "",
        vin: str = "",
        use_esys_server: bool | None = None,
        emergency_abort: bool = False,
        timeout_s: float = 5.0,
    ) -> Iterator[BusLease]:
        deadline = time.monotonic() + max(0.0, timeout_s)
        tid = threading.get_ident()
        acquired: BusLease | None = None
        req_vin = (vin or "").strip().upper()
        req_ip = (target_ip or "").strip()

        def _check_esys_server_locked() -> None:
            if not self._esys_server_connection_open:
                return
            # Fail-closed: only explicit use_esys_server=True on owner=="esys" may share an open E-Sys Batch Server session!
            if owner != "esys" or use_esys_server is not True:
                raise BusConflictError(
                    "Vehicle bus held by persistent E-Sys Batch Server connection. "
                    "Call esys_ecu_advanced(batch_command='server_close') before opening a separate connection."
                )
            srv_vin = self._esys_server_session.get("vin", "")
            srv_ip = self._esys_server_session.get("target_ip", "")
            is_srv_mgmt = operation in (
                "esys_server_close",
                "esys_server_stop",
                "esys_server_reset_lock",
                "esys_server_abort_tal",
            )
            if not is_srv_mgmt:
                if not srv_vin and not srv_ip:
                    raise BusConflictError(
                        "Persistent E-Sys server session has no verified VIN or IP binding; close and re-open with explicit VIN/IP."
                    )
                if req_vin and not srv_vin:
                    raise BusConflictError(
                        f"Persistent E-Sys server session has no verified VIN binding, cannot run operation for VIN '{req_vin}'."
                    )
                if req_ip and not srv_ip:
                    raise BusConflictError(
                        f"Persistent E-Sys server session has no verified IP binding, cannot run operation for IP '{req_ip}'."
                    )
            if srv_vin and req_vin and srv_vin != req_vin:
                raise BusConflictError(
                    f"Persistent E-Sys server is connected to VIN '{srv_vin}', cannot run operation for VIN '{req_vin}'."
                )
            if srv_ip and req_ip and srv_ip != req_ip:
                raise BusConflictError(
                    f"Persistent E-Sys server is connected to IP '{srv_ip}', cannot run operation for IP '{req_ip}'."
                )

        # Emergency abort path: bypasses unresolved latch and existing E-Sys lease so operator can send -abortTalExecution,
        # BUT still requires an active tracked E-Sys server session matching the requested target (prevents aborting an untracked/foreign car!).
        if emergency_abort and owner == "esys" and use_esys_server is True:
            with self._lock:
                self._sync_from_disk()
                if not self._esys_server_connection_open:
                    raise BusConflictError(
                        "No active E-Sys Batch Server session is tracked by arbiter; refusing emergency TAL abort against an untracked/external server session."
                    )
                _check_esys_server_locked()
            abort_lease = BusLease(
                owner=owner,
                operation=operation,
                acquired_at=time.monotonic(),
                thread_id=tid,
                interface=interface,
                target_ip=target_ip,
                vin=vin,
            )
            yield abort_lease
            return

        # Step 1: Check same-thread reentrancy & acquire in-process lease first
        while True:
            with self._lock:
                self._sync_from_disk()
                if self._persist_failure_error or self._state_corrupt_error:
                    err_detail = self._persist_failure_error or self._state_corrupt_error
                    raise BusConflictError(
                        f"Vehicle bus fail-closed: {err_detail} "
                        "Verify no BMW tool is running and reset via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    u = self._unresolved_operation
                    pid_info = f" (PID {u.get('pid')})" if u.get("pid") else ""
                    raise BusConflictError(
                        f"Vehicle bus latched by unresolved operation '{u.get('operation')}' "
                        f"[{u.get('process_name') or u.get('owner')}{pid_info}, {u.get('error_code')}]. "
                        "Wait for the running operation to finish, verify ECU/fault state, then clear via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                orphan_pre = self._detect_orphaned_in_flight_locked()
                if orphan_pre is not None:
                    raise BusConflictError(
                        f"Vehicle bus latched by orphaned in-flight operation '{orphan_pre.get('operation')}' "
                        f"({orphan_pre.get('error_code')}). {orphan_pre.get('reason')}"
                    )
                if self._os_mutex.is_unresolved_signaled():
                    raise BusConflictError(
                        f"Vehicle bus latched by OS kernel unresolved event '{self._os_mutex._unresolved_event_name}' "
                        "(disk state cannot bypass an active kernel unresolved latch). "
                        "Verify ECU/fault state, then clear via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                _check_esys_server_locked()
                if self._lease is None:
                    acquired = BusLease(
                        owner=owner,
                        operation=operation,
                        acquired_at=time.monotonic(),
                        thread_id=tid,
                        interface=interface,
                        target_ip=target_ip,
                        vin=vin,
                    )
                    self._lease = acquired
                    break
                cur = self._lease
                if cur.thread_id == tid:
                    raise BusConflictError(
                        f"Reentrant vehicle bus acquisition on same thread: already owned by "
                        f"'{cur.owner}' ({cur.operation}), cannot also acquire '{owner}' ({operation})."
                    )
            if time.monotonic() >= deadline:
                raise BusConflictError(
                    f"Vehicle bus busy: owned by '{cur.owner}' ({cur.operation}) "
                    f"for {time.monotonic() - cur.acquired_at:.1f}s. Cannot acquire for '{owner}' ({operation})."
                )
            time.sleep(0.05)

        # Step 2: Acquire OS-level cross-process mutex so separate MCP server processes cannot collide
        os_token: Any = None
        try:
            rem = max(0.0, deadline - time.monotonic())
            os_token = self._os_mutex.acquire(rem)
            if isinstance(os_token, tuple) and os_token[0] == "win_abandoned":
                # Previous process died while holding OS bus mutex — sync first so we preserve any existing PID/E-Sys session!
                with self._lock:
                    with self._meta_locked(timeout_s=5.0):
                        self._sync_from_disk()
                        if not (self._unresolved_operation and self._unresolved_operation.get("active")):
                            ab_acq = self._make_abandoned_latch(vin=vin)
                            self._unresolved_operation = ab_acq
                            self._unresolved_operations = self._merge_unresolved_entries([*self._unresolved_operations, ab_acq])
                            self._os_mutex.signal_unresolved()
                            self._write_shared_state(critical=True)
                raise BusConflictError(
                    f"Previous process holding Windows bus mutex '{self._os_mutex.name}' terminated abnormally (WAIT_ABANDONED). "
                    "Bus has been latched fail-closed; verify ECU state and clear via "
                    "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                )
            # Re-sync shared disk state AFTER acquiring OS mutex in case another process updated unresolved/esys lock!
            with self._lock:
                self._sync_from_disk()
                if self._persist_failure_error or self._state_corrupt_error:
                    err_detail = self._persist_failure_error or self._state_corrupt_error
                    raise BusConflictError(
                        f"Vehicle bus fail-closed: {err_detail} "
                        "Verify no BMW tool is running and reset via "
                        "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
                    )
                if self._unresolved_operation and self._unresolved_operation.get("active"):
                    u = self._unresolved_operation
                    raise BusConflictError(
                        f"Vehicle bus latched by unresolved operation '{u.get('operation')}' "
                        f"({u.get('error_code')}). Verify ECU state before clearing."
                    )
                orphan_post = self._detect_orphaned_in_flight_locked(holds_os_mutex=True)
                if orphan_post is not None:
                    raise BusConflictError(
                        f"Vehicle bus latched by orphaned in-flight operation '{orphan_post.get('operation')}' "
                        f"({orphan_post.get('error_code')}). {orphan_post.get('reason')}"
                    )
                if self._os_mutex.is_unresolved_signaled():
                    raise BusConflictError(
                        f"Vehicle bus latched by OS kernel unresolved event '{self._os_mutex._unresolved_event_name}'. "
                        "Verify ECU state before clearing."
                    )
                _check_esys_server_locked()
            yield acquired
        finally:
            try:
                self._os_mutex.release(os_token)
            finally:
                with self._lock:
                    if self._lease is acquired:
                        self._lease = None
