from __future__ import annotations

from contextlib import contextmanager
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterator

from .win32_sync import _ensure_shared_state_dir_acl

_META_LOCK_TABLE_GUARD = threading.Lock()
_META_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _get_meta_thread_lock(lock_path: Path) -> threading.Lock:
    try:
        key = str(lock_path.resolve()).lower()
    except OSError:
        key = str(lock_path).lower()
    with _META_LOCK_TABLE_GUARD:
        lk = _META_THREAD_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _META_THREAD_LOCKS[key] = lk
        return lk


def meta_lock_path_for(state_file: Path) -> Path:
    """Returns the sibling metadata lock file path (independent of the long-held bus mutex)."""
    return state_file.with_suffix(".meta.lock")


@contextmanager
def cross_process_file_lock(
    lock_path: Path,
    *,
    timeout_s: float = 5.0,
    apply_acl: bool = False,
) -> Iterator[None]:
    """Short cross-thread AND cross-process advisory file lock for bus_state.json read-merge-write updates.

    Independent of the long-held vehicle bus mutex so concurrent UNKNOWN latches or in-flight markers
    serialize cleanly in milliseconds without blocking on a multi-minute TAL/flash operation.
    """
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    tlock = _get_meta_thread_lock(lock_path)
    rem_t = max(0.0, deadline - time.monotonic())
    if not tlock.acquire(timeout=rem_t):
        raise TimeoutError(f"Timed out acquiring in-process metadata lock for '{lock_path}' after {timeout_s:.1f}s.")
    fh: Any = None
    locked_os = False
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        if apply_acl:
            _apply_dir_acl(lock_path.parent)
        fh = lock_path.open("a+b")
        fd = fh.fileno()
        if sys.platform == "win32":
            import msvcrt

            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked_os = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out acquiring cross-process metadata file lock '{lock_path}' after {timeout_s:.1f}s."
                        )
                    time.sleep(0.005)
        else:  # pragma: no cover
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
                    locked_os = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            f"Timed out acquiring cross-process metadata file lock '{lock_path}' after {timeout_s:.1f}s."
                        )
                    time.sleep(0.005)
        yield
    finally:
        if fh is not None:
            try:
                if locked_os:
                    if sys.platform == "win32":
                        import msvcrt

                        try:
                            fh.seek(0)
                            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                        except OSError:
                            pass
                    else:  # pragma: no cover
                        import fcntl

                        try:
                            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined]
                        except OSError:
                            pass
            finally:
                try:
                    fh.close()
                except OSError:
                    pass
        tlock.release()


def _default_state_file() -> Path:
    """Returns host-wide shared bus state file (%PROGRAMDATA%\\bmw-ai-bridge\\bus_state.json on Windows) so all accounts/sessions share unresolved latches."""
    if sys.platform == "win32":
        base = (
            os.environ.get("PROGRAMDATA")
            or os.environ.get("ALLUSERSPROFILE")
            or os.environ.get("LOCALAPPDATA")
            or tempfile.gettempdir()
        )
    else:
        base = tempfile.gettempdir()
    return Path(base) / "bmw-ai-bridge" / "bus_state.json"


def _apply_dir_acl(directory: Path) -> None:
    pkg = sys.modules.get(__package__ or "")
    fn: Any = getattr(pkg, "_ensure_shared_state_dir_acl", _ensure_shared_state_dir_acl) if pkg is not None else _ensure_shared_state_dir_acl
    fn(directory)


def read_shared_state_file(
    state_file: Path,
    *,
    has_active_unresolved: bool,
) -> tuple[dict[str, Any] | None, str]:
    """Reads shared bus state FAIL-CLOSED.

    Returns (data, corrupt_error). A non-empty corrupt_error must overwrite sticky corruption state;
    an empty corrupt_error must NEVER clear an existing sticky corruption error.
    """
    try:
        if not state_file.exists():
            if has_active_unresolved:
                return (
                    None,
                    f"Shared bus state '{state_file}' was deleted externally while an unresolved bus latch was active.",
                )
            # Keep any existing sticky _state_corrupt_error intact (deleting a corrupt file must NOT unlock the bus!)
            return {}, ""
        text = ""
        for attempt in range(5):
            try:
                text = state_file.read_text(encoding="utf-8")
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02 * (attempt + 1))
        raw = json.loads(text)
        if not isinstance(raw, dict):
            return None, f"Shared bus state '{state_file}' has non-object JSON root."
        # Keep any existing sticky _state_corrupt_error intact (overwriting corrupt bus_state.json with '{}'
        # must NOT bypass clear_unresolved_operation(operator_verified_ecu_state=True), RT-6).
        return raw, ""
    except Exception as e:  # noqa: BLE001
        return None, f"Shared bus state '{state_file}' is corrupt or unreadable ({type(e).__name__}: {e})."


def build_shared_state_payload(
    *,
    esys_server_connection_open: bool,
    esys_server_session: dict[str, str],
    session_generation: int,
    unresolved_operation: dict[str, Any] | None,
    cleared_latch_nonces: list[str],
    unresolved_operations: list[dict[str, Any]] | None = None,
    in_flight_operation: dict[str, Any] | None = None,
) -> dict[str, Any]:
    unres_list = [dict(x) for x in (unresolved_operations or []) if isinstance(x, dict)][-32:]
    if not unres_list and isinstance(unresolved_operation, dict) and unresolved_operation.get("active"):
        unres_list = [dict(unresolved_operation)]
    return {
        "esys_server_connection_open": bool(esys_server_connection_open),
        "esys_server_session": dict(esys_server_session),
        "session_generation": int(session_generation),
        "unresolved_operation": dict(unresolved_operation) if unresolved_operation else None,
        "unresolved_operations": unres_list,
        "in_flight_operation": dict(in_flight_operation) if in_flight_operation else None,
        "cleared_latch_nonces": list(cleared_latch_nonces[-32:]),
        "updated_at": time.time(),
        "pid": os.getpid(),
    }


def write_shared_state_file(
    state_file: Path,
    payload: dict[str, Any],
    *,
    apply_acl: bool,
) -> tuple[bool, bool, str, Exception | None]:
    """Persists shared bus state atomically with Windows replace-retry.

    Returns (ok, acl_applied_now, error_msg, raw_exception).
    """
    tmp = state_file.with_suffix(f".tmp.{os.getpid()}.{threading.get_ident()}")
    acl_done = False
    try:
        state_file.parent.mkdir(parents=True, exist_ok=True)
        if apply_acl:
            _apply_dir_acl(state_file.parent)
            acl_done = True
        with tmp.open("w", encoding="utf-8") as tf:
            tf.write(json.dumps(payload, indent=2))
            tf.flush()
            try:
                os.fsync(tf.fileno())
            except OSError:
                pass
        last_replace_err: OSError | None = None
        for attempt in range(5):
            try:
                os.replace(tmp, state_file)
                last_replace_err = None
                break
            except PermissionError as pe:
                last_replace_err = pe
                if attempt < 4:
                    time.sleep(0.03 * (attempt + 1))
        if last_replace_err is not None:
            raise last_replace_err
        return True, acl_done, "", None
    except Exception as e:  # noqa: BLE001
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        msg = f"Failed to persist shared bus state to '{state_file}' ({type(e).__name__}: {e})."
        return False, acl_done, msg, e


def cleanup_deferred_stage_dirs(stage_dirs: list[str]) -> None:
    """Clean up deferred staging directories preserved for detached workers (strictly inside tempdir/bmw_verified_*)."""
    tmp_root = Path(tempfile.gettempdir()).resolve()
    for sd_raw in stage_dirs:
        try:
            sd_p = Path(sd_raw).resolve()
            if sd_p.is_relative_to(tmp_root) and sd_p.name.startswith("bmw_verified_") and sd_p.is_dir():
                shutil.rmtree(sd_p, ignore_errors=True)
        except OSError:
            pass


def merge_unresolved_entries(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicates active unresolved operation entries by latch_nonce while preserving order & stage_dirs."""
    merged: list[dict[str, Any]] = []
    by_nonce: dict[str, int] = {}
    for item in entries:
        if not isinstance(item, dict) or not item.get("active"):
            continue
        rec = dict(item)
        nonce = str(rec.get("latch_nonce") or "")
        if nonce and nonce in by_nonce:
            idx = by_nonce[nonce]
            existing = merged[idx]
            dirs = [str(x) for x in (existing.get("stage_dirs") or []) if x]
            for sd in (rec.get("stage_dirs") or []):
                if sd and str(sd) not in dirs:
                    dirs.append(str(sd))
            if dirs:
                existing["stage_dirs"] = dirs[-16:]
            continue
        if nonce:
            by_nonce[nonce] = len(merged)
        merged.append(rec)
    return merged[-32:]


def build_merged_unresolved_record(
    existing_entries: list[dict[str, Any]],
    *,
    operation: str,
    owner: str,
    eff_proc_name: str,
    logical_proc_name: str,
    clean_pid: int | None,
    pid_ct: int | None,
    vin: str,
    error_code: str,
    reason: str,
    stage_dir_path: str,
    prior_state_corrupt: bool,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Builds a new unresolved latch record while aggregating prior nonces, workers, and stage_dirs across all active entries."""
    prior_nonces: list[str] = []
    preserved_stage_dirs: list[str] = []
    prior_workers: list[dict[str, Any]] = []
    corrupt_flag = bool(prior_state_corrupt)
    existing_list = merge_unresolved_entries(existing_entries)
    for ex in existing_list:
        if ex.get("prior_state_corrupt"):
            corrupt_flag = True
        pn = str(ex.get("latch_nonce") or "")
        if pn and pn not in prior_nonces:
            prior_nonces.append(pn)
        for old_n in (ex.get("prior_nonces") or []):
            if old_n and str(old_n) not in prior_nonces:
                prior_nonces.append(str(old_n))
        for old_sd in (ex.get("stage_dirs") or []):
            if old_sd and str(old_sd) not in preserved_stage_dirs:
                preserved_stage_dirs.append(str(old_sd))
        for old_w in (ex.get("prior_workers") or []):
            if isinstance(old_w, dict) and isinstance(old_w.get("pid"), int) and old_w["pid"] > 0:
                if not any(w.get("pid") == old_w["pid"] for w in prior_workers):
                    prior_workers.append(dict(old_w))
        old_pid = ex.get("pid")
        if isinstance(old_pid, int) and old_pid > 0 and old_pid != clean_pid and old_pid != os.getpid():
            if not any(w.get("pid") == old_pid for w in prior_workers):
                prior_workers.append(
                    {
                        "pid": old_pid,
                        "pid_creation_time": ex.get("pid_creation_time"),
                        "process_name": str(ex.get("process_name") or ""),
                    }
                )
    if stage_dir_path and str(stage_dir_path) not in preserved_stage_dirs:
        preserved_stage_dirs.append(str(stage_dir_path))
    rec: dict[str, Any] = {
        "active": True,
        "latch_nonce": secrets.token_hex(12),
        "prior_nonces": prior_nonces[-16:],
        "operation": operation,
        "owner": owner,
        "process_name": eff_proc_name,
        "logical_process_name": logical_proc_name,
        "pid": clean_pid,
        "pid_creation_time": pid_ct,
        "vin": (vin or "").strip().upper(),
        "error_code": error_code,
        "reason": reason or f"Operation '{operation}' ended in UNKNOWN execution state.",
        "recorded_at": time.time(),
        "marked_by_pid": os.getpid(),
        **({"stage_dirs": preserved_stage_dirs[-16:]} if preserved_stage_dirs else {}),
        **({"prior_workers": prior_workers[-16:]} if prior_workers else {}),
        **({"prior_state_corrupt": True} if corrupt_flag else {}),
    }
    return rec, merge_unresolved_entries([*existing_list, rec])


def build_in_flight_record(
    *,
    owner: str,
    operation: str,
    plan_hash: str,
    vin: str,
    target_ip: str,
    interface: str,
    session_generation: int,
    pid: int,
    pid_creation_time: int | None,
    process_name: str,
    active_tal_id: str = "",
) -> dict[str, Any]:
    """Builds a durable on-disk in_flight_operation mutation marker record (B04)."""
    return {
        "active": True,
        "marker_id": secrets.token_hex(12),
        "owner": owner,
        "operation": operation,
        "plan_hash": (plan_hash or "").strip(),
        "vin": (vin or "").strip().upper(),
        "target_ip": (target_ip or "").strip(),
        "interface": (interface or "").strip().upper(),
        "session_generation": int(session_generation),
        "pid": int(pid),
        "pid_creation_time": int(pid_creation_time) if isinstance(pid_creation_time, int) else None,
        "process_name": str(process_name or ""),
        "started_at": time.time(),
        **({"active_tal_id": active_tal_id.strip()} if active_tal_id and active_tal_id.strip() else {}),
    }


def build_orphaned_in_flight_latch(
    inf: dict[str, Any],
    *,
    alive_status: bool | None,
    my_pid: int,
) -> dict[str, Any]:
    """Builds a synthetic UNKNOWN latch dict for an orphaned on-disk in_flight_operation (B04)."""
    mid = str(inf.get("marker_id") or "")
    inf_pid = inf.get("pid")
    inf_ct = inf.get("pid_creation_time")
    inf_proc = str(inf.get("process_name") or "")
    ext_pid = inf_pid if (isinstance(inf_pid, int) and inf_pid > 0 and inf_pid != my_pid) else None
    ext_ct = inf_ct if (ext_pid is not None and isinstance(inf_ct, int)) else None
    return {
        "active": True,
        "latch_nonce": f"inflight_{mid}" if mid else "inflight_orphan",
        "operation": str(inf.get("operation") or "in_flight_mutation"),
        "owner": str(inf.get("owner") or "unknown"),
        "process_name": inf_proc,
        "logical_process_name": inf_proc,
        "pid": ext_pid,
        "pid_creation_time": ext_ct,
        "vin": str(inf.get("vin") or ""),
        "target_ip": str(inf.get("target_ip") or ""),
        "plan_hash": str(inf.get("plan_hash") or ""),
        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
        "reason": (
            f"Orphaned in-flight mutation '{inf.get('operation')}' "
            f"(owner={inf.get('owner')}, plan_hash={inf.get('plan_hash') or 'none'}, pid={inf_pid}) "
            "was found on disk after host/process crash without completion. "
            "Verify ECU state before clearing via vehicle_safety_preflight("
            "action='clear_unresolved_bus_state', operator_verified_ecu_state=True)."
        ),
        "orphaned_in_flight": True,
        "in_flight_operation": dict(inf),
        "process_alive": alive_status,
    }
