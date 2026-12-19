from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from .win32_sync import _ensure_shared_state_dir_acl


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
) -> dict[str, Any]:
    return {
        "esys_server_connection_open": bool(esys_server_connection_open),
        "esys_server_session": dict(esys_server_session),
        "session_generation": int(session_generation),
        "unresolved_operation": dict(unresolved_operation) if unresolved_operation else None,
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
