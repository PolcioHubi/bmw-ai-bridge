"""Shared IPC, process lifecycle, log rotation, and bus-guard primitives for persistent BMW workers."""

from __future__ import annotations

import queue
import subprocess
import threading
from pathlib import Path
from typing import Any, Callable, TextIO

MAX_WORKER_LOG_BYTES = 5 * 1024 * 1024  # 5 MB rotation threshold


def rotate_log_if_large(path: Path, *, max_bytes: int = MAX_WORKER_LOG_BYTES) -> None:
    """Rotates a worker stderr log file to `<path>.1` when it exceeds `max_bytes`."""
    try:
        if path.exists() and path.stat().st_size > max_bytes:
            backup = path.with_suffix(path.suffix + ".1")
            path.replace(backup)
    except OSError:
        pass


def read_log_tail(path: Path, max_bytes: int = 4096) -> str:
    """Reads up to the last `max_bytes` of a UTF-8 log file safely."""
    try:
        if not path.exists():
            return ""
        size = path.stat().st_size
        with path.open("rb") as f:
            if size > max_bytes:
                f.seek(size - max_bytes)
            return f.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


def kill_process_tree(pid: int) -> bool:
    """Force-terminates a Windows process tree via `taskkill /T /F /PID`.

    Returns True ONLY when `taskkill` confirms exit code 0 for the full tree.
    """
    if not pid or pid <= 0:
        return False
    try:
        cp = subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(pid)],
            capture_output=True,
            timeout=5,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return bool(getattr(cp, "returncode", None) == 0)
    except Exception:
        return False


def terminate_and_reap_process(
    proc: subprocess.Popen[Any],
    *,
    kill_tree_fn: Callable[[int], Any] | None = None,
) -> dict[str, bool]:
    """Kills a live worker process tree with `taskkill` + `terminate`/`kill` fallback and always reaps it.

    Returns confirmed cleanup state: `tree_terminated` is True ONLY when BOTH full-tree kill
    returned True AND the parent process exited (`proc.poll() is not None`).
    """
    tree_kill_confirmed = False
    try:
        tree_res = (kill_tree_fn or kill_process_tree)(proc.pid)
        tree_kill_confirmed = tree_res is True
    except Exception:
        tree_kill_confirmed = False
    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass
    if proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=2.0)
        except Exception:
            pass
    parent_exited = proc.poll() is not None
    return {
        "tree_terminated": bool(tree_kill_confirmed and parent_exited),
        "tree_kill_confirmed": tree_kill_confirmed,
        "parent_exited": parent_exited,
    }


def close_proc_streams(proc: subprocess.Popen[str], stderr_f: TextIO | None = None) -> None:
    """Best-effort closes stdin, stdout, and optional stderr log file of an exited process."""
    for stream in (proc.stdin, proc.stdout):
        try:
            if stream is not None:
                stream.close()
        except Exception:
            pass
    if stderr_f is not None:
        try:
            stderr_f.close()
        except Exception:
            pass


def close_proc_streams_nonblocking(
    proc: subprocess.Popen[Any],
    stderr_f: TextIO | None = None,
    *,
    join_timeout_s: float = 0.05,
) -> bool:
    """Closes process pipes on a daemon thread with bounded join so inherited Windows pipe handles never deadlock.

    Returns True if all handles closed within `join_timeout_s`, False if closing remains deferred
    in the background daemon thread while a descendant still holds an inherited pipe handle.
    """
    streams = [s for s in (getattr(proc, "stdin", None), getattr(proc, "stdout", None), getattr(proc, "stderr", None), stderr_f) if s is not None]
    if not streams:
        return True

    def _closer() -> None:
        for st in streams:
            try:
                st.close()
            except Exception:
                pass

    t = threading.Thread(target=_closer, name="esys-nonblocking-pipe-close", daemon=True)
    t.start()
    t.join(timeout=max(0.0, float(join_timeout_s)))
    return not t.is_alive()


def stdout_pump(
    proc: subprocess.Popen[str],
    q: queue.Queue[str | None],
    detach_ev: threading.Event,
) -> None:
    """Drains worker stdout into a queue; switches to silent drain once detached so pipe buffers never deadlock."""
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if not detach_ev.is_set():
                q.put(line)
    except Exception:
        pass
    finally:
        if not detach_ev.is_set():
            q.put(None)


def schedule_detached_stdin_eof(
    proc: subprocess.Popen[str],
    writer_thread: threading.Thread,
    *,
    reader_thread: threading.Thread | None = None,
    stderr_file: TextIO | None = None,
    name: str = "detached-stdin-eof",
) -> threading.Thread:
    """Schedules a daemon cleanup thread for a worker detached while its stdin writer was still blocked.

    Waits for `writer_thread` to exit its blocked `write()`/`flush()` call, then safely closes ONLY
    `proc.stdin` (delivering clean EOF so the detached worker finishes its active command and exits
    naturally without being killed), drains remaining `proc.stdout` to EOF, and reaps without killing
    or clearing any UNKNOWN latch.
    """
    detached_stdin = getattr(proc, "stdin", None)
    detached_stdout = getattr(proc, "stdout", None)

    def _deferred_cleanup() -> None:
        try:
            writer_thread.join()
        except Exception:
            pass
        if detached_stdin is not None:
            try:
                if not getattr(detached_stdin, "closed", False):
                    detached_stdin.close()
            except Exception:
                pass
        if reader_thread is not None and reader_thread is not threading.current_thread():
            try:
                reader_thread.join()
            except Exception:
                pass
        if detached_stdout is not None:
            try:
                if not getattr(detached_stdout, "closed", False):
                    for _ in detached_stdout:
                        pass
            except Exception:
                pass
            try:
                if not getattr(detached_stdout, "closed", False):
                    detached_stdout.close()
            except Exception:
                pass
        try:
            if proc.poll() is None:
                proc.wait(timeout=5.0)
        except Exception:
            pass
        if stderr_file is not None:
            try:
                if proc.poll() is not None and not getattr(stderr_file, "closed", False):
                    stderr_file.close()
            except Exception:
                pass

    t = threading.Thread(target=_deferred_cleanup, daemon=True, name=name)
    t.start()
    return t


def make_unknown_state_result(
    error: str,
    *,
    process_name: str,
    pid: int | None = None,
    timed_out: bool = False,
    process_left_running: bool = True,
    parent_exited: bool | None = None,
    tree_terminated: bool | None = None,
) -> dict[str, Any]:
    """Single Source of Truth for ERR_EXECUTION_STATE_UNKNOWN worker IPC envelopes."""
    out: dict[str, Any] = {
        "ok": False,
        "execution_state": "UNKNOWN",
        "execution_outcome": "UNKNOWN",
        "unresolved": True,
        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
        "process_left_running": process_left_running,
        "pid": pid,
        "process_name": process_name,
        "error": error,
    }
    if timed_out:
        out["timed_out"] = True
    if parent_exited is not None:
        out["parent_exited"] = bool(parent_exited)
    if tree_terminated is not None:
        out["tree_terminated"] = bool(tree_terminated)
    return out


class BusGuardMixin:
    """Shared by-construction pre-live bus guard & post-call UNKNOWN auto-latch interface for all vehicle clients."""

    _pre_live_guard: Callable[[str, dict[str, Any]], None] | None
    _on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None

    def set_bus_guard(
        self,
        pre_live_guard: Callable[[str, dict[str, Any]], None] | None,
        on_unresolved_hook: Callable[[str, dict[str, Any], dict[str, Any]], None] | None,
    ) -> None:
        """Installs central by-construction pre-call unresolved-bus check and post-call auto-latch hooks."""
        self._pre_live_guard = pre_live_guard
        self._on_unresolved_hook = on_unresolved_hook

    @staticmethod
    def _is_unresolved_result(res: dict[str, Any]) -> bool:
        ec = str(res.get("error_code") or "").strip().upper()
        return (
            res.get("unresolved") is True
            or res.get("process_left_running") is True
            or res.get("detach_worker") is True
            or str(res.get("execution_state") or "").strip().upper() == "UNKNOWN"
            or str(res.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
            or ec in ("ERR_EXECUTION_STATE_UNKNOWN", "ERR_EDIABAS_RESULT_UNKNOWN")
        )
