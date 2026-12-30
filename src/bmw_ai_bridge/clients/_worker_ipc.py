"""Shared IPC, process lifecycle, log rotation, and bus-guard primitives for persistent BMW workers."""

from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, TextIO

from ..operation_outcome import is_unresolved_response, not_sent, unknown_reply
from ..worker_contract import (
    COMMANDS,
    ERR_HANDSHAKE_FAILED,
    HANDSHAKE_COMMAND,
    PROTOCOL_VERSION,
    WorkerAgreement,
    build_request,
    not_sent_reply,
    read_handshake,
    read_reply_line,
)

MAX_WORKER_LOG_BYTES = 5 * 1024 * 1024  # 5 MB rotation threshold

_requests_sent_lock = threading.Lock()
_requests_sent = 0


class WorkerNotStartedError(FileNotFoundError):
    """A native worker, or the runtime it needs, is not installed, so the request was never handed to it."""


def note_request_sent() -> None:
    """Counts one request about to leave for a native worker or the E-Sys CLI. Call it before the first byte goes out."""
    global _requests_sent
    with _requests_sent_lock:
        _requests_sent += 1


def requests_sent_count() -> int:
    """Requests handed over by this process so far; an unchanged value proves that nothing was sent in between."""
    with _requests_sent_lock:
        return _requests_sent


# Longest gap between the last freshness verdict and the first byte leaving. The writer thread enforces it with a plain clock
# compare: the checker itself takes locks that the waiting caller holds.
MAX_SEND_START_DELAY_S = 0.25
_MAX_SEND_ATTEMPTS = 3


class GuardedStdinWrite:
    """One worker request written on a daemon thread, and only right after `assert_fresh` approved it.

    A thread that gets to run too late writes nothing, and the measurements are judged again before the next attempt.
    `thread` stays available when the caller is interrupted, so a blocked writer can still be detached safely.
    """

    def __init__(
        self,
        write: Callable[[], None],
        *,
        name: str,
        assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
    ) -> None:
        self._write = write
        self._name = name
        self._assert_fresh = assert_fresh
        self._state_lock = threading.Lock()  # held only for the flag flips below, never while writing
        self._began = False
        self._abandoned = False
        self.thread: threading.Thread | None = None

    def abandon(self) -> bool:
        """Forbids a write that has not begun yet. True proves that no byte left; False means the write began."""
        with self._state_lock:
            self._abandoned = True
            return not self._began

    def _run(self, checked_mono: float) -> None:
        with self._state_lock:
            too_late = self._assert_fresh is not None and time.monotonic() - checked_mono > MAX_SEND_START_DELAY_S
            if self._abandoned or too_late:
                return
            self._began = True
        note_request_sent()
        self._write()

    def send(self, join_timeout_s: Callable[[], float]) -> dict[str, Any] | None:
        """Returns None once the write began (it may still be blocked), or a NOT_SENT reply when nothing left."""
        for _attempt in range(_MAX_SEND_ATTEMPTS):
            if self._assert_fresh is not None:
                stale = self._assert_fresh()
                if stale is not None:
                    return not_sent(stale)
            self.thread = threading.Thread(target=self._run, args=(time.monotonic(),), daemon=True, name=self._name)
            self.thread.start()
            self.thread.join(timeout=join_timeout_s())
            if self._began:
                return None
            if self.thread.is_alive():
                break
        if not self.abandon():
            return None
        return not_sent(
            blocked_by_safety=True,
            # Same code as a stale measurement, because a series of jobs has to stop here for the same reason.
            error_code="ERR_TELEMETRY_STALE",
            telemetry_failure_reason="send_delayed_after_final_check",
            error="The computer was too busy to send the command right after the last check; nothing was sent.",
        )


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
    **extra: Any,
) -> dict[str, Any]:
    """Single Source of Truth for ERR_EXECUTION_STATE_UNKNOWN worker IPC envelopes."""
    out = unknown_reply(error, process_left_running=process_left_running, pid=pid, process_name=process_name)
    if timed_out:
        out["timed_out"] = True
    if parent_exited is not None:
        out["parent_exited"] = bool(parent_exited)
    if tree_terminated is not None:
        out["tree_terminated"] = bool(tree_terminated)
    out.update(extra)
    return out


def unconfirmed_child_process_fields(
    *,
    parent_name: str,
    parent_pid: int | None,
    parent_exited: bool,
    child_name: str,
    child_pid: int | None = None,
) -> dict[str, Any]:
    """Process fields for a run whose worker started a child of its own and nobody confirmed that the whole tree ended.

    `process_name` and `pid` always describe one and the same process: the worker while it lives, otherwise the child, whose
    PID stays None unless the worker reported it. A None PID makes the latch reset look for the child by name.
    """
    return {
        "process_name": child_name if parent_exited else parent_name,
        "pid": child_pid if parent_exited else parent_pid,
        "parent_process_name": parent_name,
        "parent_pid": parent_pid,
        "child_process_name": child_name,
        "child_pid": child_pid,
    }


class WorkerHandshakeError(RuntimeError):
    """A worker process ended before it was ready, so no command that reaches the vehicle was handed to it."""


class WorkerHandshakeTimeout(WorkerHandshakeError, TimeoutError):
    """A worker process was not ready in time, so no command that reaches the vehicle was handed to it."""


# A worker answers `hello` at once. This much is for an old Java build, which starts PSdZ before it reads its first line.
HANDSHAKE_TIMEOUT_S = 60.0


def ask_starting_worker(
    proc: Any, q: queue.Queue[str | None], command: str, *, worker: str, deadline: float, version: int | None
) -> dict[str, Any]:
    """One question to a worker that has not run any vehicle command yet; `deadline` is a monotonic time.

    Only for commands without vehicle contact. They are not counted by `note_request_sent`: an unchanged count keeps proving
    that no operation left this process.
    """
    req_id = uuid.uuid4().hex[:12]
    request = build_request(worker, command, {}, request_id=req_id, protocol_version=version)
    try:
        proc.stdin.write(json.dumps(request) + "\n")
        proc.stdin.flush()
    except (OSError, ValueError) as exc:
        raise WorkerHandshakeError(f"The {worker} worker closed its input during start-up: {exc}") from exc
    exited = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WorkerHandshakeTimeout(f"The {worker} worker did not answer '{command}' in time")
        try:
            line = q.get(timeout=0.2 if exited else min(remaining, 1.0))
        except queue.Empty:
            if exited:
                line = None
            else:
                exited = proc.poll() is not None  # one more short wait for a line that was already on its way
                continue
        if line is None:
            raise WorkerHandshakeError(f"The {worker} worker exited ({proc.poll()}) during start-up")
        kind, msg = read_reply_line(worker, line, req_id)
        if kind == "reply":
            return msg


def negotiate_worker(proc: Any, q: queue.Queue[str | None], *, worker: str, deadline: float) -> WorkerAgreement:
    """Asks a freshly started worker which protocol versions and commands it knows; the question starts nothing in it."""
    deadline = min(deadline, time.monotonic() + HANDSHAKE_TIMEOUT_S)
    reply = ask_starting_worker(proc, q, HANDSHAKE_COMMAND, worker=worker, deadline=deadline, version=PROTOCOL_VERSION)
    return read_handshake(worker, reply)


class WorkerContractMixin:
    """Asks every worker process for its version once, before its first command, and refuses what the version does not allow."""

    _worker_name: str

    def _agreement_or_refusal(
        self,
        proc: Any,
        q: queue.Queue[str | None],
        cmd: str,
        *,
        deadline: float,
        live: bool,
        log_path: Path,
        drop_worker: Callable[[], Any],
        channel: str = "main",
    ) -> tuple[WorkerAgreement | None, dict[str, Any] | None]:
        """The agreement with this very process, or the NOT_SENT reply for the caller.

        An offline command gets the handshake error as an exception, because its caller may start a new worker and try again.
        """
        command_class = COMMANDS[self._worker_name].get(cmd, "mutating")
        if command_class == "lifecycle":
            return None, None
        known: dict[str, tuple[Any, WorkerAgreement]] = self.__dict__.setdefault("_worker_agreements", {})
        asked, agreement = known.get(channel, (None, None))
        if asked is not proc or agreement is None:
            try:
                agreement = negotiate_worker(proc, q, worker=self._worker_name, deadline=deadline)
            except WorkerHandshakeError as exc:
                # Only `hello` reached this process, so ending it cannot interrupt anything on the vehicle.
                drop_worker()
                tail = read_log_tail(log_path, 2048)[-800:]
                if live or command_class in ("live_read", "mutating"):
                    return None, not_sent_reply(ERR_HANDSHAKE_FAILED, f"{exc} before '{cmd}'. stderr={tail}")
                raise type(exc)(f"{exc} before '{cmd}'. stderr={tail}") from exc
            known[channel] = (proc, agreement)
        return agreement, agreement.refusal(cmd)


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
        return is_unresolved_response(res)
