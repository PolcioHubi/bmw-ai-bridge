"""Records one E-Sys batch run: which process may still be alive, and a log that states the same verdict as the reply."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def client_server_fields(
    *,
    client_pid: int | None,
    client_running: bool,
    use_server: bool,
    server_pid: int | None,
) -> dict[str, Any]:
    """Describes the thin E-Sys.bat client apart from the Batch Server, which goes on working after the client has ended."""
    return {
        "client_pid": client_pid,
        "client_process_left_running": client_running,
        "server_process_state": "NOT_USED" if not use_server else ("RUNNING" if server_pid else "UNKNOWN"),
        "server_pid": server_pid if use_server else None,
    }


def write_batch_log(log_file: Path, res: dict[str, Any], *, exit_code: int | None, stdout: str, stderr: str) -> None:
    """Writes the finished verdict `res`; a log that cannot be written is reported in `res` and never changes the verdict."""
    command_state = res.get("execution_state") or res.get("execution_outcome") or ("FINISHED" if res.get("ok") is True else "FAILED")
    try:
        log_file.write_text(
            f"COMMAND: {res.get('command')}\nTIMED_OUT: {bool(res.get('timed_out'))}\n"
            f"COMMAND_STATE: {command_state}\n"
            f"PROCESS_LEFT_RUNNING: {bool(res.get('process_left_running'))}\n"
            f"CLIENT: E-Sys.bat pid={res.get('client_pid')} left_running={res.get('client_process_left_running')}\n"
            f"SERVER: {res.get('server_process_state')} pid={res.get('server_pid')}\n"
            f"EXIT_CODE: {exit_code}\n"
            + (f"REASON: {res['error']}\n" if res.get("error") else "")
            + f"\n=== STDOUT ===\n{stdout}\n\n=== STDERR ===\n{stderr}\n",
            encoding="utf-8",
            errors="replace",
        )
    except OSError as log_err:
        res["log_write_error"] = f"{type(log_err).__name__}: {log_err}"
