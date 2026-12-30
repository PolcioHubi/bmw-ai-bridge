"""Wave 3B2 regression tests: B09 (deferred stdin EOF), B11 (ediabas_end UNKNOWN propagation), C13 (bounded TA config read)."""

from __future__ import annotations

import hashlib
import io
import json
import queue
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import BusConflictError
from bmw_ai_bridge.clients import esys_java_client as esys_java_mod
from bmw_ai_bridge.clients._worker_ipc import schedule_detached_stdin_eof
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista import client as ista_client_mod
from bmw_ai_bridge.clients.ista.client import (
    MAX_TA_CONFIG_BYTES,
    IstaDotNetClient,
    read_ta_config_bytes_bounded,
    read_ta_config_text_bounded,
)
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.tools.context import ServerContext


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "bridge_data"
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_Wave3B2_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / "bridge_data" / "bus_state.json")
    cfg.ensure_data_dirs()
    return cfg


class _BlockingStdin:
    """Fake stdin pipe that blocks `write()` until released, records EOF close, and checks no close-during-write race."""

    def __init__(self, *, block_write: bool = False) -> None:
        self.block_write = block_write
        self.write_started = threading.Event()
        self.release_write = threading.Event()
        self.write_finished = threading.Event()
        self.closed_event = threading.Event()
        self.closed = False
        self.closed_while_writing = False
        self.written: list[str] = []
        self._in_write = False
        self._lock = threading.Lock()

    def write(self, data: str) -> int:
        with self._lock:
            self._in_write = True
        self.write_started.set()
        if self.block_write:
            self.release_write.wait(timeout=5.0)
        with self._lock:
            if self.closed:
                self.closed_while_writing = True
                raise ValueError("I/O operation on closed file")
            self.written.append(data)
            self._in_write = False
        self.write_finished.set()
        return len(data)

    def flush(self) -> None:
        if self.closed:
            raise ValueError("I/O operation on closed file")

    def close(self) -> None:
        with self._lock:
            if self._in_write:
                self.closed_while_writing = True
            self.closed = True
        self.closed_event.set()


class _EofDrivenStdout:
    """Fake stdout iterator that emits trailing output only after stdin receives EOF, simulating natural worker exit."""

    def __init__(self, stdin_pipe: _BlockingStdin, trailing_lines: list[str] | None = None) -> None:
        self._stdin = stdin_pipe
        self._trailing = list(trailing_lines or ['{"ok":true,"note":"late_response"}\n'])
        self.drained_lines: list[str] = []
        self.eof_reached = threading.Event()
        self.closed = False

    def __iter__(self) -> _EofDrivenStdout:
        return self

    def __next__(self) -> str:
        if not self._stdin.closed_event.is_set():
            if not self._stdin.closed_event.wait(timeout=5.0):
                raise StopIteration
        if self._trailing:
            line = self._trailing.pop(0)
            self.drained_lines.append(line)
            return line
        self.eof_reached.set()
        raise StopIteration

    def close(self) -> None:
        self.closed = True


class _FakeDetachedProc:
    """Fake subprocess.Popen whose natural exit is triggered ONLY by stdin EOF (never killed)."""

    def __init__(self, pid: int, *, block_write: bool = False, trailing_lines: list[str] | None = None) -> None:
        self.pid = pid
        self.stdin = _BlockingStdin(block_write=block_write)
        self.stdout = _EofDrivenStdout(self.stdin, trailing_lines=trailing_lines)
        self.returncode: int | None = None
        self.terminated_or_killed = False
        self.exited_naturally = threading.Event()

        def _watch_eof_exit() -> None:
            if self.stdin.closed_event.wait(timeout=5.0):
                self.stdout.eof_reached.wait(timeout=5.0)
                self.returncode = 0
                self.exited_naturally.set()

        self._exit_thread = threading.Thread(target=_watch_eof_exit, daemon=True)
        self._exit_thread.start()

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.exited_naturally.wait(timeout=timeout):
            return 0
        raise TimeoutError("process still running")

    def terminate(self) -> None:
        self.terminated_or_killed = True

    def kill(self) -> None:
        self.terminated_or_killed = True


class _ResponsiveProc:
    """Fake healthy worker channel that replies immediately to requests and tracks whether its stdin stays open."""

    def __init__(self, pid: int, *, id_key: str) -> None:
        self.pid = pid
        self._id_key = id_key
        self.q: queue.Queue[str | None] = queue.Queue()
        self.stdin = _BlockingStdin(block_write=False)
        self.stdout = io.StringIO("")
        self.returncode: int | None = None
        self.commands_received: list[dict[str, Any]] = []
        orig_write = self.stdin.write

        def _echo_write(data: str) -> int:
            n = orig_write(data)
            msg = json.loads(data.strip())
            self.commands_received.append(msg)
            resp: dict[str, Any] = {"ok": True, "channel": "new", "echo_cmd": msg.get("cmd")}
            resp.update(execution_outcome="CONFIRMED_OK", auth_ok=True, connection_close_ok=True)
            resp[id_key] = msg.get(id_key)
            self.q.put(json.dumps(resp) + "\n")
            return n

        self.stdin.write = _echo_write  # type: ignore[method-assign]

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        self.returncode = 0
        return 0

    def terminate(self) -> None:
        self.returncode = -15

    def kill(self) -> None:
        self.returncode = -9


# =============================================================================
# B09: Deferred stdin EOF for detached workers after write timeout
# =============================================================================


def test_b09_schedule_detached_stdin_eof_waits_for_writer_and_drains_without_kill() -> None:
    proc = _FakeDetachedProc(pid=42001, block_write=True, trailing_lines=['{"ok":true,"n":1}\n', '{"ok":true,"n":2}\n'])
    writer_done = threading.Event()

    def _slow_writer() -> None:
        proc.stdin.write('{"cmd":"slow"}\n')
        proc.stdin.flush()
        writer_done.set()

    wt = threading.Thread(target=_slow_writer, daemon=True)
    wt.start()
    assert proc.stdin.write_started.wait(timeout=2.0)

    cleanup_t = schedule_detached_stdin_eof(proc, wt, name="test-b09-eof")  # type: ignore[arg-type]
    # While writer is still blocked, stdin MUST remain open
    time.sleep(0.05)
    assert not proc.stdin.closed
    assert not proc.terminated_or_killed

    # Release writer -> cleanup thread waits for writer_thread.join(), closes stdin, drains stdout to EOF
    proc.stdin.release_write.set()
    assert writer_done.wait(timeout=2.0)
    cleanup_t.join(timeout=3.0)
    assert not cleanup_t.is_alive()
    assert proc.stdin.closed
    assert not proc.stdin.closed_while_writing
    assert len(proc.stdout.drained_lines) == 2
    assert proc.exited_naturally.wait(timeout=2.0)
    assert proc.poll() == 0
    assert not proc.terminated_or_killed


def test_b09_esys_java_client_deferred_stdin_eof_isolates_old_and_new_channels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = EsysJavaWorkerClient(cfg)
    old_proc = _FakeDetachedProc(pid=51001, block_write=True)
    new_proc = _ResponsiveProc(pid=51002, id_key="_req_id")
    old_q: queue.Queue[str | None] = queue.Queue()
    old_det_ev = threading.Event()
    old_reader = threading.Thread(
        target=client._stdout_pump, args=(old_proc.stdout, old_q, old_det_ev), daemon=True
    )
    old_reader.start()

    latched_events: list[dict[str, Any]] = []
    client.set_bus_guard(None, lambda _cmd, _params, res: latched_events.append(dict(res)))

    calls_started = {"n": 0}

    def _fake_ensure_started() -> tuple[Any, queue.Queue[str | None]]:
        calls_started["n"] += 1
        if calls_started["n"] == 1:
            client._proc = old_proc  # type: ignore[assignment]
            client._stdout_q = old_q
            client._reader_thread = old_reader
            client._detach_ev = old_det_ev
            return old_proc, old_q
        client._proc = new_proc  # type: ignore[assignment]
        client._stdout_q = new_proc.q
        client._reader_thread = None
        client._detach_ev = threading.Event()
        return new_proc, new_proc.q

    monkeypatch.setattr(client, "_ensure_started", _fake_ensure_started)

    # Fast-forward monotonic clock right after deadline calculation on the first call so wt.join(0.5) triggers fast
    real_monotonic = time.monotonic
    clock_state = {"calls": 0, "fast_forward": True}

    def _fake_monotonic() -> float:
        if not clock_state["fast_forward"]:
            return real_monotonic()
        clock_state["calls"] += 1
        if clock_state["calls"] <= 2:
            return 100.0
        return 200.0

    monkeypatch.setattr(esys_java_mod.time, "monotonic", _fake_monotonic)

    res_timeout = client.call("live_secure_diagnostics", {"perform_auth_service29": True}, timeout_s=5.0, mutating=True)
    assert res_timeout["ok"] is False
    assert res_timeout["execution_state"] == "UNKNOWN"
    assert res_timeout["timed_out"] is True
    assert res_timeout["pid"] == 51001
    assert len(latched_events) == 1

    # Old stdin MUST still be open while delayed write is blocked (no close-under-writer race)
    assert old_proc.stdin.write_started.is_set()
    assert not old_proc.stdin.closed
    assert not old_proc.terminated_or_killed

    # Open a brand-new channel BEFORE old delayed write finishes
    clock_state["fast_forward"] = False
    res_new = client.call("version", {}, timeout_s=5.0, mutating=False)
    assert res_new["ok"] is True
    assert res_new["channel"] == "new"
    assert not new_proc.stdin.closed

    # Now finish old delayed write -> ONLY old detached process gets EOF & exits naturally
    old_proc.stdin.release_write.set()
    assert old_proc.stdin.write_finished.wait(timeout=2.0)
    assert old_proc.stdin.closed_event.wait(timeout=2.0)
    assert not old_proc.stdin.closed_while_writing
    assert old_proc.stdout.eof_reached.wait(timeout=2.0)
    assert old_proc.exited_naturally.wait(timeout=2.0)
    assert old_proc.poll() == 0
    assert not old_proc.terminated_or_killed

    # New channel MUST stay untouched and operational, and UNKNOWN latch MUST remain intact
    assert not new_proc.stdin.closed
    assert client._proc is new_proc
    res_new2 = client.call("version", {}, timeout_s=5.0, mutating=False)
    assert res_new2["ok"] is True
    assert len(latched_events) == 1

    client._proc = None
    client._detached_procs.clear()


def test_b09_ista_dotnet_client_deferred_stdin_eof_isolates_old_and_new_channels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = IstaDotNetClient(cfg)
    old_proc = _FakeDetachedProc(pid=61001, block_write=True)
    new_proc = _ResponsiveProc(pid=61002, id_key="id")
    old_q: queue.Queue[str | None] = queue.Queue()
    old_det_ev = threading.Event()
    old_reader = threading.Thread(
        target=client._stdout_pump, args=(old_proc.stdout, old_q, old_det_ev, client._read_err), daemon=True
    )
    old_reader.start()

    latched_events: list[dict[str, Any]] = []
    client.set_bus_guard(None, lambda _cmd, _params, res: latched_events.append(dict(res)))

    calls_started = {"n": 0}

    def _fake_ensure_started(*, startup_timeout_s: float = 20.0, dcan: bool = False) -> tuple[Any, queue.Queue[str | None]]:
        calls_started["n"] += 1
        if calls_started["n"] == 1:
            client._proc = old_proc  # type: ignore[assignment]
            client._stdout_q = old_q
            client._reader_thread = old_reader
            client._detach_ev = old_det_ev
            client._worker_auth_token = "tok-old"
            return old_proc, old_q
        client._proc = new_proc  # type: ignore[assignment]
        client._stdout_q = new_proc.q
        client._reader_thread = None
        client._detach_ev = threading.Event()
        client._worker_auth_token = "tok-new"
        return new_proc, new_proc.q

    monkeypatch.setattr(client, "_ensure_started", _fake_ensure_started)

    real_monotonic = time.monotonic
    clock_state = {"calls": 0, "fast_forward": True}

    def _fake_monotonic() -> float:
        if not clock_state["fast_forward"]:
            return real_monotonic()
        clock_state["calls"] += 1
        if clock_state["calls"] <= 1:
            return 100.0
        return 200.0

    monkeypatch.setattr(ista_client_mod.time, "monotonic", _fake_monotonic)

    res_timeout = client.call(
        "ediabas_job",
        {"sgbd": "d_motor", "job": "FS_LOESCHEN", "interface": "ENET", "remote_host": "169.254.1.10"},
        timeout_s=5.0,
        authorize_write=True,
        plan_hash="abc123",
    )
    assert res_timeout["ok"] is False
    assert res_timeout["execution_state"] == "UNKNOWN"
    assert res_timeout["timed_out"] is True
    assert res_timeout["pid"] == 61001
    assert len(latched_events) == 1

    # Old stdin MUST still be open while delayed write is blocked
    assert old_proc.stdin.write_started.is_set()
    assert not old_proc.stdin.closed
    assert not old_proc.terminated_or_killed

    # Open a brand-new channel BEFORE old delayed write finishes
    clock_state["fast_forward"] = False
    res_new = client.call("ping", {}, timeout_s=5.0)
    assert res_new["ok"] is True
    assert res_new["channel"] == "new"
    assert not new_proc.stdin.closed

    # Release old delayed write -> ONLY old detached process gets EOF & exits naturally
    old_proc.stdin.release_write.set()
    assert old_proc.stdin.write_finished.wait(timeout=2.0)
    assert old_proc.stdin.closed_event.wait(timeout=2.0)
    assert not old_proc.stdin.closed_while_writing
    assert old_proc.stdout.eof_reached.wait(timeout=2.0)
    assert old_proc.exited_naturally.wait(timeout=2.0)
    assert old_proc.poll() == 0
    assert not old_proc.terminated_or_killed

    # New channel MUST stay untouched and operational, and UNKNOWN latch MUST NOT auto-clear
    assert not new_proc.stdin.closed
    assert client._proc is new_proc
    res_new2 = client.call("ping", {}, timeout_s=5.0)
    assert res_new2["ok"] is True
    assert len(latched_events) == 1

    client._proc = None
    client._detached_procs.clear()


# =============================================================================
# B11: Propagate ediabas_end UNKNOWN latch status (client + ServerContext)
# =============================================================================


def test_b11_ediabas_end_not_running_is_clean_ok_never_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = _make_cfg(tmp_path)
    client = IstaDotNetClient(cfg)

    ensure_called = {"n": 0}

    def _boom_start(**_kwargs: Any) -> Any:
        ensure_called["n"] += 1
        raise AssertionError("ediabas_end must NOT spawn a worker when none is running")

    monkeypatch.setattr(client, "_ensure_started", _boom_start)

    res_none = client.ediabas_end()
    assert res_none == {"ok": True, "released": False, "not_running": True}
    assert ensure_called["n"] == 0

    # Exited worker is also treated as not_running=True, ok=True
    dead_proc = _ResponsiveProc(pid=71001, id_key="id")
    dead_proc.returncode = 0
    client._proc = dead_proc  # type: ignore[assignment]
    res_dead = client.ediabas_end()
    assert res_dead == {"ok": True, "released": False, "not_running": True}
    assert ensure_called["n"] == 0
    assert client.release_ediabas_session() is False


def test_b11_ediabas_end_unknown_propagates_latch_and_context_attaches_session_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    orch = ExecutionOrchestrator(cfg)
    ctx = ServerContext(cfg, orch)
    try:
        # 1. Clean close via ServerContext._ediabas_bus_lease + wrap_tool_errors
        live_ok_proc = _ResponsiveProc(pid=72001, id_key="id")
        ctx.ista_net._proc = live_ok_proc  # type: ignore[assignment]
        ctx.ista_net._stdout_q = live_ok_proc.q

        monkeypatch.setattr(
            ctx.ista_net,
            "_call_unlocked",
            lambda cmd, params=None, **kw: {"ok": True, "released": True} if cmd == "ediabas_end" else {"ok": True},
        )

        @ctx.wrap_tool_errors
        def _tool_clean() -> str:
            with ctx._ediabas_bus_lease("ediabas", "test_clean_op", interface="ENET", target_ip="169.254.1.10"):
                return json.dumps({"ok": True, "job_result": "CLEAN_OK"})

        out_clean = json.loads(_tool_clean())
        assert out_clean["ok"] is True
        assert out_clean["job_result"] == "CLEAN_OK"
        assert out_clean["session_close"] == {"ok": True, "released": True, "not_running": False}
        assert "session_close_unresolved" not in out_clean
        assert ctx.arbiter.get_unresolved_operation() is None

        # 2. Not-running worker via ServerContext._ediabas_bus_lease -> clean ok=True, not_running=True
        ctx.ista_net._proc = None
        out_not_running = json.loads(_tool_clean())
        assert out_not_running["ok"] is True
        assert out_not_running["session_close"] == {"ok": True, "released": False, "not_running": True}
        assert ctx.arbiter.get_unresolved_operation() is None

        # 3. Primary command succeeds, THEN ediabas_end returns UNKNOWN -> response preserves primary result,
        # attaches session_close with UNKNOWN & bus_latched_unresolved=True, writes audit, and blocks next live op!
        live_bad_proc = _ResponsiveProc(pid=72002, id_key="id")
        ctx.ista_net._proc = live_bad_proc  # type: ignore[assignment]
        ctx.ista_net._stdout_q = live_bad_proc.q

        def _fake_call_unlocked(cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            if cmd == "ediabas_end":
                return {
                    "ok": False,
                    "execution_state": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "process_left_running": True,
                    "detach_worker": True,
                    "pid": 72002,
                    "process_name": "BmwIstaBridge.exe",
                    "error": "Native EDIABAS handle stayed APIBUSY during ediabas_end.",
                }
            return {"ok": True}

        monkeypatch.setattr(ctx.ista_net, "_call_unlocked", _fake_call_unlocked)

        @ctx.wrap_tool_errors
        def _tool_with_unknown_close() -> str:
            with ctx._ediabas_bus_lease(
                "ediabas", "test_mut_op", interface="ENET", target_ip="169.254.1.10", vin="WBXHT3C30G5E48324"
            ):
                return json.dumps({"ok": True, "confirmed_job": "DONE_ONCE"})

        out_unres = json.loads(_tool_with_unknown_close())
        assert out_unres["ok"] is True  # Primary confirmed operation result is preserved (do NOT falsely tell caller to retry!)
        assert out_unres["confirmed_job"] == "DONE_ONCE"
        assert out_unres["session_close_unresolved"] is True
        assert out_unres["bus_latched_unresolved"] is True
        assert isinstance(out_unres.get("unresolved_operation"), dict)
        assert out_unres["unresolved_operation"].get("active") is True
        sc = out_unres["session_close"]
        assert sc["ok"] is False
        assert sc["execution_state"] == "UNKNOWN"
        assert sc["bus_latched_unresolved"] is True
        assert sc["pid"] == 72002
        assert "session_close_warning" in out_unres

        # Arbiter MUST now block the next live operation!
        assert ctx.arbiter.get_unresolved_operation() is not None
        with pytest.raises(BusConflictError, match="unresolved operation"):
            with ctx.arbiter.acquire("ediabas", "next_op_must_block", interface="ENET", target_ip="169.254.1.10"):
                pass

        # Audit log MUST contain the unresolved session close event
        audit_files = list(cfg.paths.audit_dir.glob("*.jsonl"))
        assert audit_files, "Expected audit JSONL file to be written"
        audit_text = "\n".join(p.read_text(encoding="utf-8") for p in audit_files)
        assert "ediabas_session_close_unresolved" in audit_text
    finally:
        ctx.ista_net._proc = None
        orch.close()


# =============================================================================
# C13: Bounded TA config read (MAX_TA_CONFIG_BYTES + 1) & UTF-8 BOM handling
# =============================================================================


def test_c13_bounded_ta_config_exact_limit_over_limit_and_bom(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert MAX_TA_CONFIG_BYTES == 16 * 1024 * 1024

    # 1. Exact 16 MiB valid UTF-8 JSON passes
    exact_file = tmp_path / "ta_exact_16mib.json"
    prefix = b'{"Actions":[],"pad":"'
    suffix = b'"}'
    pad_len = MAX_TA_CONFIG_BYTES - len(prefix) - len(suffix)
    exact_bytes = prefix + (b"A" * pad_len) + suffix
    assert len(exact_bytes) == MAX_TA_CONFIG_BYTES
    exact_file.write_bytes(exact_bytes)

    raw_ok, text_ok = read_ta_config_text_bounded(exact_file)
    assert len(raw_ok) == MAX_TA_CONFIG_BYTES
    assert json.loads(text_ok)["Actions"] == []

    # 2. 16 MiB + 1 byte is rejected immediately
    over_file = tmp_path / "ta_over_16mib.json"
    over_file.write_bytes(prefix + (b"B" * (pad_len + 1)) + suffix)
    assert over_file.stat().st_size == MAX_TA_CONFIG_BYTES + 1

    with pytest.raises(ValueError, match="16 MiB"):
        read_ta_config_bytes_bounded(over_file)

    # 3. Verify bounded read NEVER reads an entire oversized file (reads at most MAX_TA_CONFIG_BYTES + 1 bytes)
    huge_file = tmp_path / "ta_huge_20mib.json"
    huge_file.write_bytes(b"{" + (b" " * (20 * 1024 * 1024)) + b"}")

    read_sizes: list[int] = []
    orig_path_open = Path.open

    def _spy_open(self_p: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        fh = orig_path_open(self_p, mode, *args, **kwargs)
        if self_p == huge_file and "b" in mode:
            orig_read = fh.read

            def _wrapped_read(n: int = -1) -> bytes:
                data = orig_read(n)
                read_sizes.append(len(data))
                return data

            fh.read = _wrapped_read  # type: ignore[method-assign]
        return fh

    monkeypatch.setattr(Path, "open", _spy_open)
    with pytest.raises(ValueError, match="16 MiB"):
        read_ta_config_bytes_bounded(huge_file)
    assert read_sizes == [MAX_TA_CONFIG_BYTES + 1], f"Expected single bounded read of limit+1, got {read_sizes}"

    # 4. UTF-8 BOM handled cleanly: raw bytes preserve BOM for SHA-256, decoded text strips BOM for json.loads
    bom_file = tmp_path / "ta_bom.json"
    bom_payload = b'\xef\xbb\xbf{"Actions":[{"ActionType":"VehicleIdentificationAction"}]}'
    bom_file.write_bytes(bom_payload)
    raw_bom, text_bom = read_ta_config_text_bounded(bom_file)
    assert raw_bom == bom_payload
    assert not text_bom.startswith("\ufeff")
    assert json.loads(text_bom)["Actions"][0]["ActionType"] == "VehicleIdentificationAction"


def test_c13_ista_dotnet_client_rejects_oversized_and_accepts_bom_and_exact_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = IstaDotNetClient(cfg)
    resp_proc = _ResponsiveProc(pid=81001, id_key="id")

    monkeypatch.setattr(
        client,
        "_ensure_started",
        lambda *, startup_timeout_s=20.0, dcan=False: (resp_proc, resp_proc.q),
    )
    client._worker_auth_token = "tok-c13"

    # 1. Oversized (16 MiB + 1) file rejected BEFORE writing any bytes to worker stdin
    over_file = tmp_path / "client_over.json"
    over_file.write_bytes(b"{" + (b" " * MAX_TA_CONFIG_BYTES))
    assert over_file.stat().st_size == MAX_TA_CONFIG_BYTES + 1

    res_over = client.call(
        "ista_test_automation",
        {"config_json_path": str(over_file), "dry_run": False},
        authorize_write=True,
        allow_mutating_ta=True,
        plan_hash="deadbeef",
    )
    assert res_over["ok"] is False
    assert res_over["blocked_by_safety"] is True
    assert res_over["error_code"] == "ERR_SAFETY_BLOCKED"
    assert "16 MiB" in res_over["error"]
    assert resp_proc.commands_received == [], "Oversized TA config MUST NOT reach worker stdin"

    # 2. UTF-8 BOM file with exact matching raw SHA-256 passes TOCTOU & reaches worker cleanly
    bom_file = tmp_path / "client_bom.json"
    bom_raw = b'\xef\xbb\xbf{"Actions":[]}'
    bom_file.write_bytes(bom_raw)
    bom_sha = hashlib.sha256(bom_raw).hexdigest()

    res_bom = client.call(
        "ista_test_automation",
        {"config_json_path": str(bom_file), "dry_run": False},
        authorize_write=True,
        allow_mutating_ta=False,
        plan_hash="cafebabe",
        expected_config_sha256=bom_sha,
    )
    assert res_bom["ok"] is True
    assert len(resp_proc.commands_received) == 1
    assert resp_proc.commands_received[0]["params"]["_expected_config_sha256"] == bom_sha

    # 3. Exact 16 MiB file passes bounded check & reaches worker cleanly
    exact_file = tmp_path / "client_exact.json"
    exact_raw = b'{"Actions":[' + (b" " * (MAX_TA_CONFIG_BYTES - 14)) + b"]}"
    assert len(exact_raw) == MAX_TA_CONFIG_BYTES
    exact_file.write_bytes(exact_raw)
    exact_sha = hashlib.sha256(exact_raw).hexdigest()

    res_exact = client.call(
        "ista_test_automation",
        {"config_json_path": str(exact_file), "dry_run": False},
        expected_config_sha256=exact_sha,
    )
    assert res_exact["ok"] is True
    assert len(resp_proc.commands_received) == 2

    # 4. Invalid non-UTF-8 bytes rejected before reaching worker
    bad_utf8 = tmp_path / "client_bad_utf8.json"
    bad_utf8.write_bytes(b"\xff\xfe\x00\x01invalid")
    res_bad_utf8 = client.call(
        "ista_test_automation",
        {"config_json_path": str(bad_utf8), "dry_run": True},
    )
    assert res_bad_utf8["ok"] is False
    assert res_bad_utf8["error_code"] == "ERR_INVALID_INPUT"
    assert len(resp_proc.commands_received) == 2

    client._proc = None
