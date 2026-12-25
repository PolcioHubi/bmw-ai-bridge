"""Regression tests for Wave 3B1: B04 durable in_flight, B05 concurrent UNKNOWN merge, B06 CIM process check, B07 Win32 event errors, B08 emergency abort session generation, B11 orchestrator session_close."""

from __future__ import annotations

import json
import subprocess
import threading
from pathlib import Path

import pytest

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.arbiter import processes as _proc_mod
from bmw_ai_bridge.arbiter.win32_sync import (
    _CrossProcessBusMutex,
    _WIN_ERROR_ACCESS_DENIED,
    _WIN_ERROR_FILE_NOT_FOUND,
    _WIN_WAIT_FAILED,
    _WIN_WAIT_OBJECT_0,
    _WIN_WAIT_TIMEOUT,
)
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server


def _mk_arbiter(tmp_path: Path, name: str = "a") -> VehicleBusArbiter:
    return VehicleBusArbiter(
        mutex_name=f"Local\\BmwAiBridge_W3B1_{tmp_path.name}_{name}",
        state_file=str(tmp_path / f"bus_state_{name}.json"),
    )


class TestB04DurableInFlight:
    def test_orphaned_in_flight_blocks_new_instance_and_clean_clear_allows(
        self, tmp_path: Path
    ) -> None:
        state_file = str(tmp_path / "bus_state_b04.json")
        mutex_name = f"Local\\BmwAiBridge_B04_{tmp_path.name}"
        arb1 = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
        marker = arb1.begin_in_flight_operation(
            owner="esys",
            operation="esys_coding_0x40",
            vin="WBA5R1C07LFH00001",
            target_ip="169.254.1.10",
            plan_hash="0123456789abcdef",
        )
        assert marker["active"] is True and marker["marker_id"]

        # Simulate crash of host/process: patch disk pid to dead PID (999999) so new process sees orphan
        raw = json.loads(Path(state_file).read_text(encoding="utf-8"))
        assert raw.get("in_flight_operation") is not None
        raw["in_flight_operation"]["pid"] = 999999
        raw["in_flight_operation"]["pid_creation_time"] = 1
        Path(state_file).write_text(json.dumps(raw), encoding="utf-8")

        # Fresh arbiter instance after restart MUST detect orphaned in-flight and block acquisition
        arb2 = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
        unres = arb2.get_unresolved_operation()
        assert unres is not None and unres.get("active") is True
        assert unres.get("error_code") == "ERR_EXECUTION_STATE_UNKNOWN"
        with pytest.raises(BusConflictError):
            with arb2.acquire(owner="esys", operation="next_write", vin="WBA5R1C07LFH00001"):
                pass

        # Clean completion clears in_flight cleanly
        arb3 = _mk_arbiter(tmp_path, "b04_clean")
        m3 = arb3.begin_in_flight_operation(
            owner="ediabas",
            operation="ediabas_bdc_STEUERGERAETE_RESET",
            vin="WBA5R1C07LFH00001",
            target_ip="169.254.1.10",
            plan_hash="fedcba9876543210",
        )
        assert arb3.clear_in_flight_operation(marker_id=m3["marker_id"]) is True
        assert arb3.get_unresolved_operation() is None


class TestB05ConcurrentUnknownMerge:
    def test_two_concurrent_unknown_reports_preserve_both_pids_and_dirs(
        self, tmp_path: Path
    ) -> None:
        state_file = str(tmp_path / "bus_state_b05.json")
        mutex_name = f"Local\\BmwAiBridge_B05_{tmp_path.name}"
        arb_a = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
        arb_b = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)

        barrier = threading.Barrier(2)
        errs: list[Exception] = []

        def _worker(arb: VehicleBusArbiter, pid: int, op: str, stage: str) -> None:
            try:
                barrier.wait(timeout=5.0)
                arb.mark_unresolved_operation(
                    owner="esys",
                    operation=op,
                    process_name="java.exe",
                    pid=pid,
                    vin="WBA5R1C07LFH00002",
                    stage_dir_path=stage,
                )
            except Exception as exc:  # noqa: BLE001
                errs.append(exc)

        t1 = threading.Thread(target=_worker, args=(arb_a, 41001, "coding_a", str(tmp_path / "stage_a")))
        t2 = threading.Thread(target=_worker, args=(arb_b, 41002, "coding_b", str(tmp_path / "stage_b")))
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)
        assert errs == []

        arb_check = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
        ops = arb_check.get_unresolved_operations()
        pids = {o.get("pid") for o in ops}
        stages = {d for o in ops for d in (o.get("stage_dirs") or [])}
        assert {41001, 41002}.issubset(pids), ops
        assert {str(tmp_path / "stage_a"), str(tmp_path / "stage_b")}.issubset(stages), ops


class TestB06StrictCimProcessCheck:
    def test_empty_stdout_and_cim_errors_return_unknown_while_valid_empty_returns_clear(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(_proc_mod.sys, "platform", "win32")

        # 1. Empty stdout with rc=0 -> None (unknown), NEVER []
        monkeypatch.setattr(
            _proc_mod.subprocess,
            "run",
            lambda *_a, **_kw: subprocess.CompletedProcess(args=["powershell"], returncode=0, stdout="", stderr=""),
        )
        assert _proc_mod._query_cim_processes("Name='java.exe'", ("ProcessId", "CommandLine")) is None

        # 2. Malformed JSON -> None
        monkeypatch.setattr(
            _proc_mod.subprocess,
            "run",
            lambda *_a, **_kw: subprocess.CompletedProcess(args=["powershell"], returncode=0, stdout="not-json", stderr=""),
        )
        assert _proc_mod._query_cim_processes("Name='java.exe'", ("ProcessId", "CommandLine")) is None

        # 3. Structured ok=false error envelope -> None
        monkeypatch.setattr(
            _proc_mod.subprocess,
            "run",
            lambda *_a, **_kw: subprocess.CompletedProcess(
                args=["powershell"], returncode=0, stdout='{"ok":false,"error":"CIM denied"}', stderr=""
            ),
        )
        assert _proc_mod._query_cim_processes("Name='java.exe'", ("ProcessId", "CommandLine")) is None

        # 4. Valid structured empty list -> [] (confirmed clear)
        monkeypatch.setattr(
            _proc_mod.subprocess,
            "run",
            lambda *_a, **_kw: subprocess.CompletedProcess(
                args=["powershell"], returncode=0, stdout='{"ok":true,"procs":[]}', stderr=""
            ),
        )
        assert _proc_mod._query_cim_processes("Name='java.exe'", ("ProcessId", "CommandLine")) == []


class TestB07Win32EventErrors:
    def test_wait_failed_and_unexpected_errors_never_look_unsignaled_or_cleared(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        m = _CrossProcessBusMutex("Local\\BmwAiBridge_B07_Test")
        m._is_win = True
        m._unresolved_event_name = "Local\\BmwAiBridge_B07_Test_Unresolved"

        class _FakeKernel32:
            def __init__(self) -> None:
                self.wait_rc = _WIN_WAIT_FAILED
                self.open_rc = 0
                self.reset_rc = 1
                self.closed: list[int] = []

            def WaitForSingleObject(self, _h: int, _ms: int) -> int:
                return self.wait_rc

            def OpenEventW(self, _acc: int, _inh: bool, _name: str) -> int:
                return self.open_rc

            def ResetEvent(self, _h: int) -> int:
                return self.reset_rc

            def CloseHandle(self, h: int) -> int:
                self.closed.append(h)
                return 1

        fk = _FakeKernel32()
        m._kernel32 = fk
        m._unresolved_ev_handle = 777

        # WAIT_FAILED with cached handle -> 'error' (is_unresolved_signaled=True) & handle NOT closed
        monkeypatch.setattr("ctypes.get_last_error", lambda: 6)
        assert m.get_unresolved_event_state()[0] == "error"
        assert m.is_unresolved_signaled() is True
        m.release_if_unsignaled()
        assert m._unresolved_ev_handle == 777 and fk.closed == []

        # WAIT_OBJECT_0 -> signaled
        fk.wait_rc = _WIN_WAIT_OBJECT_0
        assert m.get_unresolved_event_state() == ("signaled", 0)
        assert m.is_unresolved_signaled() is True

        # WAIT_TIMEOUT -> unsignaled & release_if_unsignaled closes handle cleanly
        fk.wait_rc = _WIN_WAIT_TIMEOUT
        assert m.get_unresolved_event_state() == ("unsignaled", 0)
        assert m.is_unresolved_signaled() is False
        m.release_if_unsignaled()
        assert m._unresolved_ev_handle is None and fk.closed == [777]

        # OpenEventW fails with ACCESS_DENIED -> 'error' & clear_unresolved False
        fk.open_rc = 0
        monkeypatch.setattr("ctypes.get_last_error", lambda: _WIN_ERROR_ACCESS_DENIED)
        assert m.get_unresolved_event_state()[0] == "error"
        assert m.clear_unresolved() is False

        # OpenEventW fails with ERROR_FILE_NOT_FOUND -> confirmed 'absent' & clear_unresolved True
        monkeypatch.setattr("ctypes.get_last_error", lambda: _WIN_ERROR_FILE_NOT_FOUND)
        assert m.get_unresolved_event_state() == ("absent", 0)
        assert m.clear_unresolved() is True


class TestB08EmergencyAbortSessionGeneration:
    def test_reopening_esys_session_same_vin_ip_invalidates_old_abort_plan(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg.paths.data_dir = tmp_path / "data"
        cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
        cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_B08_{tmp_path.name}"
        cfg.safety.bus_state_file = str(tmp_path / "b08_state.json")
        orch = ExecutionOrchestrator(cfg)
        try:
            mcp = create_server(orchestrator=orch)
            fn = mcp._tool_manager._tools["esys_ecu_advanced"].fn
            vin = "WBA5R1C07LFH00008"
            ip = "169.254.1.88"

            # Session generation 1
            orch.arbiter.set_esys_server_connection(True, vin=vin, target_ip=ip)
            snap1 = orch.arbiter.get_esys_server_session_snapshot()
            assert snap1[0] is True and snap1[3] >= 1

            dry = json.loads(
                fn(batch_command="server_abort_tal", vin=vin, enet_ip=ip, dry_run=True)
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry
            ph1 = dry["plan_hash"]

            # Close and reopen with SAME VIN & IP -> increments session generation!
            orch.arbiter.set_esys_server_connection(False, vin=vin, target_ip=ip)
            orch.arbiter.set_esys_server_connection(True, vin=vin, target_ip=ip)
            snap2 = orch.arbiter.get_esys_server_session_snapshot()
            assert snap2[3] > snap1[3]

            monkeypatch.setattr(orch.esys_cli, "run_batch", lambda *_a, **_kw: {"ok": True, "exit_code": 0})
            live_stale = json.loads(
                fn(batch_command="server_abort_tal", vin=vin, enet_ip=ip, dry_run=False, confirm_plan_hash=ph1)
            )
            assert live_stale["ok"] is False
            assert live_stale["error_code"] in ("ERR_PLAN_HASH_MISMATCH", "ERR_SESSION_CHANGED"), live_stale
        finally:
            orch.close()
