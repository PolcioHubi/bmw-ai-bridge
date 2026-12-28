"""Offline regression tests for Audit 3 Wave 1A: #01, #02, #03, #04, #05, #31."""

from __future__ import annotations

import io
import json
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.arbiter as arbiter_pkg
from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.arbiter.processes import _is_parent_alive_for_child, _is_pid_alive
from bmw_ai_bridge.clients.esys.client import EsysClient
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.config import BridgeConfig, PathsConfig, WorkersConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.safety import SafetyGate


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    esys_home = tmp_path / "esys"
    esys_home.mkdir(parents=True, exist_ok=True)
    (esys_home / "E-Sys.bat").write_text("@echo off\r\n", encoding="utf-8")
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=esys_home,
            psdz_home=tmp_path / "psdz",
            ista_home=tmp_path / "ista",
            ediabas_bin=tmp_path / "ediabas_bin",
            ediabas_ecu=tmp_path / "ediabas_ecu",
            ista_sqlitedbs=tmp_path / "sqlitedbs",
            ista_testmodules=tmp_path / "testmodules",
            java_home=tmp_path / "java",
            data_dir=tmp_path / "data",
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=tmp_path / "BmwIstaBridge.exe",
            esys_java_classes=tmp_path / "java_classes",
        ),
    )
    cfg.ensure_data_dirs()
    cfg.safety.bus_mutex_name = ""
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.block_writes_on_external_bus_holders = False
    cfg.safety.require_golden_backup = False
    return cfg


def _make_arbiter(tmp_path: Path, name: str = "bus") -> VehicleBusArbiter:
    return VehicleBusArbiter(
        mutex_name=f"Local\\TestAudit3F1A_{name}_{os.getpid()}_{time.time_ns()}",
        state_file=tmp_path / f"{name}_state.json",
    )


# ---------------------------------------------------------------------------
# #01 [P0] Separate host vs worker identity & orphaned worker checks
# ---------------------------------------------------------------------------


def test_f01_orphaned_in_flight_dead_host_live_csharp_worker_blocks_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f01_state.json"
    mutex_name = f"Local\\TestF01_{os.getpid()}_{time.time_ns()}"
    # Simulate crashed previous Python host (dead PID 999991) leaving an in_flight ediabas marker on disk
    state_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "state_generation": 1,
                "esys_server_connection_open": False,
                "esys_server_session": {},
                "session_generation": 0,
                "unresolved_operation": None,
                "unresolved_operations": [],
                "in_flight_operation": {
                    "active": True,
                    "marker_id": "m_dead_host_01",
                    "owner": "ediabas",
                    "operation": "ediabas_write_test",
                    "plan_hash": "abcd1234",
                    "vin": "WBA12345678901234",
                    "target_ip": "169.254.1.1",
                    "interface": "ENET",
                    "session_generation": 0,
                    "host_pid": 999991,
                    "host_create_time": 111111,
                    "host_process_name": "python.exe",
                    "worker_pid": None,
                    "worker_create_time": None,
                    "worker_process_name": "",
                    "pid": 999991,
                    "pid_creation_time": 111111,
                    "process_name": "python.exe",
                },
                "cleared_latch_nonces": [],
            }
        ),
        encoding="utf-8",
    )
    arb = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: True)
    monkeypatch.setattr(arbiter_pkg, "_has_live_process_by_name", lambda img: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    unres = arb.get_unresolved_operation()
    assert unres is not None
    assert unres.get("orphaned_in_flight") is True
    assert unres.get("host_pid") == 999991
    # Dead host_pid must NEVER be promoted to worker pid
    assert unres.get("pid") is None
    assert unres.get("worker_pid") is None

    res = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res["ok"] is False
    assert res["error_code"] == "ERR_PROCESS_STILL_RUNNING"
    assert "BmwIstaBridge.exe" in res["error"]


def test_f01_orphaned_in_flight_unverifiable_worker_keeps_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f01_unknown.json"
    state_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "state_generation": 1,
                "in_flight_operation": {
                    "active": True,
                    "marker_id": "m_unverifiable_01",
                    "owner": "ediabas",
                    "operation": "ediabas_write",
                    "pid": 999992,
                    "process_name": "python.exe",
                },
            }
        ),
        encoding="utf-8",
    )
    arb = VehicleBusArbiter(mutex_name=f"Local\\TestF01U_{os.getpid()}_{time.time_ns()}", state_file=state_file)
    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: None)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    res = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res["ok"] is False
    assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"


def test_f01_orphaned_esys_checked_even_with_parallel_latch_and_worker_pid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f01_parallel.json"
    state_file.write_text(
        json.dumps(
            {
                "schema_version": 2,
                "state_generation": 2,
                "unresolved_operation": {
                    "active": True,
                    "latch_nonce": "parallel_nonce_1",
                    "operation": "parallel_ediabas_op",
                    "owner": "ediabas",
                    "pid": 888881,
                    "worker_pid": 888881,
                    "process_name": "BmwIstaBridge.exe",
                },
                "unresolved_operations": [
                    {
                        "active": True,
                        "latch_nonce": "parallel_nonce_1",
                        "operation": "parallel_ediabas_op",
                        "owner": "ediabas",
                        "pid": 888881,
                        "worker_pid": 888881,
                        "process_name": "BmwIstaBridge.exe",
                    }
                ],
                "in_flight_operation": {
                    "active": True,
                    "marker_id": "m_esys_parallel",
                    "owner": "esys",
                    "operation": "esys_tal_execute",
                    "host_pid": 999993,
                    "worker_pid": 888882,
                    "worker_create_time": 222222,
                    "worker_process_name": "java.exe",
                },
            }
        ),
        encoding="utf-8",
    )
    arb = VehicleBusArbiter(mutex_name=f"Local\\TestF01P_{os.getpid()}_{time.time_ns()}", state_file=state_file)
    java_calls: list[dict[str, Any]] = []

    def _fake_java(**kw: Any) -> bool:
        java_calls.append(dict(kw))
        return True

    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", _fake_java)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    res = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res["ok"] is False
    assert res["error_code"] == "ERR_PROCESS_STILL_RUNNING"
    assert any(c.get("include_orphaned_managed_worker") is True for c in java_calls)


def test_f01_pid_reuse_detected_by_creation_time(monkeypatch: pytest.MonkeyPatch) -> None:
    # Parent PID reused AFTER child was created (p_ct > c_ct) -> parent is NOT alive for child!
    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: True)
    monkeypatch.setattr(
        arbiter_pkg,
        "_get_process_creation_time",
        lambda pid: 2000 if pid == 100 else 1000,
    )
    assert _is_parent_alive_for_child(100, 200) is False
    assert _is_parent_alive_for_child(200, 100) is True


def test_f01_pid_reuse_tasklist_fallback_unverifiable_returns_none(monkeypatch: pytest.MonkeyPatch) -> None:
    # When OpenProcess fails (e.g. ACCESS_DENIED) and expected_creation_time is set,
    # tasklist matching image name cannot verify creation time -> returns None (UNKNOWN), not False!
    if os.name != "nt":
        pytest.skip("Windows-only Win32/tasklist check")

    class _FakeCompleted:
        returncode = 0
        stdout = '"java.exe","54321","Console","1","10,000 K"\r\n'
        stderr = ""

    import ctypes

    def _raise_dll(*a: Any, **kw: Any) -> Any:
        raise OSError("access denied")

    monkeypatch.setattr(ctypes, "WinDLL", _raise_dll)
    monkeypatch.setattr(
        arbiter_pkg,
        "subprocess",
        type("_S", (), {"run": staticmethod(lambda *a, **kw: _FakeCompleted()), "CREATE_NO_WINDOW": 0}),
    )
    assert _is_pid_alive(54321, "java.exe", expected_creation_time=999999) is None


# ---------------------------------------------------------------------------
# #02 [P0] Check marker_id & state_generation regardless of old cur.active
# ---------------------------------------------------------------------------


def test_f02_delayed_reset_aborts_on_new_in_flight_despite_old_cur_active(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f02_state.json"
    mutex_name = f"Local\\TestF02_{os.getpid()}_{time.time_ns()}"
    arb_a = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
    arb_b = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)

    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_process_by_name", lambda img: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)

    # Old latch active in Phase 1
    arb_a.mark_unresolved_operation(
        operation="old_op",
        owner="ediabas",
        process_name="BmwIstaBridge.exe",
        pid=777001,
        vin="WBA12345678901234",
    )

    new_marker_id_holder: list[str] = []

    def _barrier_ext_bus_state(**kw: Any) -> dict[str, Any]:
        # Between A's Phase 1 and Phase 2: B clears old latch and starts a NEW in-flight mutation!
        monkeypatch.setattr(arb_b, "external_bus_state", lambda **k: {"state": "clear", "processes": [], "error": ""})
        clear_b = arb_b.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert clear_b["ok"] is True
        rec_b = arb_b.begin_in_flight_operation(
            owner="esys",
            operation="new_coding_by_b",
            plan_hash="deadbeef",
            vin="WBA12345678901234",
        )
        new_marker_id_holder.append(str(rec_b["marker_id"]))
        # Simulate B crashing without clearing its in_flight marker (release owner only)
        arb_b.release_active_in_flight_owner(str(rec_b["marker_id"]))
        return {"state": "clear", "processes": [], "error": ""}

    monkeypatch.setattr(arb_a, "external_bus_state", _barrier_ext_bus_state)

    res_a = arb_a.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res_a["ok"] is False
    assert res_a["error_code"] == "ERR_NEW_UNRESOLVED_OPERATION"

    # Disk MUST still contain B's new in_flight_operation!
    disk_data = json.loads(state_file.read_text(encoding="utf-8"))
    assert disk_data["in_flight_operation"] is not None
    assert disk_data["in_flight_operation"]["active"] is True
    assert disk_data["in_flight_operation"]["marker_id"] == new_marker_id_holder[0]


# ---------------------------------------------------------------------------
# #03 [P0] Independent disk read during reset despite prior _persist_failure_error
# ---------------------------------------------------------------------------


def test_f03_persist_failure_reads_disk_independently_and_preserves_peer_latch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f03_state.json"
    mutex_name = f"Local\\TestF03_{os.getpid()}_{time.time_ns()}"
    arb_a = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
    arb_b = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)

    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_process_by_name", lambda img: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)
    monkeypatch.setattr(arb_a, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    # Step 1: A fails to persist its latch
    orig_write = arb_a._write_shared_state

    def _fail_write(*a: Any, **kw: Any) -> bool:
        arb_a._persist_failure_error = "Simulated disk write failure on A"
        arb_a._state_corrupt_error = "Simulated disk write failure on A"
        return False

    monkeypatch.setattr(arb_a, "_write_shared_state", _fail_write)
    latch_a = arb_a.mark_unresolved_operation(
        operation="op_a_unpersisted",
        owner="ediabas",
        process_name="BmwIstaBridge.exe",
        pid=777101,
    )
    assert latch_a["persisted"] is False
    assert arb_a._persist_failure_error != ""

    # Step 2: B persists a new latch to disk
    latch_b = arb_b.mark_unresolved_operation(
        operation="op_b_persisted",
        owner="esys",
        process_name="E-Sys.exe",
        pid=777102,
    )
    assert latch_b["persisted"] is True
    b_nonce = latch_b["latch_nonce"]

    # Step 3: A regains write access and attempts reset
    monkeypatch.setattr(arb_a, "_write_shared_state", orig_write)
    res_a = arb_a.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res_a["ok"] is False
    assert res_a["error_code"] == "ERR_NEW_UNRESOLVED_OPERATION"

    # B's latch MUST survive on disk AND be unioned into A's memory!
    disk_data = json.loads(state_file.read_text(encoding="utf-8"))
    disk_nonces = {e.get("latch_nonce") for e in (disk_data.get("unresolved_operations") or [])}
    assert b_nonce in disk_nonces
    a_nonces = {e.get("latch_nonce") for e in arb_a._unresolved_operations}
    assert b_nonce in a_nonces
    # _persist_failure_error must still be set because no write succeeded yet
    assert arb_a._persist_failure_error != ""


def test_f03_repeat_write_failure_during_reset_preserves_persist_error_and_latch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_file = tmp_path / "f03_repeat.json"
    arb = VehicleBusArbiter(mutex_name=f"Local\\TestF03R_{os.getpid()}_{time.time_ns()}", state_file=state_file)
    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    arb.mark_unresolved_operation(operation="op_fail_reset", owner="ediabas", process_name="BmwIstaBridge.exe", pid=777103)

    orig_write = arb._write_shared_state

    def _fail_write_again(*a: Any, **kw: Any) -> bool:
        arb._persist_failure_error = "Simulated repeated write error"
        arb._state_corrupt_error = "Simulated repeated write error"
        return False

    monkeypatch.setattr(arb, "_write_shared_state", _fail_write_again)
    res_fail = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res_fail["ok"] is False
    assert res_fail["error_code"] == "ERR_BUS_STATE_UNWRITABLE"
    assert arb._persist_failure_error != ""
    assert arb._unresolved_operation is not None and arb._unresolved_operation.get("active") is True
    assert arb._os_mutex.is_unresolved_signaled() is True

    # Once disk recovers, reset succeeds and clears _persist_failure_error
    monkeypatch.setattr(arb, "_write_shared_state", orig_write)
    res_ok = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert res_ok["ok"] is True
    assert res_ok["cleared"] is True
    assert arb._persist_failure_error == ""
    assert arb._state_corrupt_error == ""


# ---------------------------------------------------------------------------
# #04 [P1] Strict JSON state schema & clear_in_flight_operation marker_id check
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"in_flight_operation": "not_a_dict"},
        {"in_flight_operation": 123},
        {"in_flight_operation": {"active": True}},  # missing marker_id
        {"unresolved_operations": ["bad_elem"]},
        {"unresolved_operations": [{"operation": "missing_active_bool"}]},
        {"unresolved_operation": ["not_a_dict"]},
        {"schema_version": 99},
        {"esys_server_connection_open": "yes"},
    ],
)
def test_f04_strict_schema_treats_invalid_field_types_as_corruption(
    tmp_path: Path, bad_payload: dict[str, Any]
) -> None:
    sf = tmp_path / "f04_bad.json"
    sf.write_text(json.dumps(bad_payload), encoding="utf-8")
    arb = VehicleBusArbiter(mutex_name=f"Local\\TestF04Bad_{os.getpid()}_{time.time_ns()}", state_file=sf)
    assert arb._state_corrupt_error != ""
    unres = arb.get_unresolved_operation()
    assert unres is not None
    assert unres["error_code"] == "ERR_BUS_STATE_CORRUPT"


def test_f04_legacy_v1_format_and_missing_file_supported(tmp_path: Path) -> None:
    # Missing file -> clean initial state
    sf_missing = tmp_path / "f04_missing.json"
    arb_m = VehicleBusArbiter(mutex_name=f"Local\\TestF04M_{os.getpid()}_{time.time_ns()}", state_file=sf_missing)
    assert arb_m._state_corrupt_error == ""
    assert arb_m.get_unresolved_operation() is None

    # Legacy v1 format (no schema_version, valid field types) -> accepted cleanly
    sf_v1 = tmp_path / "f04_v1.json"
    sf_v1.write_text(
        json.dumps(
            {
                "esys_server_connection_open": False,
                "esys_server_session": {},
                "session_generation": 2,
                "unresolved_operation": None,
                "unresolved_operations": [],
                "in_flight_operation": None,
                "cleared_latch_nonces": [],
            }
        ),
        encoding="utf-8",
    )
    arb_v1 = VehicleBusArbiter(mutex_name=f"Local\\TestF04V1_{os.getpid()}_{time.time_ns()}", state_file=sf_v1)
    assert arb_v1._state_corrupt_error == ""
    assert arb_v1._session_generation == 2


def test_f04_clear_in_flight_rejects_empty_foreign_missing_and_distinguishes_confirmed(
    tmp_path: Path,
) -> None:
    arb = _make_arbiter(tmp_path, "f04_clear")
    # Missing marker when nothing ever ran -> False (no proof)
    assert arb.clear_in_flight_operation(marker_id="never_existed") is False
    assert arb.clear_in_flight_operation(marker_id="") is False

    rec = arb.begin_in_flight_operation(
        owner="esys",
        operation="coding_test",
        plan_hash="abc123",
        vin="WBA12345678901234",
    )
    mid = str(rec["marker_id"])

    # Empty marker_id must return False and NEVER clear active marker
    assert arb.clear_in_flight_operation(marker_id="") is False
    assert arb._in_flight_operation is not None and arb._in_flight_operation["marker_id"] == mid

    # Foreign marker_id must return False and NEVER clear active marker
    assert arb.clear_in_flight_operation(marker_id="foreign_marker_999") is False
    assert arb._in_flight_operation is not None and arb._in_flight_operation["marker_id"] == mid

    # Exact matching marker_id clears and returns True
    assert arb.clear_in_flight_operation(marker_id=mid) is True
    assert arb._in_flight_operation is None

    # Confirmed prior completion of the exact same marker_id returns True
    assert arb.clear_in_flight_operation(marker_id=mid) is True
    # Different unconfirmed marker_id still returns False
    assert arb.clear_in_flight_operation(marker_id="other_unconfirmed") is False


def test_f04_orchestrator_preserves_ecu_outcome_when_clear_in_flight_returns_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    cfg.safety.require_measured_telemetry_for_live_writes = False
    arb = _make_arbiter(tmp_path, "f04_orch")
    safety = SafetyGate(cfg)
    orch = ExecutionOrchestrator(cfg, arbiter=arb, safety=safety)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})

    spec = GuardedPlanSpec(
        audit_event="test_f04",
        op="test_coding",
        risk="coding",
        bus_owner="esys",
        bus_operation="esys_test_coding",
        vin="WBA12345678901234",
        interface="ENET",
        enet_ip="169.254.1.1",
        require_measured_telemetry=False,
        require_rpm=False,
        confirm_vehicle_stationary_pn_brake=True,
    )
    arb.record_vehicle_context(
        vin="WBA12345678901234",
        interface="ENET",
        target_ip="169.254.1.1",
        voltage_v=13.8,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        has_egs=True,
    )
    dry = orch.execute_guarded(
        spec,
        dry_run=True,
        voltage_v=13.8,
        rpm=0.0,
        dry_run_fn=lambda ctx, pf: {"ok": True},
        live_fn=lambda ctx, pf, g: {"ok": True},
    )
    assert dry["ok"] is True, dry
    plan_hash = dry["plan_hash"]

    live_calls = 0

    def _live(ctx: Any, pf: Any, grant: Any) -> dict[str, Any]:
        nonlocal live_calls
        live_calls += 1
        # Simulate foreign marker mismatch on clear_in_flight_operation
        monkeypatch.setattr(arb, "clear_in_flight_operation", lambda *, marker_id: False)
        arb._last_in_flight_clear_error = "Foreign marker mismatch simulated"
        return {"ok": True, "written": True}

    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=plan_hash,
        dry_run_fn=lambda ctx, pf: {"ok": True},
        live_fn=_live,
    )
    assert live_calls == 1  # No auto-retry!
    assert res["ok"] is False
    assert res["ecu_operation_ok"] is True
    assert res["ecu_outcome"] == "RESOLVED_OK"
    assert res["arbiter_clear_failed"] is True
    assert res["do_not_retry_vehicle_operation"] is True
    assert "Foreign marker mismatch simulated" in res["arbiter_state_error"]


# ---------------------------------------------------------------------------
# #05 [P0] Check freshness at actual dispatch point in E-Sys Java & CLI clients
# ---------------------------------------------------------------------------


def test_f05_esys_java_client_assert_fresh_aborts_after_jvm_start_before_stdin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = EsysJavaWorkerClient(cfg)

    fake_clock = [1000.0]
    writes: list[str] = []

    class _FakeStdin:
        def write(self, s: str) -> int:
            writes.append(s)
            return len(s)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            pass

    class _FakeProc:
        pid = 43210
        stdin = _FakeStdin()
        stdout = io.StringIO("")

        def poll(self) -> int | None:
            return None

    import queue

    def _fake_ensure_started() -> tuple[Any, Any]:
        # Simulate slow JVM startup advancing the clock past telemetry TTL!
        fake_clock[0] += 25.0
        return _FakeProc(), queue.Queue()

    monkeypatch.setattr(client, "_ensure_started", _fake_ensure_started)

    measured_at = 1000.0

    def _assert_fresh() -> dict[str, Any] | None:
        if (fake_clock[0] - measured_at) > 15.0:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_TELEMETRY_STALE",
                "error": "Telemetry expired during JVM startup",
            }
        return None

    res = client.call(
        "live_secure_diagnostics",
        {"perform_auth_service29": True},
        mutating=True,
        assert_fresh=_assert_fresh,
    )
    assert res["ok"] is False
    assert res["error_code"] == "ERR_TELEMETRY_STALE"
    assert res["execution_outcome"] == "NOT_SENT"
    assert len(writes) == 0  # Zero stdin writes!


def test_f05_esys_cli_client_assert_fresh_and_scope_abort_before_popen(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = EsysClient(cfg)

    popen_calls = 0

    def _fake_popen(*a: Any, **kw: Any) -> Any:
        nonlocal popen_calls
        popen_calls += 1
        raise AssertionError("subprocess.Popen must NOT be called when telemetry is stale")

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    fake_clock = [500.0]
    measured_at = 500.0

    def _assert_fresh() -> dict[str, Any] | None:
        if (fake_clock[0] - measured_at) > 10.0:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_TELEMETRY_STALE",
                "error": "Telemetry expired during CLI prep",
            }
        return None

    # Advance clock past TTL before dispatch
    fake_clock[0] += 12.0
    res1 = client.run_batch(
        ["-talexecution", str(tmp_path / "tal.properties")],
        dry_run=False,
        assert_fresh=_assert_fresh,
    )
    assert res1["ok"] is False
    assert res1["error_code"] == "ERR_TELEMETRY_STALE"
    assert res1["execution_outcome"] == "NOT_SENT"
    assert popen_calls == 0

    # Also verify freshness_scope (used by _adv_live_guarded / _life_live_guarded)
    with client.freshness_scope(_assert_fresh):
        res2 = client.run_batch(
            ["-swtaction", str(tmp_path / "swt.properties")],
            dry_run=False,
        )
    assert res2["ok"] is False
    assert res2["error_code"] == "ERR_TELEMETRY_STALE"
    assert res2["execution_outcome"] == "NOT_SENT"
    assert popen_calls == 0


def test_f05_two_step_vcm_master_succeeds_backup_aborted_preserves_partial_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    client = EsysClient(cfg)

    fake_clock = [100.0]
    measured_at = 100.0
    dispatched_cmds: list[str] = []

    class _OkProc:
        pid = 55555
        returncode = 0

        def wait(self, timeout: float | None = None) -> int:
            # Master write takes 12s -> pushes clock past 10s TTL!
            fake_clock[0] += 12.0
            return 0

        def poll(self) -> int:
            return 0

    def _fake_popen(full_args: list[str], *a: Any, **kw: Any) -> Any:
        dispatched_cmds.append(full_args[1])
        return _OkProc()

    monkeypatch.setattr(subprocess, "Popen", _fake_popen)

    def _assert_fresh() -> dict[str, Any] | None:
        if (fake_clock[0] - measured_at) > 10.0:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_TELEMETRY_STALE",
                "error": "Telemetry expired after VCM Master",
            }
        return None

    # Step 1: VCM Master (fresh at t=100) -> dispatches and succeeds
    m_res = client.run_batch(["-writeVcmMaster", "FA", "-in", str(tmp_path / "FA.xml")], dry_run=False, assert_fresh=_assert_fresh)
    assert m_res["ok"] is True
    assert dispatched_cmds == ["-writeVcmMaster"]

    # Step 2: VCM Backup (stale at t=112) -> aborted pre-Popen with NOT_SENT
    b_res = client.run_batch(["-writeVcmBackup", "FA", "-in", str(tmp_path / "FA.xml")], dry_run=False, assert_fresh=_assert_fresh)
    assert b_res["ok"] is False
    assert b_res["error_code"] == "ERR_TELEMETRY_STALE"
    assert b_res["execution_outcome"] == "NOT_SENT"
    assert dispatched_cmds == ["-writeVcmMaster"]  # Backup was NEVER dispatched!


# ---------------------------------------------------------------------------
# #31 [P1] Retire & EOF-close JVM channel on connection_close_ok=False
# ---------------------------------------------------------------------------


def test_f31_connection_close_unknown_retires_channel_sends_eof_and_keeps_latch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _make_cfg(tmp_path)
    arb = _make_arbiter(tmp_path, "f31")
    client = EsysJavaWorkerClient(cfg)
    orch = ExecutionOrchestrator(cfg, arbiter=arb, esys_java=client)

    stdin_closed_ev = threading.Event()
    jvm_exited_ev = threading.Event()
    received_reqs: list[str] = []

    class _FakeJvmStdin:
        def write(self, s: str) -> int:
            received_reqs.append(s)
            req = json.loads(s)
            req_id = req["_req_id"]
            # Emit complete JSON frame with connection_close_ok=False
            resp = json.dumps(
                {
                    "_req_id": req_id,
                    "ok": True,
                    "connection_close_ok": False,
                    "connection_close_state": "unknown",
                    "connection_close_error": "Simulated PSdZ close timeout",
                }
            ) + "\n"
            stdout_q.put(resp)
            return len(s)

        def flush(self) -> None:
            pass

        def close(self) -> None:
            stdin_closed_ev.set()
            # Simulate idle JVM exiting cleanly on stdin EOF
            jvm_exited_ev.set()
            stdout_q.put(None)

    import queue

    stdout_q: queue.Queue[str | None] = queue.Queue()

    class _FakeJvmProc:
        pid = 65432
        stdin = _FakeJvmStdin()
        stdout = io.StringIO("")
        returncode: int | None = None

        def poll(self) -> int | None:
            return 0 if jvm_exited_ev.is_set() else None

        def wait(self, timeout: float | None = None) -> int:
            jvm_exited_ev.wait(timeout=timeout)
            return 0

    fake_proc = _FakeJvmProc()
    client._proc = fake_proc  # type: ignore[assignment]
    client._stdout_q = stdout_q
    client._detach_ev = threading.Event()

    res = client.call("live_read_svt", {"vin": "WBA12345678901234"}, mutating=False)

    assert res["ok"] is False
    assert res["connection_close_ok"] is False
    assert res["connection_close_unresolved"] is True
    assert res["worker_channel_retired"] is True
    assert res["bus_latched_unresolved"] is True
    # Channel MUST be retired and stdin closed (EOF) so idle JVM exits cleanly
    assert client._proc is None
    assert stdin_closed_ev.is_set() is True
    assert jvm_exited_ev.is_set() is True
    assert len(received_reqs) == 1

    # Arbiter latch MUST remain active (not automatically cleared!)
    unres = arb.get_unresolved_operation()
    assert unres is not None and unres["active"] is True

    # Subsequent live command MUST be blocked by pre-live guard (zero new requests sent)
    with pytest.raises(Exception):
        client.call("live_read_svt", {"vin": "WBA12345678901234"}, mutating=False)
    assert len(received_reqs) == 1

    # After retired JVM exited on EOF, operator-verified reset can clear the latch
    monkeypatch.setattr(arbiter_pkg, "_is_pid_alive", lambda pid, *a, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_orphaned_process_by_name", lambda img, **kw: False)
    monkeypatch.setattr(arbiter_pkg, "_has_live_esys_java_process", lambda **kw: False)
    monkeypatch.setattr(arb, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})
    clear_res = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert clear_res["ok"] is True
    assert clear_res["cleared"] is True
    assert orch.arbiter.get_unresolved_operation() is None
