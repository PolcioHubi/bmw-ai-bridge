"""Offline contracts for vehicle identity, telemetry, one-shot plans and worker outcomes."""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from itertools import permutations
from pathlib import Path
from unittest.mock import Mock

import pytest

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.mcp_helpers.responses import extract_max_numeric_value
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.orchestrator.post_exec import (
    attach_session_close_to_result,
    detect_unresolved_mutating_result,
)
from bmw_ai_bridge.safety.plans import PlanLedger
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.ista_live_helpers import (
    _classify_mutating_ta_outcome,
    _enforce_new_ta_report_artifact,
    _snapshot_result_dir_detailed,
)

from tests._helpers import _create_verified_backup

VIN_A = "WBA00000XAA000001"
VIN_B = "WBA000001AA000002"


@pytest.fixture
def offline_server(cfg, monkeypatch):
    orch = ExecutionOrchestrator(cfg)
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda **kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
    monkeypatch.setattr(orch.ista_net, "call", Mock(side_effect=AssertionError("unexpected worker dispatch")))
    try:
        yield orch, create_server(cfg, orchestrator=orch)._tool_manager._tools
    finally:
        orch.close()


@pytest.mark.parametrize("initial", [(VIN_A, VIN_B), (VIN_B, VIN_A), (VIN_A, VIN_A), ()])
def test_connect_never_loses_a_vin_conflict_to_a_later_single_read(offline_server, monkeypatch, initial):
    orch, tools = offline_server
    orch.arbiter.record_vehicle_context(vin=VIN_B, rpm=0, voltage_v=13.7)
    calls = []

    def fake_job(command, params, **kwargs):
        job = params.get("job")
        calls.append(job)
        if command == "ediabas_init" or job == "IDENT_FUNKTIONAL":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, *({"VIN": vin} for vin in initial)]}
        if job == "STATUS_FAHRGESTELLNUMMER":
            return {"ok": True, "sets": [{"VIN": VIN_A}]}
        return {"ok": False}

    monkeypatch.setattr(orch.ista_net, "call", fake_job)
    result = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip="169.254.2.3", auto_discover_enet=False))
    assert "IDENT" in calls, result
    if len(set(initial)) > 1:
        assert result["ok"] is False
        assert "VIN" in result["error_code"]
        assert not orch.arbiter.get_fresh_context()
    else:
        assert result["ok"] is True, result
        assert result["vin"] == orch.arbiter.get_fresh_context()["vin"] == VIN_A
        assert result["telemetry_complete"] is False
        assert result["rpm"] is None and result["voltage_v"] is None


def _speed(*rows):
    return extract_max_numeric_value({"ok": True, "sets": list(rows)}, ("SPEED", "GESCHWINDIGKEIT"))


@pytest.mark.parametrize("name", ["SPEED_STATUS", "SPEED_ID", "SPEED_TARGET", "SPEED_INFO", "SPEED_UNIT"])
def test_numeric_speed_metadata_is_not_a_standstill_measurement(name):
    assert _speed({name: 0}) is None


@pytest.mark.parametrize("unit,factor", [("m/s", 3.6), ("km/h", 1.0), ("cm/s", 0.036), ("mph", 1.609344)])
def test_fastest_wheel_wins_in_every_row_order(unit, factor):
    rows = ({"SPEED": 0}, {"SPEED_VR_WERT": -2, "SPEED_VR_EINH": unit}, {"SPEED_HL": 0})
    for order in permutations(rows):
        assert _speed(*order) == pytest.approx(2 * factor)


@pytest.mark.parametrize("bad", [{"SPEED_VR": "NaN"}, {"SPEED_VR": "inf"}, {"SPEED_VR": 0, "SPEED_VR_UNIT": "%"}])
def test_indeterminate_wheel_cannot_prove_zero_but_motion_is_preserved(bad):
    assert _speed(bad) is None
    for order in permutations((bad, {"SPEED_VL": 0})):
        assert _speed(*order) is None
        assert _speed(*order, {"SPEED_HR": 10}) == pytest.approx(10)


def test_motor_rpm_voltage_and_speed_age_while_waiting_for_context_lock(cfg, monkeypatch):
    arbiter = VehicleBusArbiter(mutex_name=cfg.safety.bus_mutex_name, state_file=Path(cfg.safety.bus_state_file))
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(time, "monotonic", clock)
    arbiter.record_vehicle_context(vin=VIN_A, rpm=0, voltage_v=13.4, vehicle_speed_kmh=0)
    assert arbiter.get_fresh_context()["vehicle_speed_kmh"] == 0
    lock = arbiter._lock

    @contextmanager
    def delayed():
        with lock:
            clock.return_value += 16.0
            yield

    monkeypatch.setattr(arbiter, "_lock", delayed())
    fresh = arbiter.get_fresh_context(vin=VIN_A, voltage_max_age_s=15, rpm_max_age_s=15)
    assert fresh["vin"] == VIN_A
    assert {"voltage_v", "rpm", "vehicle_speed_kmh"}.isdisjoint(fresh)


def test_token_expiring_during_lock_wait_cannot_be_consumed(monkeypatch):
    ledger = PlanLedger()
    payload = {"op": "synthetic", "risk": "coding", "vin": VIN_A}
    clock = Mock(return_value=100.0)
    monkeypatch.setattr(time, "monotonic", clock)
    token = ledger.register_plan(payload, ttl_s=30.0)
    lock = ledger._plan_lock

    @contextmanager
    def delayed():
        with lock:
            clock.return_value += 31.0
            yield

    monkeypatch.setattr(ledger, "_plan_lock", delayed())
    ok, _, message = ledger.verify_plan_hash(payload, token, consume=True)
    assert not ok and "expir" in message.lower()
    assert ledger._plans[token].status == "expired"


def test_same_plan_has_one_consumer_under_contention():
    ledger = PlanLedger()
    payload = {"op": "synthetic", "vin": VIN_A}
    token = ledger.register_plan(payload)
    ready = threading.Barrier(8, timeout=10)

    def try_consume(_):
        ready.wait()
        return ledger.verify_plan_hash(payload, token, consume=True)[0]

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert list(pool.map(try_consume, range(8))).count(True) == 1
    assert not ledger.verify_plan_hash(payload, token, consume=True)[0]


@pytest.mark.parametrize("field", ["execution_confirmed", "pre_snapshot_complete", "post_snapshot_complete"])
@pytest.mark.parametrize("value", ["missing", "true", None, False, 1, True])
def test_mutating_report_requires_explicit_boolean_evidence(tmp_path, field, value):
    before = _snapshot_result_dir_detailed(tmp_path)
    report = tmp_path / "report.xml"
    report.write_text("<TestReport status='completed'/>", encoding="utf-8")
    raw = {
        "ok": True,
        "execution_outcome": "CONFIRMED_OK",
        "ta_process_launched": True,
        "exit_code": 0,
        "execution_confirmed": True,
        "pre_snapshot_complete": True,
        "post_snapshot_complete": True,
        "final_report_file": str(report),
        "correlated_report_files": [str(report)],
        "parsed_results": {"ok": True, "status": "ok", "positive_completion": True},
    }
    if value == "missing":
        del raw[field]
    else:
        raw[field] = value
    result = _enforce_new_ta_report_artifact(raw, tmp_path, before, is_mutating=True)
    assert result["ok"] is (value is True)
    if value is True:
        assert result["execution_outcome"] == "CONFIRMED_OK"
    else:
        assert result["execution_outcome"] == "UNKNOWN", result
        assert detect_unresolved_mutating_result(result, bus_owner="ista_operation") is not None


@pytest.mark.parametrize("status", ["error", "cancelled"])
def test_report_failure_after_partial_progress_cannot_confirm_total_rejection(status):
    raw = {
        "ok": False,
        "ta_process_launched": True,
        "pre_snapshot_complete": True,
        "post_snapshot_complete": True,
        "execution_confirmed": False,
        "correlated_report_files": ["report.xml"],
        "parsed_results": {
            "ok": True,
            "status": status,
            "test_plan_items": [{"id": "step1", "status": "completed"}, {"id": "step2", "status": status}],
        },
    }
    out = _classify_mutating_ta_outcome(raw)
    assert out["execution_outcome"] == "UNKNOWN" and out["unresolved"] is True


@pytest.mark.parametrize("ok", [True, False])
@pytest.mark.parametrize("close", [{"execution_state": "UNKNOWN"}, {"process_left_running": True}, {"bus_latched_unresolved": True}])
def test_uncertain_session_close_protects_primary_outcome_from_retry(ok, close):
    result = attach_session_close_to_result({"ok": ok}, close)
    assert result["ok"] is ok
    assert result["session_close"] == close
    assert result["session_close_unresolved"] is True
    assert result["do_not_retry_vehicle_operation"] is True



@pytest.mark.parametrize("targets", [["ALL", "bdc"], ["bad!", "all"], ["ALL", "ALL"]])
def test_mixed_target_selection_never_expands_a_reset_request(offline_server, targets):
    orch, tools = offline_server
    result = json.loads(tools["ista_abl_session"].fn(
        action="reboot_ecus", ecu_sgbds=targets, vin=VIN_A, enet_ip="169.254.2.3", dry_run=True,
    ))
    assert result["ok"] is False
    assert result["error_code"] == "ERR_INVALID_INPUT"
    assert not result.get("plan_hash")
    orch.ista_net.call.assert_not_called()



@pytest.mark.parametrize("state", ["clear", "busy", "unknown"])
def test_unreachable_esys_server_only_releases_persistent_session_when_absent(offline_server, monkeypatch, state):
    orch, tools = offline_server
    arbiter = orch.arbiter
    assert arbiter.set_esys_server_connection(True, vin=VIN_A, target_ip="169.254.2.3", interface="ENET")
    monkeypatch.setattr(arbiter, "external_bus_state", lambda **kw: {
        "state": state, "processes": ["E-Sys.exe"] if state == "busy" else [], "error": "probe failed" if state == "unknown" else "",
    })
    stop = Mock(return_value={"ok": True, "already_stopped": True, "exit_code": 3})
    monkeypatch.setattr(orch.esys_cli, "stop_batch_server", stop)
    result = json.loads(tools["esys_ecu_advanced"].fn(batch_command="server_stop", dry_run=False))
    stop.assert_called_once()
    assert result["ok"] is (state == "clear"), result
    assert arbiter.get_esys_server_session_snapshot()[0] is (state != "clear")
    if state != "clear":
        assert not result.get("already_stopped")


@pytest.mark.parametrize("payload", [
    {"ok": False, "error": "worker disappeared"},
    {"ok": False, "execution_outcome": "NOT_SENT", "ta_process_launched": True},
    {"ok": False, "ta_process_launched": False, "exit_code": 1},
    {"ok": False, "execution_outcome": "CONFIRMED_REJECTED", "ta_process_launched": True,
     "pre_snapshot_complete": True, "post_snapshot_complete": True},
])
def test_unproven_or_contradictory_ta_failure_cannot_grant_retry(payload):
    result = _classify_mutating_ta_outcome(payload)
    assert result["execution_outcome"] == "UNKNOWN"
    assert result["unresolved"] is True



@pytest.mark.parametrize("failures", [0, 1, 100])
def test_verified_backup_is_only_listed_after_quarantine_marker_removed(offline_server, tmp_path, monkeypatch, failures):
    orch, tools = offline_server
    fa, svt = tmp_path / "fa.xml", tmp_path / "svt.xml"
    fa.write_text(f'<faList><fa><header vinLong="{VIN_A}"/><standardFA series="G020"/></fa></faList>', encoding="utf-8")
    svt.write_text(f'<svt><vin>{VIN_A}</vin><ecu diagAddress="40"/></svt>', encoding="utf-8")
    original = Path.unlink
    attempts = []

    def unlock(path, *args, **kwargs):
        if path.name == ".unpublished":
            attempts.append(path)
            if len(attempts) <= failures:
                raise PermissionError("held open by another process")
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", unlock)
    result = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, offline_fa_xml=str(fa), offline_svt_xml=str(svt)))
    assert attempts, result
    directory = attempts[0].parent
    assert (directory / "golden_manifest.json").is_file()
    assert orch.safety.verify_backup_dir(directory, expected_vin=VIN_A)["ok"]
    if failures == 100:
        assert len(attempts) < failures
        assert result["ok"] is False and result["error_code"] == "ERR_BACKUP_PUBLICATION", result
        assert attempts[0].exists()
        assert not orch.safety._list_verified_backup_pairs(VIN_A)
    else:
        assert result["ok"] is True, result
        assert not attempts[0].exists()
        assert [p for p, _ in orch.safety._list_verified_backup_pairs(VIN_A)] == [directory]


def test_unpublished_marker_creation_failure_stops_before_reading_workers(offline_server, monkeypatch):
    orch, tools = offline_server
    java = Mock(side_effect=AssertionError("worker should not have started"))
    monkeypatch.setattr(orch.esys_java, "call", java)
    marker_write = Mock(side_effect=PermissionError("read-only"))
    monkeypatch.setattr("bmw_ai_bridge.tools.backup_safety_tools.atomic_write_text_durable", marker_write)
    result = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, enet_ip="169.254.2.3"))
    assert result["ok"] is False and result["error_code"] == "ERR_BACKUP_PUBLICATION", result
    assert marker_write.call_args.args[0].name == ".unpublished"
    assert not orch.safety._list_verified_backup_pairs(VIN_A)
    java.assert_not_called()


def test_explicit_rollback_without_cafd_is_blocked_even_with_an_ncd(offline_server, cfg):
    _, tools = offline_server
    directory = _create_verified_backup(cfg, VIN_A)
    result = json.loads(tools["vehicle_backups_manage"].fn(
        action="rollback_plan", vin=VIN_A, backup_dir=str(directory), target_ecus_hex=["0x40"],
    ))
    assert result["ok"] and result["cafd_requirement_status_by_ecu"] == {"0x40": "empty"}
    assert not result["ready_for_execution"] and result["blocked_by_safety_policy"]
    assert not any(step.get("tool") == "esys_coding_execute" and step.get("ready") for step in result["rollback_steps"])


def test_external_archive_cannot_satisfy_gate_by_itself(offline_server, cfg, tmp_path, monkeypatch):
    orch, tools = offline_server
    with monkeypatch.context() as archive:
        archive.setattr(cfg.paths, "data_dir", tmp_path / "external")
        directory = _create_verified_backup(cfg, VIN_A)
    manifest_path = directory / "golden_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    orch.safety.sign_backup_manifest(manifest)
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert not orch.safety._list_verified_backup_pairs(VIN_A)
    result = json.loads(tools["vehicle_backups_manage"].fn(
        action="rollback_plan", vin=VIN_A, backup_dir=str(directory),
    ))
    assert result["ok"] and result["archival_valid"], result
    assert not result["ready_for_execution"] and "restore_vcm_fa" in result["blocked_steps"]
