"""Fault injection and ordering tests for evidence, audit history and export publication."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from itertools import permutations
from pathlib import Path
from unittest.mock import Mock

import pytest

from bmw_ai_bridge.file_io import atomic_write_file_set
from bmw_ai_bridge.orchestrator.models import GuardedPlanSpec
from bmw_ai_bridge.orchestrator.post_exec import record_live_post_exec_audit
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server_helpers.health_audit_helpers import (
    evaluate_psdz_forensics_result,
    parse_dde_operating_hours,
)


@pytest.mark.parametrize("per_day", [(1, 120), (120, 120), (171,), (1, 2, 130)])
@pytest.mark.parametrize("reverse", [True, False])
def test_recent_audit_matches_full_ordering_across_daily_rotation(cfg, per_day, reverse):
    gate = SafetyGate(cfg)
    all_events = []
    for day, size in enumerate(per_day):
        when = datetime(2026, 12, 27, tzinfo=timezone.utc) - timedelta(days=day)
        path = cfg.paths.audit_dir / f"audit_{when.date()}.jsonl"
        events = [
            {"ts": (when + timedelta(seconds=index)).isoformat(), "event": f"{day}-{index}"}
            for index in range(size)
        ]
        if reverse:
            events.reverse()
        all_events.extend(events)
        path.write_text("".join(json.dumps(item) + "\n" for item in events), encoding="utf-8")
    ordered = sorted(all_events, key=lambda item: item["ts"])
    for limit in (1, 17, 40):
        result = gate.read_recent_audit_with_metadata(limit=limit)
        assert result["complete"] is True
        assert result["entries"] == ordered[-limit:]
        assert gate.read_recent_audit(limit=limit) == result["entries"]


def test_audit_history_keeps_file_order_for_equal_instants_and_reports_malformed_lines(cfg):
    gate = SafetyGate(cfg)
    path = cfg.paths.audit_dir / "audit_2026-12-27.jsonl"
    entries = [
        {"ts": "2026-12-27T13:00:00+01:00" if n % 2 else "2026-12-27T12:00:00Z", "event": f"same-{n}"}
        for n in range(10)
    ]
    path.write_text("{bad-json}\n" + "".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8")
    result = gate.read_recent_audit_with_metadata(limit=3)
    assert result["entries"] == entries[-3:]
    assert result["complete"] is False
    assert result["skipped_malformed_lines"] == 1


@pytest.mark.parametrize("outcome", ["NOT_SENT", "UNKNOWN"])
@pytest.mark.parametrize("disk_error", [True, False])
def test_post_exec_audit_preserves_status_without_raw_worker_data(outcome, disk_error):
    sink = Mock()
    if disk_error:
        sink.write_audit.side_effect = OSError("disk full")
    spec = GuardedPlanSpec(
        audit_event="example", op="synthetic", risk="coding", bus_owner="esys",
        bus_operation="example", confirm_vehicle_stationary_pn_brake=True,
    )
    result = {
        "ok": False, "error_code": "ERR_TEST", "execution_outcome": outcome,
        "do_not_retry_vehicle_operation": outcome == "UNKNOWN", "completed_steps": ["one"] if outcome == "UNKNOWN" else [],
        "raw": {"secret": "must-not-be-persisted"},
    }
    record_live_post_exec_audit(
        sink, spec=spec, consumed_hash="test-token", audit_vin="WBA00000XAA000001", exec_ok=False,
        dur_ms=37, err_msg="", session_close_info=None, arbiter_clear_failed_info=None, res=result,
    )
    assert result["execution_outcome"] == outcome
    assert result["error_code"] == "ERR_TEST"
    sink.mark_plan_outcome.assert_called_once_with("test-token", ok=False, outcome=outcome)
    sink.write_audit.assert_called_once()
    if disk_error:
        assert result["audit_write_ok"] is False
        assert "disk full" in result["audit_write_error"]
    else:
        audit = sink.write_audit.call_args.args[1]
        assert audit["execution_outcome"] == outcome
        assert audit["error_code"] == "ERR_TEST"
        assert audit["operation_outcome"]["state"] == outcome
        assert "must-not-be-persisted" not in json.dumps(audit)
        if outcome == "UNKNOWN":
            assert audit["do_not_retry_vehicle_operation"] is True


def test_second_file_sync_failure_cleans_both_temps_and_preserves_prior_exports(tmp_path, monkeypatch):
    first, second = tmp_path / "existing.xml", tmp_path / "existing.json"
    first.write_bytes(b"old XML")
    second.write_bytes(b"old JSON")
    marker = tmp_path / "new.ready"
    fsync = Mock(side_effect=[None, OSError("second fsync failed")])
    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(OSError, match="second fsync failed"):
        atomic_write_file_set([(first, b"new XML"), (second, b"new JSON")], strict_fsync=True, marker_path=marker)
    assert first.read_bytes() == b"old XML"
    assert second.read_bytes() == b"old JSON"
    assert set(tmp_path.iterdir()) == {first, second}


def test_partial_stage_write_never_leaves_temp_or_deletes_an_unrelated_temp(tmp_path, monkeypatch):
    existing = tmp_path / "write.xml.tmp.someone-else"
    existing.write_bytes(b"untouched")
    write = Path.write_bytes

    def partial_write(path, data):
        write(path, data[:1])
        raise OSError("interrupted write")

    monkeypatch.setattr(Path, "write_bytes", partial_write)
    with pytest.raises(OSError, match="interrupted write"):
        atomic_write_file_set([(tmp_path / "write.xml", b"payload")])
    assert existing.read_bytes() == b"untouched"
    assert set(tmp_path.iterdir()) == {existing}


def test_final_marker_not_published_if_second_target_replace_fails(tmp_path, monkeypatch):
    first, second, marker = tmp_path / "first", tmp_path / "second", tmp_path / "ready"
    replace = os.replace

    def fail_second(src, dst):
        if Path(dst) == second:
            raise OSError("second rename failed")
        replace(src, dst)

    monkeypatch.setattr(os, "replace", fail_second)
    with pytest.raises(OSError, match="second rename failed"):
        atomic_write_file_set([(first, b"A"), (second, b"B")], marker_path=marker)
    assert not marker.exists() and not second.exists()
    assert not list(tmp_path.glob("*.tmp.*"))


@pytest.mark.parametrize("unit,value", [("s", 7200), ("min", 120), ("h", 2)])
def test_dde_time_unit_must_belong_to_the_same_signal_in_the_same_set(unit, value):
    actual = {"BETRIEBSSTUNDEN_WERT": value, "BETRIEBSSTUNDEN_EINH": unit}
    unrelated = {"SENSOR_WERT": 1234, "SENSOR_EINH": "s"}
    for rows in permutations((actual, unrelated)):
        verdict, audit = Mock(), {}
        parse_dde_operating_hours({"ok": True, "sets": list(rows)}, "synthetic", audit, verdict)
        assert audit["operating_hours"] == 2.0
        verdict.ok.assert_called_once()


@pytest.mark.parametrize("sets", [
    [{"BETRIEBSSTUNDEN_WERT": 7200}, {"SENSOR_EINH": "s"}],
    [{"SENSOR_WERT": 7200, "SENSOR_EINH": "s"}],
    [{"BETRIEBSSTUNDEN_WERT": 7200, "SENSOR_EINH": "s"}],
])
def test_dde_never_converts_unpaired_or_unrelated_time(sets):
    verdict, audit = Mock(), {}
    parse_dde_operating_hours({"ok": True, "sets": sets}, "synthetic", audit, verdict)
    assert audit.get("operating_hours") is None
    verdict.unavailable.assert_called_once()


@pytest.mark.parametrize("odometer", [None, {}, {"ok": False}, {"ram_km": "unknown"}, {"ram_km": False}])
def test_partial_forensics_without_a_gwsz_reading_never_claims_full_coverage(odometer):
    verdict = Mock()
    audit = {"vin": "WBA00000XAA000001", "odometer_sources": {}}
    response = {
        "ok": True, "vcm_backup": {"vin": audit["vin"]},
        "odometer": odometer, "ecu_context": [{"diag_addr": "0x40"}],
    }
    evaluate_psdz_forensics_result(response, audit=audit, vb=verdict, motor_grp="g_motor", discovered_prgs={})
    assert "psdz_forensics_complete" not in {call.args[0] for call in verdict.ok.call_args_list}
    assert "psdz_forensics_complete" in {call.args[0] for call in verdict.unavailable.call_args_list}
    assert not audit["odometer_sources"]
