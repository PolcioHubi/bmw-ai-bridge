"""Offline cross-module invariants for the backend audit."""

from __future__ import annotations

import hashlib
from itertools import permutations
from unittest.mock import Mock

import pytest

from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner
from bmw_ai_bridge.server_helpers.coding_readback import _build_written_ncd_metas, capture_vo_targets
from bmw_ai_bridge.server_helpers.coding_validation import NcdEcuBinding, resolve_ncd_paths_once
from bmw_ai_bridge.server_helpers.health_audit_helpers import battery_history_count, has_battery_measurement
from bmw_ai_bridge.server_helpers.ncd_staging import build_verified_ncd_handoff
from bmw_ai_bridge.tools.context import audit_completed
from bmw_ai_bridge.tools.esys_coding_flash_tools import _resolve_coding_type


@pytest.mark.parametrize("order", list(permutations(("A", "A-copy", "B"))))
def test_readback_uses_unique_binding_identity_not_input_list_position(tmp_path, order):
    sources = []
    approved = []
    snapshots = {}
    bindings = {}
    for name in order:
        src = tmp_path / (name + ".ncd")
        snap = tmp_path / ("snap-" + src.name)
        data = name[0].encode("ascii")
        src.write_bytes(data)
        snap.write_bytes(data)
        sources.append(str(src))
        snapshots[str(src)] = str(snap)
        approved.append({"path": str(src), "sha256": hashlib.sha256(data).hexdigest()})
        cid = "000017be" if name.startswith("A") else "000017bf"
        if not any(b.cafd_sgbmid[0] == cid for b in bindings.values()):
            bindings[str(snap)] = NcdEcuBinding(str(snap), "40", (cid, 1, 0, 0), "")
    unique, _, error = resolve_ncd_paths_once([*sources, sources[0]])
    assert not error and unique == sources
    handoff, error = build_verified_ncd_handoff(
        raw_ncds=list(bindings), effective_ncds=list(bindings), ecu_norm="40", ncd_bindings=bindings,
        source_ncd_paths=sources, artifact_hashes={"ncds": approved}, verified_path_map=snapshots,
    )
    assert not error
    metas, records = _build_written_ncd_metas(
        snap_ncds_live=list(snapshots.values()), source_ncd_paths=sources, artifact_hashes={"ncds": approved},
        verified_path_map=snapshots, verified_ncd_handoff=handoff,
    )
    assert len(records) == len(metas) == 2
    assert {m.cafd_id for m in metas} == {"000017be", "000017bf"}
    for m in metas:
        assert snapshots[m.source_path] == str(m.snap_path)
        assert m.precomputed_sha256 == hashlib.sha256(m.snap_path.read_bytes()).hexdigest()


def test_vo_targets_require_full_independently_versioned_scope(tmp_path):
    p = tmp_path / "svt.xml"
    base = '<svt><ecu diagAddress="40"><cafd id="cafd_000017be.caf.001_002_003"/>{}</ecu></svt>'
    p.write_text(base.format(""), encoding="utf-8")
    frozen = capture_vo_targets(str(p), "40")
    p.write_text(base.format('<cafd id="000017bf"/>'), encoding="utf-8")
    assert not capture_vo_targets(str(p), "40")
    assert frozen == ("cafd_000017be.caf.001_002_003",)


@pytest.mark.parametrize("mode,files,expected", [
    (None, None, "fa"), (None, ["a"], "ncd"), ("fdl", ["a"], "ncd"), ("shipment", [], "shipment"),
    ("shipment", ["a"], None), ("fa", ["a"], None), ("unknown", ["a"], None),
])
def test_coding_mode_never_silently_switches_explicit_source(mode, files, expected):
    if expected is None:
        with pytest.raises(ValueError):
            _resolve_coding_type(mode, files)
    else:
        assert _resolve_coding_type(mode, files) == expected


@pytest.mark.parametrize("signal,unit,probe,valid", [
    ("STAT_ISO", "kOhm", "isolation", True), ("STAT_ISO", "V", "isolation", False),
    ("STAT_SOH", "%", "isolation", False), ("STAT_ISOLATION_STATUS", "", "isolation", False),
    ("STAT_SOH", "%", "soh", True), ("STAT_SOH", "V", "soh", False),
    ("STAT_ISO", "kOhm", "soh", False), ("STAT_BATT_HIST", "", "history", True),
    # Result names found in BMW's own SGBDs.
    ("STAT_ANZAHL_ERGEBNISSAETZE", "", "history", True), ("STAT_IBS_USFG_HAEUFIGKEITSZAEHLER", "", "history", True),
    ("STAT_ISOWIDERSTAND", "kOhm", "isolation", True), ("STAT_ISOWIDERSTAND_EXT_TRG", "kOhm", "isolation", True),
    ("STAT_ISOWIDERSTAND_GESAMT", "kOhm", "isolation", True), ("STAT_ISOWIDERSTAND_INTERN", "kOhm", "isolation", True),
    ("STAT_ISOWIDERSTAND_EXT_TRG_PLAUS", "", "isolation", False), ("STAT_ISOWIDERSTAND", "%", "isolation", False),
    ("STAT_ALTERUNG_KAPA_MIN_HVS", "%", "soh", True), ("STAT_ALTERUNG_KAPA_MEAN_HVS", "%", "soh", True),
    ("STAT_ALTERUNG_KAPA_MAX_HVS", "%", "soh", True), ("STAT_ALTERUNG_KAPA_MIN_HVS", "kOhm", "soh", False),
    ("STAT_ALTERUNG_KAPA_MIN_HVS", "%", "isolation", False),
])
def test_battery_read_requires_the_requested_measurement(signal, unit, probe, valid):
    row = {signal + "_WERT": 85, signal + "_EINH": unit}
    assert has_battery_measurement([{"JOB_STATUS": "OKAY"}, row], probe) is valid
    assert not has_battery_measurement([{signal + "_TEXT": "85"}], probe)


def test_battery_history_counts_events_and_ignores_unrelated_values():
    assert battery_history_count([{"STAT_ANZAHL_ERGEBNISSAETZE_WERT": 0}]) == 0
    assert battery_history_count([{"STAT_ANZAHL_ERGEBNISSAETZE_WERT": 3}, {"STAT_SPANNUNG_WERT": 12}]) == 3
    assert battery_history_count(None) == 0


def test_scan_deadline_reserves_time_for_cancellation_and_blocks_late_probes(monkeypatch):
    net = Mock()
    net.call.return_value = {"ok": True}
    scanner = EdiabasScanner(net)
    monkeypatch.setattr("bmw_ai_bridge.diagnostics.scanner.time.monotonic", lambda: 10.0)
    scanner._call_checked("test", "ediabas_job", {"timeout_ms": 60000}, deadline=20.0)
    assert net.call.call_args.kwargs["timeout_s"] == 10.0
    assert 0 < net.call.call_args.args[1]["timeout_ms"] <= 8500
    for deadline in (9, 10, 14):
        assert scanner._call_checked("test", "ediabas_job", {}, deadline=deadline)["execution_outcome"] == "NOT_SENT"
    net.call.assert_called_once()


@pytest.mark.parametrize("status", ["CONFIRMED_OK", "UNKNOWN"])
def test_failed_final_audit_preserves_execution_evidence(status):
    sink = Mock()
    sink.write_audit.side_effect = PermissionError("locked")
    result = {"ok": status == "CONFIRMED_OK", "execution_outcome": status}
    audit_completed(sink, result, "test", {})
    assert result["execution_outcome"] == status
    assert result["ok"] == (status == "CONFIRMED_OK")
    assert result["do_not_retry_vehicle_operation"] and not result["audit_write_ok"]
    sink.write_audit.assert_called_once()
