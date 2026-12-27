"""Offline regression tests for Audit P0-01 (EDIABAS partial read loss & telemetry completeness)
and P0-04 (EDIABAS mutating result loss -> UNKNOWN unresolved signal, lock persistence, no re-send).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.clients._worker_ipc import BusGuardMixin
from bmw_ai_bridge.config import BridgeConfig, PathsConfig, WorkersConfig
from bmw_ai_bridge.diagnostics.dtc import is_unresolved_response
from bmw_ai_bridge.mcp_helpers.responses import extract_max_numeric_value
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server_helpers.vin_telemetry import (
    _extract_engine_rpm,
    _extract_voltage_v,
    assess_ediabas_telemetry_completeness,
    has_ediabas_read_loss,
)
from bmw_ai_bridge.tools.context import ServerContext
from bmw_ai_bridge.tools.health_audit_tools import register_health_audit_tools
from bmw_ai_bridge.tools.setup_tools import register_setup_tools

TEST_VIN = "WBA3A5C51CF256987"


class _FakeMCP:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **_kwargs: Any) -> Any:
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _dec


class _FakeIstaKb:
    def health(self) -> dict[str, Any]:
        return {"ok": True}

    def decode_vin_offline(self, vin: str) -> dict[str, Any]:
        return {
            "vin": vin,
            "type_code_info": {"chassis": "F30", "engine": "N20", "model": "328i"},
        }


class _FakeIstaNet:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def call(self, cmd: str, params: dict[str, Any] | None = None, **_kwargs: Any) -> dict[str, Any]:
        p = dict(params or {})
        self.calls.append((cmd, p))
        return self._handler(cmd, p)

    def dcan_info(self, **_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "ports": []}

    def close_ediabas_session(self) -> dict[str, Any]:
        return {"ok": True, "released": True}


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=tmp_path / "esys",
            psdz_home=tmp_path / "psdz",
            ista_home=tmp_path / "ista",
            ediabas_bin=tmp_path / "ediabas_bin",
            ediabas_ecu=tmp_path / "ediabas_ecu",
            ista_sqlitedbs=tmp_path / "sqlitedbs",
            ista_testmodules=tmp_path / "testmodules",
            java_home=tmp_path / "java",
            data_dir=data_dir,
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=tmp_path / "BmwIstaBridge.exe",
            esys_java_classes=tmp_path / "classes",
        ),
    )
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAuditP0Test_{tmp_path.name}"
    return cfg


def _build_tools(tmp_path: Path, ista_handler: Any) -> tuple[dict[str, Any], VehicleBusArbiter, SafetyGate, _FakeIstaNet]:
    cfg = _make_cfg(tmp_path)
    arbiter = VehicleBusArbiter(
        mutex_name=f"Local\\BmwAuditP0_{tmp_path.name}",
        state_file=tmp_path / "bus_state.json",
    )
    safety = SafetyGate(cfg)
    ista_kb = _FakeIstaKb()
    ista_net = _FakeIstaNet(ista_handler)
    orch = ExecutionOrchestrator(
        cfg,
        arbiter=arbiter,
        safety=safety,
        ista_kb=ista_kb,  # type: ignore[arg-type]
        ista_net=ista_net,  # type: ignore[arg-type]
    )
    ctx = ServerContext(cfg, orch)
    mcp = _FakeMCP()
    register_setup_tools(mcp, ctx)
    register_health_audit_tools(mcp, ctx)
    return mcp.tools, arbiter, safety, ista_net


# =============================================================================
# P0-01: Completeness helper & extractors
# =============================================================================


def test_p0_01_completeness_distinguishes_data_loss_optional_ecu_and_sensor_absent() -> None:
    # Complete clean read
    c = assess_ediabas_telemetry_completeness({"ok": True, "api_ok": True, "sets": [{"STAT_KLEMME_30_WERT": 13.4}]})
    assert c.status == "complete"
    assert c.trusted is True
    assert c.has_data_loss is False

    # (a) Read/data loss cases — even when ok=True!
    for payload in (
        {"ok": True, "unread_sets_count": 1, "sets": [{"STAT_V_RAD_VL_WERT": 0.0}]},
        {"ok": True, "unread_fields_count": 1, "sets": [{"STAT_V_RAD_VL_WERT": 0.0}]},
        {"ok": True, "partial_ecu_errors": True, "sets": [{"STAT_V_RAD_VL_WERT": 0.0}]},
        {"ok": True, "binary_truncated": True, "sets": [{}]},
        {"ok": True, "data_loss": True, "sets": [{}]},
        {"ok": True, "read_incomplete": True, "sets": [{}]},
        {"ok": False, "api_ok": False, "sets": []},
        {"ok": False, "result_sets_read_failed": True, "sets": []},
        {"ok": True, "missing_ecu_job_status_sets": 1, "sets": [{}]},
    ):
        a = assess_ediabas_telemetry_completeness(payload)
        assert a.status == "data_loss", payload
        assert a.trusted is False, payload
        assert a.has_data_loss is True, payload
        assert has_ediabas_read_loss(payload) is True, payload

    # (b) Missing optional ECU in multi-ECU functional broadcast (0 unread sets/fields)
    b_ok = assess_ediabas_telemetry_completeness(
        {"ok": True, "api_ok": True, "partial_ecu_errors": True, "unread_sets_count": 0, "unread_fields_count": 0},
        allow_broadcast_partial=True,
    )
    assert b_ok.status == "optional_ecu_missing"
    assert b_ok.trusted is True
    assert b_ok.has_data_loss is False

    # Broadcast with actual unread field is STILL data_loss!
    b_loss = assess_ediabas_telemetry_completeness(
        {"ok": True, "api_ok": True, "partial_ecu_errors": True, "unread_fields_count": 1},
        allow_broadcast_partial=True,
    )
    assert b_loss.status == "data_loss"
    assert b_loss.trusted is False
    assert b_loss.has_data_loss is True

    # Single-ECU not fitted (IFH-0009)
    nf = assess_ediabas_telemetry_completeness({"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"})
    assert nf.status == "optional_ecu_missing"
    assert nf.trusted is False
    assert nf.has_data_loss is False

    # (c) Sensor/job genuinely absent (SYS-0010)
    sa = assess_ediabas_telemetry_completeness({"ok": False, "error_text": "SYS-0010: JOB NOT FOUND"})
    assert sa.status == "sensor_absent"
    assert sa.trusted is False
    assert sa.has_data_loss is False


def test_p0_01_extractors_reject_partial_zero_and_preserve_positive_motion() -> None:
    # Partial voltage read -> None
    assert _extract_voltage_v({"ok": True, "unread_fields_count": 1, "sets": [{"STAT_KLEMME_30_WERT": 13.5}]}) is None
    assert _extract_voltage_v({"ok": True, "sets": [{"STAT_KLEMME_30_WERT": 13.5}]}) == 13.5

    # Partial RPM read -> None
    assert _extract_engine_rpm({"ok": True, "unread_sets_count": 1, "sets": [{"STAT_MOTORDREHZAHL_WERT": 0.0}]}) is None
    assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 0.0}]}) == 0.0

    # Speed: single 0 + ok=True + 1 unread set or field -> MUST refuse standstill (None)
    assert extract_max_numeric_value(
        {"ok": True, "unread_sets_count": 1, "sets": [{"STAT_V_RAD_VL_WERT": 0.0}]},
        ("GESCHWINDIGKEIT", "SPEED", "V_RAD"),
    ) is None
    assert extract_max_numeric_value(
        {"ok": True, "unread_fields_count": 1, "sets": [{"STAT_V_RAD_VL_WERT": 0.0}]},
        ("GESCHWINDIGKEIT", "SPEED", "V_RAD"),
    ) is None

    # Complete zero sample vs complete sample with 1 wheel moving give different results
    complete_zero = extract_max_numeric_value(
        {
            "ok": True,
            "sets": [{"STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 0.0, "STAT_V_RAD_HL_WERT": 0.0, "STAT_V_RAD_HR_WERT": 0.0}],
        },
        ("GESCHWINDIGKEIT", "SPEED", "V_RAD"),
    )
    complete_moving = extract_max_numeric_value(
        {
            "ok": True,
            "sets": [{"STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 4.2, "STAT_V_RAD_HL_WERT": 0.0, "STAT_V_RAD_HR_WERT": 0.0}],
        },
        ("GESCHWINDIGKEIT", "SPEED", "V_RAD"),
    )
    assert complete_zero == 0.0
    assert complete_moving == 4.2
    assert complete_zero != complete_moving

    # Partial sample with 1 wheel moving MUST preserve positive motion as blocking reason
    partial_moving = extract_max_numeric_value(
        {
            "ok": True,
            "unread_fields_count": 1,
            "sets": [{"STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 9.5}],
        },
        ("GESCHWINDIGKEIT", "SPEED", "V_RAD"),
    )
    assert partial_moving == 9.5


@pytest.mark.parametrize("loss_field", ["unread_sets_count", "unread_fields_count"])
def test_p0_01_vehicle_connect_refuses_standstill_on_partial_zero_and_blocks_manual_bypass(
    tmp_path: Path, loss_field: str
) -> None:
    def _handler(cmd: str, params: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ediabas_init":
            return {"ok": True}
        sgbd = str(params.get("sgbd") or "").lower()
        job = str(params.get("job") or "").upper()
        args = str(params.get("args") or "").upper()
        if job == "IDENT_FUNKTIONAL":
            return {"ok": True, "partial_ecu_errors": True, "unread_sets_count": 0, "unread_fields_count": 0, "sets": [{"JOB_STATUS": "OKAY"}]}
        if sgbd == "g_cas" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "fem_20", "FGNUMMER": TEST_VIN}]}
        if "SPANNUNG" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.4}]}
        if sgbd == "g_motor" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd1729"}]}
        if sgbd == "g_motor" and "INMOT" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if sgbd == "g_dsc" and "GESCHWINDIGKEIT" in args:
            return {"ok": True, loss_field: 1, "sets": [{"JOB_STATUS": "OKAY", "STAT_V_RAD_VL_WERT": 0.0}]}
        if sgbd == "g_egs" and "WAEHLHEBEL" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"}]}
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    tools, arbiter, safety, _ = _build_tools(tmp_path, _handler)
    raw = tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False)
    data = json.loads(raw)

    assert data["ok"] is True
    assert data["vehicle_speed_kmh"] is None
    assert data["telemetry_complete"] is False
    assert "speed" in (data.get("telemetry_read_loss") or {})

    fresh = arbiter.get_fresh_context(vin=TEST_VIN)
    assert fresh.get("vehicle_speed_kmh") is None
    assert "TELEMETRY_READ_LOSS:speed" in str(fresh.get("gear_conflict") or "")

    # Corrupted sample MUST NOT degrade into plain missing data manually bypassable via confirm_vehicle_stationary_pn_brake=True
    pf = safety.evaluate_preflight(
        risk="clear_faults",
        vin=TEST_VIN,
        voltage_v=fresh.get("voltage_v"),
        rpm=fresh.get("rpm"),
        vehicle_speed_kmh=fresh.get("vehicle_speed_kmh"),
        gear_position=str(fresh.get("gear_position") or ""),
        gear_conflict=fresh.get("gear_conflict"),
        telemetry_verified=True,
        confirm_vehicle_stationary_pn_brake=True,
        register_plan=False,
    )
    assert pf.passed is False
    assert any("TELEMETRY_READ_LOSS:speed" in b for b in pf.blockers)


def test_p0_01_vehicle_connect_complete_zero_vs_moving_and_partial_moving(tmp_path: Path) -> None:
    mode = {"speed": "zero"}

    def _handler(cmd: str, params: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ediabas_init":
            return {"ok": True}
        sgbd = str(params.get("sgbd") or "").lower()
        job = str(params.get("job") or "").upper()
        args = str(params.get("args") or "").upper()
        if job == "IDENT_FUNKTIONAL":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if sgbd == "g_cas" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "fem_20", "FGNUMMER": TEST_VIN}]}
        if "SPANNUNG" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.4}]}
        if sgbd == "g_motor" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd1729"}]}
        if sgbd == "g_motor" and "INMOT" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if sgbd == "g_dsc" and "GESCHWINDIGKEIT" in args:
            if mode["speed"] == "zero":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 0.0}]}
            if mode["speed"] == "moving":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 6.5}]}
            return {
                "ok": True,
                "unread_fields_count": 1,
                "sets": [{"JOB_STATUS": "OKAY", "STAT_V_RAD_VL_WERT": 0.0, "STAT_V_RAD_VR_WERT": 11.0}],
            }
        if sgbd == "g_egs" and "WAEHLHEBEL" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_WAEHLHEBEL_STELLUNG_TEXT": "P"}]}
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    tools, arbiter, safety, _ = _build_tools(tmp_path, _handler)

    # 1. Complete zero sample -> allowed
    d_zero = json.loads(tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False))
    assert d_zero["vehicle_speed_kmh"] == 0.0
    assert d_zero["telemetry_complete"] is True
    f0 = arbiter.get_fresh_context(vin=TEST_VIN)
    pf0 = safety.evaluate_preflight(
        risk="clear_faults",
        vin=TEST_VIN,
        voltage_v=f0.get("voltage_v"),
        rpm=f0.get("rpm"),
        vehicle_speed_kmh=f0.get("vehicle_speed_kmh"),
        gear_position=str(f0.get("gear_position") or ""),
        gear_conflict=f0.get("gear_conflict"),
        telemetry_verified=True,
        confirm_vehicle_stationary_pn_brake=False,
        register_plan=False,
    )
    assert pf0.passed is True

    # 2. Complete sample with 1 wheel moving -> blocked
    mode["speed"] = "moving"
    d_mov = json.loads(tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False))
    assert d_mov["vehicle_speed_kmh"] == 6.5
    f1 = arbiter.get_fresh_context(vin=TEST_VIN)
    pf1 = safety.evaluate_preflight(
        risk="clear_faults",
        vin=TEST_VIN,
        voltage_v=f1.get("voltage_v"),
        rpm=f1.get("rpm"),
        vehicle_speed_kmh=f1.get("vehicle_speed_kmh"),
        gear_position=str(f1.get("gear_position") or ""),
        gear_conflict=f1.get("gear_conflict"),
        telemetry_verified=True,
        confirm_vehicle_stationary_pn_brake=True,
        register_plan=False,
    )
    assert pf1.passed is False

    # 3. Partial sample with 1 wheel moving -> motion reading preserved as blocking reason
    mode["speed"] = "partial_moving"
    d_pmov = json.loads(tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False))
    assert d_pmov["vehicle_speed_kmh"] == 11.0
    assert "speed" in (d_pmov.get("telemetry_read_loss") or {})


def test_p0_01_vehicle_connect_partial_gear_invalidates_park_but_preserves_drive(tmp_path: Path) -> None:
    gear_state = {"val": "P"}

    def _handler(cmd: str, params: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ediabas_init":
            return {"ok": True}
        sgbd = str(params.get("sgbd") or "").lower()
        job = str(params.get("job") or "").upper()
        args = str(params.get("args") or "").upper()
        if job == "IDENT_FUNKTIONAL":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if sgbd == "g_cas" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "fem_20", "FGNUMMER": TEST_VIN}]}
        if "SPANNUNG" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.4}]}
        if sgbd == "g_motor" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd1729"}]}
        if sgbd == "g_motor" and "INMOT" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if sgbd == "g_dsc" and "GESCHWINDIGKEIT" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_V_RAD_VL_WERT": 0.0}]}
        if sgbd == "g_egs" and "WAEHLHEBEL" in args:
            return {
                "ok": True,
                "unread_fields_count": 1,
                "sets": [{"JOB_STATUS": "OKAY", "STAT_WAEHLHEBEL_STELLUNG_TEXT": gear_state["val"]}],
            }
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    tools, arbiter, safety, _ = _build_tools(tmp_path, _handler)

    # Partial gear 'P' -> NEVER trusted, records TELEMETRY_READ_LOSS:gear, blocks manual bypass
    d_p = json.loads(tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False))
    assert d_p["gear_position"] == ""
    assert "gear" in (d_p.get("telemetry_read_loss") or {})
    f_p = arbiter.get_fresh_context(vin=TEST_VIN)
    assert "TELEMETRY_READ_LOSS:gear" in str(f_p.get("gear_conflict") or "")
    pf_p = safety.evaluate_preflight(
        risk="clear_faults",
        vin=TEST_VIN,
        voltage_v=f_p.get("voltage_v"),
        rpm=f_p.get("rpm"),
        vehicle_speed_kmh=f_p.get("vehicle_speed_kmh"),
        gear_position=str(f_p.get("gear_position") or ""),
        gear_conflict=f_p.get("gear_conflict"),
        telemetry_verified=True,
        confirm_vehicle_stationary_pn_brake=True,
        register_plan=False,
    )
    assert pf_p.passed is False

    # Partial gear 'D' -> preserved as blocking non-P/N gear!
    gear_state["val"] = "D"
    d_d = json.loads(tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.2", auto_discover_enet=False))
    assert d_d["gear_position"] == "D"
    assert "gear" in (d_d.get("telemetry_read_loss") or {})


def test_p0_01_vehicle_health_report_invalidates_corrupted_and_stale_voltage_rpm(tmp_path: Path) -> None:
    def _handler(cmd: str, params: dict[str, Any]) -> dict[str, Any]:
        if cmd == "ediabas_init":
            return {"ok": True}
        sgbd = str(params.get("sgbd") or "").lower()
        job = str(params.get("job") or "").upper()
        args = str(params.get("args") or "").upper()
        if job == "IDENT_FUNKTIONAL":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if sgbd == "g_cas" and job in ("IDENT", "STATUS_FAHRGESTELLNUMMER"):
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "fem_20", "FGNUMMER": TEST_VIN}]}
        if "SPANNUNG" in args or job in ("STATUS_MESSWERTE_IBS", "STATUS_UBATT"):
            # Corrupted partial voltage sample with ok=True + unread_fields_count=1
            return {"ok": True, "unread_fields_count": 1, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.6}]}
        if sgbd == "g_motor" and ("INMOT" in args or "DREHZAHL" in job or "DREHZAHL" in args):
            # Corrupted partial RPM sample with ok=True + unread_sets_count=1
            return {"ok": True, "unread_sets_count": 1, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": sgbd}]}
        if job == "FS_LESEN":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    tools, arbiter, _, _ = _build_tools(tmp_path, _handler)
    # Pre-seed stale trusted voltage & RPM in arbiter
    arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip="169.254.1.2",
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )
    assert arbiter.get_fresh_context(vin=TEST_VIN).get("voltage_v") == 13.5
    assert arbiter.get_fresh_context(vin=TEST_VIN).get("rpm") == 0.0

    raw = tools["vehicle_health_report"](
        interface="ENET",
        enet_ip="169.254.1.2",
        scan_mode="groups",
        include_psdz_ecu_health=False,
        include_freeze_frames=False,
    )
    rep = json.loads(raw)
    assert rep["voltage_v"] is None
    assert rep["rpm"] is None
    assert "voltage" in (rep.get("telemetry_read_loss") or {})
    assert "rpm" in (rep.get("telemetry_read_loss") or {})

    # Stale cached voltage and RPM MUST be cleared from arbiter!
    fresh = arbiter.get_fresh_context(vin=TEST_VIN)
    assert fresh.get("voltage_v") is None
    assert fresh.get("rpm") is None


# =============================================================================
# P0-04: Mutating result loss -> UNKNOWN unresolved signal, lock persistence
# =============================================================================


def test_p0_04_unresolved_detectors_handle_ediabas_result_unknown() -> None:
    unknown_payloads = [
        {
            "ok": False,
            "unresolved": True,
            "execution_state": "UNKNOWN",
            "execution_outcome": "UNKNOWN",
            "error_code": "ERR_EDIABAS_RESULT_UNKNOWN",
            "job_status": "RESULT_SETS_READ_FAILED",
        },
        {
            "ok": False,
            "unresolved": True,
            "execution_outcome": "UNKNOWN",
            "error_code": "ERR_EDIABAS_RESULT_UNKNOWN",
            "unread_sets_count": 1,
        },
        {"ok": False, "execution_outcome": "UNKNOWN"},
        {"ok": False, "error_code": "ERR_EDIABAS_RESULT_UNKNOWN"},
    ]
    for p in unknown_payloads:
        assert BusGuardMixin._is_unresolved_result(p) is True, p
        assert is_unresolved_response(p) is True, p

    # Confirmed rejection and confirmed success (even with auxiliary field error) are NOT unresolved
    resolved_payloads = [
        {
            "ok": False,
            "execution_outcome": "CONFIRMED_REJECTED",
            "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT",
            "error_code": "ERROR_ECU_CONDITIONS_NOT_CORRECT",
        },
        {
            "ok": True,
            "execution_outcome": "CONFIRMED_OK",
            "job_status": "OKAY",
            "auxiliary_field_errors": True,
            "auxiliary_unread_fields_count": 1,
        },
    ]
    for p in resolved_payloads:
        assert BusGuardMixin._is_unresolved_result(p) is False, p
        assert is_unresolved_response(p) is False, p


@pytest.mark.parametrize(
    "case_name,worker_outcome",
    [
        (
            "no_sets",
            {
                "ok": False,
                "api_ok": False,
                "result_sets_read_failed": True,
                "unresolved": True,
                "execution_state": "UNKNOWN",
                "execution_outcome": "UNKNOWN",
                "error_code": "ERR_EDIABAS_RESULT_UNKNOWN",
                "job_status": "RESULT_SETS_READ_FAILED",
                "process_left_running": False,
                "process_name": "BmwIstaBridge.exe",
                "error": "Post-dispatch result loss (RESULT_SETS_READ_FAILED).",
            },
        ),
        (
            "lost_status_set",
            {
                "ok": False,
                "api_ok": True,
                "unread_sets_count": 1,
                "unresolved": True,
                "execution_state": "UNKNOWN",
                "execution_outcome": "UNKNOWN",
                "error_code": "ERR_EDIABAS_RESULT_UNKNOWN",
                "job_status": "PARTIAL_READ_LOSS (unread_sets=1, unread_fields=0)",
                "process_left_running": False,
                "process_name": "BmwIstaBridge.exe",
                "error": "Post-dispatch result loss (unread_sets=1).",
            },
        ),
        ("exception", RuntimeError("Post-start result loss after dispatching mutating EDIABAS job")),
    ],
)
def test_p0_04_orchestrator_holds_lock_across_restart_and_prevents_resend(
    tmp_path: Path, case_name: str, worker_outcome: Any
) -> None:
    cfg = _make_cfg(tmp_path)
    state_file = tmp_path / "bus_state.json"
    mutex_name = f"Local\\BmwP004_{case_name}_{tmp_path.name}"
    arbiter = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
    safety = SafetyGate(cfg)
    orch = ExecutionOrchestrator(
        cfg,
        arbiter=arbiter,
        safety=safety,
        ista_kb=_FakeIstaKb(),  # type: ignore[arg-type]
        ista_net=_FakeIstaNet(lambda _c, _p: {"ok": True}),  # type: ignore[arg-type]
    )
    arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip="169.254.1.2",
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )

    dispatch_count = 0

    def _live_fn(_ctx: Any, _pf: Any, _grant: Any) -> dict[str, Any]:
        nonlocal dispatch_count
        dispatch_count += 1
        if isinstance(worker_outcome, Exception):
            raise worker_outcome
        return dict(worker_outcome)

    spec = GuardedPlanSpec(
        audit_event="p0_04_test",
        op="ediabas_fs_loeschen",
        risk="clear_faults",
        bus_owner="ediabas",
        bus_operation="ediabas_job:g_cas.FS_LOESCHEN",
        confirm_vehicle_stationary_pn_brake=False,
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.2",
    )
    dry_res = orch.execute_guarded(
        spec,
        dry_run=True,
        dry_run_fn=lambda _c, _pf: {"ok": True},
        live_fn=_live_fn,
    )
    assert dry_res["ok"] is True
    plan_hash = dry_res["plan_hash"]

    if isinstance(worker_outcome, Exception):
        with pytest.raises(RuntimeError):
            orch.execute_guarded(
                spec,
                dry_run=False,
                confirm_plan_hash=plan_hash,
                dry_run_fn=lambda _c, _pf: {"ok": True},
                live_fn=_live_fn,
            )
    else:
        live_res = orch.execute_guarded(
            spec,
            dry_run=False,
            confirm_plan_hash=plan_hash,
            dry_run_fn=lambda _c, _pf: {"ok": True},
            live_fn=_live_fn,
        )
        assert live_res["ok"] is False
        assert live_res["bus_latched_unresolved"] is True

    assert dispatch_count == 1
    assert arbiter.get_unresolved_operation() is not None

    # Simulate process restart by instantiating a brand new arbiter reading the same state_file
    restarted_arbiter = VehicleBusArbiter(mutex_name=mutex_name, state_file=state_file)
    unres_after_restart = restarted_arbiter.get_unresolved_operation()
    assert unres_after_restart is not None and unres_after_restart.get("active") is True
    # Durable in_flight_operation must STILL be present on disk (not cleared!)
    disk_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert disk_state.get("in_flight_operation") is not None
    assert disk_state["in_flight_operation"].get("active") is True

    # Attempting to acquire bus for a re-send MUST fail closed with BusConflictError
    with pytest.raises(BusConflictError):
        with restarted_arbiter.acquire("ediabas", "ediabas_job:g_cas.FS_LOESCHEN", vin=TEST_VIN):
            dispatch_count += 1
    assert dispatch_count == 1


@pytest.mark.parametrize(
    "case_name,worker_outcome,expect_ok",
    [
        (
            "confirmed_rejection",
            {
                "ok": False,
                "api_ok": True,
                "ecu_ok": False,
                "execution_outcome": "CONFIRMED_REJECTED",
                "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT",
                "error": "ECU JOB_STATUS error: ERROR_ECU_CONDITIONS_NOT_CORRECT",
            },
            False,
        ),
        (
            "confirmed_success_with_aux_error",
            {
                "ok": True,
                "api_ok": True,
                "ecu_ok": True,
                "execution_outcome": "CONFIRMED_OK",
                "job_status": "OKAY",
                "auxiliary_field_errors": True,
                "auxiliary_unread_fields_count": 1,
                "auxiliary_error_fields": ["STAT_AUX_INFO"],
            },
            True,
        ),
    ],
)
def test_p0_04_orchestrator_clears_lock_on_confirmed_rejection_and_confirmed_success(
    tmp_path: Path, case_name: str, worker_outcome: dict[str, Any], expect_ok: bool
) -> None:
    cfg = _make_cfg(tmp_path)
    state_file = tmp_path / "bus_state.json"
    arbiter = VehicleBusArbiter(mutex_name=f"Local\\BmwP004Res_{case_name}_{tmp_path.name}", state_file=state_file)
    safety = SafetyGate(cfg)
    orch = ExecutionOrchestrator(
        cfg,
        arbiter=arbiter,
        safety=safety,
        ista_kb=_FakeIstaKb(),  # type: ignore[arg-type]
        ista_net=_FakeIstaNet(lambda _c, _p: {"ok": True}),  # type: ignore[arg-type]
    )
    arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip="169.254.1.2",
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )

    spec = GuardedPlanSpec(
        audit_event="p0_04_resolved_test",
        op="ediabas_fs_loeschen",
        risk="clear_faults",
        bus_owner="ediabas",
        bus_operation="ediabas_job:g_cas.FS_LOESCHEN",
        confirm_vehicle_stationary_pn_brake=False,
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.2",
    )
    plan_hash = orch.execute_guarded(
        spec,
        dry_run=True,
        dry_run_fn=lambda _c, _pf: {"ok": True},
        live_fn=lambda _c, _pf, _g: dict(worker_outcome),
    )["plan_hash"]

    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=plan_hash,
        dry_run_fn=lambda _c, _pf: {"ok": True},
        live_fn=lambda _c, _pf, _g: dict(worker_outcome),
    )
    assert res["ok"] is expect_ok
    assert arbiter.get_unresolved_operation() is None
    disk_state = json.loads(state_file.read_text(encoding="utf-8"))
    assert disk_state.get("in_flight_operation") is None
    if expect_ok:
        assert res.get("auxiliary_field_errors") is True
        assert res.get("auxiliary_error_fields") == ["STAT_AUX_INFO"]


def test_p0_01_04_csharp_ediabas_jobs_contract_markers() -> None:
    cs_text = (ROOT / "workers" / "ista-dotnet" / "Ediabas" / "EdiabasBridge.Jobs.cs").read_text(encoding="utf-8")
    for token in (
        '["execution_outcome"] = "NOT_SENT"',
        '"CONFIRMED_OK"',
        '"CONFIRMED_REJECTED"',
        '"UNKNOWN"',
        '"ERR_EDIABAS_RESULT_UNKNOWN"',
        '["unresolved"] = true',
        '["data_loss"] = hasDataLoss',
        '["read_incomplete"] = readIncomplete',
        '["auxiliary_field_errors"] = true',
        '["result_sets_read_failed"] = true',
    ):
        assert token in cs_text, f"Missing expected C# contract marker: {token}"
