"""Wave 3A regression tests for B01 (gear_conflict), B02 (exact/conservative voltage), and B03 (SSOT thresholds)."""

from __future__ import annotations

import json
from typing import Any

import pytest

from bmw_ai_bridge.config import (
    ELEVATED_VOLTAGE_WARN_V,
    MAX_SAFE_VOLTAGE_V,
    MAX_STATIONARY_SPEED_KMH,
    MIN_VOLTAGE_CLEAR_FAULTS_V,
    MIN_VOLTAGE_CODING_V,
    MIN_VOLTAGE_FLASH_V,
    BridgeConfig,
    SafetyConfig,
)
from bmw_ai_bridge.mcp_helpers import extract_max_numeric_value
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.vin_telemetry import (
    _extract_voltage_candidates,
    _extract_voltage_v,
)
from bmw_ai_bridge.tools.param_types import SpeedParam
from tests._helpers import _create_verified_backup

VIN_TEST = "WBXHT3C30G5E48324"
IP_TEST = "169.254.1.10"


def _make_gate_with_backup(cfg: BridgeConfig) -> SafetyGate:
    _create_verified_backup(cfg, VIN_TEST)
    return SafetyGate(cfg)


def _build_connect_mock(
    *,
    gear_sets: list[dict[str, Any]] | None = None,
    voltage_sets: list[dict[str, Any]] | None = None,
    speed_sets: list[dict[str, Any]] | None = None,
    egs_ok: bool = True,
) -> Any:
    """Returns a deterministic `ista_net.call` mock for `vehicle_connect`."""

    def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        sg = str(p.get("sgbd") or "").lower()
        jb = str(p.get("job") or "").upper()
        args = str(p.get("args") or "").upper()
        if sg == "f01" and jb == "IDENT_FUNKTIONAL":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if sg == "g_cas" and jb == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
        if jb in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "AIF_LESEN"):
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "FGNR": VIN_TEST}]}
        if jb == "STATUS_LESEN" and "SPANNUNG" in args:
            return {
                "ok": True,
                "sets": voltage_sets
                if voltage_sets is not None
                else [{"JOB_STATUS": "OKAY", "STAT_SPANNUNG_KLEMME_30_WERT": 13.6, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}],
            }
        if sg == "g_motor" and jb == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_BAC2"}]}
        if sg == "g_motor" and jb == "STATUS_LESEN" and "INMOT" in args:
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if sg == "g_dsc" and jb == "STATUS_LESEN":
            return {
                "ok": True,
                "sets": speed_sets
                if speed_sets is not None
                else [{"JOB_STATUS": "OKAY", "STAT_GESCHWINDIGKEIT_RAD_VL_WERT": 0.0, "STAT_GESCHWINDIGKEIT_RAD_VL_EINH": "km/h"}],
            }
        if sg == "g_egs":
            if not egs_ok:
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            return {
                "ok": True,
                "sets": gear_sets
                if gear_sets is not None
                else [{"JOB_STATUS": "OKAY", "GEAR_TEXT": "P"}],
            }
        return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

    return _fake_call


# =============================================================================
# B01: Conflicting gear readings propagate and hard-block mutations
# =============================================================================


@pytest.mark.parametrize("conflict_str", ["D+P", "N+R", "D+P (source=g_egs.STATUS_LESEN, ts_utc=2026-12-25T18:00:00+00:00)"])
@pytest.mark.parametrize("risk", ["coding", "flash", "fsc", "security_lifecycle", "service_actuation", "clear_faults"])
def test_b01_gear_conflict_hard_blocks_all_mutating_risks_even_with_confirmation(
    cfg: BridgeConfig,
    conflict_str: str,
    risk: Any,
) -> None:
    gate = _make_gate_with_backup(cfg)
    pf = gate.evaluate_preflight(
        risk=risk,
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="",
        gear_conflict=conflict_str,
        has_egs=True,
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        target_ecus_hex=["0x40"],
        register_plan=False,
    )
    assert pf.passed is False, pf.to_dict()
    assert any("conflicting transmission gear" in b.lower() for b in pf.blockers), pf.blockers
    gear_chk = next(c for c in pf.checks if c["name"] == "gear_park_neutral")
    assert gear_chk["ok"] is False
    assert gear_chk["gear_conflict"] == conflict_str


def test_b01_gear_conflict_blocks_engine_running_override_and_has_egs_false(cfg: BridgeConfig) -> None:
    gate = _make_gate_with_backup(cfg)
    pf_run = gate.evaluate_preflight(
        risk="service_actuation",
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=850.0,
        allow_engine_running=True,
        engine_running_rpm_window=(600.0, 1200.0),
        vehicle_speed_kmh=0.0,
        gear_position="P",
        gear_conflict="D+P",
        has_egs=False,
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        register_plan=False,
    )
    assert pf_run.passed is False
    assert any("conflicting transmission gear" in b.lower() for b in pf_run.blockers), pf_run.blockers

    # Read-only and emergency abort remain unblocked
    pf_read = gate.evaluate_preflight(
        risk="read",
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=850.0,
        gear_conflict="D+P",
        register_plan=False,
    )
    assert pf_read.passed is True

    pf_abort = gate.evaluate_preflight(
        risk="flash",
        vin=VIN_TEST,
        gear_conflict="D+P",
        emergency_abort=True,
        register_plan=False,
    )
    assert pf_abort.passed is True


def test_b01_no_conflict_preserves_manual_no_egs_and_unavailable_sensor_paths(cfg: BridgeConfig) -> None:
    gate = _make_gate_with_backup(cfg)

    # Manual / BEV (has_egs=False) with verified 0.0 km/h and NO conflict still passes coding
    pf_manual = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_TEST,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="",
        gear_conflict=None,
        has_egs=False,
        confirm_vehicle_stationary_pn_brake=False,
        telemetry_verified=True,
        target_ecus_hex=["0x40"],
        register_plan=False,
    )
    assert pf_manual.passed is True, pf_manual.blockers

    # Unavailable gear sensor (has_egs=None, no conflict) still allowed when operator confirms for non-critical coding
    pf_unavail = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_TEST,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="",
        gear_conflict=None,
        has_egs=None,
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        target_ecus_hex=["0x40"],
        register_plan=False,
    )
    assert pf_unavail.passed is True, pf_unavail.blockers


def test_b01_vehicle_connect_propagates_and_clears_gear_conflict(
    cfg: BridgeConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    recorded: list[dict[str, Any]] = []
    orig_record = orch.arbiter.record_vehicle_context

    def _spy_record(**kwargs: Any) -> None:
        recorded.append(dict(kwargs))
        fwd = dict(kwargs)
        if "gear_conflict" in fwd:
            import inspect

            if "gear_conflict" not in inspect.signature(orig_record).parameters:
                fwd.pop("gear_conflict", None)
        orig_record(**fwd)

    monkeypatch.setattr(orch.arbiter, "record_vehicle_context", _spy_record)
    try:
        # 1. P+D conflict propagated with source + timestamp
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            _build_connect_mock(gear_sets=[{"JOB_STATUS": "OKAY", "GEAR_TEXT": "P"}, {"GEAR": "D"}]),
        )
        r_pd = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))
        assert r_pd["ok"] is True
        assert r_pd["gear_position"] == ""
        assert sorted(r_pd["gear_conflict"]) == ["D", "P"]
        assert r_pd["gear_conflict_detail"] and "D+P" in r_pd["gear_conflict_detail"]
        assert "source=g_egs." in r_pd["gear_conflict_detail"]
        assert "ts_utc=" in r_pd["gear_conflict_detail"]
        assert recorded[-1]["gear_conflict"] == r_pd["gear_conflict_detail"]
        assert recorded[-1]["gear_measured_mono"] is not None

        # 2. N+R conflict propagated
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            _build_connect_mock(gear_sets=[{"JOB_STATUS": "OKAY", "GEAR_TEXT": "N"}, {"GEAR": "R"}]),
        )
        r_nr = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))
        assert sorted(r_nr["gear_conflict"]) == ["N", "R"]
        assert recorded[-1]["gear_conflict"] and "N+R" in recorded[-1]["gear_conflict"]

        # 3. P+P (consistent labels) clears conflict and yields unambiguous "P"
        monkeypatch.setattr(
            orch.ista_net,
            "call",
            _build_connect_mock(gear_sets=[{"JOB_STATUS": "OKAY", "GEAR_TEXT": "P"}, {"GEAR": "PARK"}]),
        )
        r_pp = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))
        assert r_pp["ok"] is True
        assert r_pp["gear_position"] == "P"
        assert r_pp["gear_conflict"] is None
        assert r_pp["gear_conflict_detail"] is None
        assert recorded[-1]["gear_conflict"] is None

        # Verify SafetyGate accepts the cleared P reading
        gate = _make_gate_with_backup(cfg)
        pf_ok = gate.evaluate_preflight(
            risk="coding",
            vin=VIN_TEST,
            voltage_v=r_pp["voltage_v"],
            rpm=r_pp["rpm"],
            vehicle_speed_kmh=r_pp["vehicle_speed_kmh"],
            gear_position=r_pp["gear_position"],
            gear_conflict=r_pp["gear_conflict_detail"],
            telemetry_verified=True,
            target_ecus_hex=["0x40"],
            register_plan=False,
        )
        assert pf_ok.passed is True, pf_ok.blockers
    finally:
        orch.close()


# =============================================================================
# B02: Unrounded exact voltage & order-independent equal-rank KL30 selection
# =============================================================================


def test_b02_voltage_precision_no_premature_rounding_volts_and_mv(cfg: BridgeConfig) -> None:
    gate = _make_gate_with_backup(cfg)

    # Explicit V unit: 12.199 V MUST NOT round up to 12.20 V
    v_below = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 12.199, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}]}
    )
    v_at = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 12.200, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}]}
    )
    assert v_below == 12.199
    assert v_at == 12.2

    # Equivalent mV unit + unitless mV heuristic
    mv_below = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 12199, "STAT_SPANNUNG_KLEMME_30_EINH": "mV"}]}
    )
    mv_at = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 12200, "STAT_SPANNUNG_KLEMME_30_EINH": "mV"}]}
    )
    unitless_mv_below = _extract_voltage_v({"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 12199}]})
    assert mv_below == 12.199
    assert mv_at == 12.2
    assert unitless_mv_below == 12.199

    # Upper precision checks: 15.001 V preserved unrounded; 15.801 V rejected > 15.8 V
    v_15001 = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 15.001, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}]}
    )
    v_15001_mv = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 15001, "STAT_SPANNUNG_KLEMME_30_EINH": "mV"}]}
    )
    v_15801 = _extract_voltage_v(
        {"ok": True, "sets": [{"STAT_SPANNUNG_KLEMME_30_WERT": 15.801, "STAT_SPANNUNG_KLEMME_30_EINH": "V"}]}
    )
    assert v_15001 == 15.001
    assert v_15001_mv == 15.001
    assert v_15801 == 15.801

    # SafetyGate decisions on exact boundaries
    pf_12199 = gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=v_below, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    )
    assert pf_12199.passed is False
    assert any("12.199" in b for b in pf_12199.blockers), pf_12199.blockers

    pf_12200 = gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=v_at, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    )
    assert pf_12200.passed is True, pf_12200.blockers

    pf_15801 = gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=v_15801, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    )
    assert pf_15801.passed is False
    assert any("15.801" in b for b in pf_15801.blockers), pf_15801.blockers

    pf_15800 = gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=15.800, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    )
    assert pf_15800.passed is True, pf_15800.blockers
    assert any("elevated" in w.lower() for w in pf_15800.warnings), pf_15800.warnings


@pytest.mark.parametrize(
    ("pair", "expected"),
    [
        ((12.5, 11.9), 11.9),       # Under coding floor (12.2) regardless of order
        ((13.5, 13.0), 13.0),       # Under flash floor (13.2) regardless of order
        ((13.5, 16.1), 16.1),       # Over MAX_SAFE_VOLTAGE_V (15.8) regardless of order
        ((11.8, 16.1), 16.1),       # Both bounds violated -> overvoltage fails all risks
        ((13.5, 15.5), 15.5),       # Both >= 13.2 -> preserve elevated > 15.2 warning
        ((12.5, 15.5), 12.5),       # Low bound < 13.2 beats elevated warning for flash safety
        ((12.2, 12.199), 12.199),   # Exact sub-0.01 V drop below coding floor
    ],
)
def test_b02_equal_rank_kl30_sets_order_independent_conservative(
    pair: tuple[float, float],
    expected: float,
) -> None:
    a, b = pair
    res_ab = {
        "ok": True,
        "sets": [
            {"STAT_SPANNUNG_KLEMME_30_WERT": a, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
            {"STAT_SPANNUNG_KLEMME_30_WERT": b, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
        ],
    }
    res_ba = {
        "ok": True,
        "sets": [
            {"STAT_SPANNUNG_KLEMME_30_WERT": b, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
            {"STAT_SPANNUNG_KLEMME_30_WERT": a, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
        ],
    }
    v_ab, cands_ab = _extract_voltage_candidates(res_ab)
    v_ba, cands_ba = _extract_voltage_candidates(res_ba)
    assert v_ab == expected
    assert v_ba == expected
    assert cands_ab == cands_ba == sorted([a, b])


def test_b02_vehicle_connect_equal_rank_kl30_order_independence(
    cfg: BridgeConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    try:
        sets_hi_lo = [
            {"STAT_SPANNUNG_KLEMME_30_WERT": 12.5, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
            {"STAT_SPANNUNG_KLEMME_30_WERT": 11.9, "STAT_SPANNUNG_KLEMME_30_EINH": "V"},
        ]
        sets_lo_hi = list(reversed(sets_hi_lo))

        monkeypatch.setattr(orch.ista_net, "call", _build_connect_mock(voltage_sets=sets_hi_lo))
        r1 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))

        monkeypatch.setattr(orch.ista_net, "call", _build_connect_mock(voltage_sets=sets_lo_hi))
        r2 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))

        assert r1["voltage_v"] == 11.9
        assert r2["voltage_v"] == 11.9
        assert r1["voltage_conflict"] == [11.9, 12.5]
        assert r2["voltage_conflict"] == [11.9, 12.5]
    finally:
        orch.close()


# =============================================================================
# B03: Single source of truth for AGENTS.md §8 thresholds & exact 0.0 km/h
# =============================================================================


def test_b03_policy_threshold_ssot_and_config_bounds() -> None:
    assert MIN_VOLTAGE_CLEAR_FAULTS_V == 10.5
    assert MIN_VOLTAGE_CODING_V == 12.2
    assert MIN_VOLTAGE_FLASH_V == 13.2
    assert ELEVATED_VOLTAGE_WARN_V == 15.2
    assert MAX_SAFE_VOLTAGE_V == 15.8
    assert MAX_STATIONARY_SPEED_KMH == 0.0

    # SafetyConfig cannot weaken floors below AGENTS.md §8
    for bad_coding in (11.5, 12.0, 12.199, 15.801):
        with pytest.raises(ValueError):
            SafetyConfig(min_voltage_coding_v=bad_coding)
    for bad_flash in (12.5, 13.0, 13.199, 15.801):
        with pytest.raises(ValueError):
            SafetyConfig(min_voltage_flash_v=bad_flash)

    ok_cfg = SafetyConfig(min_voltage_coding_v=12.2, min_voltage_flash_v=13.2)
    assert ok_cfg.min_voltage_coding_v == 12.2
    assert ok_cfg.min_voltage_flash_v == 13.2

    # SpeedParam description stays aligned with SSOT 0 km/h
    field_info = SpeedParam.__metadata__[0]
    assert field_info.description == "Optional vehicle speed (km/h); must be 0 for mutating ops."


def test_b03_runtime_config_mutation_cannot_weaken_voltage_floors(cfg: BridgeConfig) -> None:
    gate = _make_gate_with_backup(cfg)
    # Attempt to weaken thresholds after SafetyConfig.__post_init__
    cfg.safety.min_voltage_coding_v = 11.5
    cfg.safety.min_voltage_flash_v = 12.5

    # Coding boundaries: 12.199 rejected, 12.200 accepted
    assert gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=12.199, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    ).passed is False
    assert gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=12.2, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    ).passed is True

    # Flash boundaries: 13.199 rejected, 13.200 accepted
    assert gate.evaluate_preflight(
        risk="flash", vin=VIN_TEST, voltage_v=13.199, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    ).passed is False
    assert gate.evaluate_preflight(
        risk="flash", vin=VIN_TEST, voltage_v=13.2, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        target_ecus_hex=["0x40"], register_plan=False,
    ).passed is True


@pytest.mark.parametrize("bad_speed", [0.004, 0.1, 0.4, 0.5, -0.1])
def test_b03_exact_zero_speed_required_both_standstill_paths(cfg: BridgeConfig, bad_speed: float) -> None:
    gate = _make_gate_with_backup(cfg)

    # Path 1: Standard mutating standstill check (engine off)
    pf_std = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=0.0,
        vehicle_speed_kmh=bad_speed,
        gear_position="P",
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        target_ecus_hex=["0x40"],
        register_plan=False,
    )
    assert pf_std.passed is False, f"speed={bad_speed} unexpectedly passed standard standstill check"
    assert any("stationary (0 km/h)" in b.lower() for b in pf_std.blockers), pf_std.blockers

    # Path 2: Engine-running service_actuation standstill check
    pf_run = gate.evaluate_preflight(
        risk="service_actuation",
        vin=VIN_TEST,
        voltage_v=13.6,
        rpm=850.0,
        allow_engine_running=True,
        engine_running_rpm_window=(600.0, 1200.0),
        vehicle_speed_kmh=bad_speed,
        gear_position="P",
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        register_plan=False,
    )
    assert pf_run.passed is False, f"speed={bad_speed} unexpectedly passed engine-running standstill check"
    assert any("stationary (0 km/h)" in b.lower() for b in pf_run.blockers), pf_run.blockers


def test_b03_zero_speed_accepted_and_multi_wheel_unrounded_motion_blocks(
    cfg: BridgeConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = _make_gate_with_backup(cfg)

    # Exact 0.0 km/h passes both paths
    assert gate.evaluate_preflight(
        risk="coding", vin=VIN_TEST, voltage_v=13.6, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
        telemetry_verified=True, target_ecus_hex=["0x40"], register_plan=False,
    ).passed is True
    assert gate.evaluate_preflight(
        risk="service_actuation", vin=VIN_TEST, voltage_v=13.6, rpm=850.0,
        allow_engine_running=True, engine_running_rpm_window=(600.0, 1200.0),
        vehicle_speed_kmh=0.0, gear_position="P", confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True, register_plan=False,
    ).passed is True

    # Multi-wheel speed reading where 3 wheels are 0.0 and 1 wheel is 0.004 km/h (would have rounded to 0.00!)
    wheel_sets_tiny = [
        {
            "JOB_STATUS": "OKAY",
            "STAT_GESCHWINDIGKEIT_RAD_VL_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_VR_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_HL_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_HR_WERT": 0.004,
            "STAT_GESCHWINDIGKEIT_RAD_HR_EINH": "km/h",
        }
    ]
    assert extract_max_numeric_value({"ok": True, "sets": wheel_sets_tiny}, ("GESCHWINDIGKEIT", "SPEED")) == 0.004

    # Multi-wheel with unit conversion (0.1 m/s -> 0.36 km/h) in vehicle_connect must remain unrounded and block SafetyGate
    wheel_sets_mps = [
        {
            "JOB_STATUS": "OKAY",
            "STAT_GESCHWINDIGKEIT_RAD_VL_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_VR_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_HL_WERT": 0.0,
            "STAT_GESCHWINDIGKEIT_RAD_HR_WERT": 0.1,
            "STAT_GESCHWINDIGKEIT_RAD_HR_EINH": "m/s",
        }
    ]
    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    try:
        monkeypatch.setattr(orch.ista_net, "call", _build_connect_mock(speed_sets=wheel_sets_tiny))
        r_tiny = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))
        assert r_tiny["vehicle_speed_kmh"] == 0.004

        monkeypatch.setattr(orch.ista_net, "call", _build_connect_mock(speed_sets=wheel_sets_mps))
        r_mps = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_TEST))
        assert r_mps["vehicle_speed_kmh"] == pytest.approx(0.36)

        for spd_val in (r_tiny["vehicle_speed_kmh"], r_mps["vehicle_speed_kmh"]):
            pf_move = gate.evaluate_preflight(
                risk="coding",
                vin=VIN_TEST,
                voltage_v=13.6,
                rpm=0.0,
                vehicle_speed_kmh=spd_val,
                gear_position="P",
                confirm_vehicle_stationary_pn_brake=True,
                telemetry_verified=True,
                target_ecus_hex=["0x40"],
                register_plan=False,
            )
            assert pf_move.passed is False, f"non-zero wheel speed {spd_val} was not blocked"
    finally:
        orch.close()
