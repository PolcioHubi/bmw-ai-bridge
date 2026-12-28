"""Wave 2A audit regression tests: #06, #07, #08, #09, #10, #32, and #36."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients.esys.client import EsysClient
from bmw_ai_bridge.config import (
    BridgeConfig,
    MAX_SAFE_VOLTAGE_V,
    MIN_VOLTAGE_CLEAR_FAULTS_V,
    MIN_VOLTAGE_CODING_V,
    MIN_VOLTAGE_FLASH_V,
    PathsConfig,
    SafetyConfig,
    WorkersConfig,
    effective_min_voltage_v,
    load_config,
)
from bmw_ai_bridge.orchestrator.engine import ExecutionOrchestrator
from bmw_ai_bridge.orchestrator.models import GuardedPlanSpec, ResolvedExecutionContext
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.safety.standstill import is_auto_transmission_sa, normalize_sa_code
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.vin_telemetry import (
    _extract_engine_rpm,
    _extract_engine_rpm_detail,
    _extract_voltage_bounds,
)

VIN_A = "WBA5A5C50FD519001"
VIN_B = "WBA5A5C50FD519002"
IP_A = "169.254.10.20"


def _make_cfg(tmp_path: Path, **safety_kw: Any) -> BridgeConfig:
    esys_home = tmp_path / "esys"
    esys_home.mkdir(parents=True, exist_ok=True)
    (esys_home / "E-Sys.bat").write_text("@echo off\nexit /b 0\n", encoding="utf-8")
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
            esys_java_classes=tmp_path / "classes",
        ),
        safety=SafetyConfig(
            bus_state_file=str(tmp_path / "bus_state.json"),
            bus_mutex_name=f"Local\\BmwAiBridge_F2A_{tmp_path.name}",
            require_measured_telemetry_for_live_writes=True,
            require_golden_backup=False,
            **safety_kw,
        ),
    )
    cfg.ensure_data_dirs()
    return cfg


def _make_server_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, **safety_kw: Any) -> tuple[ExecutionOrchestrator, dict[str, Any]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "data"
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_F2A_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_golden_backup = False
    for k, v in safety_kw.items():
        setattr(cfg.safety, k, v)
    cfg.ensure_data_dirs()
    orch = ExecutionOrchestrator(cfg)
    mcp = create_server(cfg, orchestrator=orch)
    tools = mcp._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: {"ok": True, "released": True})
    return orch, tools


# =============================================================================
# #06 [P0]: Preserve both voltage_min_v and voltage_max_v for equal-rank readings
# =============================================================================


class TestAudit06VoltageMinMaxBounds:
    @pytest.mark.parametrize("pair", [(13.3, 15.3), (15.3, 13.3)])
    def test_custom_min_blocks_on_lower_and_warns_on_elevated_both_orders(
        self, tmp_path: Path, pair: tuple[float, float]
    ) -> None:
        v1, v2 = pair
        job_res = {
            "ok": True,
            "sets": [
                {
                    "JOB_STATUS": "OKAY",
                    "STAT_SPANNUNG_KLEMME_30L1_WERT": v1,
                    "STAT_SPANNUNG_KLEMME_30L1_EINH": "V",
                    "STAT_SPANNUNG_KLEMME_30L2_WERT": v2,
                    "STAT_SPANNUNG_KLEMME_30L2_EINH": "V",
                }
            ],
        }
        v_cons, v_min, v_max, cands = _extract_voltage_bounds(job_res)
        assert v_min == pytest.approx(13.3)
        assert v_max == pytest.approx(15.3)
        assert cands == [13.3, 15.3]
        assert v_cons is not None

        cfg = _make_cfg(tmp_path, min_voltage_flash_v=14.0)
        gate = SafetyGate(cfg)
        pf = gate.evaluate_preflight(
            risk="flash",
            vin=VIN_A,
            voltage_v=v_cons,
            voltage_min_v=v_min,
            voltage_max_v=v_max,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        assert pf.passed is False
        assert any("13.3" in b and "14.0" in b for b in pf.blockers), pf.blockers
        assert any("15.3" in w and "elevated" in w.lower() for w in pf.warnings), pf.warnings

        # ExecutionOrchestrator final pre-mutation check must also block on 13.3 < 14.0
        orch = ExecutionOrchestrator(cfg)
        orch.arbiter.record_vehicle_context(
            vin=VIN_A,
            interface="ENET",
            target_ip=IP_A,
            voltage_v=v_cons,
            voltage_min_v=v_min,
            voltage_max_v=v_max,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_source="live_ediabas",
        )
        spec = GuardedPlanSpec(
            op="flash_test",
            risk="flash",
            audit_event="flash_test",
            bus_owner="esys",
            bus_operation="flash_test",
            vin=VIN_A,
            interface="ENET",
            enet_ip=IP_A,
            confirm_vehicle_stationary_pn_brake=True,
        )
        ctx = ResolvedExecutionContext(
            vin=VIN_A,
            voltage_v=v_cons,
            rpm=0.0,
            enet_ip=IP_A,
            interface="ENET",
            project="",
            vehicle_info="",
            drivetrain="ice_petrol",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        stale = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
        assert stale is not None
        assert stale["error_code"] == "ERR_TELEMETRY_STALE"
        assert "13.300V" in stale["telemetry_failure_reason"]

    def test_default_threshold_and_simultaneous_under_and_over_voltage(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)  # default flash min = 13.2V, max = 15.8V
        gate = SafetyGate(cfg)

        # Default threshold: [13.3, 15.3] passes with elevated warning
        pf_ok = gate.evaluate_preflight(
            risk="flash",
            vin=VIN_A,
            voltage_v=15.3,
            voltage_min_v=13.3,
            voltage_max_v=15.3,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        assert pf_ok.passed is True
        assert any("15.3" in w for w in pf_ok.warnings)

        # Simultaneous undervoltage (12.0 < 13.2) AND overvoltage (15.9 > 15.8)
        pf_both = gate.evaluate_preflight(
            risk="flash",
            vin=VIN_A,
            voltage_v=15.9,
            voltage_min_v=12.0,
            voltage_max_v=15.9,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        assert pf_both.passed is False
        assert any("12.0" in b for b in pf_both.blockers), pf_both.blockers
        assert any("15.9" in b for b in pf_both.blockers), pf_both.blockers

    def test_millivolt_readings_no_premature_rounding(self, tmp_path: Path) -> None:
        job_res = {
            "ok": True,
            "sets": [
                {
                    "JOB_STATUS": "OKAY",
                    "STAT_SPANNUNG_KLEMME_30L1_WERT": 13999,
                    "STAT_SPANNUNG_KLEMME_30L1_EINH": "mV",
                    "STAT_SPANNUNG_KLEMME_30L2_WERT": 15300,
                    "STAT_SPANNUNG_KLEMME_30L2_EINH": "mV",
                }
            ],
        }
        v_cons, v_min, v_max, _ = _extract_voltage_bounds(job_res)
        assert v_min == 13.999
        assert v_max == 15.3

        cfg = _make_cfg(tmp_path, min_voltage_flash_v=14.0)
        pf = SafetyGate(cfg).evaluate_preflight(
            risk="flash",
            vin=VIN_A,
            voltage_v=v_cons,
            voltage_min_v=v_min,
            voltage_max_v=v_max,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        assert pf.passed is False
        assert any("13.999" in b for b in pf.blockers)


# =============================================================================
# #07 [P1]: Separate RPM absence from rpm_conflict & exact-zero standstill
# =============================================================================


class TestAudit07RpmConflictAndExactZero:
    def test_extract_rpm_zero_vs_0_3_and_zero_vs_800_and_consistent(self) -> None:
        # Two priority tiers: primary 0.0 + secondary 0.3 -> conflict, NEVER 0.0!
        res_0_03 = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0, "STAT_DREHZAHL_WERT": 0.3}],
        }
        rpm, conf, vals = _extract_engine_rpm_detail(res_0_03)
        assert rpm is None
        assert conf is not None and "zero_vs_positive" in conf
        assert vals == [0.0, 0.3]
        assert _extract_engine_rpm(res_0_03) is None

        # 0 and 800 -> conflict
        res_0_800 = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0, "STAT_DREHZAHL_WERT": 800.0}],
        }
        rpm2, conf2, _ = _extract_engine_rpm_detail(res_0_800)
        assert rpm2 is None
        assert conf2 is not None

        # Consistent zeros -> 0.0, no conflict
        res_zeros = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0, "STAT_DREHZAHL_WERT": 0.0}],
        }
        assert _extract_engine_rpm_detail(res_zeros)[:2] == (0.0, None)

        # Consistent running values -> engine-running window preserved (no conflict)
        res_run = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 820.0, "STAT_DREHZAHL_WERT": 818.5}],
        }
        assert _extract_engine_rpm_detail(res_run)[:2] == (820.0, None)

        # Genuine absence -> (None, None, [])
        res_absent = {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "OTHER_FIELD": 123}]}
        assert _extract_engine_rpm_detail(res_absent) == (None, None, [])

    def test_conflict_not_cleared_by_subsequent_job_zero_or_missing_rpm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools = _make_server_env(tmp_path, monkeypatch)

        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "ENET"}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            ar = str(p.get("args") or "").upper()
            if sg in ("f01", "g_cas", "g_zgw") and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
            if jb in ("STATUS_VCM_VIN", "AIF_LESEN", "C_FG_LESEN"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VIN": VIN_A}]}
            if "SPANNUNG" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SPANNUNG_KLEMME_30L1_WERT": 13.8, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"}]}
            if sg == "g_motor" and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_BX8"}]}
            if sg == "g_motor" and "INMOT" in ar:
                # First RPM job has 0.0 vs 0.3 conflict
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0, "STAT_DREHZAHL_WERT": 0.3}]}
            if sg == "g_motor" and jb == "STATUS_MOTORDREHZAHL":
                # Later job returns single 0.0 — MUST NOT silently clear the conflict!
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
            if sg == "g_dsc" and "GESCHWINDIGKEIT" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GESCHWINDIGKEIT_WERT": 0.0}]}
            if sg == "g_egs" and jb != "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GANG_WERT": "P"}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_call)
        rc = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
        assert rc["ok"] is True
        assert rc["rpm"] is None
        assert rc["rpm_conflict"] and "zero_vs_positive" in rc["rpm_conflict"]

        fresh = orch.arbiter.get_fresh_context(vin=VIN_A)
        assert fresh.get("rpm") is None
        assert fresh.get("rpm_conflict")

        # Orchestrator blocks with explicit rpm_conflict (not rpm_expired_or_missing)
        spec = GuardedPlanSpec(
            op="code_test",
            risk="coding",
            audit_event="code_test",
            bus_owner="esys",
            bus_operation="code_test",
            vin=VIN_A,
            interface="ENET",
            enet_ip=IP_A,
            confirm_vehicle_stationary_pn_brake=True,
        )
        ctx = ResolvedExecutionContext(
            vin=VIN_A,
            voltage_v=13.8,
            rpm=None,
            enet_ip=IP_A,
            interface="ENET",
            project="",
            vehicle_info="",
            drivetrain="ice_petrol",
            telemetry_verified=True,
            telemetry_source="live_ediabas",
        )
        stale = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
        assert stale is not None
        assert stale["telemetry_failure_reason"].startswith("rpm_conflict(")

        # Missing RPM update does NOT clear rpm_conflict
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A, rpm=None, clear_missing_rpm=True
        )
        assert orch.arbiter.get_fresh_context(vin=VIN_A).get("rpm_conflict")

        # New consistent 0.0 RPM measurement DOES clear rpm_conflict
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A, rpm=0.0, telemetry_source="live_ediabas"
        )
        fresh_after = orch.arbiter.get_fresh_context(vin=VIN_A)
        assert fresh_after.get("rpm") == 0.0
        assert "rpm_conflict" not in fresh_after


# =============================================================================
# #08 [P2]: Remove stale 11.5 / 12.5 V fallbacks in ExecutionOrchestrator
# =============================================================================


class TestAudit08UnifiedVoltageThresholds:
    @pytest.mark.parametrize(
        "risk,expected_min",
        [
            ("clear_faults", MIN_VOLTAGE_CLEAR_FAULTS_V),
            ("coding", MIN_VOLTAGE_CODING_V),
            ("service_actuation", MIN_VOLTAGE_CODING_V),
            ("fsc", MIN_VOLTAGE_CODING_V),
            ("flash", MIN_VOLTAGE_FLASH_V),
            ("security_lifecycle", MIN_VOLTAGE_FLASH_V),
        ],
    )
    def test_gate_and_orchestrator_match_even_after_post_validation_mutation(
        self, tmp_path: Path, risk: str, expected_min: float
    ) -> None:
        cfg = _make_cfg(tmp_path)
        # Mutate config attributes BELOW hard floors AFTER validation
        cfg.safety.min_voltage_coding_v = 11.0
        cfg.safety.min_voltage_flash_v = 12.0
        assert effective_min_voltage_v(cfg.safety, risk) == expected_min

        orch = ExecutionOrchestrator(cfg)
        gate = SafetyGate(cfg)
        spec = GuardedPlanSpec(
            op=f"op_{risk}",
            risk=risk,  # type: ignore[arg-type]
            audit_event=f"op_{risk}",
            bus_owner="esys",
            bus_operation=f"op_{risk}",
            vin=VIN_A,
            interface="ENET",
            enet_ip=IP_A,
            confirm_vehicle_stationary_pn_brake=True,
        )

        for test_v, should_pass in (
            (round(expected_min - 0.01, 3), False),
            (expected_min, True),
            (MAX_SAFE_VOLTAGE_V, True),
            (round(MAX_SAFE_VOLTAGE_V + 0.01, 3), False),
        ):
            orch.arbiter.record_vehicle_context(
                vin=VIN_A,
                interface="ENET",
                target_ip=IP_A,
                voltage_v=test_v,
                rpm=0.0,
                vehicle_speed_kmh=0.0,
                gear_position="P",
                telemetry_source="live_ediabas",
            )
            pf = gate.evaluate_preflight(
                risk=risk,  # type: ignore[arg-type]
                vin=VIN_A,
                voltage_v=test_v,
                rpm=0.0,
                vehicle_speed_kmh=0.0,
                gear_position="P",
                confirm_vehicle_stationary_pn_brake=True,
                telemetry_verified=True,
                telemetry_source="live_ediabas",
            )
            ctx = ResolvedExecutionContext(
                vin=VIN_A,
                voltage_v=test_v,
                rpm=0.0,
                enet_ip=IP_A,
                interface="ENET",
                project="",
                vehicle_info="",
                drivetrain="ice_petrol",
                telemetry_verified=True,
                telemetry_source="live_ediabas",
            )
            stale = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
            assert pf.passed is should_pass, (risk, test_v, pf.blockers)
            assert (stale is None) is should_pass, (risk, test_v, stale)


# =============================================================================
# #09 [P1]: Remember confirmed dual_dme per-VIN (never carry across VINs)
# =============================================================================


class TestAudit09StickyDualDmePerVin:
    def test_dual_dme_remembered_per_vin_and_bank2_timeout_invalidates_zero_rpm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools = _make_server_env(tmp_path, monkeypatch)
        state = {"vin": VIN_A, "bank2_mode": "ok"}

        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "ENET"}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            ar = str(p.get("args") or "").upper()
            if sg in ("f01", "g_cas", "g_zgw") and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
            if jb in ("STATUS_VCM_VIN", "AIF_LESEN", "C_FG_LESEN"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VIN": state["vin"]}]}
            if "SPANNUNG" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SPANNUNG_KLEMME_30L1_WERT": 13.8, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"}]}
            if sg == "g_motor" and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_N63_B1"}]}
            if sg == "g_motor" and "INMOT" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
            if sg == "g_motor2":
                if state["bank2_mode"] == "ok":
                    if jb == "IDENT":
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_N63_B2"}]}
                    if "INMOT" in ar:
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
                elif state["bank2_mode"] == "timeout":
                    return {"ok": False, "error_text": "IFH-0006: COMMAND NOT ACCEPTED / TIMEOUT"}
                else:
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if sg == "g_dsc" and "GESCHWINDIGKEIT" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GESCHWINDIGKEIT_WERT": 0.0}]}
            if sg == "g_egs" and jb != "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GANG_WERT": "P"}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_call)

        # Session 1 (VIN_A): both Bank 1 and Bank 2 respond with 0.0 RPM -> confirmed dual_dme=True
        r1 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
        assert r1["ok"] is True
        assert r1["dual_dme"] is True
        assert r1["rpm"] == 0.0
        assert orch.arbiter.is_known_dual_dme(VIN_A) is True

        # Session 2 (same VIN_A): Bank 2 IDENT times out -> Bank 1 zero-only RPM MUST be invalidated!
        state["bank2_mode"] = "timeout"
        r2 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
        assert r2["ok"] is True
        assert r2["dual_dme"] is True
        assert r2["rpm"] is None
        assert "rpm_bank2" in (r2.get("telemetry_read_loss") or {})
        assert orch.arbiter.get_fresh_context(vin=VIN_A).get("rpm") is None

        # Session 3 (different VIN_B, confirmed single DME returning IFH-0009): dual_dme does NOT leak across VINs!
        state["vin"] = VIN_B
        state["bank2_mode"] = "not_fitted"
        r3 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
        assert r3["ok"] is True
        assert r3["dual_dme"] is False
        assert r3["rpm"] == 0.0
        assert orch.arbiter.is_known_dual_dme(VIN_B) is False


# =============================================================================
# #10 [P1]: Strict SA normalization & confirmed topology for has_egs=False
# =============================================================================


class TestAudit10SaNormalizationAndHasEgsTopology:
    def test_sa_normalization_variants(self) -> None:
        for raw in ("205", "0205", "S0205A", "SA0205", "SA205", "S0205", "$205", "+0205"):
            assert normalize_sa_code(raw) == "205", raw
            assert is_auto_transmission_sa(raw) is True, raw
        for raw_tb in ("2TB", "02TB", "S02TBA", "SA2TB"):
            assert normalize_sa_code(raw_tb) == "2TB", raw_tb
            assert is_auto_transmission_sa(raw_tb) is True, raw_tb
        assert is_auto_transmission_sa("249") is False

    def _create_backup(
        self,
        orch: ExecutionOrchestrator,
        *,
        vin: str,
        sa_code: str,
        age_hours: float = 0.1,
        svt_key: str = "svt_ist_xml",
        svt_ist_source: str | None = "ecu_direct",
        provenance_source: str = "vehicle_snapshot_backup",
        imported_offline: bool = False,
    ) -> Path:
        bdir = orch.cfg.paths.backups_dir / vin / f"bkp_{int(time.time() * 1000)}"
        bdir.mkdir(parents=True, exist_ok=True)
        fa_f = bdir / "FA.xml"
        svt_f = bdir / ("SVT_vcm.xml" if svt_key == "svt_vcm_xml" else "SVT_ist.xml")
        fa_f.write_text(
            f'<?xml version="1.0"?><faList><fa><header vinLong="{vin}"/>'
            f'<standardFA series="G020"><saCodes><saCode>{sa_code}</saCode></saCodes></standardFA></fa></faList>',
            encoding="utf-8",
        )
        svt_f.write_text(
            f'<?xml version="1.0"?><svt><vin>{vin}</vin><ecu diagAddress="12"/><ecu diagAddress="40"/></svt>',
            encoding="utf-8",
        )
        created_dt = datetime.now(timezone.utc) - timedelta(hours=age_hours)
        manifest: dict[str, Any] = {
            "ok": True,
            "vin": vin,
            "created_utc": created_dt.isoformat(),
            "provenance_source": provenance_source,
            "imported_offline": imported_offline,
            "has_fa": True,
            "has_svt": True,
            "files": {"fa_xml": str(fa_f), svt_key: str(svt_f)},
            "sha256": {"fa_xml": sha256_file(fa_f), svt_key: sha256_file(svt_f)},
        }
        if svt_ist_source is not None:
            manifest["svt_ist_source"] = svt_ist_source
        SafetyGate(orch.cfg).sign_backup_manifest(manifest)
        (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return bdir

    def _run_vc_egs_offline(
        self,
        orch: ExecutionOrchestrator,
        tools: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
        *,
        motorrad: bool = False,
    ) -> dict[str, Any]:
        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "ENET"}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            ar = str(p.get("args") or "").upper()
            if motorrad:
                if sg in ("x_k001", "g_mrzgw") and jb == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "MRZGW"}]}
                if sg == "g_mrmot" and jb == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "MRBMS"}]}
                if sg == "g_mrmot" and "INMOT" in ar:
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
                if jb in ("STATUS_VCM_VIN", "AIF_LESEN", "C_FG_LESEN"):
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VIN": VIN_A}]}
                if "SPANNUNG" in ar:
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SPANNUNG_KLEMME_30L1_WERT": 13.5, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if sg in ("f01", "g_cas", "g_zgw") and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
            if jb in ("STATUS_VCM_VIN", "AIF_LESEN", "C_FG_LESEN"):
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VIN": VIN_A}]}
            if "SPANNUNG" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_SPANNUNG_KLEMME_30L1_WERT": 13.6, "STAT_SPANNUNG_KLEMME_30L1_EINH": "V"}]}
            if sg == "g_motor" and jb == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_BX8"}]}
            if sg == "g_motor" and "INMOT" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
            if sg == "g_dsc" and "GESCHWINDIGKEIT" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_GESCHWINDIGKEIT_WERT": 0.0}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_call)
        return json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A, series_hint="K001" if motorrad else ""))

    def test_auto_sa_0205_keeps_has_egs_true_when_egs_offline(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        orch, tools = _make_server_env(tmp_path, monkeypatch)
        self._create_backup(orch, vin=VIN_A, sa_code="0205")
        rc = self._run_vc_egs_offline(orch, tools, monkeypatch)
        assert rc["has_egs"] is True

    @pytest.mark.parametrize(
        "label,kw",
        [
            ("stale", {"age_hours": 500.0}),
            ("offline_import", {"provenance_source": "offline_import", "imported_offline": True}),
            ("vcm_fallback", {"svt_ist_source": "vcm_fallback"}),
            ("svt_vcm_only", {"svt_key": "svt_vcm_xml", "svt_ist_source": None}),
        ],
    )
    def test_weak_backup_never_sets_has_egs_false(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, label: str, kw: dict[str, Any]
    ) -> None:
        orch, tools = _make_server_env(tmp_path / label, monkeypatch, backup_max_age_hours=24)
        self._create_backup(orch, vin=VIN_A, sa_code="249", **kw)
        rc = self._run_vc_egs_offline(orch, tools, monkeypatch)
        assert rc["has_egs"] is None, (label, rc["has_egs"])

    def test_confirmed_manual_and_motorrad_set_has_egs_false(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        orch, tools = _make_server_env(tmp_path / "manual", monkeypatch)
        self._create_backup(orch, vin=VIN_A, sa_code="249", svt_ist_source="ecu_direct")
        rc_man = self._run_vc_egs_offline(orch, tools, monkeypatch)
        assert rc_man["has_egs"] is False

        orch_m, tools_m = _make_server_env(tmp_path / "moto", monkeypatch)
        rc_moto = self._run_vc_egs_offline(orch_m, tools_m, monkeypatch, motorrad=True)
        assert rc_moto["architecture"] == "MOTORRAD"
        assert rc_moto["has_egs"] is False


# =============================================================================
# #32 [P1]: Cross-process lock around E-Sys Batch Server start/stop
# =============================================================================


class TestAudit32EsysBatchServerCrossProcessLock:
    def test_two_instances_racing_start_spawn_once_and_only_owner_can_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg1 = _make_cfg(tmp_path)
        cfg2 = _make_cfg(tmp_path)
        cli1 = EsysClient(cfg1)
        cli2 = EsysClient(cfg2)

        shared_state = {"running": False, "spawns": 0, "stops": 0}
        state_lock = threading.Lock()

        class _FakeServerProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self._alive = True

            def poll(self) -> int | None:
                return None if self._alive else 0

        procs: list[_FakeServerProc] = []

        def _fake_popen(*_a: Any, **_kw: Any) -> _FakeServerProc:
            with state_lock:
                shared_state["spawns"] += 1
                p = _FakeServerProc(41000 + shared_state["spawns"])
                procs.append(p)
            time.sleep(0.15)
            with state_lock:
                shared_state["running"] = True
            return p

        def _make_run_batch() -> Any:
            def _rb(args: list[str], **_kw: Any) -> dict[str, Any]:
                cmd = args[0].lower() if args else ""
                with state_lock:
                    if cmd == "-check":
                        if shared_state["running"]:
                            return {"ok": True, "exit_code": 0}
                        return {"ok": False, "exit_code": 3}
                    if cmd == "-stop":
                        shared_state["stops"] += 1
                        shared_state["running"] = False
                        for pr in procs:
                            pr._alive = False
                        return {"ok": True, "exit_code": 0}
                return {"ok": True, "exit_code": 0}
            return _rb

        monkeypatch.setattr(subprocess, "Popen", _fake_popen)
        monkeypatch.setattr(cli1, "run_batch", _make_run_batch())
        monkeypatch.setattr(cli2, "run_batch", _make_run_batch())

        results: dict[str, dict[str, Any]] = {}
        barrier = threading.Barrier(2)

        def _worker(name: str, cli: EsysClient) -> None:
            barrier.wait()
            results[name] = cli.start_batch_server(dry_run=False, wait_ready_s=5.0)

        t1 = threading.Thread(target=_worker, args=("c1", cli1))
        t2 = threading.Thread(target=_worker, args=("c2", cli2))
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        assert shared_state["spawns"] == 1
        owners = [k for k, v in results.items() if v.get("ownership_confirmed") is True]
        non_owners = [k for k, v in results.items() if v.get("already_running") is True]
        assert len(owners) == 1
        assert len(non_owners) == 1

        owner_cli = cli1 if owners[0] == "c1" else cli2
        foreign_cli = cli2 if owners[0] == "c1" else cli1

        # Foreign instance MUST NOT stop the server
        stop_foreign = foreign_cli.stop_batch_server(dry_run=False)
        assert stop_foreign["ok"] is False
        assert stop_foreign["error_code"] == "ERR_ESYS_FOREIGN_SERVER"
        assert stop_foreign["foreign_server_detected"] is True
        assert shared_state["stops"] == 0
        assert shared_state["running"] is True

        # Owner instance CAN stop the server
        stop_owner = owner_cli.stop_batch_server(dry_run=False)
        assert stop_owner["ok"] is True
        assert shared_state["stops"] == 1
        assert shared_state["running"] is False

    def test_cross_process_lock_blocks_second_os_process(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        cli = EsysClient(cfg)
        lock_path = cli._esys_server_lock_path()
        # Spawn a child OS process that holds the exact same cross-process file lock for 0.6s
        src_root = str(Path(__file__).resolve().parents[1] / "src")
        child_script = "\n".join([
            "import sys, time",
            "from pathlib import Path",
            f"sys.path.insert(0, {src_root!r})",
            "from bmw_ai_bridge.arbiter.state_store import cross_process_file_lock",
            f"p = Path({str(lock_path)!r})",
            "with cross_process_file_lock(p, timeout_s=5.0):",
            "    print('LOCKED', flush=True)",
            "    time.sleep(0.6)",
        ])
        proc = subprocess.Popen(
            [sys.executable, "-c", child_script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert proc.stdout is not None
            line = proc.stdout.readline().strip()
            assert line == "LOCKED"
            t0 = time.monotonic()
            from bmw_ai_bridge.arbiter.state_store import cross_process_file_lock

            with cross_process_file_lock(lock_path, timeout_s=5.0):
                waited = time.monotonic() - t0
            assert waited >= 0.45
        finally:
            proc.wait(timeout=5.0)


# =============================================================================
# #36 [P1]: Completeness gating in ediabas_telemetry & vehicle_pre_purchase_audit
# =============================================================================


class TestAudit36CompletenessGating:
    def test_ediabas_telemetry_separates_call_ok_from_data_loss(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools = _make_server_env(tmp_path, monkeypatch)
        call_idx = {"n": 0}

        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "ENET"}
            call_idx["n"] += 1
            if call_idx["n"] == 1:
                return {"ok": True, "unread_fields_count": 2, "data_loss": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VAL": 1}]}
            if call_idx["n"] == 2:
                return {"ok": True, "binary_truncated": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VAL": 2}]}
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_VAL": 3}]}

        monkeypatch.setattr(orch.ista_net, "call", _fake_call)
        res = json.loads(
            tools["ediabas_live_telemetry"].fn(
                items=[{"sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT", "label": "rpm"}],
                samples=3,
                interval_ms=0,
                interface="ENET",
                enet_ip=IP_A,
                save_export=False,
            )
        )
        assert res["ok"] is False
        assert res["partial_ok"] is True
        assert res["total_reads"] == 3
        assert res["call_ok_reads"] == 3
        assert res["ok_reads"] == 1
        assert res["data_loss_reads"] == 2
        assert res["failed_reads"] == 2
        assert len(res["incomplete_read_details"]) == 2

    def test_prepurchase_audit_gates_odometer_edr_hv_on_completeness_and_preserves_partial_edr_signal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools = _make_server_env(tmp_path, monkeypatch)

        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": "ENET"}
            sg = str(p.get("sgbd") or "").lower()
            jb = str(p.get("job") or "").upper()
            ar = str(p.get("args") or "").upper()
            if jb == "IDENT":
                var_map = {
                    "g_cas": ("BDC_BODY2", "40"),
                    "g_kombi": ("DKOMBI4", "60"),
                    "g_dsc": ("DSC_MK100", "29"),
                    "g_airbag": ("ACSM5", "01"),
                    "g_motor": ("DME_BX8", "12"),
                    "g_sme": ("SME_I1", "07"),
                }
                if sg in var_map:
                    var_n, adr = var_map[sg]
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": var_n, "ID_SG_ADR": adr, "CPS_VIN17": VIN_A}]}
                return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
            if jb == "FS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            if jb == "STATUS_BATTERIEVORSCHAEDIGUNGSHISTORIE":
                return {"ok": True, "unread_fields_count": 1, "sets": [{"JOB_STATUS": "OKAY", "STAT_BATT_HIST": 1}]}
            if sg == "dkombi4" and "GWSZ" in ar:
                # Partial odometer read with ok=True + data_loss=True -> MUST NOT be trusted!
                return {"ok": True, "data_loss": True, "sets": [{"JOB_STATUS": "OKAY", "GWSZ_ANZEIGE_WERT": 50000}]}
            if sg == "bdc_body2" and "KILOMETERSTAND" in ar:
                # Clean control odometer reading
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "KILOMETERSTAND": 50100}]}
            if jb == "STATUS_EDR_READ_PUBLIC_DATA_1":
                # Partial binary_truncated EDR read WITH populated crash bytes -> MUST preserve crash record!
                return {"ok": True, "binary_truncated": True, "sets": [{"JOB_STATUS": "OKAY"}, {"CRASH_DATA": "DE AD BE EF"}]}
            if jb == "STATUS_EDR_READ_PUBLIC_DATA_2":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"CRASH_DATA": "00 00 00 00"}]}
            if sg == "sme_i1" and "ALTERUNG" in ar:
                return {"ok": True, "unread_fields_count": 1, "sets": [{"JOB_STATUS": "OKAY", "STAT_SOH_WERT": 95}]}
            if sg == "sme_i1" and "ISOLATION" in ar:
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_ISO_WERT": 5000}]}
            return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}

        monkeypatch.setattr(orch.ista_net, "call", _fake_call)
        aud = json.loads(
            tools["vehicle_pre_purchase_audit"].fn(
                interface="ENET",
                enet_ip=IP_A,
                include_psdz_forensics=False,
            )
        )
        # Odometer: partial kombi_km NOT trusted, clean bdc_km IS trusted
        assert "kombi_km" not in aud["odometer_sources"]
        assert aud["odometer_sources"].get("bdc_km") == 50100.0
        assert "kombi_km" in (aud.get("incomplete_reads") or {})
        # EDR: partial read STILL preserves crash record and triggers HIGH_RISK
        assert len(aud["acsm_edr_crash_records"]) == 1
        assert aud["acsm_edr_crash_records"][0].get("partial_read") is True
        assert aud["verdict"] == "HIGH_RISK"
        # HV SoH with unread_fields_count=1 -> unavailable (not ok); clean HV isolation -> ok
        checks_by_name = {c["name"]: c for c in aud["audit_checks"]}
        assert checks_by_name["ev_hv_soh"]["status"] == "UNAVAILABLE"
        assert checks_by_name["ev_hv_isolation"]["status"] == "OK"
        assert checks_by_name["bdc_battery_predamage_history"]["status"] == "UNAVAILABLE"
        # Exported JSON and Markdown match MCP verdict
        json_p = Path(aud["export_json_path"])
        md_p = Path(aud["export_md_path"])
        assert json_p.is_file() and md_p.is_file()
        disk_json = json.loads(json_p.read_text(encoding="utf-8"))
        assert disk_json["verdict"] == aud["verdict"] == "HIGH_RISK"
        assert disk_json["odometer_sources"] == aud["odometer_sources"]
        assert "HIGH_RISK" in md_p.read_text(encoding="utf-8")
