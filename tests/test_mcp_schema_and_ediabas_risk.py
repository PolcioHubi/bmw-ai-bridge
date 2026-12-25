"""Regression tests for fail-closed EDIABAS mutating risk classification (#2) and MCP schema descriptions (#3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.mcp_helpers import (
    _KNOWN_SERVICE_ACTUATION_JOBS,
    classify_ediabas_mutating_risk,
    is_ediabas_job_mutating,
)
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server import create_server


class TestEdiabasFailClosedRiskClassification:
    @pytest.mark.parametrize(
        "job",
        [
            "SPEICHER_SCHREIBEN",
            "EEPROM_SCHREIBEN",
            "DATEN_SCHREIBEN",
            "CUSTOM_WRITE_OP",
            "UNKNOWN_MUTATING_JOB",
            "STEUERN_UNKNOWN_TEST",
            "CODIERDATEN_SCHREIBEN",
            "FA_SCHREIBEN",
        ],
    )
    def test_unknown_and_memory_write_jobs_escalate_to_coding(self, job: str) -> None:
        assert is_ediabas_job_mutating(job) is True
        assert classify_ediabas_mutating_risk(job) == "coding"

    @pytest.mark.parametrize("job", sorted(_KNOWN_SERVICE_ACTUATION_JOBS))
    def test_known_service_actuation_allowlist_stays_service_actuation(self, job: str) -> None:
        assert is_ediabas_job_mutating(job) is True
        assert classify_ediabas_mutating_risk(job) == "service_actuation"

    @pytest.mark.parametrize(
        ("job", "expected"),
        [
            ("FLASH_DATEN_SCHREIBEN", "flash"),
            ("PROGRAMMIERUNG_STARTEN", "flash"),
            ("AIF_SCHREIBEN", "flash"),
            ("SPEICHER_LOESCHEN", "flash"),
            ("ERASE_MEMORY", "flash"),
            ("REQUEST_DOWNLOAD", "flash"),
            ("TRANSFER_DATA", "flash"),
            ("SWFK_WRITE", "flash"),
            ("FLSL_UPDATE", "flash"),
            ("EWS_STARTWERT", "security_lifecycle"),
            ("C_FG_SCHREIBEN", "security_lifecycle"),
            ("C_FG_AENDERN", "security_lifecycle"),
            ("FG_NR_AENDERN", "security_lifecycle"),
            ("SECOC_KEY_WRITE", "security_lifecycle"),
            ("VIN_WRITE", "security_lifecycle"),
            ("WRITE_VIN", "security_lifecycle"),
            ("KEY_WRITE", "security_lifecycle"),
            ("IMMO_RESET", "security_lifecycle"),
            ("SEED_KEY_AUTH", "security_lifecycle"),
            ("KILOMETERSTAND_SCHREIBEN", "security_lifecycle"),
            ("GWSZ_SCHREIBEN", "security_lifecycle"),
            ("FSC_EINTRAGEN", "fsc"),
            ("SWT_WRITE", "fsc"),
            ("STEUERN_BATTERIETAUSCH_REGISTRIEREN", "service_actuation"),
        ],
    )
    def test_high_risk_keywords_preserve_strict_tier(self, job: str, expected: str) -> None:
        assert is_ediabas_job_mutating(job) is True
        assert classify_ediabas_mutating_risk(job) == expected

    def test_ediabas_run_job_allow_engine_running_reports_classified_risk(
        self, cfg: BridgeConfig
    ) -> None:
        mcp = create_server(cfg)
        run_job_fn = mcp._tool_manager._tools["ediabas_run_job"].fn
        for job, expected_risk in (
            ("SPEICHER_LOESCHEN", "flash"),
            ("VIN_WRITE", "security_lifecycle"),
            ("SPEICHER_SCHREIBEN", "coding"),
            ("STEUERN_BATTERIETAUSCH_REGISTRIEREN", "service_actuation"),
        ):
            res: dict[str, Any] = json.loads(
                run_job_fn(
                    sgbd="bdc",
                    job=job,
                    vin="WBA00000000000001",
                    enet_ip="169.254.1.1",
                    allow_engine_running=True,
                    dry_run=True,
                )
            )
            assert res["ok"] is False
            assert res.get("blocked_by_safety") is True
            assert res.get("risk") == expected_risk

    def test_standstill_critical_enforced_for_coding_risk_on_emf_job(
        self, cfg: BridgeConfig
    ) -> None:
        assert classify_ediabas_mutating_risk("STEUERN_EMF_WERKSTATTMODUS") == "coding"
        gate = SafetyGate(cfg)
        pf = gate.evaluate_preflight(
            risk="coding",
            vin="WBA00000000000001",
            voltage_v=13.6,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            target_sgbd="emf_f48",
            target_job="STEUERN_EMF_WERKSTATTMODUS",
            confirm_vehicle_stationary_pn_brake=False,
        )
        assert pf.passed is False
        standstill_checks = [
            c for c in pf.checks if c.get("name") == "standstill_pn_brake_confirmed"
        ]
        assert standstill_checks, "standstill_pn_brake_confirmed check must be emitted"
        assert standstill_checks[0].get("ok") is False
        assert standstill_checks[0].get("standstill_critical_target") is True

        # Even with confirm_vehicle_stationary_pn_brake=True, missing live speed/gear must still block
        pf_missing_tel = gate.evaluate_preflight(
            risk="coding",
            vin="WBA00000000000001",
            voltage_v=13.6,
            rpm=0.0,
            vehicle_speed_kmh=None,
            gear_position="",
            telemetry_verified=True,
            target_sgbd="emf_f48",
            target_job="STEUERN_EMF_WERKSTATTMODUS",
            confirm_vehicle_stationary_pn_brake=True,
        )
        assert pf_missing_tel.passed is False
        assert any("fresh measured vehicle speed == 0 km/h" in b for b in pf_missing_tel.blockers)
        assert any("fresh measured Park/Neutral" in b for b in pf_missing_tel.blockers)

    def test_ediabas_run_job_blocks_speicher_schreiben_without_golden_backup(
        self, cfg: BridgeConfig
    ) -> None:
        mcp = create_server(cfg)
        run_job_fn = mcp._tool_manager._tools["ediabas_run_job"].fn
        res_raw = run_job_fn(
            sgbd="bdc",
            job="SPEICHER_SCHREIBEN",
            args="0x01",
            vin="WBA00000000000001",
            enet_ip="169.254.1.1",
            voltage_v=13.5,
            rpm=0.0,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
        res: dict[str, Any] = json.loads(res_raw)
        assert res["ok"] is False
        assert res.get("blocked_by_safety") is True
        # Must classify as 'coding' and require a verified Golden Backup
        preflight = res.get("preflight") or {}
        assert preflight.get("risk") == "coding"
        reasons = " ".join(str(r) for r in (preflight.get("blockers") or preflight.get("reasons") or []))
        assert "backup" in reasons.lower() or "golden" in reasons.lower()


class TestMcpSchemaQualityContract:
    def test_all_40_tools_have_100_percent_parameter_descriptions(self, cfg: BridgeConfig) -> None:
        mcp = create_server(cfg)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        assert len(mcp._resource_manager._resources) == 9
        assert len(mcp._resource_manager._templates) == 1
        assert len(mcp._prompt_manager._prompts) == 6

        missing: list[str] = []
        total_params = 0
        for tname, tool in sorted(tools.items()):
            props = (tool.parameters or {}).get("properties", {})
            for pname, pschema in props.items():
                total_params += 1
                desc = str(pschema.get("description") or "").strip()
                if not desc:
                    missing.append(f"{tname}.{pname}")

        assert total_params >= 500
        assert missing == [], f"Undescribed MCP tool parameters ({len(missing)}): {missing[:20]}"

    def test_srp_hard_cap_1800_lines_across_tools(self) -> None:
        tools_dir = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge" / "tools"
        over: list[tuple[str, int]] = []
        for pyf in sorted(tools_dir.glob("*.py")):
            lines = len(pyf.read_text(encoding="utf-8").splitlines())
            if lines > 1800:
                over.append((pyf.name, lines))
        assert over == [], f"Tool files exceeding 1,800-line SRP cap: {over}"
