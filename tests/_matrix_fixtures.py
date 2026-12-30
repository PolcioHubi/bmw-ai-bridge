"""Shared fixtures, tool classifications, and constants for the Invariant Matrix Suite."""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.arbiter as _arb_mod
from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server

# Exhaustive, disjoint classification of ALL 40 MCP tools.
OFFLINE_READ_ONLY_TOOLS = frozenset({
    "bridge_doctor",
    "ediabas_sgbd_catalog",
    "ediabas_sgbd_inspect_deep",
    "esys_cafd_inspect_search",
    "esys_coding_plan_diff",
    "esys_diff_compare",
    "esys_kis_explorer",
    "ista_calculate_test_plan",
    "ista_component_lookup",
    "ista_fault_lookup",
    "ista_get_document",
    "ista_service_functions_list",
    "ista_search_documents",
    "ista_torques_and_specs",
    "ista_vin_decode",
    "ista_wiring_diagram",
    "vehicle_backups_manage",
    "vehicle_safety_preflight",
})

LOCAL_WRITE_TOOLS = frozenset({
    "bridge_setup",
    "esys_fdl_patch_ncd",
    "ista_measures_plan",
    "ista_test_automation_workflow",
})

LIVE_READ_ONLY_TOOLS = frozenset({
    "ediabas_live_telemetry",
    "ista_vehicle_test",
    "vehicle_connect",
    "vehicle_discover_enet",
    "vehicle_health_report",
    "vehicle_pre_purchase_audit",
    "vehicle_snapshot_backup",
})

MUTATING_VEHICLE_TOOLS = frozenset({
    "ediabas_clear_faults",
    "ediabas_run_job",
    "esys_coding_execute",
    "esys_ecu_advanced",
    "esys_fa_edit",
    "esys_fsc_swt",
    "esys_read_vcm",
    "esys_secure_diagnostics",
    "esys_svt_tal_calculate",
    "esys_tal_execute",
    "ista_abl_session",
})

VIN_A = "WBA5R1C07LFH12345"
VIN_B = "WBXHT3C30G5E00001"
IP_A = "169.254.1.10"
IP_B = "169.254.2.99"


def _make_isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "m_data"
    cfg.safety.bus_state_file = str(tmp_path / "m_bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_Matrix_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_golden_backup = True
    for d in (cfg.paths.data_dir, cfg.paths.exports_dir, cfg.paths.backups_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Create a complete, SHA-256-verified Golden Backup for VIN_A
    bdir = cfg.paths.backups_dir / VIN_A / "20261129_223000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    ncd_file = bdir / "CAFD_000017BE_000_000_001.ncd"
    fa_file.write_text(
        f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_A}"/><standardFA series="G020"><saCodes><saCode>249</saCode></saCodes></standardFA></fa></faList>',
        encoding="utf-8",
    )
    svt_file.write_text(
        (
            f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="12"/>'
            '<ecu diagAddress="40"><standardSVK><partIdentification>'
            '<processClass>CAFD</processClass><id>000017be</id>'
            '<mainVersion>0</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion>'
            '</partIdentification></standardSVK></ecu></svt>'
        ),
        encoding="utf-8",
    )
    ncd_file.write_bytes(b"\x01\x02\x03\x04")
    _manifest_obj: dict[str, Any] = {
        "ok": True,
        "vin": VIN_A,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "svt_ist_source": "ecu_direct",
        "has_fa": True,
        "has_svt": True,
        "ncd_count": 1,
        "files": {
            "fa_xml": str(fa_file),
            "svt_ist_xml": str(svt_file),
            "ncd_40_000017be": str(ncd_file),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_40_000017be": sha256_file(ncd_file),
        },
    }
    SafetyGate(cfg).sign_backup_manifest(_manifest_obj)
    (bdir / "golden_manifest.json").write_text(json.dumps(_manifest_obj), encoding="utf-8")

    tal_file = tmp_path / "tal_matrix.xml"
    tal_file.write_text('<?xml version="1.0"?><tal><talLine diagAddress="40"/></tal>', encoding="utf-8")

    fsc_file = tmp_path / "sample.fsc"
    fsc_file.write_bytes(b"\xde\xad\xbe\xef" * 8)

    idr_dir = cfg.paths.backups_dir / VIN_A / "idr"
    idr_dir.mkdir(parents=True, exist_ok=True)
    (idr_dir / "data.bin").write_bytes(b"idr_vin_a")
    (idr_dir / "idr_manifest.json").write_text(json.dumps({"vin": VIN_A}), encoding="utf-8")

    ta_cfg = cfg.paths.exports_dir / "ta_mut_matrix.json"
    ta_cfg.write_text(
        json.dumps({
            "Vin": VIN_A,
            "Interface": "ENET",
            "IpAddress": IP_A,
            "TestAutomationResult": str(cfg.paths.exports_dir / "ta_res"),
            "GlobalActions": ["VehicleIdentificationAndTestAction", "ExecuteServiceFunctionAction"],
        }),
        encoding="utf-8",
    )

    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
    monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

    files = {
        "fa": fa_file,
        "svt": svt_file,
        "ncd": ncd_file,
        "tal": tal_file,
        "fsc": fsc_file,
        "idr_dir": idr_dir,
        "ta_cfg": ta_cfg,
    }
    return orch, tools, files


def _build_mutating_entrypoints(files: dict[str, Path], *, vin: str = VIN_A, ip: str = IP_A) -> list[tuple[str, str, dict[str, Any]]]:
    """Canonical matrix of ALL 15 mutating live vehicle entrypoints across the 11 mutating MCP tools."""
    return [
        (
            "esys_read_vcm[WRITE_MASTER_FA]",
            "esys_read_vcm",
            dict(
                mode="batch", vcm_target="WRITE_MASTER_FA", write_file_path=str(files["fa"]),
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_fa_edit[write_to_vcm]",
            "esys_fa_edit",
            dict(
                fa_xml_path=str(files["fa"]), vin=vin, add_salapa=["5AS"], validate_with_psdz=False,
                write_to_vcm=True, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_svt_tal_calculate[idr_backup_live]",
            "esys_svt_tal_calculate",
            dict(
                idr_mode="backup_live", tal_xml_path=str(files["tal"]), idr_backup_path=str(files["idr_dir"]),
                vin=vin, interface="ENET", enet_ip=ip, target_selector="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_svt_tal_calculate[idr_restore_live]",
            "esys_svt_tal_calculate",
            dict(
                idr_mode="restore_live", tal_xml_path=str(files["tal"]), idr_backup_path=str(files["idr_dir"]),
                vin=vin, interface="ENET", enet_ip=ip, target_selector="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_coding_execute[fdl]",
            "esys_coding_execute",
            dict(
                ecu_diag_hex="0x40", fa_xml_path=str(files["fa"]), svt_xml_path=str(files["svt"]),
                ncd_paths=[str(files["ncd"])], coding_type="fdl",
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_tal_execute[flash]",
            "esys_tal_execute",
            dict(
                tal_xml_path=str(files["tal"]), fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]),
                include_ecus_hex=["0x40"], vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_fsc_swt[store]",
            "esys_fsc_swt",
            dict(
                action="store", ecu_diag_hex="0x63", base_variant="HU_NBT2", application_number="00A0", upgrade_index="0001",
                fsc_file_path=str(files["fsc"]), fa_xml_path=str(files["fa"]),
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_ecu_advanced[-writebindings]",
            "esys_ecu_advanced",
            dict(
                batch_command="-writebindings", extra_args=["-sg", "0x40"],
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_secure_diagnostics[status_auth29]",
            "esys_secure_diagnostics",
            dict(
                action="status", perform_auth_service29=True,
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_secure_diagnostics[unlock_gateway]",
            "esys_secure_diagnostics",
            dict(
                action="lifecycle", operation="unlock_gateway",
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "esys_secure_diagnostics[write_bindings]",
            "esys_secure_diagnostics",
            dict(
                action="lifecycle", operation="write_bindings", extra_args=["-sg", "0x40"],
                vin=vin, interface="ENET", enet_ip=ip, project="S15A", vehicle_info="S15A",
            ),
        ),
        (
            "ista_abl_session[run_service_procedure]",
            "ista_abl_session",
            dict(
                action="run_service_procedure", procedure_name="cbs_reset_oil",
                vin=vin, interface="ENET", enet_ip=ip,
            ),
        ),
        (
            "ista_abl_session[reboot_ecus]",
            "ista_abl_session",
            dict(
                action="reboot_ecus", ecu_sgbds=["g_kombi"],
                vin=vin, interface="ENET", enet_ip=ip,
            ),
        ),
        (
            "ista_abl_session[test_automation]",
            "ista_abl_session",
            dict(
                action="test_automation", test_automation_config_json=str(files["ta_cfg"]),
                vin=vin, interface="ENET", enet_ip=ip,
            ),
        ),
        (
            "ediabas_run_job[mutating]",
            "ediabas_run_job",
            dict(
                sgbd="g_kombi", job="STEUERN_TEST", args="",
                vin=vin, interface="ENET", enet_ip=ip,
            ),
        ),
        (
            "ediabas_clear_faults",
            "ediabas_clear_faults",
            dict(
                sgbd_list=["g_kombi"],
                vin=vin, interface="ENET", enet_ip=ip,
            ),
        ),
    ]
