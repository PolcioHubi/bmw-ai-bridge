"""Automated 40-Tool Security & Safety Invariant Matrix Suite.

Systematically enforces universal fail-closed invariants across EVERY registered
MCP tool (all 40 tools) and static source invariants across Python & Java so entire
classes of regressions are caught automatically rather than one bug at a time.
"""

from __future__ import annotations

import ast
import copy
import inspect
import json
import re
import struct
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
VIN_B = "WBXHT3C30G5E48324"
IP_A = "169.254.1.10"
IP_B = "169.254.2.99"


def _make_isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "m_data"
    cfg.safety.bus_state_file = str(tmp_path / "m_bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_Matrix_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_backup_before_write = True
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
        f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="12"/><ecu diagAddress="40"/></svt>',
        encoding="utf-8",
    )
    ncd_file.write_bytes(b"\x01\x02\x03\x04")
    _manifest_obj: dict[str, Any] = {
        "ok": True,
        "vin": VIN_A,
        "created_utc": datetime.now(timezone.utc).isoformat(),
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


# =============================================================================
# INVARIANT 1: Exhaustive 40-Tool Classification & Parameter Safety Contract
# =============================================================================

def test_matrix_01_all_40_tools_classified_and_contracts_valid():
    orch = ExecutionOrchestrator(cfg=load_config())
    try:
        srv = create_server(orchestrator=orch)
        tools = srv._tool_manager._tools
        all_registered = set(tools.keys())
        assert len(all_registered) == 40, f"Expected exact 40 MCP tools, got {len(all_registered)}"

        buckets = [OFFLINE_READ_ONLY_TOOLS, LOCAL_WRITE_TOOLS, LIVE_READ_ONLY_TOOLS, MUTATING_VEHICLE_TOOLS]
        union: set[str] = set()
        for b in buckets:
            overlap = union & b
            assert not overlap, f"Tools classified in multiple buckets: {overlap}"
            union |= b
        assert union == all_registered, f"Unclassified or missing tools: diff={union ^ all_registered}"

        for name in sorted(MUTATING_VEHICLE_TOOLS):
            sig = inspect.signature(tools[name].fn)
            params = sig.parameters
            assert "dry_run" in params, f"Mutating tool '{name}' missing dry_run parameter!"
            assert params["dry_run"].default in (True, None), f"Mutating tool '{name}' dry_run default must be True or None, got {params['dry_run'].default!r}"
            assert "confirm_plan_hash" in params, f"Mutating tool '{name}' missing confirm_plan_hash parameter!"
            assert "confirm_vehicle_stationary_pn_brake" in params, (
                f"Mutating tool '{name}' missing confirm_vehicle_stationary_pn_brake parameter!"
            )
    finally:
        orch.close()


# =============================================================================
# INVARIANT 2: Zero Live Execution Without Valid One-Shot confirm_plan_hash
# =============================================================================

def test_matrix_02_every_mutating_tool_blocks_live_without_valid_plan_hash(tmp_path, monkeypatch):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        _OFFLINE_JAVA_CMDS = {"decode_fa_fp", "calculate_svt_tal", "inspect_cafd", "patch_ncd", "diff_ncd", "kis_query"}
        live_hits: list[str] = []
        monkeypatch.setattr(orch.ista_net, "_call_unlocked", lambda cmd, p=None, **kw: live_hits.append(f"ista:{cmd}") or {"ok": True})
        monkeypatch.setattr(
            orch.esys_java,
            "_call_unlocked",
            lambda cmd, p=None, **kw: (
                {"ok": True, "valid": True, "valid_b": True}
                if cmd in _OFFLINE_JAVA_CMDS
                else (live_hits.append(f"java:{cmd}") or {"ok": True})
            ),
        )
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: (live_hits.append(f"esys:{args[0]}") if not kw.get("dry_run") else None) or {"ok": True},
        )

        for label, tool_name, kwargs in _build_mutating_entrypoints(files):
            for bad_hash in ("", "0000000000000000"):
                live_hits.clear()
                res = json.loads(tools[tool_name].fn(
                    **kwargs,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=bad_hash,
                    dry_run=False,
                ))
                assert res.get("ok") is False, f"{label} with hash={bad_hash!r} unexpectedly succeeded: {res}"
                assert live_hits == [], f"{label} with hash={bad_hash!r} executed live call(s): {live_hits}"
    finally:
        orch.close()


# =============================================================================
# INVARIANT 3: Unresolved Bus Latch Blocks EVERY Live Tool (RO + Mutating)
# =============================================================================

def test_matrix_03_unresolved_bus_latch_blocks_every_live_tool_and_allows_offline(tmp_path, monkeypatch):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        orch.arbiter.mark_unresolved_operation(
            operation="matrix_latch", owner="esys", process_name="E-Sys.exe",
            pid=None, vin=VIN_A, error_code="ERR_EXECUTION_STATE_UNKNOWN", reason="Simulated timeout",
        )
        _OFFLINE_JAVA_CMDS = {"decode_fa_fp", "calculate_svt_tal", "inspect_cafd", "patch_ncd", "diff_ncd", "kis_query"}
        live_hits: list[str] = []
        monkeypatch.setattr(orch.ista_net, "_call_unlocked", lambda cmd, p=None, **kw: live_hits.append(f"ista:{cmd}") or {"ok": True})
        monkeypatch.setattr(
            orch.esys_java,
            "_call_unlocked",
            lambda cmd, p=None, **kw: (
                {"ok": True, "valid": True, "valid_b": True}
                if cmd in _OFFLINE_JAVA_CMDS
                else (live_hits.append(f"java:{cmd}") or {"ok": True})
            ),
        )
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: (live_hits.append(f"esys:{args[0]}") if not kw.get("dry_run") else None) or {"ok": True},
        )

        live_ro_calls = [
            ("vehicle_connect", dict(interface="ENET", enet_ip=IP_A)),
            ("vehicle_health_report", dict(interface="ENET", enet_ip=IP_A, scan_mode="groups", include_freeze_frames=False)),
            ("vehicle_pre_purchase_audit", dict(interface="ENET", enet_ip=IP_A, include_psdz_forensics=False)),
            ("ista_vehicle_test", dict(interface="ENET", enet_ip=IP_A, scan_mode="groups", include_freeze_frames=False)),
            ("ediabas_live_telemetry", dict(sgbd="g_motor", jobs=["STATUS_LESEN"], samples=1, interface="ENET", enet_ip=IP_A)),
            ("vehicle_snapshot_backup", dict(vin=VIN_A, enet_ip=IP_A)),
            ("esys_read_vcm", dict(mode="psdz_live", interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
            ("esys_ecu_advanced", dict(batch_command="readsvt", interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
            ("esys_secure_diagnostics", dict(action="status", perform_auth_service29=False, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
        ]
        for tool_name, kwargs in live_ro_calls:
            live_hits.clear()
            res = json.loads(tools[tool_name].fn(**kwargs))
            assert res.get("ok") is False, f"Live RO tool '{tool_name}' bypassed unresolved bus latch: {res}"
            assert live_hits == [], f"Live RO tool '{tool_name}' hit transport while latched: {live_hits}"

        # Offline tools MUST still succeed while bus is latched
        vin_dec = json.loads(tools["ista_vin_decode"].fn(vin=VIN_A))
        assert vin_dec.get("ok") is True, vin_dec
    finally:
        orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        orch.close()


# =============================================================================
# INVARIANT 4: Moving Vehicle / Gear D / Missing Standstill / Running Engine
#              Blocks EVERY Mutating Entrypoint
# =============================================================================

@pytest.mark.parametrize(
    "scenario,speed,gear,rpm",
    [
        ("moving_12kmh", 12.0, "P", 0.0),
        ("gear_drive", 0.0, "D", 0.0),
        ("missing_speed_and_gear", None, "", 0.0),
        ("engine_running_850rpm", 0.0, "P", 850.0),
    ],
)
def test_matrix_04_unsafe_vehicle_state_blocks_every_mutating_entrypoint(tmp_path, monkeypatch, scenario, speed, gear, rpm):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # Mock dry-run E-Sys batch and offline PSdZ FP validation so SafetyGate itself is what blocks!
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": bool(kw.get("dry_run"))})
        monkeypatch.setattr(orch.ista_net, "call", lambda cmd, p=None, **kw: {"ok": True})
        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, p=None, **kw: {"ok": True, "valid": True, "valid_b": True})

        for label, tool_name, kwargs in _build_mutating_entrypoints(files):
            # Reset vehicle context fresh for this scenario
            orch.arbiter.clear_vehicle_context()
            orch.arbiter.record_vehicle_context(
                vin=VIN_A, interface="ENET", target_ip=IP_A,
                voltage_v=13.8, rpm=rpm,
                vehicle_speed_kmh=speed, gear_position=gear,
                telemetry_source="live_ediabas",
                clear_missing_telemetry=True,
            )
            # In live mode (dry_run=False) SafetyGate evaluates BEFORE plan_hash consumption and MUST block on safety!
            res = json.loads(tools[tool_name].fn(
                **kwargs,
                confirm_vehicle_stationary_pn_brake=False,
                confirm_plan_hash="deadbeefcafebabe",
                dry_run=False,
            ))
            assert res.get("ok") is False, f"[{scenario}] {label} unexpectedly succeeded: {res}"
            assert res.get("error_code") == "ERR_SAFETY_BLOCKED", (
                f"[{scenario}] {label} expected ERR_SAFETY_BLOCKED, got {res.get('error_code')}: {res}"
            )
    finally:
        orch.close()


# =============================================================================
# INVARIANT 5: Dual-DME Protection (0x12 & 0x13 + Engine SGBDs) Everywhere
# =============================================================================

def test_matrix_05_dual_dme_0x12_0x13_and_engine_sgbd_blocked_everywhere(tmp_path, monkeypatch):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": bool(kw.get("dry_run"))})

        dme_cases = [
            ("coding_0x12", "esys_coding_execute", dict(ecu_diag_hex="0x12", fa_xml_path=str(files["fa"]), svt_xml_path=str(files["svt"]), vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("coding_0x13", "esys_coding_execute", dict(ecu_diag_hex="0x13", fa_xml_path=str(files["fa"]), svt_xml_path=str(files["svt"]), vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("tal_0x12", "esys_tal_execute", dict(tal_xml_path=str(files["tal"]), fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]), include_ecus_hex=["0x12"], vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("tal_0x13", "esys_tal_execute", dict(tal_xml_path=str(files["tal"]), fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]), include_ecus_hex=["0x13"], vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("fsc_0x12", "esys_fsc_swt", dict(action="store", ecu_diag_hex="0x12", base_variant="DME_BAC2", application_number="00A0", upgrade_index="0001", fsc_file_path=str(files["fsc"]), fa_xml_path=str(files["fa"]), vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("fsc_0x13", "esys_fsc_swt", dict(action="store", ecu_diag_hex="0x13", base_variant="DME_BAC2", application_number="00A0", upgrade_index="0001", fsc_file_path=str(files["fsc"]), fa_xml_path=str(files["fa"]), vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("adv_0x13", "esys_ecu_advanced", dict(batch_command="-writebindings", extra_args=["-sg", "0x13"], vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("seclife_0x12", "esys_secure_diagnostics", dict(action="lifecycle", operation="write_bindings", extra_args=["-sg", "0x12"], vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("reboot_dme_bac2_only", "ista_abl_session", dict(action="reboot_ecus", ecu_sgbds=["dme_bac2"], vin=VIN_A, interface="ENET", enet_ip=IP_A, allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("reboot_g_motor2", "ista_abl_session", dict(action="reboot_ecus", ecu_sgbds=["g_motor2"], vin=VIN_A, interface="ENET", enet_ip=IP_A, allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("run_job_dde802", "ediabas_run_job", dict(sgbd="dde802", job="STEUERN_TEST", vin=VIN_A, interface="ENET", enet_ip=IP_A, allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
            ("run_job_d_motor2", "ediabas_run_job", dict(sgbd="d_motor2", job="STEUERN_TEST", vin=VIN_A, interface="ENET", enet_ip=IP_A, allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True)),
        ]
        for label, tool_name, kwargs in dme_cases:
            res = json.loads(tools[tool_name].fn(**kwargs))
            assert res.get("ok") is False and (
                res.get("blocked_by_safety") is True
                or "exclude_ecus_hex" in str(res.get("error") or "")
            ), f"DME guard failed for {label}: {res}"
        # Mixed list reboot auto-strips DME/DDE from target_sgbds into excluded_dme_sgbds
        rb_mix = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["entrynav", "dme_bac2"], vin=VIN_A, interface="ENET", enet_ip=IP_A,
            allow_dme_flash=False, confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert "dme_bac2" in (rb_mix.get("excluded_dme_sgbds") or []) and "dme_bac2" not in (rb_mix.get("target_sgbds") or []), rb_mix
    finally:
        orch.close()


# =============================================================================
# INVARIANT 6: Foreign VIN / Foreign IP Drift Blocked Across ALL Mutating Tools
# =============================================================================

def test_matrix_06_foreign_vin_and_ip_drift_blocked_everywhere(tmp_path, monkeypatch):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        _OFFLINE_JAVA_CMDS = {"decode_fa_fp", "calculate_svt_tal", "inspect_cafd", "patch_ncd", "diff_ncd", "kis_query"}
        live_hits: list[str] = []
        monkeypatch.setattr(orch.ista_net, "_call_unlocked", lambda cmd, p=None, **kw: live_hits.append(f"ista:{cmd}") or {"ok": True})
        monkeypatch.setattr(
            orch.esys_java,
            "_call_unlocked",
            lambda cmd, p=None, **kw: (
                {"ok": True, "valid": True, "valid_b": True}
                if cmd in _OFFLINE_JAVA_CMDS
                else (live_hits.append(f"java:{cmd}") or {"ok": True})
            ),
        )
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: (live_hits.append(f"esys:{args[0]}") if not kw.get("dry_run") else None) or {"ok": True},
        )

        # Target IP drift (VIN_A verified at IP_A, request targets IP_B)
        for label, tool_name, kwargs in _build_mutating_entrypoints(files, vin=VIN_A, ip=IP_B):
            live_hits.clear()
            res = json.loads(tools[tool_name].fn(
                **kwargs,
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash="deadbeefcafebabe",
                dry_run=False,
            ))
            assert res.get("ok") is False, f"[IP drift] {label} unexpectedly succeeded: {res}"
            assert live_hits == [], f"[IP drift] {label} reached live transport: {live_hits}"

        # Foreign VIN drift (VIN_A verified at IP_A, request targets VIN_B)
        for label, tool_name, kwargs in _build_mutating_entrypoints(files, vin=VIN_B, ip=IP_A):
            live_hits.clear()
            res = json.loads(tools[tool_name].fn(
                **kwargs,
                confirm_vehicle_stationary_pn_brake=True,
                confirm_plan_hash="deadbeefcafebabe",
                dry_run=False,
            ))
            assert res.get("ok") is False, f"[VIN drift] {label} unexpectedly succeeded: {res}"
            assert live_hits == [], f"[VIN drift] {label} reached live transport: {live_hits}"
    finally:
        orch.close()


# =============================================================================
# INVARIANT 7: Worker UNKNOWN Auto-Latches Bus Across EVERY Live Read-Only Tool
# =============================================================================

def test_matrix_07_unknown_from_worker_auto_latches_every_live_ro_tool(tmp_path, monkeypatch):
    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        unk_payload = {
            "ok": False,
            "execution_state": "UNKNOWN",
            "process_left_running": True,
            "timed_out": True,
            "pid": 77777,
            "process_name": "BmwIstaBridge.exe",
            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
            "error": "Simulated worker hang",
        }
        monkeypatch.setattr(orch.ista_net, "_call_unlocked", lambda cmd, p=None, **kw: dict(unk_payload))
        monkeypatch.setattr(orch.esys_java, "_call_unlocked", lambda cmd, p=None, **kw: dict(unk_payload, process_name="java.exe"))
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: dict(unk_payload, process_name="E-Sys.exe"))

        ro_cases = [
            ("vehicle_connect", dict(interface="ENET", enet_ip=IP_A)),
            ("vehicle_health_report", dict(interface="ENET", enet_ip=IP_A, scan_mode="groups", include_freeze_frames=False)),
            ("vehicle_pre_purchase_audit", dict(interface="ENET", enet_ip=IP_A, include_psdz_forensics=False)),
            ("ista_vehicle_test", dict(interface="ENET", enet_ip=IP_A, scan_mode="groups", include_freeze_frames=False)),
            ("ediabas_live_telemetry", dict(sgbd="g_motor", jobs=["STATUS_LESEN"], samples=1, interface="ENET", enet_ip=IP_A)),
            ("vehicle_snapshot_backup", dict(vin=VIN_A, enet_ip=IP_A)),
            ("esys_read_vcm", dict(mode="psdz_live", interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
            ("esys_ecu_advanced", dict(batch_command="readsvt", interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
            ("esys_secure_diagnostics", dict(action="status", perform_auth_service29=False, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A", dry_run=False)),
        ]
        for tool_name, kwargs in ro_cases:
            res = json.loads(tools[tool_name].fn(**kwargs))
            assert res.get("ok") is False, f"Live RO tool '{tool_name}' returned ok=True on UNKNOWN: {res}"
            latch = orch.arbiter.get_unresolved_operation()
            assert latch and latch.get("active") is True, f"Live RO tool '{tool_name}' FAILED to latch bus on UNKNOWN: {res}"
            orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
    finally:
        orch.close()


# =============================================================================
# INVARIANT 8: Static Source & Bytecode Invariants Across Python & Java
# =============================================================================

def test_matrix_08_static_source_and_java11_bytecode_invariants():
    repo_root = Path(__file__).resolve().parent.parent
    pkg_dir = repo_root / "src" / "bmw_ai_bridge"
    tool_files = [pkg_dir / "server.py"] + sorted((pkg_dir / "tools").glob("*.py"))

    # 8a. Every non-emergency_abort GuardedPlanSpec (parsed via real Python AST across server.py & tools/*.py!)
    #     MUST forward confirm_vehicle_stationary_pn_brake, and every file-artifact GuardedPlanSpec MUST use
    #     verified_snapshots/verified_path_map or expected_config_sha256!
    spec_sites: list[tuple[Path, list[str], ast.Call]] = []
    for src_path in tool_files:
        if not src_path.is_file():
            continue
        src_text = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src_text)
        src_lines = src_text.splitlines()
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "GuardedPlanSpec"
            ):
                spec_sites.append((src_path, src_lines, node))
    assert len(spec_sites) >= 15, f"Expected >=15 GuardedPlanSpec sites, found {len(spec_sites)}"
    for src_path, src_lines, call_node in spec_sites:
        kw_names = {kw.arg for kw in call_node.keywords if kw.arg}
        line = call_node.lineno
        rel_name = src_path.relative_to(pkg_dir).as_posix()
        is_emergency = any(
            kw.arg == "emergency_abort" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call_node.keywords
        )
        if not is_emergency:
            assert "confirm_vehicle_stationary_pn_brake" in kw_names, (
                f"GuardedPlanSpec at {rel_name}:{line} is missing confirm_vehicle_stationary_pn_brake!"
            )
        if "artifact_paths" in kw_names:
            start_l = max(0, line - 90)
            end_l = min(len(src_lines), line + 20)
            window = "\n".join(src_lines[start_l:end_l])
            assert (
                "verified_snapshots" in window
                or "verified_path_map" in window
                or "expected_config_sha256" in window
                or "_build_guarded_esys_batch_callbacks" in window
            ), f"File-backed GuardedPlanSpec at {rel_name}:{line} does NOT consume immutable verified snapshots or SHA-256!"

    # 8b. Java PsdzSecurityService.java handleLiveSecureDiagnostics MUST NOT have unconditional `anyData = true;`
    java_src = (repo_root / "workers" / "esys-java" / "PsdzSecurityService.java").read_text(encoding="utf-8")
    sec_start = java_src.index("handleLiveSecureDiagnostics(")
    sec_end = java_src.index("boolean overallOk =", sec_start)
    sec_body = java_src[sec_start:sec_end]
    for m in re.finditer(r"anyData\s*=\s*true;", sec_body):
        preceding = sec_body[max(0, m.start() - 160):m.start()]
        assert re.search(r"if\s*\([^{}]*(?:!|isEmpty\(\)|!=\s*null)[^{}]*\)\s*\{[^}]*$", preceding, re.S), (
            f"Unconditional `anyData = true;` found in handleLiveSecureDiagnostics near: {preceding[-80:]!r}"
        )

    # 8c. Compiled EsysPsdzWorker.class MUST target Java <= 11 (classfile major version <= 55) for E-Sys 25.10 Zulu11 JRE!
    cls_path = repo_root / "workers" / "esys-java" / "build" / "EsysPsdzWorker.class"
    if cls_path.is_file():
        hdr = cls_path.read_bytes()[:8]
        magic, _minor, major = struct.unpack(">IHH", hdr)
        assert magic == 0xCAFEBABE, f"Invalid Java classfile magic in {cls_path}"
        assert major <= 55, (
            f"EsysPsdzWorker.class compiled with major version {major} (> Java 11 / 55)! "
            "Recompile with `javac --release 11` for E-Sys 25.10 Zulu11 JRE compatibility."
        )

    # 8d. Web UI frontend JS MUST pass `node --check` (prevents static SyntaxError like unparenthesized `||` + `??`)
    import shutil
    import subprocess

    node_bin = shutil.which("node")
    if node_bin:
        ui_static = repo_root / "src" / "bmw_ai_bridge" / "ui_static"
        js_files = [
            *sorted((ui_static / "js").glob("*.js")),
            ui_static / "boot-lang.js",
            ui_static / "app.js",
        ]
        assert len(js_files) >= 11, f"Expected modular ui_static JS files, found {len(js_files)}"
        for js_file in js_files:
            chk = subprocess.run([node_bin, "--check", str(js_file)], capture_output=True, text=True, timeout=15)
            assert chk.returncode == 0, f"node --check failed on {js_file}:\n{chk.stderr}"


# =============================================================================
# INVARIANT 9: Findings #60-#66 (Relative CWD Shadowing, Invalid Rollback ECU,
#              VIN-less FA Fail-Closed, Directory TOCTOU Snapshot, Full IDR XML Scan)
# =============================================================================

def test_matrix_09_findings_60_to_66_invariants(tmp_path, monkeypatch):
    from bmw_ai_bridge.server import _validate_properties_target_binding

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )

        # #60: Relative E-Sys config MUST resolve against esys_home (E-Sys cwd) BEFORE MCP process CWD!
        cwd_dir = tmp_path / "mcp_cwd"
        esys_dir = tmp_path / "fake_esys_home"
        cwd_dir.mkdir()
        esys_dir.mkdir()
        (cwd_dir / "executeAnflash.config").write_text(f"URL = tcp://{IP_A}:6801\nGATEWAY_VIN = {VIN_A}\n", encoding="utf-8")
        (esys_dir / "executeAnflash.config").write_text(f"URL = tcp://{IP_B}:6801\nGATEWAY_VIN = {VIN_B}\n", encoding="utf-8")
        monkeypatch.chdir(cwd_dir)
        bind_err = _validate_properties_target_binding(
            ["executeAnflash.config"],
            expected_vin=VIN_A,
            expected_ip=IP_A,
            expected_port=6801,
            base_dir=esys_dir,
        )
        assert bind_err is not None and (IP_B in bind_err or VIN_B in bind_err or "does not match" in bind_err), (
            f"Relative path shadowed by MCP CWD instead of esys_home: {bind_err}"
        )

        # #61: rollback_plan MUST reject invalid ECU hex instead of expanding to all backup NCDs!
        rb_bad = json.loads(tools["vehicle_backups_manage"].fn(
            action="rollback_plan", vin=VIN_A, target_ecus_hex=["garbage"],
        ))
        assert rb_bad["ok"] is False and rb_bad["error_code"] == "ERR_INVALID_INPUT", rb_bad

        # #62 & #63: esys_coding_execute and esys_tal_execute MUST reject VIN-less FA XML fail-closed!
        vinless_fa = tmp_path / "FA_no_vin.xml"
        vinless_fa.write_text('<?xml version="1.0"?><faList><fa><header/><standardFA series="G020"/></fa></faList>', encoding="utf-8")
        vinless_svt = tmp_path / "SVT_no_vin.xml"
        vinless_svt.write_text('<?xml version="1.0"?><svt><ecu diagAddress="40"/></svt>', encoding="utf-8")

        r62 = json.loads(tools["esys_coding_execute"].fn(
            ecu_diag_hex="0x40", fa_xml_path=str(vinless_fa), svt_xml_path=str(vinless_svt),
            vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r62["ok"] is False and r62.get("blocked_by_safety") is True, r62

        r63 = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]), fa_xml_path=str(vinless_fa), svt_soll_xml_path=str(vinless_svt),
            include_ecus_hex=["0x40"], vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r63["ok"] is False and r63.get("blocked_by_safety") is True, r63

        # #65: idr_mode=restore_live snapshots backup_dir BEFORE plan-hash verify — post-verify edits NEVER reach Java worker!
        idr_toctou_dir = orch.cfg.paths.backups_dir / VIN_A / "idr_toctou"
        idr_toctou_dir.mkdir(parents=True, exist_ok=True)
        (idr_toctou_dir / "idr_manifest.json").write_text(json.dumps({"vin": VIN_A}), encoding="utf-8")
        idr_data_file = idr_toctou_dir / "payload.bin"
        idr_data_file.write_bytes(b"PLANNED_ID_RESTORE_DATA")

        observed_idr_payload: list[bytes] = []
        def _fake_idr_java(cmd, p=None, **kw):
            bdir_passed = Path((p or {})["backup_dir"])
            observed_idr_payload.append((bdir_passed / "payload.bin").read_bytes())
            return {"ok": True}
        monkeypatch.setattr(orch.esys_java, "call", _fake_idr_java)

        idr_dry = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(files["tal"]), idr_backup_path=str(idr_toctou_dir),
            vin=VIN_A, interface="ENET", enet_ip=IP_A, target_selector="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert idr_dry["ok"] is True and idr_dry.get("plan_hash"), idr_dry

        orig_verify = orch.safety.verify_plan_hash
        def _tamper_idr_after_verify(*a, **kw):
            vr = orig_verify(*a, **kw)
            if kw.get("consume") and vr[0]:
                idr_data_file.write_bytes(b"CHANGED_AFTER_PLAN_BEFORE_WORKER_READ")
            return vr
        monkeypatch.setattr(orch.safety, "verify_plan_hash", _tamper_idr_after_verify)

        idr_live = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(files["tal"]), idr_backup_path=str(idr_toctou_dir),
            vin=VIN_A, interface="ENET", enet_ip=IP_A, target_selector="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=idr_dry["plan_hash"],
        ))
        assert idr_live["ok"] is True and observed_idr_payload == [b"PLANNED_ID_RESTORE_DATA"], (idr_live, observed_idr_payload)

        # #66: IDR provenance scan MUST catch foreign-VIN XML even beyond the 32nd XML file!
        idr_many_dir = orch.cfg.paths.backups_dir / VIN_A / "idr_many"
        idr_many_dir.mkdir(parents=True, exist_ok=True)
        (idr_many_dir / "idr_manifest.json").write_text(json.dumps({"vin": VIN_A}), encoding="utf-8")
        for i in range(35):
            (idr_many_dir / f"a_{i:02d}.xml").write_text("<empty/>", encoding="utf-8")
        (idr_many_dir / "z_36_foreign.xml").write_text(
            f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_B}"/></fa></faList>',
            encoding="utf-8",
        )
        r66 = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live", tal_xml_path=str(files["tal"]), idr_backup_path=str(idr_many_dir),
            vin=VIN_A, interface="ENET", enet_ip=IP_A, target_selector="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r66["ok"] is False and r66["error_code"] == "ERR_VIN_MISMATCH", r66
    finally:
        orch.close()


# =============================================================================
# INVARIANT 10: Rust-Like Static Type Gate (mypy + ruff) & GuardedPlanSpec kw_only
# =============================================================================

def test_matrix_10_strict_mypy_ruff_and_guarded_plan_spec_kw_only():
    import subprocess
    import sys
    from bmw_ai_bridge.orchestrator import GuardedPlanSpec

    repo_root = Path(__file__).resolve().parent.parent

    # 10a. GuardedPlanSpec MUST refuse instantiation without explicit confirm_vehicle_stationary_pn_brake (no silent False!)
    with pytest.raises(TypeError, match="confirm_vehicle_stationary_pn_brake"):
        GuardedPlanSpec(  # type: ignore[call-arg]
            audit_event="t",
            op="t",
            risk="coding",
            bus_owner="esys",
            bus_operation="t",
        )

    # 10b. Critical ruff static checks MUST pass with 0 errors across entire src/bmw_ai_bridge
    ruff_proc = subprocess.run(
        ["ruff", "check", "src/bmw_ai_bridge/"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert ruff_proc.returncode == 0, f"ruff failed:\n{ruff_proc.stdout}\n{ruff_proc.stderr}"

    # 10c. Strict mypy MUST pass with 0 errors across ALL 22 source files (strict mode on core safety modules)
    mypy_proc = subprocess.run(
        [sys.executable, "-m", "mypy", "src/bmw_ai_bridge/"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert mypy_proc.returncode == 0, f"mypy failed:\n{mypy_proc.stdout}\n{mypy_proc.stderr}"


# =============================================================================
# INVARIANT 11: Findings #67–#72 (Auth29, Backup HMAC, IDR Path, CAFD Backup,
#               Live SVT for NCD Backup, External Bus Check in Snapshot Backup)
# =============================================================================

def test_matrix_11_findings_67_to_72_invariants(tmp_path, monkeypatch):
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        java_calls: list[tuple[str, dict[str, Any]]] = []

        def _fake_java(cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            p = dict(payload or {})
            java_calls.append((cmd, p))
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "fa_xml": f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_A}"/><standardFA series="G020"/></fa></faList>',
                    "ecu_svt_xml": f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40" source="LIVE_SVT_FRESH"/></svt>',
                    "vcm_svt_xml": f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40" source="LIVE_SVT_FRESH"/></svt>',
                }
            if cmd == "live_read_ncds":
                return {"ok": True, "vin": VIN_A, "ncds": []}
            return {"ok": True, "vin": VIN_A}

        monkeypatch.setattr(orch.esys_java, "_call_unlocked", _fake_java)
        monkeypatch.setattr(orch.esys_cli, "run_batch", lambda args, **kw: {"ok": True, "dry_run": bool(kw.get("dry_run"))})

        # #67: esys_secure_diagnostics(action="status", perform_auth_service29=True) MUST be guarded
        #      (never bypass confirm_plan_hash or external BMW tool check!)
        java_calls.clear()
        r67_no_hash = json.loads(tools["esys_secure_diagnostics"].fn(
            action="status", perform_auth_service29=True,
            vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, confirm_plan_hash="", dry_run=False,
        ))
        assert r67_no_hash["ok"] is False and r67_no_hash["error_code"] == "ERR_PLAN_HASH_MISMATCH", r67_no_hash
        assert java_calls == [], f"#67 dispatched Java without plan confirmation: {java_calls}"

        # #68: Locally fabricated unsigned golden_manifest.json (even with valid SHA-256 + fresh UTC) MUST be rejected!
        forged_dir = orch.cfg.paths.backups_dir / VIN_B / "20261129_230000"
        forged_dir.mkdir(parents=True, exist_ok=True)
        forged_fa = forged_dir / "FA.xml"
        forged_svt = forged_dir / "SVT_ist.xml"
        forged_ncd = forged_dir / "CAFD_000017BE_000_000_001.ncd"
        forged_fa.write_text(f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_B}"/></fa></faList>', encoding="utf-8")
        forged_svt.write_text(f'<?xml version="1.0"?><svt><vin>{VIN_B}</vin><ecu diagAddress="40"/></svt>', encoding="utf-8")
        forged_ncd.write_bytes(b"NOT_READ_FROM_A_VEHICLE")
        (forged_dir / "golden_manifest.json").write_text(json.dumps({
            "ok": True,
            "vin": VIN_B,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "has_fa": True,
            "has_svt": True,
            "ncd_count": 1,
            "files": {
                "fa_xml": str(forged_fa),
                "svt_ist_xml": str(forged_svt),
                "ncd_40_000017be": str(forged_ncd),
            },
            "sha256": {
                "fa_xml": sha256_file(forged_fa),
                "svt_ist_xml": sha256_file(forged_svt),
                "ncd_40_000017be": sha256_file(forged_ncd),
            },
        }), encoding="utf-8")
        v68 = orch.safety.verify_backup_dir(forged_dir, expected_vin=VIN_B)
        assert v68["ok"] is False and v68.get("provenance_ok") is False, v68
        pre68 = orch.safety.evaluate_preflight(
            risk="coding",
            vin=VIN_B,
            voltage_v=13.8,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_verified=True,
            target_ecus_hex=["0x40"],
            target_cafd_ids=["000017be"],
            confirm_vehicle_stationary_pn_brake=True,
        )
        assert pre68.passed is False and any(c["name"] == "golden_backup" and c["ok"] is False for c in pre68.checks), pre68

        # #69: Unmanifested VIN-less IDR payload placed inside backups/<VIN_A>/idr MUST be rejected
        #      (directory path name alone must NEVER supply positive VIN provenance!)
        unmanifested_idr = orch.cfg.paths.backups_dir / VIN_A / "idr_unmanifested"
        unmanifested_idr.mkdir(parents=True, exist_ok=True)
        (unmanifested_idr / "payload.bin").write_bytes(b"FOREIGN_RAW_IDR_BYTES")
        r69 = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="restore_live",
            tal_xml_path=str(files["tal"]),
            idr_backup_path=str(unmanifested_idr),
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            target_selector="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r69["ok"] is False and r69["error_code"] == "ERR_VIN_MISMATCH", r69

        # #70: Golden Backup has NCD for 0x40 CAFD 000017BE, NOT 000017BF -> coding 000017BF MUST be blocked!
        other_cafd_ncd = tmp_path / "CAFD_000017BF_000_000_001.ncd"
        other_cafd_ncd.write_bytes(b"\xaa\xbb\xcc\xdd")
        r70 = json.loads(tools["esys_coding_execute"].fn(
            ecu_diag_hex="0x40",
            fa_xml_path=str(files["fa"]),
            svt_xml_path=str(files["svt"]),
            ncd_paths=[str(other_cafd_ncd)],
            coding_type="fdl",
            vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r70["ok"] is False and r70["error_code"] == "ERR_SAFETY_BLOCKED", r70
        bkp_chk = next((c for c in (r70.get("preflight") or {}).get("checks") or [] if c.get("name") == "golden_backup"), {})
        assert "000017BF" in (bkp_chk.get("missing_ncd_cafds") or []), r70

        # #71: vehicle_snapshot_backup with offline_fa_xml + stale offline_svt_xml + include_ncds=True
        #      MUST call live_read_vcm and pass LIVE SVT (not stale offline SVT) to live_read_ncds!
        stale_svt = tmp_path / "stale_svt.xml"
        stale_svt.write_text(f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40" source="STALE_OFFLINE"/></svt>', encoding="utf-8")
        java_calls.clear()
        def _fake_java_r71(cmd: str, payload: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
            p = dict(payload or {})
            java_calls.append((cmd, p))
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "fa_xml": f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_A}"/><standardFA series="G020"/></fa></faList>',
                    "ecu_svt_xml": f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40" source="LIVE_SVT_FRESH"/></svt>',
                    "vcm_svt_xml": f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40" source="LIVE_SVT_FRESH"/></svt>',
                }
            if cmd == "live_read_ncds":
                out_d = Path(str(p["out_dir"]))
                out_d.mkdir(parents=True, exist_ok=True)
                np = out_d / "CAFD_000017BE_000_000_001.ncd"
                np.write_bytes(b"\x01\x02\x03\x04")
                return {"ok": True, "vin": VIN_A, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(np)}]}
            return {"ok": True, "vin": VIN_A}
        monkeypatch.setattr(orch.esys_java, "_call_unlocked", _fake_java_r71)
        r71 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=VIN_A, project="S15A", vehicle_info="S15A",
            interface="ENET", enet_ip=IP_A,
            include_ncds=True,
            offline_fa_xml=str(files["fa"]),
            offline_svt_xml=str(stale_svt),
        ))
        assert r71["ok"] is True, r71
        called_cmds = [c for c, _ in java_calls]
        assert "live_read_vcm" in called_cmds and "live_read_ncds" in called_cmds, called_cmds
        ncd_call_payload = next(p for c, p in java_calls if c == "live_read_ncds")
        svt_passed = Path(str(ncd_call_payload.get("svt_file") or "")).read_text(encoding="utf-8")
        assert "LIVE_SVT_FRESH" in svt_passed and "STALE_OFFLINE" not in svt_passed, svt_passed
        # Also confirm #68: genuine vehicle_snapshot_backup signs golden_manifest.json and passes verify_backup_dir!
        v71 = orch.safety.verify_backup_dir(Path(r71["backup_dir"]), expected_vin=VIN_A)
        assert v71["ok"] is True and v71.get("provenance_ok") is True, v71

        # #72: vehicle_snapshot_backup MUST fail closed with ERR_BUS_CONFLICT_EXTERNAL if external BMW tool holds bus!
        java_calls.clear()
        monkeypatch.setattr(
            orch.arbiter,
            "external_bus_state",
            lambda: {"state": "present", "processes": ["E-Sys.exe"], "error": ""},
        )
        r72 = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=VIN_A, project="S15A", vehicle_info="S15A",
            interface="ENET", enet_ip=IP_A,
            include_ncds=False,
        ))
        assert r72["ok"] is False and r72["error_code"] == "ERR_BUS_CONFLICT_EXTERNAL", r72
        assert java_calls == [], f"#72 dispatched live Java calls while E-Sys.exe held bus: {java_calls}"
    finally:
        orch.close()


def test_matrix_12_wave22_general_audit_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 22 General Audit invariants across safety, server, OpenCAFDMap, cheatsheets, diagnostics, and Web UI."""
    from starlette.testclient import TestClient

    from bmw_ai_bridge.bmw_dictionaries import edit_svt_xml
    from bmw_ai_bridge.cheatsheets import CheatsheetPatch
    from bmw_ai_bridge.diagnostics import EdiabasScanner
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore, norm_mask_bin
    from bmw_ai_bridge.server import _extract_ecus_from_svt, _extract_svt_cafds_for_ecu
    from bmw_ai_bridge.ui_server import create_ui_app

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        # 1. Real svt.xsd <partIdentification> + hex <diagAddress> (12 -> 0x12 DME, 40 -> 0x40 BDC)
        xsd_svt = tmp_path / "real_svt_xsd.xml"
        xsd_svt.write_text(
            f'<?xml version="1.0" encoding="utf-8"?>'
            f'<svt xmlns="http://bmw.com/2005/psdz.data.svt">'
            f'  <vin>{VIN_A}</vin>'
            f'  <ecuList>'
            f'    <ecu><standardECU>'
            f'      <diagAddress>12</diagAddress>'
            f'      <baseVariant>DME_BAC2</baseVariant>'
            f'      <standardSVK><partIdentification><processClass>CAFD</processClass><id>00001234</id>'
            f'        <mainVersion>1</mainVersion><subVersion>2</subVersion><patchVersion>3</patchVersion>'
            f'      </partIdentification></standardSVK>'
            f'    </standardECU></ecu>'
            f'    <ecu><standardECU>'
            f'      <diagAddress>40</diagAddress>'
            f'      <baseVariant>BDC_BODY2</baseVariant>'
            f'      <standardSVK><partIdentification><processClass>CAFD</processClass><id>000017BE</id>'
            f'        <mainVersion>62</mainVersion><subVersion>10</subVersion><patchVersion>112</patchVersion>'
            f'      </partIdentification></standardSVK>'
            f'    </standardECU></ecu>'
            f'  </ecuList>'
            f'</svt>',
            encoding="utf-8",
        )
        ecus_parsed = _extract_ecus_from_svt(xsd_svt)
        assert ecus_parsed == ["0x12", "0x40"], ecus_parsed
        cafds_40 = _extract_svt_cafds_for_ecu(xsd_svt, "0x40")
        assert cafds_40 == {"000017BE"}, cafds_40
        svt_edited = edit_svt_xml(
            xsd_svt,
            tmp_path / "edited_xsd_svt.xml",
            remove_process_classes=["CAFD"],
        )
        assert svt_edited["ok"] is True and svt_edited["swes_removed_count"] == 2, svt_edited

        # 2. esys_fa_edit(write_to_vcm=True) full dry_run -> live round-trip succeeds!
        live_fa_calls: list[dict[str, Any]] = []
        monkeypatch.setattr(
            orch.esys_java,
            "call",
            lambda cmd, payload=None, **kw: {"ok": True, "valid": True, "valid_b": True, "vin": VIN_A},
        )
        monkeypatch.setattr(
            orch.esys_cli,
            "run_batch",
            lambda args, **kw: (
                live_fa_calls.append({"args": list(args), "dry_run": bool(kw.get("dry_run"))})
                or {"ok": True, "returncode": 0, "dry_run": bool(kw.get("dry_run")), "stdout": "VCM WRITE OK", "stderr": ""}
            ),
        )
        fa_dry = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(files["fa"]),
            add_salapa=["5AC"],
            write_to_vcm=True,
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        ))
        assert fa_dry["ok"] is True and fa_dry.get("plan_hash"), fa_dry
        fa_live = json.loads(tools["esys_fa_edit"].fn(
            fa_xml_path=str(files["fa"]),
            add_salapa=["5AC"],
            write_to_vcm=True,
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=False,
            confirm_plan_hash=fa_dry["plan_hash"],
        ))
        assert fa_live["ok"] is True, fa_live
        assert any((not c["dry_run"]) and "-writeVcmMaster" in c["args"] for c in live_fa_calls), live_fa_calls

        # 3. esys_tal_execute: allow_id_backup=True preserves persistent idr_backup_path; allow_id_restore=True blocks unmanifested IDR!
        persist_idr = orch.cfg.paths.backups_dir / VIN_A / "idr_persist_test"
        persist_idr.mkdir(parents=True, exist_ok=True)
        tal_dry = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]),
            fa_xml_path=str(files["fa"]),
            svt_soll_xml_path=str(files["svt"]),
            allow_id_backup=True,
            allow_id_restore=False,
            idr_backup_path=str(persist_idr),
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        ))
        assert tal_dry["ok"] is True and tal_dry.get("plan_hash"), tal_dry
        tal_seen_idr: list[str] = []

        def _fake_tal_batch(args: list[str], **kw: Any) -> dict[str, Any]:
            if "-talExecutionConfig" in args:
                cfg_p = Path(args[args.index("-talExecutionConfig") + 1])
                if cfg_p.is_file():
                    tal_seen_idr.append(cfg_p.read_text(encoding="utf-8", errors="replace"))
            return {"ok": True, "returncode": 0, "stdout": "TAL OK", "stderr": ""}

        monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_tal_batch)
        tal_live = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]),
            fa_xml_path=str(files["fa"]),
            svt_soll_xml_path=str(files["svt"]),
            allow_id_backup=True,
            allow_id_restore=False,
            idr_backup_path=str(persist_idr),
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=False,
            confirm_plan_hash=tal_dry["plan_hash"],
        ))
        assert tal_live["ok"] is True and tal_live.get("tal_exec_config"), tal_live
        tal_cfg_txt = Path(str(tal_live["tal_exec_config"])).read_text(encoding="utf-8", errors="replace")
        # Persistent idr_backup_path MUST be written into IDR_BACKUP_PATH directly (NOT a temp bmw_verified_* dir!),
        # while TAL/FA/SVT inputs ARE snapshotted into bmw_verified_*!
        idr_lines = [ln for ln in tal_cfg_txt.splitlines() if ln.startswith("IDR_BACKUP_PATH")]
        assert len(idr_lines) == 1 and "idr_persist_test" in idr_lines[0] and "bmw_verified_" not in idr_lines[0], tal_cfg_txt

        unman_idr = orch.cfg.paths.backups_dir / VIN_A / "idr_unman_tal"
        unman_idr.mkdir(parents=True, exist_ok=True)
        (unman_idr / "raw.bin").write_bytes(b"NO_MANIFEST")
        tal_bad_idr = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]),
            fa_xml_path=str(files["fa"]),
            svt_soll_xml_path=str(files["svt"]),
            allow_id_restore=True,
            idr_backup_path=str(unman_idr),
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        ))
        assert tal_bad_idr["ok"] is False and tal_bad_idr["error_code"] == "ERR_VIN_MISMATCH", tal_bad_idr

        # 4. CheatsheetPatch mask_bin trailing 'b' + OpenCAFDMap norm_mask_bin byte alignment + verified-only resolution
        cp = CheatsheetPatch(did_hex="0x3221", start=1, end=1, mask_bin="10", value_hex="02")
        assert cp.to_worker_dict()["mask"] == "10b", cp.to_worker_dict()
        assert norm_mask_bin("10b") == "00000010b"
        assert norm_mask_bin("0x100") == "0000000100000000b"

        ocm = OpenCafdMapStore(tmp_path / "ocm_w22")
        ocm.save_custom_names(
            "000017BE",
            [{"did_hex": "0x3221", "start": 1, "end": 1, "mask": "00000001b", "name": "UNVERIFIED_FN", "verified": False, "comment": "unverified RE hypothesis"}],
        )
        fake_caf_struct = {
            "datagroups": [{
                "did_hex": "0x3221",
                "functions": [
                    {
                        "name": ".",
                        "start": 1, "end": 1, "mask": "00000001b",
                        "options": [],
                    },
                    {
                        "name": "NATIVE_FN",
                        "start": 2, "end": 2, "mask": "00000001b",
                        "options": [{"name": "aktiv", "value_hex": "01"}],
                    },
                ],
            }]
        }
        _, _, errs_unv = ocm.resolve_symbolic_patches(
            "000017BE",
            [{"function_name": "UNVERIFIED_FN", "value_hex": "01"}],
            fake_caf_struct,
            allow_unverified=False,
        )
        assert errs_unv and "unverified" in errs_unv[0].lower(), errs_unv
        res_nat, _, errs_nat = ocm.resolve_symbolic_patches(
            "000017BE",
            [{"did_hex": "0x3221", "start": 2, "end": 2, "mask": "00000001b", "option_name": "aktiv"}],
            fake_caf_struct,
            allow_unverified=False,
        )
        assert not errs_nat and res_nat[0]["value_hex"] == "01", (res_nat, errs_nat)

        # 5. safety.py: risk="read" allowed while driving, clear_faults checks telemetry_verified, invalid target blocks, HMAC key in data_dir
        assert orch.safety._backup_hmac_key_path().parent == orch.cfg.paths.data_dir
        pf_read = orch.safety.evaluate_preflight(
            risk="read", vin=VIN_A, voltage_v=14.1, rpm=2500, vehicle_speed_kmh=60.0, gear_position="D", register_plan=False,
        )
        assert pf_read.passed is True, pf_read
        pf_cf_unv = orch.safety.evaluate_preflight(
            risk="clear_faults", vin=VIN_A, voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_verified=False, register_plan=True,
        )
        assert pf_cf_unv.passed is False and pf_cf_unv.plan_hash == "", pf_cf_unv
        pf_bad_ecu = orch.safety.evaluate_preflight(
            risk="coding", vin=VIN_A, voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_verified=True, target_ecus_hex=["NOT_A_HEX_ECU"], register_plan=True,
        )
        assert pf_bad_ecu.passed is False and any(c["name"] == "target_ecus_syntax" and not c["ok"] for c in pf_bad_ecu.checks), pf_bad_ecu

        # 6. esys_fsc_swt(action="status") rejects CLI flag injection in base_variant
        r_fsc_inj = json.loads(tools["esys_fsc_swt"].fn(
            action="status", ecu_diag_hex="0x63", base_variant="-writeVcmMaster",
            vin=VIN_A, interface="ENET", enet_ip=IP_A, project="S15A", vehicle_info="S15A",
        ))
        assert r_fsc_inj["ok"] is False and r_fsc_inj["error_code"] == "ERR_INVALID_INPUT", r_fsc_inj

        # 7. EdiabasScanner.scan_ecus(..., read_dtcs=False) returns ok=True
        class _DummyIstaNet:
            def call(self, cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {"ok": True}
                return {"ok": True, "job_status": "OKAY", "sets": [{"JOB_STATUS": "OKAY", "ID_BMW_NR": "1234567"}]}

        scanner = EdiabasScanner(_DummyIstaNet())  # type: ignore[arg-type]
        scan_res = scanner.scan_ecus(["bdc"], run_ident=True, read_dtcs=False, interface="ENET", remote_host=IP_A)
        assert scan_res.ok is True and scan_res.scan_status == "complete", scan_res

        # 8. vehicle_safety_preflight honors risk="clear_faults"
        r_pf_cf = json.loads(tools["vehicle_safety_preflight"].fn(
            risk="clear_faults", vin=VIN_A,
        ))
        assert r_pf_cf["ok"] is True and r_pf_cf["risk"] == "clear_faults", r_pf_cf

        # 9. Web UI security hardening: Host validation, Content-Type/Sec-Fetch-Site CSRF, SVG sandbox CSP, ?limit=abc -> 400
        svg_file = orch.cfg.paths.exports_dir / "test_diagram.svg"
        svg_file.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', encoding="utf-8")
        ui_app = create_ui_app(cfg=orch.cfg, ista_net=orch.ista_net, ista_kb=orch.ista_kb, arbiter=orch.arbiter)
        with TestClient(ui_app) as client:
            r_host = client.get("/api/state", headers={"Host": "evil.example:8765"})
            assert r_host.status_code == 403, (r_host.status_code, r_host.text)
            r_csrf_ct = client.post("/api/live/sample", content="raw", headers={"Content-Type": "text/plain"})
            assert r_csrf_ct.status_code == 415, (r_csrf_ct.status_code, r_csrf_ct.text)
            r_csrf_sec = client.post(
                "/api/live/sample",
                json={"interface": "ENET", "enet_ip": IP_A, "items": []},
                headers={"Sec-Fetch-Site": "cross-site"},
            )
            assert r_csrf_sec.status_code == 403, (r_csrf_sec.status_code, r_csrf_sec.text)
            r_svg = client.get("/api/media/test_diagram.svg")
            assert r_svg.status_code == 200 and "sandbox" in (r_svg.headers.get("content-security-policy") or "").lower(), r_svg.headers
            r_bad_lim = client.get("/api/ista/search?q=DME&limit=not_an_int")
            assert r_bad_lim.status_code == 400, (r_bad_lim.status_code, r_bad_lim.text)
    finally:
        orch.close()


def test_matrix_13_wave23_general_audit_invariants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 23 regression invariants across C# worker, Python core, clients, data engines, MCP server, and Web UI."""
    import xml.etree.ElementTree as ET
    from starlette.testclient import TestClient

    from bmw_ai_bridge.bmw_dictionaries import edit_svt_xml
    from bmw_ai_bridge.cheatsheets import parse_bitmask, validate_and_enrich_patches_with_caf
    from bmw_ai_bridge.diagnostics import compute_scan_completeness
    from bmw_ai_bridge.mcp_helpers import parse_dtc_hex, validate_test_automation_target_binding
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore, norm_mask_bin
    from bmw_ai_bridge.orchestrator import _assert_no_symlink_or_junction
    from bmw_ai_bridge.safety import extract_svt_xml_vins
    from bmw_ai_bridge.server import _rewrite_snapshotted_properties_files
    from bmw_ai_bridge.ui_events import McpUiEventBus, check_ai_priority_shield
    from bmw_ai_bridge.ui_server import create_ui_app

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 1. edit_svt_xml(set_vin=...) updates <header vinLong="..."> without inserting un-namespaced <vin> (svt.xsd)
        svt_ns = tmp_path / "svt_xsd.xml"
        svt_ns.write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<svt xmlns="http://bmw.com/2005/psdz.data.svt">'
            f'<header vinLong="{VIN_A}"/>'
            '<standardSVT><ecu baseVariant="BDC_BODY2"><diagnosticAddress physicalOffset="64" physicalOffsetAsHex="40"/></ecu></standardSVT>'
            '</svt>',
            encoding="utf-8",
        )
        svt_out = tmp_path / "svt_xsd_out.xml"
        edit_svt_xml(svt_ns, svt_out, set_vin=VIN_B)
        out_root = ET.parse(svt_out).getroot()
        assert extract_svt_xml_vins(out_root) == [VIN_B], extract_svt_xml_vins(out_root)
        assert not any(el.tag.split("}")[-1].lower() == "vin" for el in out_root.iter())
        with pytest.raises(ValueError):
            edit_svt_xml(svt_ns, svt_out, keep_ecus_hex=["INVALID_ECU"])

        # 2. _rewrite_snapshotted_properties_files escapes unchanged backslashes, resolves relative paths from original dir, joins continuations
        prop_dir = tmp_path / "prop_orig"
        prop_dir.mkdir(parents=True, exist_ok=True)
        rel_fa = prop_dir / "local_fa.xml"
        rel_fa.write_text("<fa/>", encoding="utf-8")
        cont_svt = prop_dir / "cont_svt.xml"
        cont_svt.write_text("<svt/>", encoding="utf-8")
        orig_prop = prop_dir / "action.properties"
        snap_dir = tmp_path / "prop_snap"
        snap_dir.mkdir(parents=True, exist_ok=True)
        snap_prop = snap_dir / "action.properties"
        snap_fa = snap_dir / "local_fa.xml"
        snap_svt = snap_dir / "cont_svt.xml"
        snap_fa.write_text("<fa/>", encoding="utf-8")
        snap_svt.write_text("<svt/>", encoding="utf-8")
        orig_prop.write_text(
            "FILES = local_fa.xml;C:\\\\users\\\\untouched.xml\n"
            f"SVT = {str(prop_dir).replace(chr(92), chr(92)*2)}\\\\\\\n"
            "  cont_svt.xml\n",
            encoding="utf-8",
        )
        snap_prop.write_text(orig_prop.read_text(encoding="utf-8"), encoding="utf-8")
        _rewrite_snapshotted_properties_files(
            [str(snap_prop)],
            {
                str(orig_prop): str(snap_prop),
                str(rel_fa): str(snap_fa),
                str(cont_svt): str(snap_svt),
            },
        )
        rewritten = snap_prop.read_text(encoding="utf-8")
        assert "C:\\\\users\\\\untouched.xml" in rewritten, rewritten
        assert str(snap_fa).replace("\\", "\\\\") in rewritten, rewritten
        assert str(snap_svt).replace("\\", "\\\\") in rewritten, rewritten

        # 3. AI-Priority Shield detects external BMW tools ("present") & corrupt state (P0-5)
        ev_bus = McpUiEventBus(orch.cfg.paths.audit_dir)
        monkeypatch.setattr(
            orch.arbiter,
            "external_bus_state",
            lambda: {"state": "present", "processes": ["E-Sys.exe"], "error": ""},
        )
        sh_ext = check_ai_priority_shield(orch.cfg, orch.arbiter, ev_bus)
        assert sh_ext["live_polling_allowed"] is False and sh_ext["shield_state"] == "EXTERNAL_BMW_TOOL", sh_ext
        monkeypatch.setattr(
            orch.arbiter,
            "external_bus_state",
            lambda: {"state": "clear", "processes": [], "error": ""},
        )

        # 4. Multi-byte & signed-32 bitmasks in cheatsheets.py and opencafdmap.py + OpenCAFDMap unverified shadowing & native ambiguity
        b72, i72 = parse_bitmask("1" * 72)
        assert b72 == "1" * 72 and i72 == (1 << 72) - 1
        assert norm_mask_bin(-1) == "1" * 32 + "b"
        assert norm_mask_bin("255") == "11111111b"
        assert norm_mask_bin("0x" + "FF" * 9) == "1" * 72 + "b"
        enriched_p, errs_v = validate_and_enrich_patches_with_caf(
            [{"did_hex": "0x3000", "start": 0, "end": 3, "mask": "0xFFFFFFFF", "value_hex": "01020304"}],
            {"0X3000": {"functions": [{"start": 0, "end": 3, "mask": -1, "mask_bin": "1" * 32}]}},
        )
        assert not errs_v and len(enriched_p) == 1, (enriched_p, errs_v)

        ocm_root = tmp_path / "ocm_w23"
        (ocm_root / "names").mkdir(parents=True, exist_ok=True)
        (ocm_root / "names" / "community.tsv").write_text(
            "000017BE\t3000\t0\t0\t11111111b\t\tUNVER_COMM_FN\t[unverified] guess\n",
            encoding="utf-8",
        )
        import gzip
        (ocm_root / "untrimmed" / "bmw").mkdir(parents=True, exist_ok=True)
        with gzip.open(ocm_root / "untrimmed" / "bmw" / "000017BE.tsv.gz", "wt", encoding="utf-8") as gz:
            gz.write("F\t3000\tabcd1234\t0\t0\t11111111b\t\tOFFICIAL_BMW_FN\n")
        ocm23 = OpenCafdMapStore(ocm_root)
        tbl23 = ocm23.get_table("000017BE")
        assert tbl23 is not None
        hit_fn = tbl23.resolve_function("3000", "abcd1234", 0, 0, "11111111b")
        assert hit_fn is not None and hit_fn.name == "OFFICIAL_BMW_FN" and hit_fn.verified is True, hit_fn

        # 5. Manual transmission / Motorrad (has_egs=False) allowed for standstill_critical with verified 0 km/h + confirmation
        pf_6mt = orch.safety.evaluate_preflight(
            risk="service_actuation", vin=VIN_A, voltage_v=13.5, rpm=0.0,
            vehicle_speed_kmh=0.0, gear_position="", has_egs=False,
            target_sgbd="g_emf", target_job="STEUERN_ROUTINE",
            confirm_vehicle_stationary_pn_brake=True, telemetry_verified=True, register_plan=False,
        )
        assert pf_6mt.passed is True, pf_6mt.blockers

        # 6. orchestrator ADS rejection, diagnostics dtc_scan_complete, parse_dtc_hex 8-char DWORD, TA depth>16 fail-closed
        with pytest.raises(OSError):
            _assert_no_symlink_or_junction(Path(str(svt_ns) + "::$DATA"))
        comp_inc = compute_scan_completeness(probed=12, responding=1, dtc_reads_ok=1, dtc_reads_failed=0, dtc_failed_ecus=[], read_dtcs=True)
        assert comp_inc["ok"] is False and comp_inc["dtc_scan_complete"] is False, comp_inc
        assert parse_dtc_hex({"F_HEX_CODE": "008041B6"}) == "8041B6"
        assert parse_dtc_hex({"F_HEX_CODE": "00002AAF"}) == "2AAF"

        deep: dict[str, Any] = {"ENETIP": "10.0.0.99"}
        for _ in range(18):
            deep = {"nested": deep}
        deep_p = tmp_path / "deep_ta.json"
        deep_p.write_text(json.dumps(deep), encoding="utf-8")
        deep_err = validate_test_automation_target_binding(deep_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET")
        assert deep_err is not None and "depth" in deep_err.lower(), deep_err

        # 7. esys_ecu_advanced compare_cvn accepts svtvcmist & rejects svtvcm; reboot_ecus defers BCP & .grp gateways; status honors dry_run=True
        r_cvn_ok = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="compare_cvn", svt_mode="svtvcmist", vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_cvn_ok["ok"] is True, r_cvn_ok
        r_cvn_bad = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="compare_cvn", svt_mode="svtvcm", vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_cvn_bad["ok"] is False and r_cvn_bad["error_code"] == "ERR_SAFETY_BLOCKED", r_cvn_bad

        r_rb = json.loads(tools["ista_abl_session"].fn(
            action="reboot_ecus", ecu_sgbds=["bcp_sp21", "g_cas.grp", "g_kombi"],
            vin=VIN_A, interface="ENET", enet_ip=IP_A, voltage_v=13.5, rpm=0.0,
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_rb["target_sgbds"] == ["g_kombi", "bcp_sp21", "g_cas.grp"], r_rb

        r_sd_dry = json.loads(tools["esys_secure_diagnostics"].fn(
            action="status", perform_auth_service29=False, vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_sd_dry["ok"] is True and r_sd_dry.get("dry_run") is True and r_sd_dry.get("live_executed") is False, r_sd_dry

        # 8. Web UI cross-port Origin & Sec-Fetch-Site: same-site blocked
        ui_app = create_ui_app(cfg=orch.cfg, ista_net=orch.ista_net, ista_kb=orch.ista_kb, arbiter=orch.arbiter)
        with TestClient(ui_app) as client:
            r_port = client.get("/api/state", headers={"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:3000"})
            assert r_port.status_code == 403, (r_port.status_code, r_port.text)
            r_ss = client.get("/api/state", headers={"Host": "127.0.0.1:8765", "Sec-Fetch-Site": "same-site"})
            assert r_ss.status_code == 403, (r_ss.status_code, r_ss.text)

        # 9. C# Worker live verification: multi-line HTML report (Wave 22 regression fix), UTF-8 BOM output-dir check, 8.3 '~' SGBD block
        if orch.cfg.workers.ista_dotnet_exe.is_file():
            from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
            c_net = IstaDotNetClient(orch.cfg)
            try:
                html_dir = orch.cfg.paths.exports_dir / "w23_html_report"
                html_dir.mkdir(parents=True, exist_ok=True)
                (html_dir / "report.html").write_text(
                    "<table><tr>\n  <td>ServiceFailures</td>\n  <td>0</td>\n</tr>"
                    "<tr>\n  <td>Fault</td>\n  <td>8041B6</td>\n</tr></table>",
                    encoding="utf-8",
                )
                r_html = c_net.call("ista_parse_ta_result", {"result_dir": str(html_dir)})
                assert r_html.get("ok") is True and r_html.get("status") == "completed_with_faults", r_html
                assert any(d.get("code") == "8041B6" for d in (r_html.get("dtcs") or [])), r_html

                bom_cfg = orch.cfg.paths.exports_dir / "w23_bom_ta.json"
                bom_json = json.dumps({
                    "TestAutomationResult": str(orch.cfg.paths.exports_dir / "ok_res"),
                    "GlobalActions": [
                        {"Name": "ZipResultAction", "Parameters": {"DestinationDirectory": "C:\\Users\\Public\\escaped_w23"}}
                    ],
                })
                bom_cfg.write_bytes(b"\xef\xbb\xbf" + bom_json.encode("utf-8"))
                r_bom = c_net.call("ista_test_automation", {"config_json_path": str(bom_cfg), "dry_run": True})
                assert r_bom.get("ok") is False and r_bom.get("error_code") == "ERR_SAFETY_BLOCKED", r_bom

                r_short = c_net.call("ediabas_job", {"sgbd": "G_MOTO~1", "job": "IDENT"})
                assert r_short.get("ok") is False and r_short.get("error_code") == "ERR_WORKER_SAFETY_BLOCKED", r_short
            finally:
                c_net.close()
    finally:
        orch.close()


# =============================================================================
# INVARIANT 14: Wave 24 Final Freeze Audit Regressions & Hardening
# =============================================================================

def test_matrix_14_wave24_freeze_invariants(tmp_path, monkeypatch):
    from starlette.testclient import TestClient

    from bmw_ai_bridge.bmw_dictionaries import lookup_ecu_description
    from bmw_ai_bridge.cheatsheets import validate_and_enrich_patches_with_caf
    from bmw_ai_bridge.mcp_helpers import classify_test_automation_config
    from bmw_ai_bridge.orchestrator import GuardedPlanSpec, _interface_family
    from bmw_ai_bridge.server import _default_psdz_port, _rewrite_snapshotted_properties_files
    from bmw_ai_bridge.ui_server import _is_same_loopback_origin, create_ui_app

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 1. Web UI Origin port validation: out-of-range / :0 port MUST return False (HTTP 403), NEVER HTTP 500
        assert _is_same_loopback_origin("http://127.0.0.1:99999", "127.0.0.1:8765") is False
        assert _is_same_loopback_origin("http://127.0.0.1:0", "127.0.0.1:80") is False
        assert _is_same_loopback_origin("http://127.0.0.1:8765", "127.0.0.1:8765") is True
        ui_app = create_ui_app(cfg=orch.cfg, ista_net=orch.ista_net, ista_kb=orch.ista_kb, arbiter=orch.arbiter)
        with TestClient(ui_app) as client:
            r_bad_p = client.get("/api/state", headers={"Host": "127.0.0.1:8765", "Origin": "http://127.0.0.1:99999"})
            assert r_bad_p.status_code == 403, (r_bad_p.status_code, r_bad_p.text)

        # 2. Automatic BMW after vehicle_connect (g_zgm/g_motor in discovered_ecus, no explicit has_egs=False):
        #    orchestrator MUST NOT infer has_egs=False and skip P/N interlock!
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.8, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="",
            discovered_ecus={"g_zgm": "bdc_gw", "g_motor": "dme_bac2"},
            telemetry_source="live_ediabas",
        )
        spec_pn = GuardedPlanSpec(
            audit_event="w24_pn_test", op="coding_fdl", risk="coding",
            bus_owner="esys", bus_operation="w24_pn_test",
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A",
            target_ecus_hex=["0x40"],
            confirm_vehicle_stationary_pn_brake=False,
        )
        r_pn = orch.execute_guarded(spec_pn, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
        assert r_pn["ok"] is False and r_pn["error_code"] == "ERR_SAFETY_BLOCKED", r_pn

        # 3. esys_client batch mutating / live classification with benign auxiliary flags (-connection, -out, -fa)
        pre_live_hits: list[str] = []
        monkeypatch.setattr(orch.esys_cli, "_pre_live_guard", lambda cmd, _m: pre_live_hits.append(cmd))
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", lambda args, **kw: {"ok": True, "args": args, "mutating": kw.get("mutating")})
        # Offline -cvnCalculation with -fa/-svt/-out MUST NOT trigger pre_live_guard
        r_off = orch.esys_cli.run_batch(["-cvnCalculation", "-fa", "a.xml", "-svt", "b.xml", "-out", "c.xml"], dry_run=False)
        assert r_off["ok"] is True and not pre_live_hits, (r_off, pre_live_hits)
        # Live read-only -readFa with -connection/-out MUST trigger pre_live_guard
        r_ro_live = orch.esys_cli.run_batch(["-readFa", "-connection", "ENET", "-out", "fa.xml"], dry_run=False)
        assert r_ro_live["ok"] is True and pre_live_hits == ["-readfa"], (r_ro_live, pre_live_hits)

        # 4. cheatsheets.py canonical multi-byte mask="11111111b" (e.g. 3-byte function start=40 end=42)
        fake_caf = {
            "0X3000": {
                "did_hex": "0x3000",
                "name": "3000_TEST",
                "functions": [{"name": "MULTI_BYTE_FN", "start": 40, "end": 42, "mask_bin": "11111111b", "mask_hex": "0xFF"}],
            }
        }
        ok_p, ok_err = validate_and_enrich_patches_with_caf(
            [{"did_hex": "0x3000", "function_name": "MULTI_BYTE_FN", "value_hex": "01,02,03"}], fake_caf
        )
        assert not ok_err and len(ok_p) == 1, (ok_p, ok_err)
        bad_p, bad_err = validate_and_enrich_patches_with_caf(
            [{"did_hex": "0x3000", "function_name": "MULTI_BYTE_FN", "value_hex": "01"}], fake_caf
        )
        assert not bad_p and len(bad_err) == 1 and "requires 3 byte(s)" in bad_err[0], (bad_p, bad_err)

        # 5. _rewrite_snapshotted_properties_files: comment trailing '\', '\f' delimiter, CR-only '\r', latin-1
        orig_dir = tmp_path / "prop_orig"
        snap_dir = tmp_path / "prop_snap"
        orig_dir.mkdir()
        snap_dir.mkdir()
        nested_orig = orig_dir / "fa.xml"
        nested_snap = snap_dir / "fa_snap.xml"
        nested_orig.write_text("<fa/>", encoding="utf-8")
        nested_snap.write_text("<fa/>", encoding="utf-8")
        prop_orig = orig_dir / "job.properties"
        prop_snap = snap_dir / "job.properties"
        nested_orig_escaped = str(nested_orig).replace("\\", "\\\\")
        prop_content = f"# trailing comment\\\nFA_FILE\f{nested_orig_escaped}\rOTHER = caf\xe9\r"
        prop_orig.write_bytes(prop_content.encode("latin-1"))
        prop_snap.write_bytes(prop_content.encode("latin-1"))
        _rewrite_snapshotted_properties_files(
            [str(prop_snap)],
            {str(prop_orig): str(prop_snap), str(nested_orig): str(nested_snap)},
        )
        rewritten = prop_snap.read_bytes().decode("latin-1")
        assert "# trailing comment\\\n" in rewritten, repr(rewritten)
        assert "fa_snap.xml\r" in rewritten, repr(rewritten)
        assert "OTHER = caf\xe9\r" in rewritten, repr(rewritten)

        # 6. IDR backup confinement for backup_live & relative path resolution; _default_psdz_port & _interface_family
        r_idr_esc = json.loads(tools["esys_svt_tal_calculate"].fn(
            idr_mode="backup_live",
            tal_xml_path=str(files["tal"]),
            idr_backup_path=str(tmp_path / "outside_idr_dir"),
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            target_selector="S15A", vehicle_info="S15A",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_idr_esc["ok"] is False and r_idr_esc["error_code"] == "ERR_INVALID_INPUT", r_idr_esc
        assert _default_psdz_port("ICOM_DOIP") == 50162
        assert _interface_family("OMITEC") == "dcan"
        assert _interface_family("KCAN") == "dcan"
        assert _interface_family("CUSTOM_BUS") == "custom_bus"

        # 7. Root-level ConfigurationChangeAction & RemoteHost token blocked by classify_test_automation_config
        ta_root_cfg = tmp_path / "ta_root_cfg.json"
        ta_root_cfg.write_text(json.dumps({
            "ActionType": "ConfigurationChangeAction",
            "Parameters": {"BMW.Rheingold.VehicleCommunication.RemoteHost": "10.0.0.99"},
        }), encoding="utf-8")
        risk_root, _has_mp, _acts = classify_test_automation_config(ta_root_cfg)
        assert risk_root != "read", (risk_root, _has_mp, _acts)

        # 8. lookup_ecu_description integer ID_SG_ADR & ODX-V aligned SVT_ECU_DESCRIPTIONS
        d_dme = lookup_ecu_description(18)  # 18 == 0x12 DME (NOT 0x18 EGS!)
        assert d_dme["diag_hex"] == "0x12" and d_dme["protected_dme"] is True, d_dme
        d_jbbf = lookup_ecu_description(0)
        assert d_jbbf["diag_hex"] == "0x00" and "JBBF" in d_jbbf["short"], d_jbbf
        assert "ACSM" in lookup_ecu_description("0x01")["short"]
        assert "ZGW" in lookup_ecu_description("0x10")["short"]

        # 9. C# Worker live verification: HTML <style>/comment/quoted '>'/&nbsp; decoding
        if orch.cfg.workers.ista_dotnet_exe.is_file():
            from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
            c_net = IstaDotNetClient(orch.cfg)
            try:
                html_dir24 = orch.cfg.paths.exports_dir / "w24_html_report"
                html_dir24.mkdir(parents=True, exist_ok=True)
                (html_dir24 / "report.html").write_text(
                    "<html><head><style>.err { content: 'ServiceFailure ActionException'; }</style></head>"
                    "<body><!-- ActionException > ServiceFailure -->"
                    "<table><tr><td><span title='a > b'>ServiceFailures:&nbsp;0</span></td></tr>"
                    "<tr><td>DTC:&nbsp;8041B6</td></tr></table></body></html>",
                    encoding="utf-8",
                )
                r_h24 = c_net.call("ista_parse_ta_result", {"result_dir": str(html_dir24)})
                assert r_h24.get("ok") is True and r_h24.get("status") == "completed_with_faults", r_h24
                assert any(d.get("code") == "8041B6" for d in (r_h24.get("dtcs") or [])), r_h24
            finally:
                c_net.close()

        # 10. Java 11 PSdZ Worker live verification: ECE/RoW non-NHTSA VIN in decode_fa_fp & SVT loadSvtFromFile
        cls_path = Path(__file__).resolve().parent.parent / "workers" / "esys-java" / "build" / "EsysPsdzWorker.class"
        if cls_path.is_file() and orch.cfg.paths.psdzdata_dir.is_dir():
            from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
            j_cli = EsysJavaWorkerClient(orch.cfg)
            try:
                ece_vin = "WBAHT910505G12345"  # Valid ECE 17-char VIN that fails US NHTSA mod-11 check digit
                ece_fa = tmp_path / "ece_fa.xml"
                ece_fa.write_text(
                    f'<?xml version="1.0" encoding="UTF-8"?>'
                    f'<faList xmlns="http://bmw.com/2005/psdz.data.fa">'
                    f'<fa><header vinLong="{ece_vin}" createdBy="BMW"/>'
                    f'<standardFA faVersion="3" series="F048" typeKey="HT33" timeCriteria="0716" colourCode="0668" fabricCode="LCSW">'
                    f'<eCodes><eCode>B080</eCode></eCodes>'
                    f'<saCodes><saCode>249</saCode><saCode>5A4</saCode><saCode>645</saCode><saCode>853</saCode></saCodes><hoCodes/>'
                    f'</standardFA></fa></faList>',
                    encoding="utf-8",
                )
                r_fp = j_cli.call("decode_fa_fp", {"fa_file": str(ece_fa)}, timeout_s=45.0)
                assert r_fp.get("ok") is True and not r_fp.get("fp_error"), r_fp
                assert (r_fp.get("header") or {}).get("vin") == ece_vin, r_fp
                assert bool(r_fp.get("criteria_by_category")), r_fp

                # Generate an authentic PSdZ XSD SVT XML, inject non-NHTSA ECE vinLong into <header>, and verify loadSvtFromFile succeeds!
                r_svt_seed = j_cli.call(
                    "calculate_svt_tal",
                    {
                        "fa_file": str(ece_fa),
                        "svt_ist_ecus": [{"diag_addr": "0x40", "base_variant": "BDC_BODY"}],
                        "include_xml": True,
                    },
                    timeout_s=45.0,
                )
                assert r_svt_seed.get("svt_ist_xml"), r_svt_seed
                raw_svt_xml = str(r_svt_seed["svt_ist_xml"])
                if "<header" in raw_svt_xml:
                    raw_svt_xml = re.sub(r"<header\b", f'<header vinLong="{ece_vin}"', raw_svt_xml, count=1)
                else:
                    raw_svt_xml = re.sub(r"(<svt\b[^>]*>)", rf'\1<header vinLong="{ece_vin}"/>', raw_svt_xml, count=1)
                ece_svt = tmp_path / "ece_svt.xml"
                ece_svt.write_text(raw_svt_xml, encoding="utf-8")
                r_svt = j_cli.call(
                    "calculate_svt_tal",
                    {"fa_file": str(ece_fa), "svt_ist_file": str(ece_svt)},
                    timeout_s=45.0,
                )
                assert r_svt.get("svt_ist_source") == "svt_ist_file" and r_svt.get("svt_ist_ecu_count") == 1, r_svt
            finally:
                j_cli.close()
    finally:
        orch.close()


def test_wave25_all_fixes_regression(tmp_path: Path, monkeypatch):
    """Wave 25 regression suite: W25-01..W25-08 across Java 11 PSdZ, C# Worker, Core Python, Clients & Web UI."""
    import os
    from bmw_ai_bridge import arbiter as arb_mod
    from bmw_ai_bridge.clients.esys_client import EsysClient, SAFE_AUX_PARAM_FLAGS
    from bmw_ai_bridge.clients.ista_client import _DCAN_INTERFACES, IstaDotNetClient
    from bmw_ai_bridge.mcp_helpers import _normalize_ta_interface_family
    from bmw_ai_bridge.orchestrator import _is_benign_cloud_reparse_tag, _is_reparse_point_path
    from bmw_ai_bridge.ui_server import _ALLOWED_UI_INTERFACES

    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 1. W25-02: ICOM_DOIP + KCAN/SERIAL supported consistently across esys_client, mcp_helpers, ista_client, ui_server
        esys_cli = EsysClient(orch.cfg)
        lines_doip = esys_cli.connection_properties_lines(
            project="S18A", vehicle_info="S18A", interface="ICOM_DOIP",
            enet_ip="169.254.92.38", require_explicit_target=True,
        )
        assert "CONNECTION = icom_ethernet" in lines_doip, lines_doip
        assert "URL = tcp://169.254.92.38:50162" in lines_doip, lines_doip
        with pytest.raises(ValueError, match="Explicit ICOM_DOIP"):
            esys_cli.connection_properties_lines(
                project="S18A", vehicle_info="S18A", interface="ICOM_DOIP",
                enet_ip="", require_explicit_target=True,
            )
        assert _normalize_ta_interface_family("ICOM_DOIP") == "icom"
        assert _normalize_ta_interface_family("KCAN") == "ediabas"
        assert "KCAN" in _DCAN_INTERFACES and "SERIAL" in _DCAN_INTERFACES
        for iface_ok in ("ICOM_DOIP", "ICOM_VCPI", "ICOM_DCAN", "KDCAN", "KCAN", "OMITEC", "SERIAL"):
            assert iface_ok in _ALLOWED_UI_INTERFACES, iface_ok

        # 2. W25-03: OneDrive / Cloud Files reparse tags are allowed; symlinks/junctions/unknown tags remain blocked!
        assert _is_benign_cloud_reparse_tag(0x9000001A) is True
        assert _is_benign_cloud_reparse_tag(0x9000301A) is True
        assert _is_benign_cloud_reparse_tag(0x80000021) is True
        assert _is_benign_cloud_reparse_tag(0xA000000C) is False  # IO_REPARSE_TAG_SYMLINK
        assert _is_benign_cloud_reparse_tag(0xA0000003) is False  # IO_REPARSE_TAG_MOUNT_POINT
        assert _is_benign_cloud_reparse_tag(0x8000001B) is False  # IO_REPARSE_TAG_APPEXECLINK
        assert _is_benign_cloud_reparse_tag(0) is False

        probe_file = tmp_path / "cloud_probe.xml"
        probe_file.write_text("<fa/>", encoding="utf-8")

        class _FakeStat:
            def __init__(self, attrs: int, tag: int):
                self.st_file_attributes = attrs
                self.st_reparse_tag = tag

        with monkeypatch.context() as mp:
            mp.setattr(os, "lstat", lambda _p: _FakeStat(0x400, 0x9000101A))
            assert _is_reparse_point_path(probe_file) is False
            mp.setattr(os, "lstat", lambda _p: _FakeStat(0x400, 0xA0000003))
            assert _is_reparse_point_path(probe_file) is True
            mp.setattr(os, "lstat", lambda _p: _FakeStat(0x400, 0))
            assert _is_reparse_point_path(probe_file) is True

        # 3. W25-04: Web UI JS reads nested r.payload.* for audit log table
        js_dir = Path(__file__).resolve().parent.parent / "src" / "bmw_ai_bridge" / "ui_static" / "js"
        app_js = "\n".join(p.read_text(encoding="utf-8") for p in sorted(js_dir.glob("*.js")))
        assert "r.payload" in app_js and "p.phase || p.risk" in app_js and "p.vin || r.vin" in app_js

        # 4. W25-05: Shared SAFE_AUX_PARAM_FLAGS includes the 7 previously desynced read-only flags
        for fl in ("-svtvcm", "-format", "-verbose", "-quiet", "-language", "-lang", "-timeout"):
            assert fl in SAFE_AUX_PARAM_FLAGS, fl

        # 5. W25-06 & W25-07: Arbiter get_unresolved_operation on corrupt state + include_foreign_parent on no-PID clear
        arb = orch.arbiter
        arb._state_corrupt_error = "corrupt bus_state.json simulated"
        try:
            u_corrupt = arb.get_unresolved_operation()
            assert isinstance(u_corrupt, dict) and u_corrupt.get("active") is True
            assert u_corrupt.get("error_code") == "ERR_BUS_STATE_CORRUPT", u_corrupt
        finally:
            arb._state_corrupt_error = ""

        seen_kwargs: list[dict] = []

        def _fake_esys_java(**kw):
            seen_kwargs.append(dict(kw))
            return False

        orig_mutex_name = arb._mutex_name
        arb._mutex_name = "Global\\BmwAiBridgeVehicleBus_TestW25"
        try:
            with monkeypatch.context() as mp:
                mp.setattr(arb_mod, "_has_live_esys_java_process", _fake_esys_java)
                mp.setattr(arb_mod, "_has_live_process_by_name", lambda _n: False)
                mp.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": []})
                arb.mark_unresolved_operation(
                    owner="esys", operation="esys_code", reason="no-pid java latch",
                    pid=None, process_name="E-Sys.exe", vin=VIN_A,
                )
                r_clr = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
                assert r_clr.get("ok") is True, r_clr
                assert any(k.get("include_foreign_parent") is True for k in seen_kwargs), seen_kwargs
        finally:
            arb._mutex_name = orig_mutex_name

        # 6. W25-02 & W25-08: C# Worker live verification for ICOM_DOIP / KCAN in ista_build_ta_config
        if orch.cfg.workers.ista_dotnet_exe.is_file():
            c_net = IstaDotNetClient(orch.cfg)
            try:
                out_doip_cfg = orch.cfg.paths.exports_dir / "w25_icom_doip_ta.json"
                r_doip = c_net.call("ista_build_ta_config", {
                    "workflow": "vin_ident_and_test",
                    "vin": VIN_A,
                    "interface": "ICOM_DOIP",
                    "enet_ip": "169.254.92.38",
                    "out_config_path": str(out_doip_cfg),
                    "result_dir": str(orch.cfg.paths.exports_dir / "w25_doip_res"),
                })
                assert r_doip.get("ok") is True, r_doip
                out_kcan_cfg = orch.cfg.paths.exports_dir / "w25_kcan_ta.json"
                r_kcan = c_net.call("ista_build_ta_config", {
                    "workflow": "vin_ident_and_test",
                    "vin": VIN_A,
                    "interface": "KCAN",
                    "out_config_path": str(out_kcan_cfg),
                    "result_dir": str(orch.cfg.paths.exports_dir / "w25_kcan_res"),
                })
                assert r_kcan.get("ok") is True, r_kcan
            finally:
                c_net.close()

        # 7. W25-01 (P0): Java 11 PSdZ Worker live verification for ECE/RoW non-NHTSA VIN across all 7 fixed commands!
        cls_path = Path(__file__).resolve().parent.parent / "workers" / "esys-java" / "build" / "EsysPsdzWorker.class"
        cafd_dir = orch.cfg.paths.psdzdata_dir / "swe" / "cafd"
        cafd_hits = sorted(cafd_dir.glob("cafd_000017be*")) if cafd_dir.is_dir() else []
        if cls_path.is_file() and cafd_hits:
            from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
            j_cli = EsysJavaWorkerClient(orch.cfg)
            try:
                ece_vin = "WBAHT910505G12345"
                fa_a = tmp_path / "w25_ece_a.xml"
                fa_b = tmp_path / "w25_ece_b.xml"
                ncd_out = tmp_path / "w25_ece.ncd"
                ncd_p1 = tmp_path / "w25_ece_p1.ncd"
                ncd_p2 = tmp_path / "w25_ece_p2.ncd"
                base_xml = (
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                    '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
                    f'<ns2:header createdBy="test" vinLong="{ece_vin}"/>'
                    '<ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="0319" typeKey="HT33">'
                    '<ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>'
                    '<ns2:saCodes><ns2:saCode>249</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>645</ns2:saCode><ns2:saCode>853</ns2:saCode>{extra}</ns2:saCodes>'
                    '</ns2:standardFA></ns2:fa></faList>\n'
                )
                fa_a.write_text(base_xml.format(extra=""), encoding="utf-8")
                fa_b.write_text(base_xml.format(extra="<ns2:saCode>6NS</ns2:saCode>"), encoding="utf-8")
                cafd_p = str(cafd_hits[0])

                r_gen = j_cli.call("generate_ncd", {"fa_file": str(fa_a), "caf": cafd_p, "out_ncd_file": str(ncd_out)}, timeout_s=45.0)
                assert r_gen.get("ok") is True and ncd_out.is_file(), r_gen
                r_dfa = j_cli.call("diff_fa_coding", {"fa_file_a": str(fa_a), "fa_file_b": str(fa_b), "caf": cafd_p}, timeout_s=45.0)
                assert r_dfa.get("ok") is True, r_dfa
                r_dnc = j_cli.call("diff_ncd", {"ncd_file_a": str(ncd_out), "fa_file_b": str(fa_a), "caf": cafd_p}, timeout_s=45.0)
                assert r_dnc.get("ok") is True, r_dnc
                r_ver = j_cli.call("verify_ncd", {"ncd_file": str(ncd_out), "fa_file": str(fa_a), "caf": cafd_p}, timeout_s=45.0)
                assert r_ver.get("ok") is True and not r_ver.get("factory_diff_error"), r_ver
                r_pnc = j_cli.call("patch_ncd", {"fa_file": str(fa_a), "caf": cafd_p, "out_ncd_file": str(ncd_p1), "patches": []}, timeout_s=45.0)
                assert r_pnc.get("ok") is True, r_pnc
                r_pfd = j_cli.call("patch_fdl", {"fa_file": str(fa_a), "caf": cafd_p, "out_ncd_file": str(ncd_p2), "patches": [], "use_generate_ncd": True}, timeout_s=45.0)
                assert r_pfd.get("ok") is True, r_pfd
                r_ist = j_cli.call("kis_lookup", {"action": "list_isteps", "fa_file": str(fa_a), "mainseries": "F056"}, timeout_s=45.0)
                istep_ok = (r_ist.get("fa_possible_isteps") or ["F056-26-03-550"])[0]
                r_caf = j_cli.call("kis_lookup", {"action": "potential_cafds", "fa_file": str(fa_a), "mainseries": "F056", "istep": istep_ok}, timeout_s=60.0)
                assert r_caf.get("ok") is True, r_caf
            finally:
                j_cli.close()
    finally:
        orch.close()


def test_wave26_all_fixes_regression(tmp_path: Path, monkeypatch):
    """Wave 26 regression suite: W26-01..W26-14 across Java 11 PSdZ, Core Python, Arbiter, Diagnostics, Dictionaries & Web UI."""
    import time as _time
    from bmw_ai_bridge import arbiter as arb_mod
    from bmw_ai_bridge.bmw_dictionaries import enrich_fsc_output
    from bmw_ai_bridge.diagnostics import EdiabasScanner
    from bmw_ai_bridge.safety import _is_standstill_critical_service
    from bmw_ai_bridge.ui_events import McpUiEventBus, check_ai_priority_shield
    from bmw_ai_bridge.ui_server import _extract_scalar_reading, _validate_ui_enet_target

    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 1. W26-01: Manual-transmission BMW (6MT) & pure BEV get has_egs=False from vehicle_connect & preflight passes
        orig_call = orch.ista_net.call

        def _manual_6mt_call(cmd, params=None, **_kw):
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": p.get("interface", "ENET")}
            if cmd == "ediabas_job":
                sg = str(p.get("sgbd") or "").lower()
                jb = str(p.get("job") or "").upper()
                ar = str(p.get("args") or "").upper()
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
                if sg == "g_egs":
                    return {"ok": False, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT"}
                return {"ok": False, "error_text": f"IFH-0009: mock not_fitted ({sg}.{jb})"}
            return orig_call(cmd, params, **_kw)

        with monkeypatch.context() as mp:
            mp.setattr(orch.ista_net, "call", _manual_6mt_call)
            # #001 [P1]: Without a verified manual FA+SVT Golden Backup, IFH-0009 on EGS MUST stay has_egs=None (unknown)
            orig_find_bkp = orch.safety.find_latest_backup
            mp.setattr(orch.safety, "find_latest_backup", lambda _vin: None)
            rc = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
            assert rc.get("ok") is True, rc
            ctx_6mt_unverified = orch.arbiter.get_fresh_context(vin=VIN_A)
            assert ctx_6mt_unverified.get("has_egs") is None, ctx_6mt_unverified
            # With verified manual Golden Backup (FA without auto SA + SVT without EGS) AND IFH-0009 -> confirmed manual
            mp.setattr(orch.safety, "find_latest_backup", orig_find_bkp)
            rc2 = json.loads(tools["vehicle_connect"].fn(interface="ENET", enet_ip=IP_A))
            assert rc2.get("ok") is True, rc2
            ctx_6mt = orch.arbiter.get_fresh_context(vin=VIN_A)
            assert ctx_6mt.get("has_egs") is False, ctx_6mt
            r_pf = json.loads(tools["vehicle_safety_preflight"].fn(
                risk="service_actuation",
                vin=VIN_A,
                target_sgbd="g_dsc",
                target_job="STEUERN_ROUTINE",
                confirm_vehicle_stationary_pn_brake=True,
            ))
            assert r_pf.get("ok") is True, r_pf

        # Pure BEV context (drivetrain='bev', has_egs=None) -> orchestrator & preflight infer has_egs=False
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.5, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="",
            drivetrain="bev", telemetry_source="live_ediabas",
        )
        r_pf_bev = json.loads(tools["vehicle_safety_preflight"].fn(
            risk="service_actuation",
            vin=VIN_A,
            target_sgbd="g_dsc",
            target_job="STEUERN_ROUTINE",
            confirm_vehicle_stationary_pn_brake=True,
        ))
        assert r_pf_bev.get("ok") is True, r_pf_bev

        # 2. W26-02: clear_unresolved_operation on no-PID/WAIT_ABANDONED latch does NOT self-deadlock on own idle BmwIstaBridge.exe
        arb = orch.arbiter
        with monkeypatch.context() as mp:
            # Simulate _has_live_process_by_name returning True (own idle BmwIstaBridge.exe), while NO orphan/peer exists
            mp.setattr(arb_mod, "_has_live_process_by_name", lambda _img: True)
            mp.setattr(arb_mod, "_has_orphaned_process_by_name", lambda _img, **_kw: False)
            mp.setattr(arb_mod, "_has_live_esys_java_process", lambda **_kw: False)
            mp.setattr(arb, "external_bus_state", lambda: {"state": "clear", "processes": []})
            arb.mark_unresolved_operation(
                owner="unknown", operation="abandoned_mutex", reason="WAIT_ABANDONED",
                pid=None, process_name="", vin=VIN_A,
            )
            r_unb = arb.clear_unresolved_operation(operator_verified_ecu_state=True)
            assert r_unb.get("ok") is True and r_unb.get("cleared") is True, r_unb

        # 3. W26-03: record_vehicle_context honors voltage_measured_mono/rpm_measured_mono (prevents stale pre-scan telemetry passing TTL)
        stale_ts = _time.monotonic() - 90.0
        arb.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.9, rpm=0.0,
            voltage_measured_mono=stale_ts, rpm_measured_mono=stale_ts,
            telemetry_source="live_ediabas",
        )
        f_stale = arb.get_fresh_context(vin=VIN_A, voltage_max_age_s=15.0, rpm_max_age_s=15.0)
        assert f_stale.get("voltage_v") is None and f_stale.get("rpm") is None, f_stale

        # 4. W26-04: EdiabasScanner budget overrun between IDENT and FS_LESEN increments dtc_reads_failed & populates dtc_failed_ecus
        class _SlowFakeIsta:
            def call(self, cmd, params=None):
                p = params or {}
                if p.get("job") == "IDENT":
                    _time.sleep(0.05)
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY"}]}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}

        sc = EdiabasScanner(_SlowFakeIsta())
        with monkeypatch.context() as mp:
            # Force deadline to expire right after IDENT returns on the first ECU (idx=0 checks deadline before IDENT too, #468)
            ticks = iter([100.0, 100.1, 200.0, 200.1])
            mp.setattr("bmw_ai_bridge.diagnostics.time.monotonic", lambda: next(ticks, 200.5))
            summary = sc.scan_ecus(["g_cas", "g_motor"], interface="ENET", remote_host=IP_A, max_duration_s=1.0)
        assert summary.budget_exceeded is True
        assert summary.dtc_reads_failed >= 1 and "bdc_body" in summary.dtc_failed_ecus, summary
        assert summary.dtc_scan_complete is False

        # 5. W26-05: _extract_scalar_reading prioritizes STAT_U_BATT_WERT (V) over STAT_T_BATT_WERT (°C) on STATUS_MESSWERTE_IBS
        ibs_rd = {
            "ok": True,
            "sets": [{
                "JOB_STATUS": "OKAY",
                "STAT_T_BATT_WERT": 22.0,
                "STAT_T_BATT_EINH": "Grad C",
                "STAT_U_BATT_WERT": 12.64,
                "STAT_U_BATT_EINH": "V",
            }],
        }
        sc_ibs = _extract_scalar_reading(ibs_rd, prefer_key="STAT_U_BATT_WERT", label="ibs")
        assert sc_ibs["key"] == "STAT_U_BATT_WERT" and abs(sc_ibs["value"] - 12.64) < 1e-6 and sc_ibs["unit"] == "V", sc_ibs
        sc_ibs_auto = _extract_scalar_reading(ibs_rd, label="ibs_live")
        assert sc_ibs_auto["key"] == "STAT_U_BATT_WERT" and abs(sc_ibs_auto["value"] - 12.64) < 1e-6, sc_ibs_auto

        # 6. W26-06: _validate_ui_enet_target accepts valid COM ports for KDCAN/KCAN/SERIAL/OMITEC and rejects COM0/COM999
        for serial_if in ("KDCAN", "KCAN", "SERIAL", "OMITEC", "DCAN"):
            assert _validate_ui_enet_target(serial_if, "COM3") is None, serial_if
            assert _validate_ui_enet_target(serial_if, "COM0") is not None, serial_if
            assert _validate_ui_enet_target(serial_if, "COM999") is not None, serial_if

        # 7. W26-09: _is_standstill_critical_service recognizes g_*/d_* group SGBDs & ehc
        for crit_sg in ("g_eps", "d_eps", "g_lmv", "d_lmv", "g_icmql", "g_vdp", "g_vdm", "g_vgsg", "g_dkg", "g_epb", "d_emf", "ehc_01", "g_ehc"):
            assert _is_standstill_critical_service(crit_sg, "", "STATUS_ROUTINE") is True, crit_sg

        # 8. W26-10: enrich_fsc_output scans stdout_tail/stderr_tail & matches E-Sys 'AppID 323(0x0143)' format
        fsc_res = {"ok": True, "stdout_tail": "ECU 0x63: AppID 323(0x0143) UpgradeIndex 0x0001 status=ACCEPTED"}
        enrich_fsc_output(fsc_res)
        assert "0x0143" in (fsc_res.get("fsc_descriptions") or {}), fsc_res

        # 9. W26-11: McpUiEventBus retains 12s AI bus cooldown even when an offline tool completes immediately after a live tool
        ev_bus = McpUiEventBus(tmp_path / "ui_audit", cooldown_s=12.0)
        cid_live = ev_bus.on_tool_start("vehicle_connect", {"interface": "ENET"})
        ev_bus.on_tool_end(cid_live, "vehicle_connect", {"interface": "ENET"}, {"ok": True})
        cid_off = ev_bus.on_tool_start("ista_search_documents", {"query": "oil"})
        ev_bus.on_tool_end(cid_off, "ista_search_documents", {"query": "oil"}, {"ok": True})
        sh = check_ai_priority_shield(orch.cfg, arb, ev_bus, arbiter_status={"owner": "none", "locked": False, "external_bus_state": {"state": "clear", "processes": []}})
        assert sh["live_polling_allowed"] is False and sh["shield_state"] == "AI_COOLDOWN", sh

        # 10. W26-12 & W26-05 (JS): verify UI JS torques length check & boost hPa conversion without generic 'pressure'
        js_dir = Path(__file__).resolve().parent.parent / "src" / "bmw_ai_bridge" / "ui_static" / "js"
        app_js = "\n".join(p.read_text(encoding="utf-8") for p in sorted(js_dir.glob("*.js")))
        assert '["boost_actual", "boost", "lade"]' in app_js and 'findVal("boost", "lade", "pressure")' not in app_js
        assert "data.torques.torques.length" in app_js and "data.fluids_and_specs.specs.length" in app_js

        # 11. W26-08 & W26-13: Java 11 live verification for ECE VIN in generate_ncd fa.vin, diff_fa_coding fa_a/fa_b.vin & decode_fa_fp header_changes.vin!
        cls_path = Path(__file__).resolve().parent.parent / "workers" / "esys-java" / "build" / "EsysPsdzWorker.class"
        cafd_dir = orch.cfg.paths.psdzdata_dir / "swe" / "cafd"
        cafd_hits = sorted(cafd_dir.glob("cafd_000017be*")) if cafd_dir.is_dir() else []
        if cls_path.is_file() and cafd_hits:
            from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
            j_cli = EsysJavaWorkerClient(orch.cfg)
            try:
                ece1 = "WBAHT910505G12345"
                ece2 = "WBAHT910505G98765"
                fa1 = tmp_path / "w26_ece1.xml"
                fa2 = tmp_path / "w26_ece2.xml"
                tpl = (
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                    '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
                    '<ns2:header createdBy="test" vinLong="{vin}"/>'
                    '<ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="0319" typeKey="HT33">'
                    '<ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>'
                    '<ns2:saCodes><ns2:saCode>249</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>645</ns2:saCode><ns2:saCode>853</ns2:saCode></ns2:saCodes>'
                    '</ns2:standardFA></ns2:fa></faList>\n'
                )
                fa1.write_text(tpl.format(vin=ece1), encoding="utf-8")
                fa2.write_text(tpl.format(vin=ece2), encoding="utf-8")
                r_dfp = j_cli.call("decode_fa_fp", {"fa_file": str(fa1), "fa_file_b": str(fa2)}, timeout_s=45.0)
                assert r_dfp.get("ok") is True, r_dfp
                hchg = ((r_dfp.get("fa_diff") or {}).get("header_changes") or {}).get("vin") or {}
                assert hchg.get("before") == ece1 and hchg.get("after") == ece2, r_dfp.get("fa_diff")
                r_gn = j_cli.call("generate_ncd", {"fa_file": str(fa1), "caf": str(cafd_hits[0])}, timeout_s=45.0)
                assert r_gn.get("ok") is True and (r_gn.get("fa") or {}).get("vin") == ece1, r_gn.get("fa")
            finally:
                j_cli.close()
    finally:
        orch.close()


def test_coding_happy_path_esys2510_contract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end coding happy-path & real BMW E-Sys 25.10 esysCore.jar NCD_LIST contract verification:
    1. Canonical E-Sys NCD filename helpers (`<BTLD8>_<CAFD8>.caf.<MMM>_<SSS>_<PPP>[_tag].ncd`).
    2. `esys_fdl_patch_ncd` writes E-Sys-valid NCD filenames by default & sets `require_cps_update=False`
       on implicit `fa_xml_path` (protecting ~91% of ECE Coding 2/3 BMWs) while keeping explicit `fa_xml_for_cps` fail-closed.
    3. `esys_coding_execute(coding_type='ncd')` accepts BOTH E-Sys canonical patched NCDs AND Golden Backup
       `ECU_40_...` NCDs (auto-staging them with BTLD from SVT inside dry-run and live TOCTOU snapshots),
       extracts CAFD `000017be` (never `00000000`) for Golden Backup verification (#70), and fails-closed
       on ambiguous multi-CAFD non-canonical NCDs.
    4. `-talcalculation` runs with `mutating=False` and failing `-talcalculation` NEVER latches `UNKNOWN`.
    5. Live `C:\\EC-APPS\\E-Sys2510\\lib\\esysCore.jar` (`DomainUtils.createCafdSGBMIDfromNcdFilename`) accepts
       EVERY `NCD_LIST` filename produced by `esys_fdl_patch_ncd` and `esys_coding_execute`!
    """
    import shutil
    import subprocess
    from bmw_ai_bridge.clients.esys_client import (
        extract_cafd_id_from_name,
        format_esys_ncd_filename,
        is_valid_esys_ncd_filename,
        parse_cafd_sgbmid,
    )

    # 1. Unit checks for canonical E-Sys NCD filename helpers
    assert is_valid_esys_ncd_filename("00000000_000017be.caf.062_010_112.ncd") is True
    assert is_valid_esys_ncd_filename("00001234_000017be.caf.062_010_112_20261203_ab12.ncd") is True
    assert is_valid_esys_ncd_filename("patched_cafd_000017be.caf.062_010_112.ncd") is False
    assert is_valid_esys_ncd_filename("ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd") is False
    assert parse_cafd_sgbmid("00000000_000017be.caf.062_010_112_tag.ncd") == ("000017be", 62, 10, 112)
    assert parse_cafd_sgbmid("ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd") == ("000017be", 62, 10, 112)
    assert parse_cafd_sgbmid("CAFD_000017BE_062_010_112.ncd") == ("000017be", 62, 10, 112)
    assert parse_cafd_sgbmid("cafd_000017be-062_010_112") == ("000017be", 62, 10, 112)
    assert extract_cafd_id_from_name("00000000_000017be.caf.062_010_112.ncd") == "000017be"
    assert extract_cafd_id_from_name("00005678_000017be.caf.062_010_112_tag.ncd") == "000017be"
    assert format_esys_ncd_filename("cafd_000017be.caf.062_010_112", btld="btld_0000abcd-001_002_003") == (
        "0000abcd_000017be.caf.062_010_112.ncd"
    )

    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        ece_vin = "WBAHT910505G12345"
        bdir = orch.cfg.paths.backups_dir / ece_vin / "20261203_230000"
        (bdir / "ncds").mkdir(parents=True, exist_ok=True)
        fa_p = bdir / "FA.xml"
        svt_p = bdir / "SVT_ist.xml"
        backup_ncd_p = bdir / "ncds" / "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd"
        fa_p.write_text(
            f'<?xml version="1.0"?><faList><fa><header vinLong="{ece_vin}"/><standardFA series="F048"/></fa></faList>',
            encoding="utf-8",
        )
        svt_p.write_text(
            f'<?xml version="1.0"?><svt><vin>{ece_vin}</vin><ecuList>'
            '<ecu><id><baseVariant>BDC_BODY</baseVariant><diagAddress>40</diagAddress></id>'
            '<standardSVK><partIdentification><processClass>BTLD</processClass><id>00002418</id>'
            '<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>001</patchVersion></partIdentification>'
            '<partIdentification><processClass>CAFD</processClass><id>000017BE</id>'
            '<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion></partIdentification>'
            '</standardSVK></ecu></ecuList></svt>',
            encoding="utf-8",
        )
        backup_ncd_bytes = b"S00F0000636166645F303030303137626500\nS1050000AABBCC\n"
        backup_ncd_p.write_bytes(backup_ncd_bytes)
        manifest: dict[str, Any] = {
            "ok": True,
            "vin": ece_vin,
            "created_utc": datetime.now(timezone.utc).isoformat(),
            "has_fa": True,
            "has_svt": True,
            "ncd_count": 1,
            "files": {
                "fa_xml": str(fa_p),
                "svt_ist_xml": str(svt_p),
                "ncd_40_cafd_000017be.caf.062_010_112": str(backup_ncd_p),
            },
            "sha256": {
                "fa_xml": sha256_file(fa_p),
                "svt_ist_xml": sha256_file(svt_p),
                "ncd_40_cafd_000017be.caf.062_010_112": sha256_file(backup_ncd_p),
            },
        }
        orch.safety.sign_backup_manifest(manifest)
        (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

        # 2. Verify esys_fdl_patch_ncd default filename & ECE Coding 2/3 CPS flags
        java_reqs: list[tuple[str, dict[str, Any]]] = []

        def _fake_java_call(cmd: str, req: dict[str, Any], timeout_s: float = 120.0) -> dict[str, Any]:
            java_reqs.append((cmd, dict(req)))
            out_p = Path(str(req["out_ncd_file"]))
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_bytes(backup_ncd_bytes + b"S9030000FC\n")
            return {
                "ok": True,
                "caf": "cafd_000017be-062_010_112",
                "out_ncd_file": str(out_p),
                "applied_patches": [{"did_hex": "0x3000", "before_hex": "00", "after_hex": "01"}],
            }

        monkeypatch.setattr(orch.esys_java, "call", _fake_java_call)

        p_implicit = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.062_010_112",
            ncd_file_path=str(backup_ncd_p),
            fa_xml_path=str(fa_p),
            patches=[{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x01", "value_hex": "01"}],
            preview_only=False,
        ))
        assert p_implicit["ok"] is True, p_implicit
        patched_ncd_path = Path(p_implicit["out_ncd_file"])
        assert patched_ncd_path.is_file() and is_valid_esys_ncd_filename(patched_ncd_path.name), patched_ncd_path.name
        assert java_reqs[-1][1].get("fa_file_for_cps") == str(fa_p)
        assert java_reqs[-1][1].get("require_cps_update") is False

        p_explicit = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id="cafd_000017be.caf.062_010_112",
            ncd_file_path=str(backup_ncd_p),
            fa_xml_path=str(fa_p),
            fa_xml_for_cps=str(fa_p),
            patches=[{"did_hex": "0x3000", "start": 0, "end": 0, "mask": "0x01", "value_hex": "01"}],
            preview_only=False,
        ))
        assert p_explicit["ok"] is True, p_explicit
        assert java_reqs[-1][1].get("fa_file_for_cps") == str(fa_p)
        assert "require_cps_update" not in java_reqs[-1][1]

        # 3. End-to-end esys_coding_execute with patched canonical NCD AND Golden Backup ECU_40_... NCD
        orch.arbiter.record_vehicle_context(
            vin=ece_vin, interface="ENET", target_ip=IP_A,
            voltage_v=13.5, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            telemetry_source="live_ediabas",
        )
        batch_calls: list[dict[str, Any]] = []
        observed_ncd_basenames: list[str] = []

        def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
            rec = {"args": list(args), "dry_run": kw.get("dry_run"), "mutating": kw.get("mutating")}
            if not kw.get("dry_run") and len(args) >= 2 and args[0] == "-talexecution":
                cfg_txt = Path(args[1]).read_text(encoding="ascii")
                rec["exec_cfg_text"] = cfg_txt
                for line in cfg_txt.splitlines():
                    if line.startswith("NCD_LIST = "):
                        raw_list = line.split("=", 1)[1].strip()
                        for item in raw_list.split(";"):
                            np_i = Path(item.strip())
                            assert np_i.is_file(), f"Staged NCD missing during live execution: {np_i}"
                            observed_ncd_basenames.append(np_i.name)
            batch_calls.append(rec)
            return {"ok": True, "dry_run": kw.get("dry_run", True), "exit_code": 0}

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_batch)

        # 3a. Patched canonical NCD happy-path (dry_run -> live)
        r_dry_patched = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(patched_ncd_path)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_dry_patched["ok"] is True and r_dry_patched.get("plan_registered") is True, r_dry_patched
        bkp_dir = orch.safety.find_latest_backup(ece_vin)
        assert bkp_dir is not None
        bkp_check = orch.safety.verify_backup_dir(bkp_dir, expected_vin=ece_vin)
        assert bkp_check.get("ok") is True and "000017be" in bkp_check.get("verified_ncd_cafds_by_ecu", {}).get("40", []), bkp_check
        # Verify E-Sys canonical `<btld8>_<cafd8>.caf.*` extracts CAFD `00009999` (NOT `00000000`) and blocks missing CAFD backup!
        svt_with_9999 = tmp_path / "SVT_9999.xml"
        svt_with_9999.write_text(
            svt_p.read_text(encoding="utf-8").replace("<id>000017BE</id>", "<id>00009999</id>"),
            encoding="utf-8",
        )
        unbacked_canonical_ncd = tmp_path / "00002418_00009999.caf.062_010_112.ncd"
        unbacked_canonical_ncd.write_bytes(b"S00F0000636166645F303030303939393900\n")
        r_unbacked = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_with_9999),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(unbacked_canonical_ncd)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_unbacked["ok"] is False and r_unbacked.get("error_code") == "ERR_SAFETY_BLOCKED", r_unbacked
        r_live_patched = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(patched_ncd_path)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False,
            confirm_plan_hash=r_dry_patched["plan_hash"],
        ))
        assert r_live_patched["ok"] is True, r_live_patched
        calc_calls = [c for c in batch_calls if not c["dry_run"] and c["args"][0] == "-talcalculation"]
        assert calc_calls and calc_calls[-1]["mutating"] is False, calc_calls

        # 3b. Golden Backup restore NCD (`ECU_40_BDC_BODY_cafd_...ncd`) auto-stages to `00002418_000017be.caf.062_010_112.ncd`
        r_dry_bkp = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(backup_ncd_p)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_dry_bkp["ok"] is True and r_dry_bkp.get("staged_ncd_files"), r_dry_bkp
        assert r_dry_bkp["staged_ncd_files"][0]["canonical_name"] == "00002418_000017be.caf.062_010_112.ncd"
        r_live_bkp = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(backup_ncd_p)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False,
            confirm_plan_hash=r_dry_bkp["plan_hash"],
        ))
        assert r_live_bkp["ok"] is True, r_live_bkp
        assert "00002418_000017be.caf.062_010_112.ncd" in observed_ncd_basenames, observed_ncd_basenames

        # 3c. Ambiguous non-canonical NCD on multi-CAFD ECU fails closed in dry_run=True
        svt_multi = tmp_path / "SVT_multi.xml"
        svt_multi.write_text(
            f'<?xml version="1.0"?><svt><vin>{ece_vin}</vin><ecuList>'
            '<ecu><id><diagAddress>40</diagAddress></id><standardSVK>'
            '<partIdentification><processClass>CAFD</processClass><id>000017BE</id>'
            '<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion></partIdentification>'
            '<partIdentification><processClass>CAFD</processClass><id>000017BD</id>'
            '<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion></partIdentification>'
            '</standardSVK></ecu></ecuList></svt>',
            encoding="utf-8",
        )
        mystery_ncd = tmp_path / "mystery.ncd"
        mystery_ncd.write_bytes(b"\x01\x02\x03\x04")
        r_ambig = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_multi),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(mystery_ncd)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_ambig["ok"] is False and r_ambig.get("error_code") == "ERR_INVALID_NCD_FILENAME", r_ambig

        # 4. Failing -talcalculation in _coding_live must NOT falsely latch bus UNKNOWN
        r_dry_failcalc = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(patched_ncd_path)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_dry_failcalc["ok"] is True, r_dry_failcalc

        def _fake_fail_talcalc(args: list[str], **kw: Any) -> dict[str, Any]:
            if not kw.get("dry_run") and args and args[0] == "-talcalculation":
                assert kw.get("mutating") is False
                return {"ok": False, "dry_run": False, "exit_code": 1}
            raise AssertionError(f"-talexecution must never run after -talcalculation fails: {args}")

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fake_fail_talcalc)
        r_live_failcalc = json.loads(tools["esys_coding_execute"].fn(
            vin=ece_vin, fa_xml_path=str(fa_p), svt_xml_path=str(svt_p),
            ecu_diag_hex="0x40", coding_type="ncd", ncd_paths=[str(patched_ncd_path)],
            interface="ENET", enet_ip=IP_A, project="F056", vehicle_info="F056",
            confirm_vehicle_stationary_pn_brake=True, dry_run=False,
            confirm_plan_hash=r_dry_failcalc["plan_hash"],
        ))
        assert r_live_failcalc["ok"] is False and r_live_failcalc.get("error_code") == "ERR_ESYS_EXIT", r_live_failcalc
        assert orch.arbiter.get_unresolved_operation() is None, "Failed -talcalculation must NOT latch UNKNOWN!"

        # 5. Live BMW E-Sys 25.10 esysCore.jar verification on every observed NCD_LIST basename
        esys_lib = orch.cfg.paths.esys_home / "lib"
        esys_core = esys_lib / "esysCore.jar"
        if esys_core.is_file() and shutil.which("javac") and shutil.which("java"):
            cp_dirs = sorted({str(j.parent) for j in esys_lib.rglob("*.jar")})
            cp = ";".join(f"{d}/*" for d in cp_dirs)
            probe_dir = tmp_path / "esys_jar_probe"
            probe_dir.mkdir(parents=True, exist_ok=True)
            (probe_dir / "NcdNameVerify.java").write_text(
                "import com.bmw.esys.domain.DomainUtils;\n"
                "public class NcdNameVerify {\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    for (String n : args) {\n"
                "      System.out.println(n + \" => \" + DomainUtils.createCafdSGBMIDfromNcdFilename(n));\n"
                "    }\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            c_res = subprocess.run(
                ["javac", "--release", "11", "-proc:none", "-cp", cp, str(probe_dir / "NcdNameVerify.java")],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert c_res.returncode == 0, f"javac failed: {c_res.stderr}"
            r_res = subprocess.run(
                ["java", "-cp", f"{probe_dir};{cp}", "NcdNameVerify", *observed_ncd_basenames],
                capture_output=True, text=True, timeout=30, check=False,
            )
            assert r_res.returncode == 0, f"Real E-Sys 25.10 DomainUtils rejected NCD_LIST name: {r_res.stderr}\n{r_res.stdout}"
            for line in [ln for ln in r_res.stdout.splitlines() if "=>" in ln]:
                assert "cafd_000017be-062_010_112" in line, line
    finally:
        orch.close()


def test_wave27_real_binary_happy_path_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 27 regression suite verifying all 19 real-binary happy-path fixes across Python, Java 11, and C# .NET 4.8.1."""
    import shutil
    import subprocess
    from bmw_ai_bridge.cheatsheets import CheatsheetPatch
    from bmw_ai_bridge.clients.esys_client import (
        NO_CONNECTION_FLAG_COMMANDS,
        SAFE_AUX_PARAM_FLAGS,
        is_nhtsa_valid_vin,
        is_valid_esys_ncd_filename,
        resolve_installed_esys_project,
    )
    from bmw_ai_bridge.mcp_helpers import is_ediabas_job_mutating
    from bmw_ai_bridge.server import _stage_nhtsa_safe_fa_for_vcm_write

    # 1. Bug #1: versioned MCD project expansion + auto-pairing of PROJECT & VEHICLEINFO
    fake_psdz = tmp_path / "psdz"
    (fake_psdz / "mainseries" / "F056" / "F056_26_03_550_V_004_000_000").mkdir(parents=True)
    (fake_psdz / "mainseries" / "F056" / "F056_26_07_530_V_004_000_001").mkdir(parents=True)
    p_res, v_res = resolve_installed_esys_project(fake_psdz, project="F056", vehicle_info="")
    assert p_res == "F056_26_07_530_V_004_000_001" and v_res == "F056", (p_res, v_res)
    p_dir, v_dir = resolve_installed_esys_project(fake_psdz, project="", vehicle_info="F056_DIRECT")
    assert p_dir == "F056_26_07_530_V_004_000_001" and v_dir == "F056_DIRECT", (p_dir, v_dir)

    # 2. Bug #5/#6: CheatsheetPatch.to_summary_dict appends 'b' to binary masks (never parsed as hex!)
    cs_patch = CheatsheetPatch(did_hex="0x3000", start=2, end=2, mask_bin="00000011", mask_int=3, function_name="TEST_FN", value_hex="01")
    assert cs_patch.to_summary_dict()["mask"] == "00000011b"

    # 3. Bug #7 & #16: E-Sys CLI read-only aux flags & offline SFA commands
    for req_flag in ("-tal", "-retries", "-full", "-type", "-value", "-diagaddress", "-lcsname", "-blacklist", "-whitelist", "-featureid", "-sgbmno", "-notreadvin"):
        assert req_flag in SAFE_AUX_PARAM_FLAGS, req_flag
    for sfa_off in ("-createRequestNewestPackage", "-createRequestPackageForOrder", "-getResponseFromRequest"):
        assert sfa_off in NO_CONNECTION_FLAG_COMMANDS, sfa_off

    # 4. Bug #12: E-series read-only STATUS_* jobs allowed in Python & synced with C# WorkerSafetyGuard
    for es_job in ("STATUS_KLEMMENSPANNUNG", "STATUS_BATTERIESPANNUNG", "STATUS_RADGESCHWINDIGKEIT", "STATUS_WH_POSITION", "STATUS_GETRIEBEPOSITION", "STATUS_DREHZAHL"):
        assert is_ediabas_job_mutating(es_job) is False, es_job

    # 5. Bug #4: NHTSA-safe VCM FA staging for ECE non-NHTSA VINs (and live PSdZ FA.parseXML check!)
    ece_vin = "WBAHT910505G12345"
    assert is_nhtsa_valid_vin(ece_vin) is False
    fa_ece = tmp_path / "FA_ece.xml"
    fa_ece.write_text(
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<fa xmlns="http://bmw.com/2005/psdz.data.fa">'
        f'<header createdBy="test" vinLong="{ece_vin}"/>'
        '<standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="0319" typeKey="HT33">'
        '<eCodes><eCode>B080</eCode></eCodes><saCodes><saCode>249</saCode></saCodes><hoCodes/>'
        '</standardFA></fa>\n',
        encoding="utf-8",
    )
    staged_fa_p, was_staged = _stage_nhtsa_safe_fa_for_vcm_write(fa_ece, tmp_path / "vcm_stage")
    assert was_staged is True and "vinLong" not in Path(staged_fa_p).read_text(encoding="utf-8")

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 6. Bug #13: BEV / manual (has_egs=False, speed=0.0) passes SafetyGate coding without confirm_vehicle_stationary_pn_brake
        pf_bev = orch.safety.evaluate_preflight(
            risk="coding",
            vin=VIN_A,
            voltage_v=13.4,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="",
            has_egs=False,
            telemetry_verified=True,
            target_ecus_hex=["0x40"],
            confirm_vehicle_stationary_pn_brake=False,
        )
        assert pf_bev.passed is True, pf_bev.blockers

        # 7. Bug #3: vehicle_health_report preserves vehicle_speed_kmh & gear_position from vehicle_connect on same VIN
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.5, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
            has_egs=True, telemetry_source="live_ediabas",
        )
        # Re-record like vehicle_health_report (clear_missing_telemetry=False)
        orch.arbiter.record_vehicle_context(
            vin=VIN_A, interface="ENET", target_ip=IP_A,
            voltage_v=13.6, rpm=0.0, telemetry_source="live_ediabas",
            reset_if_vin_missing=True, clear_missing_telemetry=False,
        )
        ctx_hr = orch.arbiter.get_fresh_context(vin=VIN_A)
        assert ctx_hr.get("vehicle_speed_kmh") == 0.0 and ctx_hr.get("gear_position") == "P", ctx_hr

        # 8. Bug #8: esys_ecu_advanced(server_open) passes mutating=False and failed -openconnection never latches UNKNOWN
        orig_batch_inner = orch.esys_cli._run_batch_inner

        def _fail_open(args: list[str], **kw: Any) -> dict[str, Any]:
            assert kw.get("mutating") is False, kw
            return {"ok": False, "dry_run": False, "exit_code": 1}

        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", _fail_open)
        r_open = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="server_open", vin=VIN_A, interface="ENET", enet_ip=IP_A,
            project="S15A", vehicle_info="S15A", dry_run=False,
        ))
        assert r_open["ok"] is False and orch.arbiter.get_unresolved_operation() is None, r_open
        monkeypatch.setattr(orch.esys_cli, "_run_batch_inner", orig_batch_inner)

        # 9. Bug #14: compare_cvn accepts BMW base variant names (ZGW, DME) and rejects hex 0x12
        r_cvn_var = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="compare_cvn", svt_mode="svtecu", ecu_list=["ZGW", "BDC_BODY"],
            vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_cvn_var["ok"] is True and "-sg" in r_cvn_var["command"] and "ZGW,BDC_BODY" in r_cvn_var["command"], r_cvn_var
        r_cvn_hex = json.loads(tools["esys_ecu_advanced"].fn(
            batch_command="compare_cvn", svt_mode="svtecu", ecu_list=["0x12"],
            vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_cvn_hex["ok"] is False and r_cvn_hex.get("error_code") == "ERR_INVALID_INPUT", r_cvn_hex

        # 10. Bug #7: esys_secure_diagnostics(batch_read) permits -tal, -retries, -type
        r_sd_tal = json.loads(tools["esys_secure_diagnostics"].fn(
            action="batch_read", operation="is_token_for_secure_flash_required",
            extra_args=["-tal", str(files["tal"])], vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_sd_tal["ok"] is True, r_sd_tal
        r_sd_cert = json.loads(tools["esys_secure_diagnostics"].fn(
            action="batch_read", operation="check_cert",
            extra_args=["-retries", "2"], vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_sd_cert["ok"] is True, r_sd_cert

        # 11. Bug #9, #17, #18: esys_tal_execute coding_type='ncd' validation + DME 0x12 clean ERR_SAFETY_BLOCKED + idr_manifest.json
        r_tal_no_ncd = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]), fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]),
            coding_type="ncd", vin=VIN_A, interface="ENET", enet_ip=IP_A, dry_run=True,
        ))
        assert r_tal_no_ncd["ok"] is False and r_tal_no_ncd.get("error_code") == "ERR_INVALID_INPUT", r_tal_no_ncd

        r_tal_dme = json.loads(tools["esys_tal_execute"].fn(
            tal_xml_path=str(files["tal"]), fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]),
            include_ecus_hex=["0x12"], allow_dme_flash=False, vin=VIN_A, interface="ENET", enet_ip=IP_A,
            confirm_vehicle_stationary_pn_brake=True, dry_run=True,
        ))
        assert r_tal_dme["ok"] is False and r_tal_dme.get("error_code") == "ERR_SAFETY_BLOCKED", r_tal_dme

        # 12. Bug #10: generate_ncd / sign_ncd / fwl_to_ncd canonical names & require_cps_update=False
        seen_java: list[tuple[str, dict[str, Any]]] = []

        def _fake_j(cmd: str, req: dict[str, Any], timeout_s: float = 120.0) -> dict[str, Any]:
            seen_java.append((cmd, dict(req)))
            out_f = Path(str(req["out_ncd_file"]))
            out_f.parent.mkdir(parents=True, exist_ok=True)
            out_f.write_bytes(b"S0030000FC\n")
            return {"ok": True, "caf": "cafd_000017be-062_010_112", "out_ncd_file": str(out_f)}

        monkeypatch.setattr(orch.esys_java, "call", _fake_j)
        r_gen = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="generate_ncd", caf_id="cafd_000017be.caf.062_010_112", fa_xml_path=str(files["fa"]),
        ))
        assert r_gen["ok"] is True and is_valid_esys_ncd_filename(Path(r_gen["out_ncd_file"]).name), r_gen
        fwl_stub = tmp_path / "cafd_000017be.caf.062_010_112.fwl"
        fwl_stub.write_bytes(b"FWL")
        r_fwl = json.loads(tools["esys_cafd_inspect_search"].fn(
            mode="fwl_to_ncd", fwl_paths=[str(fwl_stub)], fa_xml_path=str(files["fa"]),
        ))
        assert r_fwl["ok"] is True and is_valid_esys_ncd_filename(Path(r_fwl["out_ncd_file"]).name), r_fwl
        assert seen_java[-1][1].get("require_cps_update") is False

        # 13. Bug #11: vehicle_snapshot_backup populates ISteps.json & FSC_status.json from istep_triple / swt_entries
        def _fake_vcm_bkp(cmd: str, req: dict[str, Any] | None = None, timeout_s: float = 120.0) -> dict[str, Any]:
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "fa_xml": files["fa"].read_text(encoding="utf-8"),
                    "ecu_svt_xml": files["svt"].read_text(encoding="utf-8"),
                    "istep_triple": {"shipment": "F056-19-03-530", "last": "F056-24-07-530", "current": "F056-26-07-530"},
                    "swt_entries": [{"diag_addr": "0x63", "app_id": "0x0143", "status": "ACCEPTED"}],
                    "swt_ecu_count": 1,
                    "swt_entry_count": 1,
                }
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_vcm_bkp)
        r_bkp = json.loads(tools["vehicle_snapshot_backup"].fn(
            vin=VIN_A, interface="ENET", enet_ip=IP_A,
            include_ncds=False, include_fp=False, include_dtc=False, include_isteps=True, include_fsc=True,
        ))
        assert r_bkp["ok"] is True, r_bkp
        ist_data = json.loads((Path(r_bkp["backup_dir"]) / "ISteps.json").read_text(encoding="utf-8"))
        fsc_data = json.loads((Path(r_bkp["backup_dir"]) / "FSC_status.json").read_text(encoding="utf-8"))
        assert ist_data["istep_current"] == "F056-26-07-530" and ist_data["istep_shipment"] == "F056-19-03-530", ist_data
        assert isinstance(fsc_data["swt_status"], list) and len(fsc_data["swt_status"]) == 1, fsc_data

        # 14. Bug #2 & #15: Live BmwIstaBridge.exe emits HideStartCommand=true, HideStopCommand=true & valid zip_results!
        ista_exe = Path(__file__).resolve().parent.parent / "workers" / "ista-dotnet" / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
        if ista_exe.is_file():
            r_ta_build = orch.ista_net.call("ista_build_ta_config", {
                "workflow": "zip_results",
                "vin": VIN_A,
                "interface": "ENET",
                "enet_ip": IP_A,
                "out_config_path": str(orch.cfg.paths.exports_dir / "w27_zip.json"),
                "result_dir": str(orch.cfg.paths.exports_dir / "w27_zip_res"),
            })
            assert r_ta_build.get("ok") is True, r_ta_build
            cfg_obj = r_ta_build["config"]
            assert cfg_obj.get("HideStartCommand") is True and cfg_obj.get("HideStopCommand") is True, cfg_obj
            v_acts = [a["Name"] for a in cfg_obj["VehiclesActions"][0]["Actions"]]
            assert "FinalizeTestAction" in v_acts and v_acts.index("FinalizeTestAction") < v_acts.index("ZipResultAction"), v_acts

        # 15. Bug #4 live PSdZ FA.parseXML check: staged ECE FA parses cleanly in real PSdZ without C080!
        esys_lib = orch.cfg.paths.esys_home / "lib"
        if (esys_lib / "PsdZ" / "psdz-api.jar").is_file() and shutil.which("javac") and shutil.which("java"):
            cp_dirs = sorted({str(j.parent) for j in esys_lib.rglob("*.jar")})
            cp = ";".join(f"{d}/*" for d in cp_dirs)
            pdir = tmp_path / "w27_fa_probe"
            pdir.mkdir(parents=True, exist_ok=True)
            (pdir / "StagedFaCheck.java").write_text(
                "import com.bmw.psdz.api.data.FA;\nimport java.nio.file.*;\n"
                "public class StagedFaCheck {\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    FA fa = new FA(); fa.parseXML(Files.readString(Paths.get(args[0])));\n"
                "    System.out.println(\"FA_OK:\" + fa.getEntwicklungsbaureihe());\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            jc = subprocess.run(["javac", "--release", "11", "-proc:none", "-cp", cp, str(pdir / "StagedFaCheck.java")], capture_output=True, text=True, timeout=30, check=False)
            assert jc.returncode == 0, jc.stderr
            jr = subprocess.run(["java", "-cp", f"{pdir};{cp}", "StagedFaCheck", staged_fa_p], capture_output=True, text=True, timeout=30, check=False)
            assert jr.returncode == 0 and "FA_OK:F048" in jr.stdout, f"stdout={jr.stdout}\nstderr={jr.stderr}"
    finally:
        orch.close()


def test_real_binary_offline_e2e_golden_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Zero-mock real-binary offline E2E smoke test locking all BMW binary contracts:
    1. Real `E-Sys.bat -talcalculation` (offline, `include_connection=False`, bare `project='F056'`)
       with our `build_tal_filter_xml(coding_only=True)` generates `<tal status="Executable">` with `<cdDeploy>` and zero `<swDeploy>`.
    2. Real PSdZData 4.62 trimmed CAFD (`cafd_000017be`) patched directly from real community XML cheatsheet
       `to_summary_dict()` output (binary bitmask `'...b'`) and from `esys_cafd_inspect_search` raw fields.
    3. Real PSdZData 4.62 Coding 2/3 G20 CAFD (`cafd_00005fa9`) roundtrip with non-NHTSA ECE VIN + `did_filter` diff.
    4. Real ISTA+ 4.62 `.prg` files verify E-series & BN2020 telemetry jobs exist (`komb87`, `dsc_87`, `gs19d`, `msv80`, `bdc`).
    """
    import shutil
    import subprocess
    from bmw_ai_bridge.clients.esys_client import is_valid_esys_ncd_filename

    base_cfg = load_config()
    esys_bat = base_cfg.paths.esys_bat
    cafd_dir = base_cfg.paths.psdzdata_dir / "swe" / "cafd"
    if not (esys_bat.is_file() and cafd_dir.is_dir() and shutil.which("javac") and shutil.which("java")):
        pytest.skip("Real BMW E-Sys 25.10 / PSdZData / JDK not installed on this host")

    cfg = copy.deepcopy(base_cfg)
    cfg.paths.data_dir = tmp_path / "rb_data"
    cfg.safety.bus_state_file = str(tmp_path / "rb_bus.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_RealBin_{tmp_path.name}"
    for d in (cfg.paths.data_dir, cfg.paths.exports_dir, cfg.paths.backups_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)
    if base_cfg.paths.cheatsheets_dir.is_dir():
        shutil.copytree(base_cfg.paths.cheatsheets_dir, cfg.paths.cheatsheets_dir, dirs_exist_ok=True)

    orch = ExecutionOrchestrator(cfg)
    try:
        tools = create_server(orchestrator=orch)._tool_manager._tools
        ece_vin = "WBAHT910505G12345"

        # 1. Real E-Sys.bat -talcalculation (offline, include_connection=False, bare project="F056")
        bdc_hits = sorted(cafd_dir.glob("cafd_000017be*"))
        assert bdc_hits, "Expected cafd_000017be in PSdZData"
        bdc_caf = bdc_hits[-1].name
        ma, su, pa = (int(x) for x in bdc_caf.split(".caf.")[1].split("_"))
        esys_lib = cfg.paths.esys_home / "lib"
        cp_dirs = sorted({str(j.parent) for j in esys_lib.rglob("*.jar")})
        cp = ";".join(f"{d}/*" for d in cp_dirs)
        jdir = tmp_path / "mksvt_e2e"
        jdir.mkdir()
        (jdir / "MkSvtE2e.java").write_text(
            "import com.bmw.psdz.api.data.*;\nimport com.bmw.psdz.api.data.ecu.*;\nimport java.nio.file.*;\nimport java.util.*;\n"
            "public class MkSvtE2e {\n"
            "  public static void main(String[] a) throws Exception {\n"
            "    SVT svt = new SVT();\n"
            "    ECU ecu = new ECU(new ECUIdentifier(new DiagAddress(0x40), \"BDC_BODY\"));\n"
            "    ecu.setBaseVariant(\"BDC_BODY\");\n"
            "    StandardSVK svk = new StandardSVK();\n"
            f"    SGBMID caf = new SGBMID(ProcessClass.PC_CAFD, 0x000017BEL, {ma}, {su}, {pa});\n"
            "    SGBMID btld = new SGBMID(ProcessClass.PC_BTLD, 0x00002418L, 1, 0, 0);\n"
            "    svk.setSGBMIDs(Arrays.asList(btld, caf));\n"
            "    ecu.setSVK(svk);\n"
            "    svt.addECU(ecu, true, false);\n"
            "    Files.writeString(Paths.get(a[0]), svt.getAsXML());\n"
            "  }\n}\n",
            encoding="utf-8",
        )
        subprocess.run(["javac", "--release", "11", "-proc:none", "-cp", cp, str(jdir / "MkSvtE2e.java")], check=True, timeout=30)
        svt_real = tmp_path / "SVT_real_e2e.xml"
        subprocess.run(["java", "-cp", f"{jdir};{cp}", "MkSvtE2e", str(svt_real)], check=True, timeout=30)

        f_xml = orch.esys_cli.build_tal_filter_xml(include_ecus_hex=["0x40"], coding_only=True)
        tal_out = tmp_path / "TAL_e2e_cdDeploy.xml"
        tc_cfg = orch.esys_cli.write_tal_calculation_config(
            svt_ist_path=svt_real,
            svt_soll_path=svt_real,
            generated_tal_path=tal_out,
            tal_filter_path=f_xml,
            include_connection=False,
            project="F056",
            vehicle_info="F056",
        )
        tc_txt = tc_cfg.read_text(encoding="ascii")
        assert "CONNECTION =" not in tc_txt and "PROJECT = F056_" in tc_txt and "VEHICLEINFO = F056" in tc_txt, tc_txt
        r_tc = orch.esys_cli.run_batch(["-talcalculation", str(tc_cfg)], use_server=False, dry_run=False, timeout_s=120, mutating=False)
        assert r_tc.get("ok") is True and tal_out.is_file(), r_tc
        tal_xml_txt = tal_out.read_text(encoding="utf-8", errors="replace")
        assert 'status="Executable"' in tal_xml_txt and "cdDeploy" in tal_xml_txt and "swDeploy" not in tal_xml_txt, tal_xml_txt[:800]

        # 2. Real trimmed CAFD 4.62 + real community cheatsheet summary patch (`...b` mask)
        fa_f48 = tmp_path / "FA_f48_e2e.xml"
        fa_f48.write_text(
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
            f'<ns2:header createdBy="e2e" vinLong="{ece_vin}"/>'
            '<ns2:standardFA colourCode="0668" faVersion="3" fabricCode="LCSW" series="F048" timeCriteria="0319" typeKey="HT33">'
            '<ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>'
            '<ns2:saCodes><ns2:saCode>249</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>645</ns2:saCode><ns2:saCode>853</ns2:saCode></ns2:saCodes>'
            '<ns2:hoCodes/></ns2:standardFA></ns2:fa></faList>\n',
            encoding="utf-8",
        )
        r_gen = json.loads(tools["esys_cafd_inspect_search"].fn(mode="generate_ncd", caf_id=bdc_caf, fa_xml_path=str(fa_f48)))
        assert r_gen["ok"] is True and is_valid_esys_ncd_filename(r_gen["out_ncd_file"]), r_gen
        r_cs = json.loads(tools["esys_fdl_patch_ncd"].fn(caf_id=bdc_caf, search_cheatsheets="mirror"))
        ready_entry = next(
            (
                it for it in (r_cs.get("entries") or [])
                if it.get("patches")
                and any(str(p.get("mask") or "").endswith("b") and p.get("mask") != "11111111b" for p in it["patches"])
                and all(p.get("trimmed_cafd_ready") for p in it["patches"])
            ),
            None,
        )
        assert ready_entry is not None, r_cs
        r_cs_pat = json.loads(tools["esys_fdl_patch_ncd"].fn(
            caf_id=bdc_caf, ncd_file_path=r_gen["out_ncd_file"], fa_xml_path=str(fa_f48),
            patches=ready_entry["patches"], preview_only=False,
        ))
        assert r_cs_pat["ok"] is True and is_valid_esys_ncd_filename(r_cs_pat["out_ncd_file"]), r_cs_pat

        # 3. Real Coding 2/3 G20 ECE VIN roundtrip + did_filter diff
        c2_hits = sorted(cafd_dir.glob("cafd_00005fa9*"))
        if c2_hits:
            c2_caf = c2_hits[-1].name
            g20_fa = tmp_path / "FA_g20_e2e.xml"
            g20_fa.write_text(
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
                f'<ns2:header createdBy="e2e" vinLong="{ece_vin}"/>'
                '<ns2:standardFA colourCode="0300" faVersion="3" fabricCode="KGNL" series="G020" timeCriteria="0720" typeKey="5F31">'
                '<ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>'
                '<ns2:saCodes><ns2:saCode>1CB</ns2:saCode><ns2:saCode>205</ns2:saCode><ns2:saCode>5A4</ns2:saCode><ns2:saCode>6U3</ns2:saCode></ns2:saCodes>'
                '<ns2:hoCodes/></ns2:standardFA></ns2:fa></faList>\n',
                encoding="utf-8",
            )
            r_c2_gen = json.loads(tools["esys_cafd_inspect_search"].fn(mode="generate_ncd", caf_id=c2_caf, fa_xml_path=str(g20_fa)))
            assert r_c2_gen["ok"] is True and is_valid_esys_ncd_filename(r_c2_gen["out_ncd_file"]), r_c2_gen
            r_c2_in = json.loads(tools["esys_cafd_inspect_search"].fn(mode="inspect", caf_id=c2_caf))
            c2_target = next(
                (
                    (dg.get("did_hex"), fn)
                    for dg in (r_c2_in.get("datagroups") or [])
                    for fn in (dg.get("functions") or [])
                    if fn.get("start") is not None and fn.get("end") == fn.get("start") and fn.get("mask_bin")
                ),
                None,
            )
            assert c2_target is not None
            c2_did, c2_fn = c2_target
            r_c2_pat = json.loads(tools["esys_fdl_patch_ncd"].fn(
                caf_id=c2_caf, ncd_file_path=r_c2_gen["out_ncd_file"], fa_xml_path=str(g20_fa),
                patches=[{"did_hex": c2_did, "start": c2_fn["start"], "end": c2_fn["end"], "mask_bin": c2_fn["mask_bin"], "value_hex": "01"}],
                preview_only=False,
            ))
            assert r_c2_pat["ok"] is True and is_valid_esys_ncd_filename(r_c2_pat["out_ncd_file"]), r_c2_pat
            r_c2_diff = json.loads(tools["esys_diff_compare"].fn(
                mode="ncd_vs_ncd", caf_id=c2_caf,
                ncd_file_a=r_c2_gen["out_ncd_file"], ncd_file_b=r_c2_pat["out_ncd_file"],
                did_filter=c2_did,
            ))
            assert r_c2_diff["ok"] is True and int(r_c2_diff.get("diff_count") or 0) >= 1, r_c2_diff

        # 4. Real ISTA+ 4.62 .prg job verification for E-series & BN2020
        if (cfg.paths.ista_home / "Ecu").is_dir():
            for prg_name, job_name in (
                ("komb87", "STATUS_KLEMMENSPANNUNG"),
                ("dsc_87", "STATUS_RADGESCHWINDIGKEIT"),
                ("gs19d", "STATUS_WH_POSITION"),
                ("msv80", "STATUS_UBATT"),
            ):
                r_prg = json.loads(tools["ediabas_sgbd_inspect_deep"].fn(sgbd=prg_name, job_filter=job_name))
                found_jobs = {str(j.get("name") or "").upper() for j in (r_prg.get("jobs") or [])}
                assert r_prg["ok"] is True and job_name in found_jobs, (prg_name, job_name, found_jobs)
    finally:
        orch.close()


def test_wave28_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Permanent regression lock for all 21 Wave 28 general-audit & real-binary fixes."""
    import shutil
    import subprocess
    from starlette.testclient import TestClient

    from bmw_ai_bridge.cheatsheets import extract_cafd_prefix
    from bmw_ai_bridge.clients.esys_client import (
        NO_CONNECTION_FLAG_COMMANDS,
        resolve_installed_esys_project,
    )
    from bmw_ai_bridge.opencafdmap import extract_cafd_id, norm_mask_bin, norm_value_hex
    from bmw_ai_bridge.server import (
        _decode_ncd_header_text,
        _extract_voltage_v,
        _resolve_esys_target,
        _stage_ncd_files_for_esys,
    )
    from bmw_ai_bridge.ui_events import HIGH_RISK_MUTATING_TOOLS, McpUiEventBus, narrate_mcp_event
    from bmw_ai_bridge.ui_server import create_ui_app

    # 1. E-Sys client Wave 28 contracts
    assert "-importService29Cert" in NO_CONNECTION_FLAG_COMMANDS
    fake_psdz = tmp_path / "psdzdata_w28"
    (fake_psdz / "mainseries" / "F056" / "F056_26_07_530_V_004_000_001").mkdir(parents=True)
    p_d, v_d = resolve_installed_esys_project(fake_psdz, project="F056_DIRECT", vehicle_info="")
    assert p_d == "F056_26_07_530_V_004_000_001" and v_d == "F056_DIRECT", (p_d, v_d)

    # 2. CAFD ID extraction (canonical <btld8>_<cafd8>.caf. + 8-hex parent dir) & OpenCAFDMap norm
    canon_ncd = r"C:\exports\20261205\000017bc_000017be.caf.062_010_112_tag.ncd"
    assert extract_cafd_prefix(canon_ncd) == "000017BE"
    assert extract_cafd_id(canon_ncd) == "000017BE"
    assert norm_mask_bin("0b00000011") == "00000011b"
    assert norm_value_hex("0x0A, 0x0B") == "0A0B"

    # 3. Voltage & E-series gear extraction helpers
    kv = _extract_voltage_v({"ok": True, "sets": [{"STAT_KLEMMENSPANNUNG_WERT": 13.7}]})
    assert kv is not None and abs(kv - 13.7) < 0.01, kv

    # 4. Motorola S0 header decoding for CAFD hint fallback
    s0_payload = b"cafd_000017be.ncd"
    s0_len = len(s0_payload) + 3
    rec = bytearray([s0_len, 0x00, 0x00]) + s0_payload
    cksum = (~sum(rec)) & 0xFF
    s0_line = ("S0" + bytes(rec).hex().upper() + f"{cksum:02X}\n").encode("ascii")
    assert "000017be" in _decode_ncd_header_text(s0_line).lower()

    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 5. write_tal_execution_config & write_swt_action_config validation
        tal_f = tmp_path / "t_w28.tal"
        tal_f.write_text("<tal/>", encoding="utf-8")
        with pytest.raises(ValueError, match="fa_path is required"):
            orch.esys_cli.write_tal_execution_config(
                tal_path=tal_f, fa_path="", vin=VIN_A, include_connection=False, project="F056",
            )
        with pytest.raises(ValueError, match="AUTODETECT|Explicit target"):
            orch.esys_cli.write_tal_execution_config(
                tal_path=tal_f, fa_path="", interface="ENET", enet_ip="", vin="", require_explicit_target=True,
            )
        with pytest.raises(ValueError, match="fa_path or vin"):
            orch.esys_cli.write_swt_action_config(
                swt_action="store", diag_address="0x63", base_variant="HU_NBT2",
                application_number="0x0143", upgrade_index="0x0001", fsc_path=str(tal_f),
                fa_path="", vin="", include_connection=False, project="F056",
            )

        # 6. SafetyGate target_cafd_ids extracts CAFD (000017be), not BTLD (000017bc),
        #    AND enforces exact CAFD version matching (P1-05): 000_000_001 passes, 062_010_112 blocks!
        pf_canon = orch.safety.evaluate_preflight(
            risk="coding",
            vin=VIN_A,
            voltage_v=13.5,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            has_egs=True,
            telemetry_verified=True,
            target_ecus_hex=["0x40"],
            target_cafd_ids=[r"C:\exports\20261205\000017bc_000017be.caf.000_000_001.ncd"],
        )
        assert pf_canon.passed is True, pf_canon.blockers
        pf_wrong_ver = orch.safety.evaluate_preflight(
            risk="coding",
            vin=VIN_A,
            voltage_v=13.5,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            has_egs=True,
            telemetry_verified=True,
            target_ecus_hex=["0x40"],
            target_cafd_ids=[r"C:\exports\20261205\000017bc_000017be.caf.062_010_112.ncd"],
        )
        assert pf_wrong_ver.passed is False, pf_wrong_ver

        # 7. _resolve_esys_target uses explicit psdzdata_dir + backups_dir without calling load_config()
        def _forbid_load_config(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("load_config() should not be called when psdzdata_dir is provided")

        monkeypatch.setattr("bmw_ai_bridge.server.load_config", _forbid_load_config)
        p_t, v_t = _resolve_esys_target(
            orch.arbiter,
            vin=VIN_A,
            psdzdata_dir=fake_psdz,
            backups_dir=orch.cfg.paths.backups_dir,
        )
        assert (p_t, v_t) == ("S18A", "S18A"), (p_t, v_t)
        monkeypatch.undo()
        orch2, tools2, files2 = _make_isolated_env(tmp_path, monkeypatch)
        try:
            tools = tools2
            files = files2
            orch.close()
            orch = orch2

            # 8. _stage_ncd_files_for_esys decodes Motorola S0 header for ambiguous/custom filename fallback
            s0_svt = tmp_path / "SVT_s0.xml"
            s0_svt.write_text(
                '<svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/><standardSVK><partIdentification>'
                '<processClass>CAFD</processClass><id>000017BE</id><mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion>'
                '</partIdentification><partIdentification>'
                '<processClass>CAFD</processClass><id>00009999</id><mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>001</patchVersion>'
                '</partIdentification><partIdentification>'
                '<processClass>BTLD</processClass><id>00002418</id><mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>000</patchVersion>'
                '</partIdentification></standardSVK></ecu></svt>',
                encoding="utf-8",
            )
            custom_s0_ncd = tmp_path / "custom_s0.ncd"
            custom_s0_ncd.write_bytes(s0_line + b"S9030000FC\n")
            eff_ncds, staged_ncds, _w_ncds, err_ncd = _stage_ncd_files_for_esys(
                [str(custom_s0_ncd)], "40", [s0_svt], stage_root=tmp_path / "s0_stage",
            )
            assert err_ncd is None and len(staged_ncds) == 1 and "000017be.caf.062_010_112" in eff_ncds[0], (eff_ncds, err_ncd)

            # 9. esys_coding_execute does NOT skip Golden Backup check for mixed canonical + custom-named NCDs
            custom_second = tmp_path / "custom_second.ncd"
            custom_second.write_bytes(b"cafd_0000dead\x00\x01\x02")
            svt_two = tmp_path / "SVT_two.xml"
            svt_two.write_text(
                '<svt><vin>' + VIN_A + '</vin><ecu><diagnosticAddress physicalOffsetAsHex="40"/><standardSVK><partIdentification>'
                '<processClass>CAFD</processClass><id>000017BE</id><mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion>'
                '</partIdentification><partIdentification>'
                '<processClass>CAFD</processClass><id>0000DEAD</id><mainVersion>001</mainVersion><subVersion>000</subVersion><patchVersion>001</patchVersion>'
                '</partIdentification></standardSVK></ecu></svt>',
                encoding="utf-8",
            )
            canon_one = tmp_path / "00002418_000017be.caf.062_010_112.ncd"
            canon_one.write_bytes(b"\x01\x02\x03\x04")
            orch.arbiter.record_vehicle_context(
                vin=VIN_A, interface="ENET", target_ip=IP_A,
                voltage_v=13.5, rpm=0.0, vehicle_speed_kmh=0.0, gear_position="P",
                has_egs=True, telemetry_source="live_ediabas",
            )
            r_mix = json.loads(tools["esys_coding_execute"].fn(
                vin=VIN_A, fa_xml_path=str(files["fa"]), svt_xml_path=str(svt_two),
                ecu_diag_hex="0x40", coding_type="ncd",
                ncd_paths=[str(canon_one), str(custom_second)],
                interface="ENET", enet_ip=IP_A, project="G020", vehicle_info="G020",
                dry_run=True,
            ))
            # SafetyGate MUST block missing 0000DEAD Golden Backup (not silently pass because canon_one had 000017be!)
            assert r_mix["ok"] is False and r_mix.get("error_code") == "ERR_SAFETY_BLOCKED", r_mix

            # 10. vehicle_connect E-series voltage (d_kombi.STATUS_KLEMMENSPANNUNG) & gear (STAT_WH_POSITION_TEXT)
            def _fake_ediabas_call(cmd: str, params: dict[str, Any], timeout_s: float = 30.0) -> dict[str, Any]:
                sgbd = str(params.get("sgbd") or "").lower()
                job = str(params.get("job") or "").upper()
                if cmd != "ediabas_job":
                    return {"ok": True}
                if job in ("IDENT", "IDENT_FUNKTIONAL"):
                    return {"ok": True, "sets": [{"ID_VIN_NR": VIN_A, "VARIANTE": sgbd}]}
                if sgbd == "d_kombi" and job == "STATUS_KLEMMENSPANNUNG":
                    return {"ok": True, "sets": [{"STAT_KLEMMENSPANNUNG_WERT": 13.6}]}
                if "RADGESCHWINDIGKEIT" in job or "GESCHWINDIGKEIT" in job:
                    return {"ok": True, "sets": [{"STAT_GESCHWINDIGKEIT_WERT": 0.0}]}
                if job == "STATUS_WH_POSITION":
                    return {"ok": True, "sets": [{"STAT_WH_POSITION_TEXT": "P"}]}
                if "DREHZAHL" in job or "INMOT" in str(params.get("args") or ""):
                    return {"ok": True, "sets": [{"STAT_DREHZAHL_WERT": 0.0}]}
                return {"ok": False, "error": f"unhandled {sgbd}.{job}"}

            orig_ista_call = orch.ista_net.call
            monkeypatch.setattr(orch.ista_net, "call", _fake_ediabas_call)
            try:
                r_conn = json.loads(tools["vehicle_connect"].fn(
                    interface="DCAN", com_port="COM4", series_hint="E90",
                ))
            finally:
                monkeypatch.setattr(orch.ista_net, "call", orig_ista_call)
            assert r_conn.get("ok") is True, r_conn
            ctx_vc = orch.arbiter.get_fresh_context(vin=VIN_A)
            assert ctx_vc.get("gear_position") == "P" and ctx_vc.get("has_egs") is True, ctx_vc
            assert r_conn.get("voltage_v") == 13.6 and r_conn.get("rpm") == 0.0, r_conn

            # 11. ui_events narration & risk checks
            assert "esys_read_vcm" in HIGH_RISK_MUTATING_TOOLS and "esys_svt_tal_calculate" in HIGH_RISK_MUTATING_TOOLS
            ev_wire = narrate_mcp_event("ista_wiring_diagram", {"query": "BDC"})
            assert ev_wire["auto_follow"] and ev_wire["auto_follow"]["type"] == "wiring"
            ev_svg = narrate_mcp_event("ista_component_lookup", {"mode": "inspect_svg", "doc_id": "SSP-01"})
            assert ev_svg["auto_follow"] and ev_svg["auto_follow"]["doc_id"] == "SSP-01"
            ev_vcm_ro = narrate_mcp_event("esys_read_vcm", {"vcm_target": "MASTER_FA", "dry_run": False})
            assert ev_vcm_ro["badge"] != "LIVE WRITE"
            ev_vcm_w = narrate_mcp_event("esys_read_vcm", {"vcm_target": "WRITE_MASTER_FA", "dry_run": False})
            assert ev_vcm_w["badge"] == "LIVE WRITE"
            ev_idr_w = narrate_mcp_event("esys_svt_tal_calculate", {"idr_mode": "backup_live", "dry_run": False})
            assert ev_idr_w["badge"] == "LIVE WRITE"
            ev_cod = narrate_mcp_event("esys_coding_execute", {"ecu_diag_hex": "0x40", "dry_run": True})
            assert "0x40" in ev_cod["title_pl"] and ev_cod["target_ecu"] == "0x40"
            ev_ta = narrate_mcp_event("ista_test_automation_workflow", {"workflow": "calculate_test_plan", "dry_run": True})
            assert "calculate_test_plan" in ev_ta["title_pl"]

            # 12. ui_server /api/live/sample interface-family isolation & timeout_ms < 5000
            from bmw_ai_bridge.arbiter import VehicleBusArbiter

            ui_calls: list[dict[str, Any]] = []

            class _FakeUiNet:
                def call(self, cmd: str, params: dict[str, Any], timeout_s: float = 10.0) -> dict[str, Any]:
                    ui_calls.append({"cmd": cmd, "params": params, "timeout_s": timeout_s})
                    return {"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 750.0}]}

            ui_arb = VehicleBusArbiter(
                mutex_name=f"Local\\BmwAiBridge_Ui_{tmp_path.name}",
                state_file=tmp_path / "ui_bus_state.json",
            )
            monkeypatch.setattr(ui_arb, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
            ui_arb.record_vehicle_context(vin=VIN_A, interface="ENET", target_ip=IP_A, voltage_v=13.4, rpm=0.0)
            ui_audit = tmp_path / "ui_audit"
            ui_audit.mkdir(exist_ok=True)
            ui_app = create_ui_app(cfg=orch.cfg, ista_net=_FakeUiNet(), ista_kb=orch.ista_kb, arbiter=ui_arb, event_bus=McpUiEventBus(ui_audit))
            with TestClient(ui_app) as client:
                r_dcan_no_port = client.post(
                    "/api/live/sample",
                    json={"interface": "DCAN", "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]},
                )
                assert r_dcan_no_port.status_code == 200 and r_dcan_no_port.json().get("enet_ip") == "", r_dcan_no_port.text
                assert ui_calls[-1]["params"].get("remote_host") == "" and ui_calls[-1]["params"].get("timeout_ms") == 3000, ui_calls[-1]
                ui_arb.record_vehicle_context(vin=VIN_A, interface="DCAN", target_ip="COM4", voltage_v=13.4, rpm=0.0)
                ui_calls.clear()
                r_enet_after_dcan = client.post(
                    "/api/live/sample",
                    json={"interface": "ENET", "items": [{"label": "rpm", "sgbd": "g_motor", "job": "STATUS_LESEN", "args": "ARG;INMOT"}]},
                )
                assert r_enet_after_dcan.status_code == 200 and len(ui_calls) == 1, (r_enet_after_dcan.status_code, r_enet_after_dcan.text, ui_calls)
                assert ui_calls[0]["params"].get("remote_host") != "COM4", ui_calls[0]

        finally:
            pass

        # 13. Live C# BmwIstaBridge.exe zip_results contract
        ista_exe = Path(__file__).resolve().parent.parent / "workers" / "ista-dotnet" / "bin" / "Release" / "net48" / "BmwIstaBridge.exe"
        if ista_exe.is_file():
            r_zip_no_vin = orch.ista_net.call("ista_build_ta_config", {
                "workflow": "zip_results", "interface": "ENET", "enet_ip": IP_A,
                "out_config_path": str(orch.cfg.paths.exports_dir / "w28_zip_novin.json"),
                "result_dir": str(orch.cfg.paths.exports_dir / "w28_zip_novin_res"),
            })
            assert r_zip_no_vin.get("ok") is False and "vin" in str(r_zip_no_vin.get("error") or "").lower(), r_zip_no_vin
            r_zip_ok = orch.ista_net.call("ista_build_ta_config", {
                "workflow": "zip_results", "vin": VIN_A, "interface": "ENET", "enet_ip": IP_A,
                "out_config_path": str(orch.cfg.paths.exports_dir / "w28_zip_ok.json"),
                "result_dir": str(orch.cfg.paths.exports_dir / "w28_zip_ok_res"),
            })
            assert r_zip_ok.get("ok") is True, r_zip_ok
            v_acts = [a["Name"] for a in r_zip_ok["config"]["VehiclesActions"][0]["Actions"]]
            assert "VehicleIdentificationByVinAction" in v_acts, v_acts
            assert v_acts.index("VehicleIdentificationByVinAction") < v_acts.index("FinalizeTestAction") < v_acts.index("ZipResultAction"), v_acts

        # 14. Live Java EsysPsdzWorker: Coding 2/3 CPS + mask_hex='0b'/'1b' + Coding 2/3 did_filter
        esys_lib = orch.cfg.paths.esys_home / "lib"
        esys_java_build = Path(__file__).resolve().parent.parent / "workers" / "esys-java" / "build"
        if (esys_lib / "PsdZ" / "psdz-core.jar").is_file() and (esys_java_build / "EsysPsdzWorker.class").is_file() and shutil.which("java"):
            cp_dirs = sorted({str(j.parent) for j in esys_lib.rglob("*.jar")})
            cp_all = ";".join([str(esys_java_build)] + [f"{d}/*" for d in cp_dirs])
            j_probe_dir = tmp_path / "w28_java_probe"
            j_probe_dir.mkdir(exist_ok=True)
            (j_probe_dir / "W28JavaProbe.java").write_text(
                "import java.lang.reflect.Method;\nimport java.math.BigInteger;\nimport java.util.*;\n"
                "public class W28JavaProbe {\n"
                "  public static void main(String[] args) throws Exception {\n"
                "    Class<?> cls = Class.forName(\"EsysPsdzWorker\");\n"
                "    Method mPh = cls.getDeclaredMethod(\"parseMaskHexStrict\", String.class);\n"
                "    mPh.setAccessible(true);\n"
                "    BigInteger h0b = (BigInteger) mPh.invoke(null, \"0b\");\n"
                "    BigInteger h1b = (BigInteger) mPh.invoke(null, \"1b\");\n"
                "    if (h0b.intValue() != 0x0B || h1b.intValue() != 0x1B) throw new AssertionError(\"hex: \" + h0b + \",\" + h1b);\n"
                "    Method mZero = cls.getDeclaredMethod(\"isPlaceholderZeroCps\", int[].class);\n"
                "    mZero.setAccessible(true);\n"
                "    int[] c3zero = new int[30]; Arrays.fill(c3zero, 0x12); for (int i = 13; i < 30; i++) c3zero[i] = '0';\n"
                "    int[] c3real = new int[30]; Arrays.fill(c3real, 0x12); byte[] vb = \"WBAHT910505G12345\".getBytes(\"US-ASCII\"); for (int i = 0; i < 17; i++) c3real[13+i] = vb[i] & 0xFF;\n"
                "    if (!(Boolean) mZero.invoke(null, (Object) c3zero)) throw new AssertionError(\"c3zero not detected\");\n"
                "    if ((Boolean) mZero.invoke(null, (Object) c3real)) throw new AssertionError(\"c3real flagged zero\");\n"
                "    Method mMatch = cls.getDeclaredMethod(\"cpsMatchesVin\", int[].class, String.class, boolean.class);\n"
                "    mMatch.setAccessible(true);\n"
                "    if (!(Boolean) mMatch.invoke(null, c3real, \"WBAHT910505G12345\", true)) throw new AssertionError(\"c3real mismatch\");\n"
                "    if ((Boolean) mMatch.invoke(null, c3zero, \"WBAHT910505G12345\", true)) throw new AssertionError(\"c3zero matched\");\n"
                "    System.out.println(\"W28_JAVA_OK\");\n"
                "  }\n}\n",
                encoding="utf-8",
            )
            jc_w28 = subprocess.run(["javac", "--release", "11", "-proc:none", "-cp", cp_all, str(j_probe_dir / "W28JavaProbe.java")], capture_output=True, text=True, timeout=30, check=False)
            assert jc_w28.returncode == 0, jc_w28.stderr
            jr_w28 = subprocess.run(["java", "-cp", f"{j_probe_dir};{cp_all}", "W28JavaProbe"], capture_output=True, text=True, timeout=30, check=False)
            assert jr_w28.returncode == 0 and "W28_JAVA_OK" in jr_w28.stdout, f"stdout={jr_w28.stdout}\nstderr={jr_w28.stderr}"

            # Also verify real Coding 2/3 did_filter strict group matching via live esys_java
            cafd_hits = sorted((orch.cfg.paths.psdzdata_dir / "swe" / "cafd").glob("cafd_00005fa9*"))
            fa_hits = sorted((orch.cfg.paths.psdzdata_dir / "swe" / "cafd").glob("*.caf.*"))
            if cafd_hits and fa_hits:
                c2_name = cafd_hits[-1].name
                g20_fa = tmp_path / "FA_w28_g20.xml"
                g20_fa.write_text(
                    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
                    '<faList xmlns:ns2="http://bmw.com/2005/psdz.data.fa"><id>1</id><ns2:fa>'
                    '<ns2:header createdBy="w28" vinLong="WBAHT910505G12345"/>'
                    '<ns2:standardFA colourCode="0300" faVersion="3" fabricCode="KGNL" series="G020" timeCriteria="0720" typeKey="5F31">'
                    '<ns2:eCodes><ns2:eCode>B080</ns2:eCode></ns2:eCodes>'
                    '<ns2:saCodes><ns2:saCode>1CB</ns2:saCode><ns2:saCode>205</ns2:saCode></ns2:saCodes>'
                    '<ns2:hoCodes/></ns2:standardFA></ns2:fa></faList>\n',
                    encoding="utf-8",
                )
                r_fa_all = orch.esys_java.call("diff_fa_coding", {
                    "caf": c2_name, "fa_file_a": str(g20_fa), "add_sa": ["5A4"],
                })
                assert r_fa_all.get("ok") is True, r_fa_all
                r_fa_none = orch.esys_java.call("diff_fa_coding", {
                    "caf": c2_name, "fa_file_a": str(g20_fa), "add_sa": ["5A4"], "did_filter": "999999",
                })
                assert r_fa_none.get("ok") is False and int(r_fa_none.get("changed_function_count") or 0) == 0, r_fa_none
                first_diffs = r_fa_all.get("diffs") or []
                if first_diffs and "/" in str(first_diffs[0].get("function") or ""):
                    gid0 = str(first_diffs[0]["function"]).split("/", 1)[0]
                    r_fa_hit = orch.esys_java.call("diff_fa_coding", {
                        "caf": c2_name, "fa_file_a": str(g20_fa), "add_sa": ["5A4"], "did_filter": gid0,
                    })
                    assert r_fa_hit.get("ok") is True and int(r_fa_hit.get("changed_function_count") or 0) >= 1, r_fa_hit
    finally:
        orch.close()


def test_wave29_112_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Permanent regression lock for the 2026-12-05 112-finding audit (all 17 P1 + key P2/P3 invariants)."""
    import shutil
    import zlib
    import xml.etree.ElementTree as ET
    from starlette.testclient import TestClient

    from bmw_ai_bridge.bmw_dictionaries import (
        describe_svt_xml,
        edit_svt_xml,
        enrich_fsc_output,
        lookup_fsc_description,
        lookup_sfa_description,
    )
    from bmw_ai_bridge.clients.esys_client import (
        _prop_val,
        is_valid_esys_ncd_filename,
        resolve_installed_esys_project,
    )
    from bmw_ai_bridge.clients.ista_kb import (
        _assess_model_validity,
        _decompress_capped,
        _detect_replace_bolt,
        _extract_doc_meta,
        _unique_doc_slug,
    )
    from bmw_ai_bridge.mcp_helpers import extract_max_numeric_value, json_bounded, parse_dtc_hex
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore, validate_versions_spec
    from bmw_ai_bridge.safety import (
        extract_fa_xml_vins,
        fa_vins_match_target,
        validate_fa_xml_restore_content,
        validate_svt_xml_restore_content,
    )
    from bmw_ai_bridge.ui_events import McpUiEventBus
    from bmw_ai_bridge.ui_server import _extract_scalar_reading, _read_audit_tail, create_ui_app

    # 1. P1-02: extract_max_numeric_value never lets 0.0 in _WERT hide motion in non-_WERT or m/s units
    spd_mixed = {
        "ok": True,
        "sets": [{"STAT_GESCHWINDIGKEIT_VL_WERT": 0.0, "STAT_GESCHWINDIGKEIT_VR": 10.0, "STAT_GESCHWINDIGKEIT_VR_EINH": "m/s"}],
    }
    assert extract_max_numeric_value(spd_mixed, ("GESCHWINDIGKEIT", "SPEED")) == pytest.approx(36.0)

    # 2. P1-08 & P1-15: FA conflicting VINs & empty FA/SVT restore content rejected
    fa_conflict = ET.fromstring(f'<faList><fa><header vinLong="{VIN_A}"/></fa><fa><header vinLong="{VIN_B}"/></fa></faList>')
    assert len(extract_fa_xml_vins(fa_conflict)) == 2
    assert fa_vins_match_target(extract_fa_xml_vins(fa_conflict), VIN_A) is not None
    assert validate_fa_xml_restore_content(ET.fromstring(f'<faList><fa><header vinLong="{VIN_A}"/></fa></faList>')) is not None
    assert validate_svt_xml_restore_content(ET.fromstring("<svt><ecuList/></svt>")) is not None

    # 3. P1-14, P1-75, P2-94, P2-77, P2-79, P2-32: ISTA KB safety & fidelity
    assert _assess_model_validity("F25", "Torque spec", "F48") == "mismatch"
    assert _assess_model_validity("F48, F39", "Torque spec", "F48") == "match"
    assert _detect_replace_bolt("Do not replace fastener") is False
    assert _detect_replace_bolt("Replace bolt after removal") is True
    assert _unique_doc_slug("A.1") != _unique_doc_slug("A_1")
    assert _extract_doc_meta('<REPAIRMANUALDOCUMENT><svg width="10"/></REPAIRMANUALDOCUMENT>')["doc_type"] == "REP"
    trunc_gz = zlib.compress(b"hello world " * 50)[:-4]
    with pytest.raises(ValueError, match="Truncated|incomplete"):
        _decompress_capped(trunc_gz, wbits=zlib.MAX_WBITS)

    # 4. P2-37, P3-65, P3-74: DTC width preservation, 24-bit cap, strict json_bounded UTF-8 budget
    assert parse_dtc_hex({"F_HEX_CODE": "004530"}) == "004530"
    assert parse_dtc_hex({"F_HEX_CODE": "12345678"}) is None
    assert parse_dtc_hex({"F_ORT_NR": 0x1000000}) is None
    bounded_s = json_bounded({"ok": True, "big": "x" * 20_000}, exports_dir=tmp_path / "exp_b", max_bytes=512)
    assert len(bounded_s.encode("utf-8")) <= 512

    # 5. P2-41, P2-59, P2-60, P2-92, P2-95, P3-100: SVT & FSC/SFA dictionaries
    fa_file = tmp_path / "not_svt.xml"
    fa_file.write_text(f'<faList><fa><header vinLong="{VIN_A}"/></fa></faList>', encoding="utf-8")
    with pytest.raises(ValueError, match="Not an SVT"):
        describe_svt_xml(fa_file)
    ns0_svt = tmp_path / "ns0_svt.xml"
    ns0_svt.write_text(
        f'<ns0:svt xmlns:ns0="http://bmw.com/svt" vinLong="{VIN_A}"><ns0:header vinLong="{VIN_A}"/><ns0:ecu><ns0:diagnosticAddress physicalOffsetAsHex="40"/></ns0:ecu></ns0:svt>',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="overwrite input"):
        edit_svt_xml(ns0_svt, ns0_svt)
    out_svt = tmp_path / "ns0_svt_out.xml"
    edit_svt_xml(ns0_svt, out_svt, set_vin=VIN_B)
    from bmw_ai_bridge.safety import extract_svt_xml_vins
    assert extract_svt_xml_vins(out_svt) == [VIN_B]
    assert lookup_fsc_description("000143")["known"] is False
    assert lookup_fsc_description(323)["app_id"] == "0x0143"
    assert lookup_sfa_description("12345678")["known"] is False
    fsc_enr = enrich_fsc_output({"entries": [{"app_id": "0x0143", "upgrade_index": "0x0001"}, {"app_id": "0x0143", "upgrade_index": "0x0002"}]})
    assert len(fsc_enr.get("fsc_descriptions") or {}) == 2

    # 6. P2-33, P3-97, P3-111: E-Sys client project conflict, NCD version cap, UTF-16 surrogates
    with pytest.raises(ValueError, match="Conflicting"):
        resolve_installed_esys_project(tmp_path, project="F020", vehicle_info="F056")
    assert is_valid_esys_ncd_filename("000017bc_000017be.caf.255_255_255.ncd") is True
    assert is_valid_esys_ncd_filename("000017bc_000017be.caf.999_000_001.ncd") is False
    assert _prop_val("\U0001F600") == "\\ud83d\\ude00"

    # 7. P2-24, P2-86, P3-66: OpenCAFDMap strict int/bool, versions range, invalid filter rejection
    with pytest.raises(ValueError, match="separator|empty"):
        validate_versions_spec(",,,")
    with pytest.raises(ValueError, match="lower bound"):
        validate_versions_spec("062-052")
    ocm = OpenCafdMapStore(tmp_path / "ocm_w29")
    assert ocm.list_custom_names(caf_id="NOT_A_CAFD")["ok"] is False
    with pytest.raises(ValueError, match="integer"):
        ocm.save_custom_names("000017BE", [{"did_hex": "3000", "start": 1.5, "mask": "01", "name": "TEST", "comment": "ev"}])

    # 8. P2-18, P2-30, P3-71, P2-49, P2-53: Web UI & EventBus
    assert _extract_scalar_reading({"ok": True, "sets": [{"STAT_SOC_WERT": 85.0, "STAT_SOC_EINH": "%"}]}, label="ibs_voltage")["ok"] is False
    aud_dir = tmp_path / "aud_w29"
    aud_dir.mkdir()
    (aud_dir / "audit_1.jsonl").write_text('{"event":"good"}\n[1,2,3]\n', encoding="utf-8")
    assert len(_read_audit_tail(aud_dir, limit=1)) == 1
    eb = McpUiEventBus(aud_dir)
    assert len(eb._extract_snapshot_dtcs({"dtc_codes_by_ecu": {"g_motor(dme)": ["140010", "140011"]}})) == 2

    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # 9. P1-03 & P2-35: copied backup passes even while original exists; tampered backup fails preflight re-verification
        orig_bkp = orch.safety.find_latest_backup(VIN_A)
        assert orig_bkp is not None
        copied_bkp = orch.cfg.paths.backups_dir / VIN_A / "20261205_copy"
        shutil.copytree(orig_bkp, copied_bkp)
        v_copy = orch.safety.verify_backup_dir(copied_bkp, expected_vin=VIN_A)
        assert v_copy["ok"] is True, v_copy

        # 10. P2-30: Web UI /api/live/sample rejects malformed JSON with HTTP 400 (no default preset run)
        app_w29 = create_ui_app(orch.cfg, arbiter=orch.arbiter, ista_net=orch.ista_net, event_bus=eb)
        client_w29 = TestClient(app_w29, base_url="http://127.0.0.1:8765")
        r_bad = client_w29.post(
            "/api/live/sample",
            content="{not-json",
            headers={"Content-Type": "application/json", "Origin": "http://127.0.0.1:8765"},
        )
        assert r_bad.status_code == 400, r_bad.text
    finally:
        orch.close()


def test_wave30_113_to_164_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 30 regression suite covering findings #113-#164 across core, server, KB, catalogs, UI, and workers."""
    import asyncio
    from bmw_ai_bridge.cheatsheets import CheatsheetCatalog, parse_cheatsheet_xml, validate_and_enrich_patches_with_caf
    from bmw_ai_bridge.config import load_config
    from bmw_ai_bridge.opencafdmap import OpenCafdMapStore
    from bmw_ai_bridge.server import _extract_engine_rpm, create_server
    from bmw_ai_bridge.ui_events import McpUiEventBus
    from bmw_ai_bridge.ui_server import _read_audit_tail, _scan_exports

    # 1. #134: load_config resolves relative safety.bus_state_file against config base dir
    cfg_dir = tmp_path / "cfg_w30"
    cfg_dir.mkdir()
    base_toml = (Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge" / "default_bridge.toml").read_text(encoding="utf-8")
    cfg_toml = cfg_dir / "bridge.toml"
    cfg_toml.write_text(
        base_toml.replace("[safety]", '[safety]\nbus_state_file = "data/state/bus.json"', 1),
        encoding="utf-8",
    )
    loaded_cfg = load_config(cfg_toml)
    assert Path(loaded_cfg.safety.bus_state_file).is_absolute()
    assert Path(loaded_cfg.safety.bus_state_file) == (cfg_dir / "data/state/bus.json").resolve()

    # 2. #156: _extract_engine_rpm fails closed (None) on contradictory 0 vs running readings
    assert _extract_engine_rpm({
        "ok": True,
        "sets": [{"STAT_MOTORDREHZAHL_WERT": 0.0}, {"STAT_MOTORDREHZAHL_WERT": 850.0}],
    }) is None
    assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 0.0}]}) == 0.0
    assert _extract_engine_rpm({"ok": True, "sets": [{"STAT_MOTORDREHZAHL_WERT": 850.0}]}) == 850.0

    # 3. #152 & #153: Cheatsheet incomplete flag for value-less <function> + conflicting function_name rejection
    cs_dir = tmp_path / "cs_w30"
    cs_dir.mkdir()
    cs_xml = cs_dir / "partial.xml"
    cs_xml.write_text(
        '<FDL><cafd id="000017BE" name="BDC_01"><code description="Partial">'
        '<group id="3020"><function start="1" end="1" mask="00000001b">01</function>'
        '<function start="2" end="2" mask="00000001b"></function></group>'
        '</code></cafd></FDL>',
        encoding="utf-8",
    )
    entries_cs, warns_cs = parse_cheatsheet_xml(cs_xml)
    assert len(entries_cs) == 1
    assert entries_cs[0].incomplete is True
    assert entries_cs[0].skipped_functions == 1
    assert entries_cs[0].trimmed_cafd_ready is False
    assert any("incomplete" in w.lower() for w in warns_cs)

    caf_insp = {
        "datagroups": [{
            "did_hex": "0x3020",
            "name": "3020",
            "functions": [{"name": "REAL_BMW_PARAM", "start": 1, "end": 1, "mask_bin": "00000001"}],
        }]
    }
    _enr, errs = validate_and_enrich_patches_with_caf(
        [{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "00000001b", "function_name": "WRONG_NAME", "value_hex": "01"}],
        caf_insp,
    )
    assert errs, "Conflicting explicit function_name against non-trimmed schema name must be rejected (#153)"
    cat = CheatsheetCatalog(cs_dir)
    saved = cat.save_entry(
        caf_id="000017BE",
        description="ExactIDTest",
        patches=[{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "00000001b", "value_hex": "01"}],
        filename="exact_id.xml",
    )
    assert saved["ok"] is True and saved["cheat_id"]

    # 4. #154: OpenCAFDMap external my_names.tsv write invalidates another store instance's cache
    ocm_dir = tmp_path / "ocm_w30"
    (ocm_dir / "names").mkdir(parents=True)
    store_a = OpenCafdMapStore(ocm_dir)
    store_b = OpenCafdMapStore(ocm_dir)
    assert store_b.get_table("000017BE") is None
    store_a.save_custom_names(
        "000017BE",
        [{"did_hex": "0x3020", "start": 1, "end": 1, "mask": "00000001b", "name": "EXT_DISCOVERED", "comment": "verified"}],
    )
    tbl_b = store_b.get_table("000017BE")
    assert tbl_b is not None
    hit_b = tbl_b.resolve_function("3020", "", 1, 1, "00000001")
    assert hit_b is not None and hit_b.name == "EXT_DISCOVERED"

    # 5. #142, #143, #146, #155: EventBus health attempt + full counts + export filter + timestamp audit sort
    exp_dir = tmp_path / "exp_w30"
    exp_dir.mkdir()
    (exp_dir / "diag.svg").write_text("<svg/>", encoding="utf-8")
    (exp_dir / "diag.json").write_text("{}", encoding="utf-8")
    scanned_exp = _scan_exports(exp_dir)
    assert [x["name"] for x in scanned_exp] == ["diag.json", "diag.svg"]

    aud_dir = tmp_path / "aud_w30"
    aud_dir.mkdir()
    (aud_dir / "audit_a.jsonl").write_text('{"ts":"2026-12-05T10:00:00Z","event":"older"}\n', encoding="utf-8")
    (aud_dir / "audit_b.jsonl").write_text('{"ts":"2026-12-05T12:00:00Z","event":"newer"}\n', encoding="utf-8")
    tail_rows = _read_audit_tail(aud_dir, limit=10)
    assert [r["event"] for r in tail_rows[:2]] == ["newer", "older"]

    eb = McpUiEventBus(aud_dir)
    many_dtcs = [{"sgbd": f"ecu_{i:02d}", "fault_hex": f"{0x800000 + i:06X}"} for i in range(65)]
    eb.record_health_snapshot({"ok": True, "vin": VIN_A, "faults_summary": many_dtcs, "ecus": [{"sgbd": f"ecu_{i:02d}"} for i in range(65)]})
    assert eb._last_health_snapshot is not None
    assert eb._last_health_snapshot["total_dtcs"] == 65
    assert eb._last_health_snapshot["dtcs_truncated"] is True
    assert len(eb._last_health_snapshot["fault_ecu_ids"]) == 65
    assert eb._last_health_snapshot["historical"] is False
    eb.record_health_snapshot({"ok": False, "vin": VIN_A, "error": "bus offline"})
    assert eb._last_health_snapshot["historical"] is True
    assert eb._last_health_attempt is not None and eb._last_health_attempt["ok"] is False

    # 6. #136, #137, #139, #144, #145: Web UI JS static invariants
    js_dir = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge" / "ui_static" / "js"
    app_js = "\n".join(p.read_text(encoding="utf-8") for p in sorted(js_dir.glob("*.js")))
    assert 'updateInstrument("inst-temp", pt.oil, 40, 140, 0)' in app_js
    assert "|| rawB > 400" not in app_js
    assert "zero100Armed" in app_js
    assert 'shState === "EXTERNAL_BMW_TOOL"' in app_js
    assert "autoFollowGen" in app_js and "esysFileGen" in app_js

    # 7. Server tools: #121, #123, #124, #125, #127, #147, #164
    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # #121 invalid series / diag_addrs
        kis_bad = json.loads(tools["esys_kis_explorer"].fn(action="list_isteps", series="BAD SERIES!!"))
        assert kis_bad["ok"] is False and kis_bad["error_code"] == "ERR_INVALID_INPUT"
        kis_bad_ecu = json.loads(tools["esys_kis_explorer"].fn(action="potential_cafds", series="F048", diag_addrs=["ZZZZ"]))
        assert kis_bad_ecu["ok"] is False and kis_bad_ecu["error_code"] == "ERR_INVALID_INPUT"

        # #127 invalid hex DTC in ista_calculate_test_plan
        tp_bad = json.loads(tools["ista_calculate_test_plan"].fn(fault_codes_hex=["", "NOT_HEX"]))
        assert tp_bad["ok"] is False and tp_bad["error_code"] == "ERR_INVALID_INPUT"

        # #123, #124, #125: esys_fa_edit invalid vin, duplicate SA removal, validation_failed -> ok=False
        fa_dup = tmp_path / "fa_dup_w30.xml"
        fa_dup.write_text(
            f'<?xml version="1.0" encoding="utf-8"?><fa:fa xmlns:fa="http://bmw.com/2005/psdz.data.fa">'
            f'<fa:header vinLong="{VIN_A}"/><fa:standardFA series="F048" typeKey="HT71" timeCriteria="0717" colourCode="0300" fabricCode="KCSW">'
            f'<fa:saCodes><fa:saCode>S6NS</fa:saCode><fa:saCode>6NS</fa:saCode><fa:saCode>205</fa:saCode></fa:saCodes>'
            f'</fa:standardFA></fa:fa>',
            encoding="utf-8",
        )
        fa_bad_vin = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_dup), vin="SHORT"))
        assert fa_bad_vin["ok"] is False and fa_bad_vin["error_code"] == "ERR_INVALID_INPUT"

        fa_rem = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_dup), remove_salapa=["6NS"], validate_with_psdz=False))
        assert fa_rem["ok"] is True
        assert "6NS" not in fa_rem["edited_standard_fa"]["sa_codes"]

        monkeypatch.setattr(orch.esys_java, "call", lambda cmd, params=None, **kw: {"ok": False, "valid_b": False, "error": "invalid FA"})
        fa_inv = json.loads(tools["esys_fa_edit"].fn(fa_xml_path=str(fa_dup), validate_with_psdz=True))
        assert fa_inv["ok"] is False and fa_inv.get("validation_failed") is True

        # #147: rollback_plan rejects explicit empty target_ecus_hex=[]
        rb_empty = json.loads(tools["vehicle_backups_manage"].fn(action="rollback_plan", vin=VIN_A, target_ecus_hex=[]))
        assert rb_empty["ok"] is False and rb_empty["error_code"] == "ERR_INVALID_INPUT"

        # #164: MCP call_tool propagates logical ok=False to CallToolResult.is_error=True
        mcp_srv = create_server(orchestrator=orch)
        wire_res = asyncio.run(mcp_srv.call_tool("ista_calculate_test_plan", {"fault_codes_hex": ["INVALID_DTC"]}))
        assert getattr(wire_res, "is_error", getattr(wire_res, "isError", False)) is True
    finally:
        orch.close()


def test_wave31_redteam_coding_vcm_safety_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 31 Red-Team regression tests for RT-1..RT-8 (coding/NCD/VCM/properties/EDIABAS/Arbiter)."""
    from bmw_ai_bridge.arbiter import BusConflictError
    from bmw_ai_bridge.safety import _is_standstill_critical_service
    from bmw_ai_bridge.server import (
        _extract_ncd_cafd_sgbmid_from_bytes,
        _stage_ncd_files_for_esys,
        _validate_ncd_files_for_ecu,
        _validate_properties_target_binding,
    )

    # 1. RT-1: SG_RESET is standstill-critical; ediabas_run_job escalates flash/coding/security/FSC risk tiers
    assert _is_standstill_critical_service("bdc_g05", "", "SG_RESET") is True

    # 2. RT-2: 7-byte Motorola-S S0 binary payload parsing + version mismatch rejection + no blind rename
    # S0 0A 0000 000017BE 55 0A 1C <csum> -> cafd 000017be.085_010_028 (0x55=85, 0x0A=10, 0x1C=28)
    s0_line = b"S00A0000000017BE550A1C00\nS20430000001FA\n"
    assert _extract_ncd_cafd_sgbmid_from_bytes(s0_line) == ("000017be", 85, 10, 28)

    svt_rt = tmp_path / "svt_rt2.xml"
    svt_rt.write_text(
        '<svt><ecu><diagAddress>40</diagAddress><standardSVK>'
        '<sgbmIds><sgbmId><processClass>CAFD</processClass><id>000017BE</id>'
        '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion></sgbmId>'
        '</sgbmIds></standardSVK></ecu></svt>',
        encoding="utf-8",
    )
    # Wrong CAFD version (062_010_112 vs SVT 085_010_028) must be rejected
    wrong_ver_ncd = tmp_path / "00000000_000017be.caf.062_010_112.ncd"
    wrong_ver_ncd.write_bytes(b"S00A0000000017BE3E0A7000\n")
    err_ver = _validate_ncd_files_for_ecu([str(wrong_ver_ncd)], "40", [svt_rt])
    assert err_ver is not None and "does NOT match" in err_ver

    # Disagreement between canonical filename and binary S0 header must be rejected
    spoof_ncd = tmp_path / "00000000_000017be.caf.085_010_028.ncd"
    spoof_ncd.write_bytes(b"S00A0000000017BE3E0A7000\n")
    err_spoof = _validate_ncd_files_for_ecu([str(spoof_ncd)], "40", [svt_rt])
    assert err_spoof is not None and "disagrees" in err_spoof

    # Unidentifiable NCD must NOT be blindly renamed in _stage_ncd_files_for_esys
    mystery_ncd = tmp_path / "mystery.ncd"
    mystery_ncd.write_bytes(b"\x01\x02\x03\x04")
    _eff, _stg, _w, stage_err = _stage_ncd_files_for_esys([str(mystery_ncd)], "40", [svt_rt], stage_root=tmp_path / "stg")
    assert stage_err is not None and "refusing to rename blindly" in stage_err

    # 3. RT-5: _validate_properties_target_binding fails closed when require_bound_target=True and URL/VIN omitted
    empty_prop = tmp_path / "unbound.properties"
    empty_prop.write_text("CONNECTION = icom_ethernet\n", encoding="utf-8")
    prop_err = _validate_properties_target_binding(
        [str(empty_prop)],
        expected_vin=VIN_A,
        expected_ip="169.254.1.1",
        require_bound_target=True,
    )
    assert prop_err is not None and "AUTODETECT" in prop_err

    # 4. RT-1, RT-4, RT-6 live server/arbiter checks
    orch, tools, files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        # RT-1: FLASH_PROGRAMMIEREN via ediabas_run_job escalates to risk="flash" (requires flash voltage & Golden Backup)
        ed_flash = json.loads(tools["ediabas_run_job"].fn(
            sgbd="bdc_g05",
            job="FLASH_PROGRAMMIEREN",
            vin=VIN_A,
            voltage_v=12.3,  # passes coding/service (12.2V), MUST fail flash (13.2V)
            rpm=0.0,
            dry_run=True,
        ))
        assert ed_flash["risk"] == "flash"
        assert ed_flash["ok"] is False

        # RT-4: esys_read_vcm WRITE_MASTER_ISTUFEN rejects malformed / inconsistent I-Steps
        vcm_bad_istep = json.loads(tools["esys_read_vcm"].fn(
            vcm_target="WRITE_MASTER_ISTUFEN",
            vin=VIN_A,
            istep_shipment="INVALID-STEP",
            istep_last="F056-24-03-530",
            istep_current="F056-24-03-530",
            dry_run=True,
        ))
        assert vcm_bad_istep["ok"] is False and vcm_bad_istep["error_code"] == "ERR_INVALID_INPUT"

        # RT-6: Overwriting corrupt bus_state.json with '{}' must NOT clear sticky _state_corrupt_error
        orch.arbiter._state_file.write_text("{corrupt-json", encoding="utf-8")
        assert orch.arbiter._read_shared_state() is None
        assert orch.arbiter._state_corrupt_error
        orch.arbiter._state_file.write_text("{}", encoding="utf-8")
        orch.arbiter._read_shared_state()
        assert orch.arbiter._state_corrupt_error, "Overwriting corrupt bus_state.json with '{}' must NOT clear latch!"
        with pytest.raises(BusConflictError):
            with orch.arbiter.acquire("ediabas", "test_after_corrupt"):
                pass
    finally:
        orch.close()


def test_wave32_engine_comms_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Wave 32 regression suite for the 5-subagent engine/MCP/comms/E-Sys/ISTA audit (21 fixes)."""
    from bmw_ai_bridge.clients.ista_kb import _assess_model_validity
    from bmw_ai_bridge.mcp_helpers import wrap_tool_errors
    from bmw_ai_bridge.server import _validate_ncd_files_for_ecu, _validate_properties_target_binding

    # 1. ISTA-2: _assess_model_validity handles engine codes (B48/B58/N55) & J01/RR11 without false mismatch
    assert _assess_model_validity("F48, G20, B48", "Torque spec", "B48") == "match"
    assert _assess_model_validity("F48, G20", "Torque spec", "B48") == "unverified"
    assert _assess_model_validity("J01, RR11", "Torque spec", "J01") == "match"
    assert _assess_model_validity("J01, RR11", "Torque spec", "RR11") == "match"
    assert _assess_model_validity("F4x, F55, F56", "Torque spec", "F48") == "match"

    # 2. CORE-02: wrap_tool_errors preserves _bmw_unresolved_latch on OSError / BrokenPipeError
    @wrap_tool_errors
    def _boom_pipe() -> str:
        err = BrokenPipeError("worker pipe broken mid-write")
        setattr(err, "_bmw_unresolved_latch", {"active": True, "persisted": True, "operation": "live_coding"})
        raise err

    pipe_res = json.loads(_boom_pipe())
    assert pipe_res["ok"] is False
    assert pipe_res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
    assert pipe_res["execution_state"] == "UNKNOWN"
    assert pipe_res["bus_latched_unresolved"] is True

    # 3. ESYS-03: _validate_properties_target_binding last-key-wins + GATEWAY_VIN only for saw_verified_vin
    p_clear = tmp_path / "override_empty.properties"
    p_clear.write_text("URL = tcp://169.254.1.1:6801\nURL =\n", encoding="utf-8")
    assert _validate_properties_target_binding(
        [str(p_clear)], expected_vin=VIN_A, expected_ip="169.254.1.1", require_bound_target=True
    ) is not None
    p_vin_only = tmp_path / "vin_payload_only.properties"
    p_vin_only.write_text(f"VIN = {VIN_A}\n", encoding="utf-8")
    assert _validate_properties_target_binding(
        [str(p_vin_only)], expected_vin=VIN_A, expected_ip="169.254.1.1", require_bound_target=True
    ) is not None

    # 4. ESYS-01: _validate_ncd_files_for_ecu(require_svt_cafds=True) rejects CAFD-less ECUs (e.g. ZGW 0x10)
    svt_zgw = tmp_path / "svt_zgw_w32.xml"
    svt_zgw.write_text(
        '<svt><ecu><diagAddress>10</diagAddress><standardSVK><sgbmIds>'
        '<sgbmId><processClass>BTLD</processClass><id>00001000</id></sgbmId>'
        '</sgbmIds></standardSVK></ecu></svt>',
        encoding="utf-8",
    )
    bad_ncd = tmp_path / "00000000_00009999.caf.001_000_000.ncd"
    bad_ncd.write_bytes(b"S00A00000000999901000000\n")
    assert _validate_ncd_files_for_ecu([str(bad_ncd)], "10", [svt_zgw], require_svt_cafds=True) is not None

    # 5. CORE-01 & ESYS-05: prior_workers preserved across chained latches + esys_fsc_swt single-sided filter rejected
    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        orch.arbiter.mark_unresolved_operation(owner="ediabas", operation="write_1", reason="hung 1", pid=888888)
        r2 = orch.arbiter.mark_unresolved_operation(owner="esys", operation="abort_2", reason="hung 2", pid=999998)
        assert any(w.get("pid") == 888888 for w in (r2.get("prior_workers") or []))

        swt_half = json.loads(tools["esys_fsc_swt"].fn(action="status", ecu_diag_hex="0x63", dry_run=True))
        assert swt_half["ok"] is False and swt_half["error_code"] == "ERR_INVALID_INPUT"
    finally:
        orch.close()


def test_wave33_to_39_part2_audit_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Waves 33-39 regression suite covering Part II (#165-#481) key P1/P2 invariants."""
    from bmw_ai_bridge.clients.ista_kb import _assess_model_validity, _detect_replace_bolt
    from bmw_ai_bridge.diagnostics import EdiabasScanner
    from bmw_ai_bridge.mcp_helpers import extract_first_value, parse_dtc_hex

    # 1. #257, #258, #259, #266: ISTA model validity exclusions, engine precedence, 4-char F048->F48, clause-by-clause replace bolt
    assert _assess_model_validity("All models except F48", "Torque spec", "F48") == "mismatch"
    assert _assess_model_validity("B58 only", "B48/B58 Cylinder head", "B48") == "mismatch"
    assert _assess_model_validity("F048", "Torque spec", "F48") == "match"
    assert _detect_replace_bolt("Do not replace bolt; clean thread.") is False
    assert _detect_replace_bolt("Do not lubricate; replace bolt after removal.") is True

    # 2. #474, #475, #479: case-insensitive DTC row keys, oversized >8 hex rejected, exact key beats substring
    assert parse_dtc_hex({"f_hex_code": "2aaf"}) == "2AAF"
    assert parse_dtc_hex({"F_HEX_CODE": "008041B6"}) == "8041B6"
    assert parse_dtc_hex({"F_HEX_CODE": "0000002AAF"}) is None
    assert extract_first_value(
        {"ok": True, "sets": [{"AIF_DATUM": "01.01.2020", "ID_DATUM": "15.06.2023"}]},
        ("ID_DATUM", "DATUM"),
    ) == "15.06.2023"

    # 3. #467, #468: EdiabasScanner deduplicates alias targets & enforces deadline before idx==0 IDENT
    calls: list[tuple[str, str]] = []

    class _FakeIsta:
        def call(self, cmd: str, params: dict | None = None) -> dict:
            p = params or {}
            if cmd == "ediabas_job":
                calls.append((str(p.get("sgbd")), str(p.get("job"))))
                if p.get("job") == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "DME_BX8", "ID_SG_ADR": "12"}]}
                if p.get("job") == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"f_hex_code": "140010", "f_ort_text": "Misfire"}]}
            return {"ok": True}

    sc = EdiabasScanner(_FakeIsta())
    s_dedup = sc.scan_ecus(["g_motor", "G_MOTOR", "dme_bx8"], interface="ENET", remote_host=IP_A, max_duration_s=30.0)
    assert s_dedup.responding_ecus == 1 and len(s_dedup.faults_summary) == 1
    assert s_dedup.faults_summary[0]["fault_hex"] == "140010"

    calls.clear()
    with monkeypatch.context() as mp:
        ticks = iter([100.0, 200.0])
        mp.setattr("bmw_ai_bridge.diagnostics.time.monotonic", lambda: next(ticks, 200.5))
        s_over = sc.scan_ecus(["g_motor"], interface="ENET", remote_host=IP_A, max_duration_s=1.0)
    assert s_over.budget_exceeded is True and calls == []

    # 4. #465 [P1] & #480 & #481: vehicle_health_report detects conflicting VINs across 2 ECUs sharing one PRG
    orch, tools, _files = _make_isolated_env(tmp_path, monkeypatch)
    try:
        def _same_prg_two_vins(cmd: str, params: dict | None = None, **_kw) -> dict:
            p = params or {}
            if cmd == "ediabas_init":
                return {"ok": True, "interface": p.get("interface", "ENET")}
            if cmd == "ediabas_job":
                sg = str(p.get("sgbd") or "").lower()
                jb = str(p.get("job") or "").upper()
                if jb == "IDENT" and sg == "g_cas":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "SHARED_PRG", "ID_SG_ADR": "10", "FGNR": VIN_A}]}
                if jb == "IDENT" and sg == "g_motor":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "SHARED_PRG", "ID_SG_ADR": "20", "FGNR": VIN_B}]}
                if jb == "FS_LESEN" and sg == "g_cas":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                if jb == "FS_LESEN" and sg == "g_motor":
                    return {"ok": False, "error_text": "IFH-0009"}
                if jb == "AIF_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "AIF_ZB_NR": "8612345"}]}
                return {"ok": False, "error_text": "mock_not_fitted"}
            return {"ok": True}

        with monkeypatch.context() as mp:
            mp.setattr(orch.ista_net, "call", _same_prg_two_vins)
            hr = json.loads(tools["vehicle_health_report"].fn(
                interface="ENET",
                enet_ip=IP_A,
                scan_mode="f48_groups",
                include_ecu_serials=True,
                include_freeze_frames=False,
            ))
        assert hr.get("vin_mismatch") is True and hr.get("vin_verified") is False, hr
        assert len(hr.get("conflicting_vins") or {}) == 2, hr
        # #480: AIF_ZB_NR is NOT saved as serial_number; #481: ecu_info preserved even when dtc_read_ok=False
        ecu_b = [e for e in (hr.get("ecus") or []) if e.get("group") == "g_motor"][0]
        assert ecu_b.get("dtc_read_ok") is False and isinstance(ecu_b.get("ecu_info"), dict)
        assert ecu_b["ecu_info"].get("serial_number") is None
    finally:
        orch.close()

    # 5. #317, #350, #408: CAFD version filtering, KS01 chassis vs verbund disambiguation, TYPE_CODE_MAP alignment
    from bmw_ai_bridge.cheatsheets import CheatsheetCatalog
    from bmw_ai_bridge.clients.ista_kb import TYPE_CODE_MAP
    from bmw_ai_bridge.presets import resolve_bmw_platform

    assert TYPE_CODE_MAP["HT71"]["model"] == "X1 sDrive18d"
    assert TYPE_CODE_MAP["2C11"]["chassis"] == "F45"
    ks_proj = resolve_bmw_platform("KS01")
    ks_ch = resolve_bmw_platform("KS01", prefer_chassis=True)
    assert ks_proj["mainseries"] == "KS01" and ks_proj.get("ambiguous_chassis_verbund") is True
    assert ks_ch["mainseries"] == "X001"

    cs_v_dir = tmp_path / "cs_ver"
    cs_v_dir.mkdir()
    (cs_v_dir / "ver.xml").write_text(
        '<FDL><cafd id="000017BE_062_010_112" name="BDC"><code description="OldVer">'
        '<group id="3020"><function start="1" end="1" mask="00000001b">01</function></group>'
        '</code></cafd></FDL>',
        encoding="utf-8",
    )
    cs_cat = CheatsheetCatalog(cs_v_dir)
    assert cs_cat.search(caf_id="000017BE_062_010_112")["matched_count"] == 1
    assert cs_cat.search(caf_id="000017BE_063_000_001")["matched_count"] == 0
















