"""Automated 40-Tool Security & Safety Invariant Matrix Suite — Core Contracts (01-11).

Systematically enforces universal fail-closed invariants across EVERY registered
MCP tool (all 40 tools) and static source invariants across Python & Java so entire
classes of regressions are caught automatically rather than one bug at a time.
"""

from __future__ import annotations

import ast
import inspect
import json
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from tests._matrix_fixtures import (
    IP_A,
    IP_B,
    LIVE_READ_ONLY_TOOLS,
    LOCAL_WRITE_TOOLS,
    MUTATING_VEHICLE_TOOLS,
    OFFLINE_READ_ONLY_TOOLS,
    VIN_A,
    VIN_B,
    _build_mutating_entrypoints,
    _make_isolated_env,
)

from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import sha256_file
from bmw_ai_bridge.server import create_server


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
            start_l = max(0, line - 160)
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

    # 8c. All compiled Java worker .class files MUST target Java <= 11 (classfile major version <= 55) for E-Sys 25.10 Zulu11 JRE!
    java_build_dir = repo_root / "workers" / "esys-java" / "build"
    if java_build_dir.is_dir():
        class_files = sorted(java_build_dir.glob("*.class"))
        assert class_files, f"No compiled .class files found in {java_build_dir}"
        for cls_path in class_files:
            hdr = cls_path.read_bytes()[:8]
            magic, _minor, major = struct.unpack(">IHH", hdr)
            assert magic == 0xCAFEBABE, f"Invalid Java classfile magic in {cls_path}"
            assert major <= 55, (
                f"{cls_path.name} compiled with major version {major} (> Java 11 / 55)! "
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
            lines = "".join(f'<talLine diagAddress="{addr}"><idRestore/></talLine>' for addr in p["include_ecus_hex"])
            Path(p["out_tal_file"]).write_text(f"<tal>{lines}</tal>", encoding="utf-8")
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
        assert idr_live["generated_only"] is True and idr_live["restore_executed"] is False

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
        # Per #13, pre-change backup CAFD requirements are derived strictly from SVT_ist (not target NCD filenames).
        svt_with_17bf = tmp_path / "SVT_ist_17bf.xml"
        svt_with_17bf.write_text(
            (
                f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="12"/>'
                '<ecu diagAddress="40"><standardSVK>'
                '<partIdentification><processClass>CAFD</processClass><id>000017be</id>'
                '<mainVersion>0</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion></partIdentification>'
                '<partIdentification><processClass>CAFD</processClass><id>000017bf</id>'
                '<mainVersion>0</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion></partIdentification>'
                '</standardSVK></ecu></svt>'
            ),
            encoding="utf-8",
        )
        other_cafd_ncd = tmp_path / "CAFD_000017BF_000_000_001.ncd"
        other_cafd_ncd.write_bytes(b"\xaa\xbb\xcc\xdd")
        r70 = json.loads(tools["esys_coding_execute"].fn(
            ecu_diag_hex="0x40",
            fa_xml_path=str(files["fa"]),
            svt_xml_path=str(svt_with_17bf),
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
