from __future__ import annotations

from typing import Any

from .arbiter import VehicleBusArbiter
from .cheatsheets import CheatsheetCatalog
from .clients.esys_client import ESYS_BATCH_CATALOG, ESYS_EXIT_CODES
from .clients.ista_kb import IstaKnowledgeBase
from .config import BridgeConfig, effective_voltage_limits, telemetry_freshness_limits
from .doctor import merge_ista_kb_health, run_doctor
from .mcp_helpers import json_dumps
from .presets import (
    ALL_SERVICE_PROCEDURES,
    ALL_TELEMETRY_PRESETS,
    BMW_SERIES_TO_VERBUND,
    F48_CODING_PRESETS,
    F48_ECU_MAP,
    F48_SERVICE_PROCEDURES,
    F48_TELEMETRY_PRESETS,
    UNIVERSAL_ECU_ADDR_MAP,
    UNIVERSAL_SCAN_GROUPS,
)
from .safety import SafetyGate, is_valid_vin, normalize_ecu_hex


def register_resources_and_prompts(
    mcp: Any,
    *,
    cfg: BridgeConfig,
    arbiter: VehicleBusArbiter,
    safety: SafetyGate,
    ista_kb: IstaKnowledgeBase,
) -> None:
    """Registers all 10 MCP Resources (`bmw://...`) and 6 universal guided MCP Prompts."""

    # =========================================================================
    # MCP RESOURCES (10)
    # =========================================================================

    @mcp.resource(
        "bmw://status/health",
        name="bridge_health",
        description="Live environment health: E-Sys 25.10, PSdZData 4.62.12, ISTA+ 4.62.11, EDIABAS, workers, disk.",
        mime_type="application/json",
    )
    def res_health() -> str:
        report = run_doctor(cfg)
        kb_health = ista_kb.health()
        merge_ista_kb_health(report, kb_health)
        return json_dumps(report)

    @mcp.resource(
        "bmw://status/bus",
        name="vehicle_bus_status",
        description="VehicleBusArbiter lease state, active vehicle context (VIN, voltage, RPM, ages), and external BMW processes.",
        mime_type="application/json",
    )
    def res_bus() -> str:
        return json_dumps(arbiter.status(check_external=True))

    @mcp.resource(
        "bmw://config/safety",
        name="safety_policy",
        description="Active SafetyGate thresholds (coding/flash voltage, engine-off, DME 0x12/0x13 protection, Golden Backup policy).",
        mime_type="application/json",
    )
    def res_safety() -> str:
        s = cfg.safety
        dme_on = bool(getattr(s, "protect_dme", True))
        protected = (
            [f"0x{normalize_ecu_hex(a).upper()}" for a in (s.protect_dme_addresses_hex or [s.protect_dme_address_hex]) if normalize_ecu_hex(a)]
            if dme_on
            else []
        )
        limits = telemetry_freshness_limits(s)
        v_limits = effective_voltage_limits(s)
        return json_dumps({
            "min_voltage_coding_v": v_limits["coding_min_v"],
            "min_voltage_flash_v": v_limits["flash_min_v"],
            "min_voltage_clear_faults_v": v_limits["clear_faults_min_v"],
            "max_safe_voltage_v": v_limits["max_safe_v"],
            "require_engine_off": s.require_engine_off,
            "protect_dme": dme_on,
            "protect_dme_address_hex": (f"0x{normalize_ecu_hex(s.protect_dme_address_hex).upper()}" if (dme_on and normalize_ecu_hex(s.protect_dme_address_hex)) else ""),
            "protect_dme_addresses_hex": protected,
            "require_golden_backup": s.require_golden_backup,
            "backup_max_age_hours": s.backup_max_age_hours,
            "default_dry_run": s.default_dry_run,
            "default_dry_run_enforced_for_vehicle_writes": True,
            "require_measured_telemetry_for_live_writes": s.require_measured_telemetry_for_live_writes,
            "telemetry_max_age_seconds": limits["configured_max_age_seconds"],
            "effective_telemetry_max_age_seconds": limits["default_max_age_seconds"],
            "effective_flash_telemetry_max_age_seconds": limits["flash_max_age_seconds"],
            "effective_security_lifecycle_telemetry_max_age_seconds": limits["security_lifecycle_max_age_seconds"],
            "vehicle_writes_require_dry_run_plan": True,
            "all_writes_require_dry_run_plan": False,
            "plan_hash_required_for_all_vehicle_writes": True,
            "plan_hash_required_for_all_writes": False,
            "plan_hash_required_for_all_writes_scope": (
                "Legacy field (false because local-only disk tools do not require dry_run/confirm_plan_hash; "
                "use vehicle_writes_require_dry_run_plan / plan_hash_required_for_all_vehicle_writes for vehicle mutations)."
            ),
            "plan_hash_required_for_flash": True,
            "local_writes_policy": "Local-only export/report/config/OpenCAFDMap tools write to local disk without dry_run or confirm_plan_hash and are annotated with readOnlyHint=false.",
        })

    @mcp.resource(
        "bmw://vehicle/platforms",
        name="bmw_platforms_registry",
        description="Universal BMW Group platform registry: ALL E/F/G/U/I/NA/MINI/RR/Motorrad series -> Baureihenverbund, universal ECU map (incl. 0x12/0x13 DME, EV SME/EME), and installed PSdZData mainseries.",
        mime_type="application/json",
    )
    def res_platforms() -> str:
        ms_dir = cfg.paths.psdzdata_dir / "mainseries"
        installed_ms = sorted(d.name for d in ms_dir.iterdir() if d.is_dir()) if ms_dir.is_dir() else []
        return json_dumps({
            "installed_psdzdata_mainseries": installed_ms,
            "series_to_verbund_count": len(BMW_SERIES_TO_VERBUND),
            "series_to_verbund": BMW_SERIES_TO_VERBUND,
            "universal_ecu_map": UNIVERSAL_ECU_ADDR_MAP,
            "universal_scan_groups": UNIVERSAL_SCAN_GROUPS,
        })

    @mcp.resource(
        "bmw://vehicle/presets",
        name="bmw_presets_catalog",
        description="Complete universal + F48/UKL2 BMW service procedures, multi-ECU telemetry presets (petrol/diesel/V8/EV/E-series), FDL coding presets, and loaded E-Sys XML cheatsheets.",
        mime_type="application/json",
    )
    def res_all_presets() -> str:
        from .opencafdmap import OpenCafdMapStore

        cs_info = CheatsheetCatalog(cfg.paths.cheatsheets_dir).search(limit=20)
        return json_dumps({
            "service_procedures_count": len(ALL_SERVICE_PROCEDURES),
            "service_procedures": ALL_SERVICE_PROCEDURES,
            "telemetry_presets_count": len(ALL_TELEMETRY_PRESETS),
            "telemetry_presets": ALL_TELEMETRY_PRESETS,
            "coding_presets": F48_CODING_PRESETS,
            "cheatsheets": {
                "cheatsheets_dir": cs_info["cheatsheets_dir"],
                "files": cs_info["files"],
                "total_entries": cs_info["total_entries"],
                "warnings": cs_info["warnings"],
            },
            "opencafdmap": OpenCafdMapStore(cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir).summary(),
        })

    @mcp.resource(
        "bmw://vehicle/f48/ecus",
        name="f48_ecu_map",
        description="Verified BMW X1 F48 / UKL2 (F056) ECU address, ODX BaseVariant, EDIABAS .grp/.prg, CAFD IDs, and DME 0x12 lock map.",
        mime_type="application/json",
    )
    def res_f48_ecus() -> str:
        return json_dumps({"series": "F48", "mainseries": "F056", "ecus": F48_ECU_MAP})

    @mcp.resource(
        "bmw://vehicle/f48/presets",
        name="f48_presets_catalog",
        description="All verified F48/UKL2 EDIABAS service procedures, multi-ECU telemetry presets, and CAFD-verified FDL coding presets.",
        mime_type="application/json",
    )
    def res_f48_presets() -> str:
        return json_dumps({
            "service_procedures_count": len(F48_SERVICE_PROCEDURES),
            "service_procedures": F48_SERVICE_PROCEDURES,
            "telemetry_presets": F48_TELEMETRY_PRESETS,
            "coding_presets": F48_CODING_PRESETS,
        })

    @mcp.resource(
        "bmw://backups/{vin}",
        name="vin_golden_backups",
        description="Verified Golden Backups (FA.xml, SVT_ist.xml, NCDs, SHA-256 status, age) for a 17-character BMW VIN.",
        mime_type="application/json",
    )
    def res_vin_backups(vin: str) -> str:
        vin_clean = (vin or "").strip().upper()
        if not is_valid_vin(vin_clean):
            return json_dumps({"ok": False, "status": "invalid_vin", "error_code": "ERR_INVALID_INPUT", "error": f"Invalid VIN '{vin}' (expected 17 alphanumeric characters)"})
        return json_dumps(safety.list_backups_with_status(vin_clean))

    @mcp.resource(
        "bmw://esys/batch-catalog",
        name="esys_batch_catalog",
        description="Complete E-Sys 25.10 Batch CLI command catalog and official exit code definitions.",
        mime_type="application/json",
    )
    def res_esys_catalog() -> str:
        return json_dumps({"catalog": ESYS_BATCH_CATALOG, "exit_codes": ESYS_EXIT_CODES})

    @mcp.resource(
        "bmw://audit/recent",
        name="recent_audit_log",
        description="Latest up to 40 entries from append-only JSONL vehicle operation audit logs across recent UTC day files, including UTC date coverage and skipped/corrupt source counts.",
        mime_type="application/json",
    )
    def res_recent_audit() -> str:
        return json_dumps(safety.read_recent_audit_with_metadata(limit=40))

    # =========================================================================
    # MCP PROMPTS (6 Guided Engineering Workflows)
    # =========================================================================

    @mcp.prompt(
        name="f48_full_diagnostics",
        description="Guided end-to-end BMW Group vehicle diagnostic workflow (any E/F/G/U/I/MINI/RR/Motorrad): discover -> connect -> full DTC/health report -> ISTA test plan & wiring.",
    )
    def prompt_f48_diagnostics(vin: str = "", enet_ip: str = "", series: str = "") -> str:
        return (
            f"Run a complete BMW diagnostic session (VIN={vin or 'auto-detect'}, series={series or 'auto-detect'}, ENET/ICOM IP={enet_ip or 'auto-discover'}):\n"
            "1. Call `bridge_doctor(compact=True)` to verify E-Sys, ISTA+, EDIABAS, OpenCAFDMap health, and `bus_available` / `bus_unavailable_reasons`.\n"
            "2. If `enet_ip` is unknown, call `vehicle_discover_enet` to locate the gateway IP via UDP HSFZ/DoIP v2/v3.\n"
            "3. Call `vehicle_connect` to auto-detect vehicle architecture (BN2020/E-series/Motorrad), real VIN, KL30 voltage, and engine/BEV RPM.\n"
            "4. Call `vehicle_health_report` (or `ista_vehicle_test` with `scan_mode='auto', decode_faults=True, include_freeze_frames=True`) to scan all responding ECUs, battery/IBS, CBS intervals, and powertrain health.\n"
            "5. For every present DTC, call `ista_calculate_test_plan`, `ista_component_lookup`, and `ista_wiring_diagram` to produce a prioritized root-cause action plan."
        )

    @mcp.prompt(
        name="safe_fdl_coding",
        description="Zero-risk universal BMW FDL coding workflow: Golden Backup (+ live NCDs) -> Cheat Sheets / OpenCAFDMap untrimmed search -> preview_only -> diff_ncd -> dry-run -> confirm_plan_hash -> code.",
    )
    def prompt_safe_fdl_coding(vin: str, ecu_diag_hex: str, goal: str) -> str:
        limits = telemetry_freshness_limits(cfg.safety)
        v_limits = effective_voltage_limits(cfg.safety)
        coding_ttl = limits["default_max_age_seconds"]
        coding_min_v = v_limits["coding_min_v"]
        return (
            f"Safely FDL-code ECU {ecu_diag_hex} on VIN {vin} for goal: {goal}\n"
            "1. Verify `0x12` (DME/DDE) and `0x13` (V8/V12 DME2) are NOT targeted unless the user explicitly requested DME override.\n"
            f"2. Call `vehicle_connect` to capture fresh KL30 voltage (>= {coding_min_v:.1f} V) and verify RPM == 0 (or BEV standstill).\n"
            "3. Call `vehicle_snapshot_backup(vin=..., include_ncds=True)` so FA, SVT, AND original `.ncd` files are archived with SHA-256 checksums.\n"
            "4. Search ready community XML cheat sheets via `esys_fdl_patch_ncd(search_cheatsheets=..., caf_id=...)` OR inspect the ECU's CAFD via `esys_cafd_inspect_search(caf_id=..., query=...)` (OpenCAFDMap automatically untrims PSdZData 4.62.12 CAFDs & resolves symbolic `function_name`/`option_name`; warn the user if any matched name has `name_verified=False`).\n"
            "5. Preview exact BEFORE->AFTER changes with `esys_fdl_patch_ncd(..., preview_only=True)`, then write the patched `.ncd` (`preview_only=False`) and verify with `esys_diff_compare(mode='ncd_vs_ncd')`.\n"
            "6. Run `esys_coding_execute(coding_type='ncd', dry_run=True, confirm_vehicle_stationary_pn_brake=True)` (after confirming vehicle is stationary in P/N with parking brake engaged) to inspect the `cdDeploy`-only `TAL_FILTER`, verify E-Sys NCD filename compliance, and capture `plan_hash`.\n"
            f"7. Present the exact before/after FDL diff and ask for user confirmation. Refresh `vehicle_connect` right before live execution (effective live telemetry TTL is {coding_ttl:g}s), then call `esys_coding_execute(..., dry_run=False, confirm_plan_hash=..., confirm_vehicle_stationary_pn_brake=True)`.\n"
            "8. After coding, scan/clear transient coding faults with `ediabas_clear_faults` (dry_run=True -> confirm_plan_hash -> dry_run=False)."
        )

    @mcp.prompt(
        name="retrofit_vo_coding",
        description="Safe universal BMW VO/FA retrofit workflow (e.g. US->EU conversion or SA code addition) protecting DME 0x12 & 0x13.",
    )
    def prompt_retrofit_vo_coding(vin: str, add_salapa: str, target_ecus: str) -> str:
        limits = telemetry_freshness_limits(cfg.safety)
        v_limits = effective_voltage_limits(cfg.safety)
        sec_ttl = limits["security_lifecycle_max_age_seconds"]
        sec_min_v = v_limits["security_lifecycle_min_v"]
        return (
            f"Perform safe VO/FA retrofit on VIN {vin}: add SALAPA [{add_salapa}], target ECUs [{target_ecus}].\n"
            "1. Create verified Golden Backup with `vehicle_snapshot_backup(vin=..., include_ncds=True)`.\n"
            "2. Edit FA offline with `esys_fa_edit` (PSdZ validates FA + decodes English/German SALAPA changes).\n"
            "3. Preview EVERY resulting FDL change on each target ECU with `esys_coding_plan_diff` BEFORE touching the car!\n"
            f"4. Write FA to VCM Master + Backup via `esys_fa_edit(write_to_vcm=True, write_backup_too=True, confirm_vehicle_stationary_pn_brake=True)` (security_lifecycle risk: requires stabilized PSU >= {sec_min_v:.1f} V and fresh `vehicle_connect` <= {sec_ttl:g} s; dry-run -> confirm_plan_hash -> execute).\n"
            "5. VO-code each target ECU individually via `esys_coding_execute(coding_type='fa', confirm_vehicle_stationary_pn_brake=True)` (dry-run -> confirm_plan_hash -> live) — NEVER code `0x12`/`0x13` DME unless explicitly authorized.\n"
            "6. Clear transient faults and re-scan with `ista_vehicle_test`."
        )

    @mcp.prompt(
        name="battery_replacement_f48",
        description="Universal BMW 12V battery replacement, optional capacity/AGM VO update, IBS registration, and verification.",
    )
    def prompt_battery_replacement(vin: str, changed_spec: str = "no") -> str:
        v_limits = effective_voltage_limits(cfg.safety)
        svc_min_v = v_limits["service_actuation_min_v"]
        return (
            f"Guide 12V battery replacement on BMW (VIN={vin}, changed_spec={changed_spec}):\n"
            "1. Connect via `vehicle_connect` and read ACTUAL live IBS measurements via `ista_abl_session(action='run_service_procedure', procedure_name='universal_battery_ibs_status', dry_run=False)` (note: `dry_run=True` only returns the procedure description without executing on the vehicle — verify real IBS voltage/current/SoC/SoH results were returned).\n"
            "2. If battery capacity or type (AGM vs EFB) changed, update E-word in FA via `esys_fa_edit` and VO-code the body controller (FEM/BDC/BCP/CAS, 0x40) — keep DME 0x12/0x13 protected.\n"
            f"3. With ignition ON, engine OFF (RPM == 0), and voltage >= {svc_min_v:.1f} V, preview the mutating registration with `ista_abl_session(action='run_service_procedure', procedure_name='universal_battery_register', dry_run=True)` then execute with `dry_run=False, confirm_plan_hash=...`.\n"
            "4. Re-read ACTUAL live IBS status via `ista_abl_session(action='run_service_procedure', procedure_name='universal_battery_ibs_status', dry_run=False)` to confirm updated IBS data, then clear low-voltage faults via `ediabas_clear_faults` (dry_run=True -> confirm_plan_hash -> dry_run=False)."
        )

    @mcp.prompt(
        name="aisin_atf_and_haldex_service_f48",
        description="BMW transmission & xDrive AWD fluid service (ZF 8HP / Aisin / Haldex / VTG) with live ATF temp, repair docs, torques & calibration.",
    )
    def prompt_drivetrain_service(vin: str, model: str = "") -> str:
        v_limits = effective_voltage_limits(cfg.safety)
        svc_min_v = v_limits["service_actuation_min_v"]
        return (
            f"Guide BMW transmission & AWD fluid service for VIN {vin} (chassis={model or 'auto-detect'}):\n"
            "1. Fetch official BMW repair instructions, torques, and fluid specs via `ista_search_documents`, `ista_torques_and_specs(query='transmission')` / `'transfer box'` / `'drain plug'`, and `ista_torques_and_specs(mode='fluids', query='transmission fluid')`.\n"
            "2. Monitor live ATF temperature via `ediabas_live_telemetry` (e.g. `aisin_trans` for UKL/F48 or `g_egs` `STATUS_LESEN` for ZF 8HP) until inside the official BMW level-check temperature window.\n"
            f"3. With engine OFF (RPM == 0, KL15 ON, voltage >= {svc_min_v:.1f} V), run the appropriate adaptation/calibration procedure via `ista_abl_session(action='run_service_procedure')` (dry_run=True -> confirm_plan_hash -> dry_run=False).\n"
            "4. Verify zero faults on `g_egs` and `g_lmv`."
        )

    @mcp.prompt(
        name="fault_root_cause_analysis",
        description="Deep universal BMW DTC root-cause investigation combining .prg fault tables, ISTA+ KB, pinouts, highlighted SVG wiring, and torques.",
    )
    def prompt_fault_rca(fault_codes: str, model: str = "") -> str:
        return (
            f"Perform deep root-cause analysis for BMW DTC(s) [{fault_codes}] on chassis {model or 'auto-detect'}:\n"
            "1. Call `ista_calculate_test_plan(fault_codes_hex=..., model_filter=...)` to map each DTC to `.prg` factory text, ISTA KB `<FKB>` descriptions, and matching ABL testmodules.\n"
            "2. Fetch full text of the top ISTA fault/repair documents via `ista_get_document`.\n"
            "3. Identify involved control units, sensors, fuses, and connectors (`A*`, `B*`, `X*`, `F*`) and call `ista_component_lookup` for pinouts, installation locations (`EBO`), and wiring diagrams (`SSP`).\n"
            "4. Call `ista_component_lookup(mode='inspect_svg', doc_id=..., highlight_ids=[...])` to export a component-highlighted SVG wiring diagram.\n"
            "5. Pull relevant tightening torques via `ista_torques_and_specs` and summarize step-by-step diagnostic tests."
        )
