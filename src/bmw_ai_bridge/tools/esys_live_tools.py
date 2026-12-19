"""E-Sys live VCM read, SVT/TAL calculation, coding/TAL execution, FSC/SWT, ECU advanced, and secure diagnostics tools."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..bmw_dictionaries import (
    FSC_DESCRIPTIONS,
    SFA_TOKEN_DESCRIPTIONS,
    describe_svt_xml,
    edit_svt_xml,
    enrich_fsc_output,
    enrich_sfa_output,
    lookup_fsc_description,
    lookup_sfa_description,
)
from ..clients.esys_client import (
    ALLOWED_BATCH_COMMANDS,
    FLASH_BATCH_COMMANDS,
    NO_CONNECTION_FLAG_COMMANDS,
    READ_ONLY_BATCH_COMMANDS,
    SAFE_AUX_PARAM_FLAGS,
    SECURITY_LIFECYCLE_BATCH_COMMANDS,
    SERVER_BATCH_COMMANDS,
    normalize_gateway_url,
)
from ..mcp_helpers import (
    FLASH_VEHICLE_ANN,
    MUTATING_VEHICLE_ANN,
    err_response,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
)
from ..safety import (
    OperationRisk,
    extract_cafd_id_and_version,
    extract_fa_xml_vin,
    extract_svt_xml_vins,
    is_valid_vin,
    normalize_ecu_hex,
    svt_vins_match_target,
    validate_fa_svt_vin_binding,
)
from ..server_helpers import (
    _build_psdz_live_params,
    _collect_existing_artifact_paths,
    _decode_ncd_header_text,
    _default_psdz_port,
    _extract_ecus_from_svt,
    _extract_ecus_from_tal,
    _extract_ncd_cafd_sgbmid_from_bytes,
    _extract_svt_cafds_for_ecu,
    _extract_svt_ecu_cafd_sgbmids,
    _protected_dme_addrs,
    _read_ncd_bytes_for_id,
    _resolve_esys_target,
    _resolve_live_ctx,
    _resolve_safe_export_path,
    _stage_ncd_files_for_esys,
    _stage_nhtsa_safe_fa_for_vcm_write,
    _validate_batch_output_args,
    _validate_idr_backup_vin_shared,
    _validate_ncd_files_for_ecu,
    _validate_properties_target_binding,
)
from .context import ServerContext


def register_esys_live_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_net = ctx.ista_net
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _latch_if_unresolved = ctx._latch_if_unresolved
    _build_guarded_esys_batch_callbacks = ctx._build_guarded_esys_batch_callbacks

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_read_vcm(
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        mode: str = "java_psdz",
        vcm_target: str = "FA",
        write_file_path: str = "",
        istep_shipment: str = "",
        istep_last: str = "",
        istep_current: str = "",
        read_ecu_svt: bool = True,
        include_swt: bool = False,
        include_xml: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Full VCM Master & Backup manager (universal across all BMW series): read FA/SVT/SVT_REF/SVT_SMAC/FP/ISTUFEN/SVTSOLL/VIN/STATUS/VERSIONS/VCP/BACKUP_* or write FA/ISTUFEN/SVTSOLL (write requires mode='batch' + SafetyGate preflight)."""
        vt = vcm_target.upper().strip()
        m_mode = mode.strip().lower()
        if m_mode not in ("java_psdz", "psdz_live", "batch"):
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: 'java_psdz', 'psdz_live', 'batch'.")
        is_write = vt.startswith("WRITE_")
        if is_write and m_mode != "batch":
            return err_response("ERR_INVALID_INPUT", f"vcm_target='{vt}' is a write operation and requires mode='batch'.")
        if is_write and write_file_path and not Path(write_file_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"write_file_path not found: {write_file_path}")

        if is_write:
            if vt in ("WRITE_MASTER_FA", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA") and not write_file_path:
                return err_response("ERR_INVALID_INPUT", f"write_file_path required for {vt}")
            if vt in ("WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN") and not write_file_path and not (istep_shipment and istep_last and istep_current):
                return err_response("ERR_INVALID_INPUT", "Provide write_file_path or istep_shipment + istep_last + istep_current")
            if vt not in ("WRITE_MASTER_FA", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA", "WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN"):
                return err_response("ERR_INVALID_INPUT", f"Unknown write vcm_target '{vcm_target}'.")

            def _validate_svtsoll_for_vin(svt_path: Path, target_vin: str) -> dict[str, Any] | None:
                try:
                    svt_root = ET.parse(svt_path).getroot()
                except (ET.ParseError, OSError, UnicodeError) as exc:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' is not valid XML: {exc}",
                    }
                svt_local = svt_root.tag.split("}")[-1].lower()
                if svt_local not in ("svt", "standardsvt"):
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' has unexpected root tag '{svt_local}' (expected <svt>/<standardSVT>).",
                    }
                svt_ecus = _extract_ecus_from_svt(svt_path)
                if not svt_ecus:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"SVT_soll XML '{svt_path}' contains no recognizable ECU diagnostic addresses; refusing VCM write.",
                    }
                svt_vins = extract_svt_xml_vins(svt_root)
                if target_vin and is_valid_vin(target_vin):
                    if svt_vins:
                        svt_err = svt_vins_match_target(svt_vins, target_vin)
                        if svt_err:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_VIN_MISMATCH",
                                "error": f"{svt_err}; refusing to write foreign SVT_soll to VCM.",
                                "svt_vins": svt_vins,
                                "target_vin": target_vin.strip().upper(),
                            }
                    else:
                        # No VIN embedded in SVT_soll -> strictly cross-check ECU topology against verified Golden Backup SVT_ist!
                        vin_clean = target_vin.strip().upper()
                        bkp_dir = safety.find_latest_backup(vin_clean)
                        bkp_info = safety.verify_backup_dir(bkp_dir, expected_vin=vin_clean) if bkp_dir is not None else None
                        bkp_svt_path_str = (
                            (bkp_info.get("verified_file_paths") or {}).get("svt_ist_xml")
                            or (bkp_info.get("verified_file_paths") or {}).get("svt_vcm_xml")
                            if (bkp_info and bkp_info.get("ok"))
                            else ""
                        )
                        if not bkp_svt_path_str:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_UNVERIFIED",
                                "error": (
                                    f"SVT_soll '{svt_path.name}' contains no embedded VIN and no verified Golden Backup SVT_ist "
                                    f"exists for VIN '{vin_clean}' to confirm ECU topology; refusing VCM write."
                                ),
                            }
                        bkp_svt_ecus = set(_extract_ecus_from_svt(Path(bkp_svt_path_str)))
                        svt_ecu_set = set(svt_ecus)
                        if not bkp_svt_ecus:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_UNVERIFIED",
                                "error": f"Golden Backup SVT_ist for VIN '{vin_clean}' contains no ECU addresses; cannot verify VIN-less SVT_soll.",
                            }
                        common_ecus = bkp_svt_ecus & svt_ecu_set
                        bkp_cov = len(common_ecus) / len(bkp_svt_ecus)
                        svt_cov = len(common_ecus) / len(svt_ecu_set)
                        if bkp_cov < 0.75 or svt_cov < 0.75:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_SVT_MISMATCH",
                                "error": (
                                    f"VIN-less SVT_soll '{svt_path.name}' ECU topology does NOT match verified Golden Backup SVT_ist "
                                    f"for VIN '{vin_clean}' (common={sorted(common_ecus)[:8]}, foreign_in_svt={sorted(svt_ecu_set - bkp_svt_ecus)[:8]}, "
                                    f"missing_from_svt={sorted(bkp_svt_ecus - svt_ecu_set)[:8]}; overlap {bkp_cov:.0%}/{svt_cov:.0%} < 75%); refusing VCM write."
                                ),
                            }
                return None

            fa_file_vin = ""
            if vt in ("WRITE_MASTER_FA", "WRITE_BACKUP_FA"):
                fa_file_vin = extract_fa_xml_vin(Path(write_file_path))
                if not is_valid_vin(fa_file_vin):
                    return err_response(
                        "ERR_INVALID_XML",
                        f"FA XML '{write_file_path}' is missing a valid 17-character header vinLong (got {fa_file_vin!r}); refusing to write unverified FA to VCM.",
                        extra={"blocked_by_safety": True},
                    )
                if vin and is_valid_vin(vin) and fa_file_vin != vin.strip().upper():
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"FA XML vinLong '{fa_file_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'; refusing to write foreign FA to VCM.",
                        extra={"blocked_by_safety": True, "fa_xml_vin": fa_file_vin, "target_vin": vin.strip().upper()},
                    )
            elif vt == "WRITE_MASTER_SVTSOLL":
                svt_early_err = _validate_svtsoll_for_vin(Path(write_file_path), vin)
                if svt_early_err is not None:
                    return _json(svt_early_err)

            def _check_vcm_fa_vin(ctx: ResolvedExecutionContext, *, file_override: str | None = None) -> dict[str, Any] | None:
                eff_p = Path(file_override or write_file_path)
                if vt in ("WRITE_MASTER_FA", "WRITE_BACKUP_FA"):
                    cur_fa_vin = extract_fa_xml_vin(eff_p)
                    if not is_valid_vin(cur_fa_vin):
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_XML",
                            "error": f"FA XML '{eff_p}' lacks a valid 17-character vinLong.",
                        }
                    if ctx.vin and cur_fa_vin != ctx.vin.strip().upper():
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_MISMATCH",
                            "error": f"FA XML vinLong '{cur_fa_vin}' does NOT match verified target vehicle VIN '{ctx.vin}'; refusing VCM write.",
                        }
                    # Validate FA via PSdZ decode_fa_fp before VCM write (RT-4)
                    try:
                        v_fa = esys_java.call("decode_fa_fp", {"fa_file": str(eff_p)}, timeout_s=60.0)
                    except Exception as fa_exc:
                        v_fa = {"ok": False, "error": f"PSdZ FA validation failed: {fa_exc}"}
                    if isinstance(v_fa, dict):
                        v_ok = bool(v_fa.get("ok"))
                        v_valid = v_fa.get("valid")
                        v_fp_err = v_fa.get("fp_error")
                        if (not v_ok) or (v_valid is False) or bool(v_fp_err):
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_FA",
                                "error": (
                                    f"PSdZ FA validation failed for '{eff_p.name}' "
                                    f"({v_fp_err or v_fa.get('error') or 'invalid FA'}); refusing VCM write."
                                ),
                                "psdz_validation": v_fa,
                            }
                elif vt in ("WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN"):
                    # Validate strict BMW I-Step format & consistent mainseries prefix (RT-4)
                    istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$")
                    if file_override or write_file_path:
                        try:
                            raw_lines = [ln.strip().upper() for ln in eff_p.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                        except OSError as exc:
                            return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_FILE_NOT_FOUND", "error": f"Unreadable I-Step file '{eff_p}': {exc}"}
                        if len(raw_lines) != 3:
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_INPUT",
                                "error": f"I-Step file '{eff_p.name}' must contain exactly 3 non-empty BMW I-Step lines (shipment, last, current); found {len(raw_lines)}.",
                            }
                        istep_vals = raw_lines
                    else:
                        istep_vals = [s.strip().upper() for s in (istep_shipment, istep_last, istep_current)]
                    bad_isteps = [s for s in istep_vals if not istep_re.fullmatch(s)]
                    if bad_isteps:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_INPUT",
                            "error": f"Invalid BMW I-Step format {bad_isteps}; expected 'XXXX-YY-MM-NNN' (e.g. 'F056-24-03-530').",
                        }
                    prefixes = {s.split("-", 1)[0] for s in istep_vals}
                    if len(prefixes) > 1:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_INVALID_INPUT",
                            "error": f"Inconsistent I-Step mainseries prefixes {sorted(prefixes)} across shipment/last/current; refusing VCM write.",
                        }
                elif vt == "WRITE_MASTER_SVTSOLL":
                    return _validate_svtsoll_for_vin(eff_p, ctx.vin)
                return None

            def _build_vcm_write(
                ctx: ResolvedExecutionContext,
                *,
                explicit_target: bool = False,
                write_file_override: str | None = None,
            ) -> tuple[list[str], Path | None, Path]:
                eff_wf = write_file_override or write_file_path
                out_d = cfg.paths.exports_dir / f"vcm_{unique_tag()}"
                out_d.mkdir(parents=True, exist_ok=True)
                c_cfg: Path | None = None
                conn_args: list[str] = []
                if not use_server:
                    c_cfg = esys_cli.write_connection_config(
                        project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface,
                        enet_ip=ctx.enet_ip, vin=ctx.vin, out_path=out_d / "connection.properties",
                        require_explicit_target=explicit_target,
                    )
                    conn_args = ["-connection", str(c_cfg)]
                cmd_name = "-writeVcmBackup" if "BACKUP" in vt else "-writeVcmMaster"
                if "ISTUFEN" in vt:
                    in_file = eff_wf or str(
                        esys_cli.write_istufen_file(
                            istep_shipment=istep_shipment, istep_last=istep_last, istep_current=istep_current,
                            out_path=out_d / "istufen.txt",
                        )
                    )
                    return [cmd_name, "ISTUFEN", *conn_args, "-in", in_file], c_cfg, out_d
                obj_name = "SVTSOLL" if "SVTSOLL" in vt else "FA"
                vcm_in_file = eff_wf
                if obj_name == "FA" and eff_wf:
                    vcm_in_file, _ = _stage_nhtsa_safe_fa_for_vcm_write(eff_wf, out_d)
                return [cmd_name, obj_name, *conn_args, "-in", vcm_in_file], c_cfg, out_d

            def _vcm_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                fa_err = _check_vcm_fa_vin(ctx)
                if fa_err is not None:
                    return fa_err
                try:
                    w_args, c_cfg, out_d = _build_vcm_write(ctx, explicit_target=bool(getattr(_pf, "passed", False)))
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(w_args, use_server=use_server, dry_run=True, log_prefix="vcm")
                if c_cfg is not None:
                    r["connection_config"] = str(c_cfg)
                r["out_dir"] = str(out_d)
                return r

            def _vcm_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                snap_wf = grant.verified_snapshots.get("write_file", write_file_path)
                fa_err = _check_vcm_fa_vin(ctx, file_override=snap_wf)
                if fa_err is not None:
                    return fa_err
                try:
                    w_args, c_cfg, out_d = _build_vcm_write(ctx, explicit_target=True, write_file_override=snap_wf)
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(w_args, use_server=use_server, dry_run=False, log_prefix="vcm")
                if c_cfg is not None:
                    r["connection_config"] = str(c_cfg)
                r["out_dir"] = str(out_d)
                return r

            spec = GuardedPlanSpec(
                audit_event="esys_read_vcm",
                op=f"vcm_{vt}",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation=f"esys_vcm_{vt}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=write_file_path if "FA" in vt else "",
                use_server=use_server,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"write_file": write_file_path} if write_file_path else {},
                extra_plan_fields={"vcm_target": vt, "istep": [istep_shipment, istep_last, istep_current]},
                blocked_message=f"SafetyGate blocked VCM write '{vt}'.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_vcm_dry,
                    live_fn=_vcm_live,
                )
            )

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if m_mode == "batch":
            out_dir = cfg.paths.exports_dir / f"vcm_{unique_tag()}"
            out_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg: Path | None = None
            conn_args: list[str] = []
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    out_path=out_dir / "connection.properties",
                )
                conn_args = ["-connection", str(conn_cfg)]
            if vt == "FA":
                args = ["-readfa", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT":
                args = ["-readsvt", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT_REF":
                args = ["-readSvtReference", *conn_args, "-out", str(out_dir)]
            elif vt == "SVT_SMAC":
                args = ["-readsvtsmac", *conn_args, "-out", str(out_dir)]
            elif vt == "VCP":
                args = ["-readVcmVcp", *conn_args, "-out", str(out_dir)]
            elif vt in ("FP", "ISTUFEN", "SVTSOLL"):
                args = ["-readVcmMaster", vt, *conn_args, "-out", str(out_dir)]
            elif vt in ("BACKUP_FA", "BACKUP_ISTUFEN"):
                args = ["-readVcmBackup", vt.removeprefix("BACKUP_"), *conn_args, "-out", str(out_dir)]
            elif vt == "VIN":
                args = ["-readVinFromMaster", *conn_args]
            elif vt == "BACKUP_VIN":
                args = ["-readVinFromBackup", *conn_args]
            elif vt == "STATUS":
                args = ["-readVcmStatusMaster", *conn_args]
            elif vt == "BACKUP_STATUS":
                args = ["-readVcmStatusBackup", *conn_args]
            elif vt == "VERSIONS":
                args = ["-readVcmVersionsinfoMaster", *conn_args]
            elif vt == "BACKUP_VERSIONS":
                args = ["-readVcmVersionsinfoBackup", *conn_args]
            else:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Unknown vcm_target '{vcm_target}'. Valid: FA, SVT, SVT_REF, SVT_SMAC, VCP, FP, ISTUFEN, SVTSOLL, VIN, STATUS, VERSIONS, BACKUP_FA, BACKUP_ISTUFEN, BACKUP_VIN, BACKUP_STATUS, BACKUP_VERSIONS, WRITE_MASTER_FA, WRITE_MASTER_ISTUFEN, WRITE_MASTER_SVTSOLL, WRITE_BACKUP_FA, WRITE_BACKUP_ISTUFEN, DISCOVER.",
                )

            res = orch.execute_readonly(
                owner="esys",
                operation=f"esys_vcm_{vt}",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=use_server,
                fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="vcm"),
            )
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            res["out_dir"] = str(out_dir)
            safety.write_audit("esys_read_vcm", {"target": vt, "ok": res.get("ok"), "dry_run": False})
            return _json(res)

        if vt == "DISCOVER":
            return _json(esys_java.call("live_discover_vehicles", timeout_s=30.0))

        res = orch.execute_readonly(
            owner="esys",
            operation=f"esys_vcm_{vt}",
            interface=interface,
            target_ip=eff_ip,
            vin=eff_vin,
            use_esys_server=False,
            fn=lambda: esys_java.call(
                "live_read_vcm",
                _build_psdz_live_params(
                    interface=interface,
                    enet_ip=eff_ip,
                    project=eff_proj,
                    vehicle_info=eff_vinfo,
                    vin=eff_vin,
                    istep_hint=istep_shipment or istep_current,
                    read_ecu_svt=read_ecu_svt,
                    include_swt=include_swt,
                    include_xml=include_xml,
                ),
                timeout_s=120.0,
            ),
        )
        return _bounded(res, prefix="vcm_live")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_svt_tal_calculate(
        fa_xml_path: str = "",
        svt_ist_xml_path: str = "",
        target_selector: str = "",
        vehicle_info: str = "",
        istep_shipment: str = "",
        istep_target: str = "",
        svt_soll_xml_path: str = "",
        exclude_ecus_hex: list[str] | None = None,
        include_ecus_hex: list[str] | None = None,
        kis_exclude_ecus_hex: list[str] | None = None,
        svt_action: str = "",
        remove_ecus_hex: list[str] | None = None,
        keep_ecus_hex: list[str] | None = None,
        remove_process_classes: list[str] | None = None,
        set_vin: str = "",
        out_svt_file: str = "",
        allow_dme_flash: bool = False,
        coding_only: bool = False,
        tal_type: str = "normal",
        idr_backup_path: str = "",
        idr_mode: str = "",
        tal_xml_path: str = "",
        include_xml: bool = False,
        use_batch_talcalc: bool = False,
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool | None = None,
    ) -> str:
        """Calculate SVT_soll and TAL offline via Java PSdZ 4.62 (with real TALFilter, KIS Exclusion `kis_exclude_ecus_hex`, per-ECU TAL breakdown, DME 0x12 alert, human-readable SVT descriptions, offline SVT-Editor `svt_action='describe'|'edit'`, and native PSdZ Idr backup/restore TAL via `idr_mode='restore_offline'|'backup_live'|'restore_live'`) OR official E-Sys `-talcalculation`."""
        svt_act = (svt_action or "").strip().lower()
        if svt_act and svt_act not in ("describe", "edit"):
            return err_response("ERR_INVALID_INPUT", f"Invalid svt_action '{svt_action}'. Allowed: '', 'describe', 'edit'.")
        if svt_act in ("describe", "edit"):
            target_svt = svt_ist_xml_path or svt_soll_xml_path
            if not target_svt:
                return err_response("ERR_INVALID_INPUT", f"svt_ist_xml_path (or svt_soll_xml_path) is required for svt_action='{svt_act}'.")
            if not Path(target_svt).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"SVT XML file not found: {target_svt}")
            if svt_act == "describe":
                try:
                    return _bounded(describe_svt_xml(target_svt, include_swes=True), prefix="svt_describe")
                except Exception as exc:
                    return err_response("ERR_INVALID_XML", f"Failed to parse SVT XML '{target_svt}': {exc}")
            # svt_act == "edit" (offline SVT-Editor — always writes to exports_dir, never mutates backups in-place!)
            if out_svt_file:
                try:
                    out_svt_p = _resolve_safe_export_path(out_svt_file, cfg.paths.exports_dir, allowed_exts={".xml"})
                except ValueError as ve:
                    return err_response("ERR_INVALID_INPUT", str(ve))
            else:
                out_svt_p = cfg.paths.exports_dir / f"SVT_edited_{unique_tag()}.xml"
            try:
                ed_res = edit_svt_xml(
                    target_svt,
                    out_svt_p,
                    remove_ecus_hex=remove_ecus_hex,
                    keep_ecus_hex=keep_ecus_hex,
                    remove_process_classes=remove_process_classes,
                    set_vin=set_vin,
                )
            except (ValueError, FileNotFoundError) as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            except Exception as exc:
                return err_response("ERR_INVALID_XML", f"SVT edit failed: {exc}")
            try:
                safety.write_audit(
                    "esys_svt_edit",
                    {
                        "source_svt": target_svt,
                        "out_svt": str(out_svt_p),
                        "removed_count": len(ed_res.get("ecus_removed") or []),
                        "swes_removed": ed_res.get("swes_removed_count", 0),
                        "ok": True,
                    },
                )
            except OSError as audit_exc:
                ed_res["audit_warning"] = f"Audit log write failed (edited SVT preserved at {out_svt_p}): {audit_exc}"
            return _bounded(ed_res, prefix="svt_edit")

        if idr_mode.strip():
            im = idr_mode.strip().lower()
            if not tal_xml_path or not idr_backup_path:
                return err_response("ERR_INVALID_INPUT", "tal_xml_path and idr_backup_path are required when idr_mode is set.")
            if not Path(tal_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
            if im == "backup_live":
                idr_resolved = ""
                idr_root_err = ""
                for root_c in (cfg.paths.backups_dir, cfg.paths.exports_dir):
                    try:
                        idr_resolved = str(_resolve_safe_export_path(idr_backup_path, root_c, allow_dir=True))
                        break
                    except ValueError as ve:
                        idr_root_err = str(ve)
                if not idr_resolved:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"idr_backup_path '{idr_backup_path}' for idr_mode='backup_live' must reside under backups_dir or exports_dir: {idr_root_err}",
                        extra={"blocked_by_safety": True},
                    )
                idr_backup_path = idr_resolved
            out_idr_tal = cfg.paths.exports_dir / f"TAL_IDR_{safe_filename_slug(im)}_{unique_tag()}.xml"
            out_idr_tal.parent.mkdir(parents=True, exist_ok=True)
            eff_idr_excl: list[str] = []
            excl_norm_set: set[str] = set()
            for raw_ex in (exclude_ecus_hex or []):
                s_ex = str(raw_ex or "").strip()
                if not s_ex:
                    continue
                n_ex = normalize_ecu_hex(s_ex)
                if not n_ex:
                    return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in exclude_ecus_hex: {raw_ex!r}")
                if n_ex not in excl_norm_set:
                    excl_norm_set.add(n_ex)
                    eff_idr_excl.append(f"0x{n_ex.upper()}")
            tal_ecus = _extract_ecus_from_tal(Path(tal_xml_path))
            clean_idr_incl: list[str] = []
            if include_ecus_hex is not None:
                for raw_inc in include_ecus_hex:
                    s_inc = str(raw_inc or "").strip()
                    if not s_inc:
                        continue
                    n_inc = normalize_ecu_hex(s_inc)
                    if not n_inc:
                        return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in include_ecus_hex: {raw_inc!r}")
                    clean_idr_incl.append(n_inc)
                if not clean_idr_incl:
                    return err_response("ERR_INVALID_INPUT", "include_ecus_hex cannot be empty or whitespace-only; omit include_ecus_hex to target all non-excluded TAL ECUs.")
            if clean_idr_incl:
                idr_targets = [e for e in clean_idr_incl if e not in excl_norm_set]
                if not idr_targets:
                    return err_response("ERR_INVALID_INPUT", "All requested include_ecus_hex targets were excluded by exclude_ecus_hex.")
            else:
                if im in ("backup_live", "restore_live") and not allow_dme_flash:
                    # Auto-exclude protected DME addrs when not explicitly requested
                    for dme_a in _protected_dme_addrs(cfg):
                        if dme_a not in excl_norm_set:
                            eff_idr_excl.append(dme_a)
                            excl_norm_set.add(dme_a)
                idr_targets = [e for e in tal_ecus if normalize_ecu_hex(e) not in excl_norm_set]
                if im in ("backup_live", "restore_live") and not idr_targets:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"TAL '{Path(tal_xml_path).name}' contains 0 eligible non-excluded target ECU(s) for idr_mode='{im}' "
                        f"(extracted={tal_ecus}, excluded={eff_idr_excl}); refusing to run unguarded live IDR with empty target_ecus_hex.",
                        extra={"blocked_by_safety": True},
                    )
            idr_p: dict[str, Any] = {
                "mode": im,
                "tal_file": tal_xml_path,
                "backup_dir": idr_backup_path,
                "out_tal_file": str(out_idr_tal),
                "coding_only": coding_only,
                "include_xml": include_xml,
            }
            if eff_idr_excl:
                idr_p["exclude_ecus_hex"] = eff_idr_excl
            if clean_idr_incl:
                idr_p["include_ecus_hex"] = clean_idr_incl
            if im in ("backup_live", "restore_live"):
                # Live PSdZ IDR sessions default to dry_run=True and go through full ExecutionOrchestrator (voltage, RPM, VIN, plan_hash)!
                eff_idr_dry = True if dry_run is None else bool(dry_run)
                idr_risk: OperationRisk = "coding" if im == "restore_live" else "service_actuation"

                def _validate_idr_backup_vin(backup_dir_str: str, target_vin: str) -> dict[str, Any] | None:
                    return _validate_idr_backup_vin_shared(backup_dir_str, target_vin, op_label="idr_mode='restore_live'")

                def _idr_build(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p_live = dict(idr_p)
                    p_live["gateway_uri"] = normalize_gateway_url(ctx.enet_ip, _default_psdz_port(ctx.interface)) if ctx.enet_ip else ""
                    p_live["interface"] = ctx.interface
                    p_live["project"] = ctx.project
                    p_live["vehicle_info"] = ctx.vehicle_info
                    p_live["vin"] = ctx.vin
                    return p_live

                def _idr_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                    if im == "restore_live":
                        vin_err = _validate_idr_backup_vin(idr_backup_path, ctx.vin)
                        if vin_err is not None:
                            return vin_err
                    return {
                        "ok": True,
                        "idr_mode": im,
                        "target_ecus_hex": idr_targets,
                        "excluded_ecus_hex": eff_idr_excl,
                        "note": f"Dry-run preview for live PSdZ IDR '{im}'. Pass dry_run=False with confirm_plan_hash to execute.",
                        "params_preview": _idr_build(ctx),
                    }

                def _idr_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                    p_call = _idr_build(ctx)
                    if "tal_xml" in grant.verified_snapshots:
                        p_call["tal_file"] = grant.verified_snapshots["tal_xml"]
                    if im == "restore_live":
                        # Validate original path (for foreign-VIN path check) AND immutable snapshot directory directly — NEVER synthesize a manifest!
                        vin_err = _validate_idr_backup_vin(idr_backup_path, ctx.vin)
                        if vin_err is not None:
                            return vin_err
                        snap_idr = grant.verified_snapshots.get("idr_backup")
                        if snap_idr:
                            snap_vin_err = _validate_idr_backup_vin(snap_idr, ctx.vin)
                            if snap_vin_err is not None:
                                return snap_vin_err
                            p_call["backup_dir"] = snap_idr
                    r_idr = esys_java.call("idr_tal", p_call, timeout_s=120.0, mutating=(im == "restore_live"))
                    if im == "backup_live" and isinstance(r_idr, dict) and r_idr.get("ok") and is_valid_vin(ctx.vin):
                        try:
                            bdir_p = Path(idr_backup_path)
                            bdir_p.mkdir(parents=True, exist_ok=True)
                            (bdir_p / "idr_manifest.json").write_text(
                                json.dumps(
                                    {
                                        "vin": ctx.vin,
                                        "created_utc": datetime.now(timezone.utc).isoformat(),
                                        "source": "bmw-ai-bridge",
                                        "mode": "backup_live",
                                    },
                                    indent=2,
                                ),
                                encoding="utf-8",
                            )
                        except OSError:
                            pass
                    return r_idr

                idr_spec = GuardedPlanSpec(
                    audit_event=f"esys_idr_{im}",
                    op=f"idr_{im}",
                    risk=idr_risk,
                    bus_owner="esys",
                    bus_operation=f"esys_idr_{im}",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=target_selector,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    target_ecus_hex=idr_targets,
                    allow_dme_flash=allow_dme_flash,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    artifact_paths={
                        "tal_xml": tal_xml_path,
                        **({"idr_backup": idr_backup_path} if (im == "restore_live" and idr_backup_path) else {}),
                    },
                    extra_plan_fields={
                        "idr_mode": im,
                        "coding_only": coding_only,
                        "exclude": eff_idr_excl,
                        **({"idr_backup_path": str(Path(idr_backup_path).resolve())} if idr_backup_path else {}),
                    },
                    blocked_message=f"SafetyGate blocked live IDR operation '{im}'.",
                )
                return _bounded(
                    orch.execute_guarded(
                        idr_spec,
                        dry_run=eff_idr_dry,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=_idr_dry,
                        live_fn=_idr_live,
                    ),
                    prefix="idr_tal",
                )
            return _bounded(esys_java.call("idr_tal", idr_p, timeout_s=120.0), prefix="idr_tal")

        # Live E-Sys batch -talcalculation defaults to dry_run=True; offline PSdZ Java calc defaults to dry_run=False
        dry_run = bool(use_batch_talcalc) if dry_run is None else bool(dry_run)

        if not fa_xml_path or not svt_ist_xml_path:
            return err_response("ERR_INVALID_INPUT", "fa_xml_path and svt_ist_xml_path are required unless idr_mode is set.")
        if use_batch_talcalc:
            if kis_exclude_ecus_hex:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "kis_exclude_ecus_hex is not supported with use_batch_talcalc=True; use offline PSdZ Java mode (use_batch_talcalc=False) or pass exclude_ecus_hex.",
                )
            if tal_type.strip().lower() != "normal":
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"use_batch_talcalc=True only supports offline/normal TAL calculation (got tal_type='{tal_type}'). "
                    "For live vehicle IDR backup/restore, use guarded idr_mode='backup_live' or idr_mode='restore_live' with SafetyGate preflight & confirm_plan_hash.",
                    extra={"blocked_by_safety": True},
                )
            if not svt_soll_xml_path:
                return err_response("ERR_INVALID_INPUT", "svt_soll_xml_path is required when use_batch_talcalc=True")
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            out_tal = cfg.paths.exports_dir / f"TAL_{safe_filename_slug(tal_type)}_{unique_tag()}.xml"
            filt = (
                esys_cli.build_tal_filter_xml(exclude_ecus_hex=exclude_ecus_hex, include_ecus_hex=include_ecus_hex, coding_only=coding_only)
                if (exclude_ecus_hex or include_ecus_hex or coding_only)
                else None
            )
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=target_selector, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            tcfg = esys_cli.write_tal_calculation_config(
                svt_ist_path=svt_ist_xml_path,
                svt_soll_path=svt_soll_xml_path,
                generated_tal_path=out_tal,
                tal_filter_path=filt,
                tal_type=tal_type,
                idr_backup_path=idr_backup_path or None,
                include_connection=not use_server,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                interface=interface,
                enet_ip=eff_ip,
                vin=eff_vin,
            )
            if dry_run:
                res = esys_cli.run_batch(["-talcalculation", str(tcfg)], use_server=use_server, dry_run=True, log_prefix="talcalc")
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_tal_calculation",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(["-talcalculation", str(tcfg)], use_server=use_server, dry_run=False, log_prefix="talcalc"),
                )
            res["tal_calculation_config"] = str(tcfg)
            res["generated_tal"] = str(out_tal)
            if filt:
                res["tal_filter_xml"] = str(filt)
            return _json(res)

        eff_svt_ist_for_kis = svt_ist_xml_path
        kis_tmp_svt: Path | None = None
        kis_excluded_info: list[dict[str, Any]] = []
        eff_exclude_ecus = list(exclude_ecus_hex or [])
        if kis_exclude_ecus_hex:
            kis_clean: list[str] = []
            for raw_k in kis_exclude_ecus_hex:
                sk = str(raw_k or "").strip()
                if not sk:
                    continue
                nk = normalize_ecu_hex(sk)
                if not nk:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU hex address in kis_exclude_ecus_hex: {raw_k!r} (expected 0x00..0xFF).",
                    )
                hx = f"0x{nk.upper()}"
                if hx not in kis_clean:
                    kis_clean.append(hx)
            if kis_clean:
                kis_tmp_svt = cfg.paths.exports_dir / f"_kis_excl_svt_{unique_tag()}.xml"
                try:
                    kis_ed = edit_svt_xml(svt_ist_xml_path, kis_tmp_svt, remove_ecus_hex=kis_clean)
                    eff_svt_ist_for_kis = str(kis_tmp_svt)
                    kis_excluded_info = kis_ed.get("ecus_removed") or []
                    for kc in kis_clean:
                        if kc not in eff_exclude_ecus:
                            eff_exclude_ecus.append(kc)
                except Exception as exc:
                    if kis_tmp_svt.exists():
                        kis_tmp_svt.unlink(missing_ok=True)
                    return err_response("ERR_INVALID_XML", f"KIS Exclusion SVT preprocessing failed: {exc}")

        params: dict[str, Any] = {
            "fa_file": fa_xml_path,
            "svt_ist_file": eff_svt_ist_for_kis,
            "include_xml": True,
            "coding_only": coding_only,
        }
        if istep_shipment:
            params["istep_shipment"] = istep_shipment
        if istep_target:
            params["istep_target"] = istep_target
        if target_selector:
            params["project"] = target_selector
        if vehicle_info:
            params["vehicle_info"] = vehicle_info
        if vin:
            params["vin"] = vin
        if eff_exclude_ecus:
            params["exclude_ecus_hex"] = eff_exclude_ecus
        if include_ecus_hex:
            params["include_ecus_hex"] = include_ecus_hex

        try:
            res = esys_java.call("calculate_svt_tal", params, timeout_s=180.0)
        finally:
            if kis_tmp_svt is not None and kis_tmp_svt.exists():
                kis_tmp_svt.unlink(missing_ok=True)
        tag = unique_tag()
        saved: dict[str, str] = {}
        for xml_key, fname in (("svt_soll_xml", f"SVT_soll_{tag}.xml"), ("tal_xml", f"TAL_{tag}.xml")):
            if res.get(xml_key):
                out_p = cfg.paths.exports_dir / fname
                out_p.parent.mkdir(parents=True, exist_ok=True)
                out_p.write_text(str(res[xml_key]), encoding="utf-8")
                saved[xml_key + "_path"] = str(out_p)
                if not include_xml:
                    res.pop(xml_key, None)
        if not include_xml:
            res.pop("svt_ist_xml", None)
        if saved:
            res["saved_files"] = saved
            if saved.get("svt_soll_xml_path"):
                try:
                    res["svt_soll_description"] = describe_svt_xml(saved["svt_soll_xml_path"], include_swes=False)
                except Exception:
                    pass
        if kis_excluded_info:
            res["kis_excluded_ecus"] = kis_excluded_info
        if res.get("has_dme_0x12") or res.get("has_dme2_0x13"):
            res["dme_warning"] = "ALERT: Engine ECU 0x12 (DME/DDE) and/or 0x13 (V8/V12 DME2) is present in this TAL! Protected ECUs are automatically excluded by esys_tal_execute unless allow_dme_flash=True."
        return _bounded(res, prefix="svt_tal_calc")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_coding_execute(
        vin: str,
        fa_xml_path: str,
        svt_xml_path: str,
        ecu_diag_hex: str,
        svt_soll_xml_path: str = "",
        tal_xml_path: str = "",
        ncd_paths: list[str] | None = None,
        coding_type: str = "fa",
        allow_dme_flash: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Execute VO (`coding_type='fa'`) or FDL (`coding_type='ncd'`) coding across ANY BMW series via official E-Sys 25.10 `-talexecution` with strict `cdDeploy`-only `TAL_FILTER`, DME 0x12/0x13 protection, and SHA-256 content-bound `plan_hash`."""
        ecu_norm = normalize_ecu_hex(ecu_diag_hex)
        if not ecu_norm:
            return err_response("ERR_INVALID_INPUT", f"ecu_diag_hex must be a valid 1-byte ECU diagnostic hex address (e.g. '0x40' or '63'); got {ecu_diag_hex!r}")
        ecu_diag_hex = f"0x{ecu_norm}"
        eff_type = "ncd" if ncd_paths else coding_type.lower().strip()
        if eff_type == "fdl":
            eff_type = "ncd"
        if eff_type not in ("fa", "shipment", "ncd"):
            return err_response("ERR_INVALID_INPUT", f"Unknown coding_type '{coding_type}'. Valid: 'fa', 'shipment', 'ncd'.")
        if eff_type == "ncd" and not ncd_paths:
            return err_response("ERR_INVALID_INPUT", "ncd_paths must be non-empty when coding_type='ncd'")
        if not Path(fa_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not Path(svt_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
        if svt_soll_xml_path and not Path(svt_soll_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_soll_xml_path not found: {svt_soll_xml_path}")
        if tal_xml_path and not Path(tal_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
        for np in ncd_paths or []:
            if not Path(np).exists():
                return err_response("ERR_FILE_NOT_FOUND", f"ncd file not found: {np}")

        eff_svt_soll = svt_soll_xml_path or svt_xml_path
        if ncd_paths:
            ncd_err = _validate_ncd_files_for_ecu(
                list(ncd_paths),
                ecu_norm,
                [Path(svt_xml_path), Path(eff_svt_soll)],
                require_svt_cafds=True,
            )
            if ncd_err:
                ncd_err_code = "ERR_INVALID_NCD_FILENAME" if "no identifiable CAFD" in ncd_err else "ERR_NCD_ECU_MISMATCH"
                return err_response(ncd_err_code, ncd_err, extra={"blocked_by_safety": True, "ecu_diag_hex": ecu_diag_hex})
        fa_coding_vin = extract_fa_xml_vin(Path(fa_xml_path))
        if fa_coding_vin and vin and is_valid_vin(vin) and fa_coding_vin != vin.strip().upper():
            return err_response(
                "ERR_VIN_MISMATCH",
                f"FA XML vinLong '{fa_coding_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'.",
                extra={"blocked_by_safety": True, "fa_xml_vin": fa_coding_vin, "target_vin": vin.strip().upper()},
            )

        def _check_coding_vin_binding(
            target_v: str,
            *,
            resolved_label: str = "requested",
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
            svt_soll_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            eff_fa_chk = fa_path_override or fa_xml_path
            eff_svt_chk = svt_path_override or svt_xml_path
            eff_svt_soll_chk = svt_soll_path_override or svt_soll_xml_path
            svt_list: list[Path | str] = [eff_svt_chk]
            if eff_svt_soll_chk and Path(eff_svt_soll_chk).resolve() != Path(eff_svt_chk).resolve():
                svt_list.append(eff_svt_soll_chk)
            _, err_d = validate_fa_svt_vin_binding(
                eff_fa_chk, svt_list, target_v, resolved_label=resolved_label, op_label="coding", require_fa_vin=True
            )
            return err_d

        early_coding_vin_err = _check_coding_vin_binding(vin, resolved_label="requested")
        if early_coding_vin_err is not None:
            return _json(early_coding_vin_err)

        def _check_coding_fa_vin(
            ctx: ResolvedExecutionContext,
            *,
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
            svt_soll_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            return _check_coding_vin_binding(
                ctx.vin,
                resolved_label="verified target",
                fa_path_override=fa_path_override,
                svt_path_override=svt_path_override,
                svt_soll_path_override=svt_soll_path_override,
            )

        def _build_coding_configs(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            verified_snapshots: dict[str, str] | None = None,
            verified_snapshot_lists: dict[str, list[str]] | None = None,
        ) -> tuple[Path, Path, Path, str, list[dict[str, str]], list[str], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_fa_c = snaps.get("fa_xml", fa_xml_path)
            eff_svt_ist_c = snaps.get("svt_xml", svt_xml_path)
            eff_svt_soll_c = snaps.get("svt_soll_xml", eff_svt_ist_c if not svt_soll_xml_path else eff_svt_soll)
            eff_tal_c = snaps.get("tal_xml", tal_xml_path) if tal_xml_path else ""
            raw_ncds_c = snap_lists.get("ncds", ncd_paths)
            staged_ncds: list[dict[str, str]] = []
            ncd_stage_warnings: list[str] = []
            eff_ncds_c = raw_ncds_c
            if eff_type == "ncd" and raw_ncds_c:
                eff_ncds_c, staged_ncds, ncd_stage_warnings, stage_err = _stage_ncd_files_for_esys(
                    list(raw_ncds_c),
                    ecu_norm,
                    [Path(eff_svt_soll_c), Path(eff_svt_ist_c)],
                    stage_root=cfg.paths.exports_dir / f"esys_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                )
                if stage_err:
                    return Path(), Path(), Path(), "", staged_ncds, ncd_stage_warnings, stage_err
            f_xml = esys_cli.build_tal_filter_xml(include_ecus_hex=[ecu_diag_hex], coding_only=True)
            t_target = eff_tal_c or str(cfg.paths.exports_dir / f"TAL_cdDeploy_{safe_filename_slug(ecu_diag_hex)}_{unique_tag()}.xml")
            # Per BMW PSdZ CdDeployGenerator, TAL_FILTER cdDeploy='mustBeTreated' generates the cdDeploy TALLine
            # even when SVT_IST == SVT_SOLL (in-place VO/FDL coding without SWFL flash); pass svt_soll_xml_path if CAFD version changes.
            tc_cfg = esys_cli.write_tal_calculation_config(
                svt_ist_path=eff_svt_ist_c, svt_soll_path=eff_svt_soll_c, generated_tal_path=t_target,
                tal_filter_path=f_xml, include_connection=not use_server,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip, vin=ctx.vin,
                require_explicit_target=explicit_target,
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=t_target, fa_path=eff_fa_c, svt_path=eff_svt_soll_c, vin=ctx.vin,
                tal_filter_path=f_xml, coding_type=eff_type, ncd_list=eff_ncds_c,
                include_connection=not use_server, project=ctx.project, vehicle_info=ctx.vehicle_info,
                interface=ctx.interface, enet_ip=ctx.enet_ip, require_explicit_target=explicit_target,
            )
            return f_xml, tc_cfg, ex_cfg, t_target, staged_ncds, ncd_stage_warnings, None

        def _coding_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_coding_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            try:
                f_xml, tc_cfg, ex_cfg, _, staged_ncds, ncd_warnings, stage_err = _build_coding_configs(
                    ctx,
                    explicit_target=bool(getattr(pf, "passed", False)),
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            calc_res = (
                esys_cli.run_batch(
                    ["-talcalculation", str(tc_cfg)],
                    use_server=use_server,
                    dry_run=True,
                    log_prefix=f"talcalc_cd_{ecu_diag_hex}",
                    mutating=False,
                )
                if not tal_xml_path
                else {"ok": True, "skipped": True, "tal": tal_xml_path}
            )
            exec_res = esys_cli.run_batch(["-talexecution", str(ex_cfg)], use_server=use_server, dry_run=True, log_prefix=f"coding_{ecu_diag_hex}")
            out_dry: dict[str, Any] = {
                "ok": bool(calc_res.get("ok")) and bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if staged_ncds:
                out_dry["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_dry["ncd_filename_warnings"] = ncd_warnings
            return out_dry

        # Extract exact target CAFD ID(s) + full version when known for version-exact Golden Backup verification (#70, P1-05)!
        coding_target_cafds_set: set[str] = set()
        unresolved_ncd_present = False
        if ncd_paths:
            for raw_np in ncd_paths:
                np_p = Path(raw_np)
                file_cafds: set[str] = set()
                cid_n, ver_n = extract_cafd_id_and_version(np_p.name)
                if cid_n:
                    file_cafds.add(f"{cid_n}.{ver_n}" if ver_n else cid_n)
                for mc in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", np_p.name, re.IGNORECASE):
                    c_low = mc.group(1).lower()
                    if not any(x == c_low or x.startswith(f"{c_low}.") for x in file_cafds):
                        file_cafds.add(c_low)
                if np_p.is_file() and (not file_cafds or all("." not in x for x in file_cafds)):
                    try:
                        raw_head_c = _read_ncd_bytes_for_id(np_p)
                        hdr_sgbm = _extract_ncd_cafd_sgbmid_from_bytes(raw_head_c)
                        if hdr_sgbm:
                            hdr_cid = hdr_sgbm[0].lower()
                            hdr_ver = f"{hdr_sgbm[1]:03d}_{hdr_sgbm[2]:03d}_{hdr_sgbm[3]:03d}"
                            # Authentic header SGBMID supersedes unversioned filename guesses (e.g. date prefix 20260401)
                            file_cafds = {f"{hdr_cid}.{hdr_ver}"}
                        elif not file_cafds:
                            hint_cid, hint_ver = extract_cafd_id_and_version(_decode_ncd_header_text(raw_head_c))
                            if hint_cid:
                                file_cafds.add(f"{hint_cid}.{hint_ver}" if hint_ver else hint_cid)
                    except OSError:
                        pass
                if file_cafds:
                    coding_target_cafds_set.update(file_cafds)
                else:
                    unresolved_ncd_present = True
        if not coding_target_cafds_set or unresolved_ncd_present:
            # Check SVT_ist FIRST so VO coding with CAFD supersession (SVT_soll introducing a brand-new CAFD ID not yet on the vehicle)
            # requires backup of the current SVT_ist CAFD rather than deadlocking on the future SVT_soll CAFD!
            ist_cafds = _extract_svt_cafds_for_ecu(Path(svt_xml_path), ecu_norm) if Path(svt_xml_path).exists() else []
            src_cafds = ist_cafds if ist_cafds else (
                _extract_svt_cafds_for_ecu(Path(eff_svt_soll), ecu_norm) if Path(eff_svt_soll).exists() else []
            )
            for cid in src_cafds:
                c_low = cid.lower()
                if not any(x == c_low or x.startswith(f"{c_low}.") for x in coding_target_cafds_set):
                    coding_target_cafds_set.add(c_low)
        coding_target_cafds = sorted(coding_target_cafds_set)

        def _coding_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            snaps = grant.verified_snapshots
            fa_err = _check_coding_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_xml"),
                svt_soll_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            snap_ncds_live = grant.verified_snapshot_lists.get("ncds") or (list(ncd_paths) if ncd_paths else [])
            if snap_ncds_live:
                snap_svt_ist = Path(snaps.get("svt_xml") or svt_xml_path)
                snap_svt_soll_raw = (
                    snaps.get("svt_soll_xml")
                    or (snaps.get("svt_xml") if not svt_soll_xml_path else eff_svt_soll)
                    or eff_svt_soll
                )
                snap_svt_soll = Path(snap_svt_soll_raw)
                live_ncd_err = _validate_ncd_files_for_ecu(
                    list(snap_ncds_live),
                    ecu_norm,
                    [snap_svt_ist, snap_svt_soll],
                    require_svt_cafds=True,
                )
                if live_ncd_err:
                    live_ncd_code = "ERR_INVALID_NCD_FILENAME" if "no identifiable CAFD" in live_ncd_err else "ERR_NCD_ECU_MISMATCH"
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": live_ncd_code,
                        "error": live_ncd_err,
                        "ecu_diag_hex": ecu_diag_hex,
                    }
            try:
                f_xml, tc_cfg, ex_cfg, _, staged_ncds, ncd_warnings, stage_err = _build_coding_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=grant.verified_snapshots,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            calc_res = (
                esys_cli.run_batch(
                    ["-talcalculation", str(tc_cfg)],
                    use_server=use_server,
                    dry_run=False,
                    log_prefix=f"talcalc_cd_{ecu_diag_hex}",
                    mutating=False,
                )
                if not tal_xml_path
                else {"ok": True, "skipped": True, "tal": tal_xml_path}
            )
            if not calc_res.get("ok"):
                return {
                    "ok": False,
                    "error_code": "ERR_ESYS_EXIT",
                    "error": "TAL calculation failed — aborted before execution",
                    "tal_filter_xml": str(f_xml),
                    "tal_calc_config": str(tc_cfg),
                    "tal_exec_config": str(ex_cfg),
                    "tal_calculation": calc_res,
                }
            exec_res = esys_cli.run_batch(["-talexecution", str(ex_cfg)], use_server=use_server, dry_run=False, log_prefix=f"coding_{ecu_diag_hex}")
            out_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if staged_ncds:
                out_live["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_live["ncd_filename_warnings"] = ncd_warnings
            return out_live

        spec = GuardedPlanSpec(
            audit_event="esys_coding_execute",
            op="coding",
            risk="coding",
            bus_owner="esys",
            bus_operation=f"esys_coding_{ecu_diag_hex}",
            vin=vin,
            interface=interface,
            enet_ip=enet_ip,
            project=project,
            vehicle_info=vehicle_info,
            fa_xml_for_target=fa_xml_path,
            use_server=use_server,
            target_ecus_hex=[ecu_diag_hex],
            target_cafd_ids=coding_target_cafds,
            allow_dme_flash=allow_dme_flash,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            artifact_paths={
                "fa_xml": fa_xml_path,
                "svt_xml": svt_xml_path,
                **({"svt_soll_xml": svt_soll_xml_path} if svt_soll_xml_path else {}),
                **({"tal_xml": tal_xml_path} if tal_xml_path else {}),
                **({"ncds": list(ncd_paths or [])} if ncd_paths else {}),
            },
            extra_plan_fields={"coding_type": eff_type},
            blocked_message="SafetyGate blocked coding execution.",
        )
        return _json(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_coding_dry,
                live_fn=_coding_live,
            )
        )

    @mcp.tool(annotations=FLASH_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_tal_execute(
        vin: str,
        fa_xml_path: str,
        svt_soll_xml_path: str,
        tal_xml_path: str,
        exclude_ecus_hex: list[str] | None = None,
        include_ecus_hex: list[str] | None = None,
        allow_dme_flash: bool = False,
        allow_bl_update: bool = True,
        allow_sw_deploy: bool = True,
        allow_cd_deploy: bool = True,
        allow_iba_deploy: bool = True,
        allow_fsc_deploy: bool = False,
        allow_id_restore: bool = False,
        allow_id_backup: bool = True,
        allow_fsc_backup: bool = True,
        allow_ecu_activate: bool = True,
        allow_ecu_poll: bool = True,
        allow_hw_deinstall: bool = False,
        allow_hw_install: bool = False,
        allow_hdd_update: bool = False,
        allow_gateway_table_deploy: bool = False,
        allow_ecu_mirror_deploy: bool = False,
        allow_smac_transfer_start: bool = False,
        allow_smac_transfer_status: bool = False,
        allow_sfa_deploy: bool = False,
        coding_type: str = "fa",
        ncd_paths: list[str] | None = None,
        parallel_programming: bool = False,
        check_programming_counter: bool = True,
        separate_reset_from_coding: bool = False,
        use_local_ncd: bool = True,
        path_ncd: str = "",
        ignore_bathaf: bool = False,
        idr_backup_path: str = "",
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Execute headless E-Sys 25.10 TAL flashing across ANY BMW series with XSD-valid `TAL_FILTER`, mandatory DME 0x12 & 0x13 protection, mandatory SHA-256 content-bound `confirm_plan_hash` on live flash, and full granular flash controls."""
        if not Path(tal_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"tal_xml_path not found: {tal_xml_path}")
        if not Path(fa_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
        if not Path(svt_soll_xml_path).exists():
            return err_response("ERR_FILE_NOT_FOUND", f"svt_soll_xml_path not found: {svt_soll_xml_path}")
        eff_tal_coding_type = (coding_type or "fa").strip().lower()
        if eff_tal_coding_type == "fdl":
            eff_tal_coding_type = "ncd"
        if eff_tal_coding_type not in {"fa", "shipment", "ncd"}:
            return err_response("ERR_INVALID_INPUT", f"Invalid coding_type '{coding_type}'. Allowed: 'fa', 'shipment', 'ncd'.")
        if ncd_paths and eff_tal_coding_type != "ncd":
            # Match esys_coding_execute: passing ncd_paths promotes coding_type to 'ncd' so NCDs are ALWAYS validated & staged!
            eff_tal_coding_type = "ncd"
        if eff_tal_coding_type == "ncd":
            if not ncd_paths:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "coding_type='ncd' requires non-empty ncd_paths (E-Sys 25.10 throws EsysAppException C547 without NCD_LIST).",
                )
            for raw_tal_ncd in ncd_paths:
                if not Path(raw_tal_ncd).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"ncd file not found: {raw_tal_ncd}")
            # Validate NCD files against SVT_soll ECUs that actually carry CAFDs (normalizing ECU hex, ESYS-01)
            svt_soll_p = Path(svt_soll_xml_path)
            raw_tal_ecus = _extract_ecus_from_svt(svt_soll_p)
            inc_norm = {normalize_ecu_hex(a) for a in (include_ecus_hex or []) if normalize_ecu_hex(a)}
            exc_norm = {normalize_ecu_hex(a) for a in (exclude_ecus_hex or []) if normalize_ecu_hex(a)}
            if not allow_dme_flash:
                exc_norm.update(_protected_dme_addrs(cfg))
            scoped_tal_ecus = [
                e_norm for e_hex in raw_tal_ecus
                if (e_norm := normalize_ecu_hex(e_hex))
                and (not inc_norm or e_norm in inc_norm)
                and (e_norm not in exc_norm)
            ]
            cafd_tal_ecus = [
                e_norm for e_norm in scoped_tal_ecus
                if _extract_svt_cafds_for_ecu(svt_soll_p, e_norm) or _extract_svt_ecu_cafd_sgbmids(svt_soll_p, e_norm)[0]
            ]
            if len(cafd_tal_ecus) == 1:
                tal_ncd_err = _validate_ncd_files_for_ecu(ncd_paths, cafd_tal_ecus[0], [svt_soll_p], require_svt_cafds=True)
                if tal_ncd_err:
                    return err_response("ERR_INVALID_NCD", tal_ncd_err, extra={"blocked_by_safety": True})
            elif cafd_tal_ecus:
                for raw_tal_ncd in ncd_paths:
                    ncd_errs = [
                        _validate_ncd_files_for_ecu([raw_tal_ncd], e_norm, [svt_soll_p], require_svt_cafds=True)
                        for e_norm in cafd_tal_ecus
                    ]
                    if all(err is not None for err in ncd_errs):
                        return err_response(
                            "ERR_INVALID_NCD",
                            f"NCD file '{Path(raw_tal_ncd).name}' does not match any CAFD-bearing ECU in SVT_soll ({ncd_errs[0]}).",
                            extra={"blocked_by_safety": True},
                        )
            else:
                return err_response(
                    "ERR_INVALID_NCD",
                    "No CAFD-bearing ECU in scoped SVT_soll targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
                    extra={"blocked_by_safety": True},
                )

        fa_tal_vin = extract_fa_xml_vin(Path(fa_xml_path))
        if fa_tal_vin and vin and is_valid_vin(vin) and fa_tal_vin != vin.strip().upper():
            return err_response(
                "ERR_VIN_MISMATCH",
                f"FA XML vinLong '{fa_tal_vin}' does NOT match requested vehicle VIN '{vin.strip().upper()}'; refusing TAL execution.",
                extra={"blocked_by_safety": True, "fa_xml_vin": fa_tal_vin, "target_vin": vin.strip().upper()},
            )

        def _check_tal_vin_binding(
            target_v: str,
            *,
            resolved_label: str = "requested",
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            eff_fa_p = fa_path_override or fa_xml_path
            eff_svt_p = svt_path_override or svt_soll_xml_path
            _, err_d = validate_fa_svt_vin_binding(
                eff_fa_p, [eff_svt_p], target_v, resolved_label=resolved_label, op_label="TAL execution", require_fa_vin=True
            )
            return err_d

        early_tal_vin_err = _check_tal_vin_binding(vin, resolved_label="requested")
        if early_tal_vin_err is not None:
            return _json(early_tal_vin_err)

        def _check_tal_fa_vin(
            ctx: ResolvedExecutionContext,
            *,
            fa_path_override: str | None = None,
            svt_path_override: str | None = None,
        ) -> dict[str, Any] | None:
            return _check_tal_vin_binding(
                ctx.vin,
                resolved_label="verified target",
                fa_path_override=fa_path_override,
                svt_path_override=svt_path_override,
            )

        excl = [e.strip() for e in (exclude_ecus_hex or []) if str(e).strip()]
        excl_norm = {normalize_ecu_hex(e) for e in excl}
        if not allow_dme_flash:
            for dme_addr in _protected_dme_addrs(cfg):
                if dme_addr not in excl_norm:
                    excl.append(dme_addr)
                    excl_norm.add(dme_addr)

        # Prevent silent destruction of new IDR backups inside ephemeral snapshot staging dir:
        # when allow_id_restore=True, idr_backup_path is snapshotted as an immutable INPUT, so disable idBackup in the same TAL run!
        eff_allow_id_backup = False if allow_id_restore else bool(allow_id_backup)
        if eff_allow_id_backup and idr_backup_path:
            idr_resolved_tal = ""
            idr_root_err = ""
            for root_c in (cfg.paths.backups_dir, cfg.paths.exports_dir):
                try:
                    idr_resolved_tal = str(_resolve_safe_export_path(idr_backup_path, root_c, allow_dir=True))
                    break
                except ValueError as ve:
                    idr_root_err = str(ve)
            if not idr_resolved_tal:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"idr_backup_path '{idr_backup_path}' for allow_id_backup=True must reside under backups_dir or exports_dir: {idr_root_err}",
                    extra={"blocked_by_safety": True},
                )
            idr_backup_path = idr_resolved_tal

        def _build_tal_exec_configs(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            verified_snapshots: dict[str, str] | None = None,
            verified_snapshot_lists: dict[str, list[str]] | None = None,
        ) -> tuple[Path, Path, list[str], list[dict[str, str]], list[str], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_tal = snaps.get("tal_xml", tal_xml_path)
            eff_fa = snaps.get("fa_xml", fa_xml_path)
            eff_svt = snaps.get("svt_soll_xml", svt_soll_xml_path)
            eff_path_ncd = snaps.get("path_ncd", path_ncd) if path_ncd else ""
            raw_tal_ncds = snap_lists.get("ncds", ncd_paths)
            staged_tal_ncds: list[dict[str, str]] = []
            tal_ncd_warnings: list[str] = []
            eff_tal_ncds = raw_tal_ncds if eff_tal_coding_type == "ncd" else None
            if eff_tal_coding_type == "ncd" and raw_tal_ncds:
                ecu_hint_tal = normalize_ecu_hex(include_ecus_hex[0]) if (include_ecus_hex and len(include_ecus_hex) == 1) else ""
                eff_tal_ncds, staged_tal_ncds, tal_ncd_warnings, tal_stage_err = _stage_ncd_files_for_esys(
                    list(raw_tal_ncds),
                    ecu_hint_tal,
                    [Path(eff_svt)],
                    stage_root=cfg.paths.exports_dir / f"esys_tal_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                )
                if tal_stage_err:
                    return Path(), Path(), [], staged_tal_ncds, tal_ncd_warnings, tal_stage_err
            # Only snapshot idr_backup_path when it is an INPUT (allow_id_restore=True);
            # when eff_allow_id_backup=True without restore, pass the persistent directory so finally: rmtree does NOT delete the vehicle's new IDR backup!
            eff_idr_bkp = (snaps.get("idr_backup_path", idr_backup_path) if allow_id_restore else idr_backup_path) if idr_backup_path else ""
            f_xml = esys_cli.build_tal_filter_xml(
                exclude_ecus_hex=excl, include_ecus_hex=include_ecus_hex,
                allow_bl_update=allow_bl_update, allow_sw_deploy=allow_sw_deploy,
                allow_cd_deploy=allow_cd_deploy, allow_iba_deploy=allow_iba_deploy,
                allow_fsc_deploy=allow_fsc_deploy, allow_id_restore=allow_id_restore,
                allow_id_backup=eff_allow_id_backup, allow_fsc_backup=allow_fsc_backup,
                allow_ecu_activate=allow_ecu_activate, allow_ecu_poll=allow_ecu_poll,
                allow_hw_deinstall=allow_hw_deinstall, allow_hw_install=allow_hw_install,
                allow_hdd_update=allow_hdd_update, allow_gateway_table_deploy=allow_gateway_table_deploy,
                allow_ecu_mirror_deploy=allow_ecu_mirror_deploy,
                allow_smac_transfer_start=allow_smac_transfer_start,
                allow_smac_transfer_status=allow_smac_transfer_status,
                allow_sfa_deploy=allow_sfa_deploy,
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=eff_tal, fa_path=eff_fa, svt_path=eff_svt, vin=ctx.vin,
                tal_filter_path=f_xml, idr_backup_path=eff_idr_bkp or None,
                coding_type=eff_tal_coding_type, ncd_list=eff_tal_ncds,
                path_ncd=eff_path_ncd or None, use_local_ncd=use_local_ncd,
                parallel_programming=parallel_programming, check_programming_counter=check_programming_counter,
                separate_reset_from_coding=separate_reset_from_coding, include_connection=not use_server,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip,
                require_explicit_target=explicit_target,
            )
            b_args = ["-talexecution", str(ex_cfg)]
            if ignore_bathaf:
                b_args.append("-ignoreBATHAF")
            return f_xml, ex_cfg, b_args, staged_tal_ncds, tal_ncd_warnings, None

        def _tal_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_tal_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if idr_err is not None:
                    return idr_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=bool(getattr(pf, "passed", False)),
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED" if not pf.passed else "ERR_INVALID_INPUT",
                    "error": str(ve),
                    "excluded_ecus_hex": excl,
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            exec_res = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, timeout_s=7200, log_prefix="tal_exec")
            ok_dry = bool(exec_res.get("ok"))
            out_tal_dry: dict[str, Any] = {
                "ok": ok_dry,
                "next_step": (
                    f"Verify preflight & TAL filter, then re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'."
                    if ok_dry
                    else "Dry-run failed; inspect 'execution' error before retrying."
                ),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "excluded_ecus_hex": excl,
                "execution": exec_res,
            }
            if staged_ncds:
                out_tal_dry["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_dry["ncd_filename_warnings"] = ncd_warns
            return out_tal_dry

        def _tal_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            # Always execute against orchestrator's immutable SHA-256-verified snapshot copies (eliminates post-verify TOCTOU!)
            snaps = grant.verified_snapshots
            fa_err = _check_tal_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            if eff_tal_coding_type == "ncd":
                snap_ncds_tal = grant.verified_snapshot_lists.get("ncds") or list(ncd_paths or [])
                snap_svt_soll_p = Path(snaps.get("svt_soll_xml") or svt_soll_xml_path)
                live_tal_ecus = _extract_ecus_from_svt(snap_svt_soll_p)
                live_inc_norm = {normalize_ecu_hex(a) for a in (include_ecus_hex or []) if normalize_ecu_hex(a)}
                live_exc_norm = {normalize_ecu_hex(a) for a in (exclude_ecus_hex or []) if normalize_ecu_hex(a)}
                if not allow_dme_flash:
                    live_exc_norm.update(_protected_dme_addrs(cfg))
                live_scoped_ecus = [
                    e_norm for e_hex in live_tal_ecus
                    if (e_norm := normalize_ecu_hex(e_hex))
                    and (not live_inc_norm or e_norm in live_inc_norm)
                    and (e_norm not in live_exc_norm)
                ]
                live_cafd_ecus = [
                    e_norm for e_norm in live_scoped_ecus
                    if _extract_svt_cafds_for_ecu(snap_svt_soll_p, e_norm) or _extract_svt_ecu_cafd_sgbmids(snap_svt_soll_p, e_norm)[0]
                ]
                if len(live_cafd_ecus) == 1:
                    live_tal_ncd_err = _validate_ncd_files_for_ecu(list(snap_ncds_tal), live_cafd_ecus[0], [snap_svt_soll_p], require_svt_cafds=True)
                    if live_tal_ncd_err:
                        return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_NCD", "error": live_tal_ncd_err}
                elif live_cafd_ecus:
                    for raw_snap_ncd in snap_ncds_tal:
                        snap_errs = [
                            _validate_ncd_files_for_ecu([raw_snap_ncd], e_norm, [snap_svt_soll_p], require_svt_cafds=True)
                            for e_norm in live_cafd_ecus
                        ]
                        if all(err is not None for err in snap_errs):
                            return {
                                "ok": False,
                                "blocked_by_safety": True,
                                "error_code": "ERR_INVALID_NCD",
                                "error": f"NCD file '{Path(raw_snap_ncd).name}' does not match any CAFD-bearing ECU in SVT_soll ({snap_errs[0]}).",
                            }
                else:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_NCD",
                        "error": "No CAFD-bearing ECU in scoped SVT_soll targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
                    }
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                orig_idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if orig_idr_err is not None:
                    return orig_idr_err
                idr_snap = snaps.get("idr_backup_path", idr_backup_path)
                if idr_snap != idr_backup_path:
                    idr_err = _validate_idr_backup_vin_shared(idr_snap, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                    if idr_err is not None:
                        return idr_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=snaps,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                    "excluded_ecus_hex": excl,
                }
            if stage_err is not None:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            exec_res = esys_cli.run_batch(b_args, use_server=use_server, dry_run=False, timeout_s=7200, log_prefix="tal_exec")
            out_tal_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "excluded_ecus_hex": excl,
                "execution": exec_res,
            }
            if staged_ncds:
                out_tal_live["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_live["ncd_filename_warnings"] = ncd_warns
            if eff_allow_id_backup and idr_backup_path and exec_res.get("ok"):
                try:
                    idr_dir_p = Path(idr_backup_path)
                    idr_dir_p.mkdir(parents=True, exist_ok=True)
                    idr_man_p = idr_dir_p / "idr_manifest.json"
                    idr_man_p.write_text(
                        _json({
                            "vin": ctx.vin,
                            "created_utc": datetime.now(timezone.utc).isoformat(),
                            "source": "esys_tal_execute",
                            "tal_xml": str(tal_xml_path),
                        }),
                        encoding="utf-8",
                    )
                    out_tal_live["idr_manifest"] = str(idr_man_p)
                except OSError as exc:
                    out_tal_live["idr_manifest_warning"] = f"Failed to write idr_manifest.json: {exc}"
            return out_tal_live

        spec = GuardedPlanSpec(
            audit_event="esys_tal_execute",
            op="tal_execute",
            risk="flash",
            bus_owner="esys",
            bus_operation="esys_tal_execute",
            vin=vin,
            interface=interface,
            enet_ip=enet_ip,
            project=project,
            vehicle_info=vehicle_info,
            fa_xml_for_target=fa_xml_path,
            use_server=use_server,
            target_ecus_hex=list(include_ecus_hex or []),
            allow_dme_flash=allow_dme_flash,
            confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
            artifact_paths={
                "tal_xml": tal_xml_path,
                "fa_xml": fa_xml_path,
                "svt_soll_xml": svt_soll_xml_path,
                **({"ncds": list(ncd_paths)} if ncd_paths else {}),
                **({"path_ncd": path_ncd} if path_ncd else {}),
                **({"idr_backup_path": idr_backup_path} if (idr_backup_path and allow_id_restore) else {}),
            },
            extra_plan_fields={
                "exclude": sorted(normalize_ecu_hex(e) for e in excl),
                "allow_bl_update": allow_bl_update,
                "allow_sw_deploy": allow_sw_deploy,
                "allow_cd_deploy": allow_cd_deploy,
                "allow_iba_deploy": allow_iba_deploy,
                "allow_fsc_deploy": allow_fsc_deploy,
                "allow_id_restore": allow_id_restore,
                "allow_id_backup": eff_allow_id_backup,
                "allow_fsc_backup": allow_fsc_backup,
                "allow_ecu_activate": allow_ecu_activate,
                "allow_ecu_poll": allow_ecu_poll,
                "allow_hw_deinstall": allow_hw_deinstall,
                "allow_hw_install": allow_hw_install,
                "allow_hdd_update": allow_hdd_update,
                "allow_gateway_table_deploy": allow_gateway_table_deploy,
                "allow_ecu_mirror_deploy": allow_ecu_mirror_deploy,
                "allow_smac_transfer_start": allow_smac_transfer_start,
                "allow_smac_transfer_status": allow_smac_transfer_status,
                "allow_sfa_deploy": allow_sfa_deploy,
                "coding_type": eff_tal_coding_type,
                "parallel_programming": parallel_programming,
                "check_programming_counter": check_programming_counter,
                "separate_reset_from_coding": separate_reset_from_coding,
                "use_local_ncd": use_local_ncd,
                "path_ncd": path_ncd,
                "idr_backup_path": idr_backup_path,
                "ignore_bathaf": ignore_bathaf,
            },
            blocked_message="SafetyGate blocked TAL flashing.",
        )
        return _json(
            orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_tal_dry,
                live_fn=_tal_live,
                extra_block_details=lambda ctx: {
                    "excluded_ecus_hex": excl,
                },
            )
        )

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_fsc_swt(
        action: str,
        vin: str = "",
        ecu_diag_hex: str = "",
        base_variant: str = "",
        application_number: str = "",
        upgrade_index: str = "0001",
        fsc_file_path: str = "",
        fa_xml_path: str = "",
        allow_dme_flash: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """Full BMW FSC/SWT manager via official E-Sys 25.10 Batch + offline FSC AppID descriptions: `describe` (offline FSC AppID lookup), `status` (`-swtstatus` enriched with FSC descriptions) or `write_vin|store|update|upgrade|deactivate` (auto-generates official `swtaction.properties` with DME 0x12/0x13 lock & FA VIN binding)."""
        act = action.lower().strip()
        if act == "describe":
            if application_number and application_number.strip():
                return _json({"ok": True, "action": "describe", "fsc": lookup_fsc_description(application_number, upgrade_index)})
            return _json({"ok": True, "action": "describe", "count": len(FSC_DESCRIPTIONS), "fsc_descriptions": FSC_DESCRIPTIONS})

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if act == "status":
            conn_cfg: Path | None = None
            args = ["-swtstatus"]
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin
                )
                args += ["-connection", str(conn_cfg)]
            if ecu_diag_hex or base_variant:
                if ecu_diag_hex and base_variant:
                    norm_h = normalize_ecu_hex(ecu_diag_hex)
                    if not norm_h:
                        return err_response("ERR_INVALID_INPUT", f"Invalid ecu_diag_hex '{ecu_diag_hex}' (expected 0x00..0xFF).")
                    bv_clean = base_variant.strip()
                    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", bv_clean) or bv_clean.startswith("-"):
                        return err_response("ERR_INVALID_INPUT", f"Invalid base_variant '{base_variant}' (must match [A-Za-z0-9_.-], cannot start with '-').")
                    args += ["-diagaddress", f"0x{norm_h.upper()}", "-basevariant", bv_clean]
                else:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "Both ecu_diag_hex and base_variant are required together to scope -swtstatus (omit both to query all ECUs).",
                    )
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True, log_prefix="swt_status")
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_swt_status",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="swt_status"),
                )
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            enrich_fsc_output(res, app_id_hint=application_number, upgrade_index_hint=upgrade_index)
            safety.write_audit("esys_fsc_swt", {"action": "status", "ok": res.get("ok"), "dry_run": dry_run})
            return _json(res)

        if act in ("write_vin", "store", "update", "upgrade", "deactivate"):
            if fsc_file_path and not Path(fsc_file_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"fsc_file_path not found: {fsc_file_path}")
            def _check_swt_fa_vin(
                target_v: str,
                *,
                resolved_label: str = "requested",
                fa_path_override: str | None = None,
            ) -> dict[str, Any] | None:
                eff_fa_path = fa_path_override or fa_xml_path
                if not eff_fa_path:
                    return None
                fa_p = Path(eff_fa_path)
                if not fa_p.exists():
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_FILE_NOT_FOUND",
                        "error": f"fa_xml_path not found: {eff_fa_path}",
                    }
                cur_fa_vin = extract_fa_xml_vin(fa_p)
                if not is_valid_vin(cur_fa_vin):
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_INVALID_XML",
                        "error": f"FA XML ({fa_p.name}) lacks a valid 17-character vinLong; refusing FSC/SWT action '{act}'.",
                    }
                tgt_clean = target_v.strip().upper() if target_v and is_valid_vin(target_v) else ""
                if tgt_clean and cur_fa_vin != tgt_clean:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_VIN_MISMATCH",
                        "error": (
                            f"FA XML ({fa_p.name}) vinLong '{cur_fa_vin}' does NOT match {resolved_label} "
                            f"vehicle VIN '{tgt_clean}'; refusing FSC/SWT action '{act}' with foreign FA."
                        ),
                        "fa_xml_vin": cur_fa_vin,
                        "target_vin": tgt_clean,
                    }
                return None

            early_swt_err = _check_swt_fa_vin(vin or eff_vin, resolved_label="requested")
            if early_swt_err is not None:
                return _json(early_swt_err)

            def _make_swt_cfg(
                ctx: ResolvedExecutionContext,
                *,
                explicit_target: bool = False,
                verified_snapshots: dict[str, str] | None = None,
            ) -> Path:
                snaps = verified_snapshots or {}
                eff_fsc = snaps.get("fsc_file", fsc_file_path)
                eff_fa_s = snaps.get("fa_xml", fa_xml_path)
                return esys_cli.write_swt_action_config(
                    swt_action=act, vin=ctx.vin, diag_address=ecu_diag_hex, base_variant=base_variant,
                    application_number=application_number, upgrade_index=upgrade_index,
                    fsc_path=eff_fsc, fa_path=eff_fa_s, include_connection=not use_server,
                    project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip,
                    require_explicit_target=explicit_target,
                )

            def _swt_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
                fa_err = _check_swt_fa_vin(ctx.vin, resolved_label="verified target")
                if fa_err is not None:
                    return fa_err
                try:
                    s_cfg = _make_swt_cfg(ctx, explicit_target=bool(getattr(pf, "passed", False)))
                except ValueError as ve:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(["-swtaction", str(s_cfg)], use_server=use_server, dry_run=True, log_prefix=f"swt_{act}")
                return {"ok": bool(r.get("ok")), "swt_config": str(s_cfg), "execution": r}

            def _swt_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                fa_err = _check_swt_fa_vin(
                    ctx.vin,
                    resolved_label="verified target",
                    fa_path_override=grant.verified_snapshots.get("fa_xml"),
                )
                if fa_err is not None:
                    return fa_err
                try:
                    s_cfg = _make_swt_cfg(ctx, explicit_target=True, verified_snapshots=grant.verified_snapshots)
                except ValueError as ve:
                    return {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                r = esys_cli.run_batch(["-swtaction", str(s_cfg)], use_server=use_server, dry_run=False, log_prefix=f"swt_{act}")
                return {"ok": bool(r.get("ok")), "swt_config": str(s_cfg), "execution": r}

            spec = GuardedPlanSpec(
                audit_event="esys_fsc_swt",
                op=f"swt_{act}",
                risk="fsc",
                bus_owner="esys",
                bus_operation=f"esys_swt_{act}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=[ecu_diag_hex] if ecu_diag_hex else [],
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={
                    **({"fsc_file": fsc_file_path} if fsc_file_path else {}),
                    **({"fa_xml": fa_xml_path} if fa_xml_path else {}),
                },
                extra_plan_fields={
                    "action": act,
                    "base_variant": base_variant.strip(),
                    "application_number": application_number.strip().upper(),
                    "upgrade_index": upgrade_index.strip().upper(),
                },
                blocked_message="SafetyGate blocked FSC/SWT action.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_swt_dry,
                    live_fn=_swt_live,
                )
            )

        return err_response("ERR_INVALID_INPUT", "Unsupported action. Use 'status', 'write_vin', 'store', 'update', 'upgrade', or 'deactivate'.")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_ecu_advanced(
        batch_command: str,
        extra_args: list[str] | None = None,
        attach_connection_config: bool | None = None,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        svt_mode: str = "svtecu",
        ecu_list: list[str] | None = None,
        allow_dme_flash: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """100% E-Sys 25.10 advanced & server controller: `server_start|server_check|server_open|server_close|server_abort_tal|server_stop|server_reset_lock`, `compare_cvn`, `cvn_calc`, or ANY official `-<batch_command>` (blocks `-talexecution`/`-swtaction`, enforces SafetyGate + DME lock)."""
        raw_cmd = batch_command.strip()
        lc = raw_cmd.lower()
        extras = list(extra_args or [])
        extra_flags_lower = [a.strip().lower() for a in extras if isinstance(a, str) and a.strip().startswith("-")]

        if lc in ("talexecution", "-talexecution") or "-talexecution" in extra_flags_lower:
            return err_response("ERR_SAFETY_BLOCKED", "Use esys_tal_execute (or esys_coding_execute) for -talexecution so XSD TAL_FILTER and DME 0x12 protection are strictly enforced.", extra={"blocked_by_safety": True})
        if lc in ("swtaction", "-swtaction") or "-swtaction" in extra_flags_lower:
            return err_response("ERR_SAFETY_BLOCKED", "Use esys_fsc_swt for -swtaction so FSC SafetyGate and DME 0x12 protection are strictly enforced.", extra={"blocked_by_safety": True})
        if lc in ("writevcmmaster", "-writevcmmaster", "writevcmbackup", "-writevcmbackup") or any(
            fl in ("-writevcmmaster", "-writevcmbackup") for fl in extra_flags_lower
        ):
            return err_response(
                "ERR_SAFETY_BLOCKED",
                "Use esys_read_vcm or esys_fa_edit for VCM Master/Backup writes so VIN, PSdZ FA validation, SVT_soll topology, and I-Step checks are enforced.",
                extra={"blocked_by_safety": True},
            )

        disallowed_secondary_cmds = (
            (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
            | SERVER_BATCH_COMMANDS
            | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        secondary_hits = [fl for fl in extra_flags_lower if fl in disallowed_secondary_cmds]
        if secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Secondary E-Sys batch/server command flag(s) {secondary_hits} are blocked in extra_args; invoke each command via its dedicated tool or primary batch_command.",
                extra={"blocked_by_safety": True, "blocked_flags": secondary_hits},
            )
        # Fail-closed allowlist of benign auxiliary option flags permitted on read-only E-Sys batch commands.
        # Any other flag in extra_args (e.g. -code, -write*, -clear*, -set, unknown flags) is treated as mutating!
        ro_lower = {c.lower() for c in READ_ONLY_BATCH_COMMANDS}
        safe_ro_aux_flags = SAFE_AUX_PARAM_FLAGS

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if lc == "server_start":
            res = esys_cli.start_batch_server(dry_run=dry_run)
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_start", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        def _esys_server_process_confirmed_absent() -> tuple[bool, dict[str, Any]]:
            ext = arbiter.external_bus_state()
            if ext.get("state") != "clear":
                return False, ext
            return True, ext

        if lc == "server_reset_lock":
            # Never blindly clear persistent E-Sys server lock while Batch Server may still hold a live gateway session!
            if dry_run:
                chk = esys_cli.run_batch(["-check"], use_server=True, dry_run=True, timeout_s=30)
                return _json({
                    "ok": bool(chk.get("ok")),
                    "dry_run": True,
                    "esys_server_connection_open": bool(arbiter.status().get("esys_server_connection_open")),
                    "note": "Call with dry_run=False to verify E-Sys Batch Server is closed (or close its connection) before releasing the lock.",
                    "check_preview": chk,
                })
            with arbiter.acquire("esys", "esys_server_reset_lock", use_esys_server=True):
                chk = esys_cli.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=30)
                if chk.get("exit_code") == 3:
                    # Exit code 3 means CANNOT_CONNECT_TO_SERVER; only clear lock if E-Sys process is verified absent!
                    absent, ext_st = _esys_server_process_confirmed_absent()
                    if not absent:
                        safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": False, "reason": "exit_code_3_but_esys_still_running", "external": ext_st})
                        return err_response(
                            "ERR_ESYS_SERVER_STILL_OPEN",
                            "Refusing to clear persistent E-Sys bus lock on exit_code=3 (cannot connect to Batch Server): "
                            "an E-Sys process is still running or could not be verified absent, so it may still hold the vehicle connection.",
                            extra={"esys_server_connection_open": True, "server_check": chk, "external_bus_state": ext_st},
                        )
                    if not arbiter.set_esys_server_connection(False):
                        return err_response(
                            "ERR_STATE_PERSIST_FAILED",
                            "Verified E-Sys server absent, but failed to persist cleared session state to disk.",
                            extra={"esys_server_connection_open": True, "server_check": chk},
                        )
                    safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": True, "server_stopped": True})
                    return _json({
                        "ok": True,
                        "esys_server_connection_open": False,
                        "server_check": chk,
                        "external_bus_state": ext_st,
                        "note": "Verified E-Sys Batch Server is not running (exit_code=3 and no E-Sys process detected); cleared persistent bus lock.",
                    })
                close_res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                can_clear = bool(close_res.get("ok"))
                if not can_clear and close_res.get("exit_code") == 3:
                    absent2, _ = _esys_server_process_confirmed_absent()
                    can_clear = absent2
                if can_clear:
                    if not arbiter.set_esys_server_connection(False):
                        return err_response(
                            "ERR_STATE_PERSIST_FAILED",
                            "Closed E-Sys Batch Server connection, but failed to persist cleared session state to disk.",
                            extra={"esys_server_connection_open": True, "server_check": chk, "close_connection": close_res},
                        )
                    safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": True, "closed_live_connection": True})
                    return _json({
                        "ok": True,
                        "esys_server_connection_open": False,
                        "server_check": chk,
                        "close_connection": close_res,
                        "note": "Closed active E-Sys Batch Server connection and cleared persistent bus lock.",
                    })
                safety.write_audit("esys_ecu_advanced", {"cmd": "server_reset_lock", "ok": False, "reason": "closeconnection_failed"})
                return err_response(
                    "ERR_ESYS_SERVER_STILL_OPEN",
                    "Refusing to clear persistent E-Sys bus lock: Batch Server is still running and -closeconnection failed. "
                    "Close or stop the E-Sys Batch Server before releasing the bus.",
                    extra={"esys_server_connection_open": True, "server_check": chk, "close_connection": close_res},
                )
        if lc == "server_check":
            # Snapshot session generation BEFORE running -check/process scan so a concurrent server_open can NEVER be clobbered!
            gen_before = arbiter.get_esys_server_session_generation()
            res = esys_cli.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=30)
            if res.get("exit_code") == 3:
                absent, _ = _esys_server_process_confirmed_absent()
                if absent:
                    arbiter.set_esys_server_connection(False, expected_generation=gen_before)
            return _json(res)
        if lc == "server_stop":
            if dry_run:
                res = esys_cli.run_batch(["-stop"], use_server=True, dry_run=True, timeout_s=30)
            else:
                with arbiter.acquire("esys", "esys_server_stop", use_esys_server=True):
                    res = esys_cli.run_batch(["-stop"], use_server=True, dry_run=False, timeout_s=30)
                    should_clear = bool(res.get("ok"))
                    if not should_clear and res.get("exit_code") == 3:
                        absent, _ = _esys_server_process_confirmed_absent()
                        should_clear = absent
                    if should_clear:
                        if not arbiter.set_esys_server_connection(False):
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                "E-Sys server stop completed, but failed to persist cleared session state to disk.",
                                extra={"execution": res, "esys_server_connection_open": True},
                            )
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_stop", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc == "server_close":
            if dry_run:
                res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=True, timeout_s=30)
            else:
                with arbiter.acquire("esys", "esys_server_close", use_esys_server=True):
                    res = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                    should_clear = bool(res.get("ok"))
                    if not should_clear and res.get("exit_code") == 3:
                        absent, _ = _esys_server_process_confirmed_absent()
                        should_clear = absent
                    if should_clear:
                        if not arbiter.set_esys_server_connection(False):
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                "E-Sys server -closeconnection succeeded, but failed to persist cleared session state to disk; bus lock remains active.",
                                extra={"execution": res, "esys_server_connection_open": True},
                            )
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_close", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc == "server_abort_tal":
            srv_sess = arbiter.get_esys_server_session()
            if not srv_sess:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "No active E-Sys Batch Server session is tracked by arbiter; refusing to send global -aborttalexecution against an untracked/external session.",
                    extra={"blocked_by_safety": True},
                )
            sess_vin = str(srv_sess.get("vin") or "").strip().upper()
            sess_ip = str(srv_sess.get("target_ip") or "").strip()
            req_vin = (eff_vin or "").strip().upper()
            req_ip = (eff_ip or "").strip()
            if sess_vin and req_vin and sess_vin != req_vin:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Active E-Sys Batch Server session is bound to VIN '{sess_vin}', cannot abort TAL for VIN '{req_vin}'.",
                    extra={"blocked_by_safety": True, "session_vin": sess_vin, "requested_vin": req_vin},
                )
            if sess_ip and req_ip and sess_ip.lower() != req_ip.lower():
                return err_response(
                    "ERR_TARGET_MISMATCH",
                    f"Active E-Sys Batch Server session is bound to IP '{sess_ip}', cannot abort TAL for IP '{req_ip}'.",
                    extra={"blocked_by_safety": True, "session_ip": sess_ip, "requested_ip": req_ip},
                )
            if not sess_vin and req_vin:
                # Session is IP-only: refuse unverified VIN targeting unless caller also matched the exact session IP (and no conflicting VIN)
                if not sess_ip or not req_ip or req_ip.lower() != sess_ip.lower():
                    return err_response(
                        "ERR_TARGET_MISMATCH",
                        f"Active E-Sys Batch Server session is IP-only (IP='{sess_ip}', VIN unbound); pass exact matching enet_ip='{sess_ip}' without an unrelated VIN/IP to abort.",
                        extra={"blocked_by_safety": True, "session_ip": sess_ip, "requested_vin": req_vin, "requested_ip": req_ip},
                    )
            bound_vin = sess_vin or req_vin
            bound_ip = sess_ip or req_ip
            post_abort_steps = [
                "Keep stabilized power supply connected — do NOT switch off ignition until ECU states are verified.",
                "Run esys_read_vcm(mode='psdz_live') to inspect SVT_ist and verify no ECU is left in Bootloader/Programming mode (missing SWFL/CAFD).",
                "Run vehicle_health_report() / FS_LESEN across affected ECUs to inspect stored faults before any retry or recovery TAL.",
            ]

            def _abort_dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
                r = esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=True, timeout_s=30, log_prefix="abort_tal")
                return {
                    "ok": bool(r.get("ok")),
                    "emergency_abort": True,
                    "warning": "Emergency TAL abort interrupts an active flashing/coding transaction and may leave an ECU in bootloader mode.",
                    "next_step": f"Re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}' to confirm emergency TAL abort.",
                    "post_abort_verification_steps": post_abort_steps,
                    "execution": r,
                }

            def _abort_live(_ctx: ResolvedExecutionContext, _pf: Any, _grant: LiveExecutionGrant) -> dict[str, Any]:
                r = esys_cli.run_batch(["-aborttalexecution"], use_server=True, dry_run=False, timeout_s=30, log_prefix="abort_tal")
                out_a: dict[str, Any] = {
                    "ok": bool(r.get("ok")),
                    "emergency_abort": True,
                    "requires_ecu_state_verification": True,
                    "post_abort_verification_steps": post_abort_steps,
                    "execution": r,
                }
                if not r.get("ok"):
                    # Deterministic exit_code=3 ("Cannot connect to E-Sys batch server") means the abort never reached the server:
                    # do NOT spuriously latch the bus as UNKNOWN unless execution_state is already UNKNOWN or process was left running!
                    if (
                        r.get("exit_code") == 3
                        and str(r.get("execution_state") or "").upper() != "UNKNOWN"
                        and not r.get("process_left_running")
                    ):
                        out_a["error_code"] = "ERR_ESYS_SERVER_UNAVAILABLE"
                        out_a["error"] = "E-Sys Batch Server is not reachable (exit_code=3); abort command did not reach the server."
                    else:
                        out_a["execution_state"] = "UNKNOWN"
                        out_a["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                        out_a["error"] = "Emergency TAL abort failed — execution state is UNKNOWN; verify ECU state before any further bus operation."
                return out_a

            abort_spec = GuardedPlanSpec(
                audit_event="esys_server_abort_tal",
                op="server_abort_tal",
                risk="flash",
                bus_owner="esys",
                bus_operation="esys_server_abort_tal",
                vin=bound_vin,
                interface=interface,
                enet_ip=bound_ip,
                use_server=True,
                confirm_vehicle_stationary_pn_brake=False,
                emergency_abort=True,
                require_rpm=False,
                require_measured_telemetry=False,
                extra_plan_fields={"esys_server_session_open": True, "session_ip": sess_ip, "session_vin": sess_vin},
                blocked_message="SafetyGate blocked emergency TAL abort.",
            )
            return _json(
                orch.execute_guarded(
                    abort_spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_abort_dry,
                    live_fn=_abort_live,
                )
            )
        if lc == "server_open":
            # Never open an unbound AUTODETECT persistent E-Sys server session without explicit VIN or gateway IP!
            eff_vin_clean = (eff_vin or "").strip().upper()
            eff_ip_clean = (eff_ip or "").strip()
            if eff_vin_clean == "AUTODETECT" or (not eff_vin_clean and not eff_ip_clean):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "server_open requires an explicit vehicle VIN or gateway IP (unbound AUTODETECT sessions are blocked to prevent cross-vehicle routing).",
                    extra={"blocked_by_safety": True},
                )
            conn_cfg = esys_cli.write_connection_config(
                project=eff_proj, vehicle_info=eff_vinfo, interface=interface,
                enet_ip=eff_ip_clean, vin=eff_vin_clean, require_explicit_target=True,
            )
            if dry_run:
                res = esys_cli.run_batch(["-openconnection", str(conn_cfg)], use_server=True, dry_run=True, timeout_s=60, mutating=False)
            else:
                with arbiter.acquire("esys", "esys_server_open", interface=interface, target_ip=eff_ip_clean, vin=eff_vin_clean, use_esys_server=True):
                    if hasattr(ista_net, "release_enet_session"):
                        try:
                            ista_net.release_enet_session()
                        except Exception:
                            pass
                    res = esys_cli.run_batch(["-openconnection", str(conn_cfg)], use_server=True, dry_run=False, timeout_s=60, mutating=False)
                    lt_so = _latch_if_unresolved(
                        res,
                        owner="esys",
                        operation="esys_server_open",
                        default_proc="E-Sys.exe",
                        vin_hint=eff_vin_clean,
                    )
                    if lt_so is not None:
                        res["ok"] = False
                        res["execution_state"] = "UNKNOWN"
                        res.setdefault("error_code", "ERR_EXECUTION_STATE_UNKNOWN")
                    elif res.get("ok"):
                        persist_ok = False
                        persist_err_msg = ""
                        try:
                            persist_ok = bool(
                                arbiter.set_esys_server_connection(
                                    True,
                                    vin=eff_vin_clean,
                                    target_ip=eff_ip_clean,
                                    interface=interface,
                                    project=eff_proj,
                                )
                            )
                        except BaseException as persist_exc:
                            persist_ok = False
                            persist_err_msg = f"{type(persist_exc).__name__}: {persist_exc}"
                        if not persist_ok:
                            # Immediately close the just-opened E-Sys Batch Server connection so no other MCP process can collide on the bus!
                            rollback_close: dict[str, Any] = {}
                            try:
                                rollback_close = esys_cli.run_batch(["-closeconnection"], use_server=True, dry_run=False, timeout_s=30)
                            except Exception as close_exc:
                                rollback_close = {"ok": False, "error": f"{type(close_exc).__name__}: {close_exc}"}
                            if not rollback_close.get("ok"):
                                arbiter.mark_unresolved_operation(
                                    operation="esys_server_open_rollback",
                                    owner="esys",
                                    process_name="E-Sys.exe",
                                    vin=eff_vin_clean,
                                    error_code="ERR_STATE_PERSIST_FAILED",
                                    reason=(
                                        f"Failed to persist open E-Sys session ({persist_err_msg}) AND rollback -closeconnection failed; "
                                        "bus latched fail-closed."
                                    ),
                                )
                            return err_response(
                                "ERR_STATE_PERSIST_FAILED",
                                f"E-Sys server opened a connection, but failed to persist session lock to disk ({persist_err_msg or 'write failed'}); "
                                f"attempted immediate rollback -closeconnection (ok={bool(rollback_close.get('ok'))}).",
                                extra={
                                    "execution": res,
                                    "rollback_close": rollback_close,
                                    "connection_config": str(conn_cfg),
                                },
                            )
            res["connection_config"] = str(conn_cfg)
            safety.write_audit("esys_ecu_advanced", {"cmd": "server_open", "dry_run": dry_run, "ok": res.get("ok"), "vin": eff_vin_clean, "ip": eff_ip_clean})
            return _json(res)
        if lc == "compare_cvn":
            sm_clean = svt_mode.strip().lower().lstrip("-")
            if sm_clean not in ("svtecu", "svtvcmist", "svtvcmsoll", "svt"):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"Invalid svt_mode '{svt_mode}' for compare_cvn. Allowed: 'svtecu', 'svtvcmist', 'svtvcmsoll', 'svt'.",
                    extra={"blocked_by_safety": True},
                )
            if sm_clean == "svt":
                if not svt_xml_path:
                    return err_response("ERR_INVALID_INPUT", "svt_xml_path required when svt_mode='svt'")
                if str(svt_xml_path).strip().startswith("-"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}")
                if not Path(svt_xml_path).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
            if fa_xml_path:
                if str(fa_xml_path).strip().startswith("-"):
                    return err_response("ERR_INVALID_INPUT", f"Invalid fa_xml_path (leading '-' rejected): {fa_xml_path!r}")
                if not Path(fa_xml_path).is_file():
                    return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
            norm_cvn_ecus: list[str] = []
            if ecu_list:
                for raw_e in ecu_list:
                    tok = str(raw_e or "").strip()
                    # E-Sys 25.10 ObdCvnLogic.filterEcus() matches -sg entries against ECU BaseVariant names (e.g. ZGW, DME, BDC_BODY), NOT hex addresses!
                    if not tok or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,31}", tok):
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Invalid ECU base variant name in ecu_list: {raw_e!r}. E-Sys -comparecvn -sg expects BMW ECU base variant names (e.g. 'ZGW', 'DME', 'DDE', 'BDC_BODY'), not hex diagnostic addresses.",
                        )
                    norm_cvn_ecus.append(tok.upper())
            trace_dir = cfg.paths.exports_dir / f"cvn_{unique_tag()}"
            trace_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg_cvn: Path | None = None
            mode_flag = f"-{sm_clean}"
            args = ["-comparecvn"]
            if not use_server:
                conn_cfg_cvn = esys_cli.write_connection_config(project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin)
                args += ["-connection", str(conn_cfg_cvn)]
            if mode_flag == "-svt":
                args += ["-svt", svt_xml_path]
            else:
                args.append(mode_flag)
            args += ["-trace", str(trace_dir), "-xmlreport"]
            if fa_xml_path:
                args += ["-fa", fa_xml_path]
            if norm_cvn_ecus:
                args += ["-sg", ",".join(norm_cvn_ecus)]
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_compare_cvn",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False),
                )
            res["trace_dir"] = str(trace_dir)
            if conn_cfg_cvn is not None:
                res["connection_config"] = str(conn_cfg_cvn)
            return _json(res)
        if lc == "cvn_calc":
            if "-connection" in extra_flags_lower:
                return err_response("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline cvn_calc.", extra={"blocked_by_safety": True})
            if any(f not in safe_ro_aux_flags for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", "Non-allowlisted batch flags cannot be injected via extra_args into cvn_calc.", extra={"blocked_by_safety": True})
            out_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
            if out_err:
                return err_response("ERR_INVALID_INPUT", out_err)
            if not fa_xml_path:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path required for cvn_calc")
            if str(fa_xml_path).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", f"Invalid fa_xml_path (leading '-' rejected): {fa_xml_path!r}")
            if not Path(fa_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}")
            out_cvn = cfg.paths.exports_dir / f"cvn_calc_{unique_tag()}.xml"
            args = ["-cvncalculation", fa_xml_path, "-out", str(out_cvn)] + extras
            if use_server and not dry_run:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_cvn_calc",
                    use_esys_server=True,
                    fn=lambda: esys_cli.run_batch(args, use_server=True, dry_run=False),
                )
            else:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run)
            res["out_file"] = str(out_cvn)
            return _json(res)

        cmd = raw_cmd if raw_cmd.startswith("-") else f"-{raw_cmd}"
        cmd_lower = cmd.lower()

        # Mandatory strict allowlist against official ESYS_BATCH_CATALOG (blocks arbitrary uncataloged flags!)
        if cmd_lower not in ALLOWED_BATCH_COMMANDS:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Batch command '{cmd}' is not in the official ESYS_BATCH_CATALOG allowlist (use server_* commands for E-Sys Batch Server management).",
                extra={"blocked_by_safety": True, "command": cmd},
            )

        out_arg_err = _validate_batch_output_args(extras, cfg.paths.exports_dir, cmd_lower=cmd_lower)
        if out_arg_err:
            return err_response("ERR_INVALID_INPUT", out_arg_err)

        if cmd_lower == "-properties":
            is_read_only = bool(extra_flags_lower) and all(f in ("-list", "-get", "-info", "-help", "-key") for f in extra_flags_lower)
        else:
            is_read_only = (cmd_lower in ro_lower) and all(f in safe_ro_aux_flags for f in extra_flags_lower)

        sec_lower = {c.lower() for c in SECURITY_LIFECYCLE_BATCH_COMMANDS}
        flash_lower = {c.lower() for c in FLASH_BATCH_COMMANDS}
        is_sec_cmd = cmd_lower in sec_lower or any(f in sec_lower for f in extra_flags_lower)
        is_flash_cmd = cmd_lower in flash_lower or any(f in flash_lower for f in extra_flags_lower)
        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}
        should_attach_conn = (cmd_lower not in no_conn_lower) if attach_connection_config is None else attach_connection_config

        if not is_read_only:
            if ecu_list:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "ecu_list is ONLY used by compare_cvn and is NOT forwarded to generic mutating E-Sys batch commands "
                    "(passing ecu_list here would silently run vehicle-wide). Specify the exact E-Sys CLI ECU scoping flag in "
                    "extra_args instead (e.g. ['-diagaddress', '0x50'] or ['-sg', '0x50']).",
                    extra={"blocked_by_safety": True},
                )
            if "-connection" in extra_flags_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom '-connection' in extra_args is blocked for mutating E-Sys commands to prevent target/VIN redirect bypass. Pass interface/enet_ip/vin parameters instead.",
                    extra={"blocked_by_safety": True},
                )
            if not should_attach_conn and not use_server and cmd_lower not in no_conn_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"attach_connection_config=False is blocked for mutating E-Sys command '{cmd}' when use_server=False: "
                    "mutating commands MUST be bound to a verified connection.properties (or an explicit E-Sys server session).",
                    extra={"blocked_by_safety": True},
                )
            risk: OperationRisk = "security_lifecycle" if is_sec_cmd else ("flash" if is_flash_cmd else "coding")
            protected_dmes = _protected_dme_addrs(cfg)
            # Strict allowlist of mutating E-Sys 25.10 commands verified in doc/batch_instructions.html
            # to actually scope execution via -diagaddress (and ONLY when -svt is NOT also passed!).
            # All other mutating/lifecycle commands operate vehicle-wide or per-SVT/tokenset -> protect DME 0x12/0x13!
            ecu_scoped_allowlist = {"-deletesecuretoken", "-clearsecuretoken"}
            has_svt_flag = "-svt" in extra_flags_lower
            explicit_targets: list[str] = []
            has_unparseable_diag_tok = False
            idx_e = 0
            while idx_e < len(extras):
                flag_low = str(extras[idx_e] or "").strip().lower()
                if flag_low == "-diagaddress":
                    if idx_e + 1 >= len(extras):
                        has_unparseable_diag_tok = True
                        idx_e += 1
                        continue
                    raw_da_val = str(extras[idx_e + 1] or "").strip()
                    sub_toks = [t for t in re.split(r"[,;=:\s]+", raw_da_val) if t]
                    if not sub_toks:
                        has_unparseable_diag_tok = True
                    for sub_tok in sub_toks:
                        nt = normalize_ecu_hex(sub_tok)
                        if not nt:
                            has_unparseable_diag_tok = True
                        elif nt not in explicit_targets:
                            explicit_targets.append(nt)
                    idx_e += 2
                else:
                    idx_e += 1
            if cmd_lower not in ecu_scoped_allowlist or has_svt_flag or has_unparseable_diag_tok or not explicit_targets:
                inferred_targets: list[str] = list(protected_dmes)
            else:
                inferred_targets = list(explicit_targets)
            for raw_tok in (str(a) for a in extras):
                for sub_tok in re.split(r"[,;=:\s]+", str(raw_tok or "")):
                    norm_t = normalize_ecu_hex(sub_tok)
                    if norm_t in protected_dmes and norm_t not in inferred_targets:
                        inferred_targets.append(norm_t)

            esys_run_cwd = cfg.paths.esys_home / "lib" / "environment"
            adv_artifacts = _collect_existing_artifact_paths(
                extras,
                inspect_all_text=(cmd_lower in no_conn_lower),
                base_dir=esys_run_cwd,
                extra_base_dirs=(cfg.paths.esys_home,),
                cmd_lower=cmd_lower,
            )
            if fa_xml_path and Path(fa_xml_path).exists():
                adv_artifacts["fa_xml"] = fa_xml_path
            if svt_xml_path and Path(svt_xml_path).exists():
                adv_artifacts["svt_xml"] = svt_xml_path

            _adv_dry, _adv_live = _build_guarded_esys_batch_callbacks(
                cmd=cmd,
                extras=extras,
                no_conn_lower=no_conn_lower,
                should_attach_conn=should_attach_conn,
                use_server=use_server,
                log_prefix="esys_adv",
                secure_diagnostics=False,
            )

            spec = GuardedPlanSpec(
                audit_event="esys_ecu_advanced",
                op=cmd_lower,
                risk=risk,
                bus_owner="esys",
                bus_operation=f"esys_adv_{cmd}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=inferred_targets,
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=adv_artifacts,
                extra_plan_fields={
                    "extra_args": extras,
                    "ecu_list": list(ecu_list or []),
                    "attach_connection_config": should_attach_conn,
                },
                blocked_message=f"SafetyGate blocked '{cmd}' (risk={risk}).",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_adv_dry,
                    live_fn=_adv_live,
                )
            )

        if "-connection" in extra_flags_lower:
            prop_err = _validate_properties_target_binding(
                extras,
                expected_vin=eff_vin,
                expected_ip=eff_ip,
                expected_port=_default_psdz_port(interface),
                base_dir=cfg.paths.esys_home / "lib" / "environment",
                extra_base_dirs=(cfg.paths.esys_home,),
                require_bound_target=bool(eff_ip or eff_vin),
            )
            if prop_err:
                return err_response("ERR_SAFETY_BLOCKED", prop_err, extra={"blocked_by_safety": True})

        is_live_vehicle_ro = cmd_lower not in no_conn_lower
        if is_live_vehicle_ro and not should_attach_conn and not use_server and "-connection" not in extra_flags_lower:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"attach_connection_config=False is blocked for live read-only E-Sys command '{cmd}' when use_server=False and no -connection is given "
                "(prevents unbound default connection outside bus/target verification).",
                extra={"blocked_by_safety": True},
            )

        args = [cmd] + extras
        conn_cfg_str = ""
        if should_attach_conn and not use_server and "-connection" not in extra_flags_lower:
            conn_cfg = esys_cli.write_connection_config(
                project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin
            )
            conn_cfg_str = str(conn_cfg)
            args += ["-connection", conn_cfg_str]

        if not dry_run and (is_live_vehicle_ro or should_attach_conn or "-connection" in extra_flags_lower or use_server):
            res = orch.execute_readonly(
                owner="esys",
                operation=f"esys_adv_{cmd}",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=use_server,
                fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix="esys_adv"),
            )
        else:
            res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run, log_prefix="esys_adv")
        if conn_cfg_str:
            res["connection_config"] = conn_cfg_str
        safety.write_audit("esys_ecu_advanced", {"cmd": cmd, "dry_run": dry_run, "ok": res.get("ok")})
        return _json(res)

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_secure_diagnostics(
        action: str = "status",
        operation: str = "",
        sections: list[str] | None = None,
        diag_addrs: list[str] | None = None,
        extra_args: list[str] | None = None,
        perform_auth_service29: bool = True,
        unlock_gateway: bool = False,
        tls_allowed: bool = True,
        secure_diagnostics_connection: bool = True,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        fa_xml_path: str = "",
        svt_ist_xml_path: str = "",
        svt_soll_xml_path: str = "",
        tal_xml_path: str = "",
        ecu_uids: list[str] | None = None,
        kds_id: str = "",
        kds_sp25: bool = False,
        out_token_file: str = "",
        allow_dme_flash: bool = False,
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """First-class BMW Secure Diagnostics manager (PSdZ 4.62 + E-Sys 25.10 + offline SFA Token descriptions): `action='describe_sfa'` (offline SFA Feature ID lookup); `action='status'` (SecOC, IPsec, MACsec, ACL, SFA with human-readable descriptions, ECU modes/UIDs, CA certs, Service 29); `action='kds_check'` (read-only PSdZ KDS component protection/refurbish check); `action='token_request'` (legal offline ProgrammingTokenManagement request export); `action='batch_read'`; `action='lifecycle'` (guarded `security_lifecycle` operations requiring >=13.2V, live measured telemetry, DME protection, Golden Backup & `confirm_plan_hash`)."""
        act = (action or "status").strip().lower()
        if act == "describe_sfa":
            if operation and operation.strip():
                return _json({"ok": True, "action": "describe_sfa", "sfa": lookup_sfa_description(operation)})
            return _json({"ok": True, "action": "describe_sfa", "count": len(SFA_TOKEN_DESCRIPTIONS), "sfa_descriptions": SFA_TOKEN_DESCRIPTIONS})

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if act == "kds_check":
            kds_p = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                sp25=kds_sp25,
                quick_check=True,
            )
            if kds_id:
                kds_p["kds_id"] = kds_id
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "kds_check",
                    "live_executed": False,
                    "params": kds_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ KDS component protection check against the vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_kds_check",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_kds_check", kds_p, timeout_s=120.0),
            )
            safety.write_audit("esys_secure_diagnostics", {"action": "kds_check", "vin": eff_vin, "ok": res.get("ok")})
            return _bounded(res, prefix="kds_check")

        if act == "token_request":
            exports_root = cfg.paths.exports_dir.resolve()
            if out_token_file:
                try:
                    out_tok = str(_resolve_safe_export_path(out_token_file, exports_root, allowed_exts={".json", ".xml", ".txt", ".bin"}))
                except ValueError as ve:
                    return err_response("ERR_INVALID_INPUT", str(ve))
            else:
                out_tok = str(exports_root / f"prog_token_req_{unique_tag()}.json")
            Path(out_tok).parent.mkdir(parents=True, exist_ok=True)
            if ecu_uids:
                res = esys_java.call(
                    "live_programming_token_request",
                    {"mode": "protection_token_offline", "ecu_uids": ecu_uids, "out_file": out_tok},
                    timeout_s=60.0,
                )
                return _json(res)
            if not (eff_vin and tal_xml_path and svt_ist_xml_path and svt_soll_xml_path):
                return err_response(
                    "ERR_INVALID_INPUT",
                    "Provide ecu_uids (for offline protection_token_offline) OR vin + tal_xml_path + svt_ist_xml_path + svt_soll_xml_path (for live programming_tokens).",
                )
            tok_p = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                mode="programming_tokens",
                tal_file=tal_xml_path,
                svt_ist_file=svt_ist_xml_path,
                svt_soll_file=svt_soll_xml_path,
                out_file=out_tok,
            )
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "token_request",
                    "live_executed": False,
                    "params": tok_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ programming token request against the vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_prog_token_req",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_programming_token_request", tok_p, timeout_s=120.0),
            )
            return _bounded(res, prefix="token_request")

        if act == "status":
            if unlock_gateway:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "unlock_gateway=True is a privileged gateway state-changing action and is NOT permitted in read-only action='status'. Use action='lifecycle', operation='unlock_gateway' with full SafetyGate preflight.",
                    extra={"blocked_by_safety": True},
                )
            if perform_auth_service29 and not is_valid_vin(eff_vin):
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    "perform_auth_service29=True performs live Service 29 authentication on the vehicle and requires a verified 17-character VIN "
                    "(run vehicle_connect first, pass explicit vin=..., or set perform_auth_service29=False for passive read-only status).",
                )
            params = _build_psdz_live_params(
                interface=interface,
                enet_ip=eff_ip,
                project=eff_proj,
                vehicle_info=eff_vinfo,
                vin=eff_vin,
                tls_allowed=tls_allowed,
                perform_auth_service29=perform_auth_service29,
                unlock_gateway=False,
            )
            if sections:
                params["sections"] = sections
            if diag_addrs:
                params["diag_addrs"] = diag_addrs
            if perform_auth_service29:
                # UDS 0x29 authentication mutates live diagnostic session auth state (#67):
                # ALWAYS route through ExecutionOrchestrator.execute_guarded (external_bus_state, confirm_plan_hash, telemetry/standstill)!
                def _auth29_params(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p29 = _build_psdz_live_params(
                        interface=ctx.interface,
                        enet_ip=ctx.enet_ip,
                        project=ctx.project,
                        vehicle_info=ctx.vehicle_info,
                        vin=ctx.vin,
                        tls_allowed=tls_allowed,
                        perform_auth_service29=True,
                        unlock_gateway=False,
                    )
                    if sections:
                        p29["sections"] = sections
                    if diag_addrs:
                        p29["diag_addrs"] = diag_addrs
                    return p29

                def _auth29_live(ctx: ResolvedExecutionContext, _pf: Any, _grant: LiveExecutionGrant) -> dict[str, Any]:
                    r29 = esys_java.call("live_secure_diagnostics", _auth29_params(ctx), timeout_s=120.0, mutating=True)
                    enrich_sfa_output(r29)
                    return r29

                auth29_spec = GuardedPlanSpec(
                    audit_event="esys_secure_diagnostics",
                    op="secure_diag_status_auth29",
                    risk="service_actuation",
                    bus_owner="esys",
                    bus_operation="esys_secdiag_auth29",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=project,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    use_server=False,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    extra_plan_fields={
                        "action": "status",
                        "perform_auth_service29": True,
                        "tls_allowed": tls_allowed,
                        "sections": list(sections or []),
                        "diag_addrs": list(diag_addrs or []),
                    },
                    blocked_message="SafetyGate blocked UDS Service 29 authenticated secure diagnostics status.",
                )
                return _bounded(
                    orch.execute_guarded(
                        auth29_spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda ctx, _pf: {
                            "ok": True,
                            "action": "status",
                            "live_executed": False,
                            "would_perform_auth_service29": True,
                            "params": _auth29_params(ctx),
                        },
                        live_fn=_auth29_live,
                    ),
                    prefix="secure_diag",
                )
            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "action": "status",
                    "live_executed": False,
                    "params": params,
                    "note": "Dry-run preview for read-only secure diagnostics status. Pass dry_run=False to query the live vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_secure_diagnostics_status",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call("live_secure_diagnostics", params, timeout_s=120.0),
            )
            enrich_sfa_output(res)
            safety.write_audit("esys_secure_diagnostics", {"action": "status", "vin": eff_vin, "ok": res.get("ok")})
            return _bounded(res, prefix="secure_diag")

        ro_map: dict[str, str] = {
            "read_secoc_state": "-readSecOCState",
            "read_secoc_details": "-readSecOCDetails",
            "get_secoc_counter": "-getSecOCCounter",
            "get_secoc_master_counter": "-getSecOCMasterCounter",
            "read_ipsec_status": "-readIPsecStatus",
            "read_ipsec_bitmask": "-readIpsecBitmask",
            "check_cert": "-checkCERT",
            "check_persistent_cert": "-checkPersistentCert",
            "read_cert": "-readCERT",
            "read_lcs": "-readLcs",
            "read_acl": "-readAcl",
            "read_basic_security_features": "-readBasicSecurityFeatures",
            "discover_all_feature_status": "-discoverAllFeatureStatus",
            "verify_secure_tokens": "-verifySecureTokens",
            "verify_secure_tokens_vehicle": "-verifySecureTokensVehicle",
            "read_token_import_status": "-readSecureTokenImportStatus",
            "print_public_key": "-printPublicKey",
            "print_client_cert_expiry": "-printClientCertificateExpirationDate",
            "get_tls_certificates": "-getTLSCertificates",
            "is_token_for_secure_flash_required": "-isTokenForSecureFlashRequired",
        }
        lifecycle_map: dict[str, str] = {
            "set_secoc_counter": "-setSecOCCounter",
            "set_secoc_master_counter": "-setSecOCMasterCounter",
            "activate_secoc": "-activateSecOC",
            "deactivate_secoc": "-deactivateSecOC",
            "write_ipsec_bitmask": "-writeIpsecBitmask",
            "generate_write_ipsec_bitmask": "-generateWriteIpsecBitmask",
            "activate_ipsec": "-activateIPsec",
            "deactivate_ipsec": "-deactivateIPsec",
            "lock_ipsec": "-lockIPsec",
            "activate_macsec": "-activateMACsec",
            "deactivate_macsec": "-deactivateMACsec",
            "lock_macsec": "-lockMACsec",
            "cert_execution": "-certexecution",
            "write_bindings": "-writeBindings",
            "generate_csr": "-generateCSR",
            "write_csr_to_file": "-writeCsrToFile",
            "delete_cert": "-deleteCert",
            "delete_cert_keys": "-deleteCertKeys",
            "delete_cert_timestamps": "-deleteCertTimestamps",
            "import_client_cert": "-importClientCertificate",
            "import_service29_cert": "-importService29Cert",
            "import_swl_sec_cert": "-importSwlSecCertificate",
            "write_secure_tokens": "-writeSecureTokens",
            "delete_secure_token": "-deleteSecureToken",
            "clear_secure_token": "-clearSecureToken",
            "switch_ecu_mode_field": "-switchEcuModeField",
            "switch_ecu_mode": "-switchEcuMode",
            "set_lcs": "-setLcs",
            "write_lcs_token": "-writeLcsToken",
            "activate_acl": "-activateAcl",
            "deactivate_acl": "-deactivateAcl",
            "auth_sfa": "-authenticationSfa",
            "remove_auth_sfa": "-removeAuthenticationSfa",
            "auth_coding": "-authenticationCoding",
        }

        if act == "list_operations":
            return _json({
                "ok": True,
                "live_status_sections": ["secoc", "ipsec", "macsec", "acl", "features", "token_import", "ecu_uid", "cert_ca", "ecu_mode", "sfa"],
                "batch_read_operations": sorted(ro_map),
                "lifecycle_operations": sorted(list(lifecycle_map) + ["unlock_gateway"]),
            })

        op_key = (operation or "").strip().lower()
        extras = list(extra_args or [])
        extra_flags_lower = [a.strip().lower() for a in extras if isinstance(a, str) and a.strip().startswith("-")]
        disallowed_sec_cmds = (
            (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
            | SERVER_BATCH_COMMANDS
            | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
        )
        sec_secondary_hits = [fl for fl in extra_flags_lower if fl in disallowed_sec_cmds]
        if sec_secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Blocked forbidden/secondary E-Sys command flag(s) in extra_args: {sec_secondary_hits}.",
                extra={"blocked_by_safety": True, "blocked_flags": sec_secondary_hits},
            )
        sec_out_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
        if sec_out_err:
            return err_response("ERR_INVALID_INPUT", sec_out_err)

        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}

        if act == "batch_read":
            cmd = ro_map.get(op_key)
            if not cmd:
                return err_response("ERR_INVALID_INPUT", f"Unknown batch_read operation '{operation}'. Valid: {sorted(ro_map)}")
            if any(f not in SAFE_AUX_PARAM_FLAGS for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", "Non-allowlisted flag in batch_read extra_args.", extra={"blocked_by_safety": True})
            if "-connection" in extra_flags_lower:
                prop_err = _validate_properties_target_binding(
                    extras,
                    expected_vin=eff_vin,
                    expected_ip=eff_ip,
                    expected_port=_default_psdz_port(interface),
                    base_dir=cfg.paths.esys_home / "lib" / "environment",
                    extra_base_dirs=(cfg.paths.esys_home,),
                    require_bound_target=bool(eff_ip or eff_vin),
                )
                if prop_err:
                    return err_response("ERR_SAFETY_BLOCKED", prop_err, extra={"blocked_by_safety": True})
            args = [cmd] + extras
            conn_cfg_str = ""
            if cmd.lower() not in no_conn_lower and not use_server and "-connection" not in extra_flags_lower:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    secure_diagnostics=secure_diagnostics_connection,
                )
                conn_cfg_str = str(conn_cfg)
                args += ["-connection", conn_cfg_str]
            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True, log_prefix=f"secdiag_{op_key}", mutating=False)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation=f"esys_secdiag_{op_key}",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(args, use_server=use_server, dry_run=False, log_prefix=f"secdiag_{op_key}", mutating=False),
                )
            if conn_cfg_str:
                res["connection_config"] = conn_cfg_str
            return _json(res)

        if act == "lifecycle":
            if op_key == "unlock_gateway":
                def _gw_unlock_params(ctx: ResolvedExecutionContext) -> dict[str, Any]:
                    p_u = _build_psdz_live_params(
                        interface=ctx.interface,
                        enet_ip=ctx.enet_ip,
                        project=ctx.project,
                        vehicle_info=ctx.vehicle_info,
                        vin=ctx.vin,
                        tls_allowed=tls_allowed,
                        perform_auth_service29=perform_auth_service29,
                        unlock_gateway=True,
                    )
                    if sections:
                        p_u["sections"] = sections
                    if diag_addrs:
                        p_u["diag_addrs"] = diag_addrs
                    return p_u

                gw_spec = GuardedPlanSpec(
                    audit_event="esys_secure_diagnostics",
                    op="secure_lifecycle_unlock_gateway",
                    risk="security_lifecycle",
                    bus_owner="esys",
                    bus_operation="esys_seclife_unlock_gateway",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    project=project,
                    vehicle_info=vehicle_info,
                    fa_xml_for_target=fa_xml_path,
                    use_server=False,
                    # Gateway unlock targets only the central gateway (not DME 0x12/0x13); still enforces full security_lifecycle gate!
                    target_ecus_hex=[],
                    allow_dme_flash=allow_dme_flash,
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    extra_plan_fields={
                        "operation": "unlock_gateway",
                        "tls_allowed": tls_allowed,
                        "perform_auth_service29": perform_auth_service29,
                        "sections": list(sections or []),
                        "diag_addrs": list(diag_addrs or []),
                    },
                    blocked_message="SafetyGate blocked privileged gateway unlock (risk=security_lifecycle).",
                )
                return _bounded(
                    orch.execute_guarded(
                        gw_spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda ctx, _pf: {"ok": True, "operation": "unlock_gateway", "params_preview": _gw_unlock_params(ctx)},
                        live_fn=lambda ctx, _pf, _g: esys_java.call("live_secure_diagnostics", _gw_unlock_params(ctx), timeout_s=120.0, mutating=True),
                    ),
                    prefix="seclife_unlock_gw",
                )

            if "-connection" in extra_flags_lower:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom '-connection' in extra_args is blocked for security_lifecycle operations to prevent target/VIN redirect bypass.",
                    extra={"blocked_by_safety": True},
                )
            cmd = lifecycle_map.get(op_key)
            if not cmd:
                return err_response("ERR_INVALID_INPUT", f"Unknown lifecycle operation '{operation}'. Valid: {sorted(list(lifecycle_map) + ['unlock_gateway'])}")

            esys_life_cwd = cfg.paths.esys_home / "lib" / "environment"
            _life_dry, _life_live = _build_guarded_esys_batch_callbacks(
                cmd=cmd,
                extras=extras,
                no_conn_lower=no_conn_lower,
                should_attach_conn=(cmd.lower() not in no_conn_lower),
                use_server=use_server,
                log_prefix=f"seclife_{op_key}",
                secure_diagnostics=secure_diagnostics_connection,
            )

            life_artifacts = _collect_existing_artifact_paths(
                extras,
                inspect_all_text=(cmd.lower() in no_conn_lower),
                base_dir=esys_life_cwd,
                extra_base_dirs=(cfg.paths.esys_home,),
                cmd_lower=cmd.lower(),
            )
            if fa_xml_path and Path(fa_xml_path).exists():
                life_artifacts["fa_xml"] = fa_xml_path

            life_protected = _protected_dme_addrs(cfg)
            life_scoped_allowlist = {"-deletesecuretoken", "-clearsecuretoken"}
            life_has_svt = any(str(a or "").strip().lower() == "-svt" for a in extras)
            life_explicit_targets: list[str] = []
            life_has_unparseable_diag = False
            idx_l = 0
            while idx_l < len(extras):
                if str(extras[idx_l] or "").strip().lower() == "-diagaddress":
                    if idx_l + 1 >= len(extras):
                        life_has_unparseable_diag = True
                        idx_l += 1
                        continue
                    raw_da_l = str(extras[idx_l + 1] or "").strip()
                    sub_toks_l = [t for t in re.split(r"[,;=:\s]+", raw_da_l) if t]
                    if not sub_toks_l:
                        life_has_unparseable_diag = True
                    for sub_tok in sub_toks_l:
                        nt = normalize_ecu_hex(sub_tok)
                        if not nt:
                            life_has_unparseable_diag = True
                        elif nt not in life_explicit_targets:
                            life_explicit_targets.append(nt)
                    idx_l += 2
                else:
                    idx_l += 1
            life_targets = (
                list(life_explicit_targets)
                if (life_explicit_targets and not life_has_unparseable_diag and cmd.lower() in life_scoped_allowlist and not life_has_svt)
                else list(life_protected)
            )
            for raw_tok in (str(a) for a in extras):
                for sub_tok in re.split(r"[,;=:\s]+", raw_tok):
                    nt = normalize_ecu_hex(sub_tok)
                    if nt in life_protected and nt not in life_targets:
                        life_targets.append(nt)

            spec = GuardedPlanSpec(
                audit_event="esys_secure_diagnostics",
                op=f"secure_lifecycle_{op_key}",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation=f"esys_seclife_{op_key}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=fa_xml_path,
                use_server=use_server,
                target_ecus_hex=life_targets,
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=life_artifacts,
                extra_plan_fields={
                    "cmd": cmd,
                    "operation": op_key,
                    "extra_args": extras,
                    "secure_diagnostics_connection": secure_diagnostics_connection,
                },
                blocked_message=f"SafetyGate blocked security_lifecycle operation '{op_key}'.",
            )
            return _json(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_life_dry,
                    live_fn=_life_live,
                )
            )

        return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: 'status', 'kds_check', 'token_request', 'batch_read', 'lifecycle', 'list_operations'.")
