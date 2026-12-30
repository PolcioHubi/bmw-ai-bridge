"""E-Sys live FDL/FA coding execution and TAL flashing execution tools."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..mcp_helpers import (
    FLASH_VEHICLE_ANN,
    MUTATING_VEHICLE_ANN,
    err_response,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..operation_outcome import StepRecorder, is_stale_refusal, not_sent, with_step_record
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
)
from ..safety import (
    extract_fa_xml_vin,
    is_valid_vin,
    normalize_ecu_hex,
    validate_fa_svt_vin_binding,
)
from ..server_helpers import (
    _protected_dme_addrs,
    _resolve_safe_export_path,
    _stage_ncd_files_for_esys,
    _validate_idr_backup_vin_shared,
    _validate_ncd_files_for_ecu,
)
from ..server_helpers.coding_readback import (
    _count_diff_ncd_changes as _count_diff_ncd_changes,
    evaluate_diff_ncd_result as evaluate_diff_ncd_result,
    capture_vo_targets,
    run_coding_readback_verification,
)
from ..server_helpers.tal_svt_binding import find_missing_swe_files
from ..server_helpers.coding_validation import (
    NcdEcuBinding,
    extract_tal_allowed_categories,
    parse_svt_all_ecus,
    resolve_coding_backup_cafds,
    resolve_ncd_ecu_bindings,
    resolve_ncd_paths_once,
    resolve_svt_ecu_required_cafds,
    validate_tal_xml_content,
)
from ..server_helpers.idr_readiness import check_idr_restore_readiness
from ..server_helpers.idr_restore_sources import check_tal_restore_sources
from ..server_helpers.ncd_staging import (
    VerifiedNcdHandoff,
    build_verified_ncd_handoff,
)
from ..server_helpers.prepared_tal import prepared_coding_tal_path
from ..server_helpers.svt_fa import (
    _check_idr_backup_target_dir_empty,
    _collect_idr_backup_files,
    _publish_idr_manifest_atomic,
    _tal_has_id_backup_step,
)
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam,
    ConfirmPlanHashParam,
    ConfirmStationaryParam,
    DryRunParam,
    EcuDiagHexParam,
    EnetIpParam,
    FaXmlPathParam,
    InterfaceParam,
    ProjectParam,
    RpmParam,
    SvtSollXmlPathParam,
    SvtXmlPathParam,
    TalXmlPathParam,
    UseServerParam,
    VehicleInfoParam,
    VinReqParam,
    VoltageParam,
)


_POST_CODING_SETTLE_S = 1.5


def _finalize_tal_idr_backup(
    *,
    exec_ok: bool,
    tal_has_id_backup: bool,
    id_backup_ecus: list[str],
    eff_idr_dir: str,
    target_vin: str,
    tal_xml_path: str,
) -> tuple[dict[str, Any], str | None, str | None]:
    """Evaluates post-TAL IDR backup output and atomically publishes `idr_manifest.json` only when verified files exist."""
    if not exec_ok:
        # E-Sys saves individual data before it flashes, so a run that failed later may have left the only copy of it here.
        # No manifest: nobody proves that the file is complete, and with a manifest the restore would accept it.
        found: dict[str, str] = {}
        sizes: dict[str, int] = {}
        scan_failed: dict[str, Any] | None = None
        if eff_idr_dir and Path(eff_idr_dir).is_dir():
            found, sizes, scan_failed = _collect_idr_backup_files(Path(eff_idr_dir), target_vin=target_vin)
        present = bool(found) or scan_failed is not None
        note = (
            f"The run did not succeed, but '{eff_idr_dir}' holds individual data that E-Sys saved before the error. Keep this "
            "folder. It is not certified as complete, so this program will not restore it by itself; check it in E-Sys first."
        )
        return (
            {
                "idr_backup_created": False,
                "status": "execution_failed_files_present" if present else "execution_failed",
                "tal_has_id_backup": tal_has_id_backup,
                "id_backup_ecus": id_backup_ecus,
                "backup_dir": eff_idr_dir or None,
                "files": sorted(found),
                "sha256": found,
                **({"file_sizes": sizes} if sizes else {}),
                **({"note": note} if present else {}),
                **({"scan_error": scan_failed.get("error")} if scan_failed is not None else {}),
            },
            None,
            note if present else None,
        )
    if not tal_has_id_backup:
        return (
            {
                "idr_backup_created": False,
                "status": "not_executed",
                "reason": "TAL XML contains no scoped idBackup step; no IDR manifest written.",
                "tal_has_id_backup": False,
                "id_backup_ecus": [],
                "backup_dir": eff_idr_dir or None,
                "files": [],
                "sha256": {},
            },
            None,
            None,
        )
    if not eff_idr_dir or not Path(eff_idr_dir).is_dir():
        return (
            {
                "idr_backup_created": False,
                "status": "no_files_created",
                "reason": "TAL succeeded, but no IDR backup directory or data files were created.",
                "tal_has_id_backup": True,
                "id_backup_ecus": id_backup_ecus,
                "backup_dir": eff_idr_dir or None,
                "files": [],
                "sha256": {},
            },
            None,
            None,
        )
    files_sha256, file_sizes, scan_err = _collect_idr_backup_files(Path(eff_idr_dir), target_vin=target_vin)
    if scan_err is not None:
        return (
            {
                "idr_backup_created": False,
                "status": "rejected",
                "local_idr_error": True,
                "do_not_rerun_tal": True,
                "error_code": scan_err.get("error_code"),
                "error": scan_err.get("error"),
                "note": (
                    "TAL execution already succeeded on the vehicle; this is a LOCAL IDR backup directory "
                    "inventory/verification error — inspect local files/permissions instead of re-running TAL."
                ),
                "tal_has_id_backup": True,
                "id_backup_ecus": id_backup_ecus,
                "backup_dir": eff_idr_dir,
                "files": [],
                "sha256": {},
            },
            None,
            None,
        )
    if not files_sha256:
        return (
            {
                "idr_backup_created": False,
                "status": "no_files_created",
                "reason": "TAL succeeded, but no non-empty IDR backup data files were written into the reserved directory.",
                "tal_has_id_backup": True,
                "id_backup_ecus": id_backup_ecus,
                "backup_dir": eff_idr_dir,
                "files": [],
                "sha256": {},
            },
            None,
            None,
        )
    try:
        idr_man_p = _publish_idr_manifest_atomic(
            Path(eff_idr_dir),
            vin=target_vin,
            status="completed",
            source="esys_tal_execute",
            mode="tal_id_backup",
            tal_xml=tal_xml_path,
            files_sha256=files_sha256,
            file_sizes=file_sizes,
            id_backup_ecus=id_backup_ecus,
        )
    except OSError as exc:
        return (
            {
                "idr_backup_created": False,
                "status": "manifest_write_failed",
                "local_idr_error": True,
                "do_not_rerun_tal": True,
                "error": str(exc),
                "note": (
                    "TAL execution already succeeded on the vehicle; local idr_manifest.json write failed — "
                    "inspect local disk/permissions instead of re-running TAL."
                ),
                "tal_has_id_backup": True,
                "id_backup_ecus": id_backup_ecus,
                "backup_dir": eff_idr_dir,
                "files": sorted(files_sha256.keys()),
                "sha256": files_sha256,
                "file_sizes": file_sizes,
            },
            None,
            f"Local IDR manifest write failed after TAL succeeded (do NOT re-run TAL): {exc}",
        )
    limits, not_ready = check_idr_restore_readiness(Path(eff_idr_dir), target_vin)
    return (
        {
            "idr_backup_created": True,
            "idr_backup_ready_for_restore": not_ready is None,
            "idr_restore_limits": limits,
            **(
                {
                    "local_idr_error": True,
                    "do_not_rerun_tal": True,
                    "error_code": not_ready.get("error_code"),
                    "error": not_ready.get("error"),
                }
                if not_ready is not None
                else {}
            ),
            "status": "completed" if not_ready is None else "not_restorable",
            "vin": target_vin,
            "tal_has_id_backup": True,
            "id_backup_ecus": id_backup_ecus,
            "backup_dir": eff_idr_dir,
            "manifest_path": str(idr_man_p),
            "files": sorted(files_sha256.keys()),
            "sha256": files_sha256,
            "file_sizes": file_sizes,
            "file_count": len(files_sha256),
        },
        str(idr_man_p),
        None,
    )


def _validate_input_file_path(raw: str, label: str, *, required: bool = True) -> tuple[str, str] | None:
    """Validates a required or optional input file path BEFORE any filesystem probe or XML parse."""
    s = str(raw or "")
    if not s:
        return ("ERR_INVALID_INPUT", f"{label} must not be empty") if required else None
    if not s.strip():
        return ("ERR_INVALID_INPUT", f"{label} must not be empty or whitespace")
    if "\0" in s or "\r" in s or "\n" in s:
        return ("ERR_INVALID_INPUT", f"Invalid {label}: {raw!r}")
    norm_s = s.strip().replace("/", "\\")
    if norm_s.startswith("\\\\"):
        return ("ERR_INVALID_INPUT", f"Refusing UNC/device path {label}: {raw!r}")
    colon_tail = (
        norm_s[2:]
        if (len(norm_s) >= 3 and norm_s[0].isalpha() and norm_s[1] == ":" and norm_s[2] == "\\")
        else norm_s
    )
    if ":" in colon_tail:
        return ("ERR_INVALID_INPUT", f"Refusing NTFS ADS/colon path {label}: {raw!r}")
    try:
        _assert_no_symlink_or_junction(Path(s), label)
    except OSError as exc:
        return ("ERR_INVALID_INPUT", str(exc))
    if not Path(s).is_file():
        return ("ERR_FILE_NOT_FOUND", f"{label} not found: {raw}")
    return None


def _resolve_coding_type(mode: str | None, files: list[str] | None) -> str:
    if mode is None:
        return "ncd" if files else "fa"
    normalized = mode.strip().lower()
    if normalized == "fdl":
        normalized = "ncd"
    if normalized not in {"fa", "shipment", "ncd"} or (files and normalized != "ncd"):
        raise ValueError(f"Unknown coding_type or conflicting ncd_paths for '{mode}'.")
    return normalized


def register_esys_coding_flash_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    ocm = ctx.ocm_store
    _latch_if_unresolved = ctx._latch_if_unresolved
    wrap_tool_errors = ctx.wrap_tool_errors

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_coding_execute(
        vin: VinReqParam,
        fa_xml_path: FaXmlPathParam,
        svt_xml_path: SvtXmlPathParam,
        ecu_diag_hex: EcuDiagHexParam,
        svt_soll_xml_path: SvtSollXmlPathParam = "",
        tal_xml_path: TalXmlPathParam = "",
        ncd_paths: Annotated[list[str] | None, Field(description="List of .ncd files for FDL coding.")] = None,
        coding_type: Annotated[str | None, Field(description="Coding mode fa, shipment, ncd or fdl. Defaults to ncd with files, fa otherwise.")] = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        verify_after_write: Annotated[bool, Field(description="Read back ECU NCD after coding write and verify changes stuck (default True).")] = True,
        dry_run: DryRunParam = True,
    ) -> str:
        """Execute VO (`coding_type='fa'`) or FDL (`coding_type='ncd'`) coding across ANY BMW series via official E-Sys 22.06–26.10+ `-talexecution` with strict `cdDeploy`-only `TAL_FILTER`, DME 0x12/0x13 protection, and SHA-256 content-bound `plan_hash`."""
        ecu_norm = normalize_ecu_hex(ecu_diag_hex)
        if not ecu_norm:
            return err_response("ERR_INVALID_INPUT", f"ecu_diag_hex must be a valid 1-byte ECU diagnostic hex address (e.g. '0x40' or '63'); got {ecu_diag_hex!r}")
        ecu_diag_hex = f"0x{ecu_norm}"
        # P1-16: Reject unsupported Batch Server + post-write PSdZ read-back combination at preview/dry-run time.
        # NEVER open a competing second PSdZ connection after write and NEVER silently disable read-back.
        if use_server and verify_after_write:
            return err_response(
                "ERR_UNSUPPORTED_COMBINATION",
                (
                    "use_server=True with verify_after_write=True is not supported: post-write read-back "
                    "cannot open a second competing PSdZ connection alongside an active E-Sys Batch Server "
                    "session, and Batch Server -readNcd does not provide verified per-ECU/VIN read-back "
                    "attestation. Set use_server=False for single-channel coding+read-back, or explicitly "
                    "pass verify_after_write=False to skip post-write read-back."
                ),
                extra={"blocked_by_safety": True, "use_server": True, "verify_after_write": True},
            )
        try:
            eff_type = _resolve_coding_type(coding_type, ncd_paths)
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        if eff_type == "ncd" and not ncd_paths:
            return err_response("ERR_INVALID_INPUT", "ncd_paths must be non-empty when coding_type='ncd'")
        for raw_p, lbl, req in (
            (fa_xml_path, "fa_xml_path", True),
            (svt_xml_path, "svt_xml_path", True),
            (svt_soll_xml_path, "svt_soll_xml_path", False),
            (tal_xml_path, "tal_xml_path", False),
        ):
            p_err = _validate_input_file_path(raw_p, lbl, required=req)
            if p_err is not None:
                return err_response(p_err[0], p_err[1])
        resolved_ncd_paths: list[str] = []
        if ncd_paths:
            resolved_ncd_paths, _, ncd_res_err = resolve_ncd_paths_once(list(ncd_paths))
            if ncd_res_err is not None:
                return err_response(ncd_res_err[0], ncd_res_err[1])

        eff_svt_soll = svt_soll_xml_path or svt_xml_path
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
            artifact_hashes: dict[str, Any] | None = None,
            verified_path_map: dict[str, str] | None = None,
        ) -> tuple[Path, Path, Path, str, list[dict[str, str]], list[str], list[VerifiedNcdHandoff], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_fa_c = snaps.get("fa_xml", fa_xml_path)
            eff_svt_ist_c = snaps.get("svt_xml", svt_xml_path)
            eff_svt_soll_c = snaps.get("svt_soll_xml", eff_svt_ist_c if not svt_soll_xml_path else eff_svt_soll)
            eff_tal_c = snaps.get("tal_xml", tal_xml_path) if tal_xml_path else ""
            raw_ncds_c = snap_lists.get("ncds", resolved_ncd_paths)
            staged_ncds: list[dict[str, str]] = []
            ncd_stage_warnings: list[str] = []
            verified_handoff: list[VerifiedNcdHandoff] = []
            eff_ncds_c = raw_ncds_c
            if eff_type == "ncd" and raw_ncds_c:
                # P1-13 + P1-14: Bind NCDs deterministically against target SVT_soll BEFORE staging,
                # verifying full BTLD sets and full versioned CAFD SGBMID (never guessing from car response).
                coding_bindings, b_code_c, b_err_c = resolve_ncd_ecu_bindings(
                    list(raw_ncds_c),
                    [ecu_norm],
                    [Path(eff_svt_soll_c)],
                    require_svt_cafds=True,
                )
                if b_err_c is not None:
                    prefix = f"{b_code_c}: " if b_code_c and b_code_c not in b_err_c else ""
                    return Path(), Path(), Path(), "", staged_ncds, ncd_stage_warnings, [], f"{prefix}{b_err_c}"
                # #12: Use the exact deduplicated binding order for BOTH staging/NCD_LIST and readback handoff
                unique_raw_ncds_c = list(coding_bindings)
                # Strictly stage against target SVT_soll (or SVT_ist when SVT_soll was not supplied); NEVER union IST+SOLL (A03)!
                eff_ncds_c, staged_ncds, ncd_stage_warnings, stage_err = _stage_ncd_files_for_esys(
                    unique_raw_ncds_c,
                    ecu_norm,
                    [Path(eff_svt_soll_c)],
                    stage_root=cfg.paths.exports_dir / f"esys_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                    allowed_ecus_hex=[ecu_norm],
                    ncd_bindings=coding_bindings,
                )
                if stage_err:
                    return Path(), Path(), Path(), "", staged_ncds, ncd_stage_warnings, [], stage_err
                verified_handoff, ho_err = build_verified_ncd_handoff(
                    raw_ncds=unique_raw_ncds_c,
                    effective_ncds=list(eff_ncds_c),
                    ecu_norm=ecu_norm,
                    ncd_bindings=coding_bindings,
                    source_ncd_paths=list(resolved_ncd_paths),
                    artifact_hashes=artifact_hashes,
                    verified_path_map=verified_path_map,
                )
                if ho_err:
                    return Path(), Path(), Path(), "", staged_ncds, ncd_stage_warnings, [], f"ERR_AMBIGUOUS_NCD_ECU: {ho_err}"
            f_xml = esys_cli.build_tal_filter_xml(
                include_ecus_hex=[ecu_diag_hex],
                coding_only=True,
                include_sfa_deploy=esys_cli.supports_sfa_deploy_filter(),
            )
            t_target = eff_tal_c or str(prepared_tal)
            # Per BMW PSdZ CdDeployGenerator, TAL_FILTER cdDeploy='mustBeTreated' generates the cdDeploy TALLine
            # even when SVT_IST == SVT_SOLL (in-place VO/FDL coding without SWFL flash); pass svt_soll_xml_path if CAFD version changes.
            tc_cfg = esys_cli.write_tal_calculation_config(
                svt_ist_path=eff_svt_ist_c, svt_soll_path=eff_svt_soll_c, generated_tal_path=t_target,
                tal_filter_path=f_xml, include_connection=False,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip, vin=ctx.vin,
                require_explicit_target=explicit_target,
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=t_target, fa_path=eff_fa_c, svt_path=eff_svt_soll_c, vin=ctx.vin,
                tal_filter_path=f_xml, coding_type=eff_type, ncd_list=eff_ncds_c,
                include_connection=not use_server, project=ctx.project, vehicle_info=ctx.vehicle_info,
                interface=ctx.interface, enet_ip=ctx.enet_ip, require_explicit_target=explicit_target,
            )
            return f_xml, tc_cfg, ex_cfg, t_target, staged_ncds, ncd_stage_warnings, verified_handoff, None

        def _coding_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_coding_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            if resolved_ncd_paths:
                # A02 + A03: positive parsed SVT match strictly against target SVT_soll (never unioned with SVT_ist)
                ncd_err = _validate_ncd_files_for_ecu(
                    list(resolved_ncd_paths),
                    ecu_norm,
                    [Path(eff_svt_soll)],
                    require_svt_cafds=True,
                )
                if ncd_err:
                    ncd_err_code = "ERR_INVALID_NCD_FILENAME" if "no identifiable CAFD" in ncd_err else "ERR_NCD_ECU_MISMATCH"
                    if not getattr(pf, "passed", False) and ncd_err_code != "ERR_INVALID_NCD_FILENAME":
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_SAFETY_BLOCKED",
                            "error": "SafetyGate blocked coding execution.",
                            "ncd_validation_error": ncd_err,
                            "ecu_diag_hex": ecu_diag_hex,
                        }
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": ncd_err_code,
                        "error": ncd_err,
                        "ecu_diag_hex": ecu_diag_hex,
                    }
            tal_insp_dry: dict[str, Any] | None = None
            if tal_xml_path:
                tal_insp_dry, tal_val_err = validate_tal_xml_content(
                    Path(tal_xml_path),
                    expected_vin=ctx.vin,
                    include_ecus_hex=[ecu_norm],
                    allowed_categories=frozenset({"cdDeploy"}),
                    require_explicit_cd_deploy=True,
                    svt_soll_path=eff_svt_soll,
                )
                if tal_val_err is not None:
                    return tal_val_err
            try:
                f_xml, tc_cfg, ex_cfg, _, staged_ncds, ncd_warnings, _handoff_dry, stage_err = _build_coding_configs(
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
                err_code_st = (
                    "ERR_NCD_TARGET_COLLISION"
                    if "ERR_NCD_TARGET_COLLISION" in stage_err
                    else (
                        "ERR_NCD_BTLD_MISMATCH"
                        if "ERR_NCD_BTLD_MISMATCH" in stage_err
                        else ("ERR_AMBIGUOUS_NCD_ECU" if "ERR_AMBIGUOUS_NCD_ECU" in stage_err else "ERR_INVALID_NCD_FILENAME")
                    )
                )
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": err_code_st,
                    "error": stage_err,
                }
            calculate_now = not tal_xml_path and bool(getattr(pf, "passed", False))
            if calculate_now:
                # The calculation takes longer than live telemetry stays valid, so it runs here, offline. Its result is
                # bound into the plan. An older file must not survive a calculation that quietly writes nothing.
                prepared_tal.parent.mkdir(parents=True, exist_ok=True)
                prepared_tal.unlink(missing_ok=True)
            calc_res = (
                esys_cli.run_batch(
                    ["-talcalculation", str(tc_cfg)],
                    use_server=use_server,
                    dry_run=not calculate_now,
                    log_prefix=f"talcalc_cd_{ecu_diag_hex}",
                    mutating=False,
                )
                if not tal_xml_path
                else {"ok": True, "skipped": True, "tal": tal_xml_path}
            )
            if calculate_now:
                calc_info = {"tal_filter_xml": str(f_xml), "tal_calc_config": str(tc_cfg), "tal_calculation": calc_res}
                if not calc_res.get("ok"):
                    return {
                        "ok": False,
                        "error_code": "ERR_ESYS_EXIT",
                        "error": "TAL calculation failed; no plan was registered and nothing was sent to the vehicle.",
                        **calc_info,
                    }
                path_err = _validate_input_file_path(str(prepared_tal), "generated_tal")
                if path_err is not None:
                    return {
                        "ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_TAL",
                        "error": f"E-Sys reported success but the generated TAL is unusable: {path_err[1]}", **calc_info,
                    }
                tal_insp_dry, gen_tal_err = validate_tal_xml_content(
                    prepared_tal,
                    expected_vin=ctx.vin,
                    include_ecus_hex=[ecu_norm],
                    allowed_categories=frozenset({"cdDeploy"}),
                    require_explicit_cd_deploy=True,
                    svt_soll_path=eff_svt_soll,
                )
                if gen_tal_err is not None:
                    return {**gen_tal_err, "generated_tal_path": str(prepared_tal), **calc_info}
                spec.generated_artifacts["tal_xml"] = str(prepared_tal)
            exec_res = esys_cli.run_batch(["-talexecution", str(ex_cfg)], use_server=use_server, dry_run=True, log_prefix=f"coding_{ecu_diag_hex}")
            out_dry: dict[str, Any] = {
                "coding_type": eff_type,
                "ok": bool(calc_res.get("ok")) and bool(exec_res.get("ok")),
                "verify_after_write": bool(verify_after_write),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if tal_insp_dry is not None:
                out_dry["tal_inspection"] = tal_insp_dry
            if calculate_now:
                out_dry["generated_tal_path"] = str(prepared_tal)
            if staged_ncds:
                out_dry["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_dry["ncd_filename_warnings"] = ncd_warnings
            return out_dry

        # A03: Golden Backup coverage comes STRICTLY from SVT_ist (preserving full versions for BOTH FDL and VO coding)!
        coding_target_cafds, svt_ist_parse_err = resolve_coding_backup_cafds(
            Path(svt_xml_path),
            ecu_norm,
            fallback_ncd_paths=resolved_ncd_paths or None,
        )
        if svt_ist_parse_err is not None:
            return err_response("ERR_INVALID_INPUT", svt_ist_parse_err, extra={"blocked_by_safety": True})

        def _coding_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant, steps: StepRecorder) -> dict[str, Any]:
            snaps = grant.verified_snapshots
            fa_err = _check_coding_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_xml"),
                svt_soll_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            snap_svt_ist = Path(snaps.get("svt_xml") or svt_xml_path)
            # #13: Distinguish ecu_absent, parse_error, and present-without-CAFD on verified SVT_ist snapshot too
            ist_snap_req = resolve_svt_ecu_required_cafds(snap_svt_ist, ecu_norm)
            if ist_snap_req.status == "parse_error":
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": ist_snap_req.parse_error or f"Failed to parse verified SVT_ist snapshot '{snap_svt_ist.name}'.",
                }
            if ist_snap_req.status == "ecu_absent":
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": f"Target ECU {ecu_diag_hex} is absent from verified SVT_ist snapshot '{snap_svt_ist.name}' (ecu_absent).",
                }
            if ist_snap_req.status == "empty":
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": f"Target ECU {ecu_diag_hex} is present in verified SVT_ist snapshot '{snap_svt_ist.name}' without any CAFD entries.",
                }
            snap_ncds_live = grant.verified_snapshot_lists.get("ncds") or list(resolved_ncd_paths)
            if snap_ncds_live:
                snap_svt_soll_raw = (
                    snaps.get("svt_soll_xml")
                    or (snaps.get("svt_xml") if not svt_soll_xml_path else eff_svt_soll)
                    or eff_svt_soll
                )
                snap_svt_soll = Path(snap_svt_soll_raw)
                # A02 + A03: positive parsed SVT match strictly against target SVT_soll snapshot (never unioned with SVT_ist)
                live_ncd_err = _validate_ncd_files_for_ecu(
                    list(snap_ncds_live),
                    ecu_norm,
                    [snap_svt_soll],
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
            if not tal_xml_path:
                return not_sent(
                    blocked_by_safety=True,
                    error_code="ERR_TAL_NOT_PREPARED",
                    error="No TAL calculated by the dry run was found. Run dry_run=True again; nothing was sent.",
                )
            tal_insp_live, tal_live_err = validate_tal_xml_content(
                Path(snaps.get("tal_xml") or tal_xml_path),
                expected_vin=ctx.vin,
                include_ecus_hex=[ecu_norm],
                allowed_categories=frozenset({"cdDeploy"}),
                require_explicit_cd_deploy=True,
                svt_soll_path=snaps.get("svt_soll_xml") or (snaps.get("svt_xml") if not svt_soll_xml_path else None) or eff_svt_soll,
            )
            if tal_live_err is not None:
                return tal_live_err
            try:
                f_xml, tc_cfg, ex_cfg, t_target, staged_ncds, ncd_warnings, verified_handoff_live, stage_err = _build_coding_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=grant.verified_snapshots,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                    artifact_hashes=grant.artifact_hashes,
                    verified_path_map=grant.verified_path_map,
                )
            except ValueError as ve:
                return {
                    "ok": False,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            if stage_err is not None:
                err_code_st = (
                    "ERR_NCD_TARGET_COLLISION"
                    if "ERR_NCD_TARGET_COLLISION" in stage_err
                    else (
                        "ERR_NCD_BTLD_MISMATCH"
                        if "ERR_NCD_BTLD_MISMATCH" in stage_err
                        else ("ERR_AMBIGUOUS_NCD_ECU" if "ERR_AMBIGUOUS_NCD_ECU" in stage_err else "ERR_INVALID_NCD_FILENAME")
                    )
                )
                return {
                    "ok": False,
                    "error_code": err_code_st,
                    "error": stage_err,
                }
            calc_res = {
                "ok": True, "skipped": True, "tal": tal_xml_path,
                **({"calculated_in_dry_run": True} if tal_prepared_here else {}),
            }
            # A09: Prepare read-back directory BEFORE starting -talexecution so local mkdir errors abort safely pre-write!
            svt_for_rb = str(snaps.get("svt_soll_xml") or (snaps.get("svt_xml") if not svt_soll_xml_path else None) or eff_svt_soll)
            vo_targets = capture_vo_targets(svt_for_rb, ecu_norm) if verify_after_write and eff_type == "fa" else None
            precreated_readback_dir: Path | None = None
            if verify_after_write:
                precreated_readback_dir = (
                    cfg.paths.exports_dir / f"readback_{safe_filename_slug(ecu_diag_hex)}_{unique_tag()}"
                )
                try:
                    precreated_readback_dir.mkdir(parents=True, exist_ok=True)
                except OSError as mk_exc:
                    return {
                        "ok": False,
                        "error_code": "ERR_READBACK_DIR_UNWRITABLE",
                        "error": (
                            f"Failed to prepare post-write read-back directory '{precreated_readback_dir}' "
                            f"before coding write (aborted safely before -talexecution): {mk_exc}"
                        ),
                        "readback_dir": str(precreated_readback_dir),
                        "tal_filter_xml": str(f_xml),
                        "tal_calc_config": str(tc_cfg),
                        "tal_exec_config": str(ex_cfg),
                        "tal_calculation": calc_res,
                    }
            # A01 + #05: Final telemetry freshness check here AND inside esys_cli.run_batch right BEFORE Popen!
            fresh_chk = orch.make_freshness_checker(spec, ctx)
            stale_pre_exec = fresh_chk()
            if stale_pre_exec is not None:
                if precreated_readback_dir is not None:
                    try:
                        precreated_readback_dir.rmdir()
                    except OSError:
                        pass
                return not_sent(
                    stale_pre_exec,
                    tal_filter_xml=str(f_xml),
                    tal_calc_config=str(tc_cfg),
                    tal_exec_config=str(ex_cfg),
                    tal_calculation=calc_res,
                )
            exec_res = steps.run(
                "",
                "tal_execution",
                lambda: orch.dispatch_with_freshness(
                    esys_cli.run_batch,
                    ["-talexecution", str(ex_cfg)],
                    use_server=use_server,
                    dry_run=False,
                    log_prefix=f"coding_{ecu_diag_hex}",
                    assert_fresh=fresh_chk,
                ),
            )
            if is_stale_refusal(exec_res):
                if precreated_readback_dir is not None:
                    try:
                        precreated_readback_dir.rmdir()
                    except OSError:
                        pass
                return not_sent(
                    exec_res,
                    tal_filter_xml=str(f_xml),
                    tal_calc_config=str(tc_cfg),
                    tal_exec_config=str(ex_cfg),
                    tal_calculation=calc_res,
                )
            out_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_calc_config": str(tc_cfg),
                "tal_exec_config": str(ex_cfg),
                "tal_calculation": calc_res,
                "execution": exec_res,
            }
            if tal_insp_live is not None:
                out_live["tal_inspection"] = tal_insp_live
            if tal_prepared_here:
                out_live["generated_tal_path"] = tal_xml_path
            if staged_ncds:
                out_live["staged_ncd_files"] = staged_ncds
            if ncd_warnings:
                out_live["ncd_filename_warnings"] = ncd_warnings

            rollback_hint = "Do not retry or restore automatically. Preserve the verified Golden Backup and review execution and read-back evidence."
            if not exec_res.get("ok"):
                if precreated_readback_dir is not None:
                    try:
                        precreated_readback_dir.rmdir()
                    except OSError:
                        pass
                return out_live

            if not verify_after_write:
                out_live["readback_verification"] = {"enabled": False, "skipped": True}
                return out_live

            return run_coding_readback_verification(
                cfg=cfg,
                esys_java=esys_java,
                ocm=ocm,
                latch_fn=_latch_if_unresolved,
                ctx=ctx,
                ecu_diag_hex=ecu_diag_hex,
                ecu_norm=ecu_norm,
                eff_type=eff_type,
                eff_fa_path=str(snaps.get("fa_xml") or fa_xml_path),
                svt_for_rb=svt_for_rb,
                expected_targets=vo_targets,
                snap_ncds_live=list(snap_ncds_live),
                source_ncd_paths=list(resolved_ncd_paths),
                artifact_hashes=grant.artifact_hashes,
                verified_path_map=grant.verified_path_map,
                verified_ncd_handoff=verified_handoff_live,
                use_server=use_server,
                readback_dir=precreated_readback_dir,
                out_live=out_live,
                rollback_hint=rollback_hint,
                settle_s=_POST_CODING_SETTLE_S,
            )

        prepared_tal = prepared_coding_tal_path(
            cfg.paths.exports_dir,
            inputs=[fa_xml_path, svt_xml_path, eff_svt_soll],
            ecu_diag_hex=ecu_diag_hex,
            params={"vin": vin, "project": project, "vehicle_info": vehicle_info},
        )
        tal_prepared_here = not dry_run and not tal_xml_path and prepared_tal.is_file()
        if tal_prepared_here:
            tal_xml_path = str(prepared_tal)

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
                **({"ncds": list(resolved_ncd_paths)} if resolved_ncd_paths else {}),
            },
            extra_plan_fields={"coding_type": eff_type, "verify_after_write": bool(verify_after_write)},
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
                live_fn=with_step_record(_coding_live, bus_owner="esys"),
            )
        )

    @mcp.tool(annotations=FLASH_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_tal_execute(
        vin: VinReqParam,
        fa_xml_path: FaXmlPathParam,
        svt_soll_xml_path: SvtSollXmlPathParam,
        tal_xml_path: TalXmlPathParam,
        exclude_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclude from TAL execution.")] = None,
        include_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclusively include in TAL.")] = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        allow_bl_update: Annotated[bool, Field(description="Allow blUpdate bootloader update actions in TAL filter.")] = True,
        allow_sw_deploy: Annotated[bool, Field(description="Allow swDeploy firmware flash actions in TAL filter.")] = True,
        allow_cd_deploy: Annotated[bool, Field(description="Allow cdDeploy coding actions in TAL filter.")] = True,
        allow_iba_deploy: Annotated[bool, Field(description="Allow ibaDeploy owner-manual actions in TAL filter.")] = True,
        allow_fsc_deploy: Annotated[bool, Field(description="Allow fscDeploy activation-code actions in TAL filter.")] = False,
        allow_id_restore: Annotated[bool, Field(description="Allow idRestore individual-data restore in TAL filter.")] = False,
        allow_id_backup: Annotated[bool, Field(description="Allow idBackup individual-data backup in TAL filter.")] = True,
        allow_fsc_backup: Annotated[bool, Field(description="Allow fscBackup activation-code backup in TAL filter.")] = True,
        allow_ecu_activate: Annotated[bool, Field(description="Allow ecuActivate post-flash actions in TAL filter.")] = True,
        allow_ecu_poll: Annotated[bool, Field(description="Allow ecuPoll availability checks in TAL filter.")] = True,
        allow_hw_deinstall: Annotated[bool, Field(description="Allow hwDeinstall hardware removal actions in TAL filter.")] = False,
        allow_hw_install: Annotated[bool, Field(description="Allow hwInstall hardware installation actions in TAL filter.")] = False,
        allow_hdd_update: Annotated[bool, Field(description="Allow hddUpdate head-unit HDD actions in TAL filter.")] = False,
        allow_gateway_table_deploy: Annotated[
            bool, Field(description="Allow gatewayTableDeploy routing-table actions in TAL filter.")
        ] = False,
        allow_ecu_mirror_deploy: Annotated[
            bool, Field(description="Allow ecuMirrorDeploy mirror-table actions in TAL filter.")
        ] = False,
        allow_smac_transfer_start: Annotated[
            bool, Field(description="Allow smacTransferStart SMAC actions in TAL filter.")
        ] = False,
        allow_smac_transfer_status: Annotated[
            bool, Field(description="Allow smacTransferStatus SMAC checks in TAL filter.")
        ] = False,
        allow_sfa_deploy: Annotated[bool, Field(description="Allow sfaDeploy Secure Feature Activation actions in TAL.")] = False,
        coding_type: Annotated[str | None, Field(description="Coding mode fa, shipment, ncd or fdl. Defaults to ncd with files, fa otherwise.")] = None,
        ncd_paths: Annotated[list[str] | None, Field(description="List of .ncd files when coding_type='ncd'.")] = None,
        parallel_programming: Annotated[
            bool, Field(description="Enable parallel multi-ECU programming during TAL execution.")
        ] = False,
        check_programming_counter: Annotated[bool, Field(description="Verify ECU programming counter before flashing.")] = True,
        separate_reset_from_coding: Annotated[bool, Field(description="Separate ECU reset step from coding deployment.")] = False,
        filter_preprocessing_only: Annotated[bool, Field(description="Apply TAL filter to preprocessing phase only.")] = False,
        enable_expected_sgbmid_check_smac: Annotated[
            bool | None, Field(description="Override expected SGBMID check for SMAC transfers.")
        ] = None,
        use_local_ncd: Annotated[bool, Field(description="Use locally stored NCD files for cdDeploy.")] = True,
        path_ncd: Annotated[str, Field(description="Optional directory path containing local NCD files.")] = "",
        ignore_bathaf: Annotated[bool, Field(description="Pass -ignoreBATHAF flag to E-Sys batch executor.")] = False,
        idr_backup_path: Annotated[str, Field(description="Directory path for IDR individual-data backup or restore.")] = "",
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
    ) -> str:
        """Execute headless E-Sys 22.06–26.10+ TAL flashing across ANY BMW series with XSD-valid `TAL_FILTER`, mandatory DME 0x12 & 0x13 protection, mandatory SHA-256 content-bound `confirm_plan_hash` on live flash, and full granular flash controls."""
        for raw_p, lbl in (
            (tal_xml_path, "tal_xml_path"),
            (fa_xml_path, "fa_xml_path"),
            (svt_soll_xml_path, "svt_soll_xml_path"),
        ):
            p_err = _validate_input_file_path(raw_p, lbl, required=True)
            if p_err is not None:
                return err_response(p_err[0], p_err[1])
        try:
            eff_tal_coding_type = _resolve_coding_type(coding_type, ncd_paths)
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        if eff_tal_coding_type == "ncd" and not ncd_paths:
            return err_response(
                "ERR_INVALID_INPUT",
                "coding_type='ncd' requires non-empty ncd_paths (E-Sys 25.10 throws EsysAppException C547 without NCD_LIST).",
            )

        # A13: Resolve path_ncd + relative NCD paths ONCE before first read so dry-run, snapshot, NCD_LIST, and live share identical bytes!
        resolved_tal_ncds: list[str] = []
        resolved_path_ncd = ""
        if ncd_paths or str(path_ncd or "").strip():
            resolved_tal_ncds, resolved_path_ncd, tal_ncd_res_err = resolve_ncd_paths_once(
                list(ncd_paths or []),
                path_ncd=path_ncd,
            )
            if tal_ncd_res_err is not None:
                return err_response(
                    tal_ncd_res_err[0],
                    tal_ncd_res_err[1],
                    extra={"blocked_by_safety": True},
                )

        from ..safety.validators import normalize_ecu_list
        try:
            excl = normalize_ecu_list(exclude_ecus_hex) or []
            include_ecus_hex = normalize_ecu_list(include_ecus_hex, include=True)
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        excl_norm = {normalize_ecu_hex(e) for e in excl}
        if not allow_dme_flash:
            for dme_addr in _protected_dme_addrs(cfg):
                if dme_addr not in excl_norm:
                    excl.append(dme_addr)
                    excl_norm.add(dme_addr)

        def _validate_and_bind_tal_ncds(
            ncd_list_in: list[str],
            svt_soll_p: Path,
            tal_inspection: dict[str, Any] | None = None,
        ) -> tuple[list[str], dict[str, NcdEcuBinding], str | None, str | None]:
            all_ecus_map, svt_parse_err = parse_svt_all_ecus(svt_soll_p)
            if svt_parse_err is not None:
                return [], {}, "ERR_INVALID_NCD", svt_parse_err
            inc_norm = {normalize_ecu_hex(a) for a in (include_ecus_hex or []) if normalize_ecu_hex(a)}
            scoped_ecus = [
                e_norm for e_norm in sorted(all_ecus_map.keys())
                if len(e_norm) == 2 and (not inc_norm or e_norm in inc_norm) and (e_norm not in excl_norm)
            ]
            # P1-13 & #14: Align NCD bindings STRICTLY with confirmed cdDeploy lines per-ECU in TAL XML!
            # NEVER let an implicit/unknown action on ECU B bypass the cdDeploy requirement for ECU C.
            if tal_inspection is not None:
                tal_cd_ecus = {
                    normalize_ecu_hex(a)
                    for a in (tal_inspection.get("cd_deploy_ecus_hex") or [])
                    if normalize_ecu_hex(a)
                }
                if not tal_cd_ecus:
                    return (
                        [],
                        {},
                        "ERR_INVALID_NCD",
                        "coding_type='ncd' requires at least one active confirmed cdDeploy TAL line, "
                        "but TAL contains none for scoped ECUs.",
                    )
                if len(tal_cd_ecus) > 1:
                    return [], {}, "ERR_NCD_MULTIPLE_ECUS", (
                        f"coding_type='ncd' can code one ECU per TAL (E-Sys error C546), but this TAL codes {sorted(tal_cd_ecus)}. "
                        "Set include_ecus_hex to one ECU and run the tool once per ECU."
                    )
                missing_svt = tal_cd_ecus.difference(scoped_ecus)
                if missing_svt:
                    return [], {}, "ERR_INVALID_NCD", f"Missing cdDeploy ECU(s) from SVT_soll: {sorted(missing_svt)}"
                scoped_ecus = [e_norm for e_norm in scoped_ecus if e_norm in tal_cd_ecus]
            if not scoped_ecus:
                return (
                    [],
                    {},
                    "ERR_INVALID_NCD",
                    "No allowed ECU in scoped SVT_soll / TAL cdDeploy targets matches coding_type='ncd'; refusing unverified NCD_LIST.",
                )
            bindings_map, b_code, b_err = resolve_ncd_ecu_bindings(
                ncd_list_in,
                scoped_ecus,
                [svt_soll_p],
                require_svt_cafds=True,
            )
            missing_files = set(scoped_ecus) - {b.ecu_hex for b in bindings_map.values()}
            if not b_err and missing_files:
                return [], {}, "ERR_INVALID_NCD", f"Missing local NCD for cdDeploy ECU(s): {sorted(missing_files)}"
            return scoped_ecus, bindings_map, b_code, b_err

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

        # Prevent silent destruction of new IDR backups inside ephemeral snapshot staging dir:
        # when allow_id_restore=True, idr_backup_path is snapshotted as an immutable INPUT, so disable idBackup in the same TAL run!
        eff_allow_id_backup = False if allow_id_restore else bool(allow_id_backup)
        tal_allowed_cats = extract_tal_allowed_categories(
            allow_bl_update=allow_bl_update,
            allow_sw_deploy=allow_sw_deploy,
            allow_cd_deploy=allow_cd_deploy,
            allow_iba_deploy=allow_iba_deploy,
            allow_fsc_deploy=allow_fsc_deploy,
            allow_id_restore=allow_id_restore,
            allow_id_backup=eff_allow_id_backup,
            allow_fsc_backup=allow_fsc_backup,
            allow_ecu_activate=allow_ecu_activate,
            allow_ecu_poll=allow_ecu_poll,
            allow_hw_deinstall=allow_hw_deinstall,
            allow_hw_install=allow_hw_install,
            allow_hdd_update=allow_hdd_update,
            allow_gateway_table_deploy=allow_gateway_table_deploy,
            allow_ecu_mirror_deploy=allow_ecu_mirror_deploy,
            allow_smac_transfer_start=allow_smac_transfer_start,
            allow_smac_transfer_status=allow_smac_transfer_status,
            allow_sfa_deploy=allow_sfa_deploy,
        )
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

        def _resolve_tal_idr_backup_dir(
            ctx: ResolvedExecutionContext,
            tal_path_for_check: str,
            plan_hash_hint: str,
        ) -> tuple[str, bool, list[str], dict[str, Any] | None]:
            if not eff_allow_id_backup:
                return "", False, [], None
            has_step, step_ecus = _tal_has_id_backup_step(
                Path(tal_path_for_check),
                include_ecus_hex=include_ecus_hex,
                exclude_ecus_hex=excl,
            )
            if idr_backup_path:
                dir_err = _check_idr_backup_target_dir_empty(
                    idr_backup_path,
                    target_vin=ctx.vin,
                    op_label="esys_tal_execute(allow_id_backup=True)",
                )
                if dir_err is not None:
                    return "", has_step, step_ecus, dir_err
                return idr_backup_path, has_step, step_ecus, None
            if has_step and is_valid_vin(ctx.vin) and plan_hash_hint:
                auto_idr = cfg.paths.backups_dir / ctx.vin.strip().upper() / f"idr_tal_{plan_hash_hint[:16]}"
                dir_err = _check_idr_backup_target_dir_empty(
                    str(auto_idr),
                    target_vin=ctx.vin,
                    op_label="esys_tal_execute(allow_id_backup=True)",
                )
                if dir_err is not None:
                    return "", has_step, step_ecus, dir_err
                return str(auto_idr), has_step, step_ecus, None
            return "", has_step, step_ecus, None

        def _build_tal_exec_configs(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            verified_snapshots: dict[str, str] | None = None,
            verified_snapshot_lists: dict[str, list[str]] | None = None,
            idr_backup_override: str | None = None,
            idr_cli_dir: str = "",
            allowed_ecus_for_ncd: list[str] | None = None,
            ncd_bindings: dict[str, NcdEcuBinding] | None = None,
        ) -> tuple[Path, Path, list[str], list[dict[str, str]], list[str], str | None]:
            snaps = verified_snapshots or {}
            snap_lists = verified_snapshot_lists or {}
            eff_tal = snaps.get("tal_xml", tal_xml_path)
            eff_fa = snaps.get("fa_xml", fa_xml_path)
            eff_svt = snaps.get("svt_soll_xml", svt_soll_xml_path)
            eff_path_ncd = snaps.get("path_ncd", resolved_path_ncd) if resolved_path_ncd else ""
            raw_tal_ncds = snap_lists.get("ncds", resolved_tal_ncds)
            staged_tal_ncds: list[dict[str, str]] = []
            tal_ncd_warnings: list[str] = []
            eff_tal_ncds = raw_tal_ncds if eff_tal_coding_type == "ncd" else None
            if eff_tal_coding_type == "ncd" and raw_tal_ncds:
                ecu_hint_tal = normalize_ecu_hex(include_ecus_hex[0]) if (include_ecus_hex and len(include_ecus_hex) == 1) else ""
                unique_tal_ncds = (
                    list(ncd_bindings)
                    if ncd_bindings is not None
                    else list(raw_tal_ncds)
                )
                eff_tal_ncds, staged_tal_ncds, tal_ncd_warnings, tal_stage_err = _stage_ncd_files_for_esys(
                    unique_tal_ncds,
                    ecu_hint_tal,
                    [Path(eff_svt)],
                    stage_root=cfg.paths.exports_dir / f"esys_tal_ncd_stage_{unique_tag()}",
                    inside_snapshot_dir=bool(verified_snapshot_lists and "ncds" in snap_lists),
                    allowed_ecus_hex=allowed_ecus_for_ncd,
                    ncd_bindings=ncd_bindings,
                )
                if tal_stage_err:
                    return Path(), Path(), [], staged_tal_ncds, tal_ncd_warnings, tal_stage_err
            # Only snapshot idr_backup_path when it is an INPUT (allow_id_restore=True);
            # when eff_allow_id_backup=True without restore, pass the persistent reserved directory so finally: rmtree does NOT delete the vehicle's new IDR backup!
            if allow_id_restore:
                eff_idr_bkp = snaps.get("idr_backup_path", idr_backup_path) if idr_backup_path else ""
            elif idr_backup_override is not None:
                eff_idr_bkp = idr_backup_override
            else:
                eff_idr_bkp = idr_backup_path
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
                include_sfa_deploy=esys_cli.supports_sfa_deploy_filter(),
            )
            ex_cfg = esys_cli.write_tal_execution_config(
                tal_path=eff_tal, fa_path=eff_fa, svt_path=eff_svt, vin=ctx.vin,
                tal_filter_path=f_xml, idr_backup_path=eff_idr_bkp or None,
                coding_type=eff_tal_coding_type, ncd_list=eff_tal_ncds,
                path_ncd=eff_path_ncd or None, use_local_ncd=use_local_ncd,
                parallel_programming=parallel_programming, check_programming_counter=check_programming_counter,
                separate_reset_from_coding=separate_reset_from_coding,
                filter_preprocessing_only=filter_preprocessing_only,
                enable_expected_sgbmid_check_smac=enable_expected_sgbmid_check_smac,
                include_connection=not use_server,
                project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface, enet_ip=ctx.enet_ip,
                require_explicit_target=explicit_target,
            )
            b_args = ["-talexecution", str(ex_cfg)]
            if idr_cli_dir:
                # E-Sys only logs IDR_BACKUP_PATH from the config; without this option it saves to its own default folder.
                b_args += ["-idrbackup", idr_cli_dir]
            if ignore_bathaf:
                b_args.append("-ignoreBATHAF")
            return f_xml, ex_cfg, b_args, staged_tal_ncds, tal_ncd_warnings, None

        def _tal_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            fa_err = _check_tal_fa_vin(ctx)
            if fa_err is not None:
                return fa_err
            # A14: Inspect supplied TAL XML structure, explicit VIN conflicts, and non-empty post-filter scope before plan registration!
            tal_insp_dry, tal_val_err = validate_tal_xml_content(
                Path(tal_xml_path),
                expected_vin=ctx.vin,
                include_ecus_hex=include_ecus_hex,
                exclude_ecus_hex=excl,
                allowed_categories=tal_allowed_cats,
                require_explicit_cd_deploy=False,
                svt_soll_path=svt_soll_xml_path,
            )
            if tal_val_err is not None:
                if not getattr(pf, "passed", False) and tal_val_err.get("error_code") == "ERR_EMPTY_TAL_SCOPE":
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_SAFETY_BLOCKED",
                        "error": "SafetyGate blocked TAL flashing.",
                        "tal_validation_error": tal_val_err.get("error"),
                        "excluded_ecus_hex": excl,
                    }
                return {**tal_val_err, "excluded_ecus_hex": excl}
            unfiltered = tal_insp_dry.get("actions_outside_filter") or []
            if filter_preprocessing_only and unfiltered:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": (
                        "filter_preprocessing_only=True limits only the preprocessing, so E-Sys would still execute the actions of "
                        f"this TAL that the filter is meant to stop: {unfiltered[:20]}. Remove them from the TAL or leave the option off."
                    ),
                    "excluded_ecus_hex": excl,
                }
            missing_swes = (
                find_missing_swe_files(Path(tal_xml_path), cfg.paths.psdzdata_dir / "swe", tal_insp_dry, tal_allowed_cats)
                if eff_tal_coding_type != "ncd"
                else {}
            )
            dry_allowed_ecus: list[str] | None = None
            dry_ncd_bindings: dict[str, NcdEcuBinding] | None = None
            if eff_tal_coding_type == "ncd":
                dry_allowed_ecus, dry_ncd_bindings, b_code, b_err = _validate_and_bind_tal_ncds(
                    list(resolved_tal_ncds),
                    Path(svt_soll_xml_path),
                    tal_inspection=tal_insp_dry,
                )
                if b_err is not None:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": b_code or "ERR_INVALID_NCD",
                        "error": b_err,
                        "excluded_ecus_hex": excl,
                    }
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if idr_err is None:
                    id_restore_sources, idr_err = check_tal_restore_sources(
                        tal_xml_path, idr_backup_path, ctx.vin, include_ecus_hex=include_ecus_hex, exclude_ecus_hex=excl
                    )
                if idr_err is not None:
                    return idr_err
            idr_dir_dry = ""
            tal_has_idb_dry = False
            tal_idb_ecus_dry: list[str] = []
            if eff_allow_id_backup:
                idr_dir_dry, tal_has_idb_dry, tal_idb_ecus_dry, idr_dir_err = _resolve_tal_idr_backup_dir(
                    ctx,
                    tal_xml_path,
                    "PLAN_HASH_PREFIX",
                )
                if idr_dir_err is not None:
                    return idr_dir_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=bool(getattr(pf, "passed", False)),
                    idr_backup_override=idr_dir_dry if eff_allow_id_backup else None,
                    idr_cli_dir=idr_dir_dry if tal_has_idb_dry else "",
                    allowed_ecus_for_ncd=dry_allowed_ecus,
                    ncd_bindings=dry_ncd_bindings,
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
                err_code_tal_st = (
                    "ERR_NCD_TARGET_COLLISION"
                    if "ERR_NCD_TARGET_COLLISION" in stage_err
                    else ("ERR_AMBIGUOUS_NCD_ECU" if "ERR_AMBIGUOUS_NCD_ECU" in stage_err else "ERR_INVALID_NCD_FILENAME")
                )
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": err_code_tal_st,
                    "error": stage_err,
                }
            exec_res = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, timeout_s=7200, log_prefix="tal_exec")
            ok_dry = bool(exec_res.get("ok"))
            out_tal_dry: dict[str, Any] = {
                "coding_type": eff_tal_coding_type,
                "ok": ok_dry,
                "next_step": (
                    f"Verify preflight & TAL filter, then re-call 'esys_tal_execute' with dry_run=False, confirm_plan_hash='{pf.plan_hash}'."
                    if ok_dry
                    else "Dry-run failed; inspect 'execution' error before retrying."
                ),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "tal_inspection": tal_insp_dry,
                "excluded_ecus_hex": excl,
                "execution": exec_res,
                **missing_swes,
                **({"id_restore_sources": id_restore_sources} if allow_id_restore else {}),
            }
            if eff_allow_id_backup:
                out_tal_dry["idr_backup_plan"] = {
                    "tal_has_id_backup": tal_has_idb_dry,
                    "id_backup_ecus": tal_idb_ecus_dry,
                    "reserved_backup_dir": idr_backup_path or None,
                    "backup_dir_template": idr_dir_dry or None,
                    "preview_only": True,
                }
            if staged_ncds:
                out_tal_dry["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_dry["ncd_filename_warnings"] = ncd_warns
            return out_tal_dry

        def _tal_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant, steps: StepRecorder) -> dict[str, Any]:
            # Always execute against orchestrator's immutable SHA-256-verified snapshot copies (eliminates post-verify TOCTOU!)
            snaps = grant.verified_snapshots
            fa_err = _check_tal_fa_vin(
                ctx,
                fa_path_override=snaps.get("fa_xml"),
                svt_path_override=snaps.get("svt_soll_xml"),
            )
            if fa_err is not None:
                return fa_err
            # A14: Re-validate TAL XML on the verified snapshot before execution!
            tal_insp_live, tal_live_err = validate_tal_xml_content(
                Path(snaps.get("tal_xml") or tal_xml_path),
                expected_vin=ctx.vin,
                include_ecus_hex=include_ecus_hex,
                exclude_ecus_hex=excl,
                allowed_categories=tal_allowed_cats,
                require_explicit_cd_deploy=False,
                svt_soll_path=snaps.get("svt_soll_xml") or svt_soll_xml_path,
            )
            if tal_live_err is not None:
                return {**tal_live_err, "excluded_ecus_hex": excl}
            if filter_preprocessing_only and tal_insp_live.get("actions_outside_filter"):
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": "filter_preprocessing_only=True would let E-Sys execute TAL actions that the filter is meant to stop.",
                }
            live_allowed_ecus: list[str] | None = None
            live_ncd_bindings: dict[str, NcdEcuBinding] | None = None
            if eff_tal_coding_type == "ncd":
                snap_ncds_tal = grant.verified_snapshot_lists.get("ncds") or list(resolved_tal_ncds)
                snap_svt_soll_p = Path(snaps.get("svt_soll_xml") or svt_soll_xml_path)
                live_allowed_ecus, live_ncd_bindings, b_code_l, b_err_l = _validate_and_bind_tal_ncds(
                    list(snap_ncds_tal),
                    snap_svt_soll_p,
                    tal_inspection=tal_insp_live,
                )
                if b_err_l is not None:
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": b_code_l or "ERR_INVALID_NCD",
                        "error": b_err_l,
                        "excluded_ecus_hex": excl,
                    }
            if allow_id_restore:
                if not idr_backup_path:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": "allow_id_restore=True requires idr_backup_path with verified VIN provenance."}
                orig_idr_err = _validate_idr_backup_vin_shared(idr_backup_path, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                if orig_idr_err is None:
                    # E-Sys opens the original paths written in the TAL, so those are checked, not the snapshot copies.
                    _, orig_idr_err = check_tal_restore_sources(
                        snaps.get("tal_xml") or tal_xml_path,
                        idr_backup_path,
                        ctx.vin,
                        include_ecus_hex=include_ecus_hex,
                        exclude_ecus_hex=excl,
                    )
                if orig_idr_err is not None:
                    return orig_idr_err
                idr_snap = snaps.get("idr_backup_path", idr_backup_path)
                if idr_snap != idr_backup_path:
                    idr_err = _validate_idr_backup_vin_shared(idr_snap, ctx.vin, op_label="esys_tal_execute(allow_id_restore=True)")
                    if idr_err is not None:
                        return idr_err
            eff_idr_dir_live = ""
            tal_has_idb_live = False
            tal_idb_ecus_live: list[str] = []
            if eff_allow_id_backup:
                eff_idr_dir_live, tal_has_idb_live, tal_idb_ecus_live, idr_live_dir_err = _resolve_tal_idr_backup_dir(
                    ctx,
                    snaps.get("tal_xml", tal_xml_path),
                    grant.plan_hash,
                )
                if idr_live_dir_err is not None:
                    return idr_live_dir_err
                if eff_idr_dir_live and tal_has_idb_live:
                    try:
                        Path(eff_idr_dir_live).mkdir(parents=True, exist_ok=True)
                    except OSError as mk_exc:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_SAFETY_BLOCKED",
                            "error": f"Failed to reserve IDR backup directory '{eff_idr_dir_live}': {mk_exc}",
                        }
                    recheck_err = _check_idr_backup_target_dir_empty(
                        eff_idr_dir_live,
                        target_vin=ctx.vin,
                        op_label="esys_tal_execute(allow_id_backup=True)",
                    )
                    if recheck_err is not None:
                        return recheck_err
            try:
                f_xml, ex_cfg, b_args, staged_ncds, ncd_warns, stage_err = _build_tal_exec_configs(
                    ctx,
                    explicit_target=True,
                    verified_snapshots=snaps,
                    verified_snapshot_lists=grant.verified_snapshot_lists,
                    idr_backup_override=eff_idr_dir_live if eff_allow_id_backup else None,
                    idr_cli_dir=eff_idr_dir_live if tal_has_idb_live else "",
                    allowed_ecus_for_ncd=live_allowed_ecus,
                    ncd_bindings=live_ncd_bindings,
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
                    "error_code": "ERR_AMBIGUOUS_NCD_ECU" if "ERR_AMBIGUOUS_NCD_ECU" in stage_err else "ERR_INVALID_NCD_FILENAME",
                    "error": stage_err,
                }
            # A01 + #05: Final telemetry freshness check right before invoking -talexecution AND inside run_batch right before Popen!
            fresh_chk_tal = orch.make_freshness_checker(spec, ctx)
            stale_pre_tal = fresh_chk_tal()
            if stale_pre_tal is not None:
                return not_sent(stale_pre_tal, tal_filter_xml=str(f_xml), tal_exec_config=str(ex_cfg), excluded_ecus_hex=excl)
            exec_res = steps.run(
                "",
                "tal_execution",
                lambda: orch.dispatch_with_freshness(
                    esys_cli.run_batch,
                    b_args,
                    use_server=use_server,
                    dry_run=False,
                    timeout_s=7200,
                    log_prefix="tal_exec",
                    assert_fresh=fresh_chk_tal,
                ),
            )
            if is_stale_refusal(exec_res):
                return not_sent(exec_res, tal_filter_xml=str(f_xml), tal_exec_config=str(ex_cfg), excluded_ecus_hex=excl)
            out_tal_live: dict[str, Any] = {
                "ok": bool(exec_res.get("ok")),
                "tal_filter_xml": str(f_xml),
                "tal_exec_config": str(ex_cfg),
                "tal_inspection": tal_insp_live,
                "excluded_ecus_hex": excl,
                "execution": exec_res,
            }
            if staged_ncds:
                out_tal_live["staged_ncd_files"] = staged_ncds
            if ncd_warns:
                out_tal_live["ncd_filename_warnings"] = ncd_warns
            if eff_allow_id_backup:
                idr_backup_result, idr_man_str, idr_man_warn = _finalize_tal_idr_backup(
                    exec_ok=bool(exec_res.get("ok")),
                    tal_has_id_backup=tal_has_idb_live,
                    id_backup_ecus=tal_idb_ecus_live,
                    eff_idr_dir=eff_idr_dir_live,
                    target_vin=ctx.vin,
                    tal_xml_path=str(tal_xml_path),
                )
                out_tal_live["execution_ok"] = bool(exec_res.get("ok"))
                if idr_man_str:
                    out_tal_live["idr_manifest"] = idr_man_str
                if idr_man_warn:
                    out_tal_live["idr_manifest_warning"] = idr_man_warn
                out_tal_live["idr_backup_result"] = idr_backup_result
                out_tal_live["idr_backup_created"] = bool(idr_backup_result.get("idr_backup_created"))
                # P1-17 / #25: If an expected idBackup was not produced or failed locally after execution succeeded,
                # report partial result alongside execution_ok=True and NEVER suggest re-running TAL for a local IDR error.
                if bool(exec_res.get("ok")) and tal_has_idb_live and not idr_backup_result.get("idr_backup_ready_for_restore"):
                    out_tal_live["partial"] = True
                    # The flash itself is confirmed, the backup it should have written is not: PARTIAL, not a full success.
                    out_tal_live["completed_steps"] = steps.confirmed
                    out_tal_live["unconfirmed_steps"] = ["idr_backup"]
                    if idr_backup_result.get("local_idr_error"):
                        out_tal_live["idr_local_error"] = True
                        out_tal_live["do_not_rerun_tal"] = True
                    base_idr_warn = (
                        idr_man_warn
                        or str(idr_backup_result.get("error") or "")
                        or str(idr_backup_result.get("reason") or "")
                        or "TAL execution succeeded, but expected IDR backup was not created."
                    )
                    if idr_backup_result.get("local_idr_error") and "do not re-run tal" not in base_idr_warn.lower():
                        base_idr_warn = (
                            f"{base_idr_warn} (TAL already succeeded on the vehicle; this is a local IDR error — do NOT re-run TAL.)"
                        )
                    out_tal_live["idr_backup_warning"] = base_idr_warn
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
                **({"ncds": list(resolved_tal_ncds)} if resolved_tal_ncds else {}),
                **({"path_ncd": resolved_path_ncd} if resolved_path_ncd else {}),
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
                "filter_preprocessing_only": filter_preprocessing_only,
                "enable_expected_sgbmid_check_smac": enable_expected_sgbmid_check_smac,
                "use_local_ncd": use_local_ncd,
                "path_ncd": resolved_path_ncd,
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
                live_fn=with_step_record(_tal_live, bus_owner="esys"),
                extra_block_details=lambda ctx: {
                    "excluded_ecus_hex": excl,
                },
            )
        )
