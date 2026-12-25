"""E-Sys live FDL/FA coding execution and TAL flashing execution tools."""

from __future__ import annotations

import re
from datetime import (
    datetime,
    timezone,
)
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
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
)
from ..safety import (
    extract_cafd_id_and_version,
    extract_fa_xml_vin,
    is_valid_vin,
    normalize_ecu_hex,
    validate_fa_svt_vin_binding,
)
from ..server_helpers import (
    _decode_ncd_header_text,
    _extract_ecus_from_svt,
    _extract_ncd_cafd_sgbmid_from_bytes,
    _extract_svt_cafds_for_ecu,
    _extract_svt_ecu_cafd_sgbmids,
    _protected_dme_addrs,
    _read_ncd_bytes_for_id,
    _resolve_safe_export_path,
    _stage_ncd_files_for_esys,
    _validate_idr_backup_vin_shared,
    _validate_ncd_files_for_ecu,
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


def register_esys_coding_flash_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    esys_cli = ctx.esys_cli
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
        coding_type: Annotated[str, Field(description="Coding mode: 'fa' (VO), 'shipment', or 'ncd' (FDL).")] = "fa",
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
        dry_run: DryRunParam = True,
    ) -> str:
        """Execute VO (`coding_type='fa'`) or FDL (`coding_type='ncd'`) coding across ANY BMW series via official E-Sys 23.10–26.10+ `-talexecution` with strict `cdDeploy`-only `TAL_FILTER`, DME 0x12/0x13 protection, and SHA-256 content-bound `plan_hash`."""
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
        for raw_p, lbl, req in (
            (fa_xml_path, "fa_xml_path", True),
            (svt_xml_path, "svt_xml_path", True),
            (svt_soll_xml_path, "svt_soll_xml_path", False),
            (tal_xml_path, "tal_xml_path", False),
        ):
            p_err = _validate_input_file_path(raw_p, lbl, required=req)
            if p_err is not None:
                return err_response(p_err[0], p_err[1])
        for np in ncd_paths or []:
            np_err = _validate_input_file_path(np, "ncd file", required=True)
            if np_err is not None:
                return err_response(np_err[0], np_err[1])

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
            f_xml = esys_cli.build_tal_filter_xml(
                include_ecus_hex=[ecu_diag_hex],
                coding_only=True,
                include_sfa_deploy=esys_cli.supports_sfa_deploy_filter(),
            )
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
        vin: VinReqParam,
        fa_xml_path: FaXmlPathParam,
        svt_soll_xml_path: SvtSollXmlPathParam,
        tal_xml_path: TalXmlPathParam,
        exclude_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclude from TAL execution.")] = None,
        include_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclusively include in TAL.")] = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        allow_bl_update: Annotated[bool, Field(description="Allow blFlash bootloader update actions in TAL filter.")] = True,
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
        coding_type: Annotated[str, Field(description="Coding source for cdDeploy: 'fa', 'shipment', or 'ncd'.")] = "fa",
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
        """Execute headless E-Sys 23.10–26.10+ TAL flashing across ANY BMW series with XSD-valid `TAL_FILTER`, mandatory DME 0x12 & 0x13 protection, mandatory SHA-256 content-bound `confirm_plan_hash` on live flash, and full granular flash controls."""
        for raw_p, lbl in (
            (tal_xml_path, "tal_xml_path"),
            (fa_xml_path, "fa_xml_path"),
            (svt_soll_xml_path, "svt_soll_xml_path"),
        ):
            p_err = _validate_input_file_path(raw_p, lbl, required=True)
            if p_err is not None:
                return err_response(p_err[0], p_err[1])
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
                ncd_p_err = _validate_input_file_path(raw_tal_ncd, "ncd file", required=True)
                if ncd_p_err is not None:
                    return err_response(ncd_p_err[0], ncd_p_err[1])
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
                "filter_preprocessing_only": filter_preprocessing_only,
                "enable_expected_sgbmid_check_smac": enable_expected_sgbmid_check_smac,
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
