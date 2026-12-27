"""E-Sys FSC/SWT lifecycle, advanced ECU batch/server commands, and secure diagnostics (SFA/SecOC) tools."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..bmw_dictionaries import (
    FSC_DESCRIPTIONS,
    SFA_TOKEN_DESCRIPTIONS,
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
)
from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    err_response,
    json_dumps as _json,
    unique_tag,
)
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
)
from ..safety import (
    OperationRisk,
    extract_fa_xml_vin,
    is_valid_vin,
    normalize_ecu_hex,
)
from ..server_helpers import (
    _build_psdz_live_params,
    _collect_existing_artifact_paths,
    _default_psdz_port,
    _protected_dme_addrs,
    _resolve_esys_target,
    _resolve_existing_path_candidates,
    _resolve_live_ctx,
    _resolve_safe_export_path,
    _validate_batch_output_args,
    _validate_properties_target_binding,
)
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam, ConfirmPlanHashParam, ConfirmStationaryParam, DiagAddrsParam,
    DryRunParam, EcuDiagHexParam, EnetIpParam, FaXmlPathParam, InterfaceParam,
    ProjectParam, RpmParam, SvtSollXmlPathParam, SvtXmlPathParam, TalXmlPathParam,
    UseServerParam, VehicleInfoParam, VinParam, VoltageParam,
)


def _resolve_safe_input_path(
    raw: str,
    *,
    label: str,
    esys_cwd: Path,
    esys_home: Path,
    allow_dir: bool = False,
) -> tuple[Path | None, tuple[str, str] | None]:
    """Validates raw input path syntax/reparse points BEFORE filesystem probes and resolves relative paths."""
    val = str(raw or "").strip()
    if not val or val.startswith("-"):
        return None, ("ERR_INVALID_INPUT", f"Invalid {label}: {val!r}")
    try:
        _assert_no_symlink_or_junction(Path(val), label)
    except OSError as exc:
        return None, ("ERR_INVALID_INPUT", str(exc))
    cand = _resolve_existing_path_candidates(val, esys_cwd, esys_home)
    if cand is None:
        return None, ("ERR_FILE_NOT_FOUND", f"{label} not found: {val}")
    try:
        _assert_no_symlink_or_junction(cand, label)
        resolved = cand.resolve()
        _assert_no_symlink_or_junction(resolved, label)
    except OSError as exc:
        return None, ("ERR_INVALID_INPUT", str(exc))
    if not (resolved.is_file() or (allow_dir and resolved.is_dir())):
        return None, ("ERR_FILE_NOT_FOUND", f"{label} not found: {val}")
    return resolved, None


def _extract_flag_vals(extras: list[str], flag: str, ctx_label: str) -> tuple[list[str], tuple[str, str] | None]:
    """Extracts values for a repeated CLI flag, rejecting missing or leading-'-' values."""
    vals: list[str] = []
    i = 0
    while i < len(extras):
        if str(extras[i] or "").strip().lower() == flag:
            if i + 1 >= len(extras):
                return [], ("ERR_INVALID_INPUT", f"Missing value after '{flag}' for {ctx_label}.")
            val = str(extras[i + 1] or "").strip()
            if not val or val.startswith("-"):
                return [], ("ERR_INVALID_INPUT", f"Invalid value after '{flag}' for {ctx_label}: {val!r}.")
            vals.append(val)
            i += 2
            continue
        i += 1
    return vals, None


def _validate_2610_security_lifecycle_args(
    cmd_lower: str,
    extras: list[str],
    *,
    esys_cwd: Path,
    esys_home: Path,
) -> tuple[str, str] | None:
    """Validates mandatory flags and existing input files for E-Sys 26.10 security_lifecycle commands."""
    if cmd_lower == "-writeecucertificatecrl":
        diag_vals, err = _extract_flag_vals(extras, "-diagaddress", "-writeEcuCertificateCRL")
        if err:
            return err
        crl_vals, err = _extract_flag_vals(extras, "-crl", "-writeEcuCertificateCRL")
        if err:
            return err
        if len(diag_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeEcuCertificateCRL requires exactly one '-diagaddress <hex>' argument.")
        sub_toks = [t for t in re.split(r"[,;=:\s]+", diag_vals[0]) if t]
        if len(sub_toks) != 1 or not normalize_ecu_hex(sub_toks[0]):
            return (
                "ERR_INVALID_INPUT",
                f"-writeEcuCertificateCRL '-diagaddress' must be a single valid 1-byte ECU hex address (0x00..0xFF); got {diag_vals[0]!r}.",
            )
        if len(crl_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeEcuCertificateCRL requires exactly one '-crl <file>' argument.")
        _, crl_err = _resolve_safe_input_path(crl_vals[0], label="CRL file for '-crl'", esys_cwd=esys_cwd, esys_home=esys_home)
        return crl_err

    if cmd_lower == "-writesecuretokentoobdfirewall":
        if any(str(a or "").strip().lower() == "-tokenset" for a in extras):
            return ("ERR_INVALID_INPUT", "-writeSecureTokenToOBDFirewall uses '-token <file>' (not '-tokenset').")
        tok_vals, err = _extract_flag_vals(extras, "-token", "-writeSecureTokenToOBDFirewall")
        if err:
            return err
        if len(tok_vals) != 1:
            return ("ERR_INVALID_INPUT", "-writeSecureTokenToOBDFirewall requires exactly one '-token <file>' argument.")
        _, tok_err = _resolve_safe_input_path(tok_vals[0], label="Token file for '-token'", esys_cwd=esys_cwd, esys_home=esys_home)
        return tok_err

    return None


_DISALLOWED_SECONDARY_CMDS = (
    (ALLOWED_BATCH_COMMANDS - {"-help", "-?"})
    | SERVER_BATCH_COMMANDS
    | {"-server", "-talexecution", "-swtaction", "-writevcmmaster", "-writevcmbackup"}
)


def _validate_opt_paths(paths: list[tuple[str, str]], *, exports_dir: Path | None = None) -> str | None:
    """Validates non-empty path params with _assert_no_symlink_or_junction BEFORE any filesystem/target probe."""
    for raw, label in paths:
        if not raw:
            continue
        s = str(raw)
        if not s.strip():
            return f"Invalid {label}: must not be whitespace-only"
        try:
            p = Path(s)
            _assert_no_symlink_or_junction(p, label)
            if exports_dir is not None and not p.is_absolute():
                _assert_no_symlink_or_junction(exports_dir / p, label)
        except OSError as exc:
            return str(exc)
    return None


def _validate_extra_arg_tokens(extras: list[str]) -> str | None:
    """Rejects NUL/control chars, UNC / mixed-slash UNC, and NTFS ADS tokens in extra_args before any filesystem probe."""
    for tok in extras:
        s = str(tok or "")
        if "\0" in s or "\r" in s or "\n" in s:
            return f"Invalid control/NUL character in extra_args token: {tok!r}"
        st = s.strip()
        if not st or st.startswith("-"):
            continue
        norm = st.replace("/", "\\")
        if norm.startswith("\\\\"):
            return f"Refusing UNC/device path in extra_args: {tok!r}"
        colon_tail = (
            norm[2:] if (len(norm) >= 3 and norm[0].isalpha() and norm[1] == ":" and norm[2] == "\\") else norm
        )
        if ":" in colon_tail:
            return f"Refusing NTFS ADS/colon path in extra_args: {tok!r}"
    return None


def _check_raw_out_arg(extras: list[str], out_idx: int, exports_dir: Path, label: str) -> str | None:
    """Runs _assert_no_symlink_or_junction on raw '-out' (and exports_dir / raw when relative) BEFORE path resolution."""
    if out_idx + 1 >= len(extras):
        return f"Missing output path after '-out' for {label}"
    raw_out = str(extras[out_idx + 1] or "").strip()
    if not raw_out or raw_out.startswith("-"):
        return f"Missing or invalid output path after '-out' for {label}: {raw_out!r}"
    try:
        raw_p = Path(raw_out)
        _assert_no_symlink_or_junction(raw_p, f"{label} '-out' path")
        if not raw_p.is_absolute():
            _assert_no_symlink_or_junction(exports_dir / raw_p, f"{label} '-out' path")
    except OSError as exc:
        return str(exc)
    return None


def _infer_batch_target_ecus(cmd_lower: str, extras: list[str], protected_dmes: list[str]) -> list[str]:
    """Infers scoped ECU targets from -diagaddress; fails closed to protected_dmes for vehicle-wide/unparseable args."""
    has_svt = any(str(a or "").strip().lower() == "-svt" for a in extras)
    explicit: list[str] = []
    unparseable = False
    i = 0
    while i < len(extras):
        if str(extras[i] or "").strip().lower() == "-diagaddress":
            if i + 1 >= len(extras):
                unparseable = True
                i += 1
                continue
            sub_toks = [t for t in re.split(r"[,;=:\s]+", str(extras[i + 1] or "").strip()) if t]
            if not sub_toks:
                unparseable = True
            for sub_tok in sub_toks:
                nt = normalize_ecu_hex(sub_tok)
                if not nt:
                    unparseable = True
                elif nt not in explicit:
                    explicit.append(nt)
            i += 2
        else:
            i += 1
    single_scoped = (
        (cmd_lower in {"-deletesecuretoken", "-clearsecuretoken"} and not has_svt)
        or (cmd_lower == "-writeecucertificatecrl" and len(explicit) == 1)
    )
    targets = list(explicit) if (explicit and not unparseable and single_scoped) else list(protected_dmes)
    for raw_tok in (str(a) for a in extras):
        for sub_tok in re.split(r"[,;=:\s]+", raw_tok):
            nt = normalize_ecu_hex(sub_tok)
            if nt in protected_dmes and nt not in targets:
                targets.append(nt)
    return targets


def register_esys_security_tools(mcp: Any, ctx: ServerContext) -> None:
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
    def esys_fsc_swt(
        action: Annotated[str, Field(description="FSC/SWT action: 'describe', 'status', 'write_vin', 'store', 'update', 'upgrade', or 'deactivate'.")],
        vin: VinParam = "",
        ecu_diag_hex: EcuDiagHexParam = "",
        base_variant: Annotated[str, Field(description="ECU base variant name (e.g. 'HU_MGU', 'DME_BAC2').")] = "",
        application_number: Annotated[str, Field(description="FSC Application Number (AppID) in hex (e.g. '0x00A8').")] = "",
        upgrade_index: Annotated[str, Field(description="FSC Upgrade Index in hex (default '0001').")] = "0001",
        fsc_file_path: Annotated[str, Field(description="Path to FSC/SWT certificate or code file.")] = "",
        fa_xml_path: FaXmlPathParam = "",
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
        """Full BMW FSC/SWT manager via official E-Sys 23.10–26.10+ Batch + offline FSC AppID descriptions: `describe` (offline FSC AppID lookup), `status` (`-swtstatus` enriched with FSC descriptions) or `write_vin|store|update|upgrade|deactivate` (auto-generates official `swtaction.properties` with DME 0x12/0x13 lock & FA VIN binding)."""
        act = action.lower().strip()
        if act == "describe":
            if application_number and application_number.strip():
                return _json({"ok": True, "action": "describe", "fsc": lookup_fsc_description(application_number, upgrade_index)})
            return _json({"ok": True, "action": "describe", "count": len(FSC_DESCRIPTIONS), "fsc_descriptions": FSC_DESCRIPTIONS})

        fsc_p_err = _validate_opt_paths([(fa_xml_path, "fa_xml_path"), (fsc_file_path, "fsc_file_path")])
        if fsc_p_err:
            return err_response("ERR_INVALID_INPUT", fsc_p_err)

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
        batch_command: Annotated[str, Field(description="E-Sys batch/server command or '-<cmd>' flag (blocks -talexecution/-swtaction).")],
        extra_args: Annotated[list[str] | None, Field(description="Additional E-Sys batch CLI flag/value pairs.")] = None,
        attach_connection_config: Annotated[bool | None, Field(description="Override auto-attaching -connection config (None = auto).")] = None,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
        fa_xml_path: FaXmlPathParam = "",
        svt_xml_path: SvtXmlPathParam = "",
        svt_mode: Annotated[str, Field(description="SVT source mode for batch commands (e.g. 'svtecu', 'svt').")] = "svtecu",
        ecu_list: Annotated[list[str] | None, Field(description="Optional list of target ECU hex addresses or names.")] = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
    ) -> str:
        """100% E-Sys 23.10–26.10+ advanced & server controller: `server_start|server_check|server_open|server_close|server_abort_tal|server_stop|server_reset_lock`, `compare_cvn`, `cvn_calc`, `list_pdx_swe_versions`, `ncd_to_fwl_batch`, `pdx_edit`, or ANY official `-<batch_command>` (blocks `-talexecution`/`-swtaction`, enforces SafetyGate + DME lock)."""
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

        secondary_hits = [fl for fl in extra_flags_lower if fl in _DISALLOWED_SECONDARY_CMDS]
        if secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Secondary E-Sys batch/server command flag(s) {secondary_hits} are blocked in extra_args; invoke each command via its dedicated tool or primary batch_command.",
                extra={"blocked_by_safety": True, "blocked_flags": secondary_hits},
            )
        adv_p_err = _validate_opt_paths([(fa_xml_path, "fa_xml_path"), (svt_xml_path, "svt_xml_path")])
        if adv_p_err:
            return err_response("ERR_INVALID_INPUT", adv_p_err)
        adv_tok_err = _validate_extra_arg_tokens(extras)
        if adv_tok_err:
            return err_response("ERR_INVALID_INPUT", adv_tok_err)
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
            if dry_run:
                return _json(esys_cli.run_batch(["-check"], use_server=True, dry_run=True, timeout_s=30))
            # Snapshot session generation BEFORE running -check/process scan so a concurrent server_open can NEVER be clobbered!
            gen_before = arbiter.get_esys_server_session_generation()
            res = esys_cli.run_batch(["-check"], use_server=True, dry_run=False, timeout_s=30)
            if res.get("exit_code") == 3:
                absent, _ = _esys_server_process_confirmed_absent()
                if absent:
                    arbiter.set_esys_server_connection(False, expected_generation=gen_before)
            return _json(res)
        if lc in ("server_stop", "server_close"):
            flag_sc = "-stop" if lc == "server_stop" else "-closeconnection"
            if dry_run:
                res = esys_cli.run_batch([flag_sc], use_server=True, dry_run=True, timeout_s=30)
            else:
                with arbiter.acquire("esys", f"esys_{lc}", use_esys_server=True):
                    res = esys_cli.run_batch([flag_sc], use_server=True, dry_run=False, timeout_s=30)
                    should_clear = bool(res.get("ok")) or (
                        res.get("exit_code") == 3 and _esys_server_process_confirmed_absent()[0]
                    )
                    if should_clear and not arbiter.set_esys_server_connection(False):
                        return err_response(
                            "ERR_STATE_PERSIST_FAILED",
                            f"E-Sys server {flag_sc} completed, but failed to persist cleared session state to disk; bus lock remains active.",
                            extra={"execution": res, "esys_server_connection_open": True},
                        )
            safety.write_audit("esys_ecu_advanced", {"cmd": lc, "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc == "server_abort_tal":
            srv_open, sess_vin, sess_ip, sess_gen, active_tal_id = arbiter.get_esys_server_session_snapshot()
            if not srv_open or (not sess_vin and not sess_ip):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "No active E-Sys Batch Server session is tracked by arbiter; refusing to send global -aborttalexecution against an untracked/external session.",
                    extra={"blocked_by_safety": True},
                )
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
                cur_open, _cur_vin, _cur_ip, cur_gen, cur_tal_id = arbiter.get_esys_server_session_snapshot()
                if not cur_open or cur_gen != sess_gen or (active_tal_id and cur_tal_id != active_tal_id):
                    return {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_SESSION_GENERATION_CHANGED",
                        "error": f"E-Sys Batch Server session changed before abort (expected gen={sess_gen}, actual open={cur_open}, gen={cur_gen}); re-run dry_run=True.",
                        "expected_session_generation": sess_gen,
                        "current_session_generation": cur_gen,
                    }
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
                extra_plan_fields={
                    "esys_server_session_open": True,
                    "session_ip": sess_ip,
                    "session_vin": sess_vin,
                    "session_generation": sess_gen,
                    **({"active_tal_id": active_tal_id} if active_tal_id else {}),
                },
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
        if lc in ("list_pdx_swe_versions", "listpdxsweversions", "-listpdxsweversions"):
            if "-connection" in extra_flags_lower:
                return err_response("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline list_pdx_swe_versions.", extra={"blocked_by_safety": True})
            if any(f not in {"-processclass", "-whitelist", "-blacklist"} for f in extra_flags_lower):
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Only '-processClass', '-whitelist', and '-blacklist' flags are allowed for list_pdx_swe_versions.",
                    extra={"blocked_by_safety": True},
                )
            if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", "list_pdx_swe_versions requires a PDX file path as the first entry in extra_args.")
            esys_cwd_pdx = cfg.paths.esys_home / "lib" / "environment"
            pdx_in_swe, pdx_err = _resolve_safe_input_path(str(extras[0]), label="PDX file", esys_cwd=esys_cwd_pdx, esys_home=cfg.paths.esys_home)
            if pdx_err or pdx_in_swe is None:
                return err_response(*(pdx_err or ("ERR_FILE_NOT_FOUND", f"PDX file not found: {extras[0]}")))
            extras[0] = str(pdx_in_swe)
            idx_p = 1
            while idx_p < len(extras):
                fl_p = str(extras[idx_p] or "").strip().lower()
                if fl_p in ("-processclass", "-whitelist", "-blacklist"):
                    if idx_p + 1 >= len(extras) or not str(extras[idx_p + 1] or "").strip() or str(extras[idx_p + 1]).strip().startswith("-"):
                        return err_response("ERR_INVALID_INPUT", f"Missing value after '{extras[idx_p]}' for list_pdx_swe_versions.")
                    if fl_p in ("-whitelist", "-blacklist"):
                        lst_p, lst_err = _resolve_safe_input_path(
                            str(extras[idx_p + 1]), label=f"File for '{extras[idx_p]}'", esys_cwd=esys_cwd_pdx, esys_home=cfg.paths.esys_home
                        )
                        if lst_err or lst_p is None:
                            return err_response(*(lst_err or ("ERR_FILE_NOT_FOUND", f"File not found for '{extras[idx_p]}': {extras[idx_p + 1]}")))
                        extras[idx_p + 1] = str(lst_p)
                    idx_p += 2
                    continue
                idx_p += 1
            args = ["-listPdxSweVersions"] + extras
            if use_server and not dry_run:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_list_pdx_swe_versions",
                    use_esys_server=True,
                    fn=lambda: esys_cli.run_batch(args, use_server=True, dry_run=False, log_prefix="pdx_swe_versions", mutating=False),
                )
            else:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run, log_prefix="pdx_swe_versions", mutating=False)
            safety.write_audit("esys_ecu_advanced", {"cmd": "-listPdxSweVersions", "dry_run": dry_run, "ok": res.get("ok")})
            return _json(res)
        if lc in ("ncd_to_fwl_batch", "ncd2fwl", "-ncd2fwl"):
            if "-connection" in extra_flags_lower:
                return err_response("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline ncd_to_fwl_batch.", extra={"blocked_by_safety": True})
            if any(f not in {"-out"} for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", "Only '-out' is allowed in extra_args for ncd_to_fwl_batch.", extra={"blocked_by_safety": True})
            if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", "ncd_to_fwl_batch requires an NCD file path as the first entry in extra_args.")
            esys_cwd_ncd = cfg.paths.esys_home / "lib" / "environment"
            ncd_in_p, ncd_err = _resolve_safe_input_path(str(extras[0]), label="NCD file", esys_cwd=esys_cwd_ncd, esys_home=cfg.paths.esys_home)
            if ncd_err or ncd_in_p is None:
                return err_response(*(ncd_err or ("ERR_FILE_NOT_FOUND", f"NCD file not found: {extras[0]}")))
            extras[0] = str(ncd_in_p)
            if "-out" in extra_flags_lower:
                out_indices_n = [i for i, a in enumerate(extras) if str(a or "").strip().lower() == "-out"]
                if len(out_indices_n) != 1:
                    return err_response("ERR_INVALID_INPUT", "ncd_to_fwl_batch accepts at most one '-out <dir>' argument.")
                raw_out_err = _check_raw_out_arg(extras, out_indices_n[0], cfg.paths.exports_dir, "ncd_to_fwl_batch")
                if raw_out_err:
                    return err_response("ERR_INVALID_INPUT", raw_out_err)
                out_ncd_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
                if out_ncd_err:
                    return err_response("ERR_INVALID_INPUT", out_ncd_err)
                out_dir_ncd = str(extras[out_indices_n[0] + 1])
                out_ncd_p = Path(out_dir_ncd)
                try:
                    _assert_no_symlink_or_junction(out_ncd_p, "ncd_to_fwl_batch '-out' path")
                except OSError as exc:
                    return err_response("ERR_INVALID_INPUT", str(exc))
                if out_ncd_p.exists():
                    return err_response("ERR_INVALID_INPUT", f"ncd_to_fwl_batch '-out' path already exists (specify a fresh directory inside exports_dir): {out_dir_ncd}")
                if not dry_run:
                    out_ncd_p.mkdir(parents=True, exist_ok=True)
            else:
                out_dir_p = cfg.paths.exports_dir / f"ncd2fwl_{unique_tag()}"
                if not dry_run:
                    out_dir_p.mkdir(parents=True, exist_ok=True)
                out_dir_ncd = str(out_dir_p)
                extras = [*extras, "-out", out_dir_ncd]
            args = ["-ncd2Fwl"] + extras
            if use_server and not dry_run:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_ncd2fwl",
                    use_esys_server=True,
                    fn=lambda: esys_cli.run_batch(args, use_server=True, dry_run=False, log_prefix="ncd2fwl", mutating=False),
                )
            else:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run, log_prefix="ncd2fwl", mutating=False)
            res["out_dir"] = out_dir_ncd
            safety.write_audit("esys_ecu_advanced", {"cmd": "-ncd2Fwl", "dry_run": dry_run, "ok": res.get("ok"), "out_dir": out_dir_ncd})
            return _json(res)
        if lc in ("pdx_edit", "pdxedit", "-pdxedit"):
            if "-connection" in extra_flags_lower:
                return err_response("ERR_SAFETY_BLOCKED", "'-connection' is not allowed in offline pdx_edit.", extra={"blocked_by_safety": True})
            pdx_edit_allowed = {"-config", "-out", "-uncompressedpdx", "-saveextractedpdxfolder", "-loadextractedpdx"}
            if any(f not in pdx_edit_allowed for f in extra_flags_lower):
                return err_response("ERR_SAFETY_BLOCKED", f"Unsupported flag(s) in pdx_edit extra_args; allowed: {sorted(pdx_edit_allowed)}.", extra={"blocked_by_safety": True})
            if not extras or not str(extras[0] or "").strip() or str(extras[0]).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", "pdx_edit requires a source PDX file path as the first entry in extra_args.")
            esys_cwd_pe = cfg.paths.esys_home / "lib" / "environment"
            pdx_in_pe, pe_src_err = _resolve_safe_input_path(
                str(extras[0]), label="Source PDX", esys_cwd=esys_cwd_pe, esys_home=cfg.paths.esys_home, allow_dir=("-loadextractedpdx" in extra_flags_lower)
            )
            if pe_src_err or pdx_in_pe is None:
                return err_response(*(pe_src_err or ("ERR_FILE_NOT_FOUND", f"Source PDX not found: {extras[0]}")))
            extras[0] = str(pdx_in_pe)
            cfg_indices = [i for i, a in enumerate(extras) if str(a or "").strip().lower() == "-config"]
            if len(cfg_indices) != 1 or cfg_indices[0] + 1 >= len(extras):
                return err_response("ERR_INVALID_INPUT", "pdx_edit requires exactly one '-config <xml>' argument.")
            cfg_p, cfg_err = _resolve_safe_input_path(str(extras[cfg_indices[0] + 1]), label="pdx_edit config XML", esys_cwd=esys_cwd_pe, esys_home=cfg.paths.esys_home)
            if cfg_err or cfg_p is None:
                return err_response(*(cfg_err or ("ERR_FILE_NOT_FOUND", f"pdx_edit config XML not found: {extras[cfg_indices[0] + 1]}")))
            extras[cfg_indices[0] + 1] = str(cfg_p)
            out_indices = [i for i, a in enumerate(extras) if str(a or "").strip().lower() == "-out"]
            if len(out_indices) != 1:
                return err_response("ERR_SAFETY_BLOCKED", "pdx_edit (-pdxEdit) requires an explicit '-out <path>' inside exports_dir so the source PDX is NEVER mutated in-place.", extra={"blocked_by_safety": True})
            raw_pe_out_err = _check_raw_out_arg(extras, out_indices[0], cfg.paths.exports_dir, "pdx_edit")
            if raw_pe_out_err:
                return err_response("ERR_INVALID_INPUT", raw_pe_out_err)
            out_pe_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
            if out_pe_err:
                return err_response("ERR_INVALID_INPUT", out_pe_err)
            out_pdx_str = str(extras[out_indices[0] + 1])
            try:
                _assert_no_symlink_or_junction(Path(out_pdx_str), "pdx_edit '-out' path")
                out_p = Path(out_pdx_str).resolve()
                src_p = pdx_in_pe.resolve()
                exports_root = cfg.paths.exports_dir.resolve()
                out_p.relative_to(exports_root)
            except (OSError, ValueError) as exc:
                return err_response("ERR_INVALID_INPUT", f"Unsafe pdx_edit '-out' path: {exc}")
            if out_p == src_p or out_p == src_p.parent or src_p in out_p.parents or out_p in src_p.parents:
                return err_response("ERR_SAFETY_BLOCKED", "pdx_edit '-out' path must not equal, contain, or nest inside the source PDX path or its parent.", extra={"blocked_by_safety": True})
            if out_p == exports_root or out_p.is_dir():
                return err_response("ERR_INVALID_INPUT", f"pdx_edit '-out' must be a non-directory output path inside exports_dir: {out_pdx_str}")
            if not dry_run:
                out_p.parent.mkdir(parents=True, exist_ok=True)
            args = ["-pdxEdit"] + extras
            if use_server and not dry_run:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_pdx_edit",
                    use_esys_server=True,
                    fn=lambda: esys_cli.run_batch(args, use_server=True, dry_run=False, log_prefix="pdx_edit", mutating=False),
                )
            else:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=dry_run, log_prefix="pdx_edit", mutating=False)
            res["out_file"] = out_pdx_str
            safety.write_audit("esys_ecu_advanced", {"cmd": "-pdxEdit", "dry_run": dry_run, "ok": res.get("ok"), "out_file": out_pdx_str})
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
            is_read_only = bool(extra_flags_lower) and all(f in ("-list", "-get", "-info", "-help", "-usage", "-key") for f in extra_flags_lower)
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
            esys_run_cwd = cfg.paths.esys_home / "lib" / "environment"
            sec26_err = _validate_2610_security_lifecycle_args(
                cmd_lower, extras, esys_cwd=esys_run_cwd, esys_home=cfg.paths.esys_home
            )
            if sec26_err is not None:
                return err_response(sec26_err[0], sec26_err[1])
            inferred_targets = _infer_batch_target_ecus(cmd_lower, extras, _protected_dme_addrs(cfg))

            try:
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
            except (OSError, ValueError) as exc:
                return err_response("ERR_SAFETY_BLOCKED", str(exc), extra={"blocked_by_safety": True})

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
        action: Annotated[str, Field(description="Action: 'describe_sfa', 'status', 'kds_check', 'token_request', 'batch_read', or 'lifecycle'.")] = "status",
        operation: Annotated[str, Field(description="SFA Feature ID (for describe_sfa) or security batch/lifecycle command name.")] = "",
        sections: Annotated[list[str] | None, Field(description="Status sections to read (e.g. ['secoc', 'sfa', 'acl'] or ['all']).")] = None,
        diag_addrs: DiagAddrsParam = None,
        extra_args: Annotated[list[str] | None, Field(description="Additional E-Sys batch CLI flag/value pairs.")] = None,
        perform_auth_service29: Annotated[bool, Field(description="Run UDS Service 0x29 authentication before reading status.")] = True,
        unlock_gateway: Annotated[bool, Field(description="Deprecated/blocked in action='status'; use action='lifecycle', operation='unlock_gateway'.")] = False,
        tls_allowed: Annotated[bool, Field(description="Allow TLS-encrypted PSdZ diagnostic transport.")] = True,
        secure_diagnostics_connection: Annotated[bool, Field(description="Enable PSdZ Secure Diagnostics connection mode.")] = True,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
        fa_xml_path: FaXmlPathParam = "",
        svt_ist_xml_path: SvtXmlPathParam = "",
        svt_soll_xml_path: SvtSollXmlPathParam = "",
        tal_xml_path: TalXmlPathParam = "",
        ecu_uids: Annotated[list[str] | None, Field(description="Optional list of ECU UIDs for token request or lifecycle ops.")] = None,
        kds_id: Annotated[str, Field(description="Optional KDS component ID for kds_check.")] = "",
        kds_sp25: Annotated[bool, Field(description="Use SP25 KDS protocol mode for kds_check.")] = False,
        read_kds_data: Annotated[bool, Field(description="Read extended KDS component data during kds_check.")] = False,
        out_token_file: Annotated[str, Field(description="Output path for offline programming token request file.")] = "",
        allow_dme_flash: AllowDmeFlashParam = False,
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
    ) -> str:
        """First-class BMW Secure Diagnostics manager (PSdZ + E-Sys 23.10–26.10+ + offline SFA Token descriptions): `action='describe_sfa'` (offline SFA Feature ID lookup); `action='status'` (SecOC, IPsec, MACsec, ACL, SFA with human-readable descriptions, ECU modes/UIDs, CA/CRL certs `cert_ca`/`cert_crl`, NCD2 qualification `ncd_qual`, Service 29); `action='kds_check'` (read-only PSdZ KDS component protection/refurbish check + optional `read_kds_data`); `action='token_request'` (legal offline ProgrammingTokenManagement request export); `action='batch_read'`; `action='lifecycle'` (guarded `security_lifecycle` operations requiring >=13.2V, live measured telemetry, DME protection, Golden Backup & `confirm_plan_hash`)."""
        live_status_sections = [
            "secoc", "ipsec", "macsec", "acl", "features", "token_import",
            "ecu_uid", "cert_ca", "cert_crl", "ecu_mode", "sfa", "ncd_qual",
        ]
        valid_live_sections = set(live_status_sections) | {"all"}
        act = (action or "status").strip().lower()
        if act == "describe_sfa":
            if operation and operation.strip():
                return _json({"ok": True, "action": "describe_sfa", "sfa": lookup_sfa_description(operation)})
            return _json({"ok": True, "action": "describe_sfa", "count": len(SFA_TOKEN_DESCRIPTIONS), "sfa_descriptions": SFA_TOKEN_DESCRIPTIONS})

        sec_p_err = _validate_opt_paths([
            (fa_xml_path, "fa_xml_path"), (tal_xml_path, "tal_xml_path"),
            (svt_ist_xml_path, "svt_ist_xml_path"), (svt_soll_xml_path, "svt_soll_xml_path"),
        ]) or _validate_opt_paths([(out_token_file, "out_token_file")], exports_dir=cfg.paths.exports_dir)
        if sec_p_err:
            return err_response("ERR_INVALID_INPUT", sec_p_err)

        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip, interface=interface)
        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)

        if act == "kds_check":
            kds_p = _build_psdz_live_params(
                interface=interface, enet_ip=eff_ip, project=eff_proj, vehicle_info=eff_vinfo,
                vin=eff_vin, sp25=kds_sp25, quick_check=True,
            )
            if read_kds_data:
                kds_p["read_kds_data"] = True
            if kds_id:
                kds_p["kds_id"] = kds_id
            if dry_run:
                return _json({
                    "ok": True, "dry_run": True, "action": "kds_check", "live_executed": False, "params": kds_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ KDS component protection check against the vehicle.",
                })
            res = orch.execute_readonly(
                owner="esys", operation="esys_kds_check", interface=interface, target_ip=eff_ip, vin=eff_vin,
                use_esys_server=False, fn=lambda: esys_java.call("live_kds_check", kds_p, timeout_s=120.0),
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
            if ecu_uids:
                off_p = {"mode": "protection_token_offline", "ecu_uids": ecu_uids, "out_file": out_tok}
                if dry_run:
                    return _json({
                        "ok": True, "dry_run": True, "action": "token_request", "live_executed": False, "params": off_p,
                        "next_step": "Pass dry_run=False to execute offline PSdZ protection token request.",
                    })
                Path(out_tok).parent.mkdir(parents=True, exist_ok=True)
                return _json(esys_java.call("live_programming_token_request", off_p, timeout_s=60.0))
            if not (eff_vin and tal_xml_path and svt_ist_xml_path and svt_soll_xml_path):
                return err_response(
                    "ERR_INVALID_INPUT",
                    "Provide ecu_uids (for offline protection_token_offline) OR vin + tal_xml_path + svt_ist_xml_path + svt_soll_xml_path (for live programming_tokens).",
                )
            tok_p = _build_psdz_live_params(
                interface=interface, enet_ip=eff_ip, project=eff_proj, vehicle_info=eff_vinfo, vin=eff_vin,
                mode="programming_tokens", tal_file=tal_xml_path, svt_ist_file=svt_ist_xml_path,
                svt_soll_file=svt_soll_xml_path, out_file=out_tok,
            )
            if dry_run:
                return _json({
                    "ok": True, "dry_run": True, "action": "token_request", "live_executed": False, "params": tok_p,
                    "next_step": "Pass dry_run=False to execute live PSdZ programming token request against the vehicle.",
                })
            Path(out_tok).parent.mkdir(parents=True, exist_ok=True)
            res = orch.execute_readonly(
                owner="esys", operation="esys_prog_token_req", interface=interface, target_ip=eff_ip, vin=eff_vin,
                use_esys_server=False, fn=lambda: esys_java.call("live_programming_token_request", tok_p, timeout_s=120.0),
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
            norm_sections: list[str] | None = None
            if sections:
                norm_sections = [str(s or "").strip().lower() for s in sections if str(s or "").strip()]
                bad_secs = [s for s in norm_sections if s not in valid_live_sections]
                if bad_secs:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Unknown secure diagnostics sections: {bad_secs}. Valid: {['all', *live_status_sections]}.",
                    )
                if norm_sections:
                    params["sections"] = norm_sections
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
                    if norm_sections:
                        p29["sections"] = norm_sections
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
                        "sections": list(norm_sections or []),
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
            "read_ecus_crl": "-readEcusCertificateCRL",
            "read_ecus_ca": "-readEcusCA",
            "read_ecu_uids": "-readEcuUIDs",
            "read_macsec_status": "-readMACsecStatus",
            "read_ecu_mode": "-readEcuMode",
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
            "write_ecu_crl": "-writeEcuCertificateCRL",
            "delete_ecus_crl": "-deleteEcusCertificateCRL",
            "import_client_cert": "-importClientCertificate",
            "import_service29_cert": "-importService29Cert",
            "import_swl_sec_cert": "-importSwlSecCertificate",
            "write_secure_tokens": "-writeSecureTokens",
            "write_obd_firewall_token": "-writeSecureTokenToOBDFirewall",
            "delete_secure_token": "-deleteSecureToken",
            "clear_secure_token": "-clearSecureToken",
            "reset_ecu": "-resetEcu",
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
                "live_status_sections": live_status_sections,
                "batch_read_operations": sorted(ro_map),
                "lifecycle_operations": sorted(list(lifecycle_map) + ["unlock_gateway"]),
            })

        op_key = (operation or "").strip().lower()
        extras = list(extra_args or [])
        extra_flags_lower = [a.strip().lower() for a in extras if isinstance(a, str) and a.strip().startswith("-")]
        sec_secondary_hits = [fl for fl in extra_flags_lower if fl in _DISALLOWED_SECONDARY_CMDS]
        if sec_secondary_hits:
            return err_response(
                "ERR_SAFETY_BLOCKED",
                f"Blocked forbidden/secondary E-Sys command flag(s) in extra_args: {sec_secondary_hits}.",
                extra={"blocked_by_safety": True, "blocked_flags": sec_secondary_hits},
            )
        sec_tok_err = _validate_extra_arg_tokens(extras)
        if sec_tok_err:
            return err_response("ERR_INVALID_INPUT", sec_tok_err)
        sec_out_err = _validate_batch_output_args(extras, cfg.paths.exports_dir)
        if sec_out_err:
            return err_response("ERR_INVALID_INPUT", sec_out_err)

        no_conn_lower = {c.lower() for c in NO_CONNECTION_FLAG_COMMANDS}

        if act == "batch_read":
            if diag_addrs:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "diag_addrs is only used by PSdZ live 'status' and 'unlock_gateway' operations, not 'batch_read'; pass ECU targeting via extra_args.",
                )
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
                gw_norm_sections: list[str] | None = None
                if sections:
                    gw_norm_sections = [str(s or "").strip().lower() for s in sections if str(s or "").strip()]
                    bad_gw_secs = [s for s in gw_norm_sections if s not in valid_live_sections]
                    if bad_gw_secs:
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Unknown secure diagnostics sections: {bad_gw_secs}. Valid: {['all', *live_status_sections]}.",
                        )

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
                    if gw_norm_sections:
                        p_u["sections"] = gw_norm_sections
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
                        "sections": list(gw_norm_sections or []),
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

            if diag_addrs:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "diag_addrs is only used by PSdZ live 'status' and 'unlock_gateway' operations; passing diag_addrs to E-Sys batch lifecycle operations is blocked because it would be ignored and silently run vehicle-wide. Pass explicit ECU targeting via extra_args.",
                    extra={"blocked_by_safety": True},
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
            life26_err = _validate_2610_security_lifecycle_args(
                cmd.lower(), extras, esys_cwd=esys_life_cwd, esys_home=cfg.paths.esys_home
            )
            if life26_err is not None:
                return err_response(life26_err[0], life26_err[1])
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

            life_targets = _infer_batch_target_ecus(cmd.lower(), extras, _protected_dme_addrs(cfg))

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
