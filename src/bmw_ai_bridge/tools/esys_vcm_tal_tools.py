"""E-Sys live VCM read/write and SVT/TAL calculation tools."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..bmw_dictionaries import (
    describe_svt_xml,
    edit_svt_xml,
)
from ..clients.esys_client import normalize_gateway_url
from ..file_io import atomic_write_file_set
from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    err_response,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..operation_outcome import StepRecorder, not_sent, with_step_record
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
)
from ..safety import (
    OperationRisk,
    extract_fa_xml_vin,
    extract_svt_xml_vins,
    is_valid_vin,
    normalize_ecu_hex,
    svt_vins_match_target,
    validate_fa_svt_vin_binding,
)
from ..server_helpers import (
    _build_psdz_live_params,
    _default_psdz_port,
    _extract_ecus_from_svt,
    _extract_ecus_from_tal,
    _protected_dme_addrs,
    _resolve_esys_target,
    _resolve_live_ctx,
    _resolve_safe_export_path,
    _stage_nhtsa_safe_fa_for_vcm_write,
    _validate_idr_backup_vin_shared,
)
from ..server_helpers.idr_readiness import check_idr_restore_readiness
from ..server_helpers.idr_restore_sources import check_tal_restore_sources, point_restore_sources_at
from ..server_helpers.svt_fa import (
    _check_idr_backup_target_dir_empty,
    _collect_idr_backup_files,
    _publish_idr_manifest_atomic,
)
from ..server_helpers.tal_lines import check_tal_file_scope
from .context import audit_completed
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam, ConfirmPlanHashParam, ConfirmStationaryParam, DryRunOptParam,
    DryRunParam, EnetIpParam, FaXmlPathParam, InterfaceParam, ProjectParam, RpmParam,
    SvtSollXmlPathParam, SvtXmlPathParam, TalXmlPathParam, UseServerParam,
    VehicleInfoParam, VinParam, VoltageParam,
)


def _validate_opt_paths(paths: list[tuple[str, str]], *, extra_roots: tuple[Path, ...] = ()) -> str | None:
    """Runs _assert_no_symlink_or_junction upfront on all non-empty path params BEFORE any filesystem/XML probe."""
    for raw, label in paths:
        if not raw:
            continue
        s = str(raw)
        if not s.strip():
            return f"Invalid {label}: must not be whitespace-only"
        try:
            p = Path(s)
            _assert_no_symlink_or_junction(p, label)
            if extra_roots and not p.is_absolute():
                for root in extra_roots:
                    _assert_no_symlink_or_junction(root / p, label)
        except OSError as exc:
            return str(exc)
    return None


def _is_full_psdz_project_name(project: str) -> bool:
    """Distinguishes a full versioned PSdZ project (e.g. `S15A_21_03_520`) from a series shorthand (`S15A`) (P1-33)."""
    p = (project or "").strip()
    return bool(re.search(r"_\d{2}_\d{2}_\d{3}", p))


def _extract_project_series(project: str) -> str:
    p = (project or "").strip().upper()
    if not p:
        return ""
    return p.split("_", 1)[0]


def _extract_istep_series(istep: str) -> str:
    s = (istep or "").strip().upper()
    if not s or "-" not in s:
        return ""
    return s.split("-", 1)[0]


def _validate_explicit_project_vs_istep(
    *,
    project: str,
    vehicle_info: str,
    istep_shipment: str,
    istep_target: str,
) -> tuple[bool, dict[str, Any] | None]:
    """Validates explicit `project` / `vehicle_info` against explicit I-Steps before calling Java (P1-33)."""
    proj = (project or "").strip()
    vinfo = (vehicle_info or "").strip()
    if not proj:
        return False, None

    proj_is_full = _is_full_psdz_project_name(proj)
    proj_series = _extract_project_series(proj)
    for lbl, raw_istep in (("istep_target", istep_target), ("istep_shipment", istep_shipment)):
        ist_series = _extract_istep_series(raw_istep)
        if ist_series and proj_series and ist_series != proj_series:
            return proj_is_full, {
                "ok": False,
                "error_code": "ERR_PROJECT_ISTEP_CONFLICT",
                "error": (
                    f"Explicit project '{proj}' (series '{proj_series}') conflicts with {lbl}='{raw_istep.strip()}' "
                    f"(series '{ist_series}'). Resolve the project/I-Step conflict before generating TAL."
                ),
                "requested_project": proj,
                "requested_vehicle_info": vinfo or None,
                "istep_shipment": istep_shipment or None,
                "istep_target": istep_target or None,
            }
    return proj_is_full, None


def _verify_returned_project_selection(
    res: Any,
    *,
    requested_project: str,
    requested_vehicle_info: str,
    project_is_full: bool,
    istep_shipment: str,
    istep_target: str,
) -> dict[str, Any] | None:
    """Verifies Java did not silently override an explicit `project`/`vehicle_info` via auto-inferred I-Step (P1-33)."""
    if not isinstance(res, dict) or not res.get("ok"):
        return None
    proj = (requested_project or "").strip()
    vinfo = (requested_vehicle_info or "").strip()
    if not proj and not vinfo:
        return None

    selected_proj = str(res.get("project") or res.get("target_project") or "").strip()
    selected_vinfo = str(res.get("vehicle_info") or "").strip()

    if proj and selected_proj:
        if project_is_full:
            if selected_proj.lower() != proj.lower() and not selected_proj.lower().startswith(proj.lower() + "_"):
                return {
                    "ok": False,
                    "error_code": "ERR_PROJECT_ISTEP_CONFLICT",
                    "error": (
                        f"PSdZ selected project '{selected_proj}' instead of explicit requested project '{proj}' "
                        "(refusing silent I-Step override)."
                    ),
                    "requested_project": proj,
                    "selected_project": selected_proj,
                    "requested_vehicle_info": vinfo or None,
                    "selected_vehicle_info": selected_vinfo or None,
                    "istep_shipment": istep_shipment or None,
                    "istep_target": istep_target or None,
                }
        else:
            req_series = _extract_project_series(proj)
            sel_series = _extract_project_series(selected_proj)
            if req_series and sel_series and sel_series.lower() != req_series.lower():
                return {
                    "ok": False,
                    "error_code": "ERR_PROJECT_ISTEP_CONFLICT",
                    "error": (
                        f"PSdZ selected project '{selected_proj}' (series '{sel_series}') which conflicts with "
                        f"requested project/series '{proj}'."
                    ),
                    "requested_project": proj,
                    "selected_project": selected_proj,
                    "requested_vehicle_info": vinfo or None,
                    "selected_vehicle_info": selected_vinfo or None,
                    "istep_shipment": istep_shipment or None,
                    "istep_target": istep_target or None,
                }

    if vinfo and selected_vinfo and selected_vinfo.lower() != vinfo.lower():
        return {
            "ok": False,
            "error_code": "ERR_PROJECT_ISTEP_CONFLICT",
            "error": (
                f"PSdZ selected vehicle_info '{selected_vinfo}' instead of explicit requested vehicle_info '{vinfo}'."
            ),
            "requested_project": proj or None,
            "selected_project": selected_proj or None,
            "requested_vehicle_info": vinfo,
            "selected_vehicle_info": selected_vinfo,
            "istep_shipment": istep_shipment or None,
            "istep_target": istep_target or None,
        }
    return None


# What each backend of esys_read_vcm can read. BACKUP_* exists only in the E-Sys batch, DISCOVER only in PSdZ.
_VCM_BATCH_READ_TARGETS = (
    "FA", "SVT", "SVT_REF", "SVT_SMAC", "VPC", "VCP", "FP", "ISTUFEN", "SVTSOLL", "VIN", "STATUS", "VERSIONS",
    "BACKUP_FA", "BACKUP_ISTUFEN", "BACKUP_VIN", "BACKUP_STATUS", "BACKUP_VERSIONS",
)
_VCM_WRITE_TARGETS = (
    "WRITE_MASTER_FA", "WRITE_MASTER_ISTUFEN", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA", "WRITE_BACKUP_ISTUFEN",
)
_VCM_JAVA_TARGETS = ("FA", "SVT", "ISTUFEN", "VIN", "VPC", "VCP", "DISCOVER")


def _require_vcm_section(res: dict[str, Any], target: str) -> dict[str, Any]:
    """Withdraws `ok` from a live VCM read that did not return the section it was asked for.

    The worker reads VIN, I-Steps, FA and SVT together and reports success when any of them arrived.
    """
    if res.get("ok") is not True:
        return res
    sources: list[str] = []
    keys: tuple[str, ...]
    missing_note = ""
    if target == "FA":
        keys = ("fa",)
        if isinstance(res.get("fa"), dict) and res["fa"]:
            sources = ["vcm_master"]
    elif target == "SVT":
        keys = ("ecu_svt", "vcm_svt")
        sources = [src for key, src in (("ecu_svt_ecus", "ecu_direct"), ("vcm_svt_ecus", "vcm_master")) if res.get(key)]
    elif target == "ISTUFEN":
        keys = ("istep",)
        triple = res.get("istep_triple")
        values = triple if isinstance(triple, dict) else {}
        absent = [k for k in ("shipment", "last", "current") if not str(values.get(k) or "").strip()]
        if not absent:
            sources = ["vcm_master"]
        elif len(absent) < 3:
            missing_note = f"I-Step value(s) not stored in the car: {', '.join(absent)}"
    elif target in ("VPC", "VCP"):
        keys = ("vpc",)
        raw_vpc = res.get("vpc")
        vpc = raw_vpc if isinstance(raw_vpc, dict) else {}
        if vpc.get("supported") is True and (vpc.get("vpc_version") or vpc.get("vpc_crc_hex")):
            sources = ["vcm_master"]
        else:
            missing_note = str(vpc.get("note") or "")
    else:
        keys = ("vin",)
        if is_valid_vin(str(res.get("vin") or "")):
            # When the VCM request itself failed, the worker fills the VIN from another live reading or from the FA.
            sources = ["other_live_source" if res.get("vin_error") or res.get("vin_failures") else "vcm_master"]
    res["requested_section"] = {"target": target, "present": bool(sources), "sources": sources}
    if sources:
        return res
    details = [missing_note] if missing_note else []
    for key in keys:
        details += [f"{k}: {res[k]}" for k in (f"{key}_error", f"{key}_failures") if res.get(k)]
    res.update(
        ok=False,
        partial=True,
        error_code="ERR_VCM_SECTION_MISSING",
        error=(
            f"The car answered, but the requested VCM section {target} was not read"
            f"{' (' + '; '.join(details)[:600] + ')' if details else ''}. Other sections in this reply may still be usable."
        ),
    )
    return res


def register_esys_vcm_tal_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_read_vcm(
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
        mode: Annotated[str, Field(description="Execution backend: 'java_psdz', 'psdz_live', or 'batch'.")] = "java_psdz",
        vcm_target: Annotated[str, Field(description="VCM target. PSdZ modes read FA, SVT, ISTUFEN, VIN, VPC, VCP, DISCOVER. Mode batch reads all but DISCOVER, also BACKUP_*, and does WRITE_*.")] = "FA",
        write_file_path: Annotated[str, Field(description="Input XML file path for VCM WRITE_MASTER_FA, WRITE_BACKUP_FA, WRITE_MASTER_SVTSOLL, WRITE_MASTER_ISTUFEN, or WRITE_BACKUP_ISTUFEN.")] = "",
        istep_shipment: Annotated[str, Field(description="Shipment I-Step value for WRITE_MASTER_ISTUFEN or WRITE_BACKUP_ISTUFEN (e.g. 'F056-18-03-520').")] = "",
        istep_last: Annotated[str, Field(description="Last I-Step value for WRITE_MASTER_ISTUFEN or WRITE_BACKUP_ISTUFEN.")] = "",
        istep_current: Annotated[str, Field(description="Current I-Step value for WRITE_MASTER_ISTUFEN or WRITE_BACKUP_ISTUFEN.")] = "",
        read_ecu_svt: Annotated[bool, Field(description="Also read live SVT directly from ECUs (SVT_ist).")] = True,
        include_swt: Annotated[bool, Field(description="Include SWT/FSC status in live VCM read.")] = False,
        include_xml: Annotated[bool, Field(description="Include raw FA/SVT XML text inline in response.")] = False,
        smart_vehicle_finder: Annotated[bool | None, Field(description="Toggle PSdZ Smart Vehicle Finder for DISCOVER (None = default).")] = None,
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
    ) -> str:
        """Full VCM Master & Backup manager (universal across all BMW series, E-Sys 23.10–26.10+): read FA/SVT/SVT_REF/SVT_SMAC/FP/ISTUFEN/SVTSOLL/VIN/STATUS/VERSIONS/VPC|VCP/BACKUP_* (or DISCOVER with optional `smart_vehicle_finder`) or write FA/ISTUFEN/SVTSOLL (write requires mode='batch' + SafetyGate preflight)."""
        vt = vcm_target.upper().strip()
        m_mode = mode.strip().lower()
        if m_mode not in ("java_psdz", "psdz_live", "batch"):
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: 'java_psdz', 'psdz_live', 'batch'.")
        is_write = vt.startswith("WRITE_")
        if is_write and m_mode != "batch":
            return err_response("ERR_INVALID_INPUT", f"vcm_target='{vt}' is a write operation and requires mode='batch'.")
        # Checked before any session or folder is opened; a target of the other backend must not turn into a different read.
        if not is_write and vt not in (_VCM_BATCH_READ_TARGETS if m_mode == "batch" else _VCM_JAVA_TARGETS):
            if m_mode == "batch":
                hint = " DISCOVER needs mode='java_psdz' or 'psdz_live'." if vt == "DISCOVER" else ""
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Unknown vcm_target '{vcm_target}' for mode='batch'. "
                    f"Valid: {', '.join(_VCM_BATCH_READ_TARGETS + _VCM_WRITE_TARGETS)}.{hint}",
                )
            return err_response(
                "ERR_INVALID_INPUT",
                f"vcm_target '{vcm_target}' is not available in mode='{mode}'. Use mode='batch' for it, "
                f"or one of: {', '.join(_VCM_JAVA_TARGETS)}.",
            )
        wf_err = _validate_opt_paths([(write_file_path, "write_file_path")])
        if wf_err:
            return err_response("ERR_INVALID_INPUT", wf_err)
        if is_write and write_file_path and not Path(write_file_path).is_file():
            return err_response("ERR_FILE_NOT_FOUND", f"write_file_path not found: {write_file_path}")

        if is_write:
            if vt in ("WRITE_MASTER_FA", "WRITE_MASTER_SVTSOLL", "WRITE_BACKUP_FA") and not write_file_path:
                return err_response("ERR_INVALID_INPUT", f"write_file_path required for {vt}")
            if vt in ("WRITE_MASTER_ISTUFEN", "WRITE_BACKUP_ISTUFEN") and not write_file_path and not (istep_shipment and istep_last and istep_current):
                return err_response("ERR_INVALID_INPUT", "Provide write_file_path or istep_shipment + istep_last + istep_current")
            if vt not in _VCM_WRITE_TARGETS:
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
                        limit_h = float(cfg.safety.backup_max_age_hours)
                        bkp_svt_path_str = next((
                            str(info["verified_file_paths"]["svt_ist_xml"])
                            for _, info in safety._list_verified_backup_pairs(vin_clean)
                            if info.get("live_topology_confirmed") is True and info.get("created_utc_valid")
                            and info.get("has_both_fa_and_svt") and info.get("svt_acquired_utc_valid")
                            and float(info.get("age_hours_exact", float("inf"))) <= limit_h
                            and float(info.get("svt_age_hours", float("inf"))) <= limit_h
                        ), "")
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
                    if not isinstance(v_fa, dict):
                        return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_FA", "error": "Invalid worker response."}
                    v_ok = v_fa.get("ok") is True
                    v_valid = v_fa.get("valid")
                    v_fp_err = v_fa.get("fp_error")
                    if not v_ok or v_valid is not True or bool(v_fp_err):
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
                # #02 + #05: Re-check original telemetry freshness after prep/staging AND right before Popen!
                fresh_chk_vcm = orch.make_freshness_checker(spec, ctx)
                stale_pre_vcm = fresh_chk_vcm()
                if stale_pre_vcm is not None:
                    out_stale = not_sent(stale_pre_vcm, out_dir=str(out_d))
                    if c_cfg is not None:
                        out_stale["connection_config"] = str(c_cfg)
                    return out_stale
                r = orch.dispatch_with_freshness(
                    esys_cli.run_batch,
                    w_args,
                    use_server=use_server,
                    dry_run=False,
                    log_prefix="vcm",
                    assert_fresh=fresh_chk_vcm,
                )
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
            elif vt in ("VCP", "VPC"):
                if esys_cli.supports_read_vcm_vpc():
                    args = ["-readVcmVpc", *conn_args]
                else:
                    args = ["-readVcmVcp", *conn_args]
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
            else:  # BACKUP_VERSIONS
                args = ["-readVcmVersionsinfoBackup", *conn_args]

            if dry_run:
                res = esys_cli.run_batch(args, use_server=use_server, dry_run=True, log_prefix="vcm")
            else:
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
            audit_completed(safety, res, "esys_read_vcm", {"target": vt, "ok": res.get("ok"), "dry_run": bool(dry_run)})
            return _json(res)

        if vt == "DISCOVER":
            disc_params: dict[str, Any] = {}
            if smart_vehicle_finder is not None:
                disc_params["smart_vehicle_finder"] = bool(smart_vehicle_finder)
            return _json(
                orch.execute_readonly(
                    owner="esys",
                    operation="esys_vcm_discover",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=False,
                    fn=lambda: (
                        esys_java.call("live_discover_vehicles", disc_params, timeout_s=30.0)
                        if disc_params
                        else esys_java.call("live_discover_vehicles", timeout_s=30.0)
                    ),
                )
            )

        explicit_vcm_proj = bool(project.strip())
        if explicit_vcm_proj:
            _, vcm_proj_err = _validate_explicit_project_vs_istep(
                project=project,
                vehicle_info=vehicle_info,
                istep_shipment=istep_shipment,
                istep_target=istep_current,
            )
            if vcm_proj_err is not None:
                return _json(vcm_proj_err)
        live_vcm_params = _build_psdz_live_params(
            interface=interface,
            enet_ip=eff_ip,
            project=eff_proj,
            vehicle_info=eff_vinfo,
            vin=eff_vin,
            istep_hint="" if explicit_vcm_proj else (istep_shipment or istep_current),
            read_ecu_svt=read_ecu_svt,
            include_swt=include_swt,
            include_xml=include_xml,
        )
        if explicit_vcm_proj:
            live_vcm_params["explicit_project"] = True
            live_vcm_params["project_is_full"] = _is_full_psdz_project_name(project)
        if vt in ("VPC", "VCP"):
            live_vcm_params["include_vpc"] = True

        res = orch.execute_readonly(
            owner="esys",
            operation=f"esys_vcm_{vt}",
            interface=interface,
            target_ip=eff_ip,
            vin=eff_vin,
            use_esys_server=False,
            fn=lambda: esys_java.call(
                "live_read_vcm",
                live_vcm_params,
                timeout_s=120.0,
            ),
        )
        return _bounded(_require_vcm_section(res, vt), prefix="vcm_live")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_svt_tal_calculate(
        fa_xml_path: FaXmlPathParam = "",
        svt_ist_xml_path: SvtXmlPathParam = "",
        target_selector: Annotated[str, Field(description="PSdZData target selector / project (empty = auto-resolve).")] = "",
        vehicle_info: VehicleInfoParam = "",
        istep_shipment: Annotated[str, Field(description="Shipment I-Step (e.g. 'F056-18-03-520'). Read it from the car with esys_read_vcm; empty = assumed from the FA, not read.")] = "",
        istep_target: Annotated[str, Field(description="Target I-Step for SVT_soll/TAL calculation (empty = latest).")] = "",
        svt_soll_xml_path: SvtSollXmlPathParam = "",
        exclude_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclude from TAL filter.")] = None,
        include_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to exclusively include in TAL filter.")] = None,
        kis_exclude_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses excluded from KIS SVT_soll calculation.")] = None,
        svt_action: Annotated[str, Field(description="Offline SVT action: '', 'describe', 'edit', 'programming_protection', or 'find_swe_files'.")] = "",
        remove_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to remove in svt_action='edit'.")] = None,
        keep_ecus_hex: Annotated[list[str] | None, Field(description="ECU hex addresses to keep exclusively in svt_action='edit'.")] = None,
        remove_process_classes: Annotated[list[str] | None, Field(description="SGBMID process classes to strip in svt_action='edit' (e.g. ['BTLD', 'SWFL']).")] = None,
        set_vin: Annotated[str, Field(description="Optional 17-char VIN to write in svt_action='edit'.")] = "",
        out_svt_file: Annotated[str, Field(description="Optional output path for edited SVT XML file.")] = "",
        allow_dme_flash: AllowDmeFlashParam = False,
        coding_only: Annotated[bool, Field(description="Generate coding-only TAL (cdDeploy only, no flash).")] = False,
        tal_type: Annotated[str, Field(description="Only normal is supported. Select IDR operations via idr_mode.")] = "normal",
        idr_backup_path: Annotated[str, Field(description="Path to IDR backup directory/file for idr_mode operations.")] = "",
        idr_mode: Annotated[str, Field(description="IDR mode: '', 'restore_offline', 'backup_live', or 'restore_live'.")] = "",
        tal_xml_path: TalXmlPathParam = "",
        include_xml: Annotated[bool, Field(description="Include raw SVT_soll/TAL XML text inline in response.")] = False,
        use_batch_talcalc: Annotated[bool, Field(description="Use E-Sys CLI -talcalculation instead of Java PSdZ.")] = False,
        apply_approved_bip_ref: Annotated[bool, Field(description="Pass -applyApprovedBIPRef to E-Sys -talcalculation.")] = False,
        rsu_test_mode: Annotated[bool, Field(description="Enable RSU test mode flag for svt_action='programming_protection'.")] = False,
        technical_ids: Annotated[list[str] | None, Field(description="Optional technical IDs for svt_action='find_swe_files'.")] = None,
        base_path: Annotated[str, Field(description="Optional PSdZData base path override for find_swe_files.")] = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunOptParam = None,
    ) -> str:
        """Calculate SVT_soll and TAL offline via Java PSdZ (with real TALFilter, KIS Exclusion `kis_exclude_ecus_hex`, per-ECU TAL breakdown, DME 0x12 alert, human-readable SVT descriptions, offline SVT-Editor `svt_action='describe'|'edit'`, offline 26.10 programming-protection check `svt_action='programming_protection'`, offline 26.10 SWE file lookup `svt_action='find_swe_files'`, and native PSdZ Idr backup/restore TAL via `idr_mode='restore_offline'|'backup_live'|'restore_live'`) OR official E-Sys `-talcalculation` (supports `apply_approved_bip_ref`)."""
        from ..safety.validators import normalize_ecu_list
        try:
            include_ecus_hex = normalize_ecu_list(include_ecus_hex, include=True)
            exclude_ecus_hex = normalize_ecu_list(exclude_ecus_hex)
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        if tal_type.strip().lower() != "normal":
            return err_response("ERR_SAFETY_BLOCKED", "Only normal tal_type is supported. Use idr_mode for IDR.", extra={"blocked_by_safety": True})
        tal_type = "normal"
        svt_act = (svt_action or "").strip().lower()
        if svt_act and svt_act not in ("describe", "edit", "programming_protection", "find_swe_files"):
            return err_response(
                "ERR_INVALID_INPUT",
                f"Invalid svt_action '{svt_action}'. Allowed: '', 'describe', 'edit', 'programming_protection', 'find_swe_files'.",
            )
        upfront_path_err = (
            _validate_opt_paths([
                (fa_xml_path, "fa_xml_path"),
                (svt_ist_xml_path, "svt_ist_xml_path"),
                (svt_soll_xml_path, "svt_soll_xml_path"),
                (tal_xml_path, "tal_xml_path"),
                (base_path, "base_path"),
            ])
            or _validate_opt_paths([(out_svt_file, "out_svt_file")], extra_roots=(cfg.paths.exports_dir,))
            or _validate_opt_paths(
                [(idr_backup_path, "idr_backup_path")],
                extra_roots=(cfg.paths.backups_dir, cfg.paths.exports_dir),
            )
        )
        if upfront_path_err:
            return err_response("ERR_INVALID_INPUT", upfront_path_err)
        if svt_act == "find_swe_files":
            clean_tids = [str(t or "").strip() for t in (technical_ids or []) if str(t or "").strip()]
            if not clean_tids:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "technical_ids (non-empty list of SWE technical ID strings) is required for svt_action='find_swe_files'.",
                )
            swe_req: dict[str, Any] = {"technical_ids": clean_tids}
            if base_path:
                if not Path(base_path).is_dir():
                    return err_response("ERR_FILE_NOT_FOUND", f"base_path directory not found: {base_path}")
                swe_req["base_path"] = str(Path(base_path).resolve())
            return _bounded(esys_java.call("find_swe_files", swe_req, timeout_s=120.0), prefix="find_swe_files")
        if svt_act == "programming_protection":
            target_svt = svt_ist_xml_path or svt_soll_xml_path
            if not tal_xml_path or not target_svt:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "tal_xml_path and svt_ist_xml_path (or svt_soll_xml_path) are required for svt_action='programming_protection'.",
                )
            for raw_p, lbl in ((tal_xml_path, "TAL XML file"), (target_svt, "SVT XML file")):
                try:
                    _assert_no_symlink_or_junction(Path(raw_p), lbl)
                except OSError as exc:
                    return err_response("ERR_INVALID_INPUT", str(exc))
            if not Path(tal_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"TAL XML file not found: {tal_xml_path}")
            if not Path(target_svt).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"SVT XML file not found: {target_svt}")
            pp_res = esys_java.call(
                "programming_protection",
                {
                    "tal_file": tal_xml_path,
                    "svt_file": target_svt,
                    "rsu_test_mode": bool(rsu_test_mode),
                },
                timeout_s=120.0,
            )
            return _bounded(pp_res, prefix="prog_protection")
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
            tal_scope_err = check_tal_file_scope(
                Path(tal_xml_path), include_ecus_hex=include_ecus_hex, exclude_ecus_hex=exclude_ecus_hex
            )
            if tal_scope_err is not None:
                return _json(tal_scope_err)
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
                absent = set(idr_targets) - {normalize_ecu_hex(e) for e in tal_ecus}
                if absent:
                    return err_response("ERR_INVALID_INPUT", f"Requested targets missing from active TAL lines: {sorted(absent)}")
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
            if idr_targets:
                idr_p["include_ecus_hex"] = [normalize_ecu_hex(e) for e in idr_targets]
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
                    elif im == "backup_live":
                        dir_err = _check_idr_backup_target_dir_empty(
                            idr_backup_path,
                            target_vin=ctx.vin,
                            op_label="idr_mode='backup_live'",
                        )
                        if dir_err is not None:
                            return dir_err
                    return {
                        "ok": True,
                        "idr_mode": im,
                        "target_ecus_hex": idr_targets,
                        "excluded_ecus_hex": eff_idr_excl,
                        "note": f"Dry-run preview for live PSdZ IDR '{im}'. Pass dry_run=False with confirm_plan_hash to execute.",
                        "params_preview": _idr_build(ctx),
                    }

                def _idr_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant, steps: StepRecorder) -> dict[str, Any]:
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
                    elif im == "backup_live":
                        dir_err = _check_idr_backup_target_dir_empty(
                            idr_backup_path,
                            target_vin=ctx.vin,
                            op_label="idr_mode='backup_live'",
                        )
                        if dir_err is not None:
                            return dir_err
                    out_idr_tal.parent.mkdir(parents=True, exist_ok=True)
                    # #02 + #05: Re-check original telemetry freshness after validation/prep AND right before Java stdin write!
                    fresh_chk_idr = orch.make_freshness_checker(idr_spec, ctx)
                    stale_pre_idr = fresh_chk_idr()
                    if stale_pre_idr is not None:
                        return not_sent(stale_pre_idr, idr_mode=im)
                    r_idr = steps.run(
                        "",
                        "idr_tal",
                        lambda: orch.dispatch_with_freshness(
                            esys_java.call,
                            "idr_tal",
                            p_call,
                            timeout_s=120.0,
                            mutating=(im == "restore_live"),
                            assert_fresh=fresh_chk_idr,
                        ),
                    )
                    if isinstance(r_idr, dict) and r_idr.get("ok"):
                        r_idr.update(generated_only=True, restore_executed=False)
                        gen_err = check_tal_file_scope(out_idr_tal)
                        if gen_err is not None:
                            r_idr.update(gen_err, idr_backup_ready_for_restore=False)
                            return r_idr
                        emitted = {normalize_ecu_hex(e) for e in _extract_ecus_from_tal(out_idr_tal)}
                        confirmed = {normalize_ecu_hex(e) for e in idr_targets}
                        extra_ecus = sorted(f"0x{e.upper()}" for e in emitted - confirmed)
                        if extra_ecus or not emitted:
                            r_idr.update(ok=False, error_code="ERR_INVALID_TAL", idr_backup_ready_for_restore=False,
                                         error=(f"Generated IDR TAL contains ECUs that were not confirmed: {extra_ecus}."
                                                if extra_ecus else "Generated IDR TAL contains no ECU from the confirmed targets."))
                            return r_idr
                        # PSdZ leaves out ECUs without individual data, which is normal on most cars.
                        omitted = sorted(f"0x{e.upper()}" for e in confirmed - emitted)
                        if omitted:
                            r_idr["omitted_ecus_hex"] = omitted
                            r_idr["omitted_ecus_note"] = f"PSdZ created no individual-data step for {omitted}; nothing will be {'restored' if im == 'restore_live' else 'saved'} for them."
                        if im == "restore_live":
                            src_err = point_restore_sources_at(out_idr_tal, p_call["backup_dir"], idr_backup_path)
                            # The original may have changed while PSdZ was reading the copy.
                            src_err = src_err or _validate_idr_backup_vin(idr_backup_path, ctx.vin)
                            if src_err is None:
                                r_idr["id_restore_sources"], src_err = check_tal_restore_sources(out_idr_tal, idr_backup_path, ctx.vin)
                            if src_err is not None:
                                return {**r_idr, **src_err, "idr_backup_ready_for_restore": False}
                            r_idr["backup_dir"] = idr_backup_path
                            if "tal_xml" in r_idr:
                                r_idr["tal_xml"] = out_idr_tal.read_text(encoding="utf-8")
                    if im == "backup_live" and isinstance(r_idr, dict) and r_idr.get("ok"):
                        if not is_valid_vin(ctx.vin):
                            r_idr["ok"] = False
                            r_idr["error_code"] = "ERR_VIN_MISMATCH"
                            r_idr["error"] = f"Cannot publish IDR manifest without verified 17-char VIN (got {ctx.vin!r})."
                            r_idr["idr_backup_ready_for_restore"] = False
                            return r_idr
                        bdir_p = Path(idr_backup_path)
                        files_sha256: dict[str, str] = {}
                        file_sizes: dict[str, int] = {}
                        if bdir_p.is_dir():
                            files_sha256, file_sizes, scan_err = _collect_idr_backup_files(bdir_p, target_vin=ctx.vin)
                            if scan_err is not None:
                                r_idr["ok"] = False
                                r_idr["blocked_by_safety"] = True
                                r_idr["local_idr_error"] = True
                                r_idr["do_not_rerun_tal"] = True
                                r_idr["error_code"] = scan_err.get("error_code", "ERR_SAFETY_BLOCKED")
                                r_idr["error"] = (
                                    f"{scan_err.get('error', 'IDR backup directory verification failed.')} "
                                    "(Local IDR inventory error — inspect local backup directory/permissions; do NOT re-run live TAL.)"
                                )
                                r_idr["idr_backup_ready_for_restore"] = False
                                return r_idr
                        has_data_files = bool(files_sha256)
                        man_status = "completed" if has_data_files else "tal_planned"
                        man_note = (
                            ""
                            if has_data_files
                            else "ID-Backup TAL generated only; no live IDR backup data files exist yet (not valid for restore_live)."
                        )
                        try:
                            man_path = _publish_idr_manifest_atomic(
                                bdir_p,
                                vin=ctx.vin,
                                status=man_status,
                                source="esys_svt_tal_calculate",
                                mode="backup_live",
                                tal_xml=str(r_idr.get("out_tal_file") or out_idr_tal),
                                files_sha256=files_sha256,
                                file_sizes=file_sizes,
                                note=man_note,
                            )
                        except OSError as exc:
                            r_idr["ok"] = False
                            r_idr["local_idr_error"] = True
                            r_idr["do_not_rerun_tal"] = True
                            r_idr["error_code"] = "ERR_IDR_MANIFEST_WRITE_FAILED"
                            r_idr["error"] = (
                                f"IDR backup_live succeeded, but local atomic manifest write failed: {exc} "
                                "(Inspect local disk/permissions; do NOT re-run live TAL.)"
                            )
                            r_idr["idr_backup_status"] = "manifest_write_failed"
                            r_idr["idr_backup_ready_for_restore"] = False
                            return r_idr
                        r_idr["idr_manifest"] = str(man_path)
                        r_idr["idr_backup_status"] = man_status
                        r_idr["idr_backup_ready_for_restore"] = has_data_files
                        if has_data_files:
                            r_idr["idr_restore_limits"], not_ready = check_idr_restore_readiness(bdir_p, ctx.vin)
                            if not_ready is not None:
                                # The backup itself succeeded, so `ok` stays; only its later use on this computer is refused.
                                r_idr.update(
                                    partial=True,
                                    local_idr_error=True,
                                    do_not_rerun_tal=True,
                                    idr_backup_status="not_restorable",
                                    idr_backup_ready_for_restore=False,
                                    idr_restore_error_code=not_ready.get("error_code"),
                                    idr_backup_warning=not_ready.get("error"),
                                )
                        r_idr["idr_backup_files"] = sorted(files_sha256.keys())
                        r_idr["idr_backup_sha256"] = files_sha256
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
                        live_fn=with_step_record(_idr_live, bus_owner="esys"),
                    ),
                    prefix="idr_tal",
                )
            if dry_run is True:
                return _bounded(
                    {
                        "ok": True,
                        "dry_run": True,
                        "idr_mode": im,
                        "live_executed": False,
                        "params_preview": idr_p,
                        "note": f"Dry-run preview for offline IDR '{im}'. Pass dry_run=False (or omit dry_run) to execute.",
                    },
                    prefix="idr_tal",
                )
            out_idr_tal.parent.mkdir(parents=True, exist_ok=True)
            return _bounded(esys_java.call("idr_tal", idr_p, timeout_s=120.0), prefix="idr_tal")

        # Live E-Sys batch -talcalculation defaults to dry_run=True; offline PSdZ Java calc defaults to dry_run=False
        dry_run = bool(use_batch_talcalc) if dry_run is None else bool(dry_run)

        if not fa_xml_path or not svt_ist_xml_path:
            return err_response("ERR_INVALID_INPUT", "fa_xml_path and svt_ist_xml_path are required unless idr_mode is set.")
        if include_ecus_hex is not None and not [x for x in include_ecus_hex if str(x or "").strip()]:
            return err_response(
                "ERR_INVALID_INPUT",
                "include_ecus_hex cannot be empty or blank; omit include_ecus_hex (None) to target all ECUs or specify at least one valid ECU hex address.",
            )
        for raw_xml, xml_label in ((fa_xml_path, "fa_xml_path"), (svt_ist_xml_path, "svt_ist_xml_path"), (svt_soll_xml_path, "svt_soll_xml_path")):
            if raw_xml and not Path(raw_xml).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"{xml_label} not found: {raw_xml}")
        _, vin_binding_err = validate_fa_svt_vin_binding(
            fa_xml_path, [svt_ist_xml_path, svt_soll_xml_path], vin, op_label="SVT_soll/TAL calculation", require_fa_vin=False
        )
        if vin_binding_err is not None:
            return _json(vin_binding_err)
        if use_batch_talcalc:
            if kis_exclude_ecus_hex:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "kis_exclude_ecus_hex is not supported with use_batch_talcalc=True; use offline PSdZ Java mode (use_batch_talcalc=False) or pass exclude_ecus_hex.",
                )
            if not svt_soll_xml_path:
                return err_response("ERR_INVALID_INPUT", "svt_soll_xml_path is required when use_batch_talcalc=True")
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            out_tal = cfg.paths.exports_dir / f"TAL_{safe_filename_slug(tal_type)}_{unique_tag()}.xml"
            filt = (
                esys_cli.build_tal_filter_xml(
                    exclude_ecus_hex=exclude_ecus_hex,
                    include_ecus_hex=include_ecus_hex,
                    coding_only=coding_only,
                    include_sfa_deploy=esys_cli.supports_sfa_deploy_filter(),
                )
                if (exclude_ecus_hex or include_ecus_hex is not None or coding_only)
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
                apply_approved_bip_ref=apply_approved_bip_ref,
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

        proj_is_full, proj_conflict_err = _validate_explicit_project_vs_istep(
            project=target_selector, vehicle_info=vehicle_info, istep_shipment=istep_shipment, istep_target=istep_target,
        )
        if proj_conflict_err is not None:
            return _json(proj_conflict_err)
        eff_svt_ist_for_kis = svt_ist_xml_path
        kis_tmp_svt: Path | None = None
        kis_excluded_info: list[dict[str, Any]] = []
        eff_exclude_ecus = list(exclude_ecus_hex or [])
        kis_clean: list[str] = []
        if kis_exclude_ecus_hex:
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
                for kc in kis_clean:
                    if kc not in eff_exclude_ecus:
                        eff_exclude_ecus.append(kc)
                if not dry_run:
                    kis_tmp_svt = cfg.paths.exports_dir / f"_kis_excl_svt_{unique_tag()}.xml"
                    try:
                        kis_ed = edit_svt_xml(svt_ist_xml_path, kis_tmp_svt, remove_ecus_hex=kis_clean)
                        eff_svt_ist_for_kis = str(kis_tmp_svt)
                        kis_excluded_info = kis_ed.get("ecus_removed") or []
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
            params["project"] = target_selector.strip()
            params["explicit_project"] = True
            params["project_is_full"] = proj_is_full
        if vehicle_info:
            params["vehicle_info"] = vehicle_info.strip()
        if vin:
            params["vin"] = vin
        if eff_exclude_ecus:
            params["exclude_ecus_hex"] = eff_exclude_ecus
        if include_ecus_hex is not None:
            params["include_ecus_hex"] = include_ecus_hex

        if dry_run:
            preview: dict[str, Any] = {
                "ok": True,
                "dry_run": True,
                "mode": "offline_psdz_java",
                "live_executed": False,
                "params_preview": params,
                "note": "Dry-run preview for offline SVT/TAL calculation. Pass dry_run=False (or omit dry_run) to execute.",
            }
            if kis_clean:
                preview["kis_exclude_ecus_hex"] = kis_clean
            return _bounded(preview, prefix="svt_tal_calc")

        try:
            res = esys_java.call("calculate_svt_tal", params, timeout_s=180.0)
        finally:
            if kis_tmp_svt is not None and kis_tmp_svt.exists():
                kis_tmp_svt.unlink(missing_ok=True)
        sel_conflict = _verify_returned_project_selection(
            res,
            requested_project=target_selector,
            requested_vehicle_info=vehicle_info,
            project_is_full=proj_is_full,
            istep_shipment=istep_shipment,
            istep_target=istep_target,
        )
        if sel_conflict is not None:
            return _json(sel_conflict)
        tag = unique_tag()
        saved: dict[str, str] = {}
        export_items: list[tuple[Path, str]] = []
        export_keys: list[tuple[str, Path]] = []
        for xml_key, fname in (("svt_soll_xml", f"SVT_soll_{tag}.xml"), ("tal_xml", f"TAL_{tag}.xml")):
            if res.get(xml_key):
                out_p = cfg.paths.exports_dir / fname
                export_items.append((out_p, str(res[xml_key])))
                export_keys.append((xml_key, out_p))
        if export_items:
            marker = cfg.paths.exports_dir / f"KIS_{tag}.complete"
            atomic_write_file_set(export_items, encoding="utf-8", marker_path=marker,
                                  marker_payload="\n".join(p.name for _, p in export_keys) + "\n")
            res["export_completion_marker"] = str(marker)
            for xml_key, out_p in export_keys:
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
        assumed = [k for k in ("istep_shipment", "istep_target") if str(res.get(f"{k}_source") or "").startswith("assumed_")]
        if assumed:
            res["istep_warning"] = (
                f"{' and '.join(f'{k}={res.get(k)}' for k in assumed)} was assumed from the FA and was not read from the car. "
                "A wrong shipment I-Step can select wrong software. Read the I-Steps with esys_read_vcm and pass them explicitly before flashing."
            )
        if kis_excluded_info:
            res["kis_excluded_ecus"] = kis_excluded_info
        if res.get("svb_matcher_ok") is False:
            res["svb_matcher_warning"] = (
                "KIS found no factory configuration that matches this SVT_ist and FA. Check that both files come from the same car "
                "and that no ECU was retrofitted or replaced before you use the SVT_soll or TAL."
            )
        if res.get("has_dme_0x12") or res.get("has_dme2_0x13"):
            res["dme_warning"] = "ALERT: Engine ECU 0x12 (DME/DDE) and/or 0x13 (V8/V12 DME2) is present in this TAL! Protected ECUs are automatically excluded by esys_tal_execute unless allow_dme_flash=True."
        return _bounded(res, prefix="svt_tal_calc")
