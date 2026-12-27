"""Golden vehicle snapshot backup, backup management, and safety preflight tools."""

from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from datetime import (
    datetime,
    timezone,
)
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..arbiter import (
    BusConflictError,
    UnresolvedExecutionError,
)
from ..bmw_dictionaries import enrich_fsc_output
from ..file_io import atomic_write_text_durable
from ..mcp_helpers import (
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    json_dumps as _json,
    unique_tag,
)
from ..mcp_helpers.responses import SNAPSHOT_WRITE_LOCAL_ANN
from ..orchestrator import (
    _assert_no_symlink_or_junction,
    extract_series_from_fa as _extract_series_from_fa,
)
from ..orchestrator.post_exec import (
    attach_session_close_to_result,
    is_session_close_unresolved,
)
from ..presets import UNIVERSAL_SCAN_GROUPS
from ..safety import (
    OperationRisk,
    _extract_sgbd_stem,
    extract_cafd_id_and_version,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
    svt_vins_match_target,
    validate_fa_xml_restore_content,
    validate_svt_xml_restore_content,
)
from ..server_helpers import (
    _ENGINE_GROUP_KEYS,
    _build_psdz_live_params,
    _extract_ecu_vin_from_result,
    _extract_ecus_from_svt,
    _fresh_vehicle_ctx,
    _protected_dme_addrs,
    _resolve_esys_target,
    _resolve_live_ctx,
)
from ..server_helpers.coding_validation import resolve_coding_backup_cafds
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam,
    AllowEngineRunningParam,
    ConfirmStationaryParam,
    DiagAddrsParam,
    EnetIpParam,
    InterfaceParam,
    ProjectParam,
    RpmParam,
    SpeedParam,
    VehicleInfoParam,
    VinParam,
    VinReqParam,
    VoltageParam,
)


def register_backup_safety_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_kb = ctx.ista_kb
    ista_net = ctx.ista_net
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _latch_if_unresolved = ctx._latch_if_unresolved
    _infer_vehicle_architecture = ctx._infer_vehicle_architecture
    _is_confirmed_non_hybrid_single_dme_ice = ctx._is_confirmed_non_hybrid_single_dme_ice
    _is_usable_svt_xml = ctx._is_usable_svt_xml

    @mcp.tool(annotations=SNAPSHOT_WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_snapshot_backup(
        vin: VinReqParam,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        include_ncds: Annotated[bool, Field(description="Back up live .ncd coding files from all responding ECUs.")] = False,
        full_backup: Annotated[bool, Field(description="Enable full backup: NCDs, decoded FP, FSC, DTCs, and I-Steps.")] = False,
        include_fp: Annotated[bool, Field(description="Include decoded Vehicle Profile (FP_decoded.json) in backup.")] = False,
        include_fsc: Annotated[bool, Field(description="Include live FSC/SWT status snapshot (FSC_status.json) in backup.")] = False,
        include_dtc: Annotated[bool, Field(description="Include live multi-ECU DTC snapshot (DTC_snapshot.json) in backup.")] = False,
        include_isteps: Annotated[bool, Field(description="Include live shipment/last/current I-Steps (ISteps.json) in backup.")] = False,
        offline_fa_xml: Annotated[str, Field(description="Optional local FA.xml path instead of reading FA live.")] = "",
        offline_svt_xml: Annotated[str, Field(description="Optional local SVT_ist.xml path instead of reading SVT live.")] = "",
    ) -> str:
        """Create a SHA-256 verified Golden Backup (FA.xml + SVT_ist.xml + optional live `.ncd` coding files + manifest) OR a complete Full Backup (`full_backup=True` adds decoded FP, FSC status with descriptions, live DTC snapshot, and I-Steps) for ANY BMW VIN before coding or flashing. Auto-detects target project and verifies live VIN match."""
        eff_inc_ncds = bool(include_ncds or full_backup)
        eff_inc_fp = bool(include_fp or full_backup)
        eff_inc_fsc = bool(include_fsc or full_backup)
        eff_inc_dtc = bool(include_dtc or full_backup)
        eff_inc_isteps = bool(include_isteps or full_backup)
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if offline_fa_xml:
            fa_cand = Path(offline_fa_xml)
            try:
                _assert_no_symlink_or_junction(fa_cand, "offline_fa_xml")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if not fa_cand.exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_fa_xml not found: {offline_fa_xml}")
            try:
                fa_root = ET.parse(offline_fa_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml is not valid XML: {e}")
            fa_root_local = fa_root.tag.split("}")[-1].lower()
            if fa_root_local not in ("falist", "fa", "standardfa"):
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml has unexpected root tag '{fa_root_local}'")
            fa_content_err = validate_fa_xml_restore_content(fa_root)
            if fa_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_fa_xml rejected: {fa_content_err}")
            fa_vins = extract_fa_xml_vins(fa_root)
            if len(fa_vins) > 1:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml contains conflicting VINs {fa_vins} — aborted to prevent cross-vehicle backup corruption.",
                    extra={"fa_vins": fa_vins, "target_vin": vin_clean},
                )
            fa_vin = fa_vins[0] if fa_vins else ""
            if not fa_vin or len(fa_vin) != 17:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    f"offline_fa_xml does not contain a valid 17-character vinLong (found '{fa_vin}'); refusing to save Golden Backup under '{vin_clean}'.",
                )
            if fa_vin != vin_clean:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"offline_fa_xml vinLong '{fa_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                )
        if offline_svt_xml:
            svt_cand = Path(offline_svt_xml)
            try:
                _assert_no_symlink_or_junction(svt_cand, "offline_svt_xml")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if not svt_cand.exists():
                return err_response("ERR_FILE_NOT_FOUND", f"offline_svt_xml not found: {offline_svt_xml}")
            try:
                svt_root = ET.parse(offline_svt_xml).getroot()
            except Exception as e:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml is not valid XML: {e}")
            svt_root_local = svt_root.tag.split("}")[-1].lower()
            if svt_root_local not in ("svt", "standardsvt"):
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml has unexpected root tag '{svt_root_local}'")
            svt_content_err = validate_svt_xml_restore_content(svt_root)
            if svt_content_err:
                return err_response("ERR_INVALID_INPUT", f"offline_svt_xml rejected: {svt_content_err}")
            svt_vins = extract_svt_xml_vins(svt_root)
            svt_err = svt_vins_match_target(svt_vins, vin_clean)
            if svt_err:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"{svt_err} — aborted to prevent mixing FA/SVT from different vehicles in Golden Backup.",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )
            if eff_inc_ncds and not svt_vins:
                return err_response(
                    "ERR_VIN_UNVERIFIED",
                    "offline_svt_xml contains NO embedded VIN; refusing to use an unattributed offline SVT as the ECU list for live NCD backup "
                    "(omit offline_svt_xml so live SVT is read directly from the connected vehicle, or pass an SVT with embedded target VIN).",
                    extra={"svt_vins": svt_vins, "target_vin": vin_clean},
                )

        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=offline_fa_xml, vin=vin_clean, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
        vin_dir = cfg.paths.backups_dir / vin_clean
        vin_dir.mkdir(parents=True, exist_ok=True)
        ts = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}_{unique_tag().rsplit('_', 1)[-1]}"
        out_dir = vin_dir / ts
        out_dir.mkdir(parents=False, exist_ok=False)
        base_published = False
        try:
            manifest: dict[str, Any] = {
                "ok": False,
                "vin": vin_clean,
                "created_utc": datetime.now(timezone.utc).isoformat(),
                "project": eff_proj,
                "vehicle_info": eff_vinfo,
                "backup_dir": str(out_dir),
                "files": {},
                "sha256": {},
                "ncd_count": 0,
            }

            if offline_fa_xml:
                dst = out_dir / "FA.xml"
                dst.write_bytes(Path(offline_fa_xml).read_bytes())
                manifest["files"]["fa_xml"] = str(dst)
                manifest["sha256"]["fa_xml"] = sha256_file(dst)
            if offline_svt_xml:
                dst = out_dir / "SVT_ist.xml"
                dst.write_bytes(Path(offline_svt_xml).read_bytes())
                manifest["files"]["svt_ist_xml"] = str(dst)
                manifest["sha256"]["svt_ist_xml"] = sha256_file(dst)

            needs_live_vcm = (not offline_fa_xml or not offline_svt_xml) or eff_inc_fsc or eff_inc_isteps or eff_inc_ncds
            needs_live = needs_live_vcm or eff_inc_ncds or eff_inc_dtc
            live_vcm_data: dict[str, Any] | None = None

            def _write_vcm_backup_extras() -> None:
                if eff_inc_fp and "fa_xml" in manifest["files"] and "fp_decoded_json" not in manifest["files"]:
                    try:
                        fp_res = esys_java.call("decode_fa_fp", {"fa_file": manifest["files"]["fa_xml"]}, timeout_s=60.0)
                        if isinstance(fp_res, dict) and fp_res.get("ok") is True and not fp_res.get("fp_error"):
                            if ocm_store.available:
                                std_fa = fp_res.get("standard_fa") or {}
                                ocm_store.enrich_fa_decode(
                                    fp_res,
                                    sa_codes_hint=list(std_fa.get("sa_codes") or []),
                                    typekey_hint=str(std_fa.get("type_key") or ""),
                                    series_hint=str(std_fa.get("series") or ""),
                                )
                            fp_p = out_dir / "FP_decoded.json"
                            fp_p.write_text(_json(fp_res), encoding="utf-8")
                            manifest["files"]["fp_decoded_json"] = str(fp_p)
                            manifest["sha256"]["fp_decoded_json"] = sha256_file(fp_p)
                        else:
                            fp_err = (fp_res.get("fp_error") or fp_res.get("error")) if isinstance(fp_res, dict) else "invalid FP response"
                            manifest["fp_decode_ok"] = False
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(f"FP decode failed (not saved to manifest): {fp_err}")
                    except Exception as exc:
                        manifest["fp_decode_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(f"FP decode skipped: {exc}")

                if eff_inc_isteps and isinstance(live_vcm_data, dict) and "isteps_json" not in manifest["files"]:
                    raw_ist_trip = live_vcm_data.get("istep_triple")
                    ist_trip: dict[str, Any] = raw_ist_trip if isinstance(raw_ist_trip, dict) else {}
                    ist_ship_raw = str(ist_trip.get("shipment") or live_vcm_data.get("istep_shipment") or "").strip()
                    ist_last_raw = str(ist_trip.get("last") or live_vcm_data.get("istep_last") or "").strip()
                    ist_curr_raw = str(ist_trip.get("current") or live_vcm_data.get("istep_current") or "").strip()
                    _istep_re = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$", re.IGNORECASE)

                    def _valid_istep(val: str) -> str:
                        return val.upper() if (val and _istep_re.match(val)) else ""

                    ist_ship = _valid_istep(ist_ship_raw)
                    ist_last = _valid_istep(ist_last_raw)
                    ist_curr = _valid_istep(ist_curr_raw)
                    invalid_istep_fields = [
                        name
                        for name, raw_v, valid_v in (
                            ("istep_shipment", ist_ship_raw, ist_ship),
                            ("istep_last", ist_last_raw, ist_last),
                            ("istep_current", ist_curr_raw, ist_curr),
                        )
                        if raw_v and not valid_v
                    ]
                    missing_istep_fields = [
                        name
                        for name, valid_v in (
                            ("istep_shipment", ist_ship),
                            ("istep_last", ist_last),
                            ("istep_current", ist_curr),
                        )
                        if not valid_v
                    ]
                    if any((ist_ship, ist_last, ist_curr)):
                        isteps_complete = not invalid_istep_fields and bool(ist_ship and ist_curr)
                        isteps_obj = {
                            "vin": vin_clean,
                            "istep_shipment": ist_ship or None,
                            "istep_last": ist_last or None,
                            "istep_current": ist_curr or None,
                            "complete": isteps_complete,
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        ist_p = out_dir / "ISteps.json"
                        ist_p.write_text(_json(isteps_obj), encoding="utf-8")
                        manifest["files"]["isteps_json"] = str(ist_p)
                        manifest["sha256"]["isteps_json"] = sha256_file(ist_p)
                        manifest["isteps_status"] = {
                            "complete": isteps_complete,
                            "shipment_valid": bool(ist_ship),
                            "last_valid": bool(ist_last),
                            "current_valid": bool(ist_curr),
                            "invalid_fields": invalid_istep_fields,
                            "missing_fields": missing_istep_fields,
                        }
                        if not isteps_complete:
                            manifest["isteps_partial"] = True
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).append(
                                f"ISteps.json is incomplete or had invalid I-Step values (invalid={invalid_istep_fields}, missing={missing_istep_fields})."
                            )
                    else:
                        manifest["isteps_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append(
                            f"I-Step data was empty or invalid in live VCM response (invalid={invalid_istep_fields}; ISteps.json not written)."
                        )

                if eff_inc_fsc and isinstance(live_vcm_data, dict) and "fsc_status_json" not in manifest["files"]:
                    swt_entries = live_vcm_data.get("swt_entries")
                    swt_st = live_vcm_data.get("swt_status") if live_vcm_data.get("swt_status") is not None else swt_entries
                    fsc_st = live_vcm_data.get("fsc_status") if live_vcm_data.get("fsc_status") is not None else swt_entries
                    swt_ecu_cnt = live_vcm_data.get("swt_ecu_count")
                    swt_ent_cnt = live_vcm_data.get("swt_entry_count")
                    swt_xml_v = live_vcm_data.get("swt_xml")
                    if any(v is not None for v in (swt_st, fsc_st, swt_ecu_cnt, swt_ent_cnt, swt_xml_v)):
                        fsc_obj: dict[str, Any] = {
                            "vin": vin_clean,
                            "swt_status": swt_st,
                            "fsc_status": fsc_st,
                            "swt_ecu_count": swt_ecu_cnt,
                            "swt_entry_count": swt_ent_cnt,
                        }
                        if swt_xml_v:
                            fsc_obj["swt_xml"] = swt_xml_v
                        enrich_fsc_output(fsc_obj)
                        fsc_p = out_dir / "FSC_status.json"
                        fsc_p.write_text(_json(fsc_obj), encoding="utf-8")
                        manifest["files"]["fsc_status_json"] = str(fsc_p)
                        manifest["sha256"]["fsc_status_json"] = sha256_file(fsc_p)
                    else:
                        manifest["fsc_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).append("FSC/SWT data was empty/null in live VCM response (FSC_status.json not written).")

            eff_ip_bkp = ""
            if needs_live:
                # Fail-closed external bus guard (#72): never capture/certify a Golden Backup while an external E-Sys/ISTA tool holds the bus!
                if getattr(cfg.safety, "block_writes_on_external_bus_holders", True):
                    ext_bkp = arbiter.external_bus_state()
                    ext_bkp_state = str(ext_bkp.get("state") or "unknown")
                    ext_bkp_procs = list(ext_bkp.get("processes") or [])
                    if ext_bkp_state == "present" or (
                        ext_bkp_state != "clear" and not getattr(cfg.safety, "allow_unknown_external_bus_state", False)
                    ):
                        shutil.rmtree(out_dir, ignore_errors=True)
                        return err_response(
                            "ERR_BUS_CONFLICT_EXTERNAL",
                            (
                                f"External BMW tool(s) {ext_bkp_procs} may hold the vehicle bus (state={ext_bkp_state}); "
                                "refusing to capture/certify a Golden Backup during concurrent external access."
                                if ext_bkp_state == "present"
                                else f"External bus-holder detection failed (state=unknown: {ext_bkp.get('error')}); refusing live Golden Backup."
                            ),
                            extra={"blocked_by_safety": True, "external_bus": ext_bkp},
                        )
                _, _, _, eff_ip_bkp = _resolve_live_ctx(arbiter, vin=vin_clean, enet_ip=enet_ip, interface=interface)
                if needs_live_vcm or eff_inc_ncds:
                    with arbiter.acquire("esys", "vehicle_snapshot_backup", interface=interface, target_ip=eff_ip_bkp, vin=vin_clean, use_esys_server=False):
                        if hasattr(ista_net, "release_enet_session"):
                            try:
                                ista_net.release_enet_session()
                            except Exception:
                                pass
                        if needs_live_vcm:
                            live = esys_java.call(
                                "live_read_vcm",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    read_ecu_svt=True,
                                    include_swt=True,
                                    include_xml=True,
                                ),
                                timeout_s=120.0,
                            )
                            lt_vcm_bkp = _latch_if_unresolved(live, owner="esys", operation="snapshot_backup_live_read_vcm", default_proc="java.exe")
                            if lt_vcm_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_vcm state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_vcm_bkp.get("persisted")), "unresolved_operation": lt_vcm_bkp},
                                )
                            live_vcm_data = live if isinstance(live, dict) else None
                            need_fa_from_live = "fa_xml" not in manifest["files"]
                            # When include_ncds=True, ALWAYS require a freshly read live SVT from the connected vehicle
                            # so a stale offline SVT can NEVER drive live NCD backup or be certified as current topology (#71)!
                            need_svt_from_live = ("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds
                            ecu_svt_usable = (
                                live.get("ecu_svt_xml")
                                if _is_usable_svt_xml(live.get("ecu_svt_xml"), live.get("ecu_svt_ecus") if "ecu_svt_ecus" in live else None)
                                else None
                            )
                            vcm_svt_usable = (
                                live.get("vcm_svt_xml")
                                if _is_usable_svt_xml(live.get("vcm_svt_xml"), live.get("vcm_svt_ecus") if "vcm_svt_ecus" in live else None)
                                else None
                            )
                            has_vcm_data = bool(
                                (not need_fa_from_live or live.get("fa_xml"))
                                and (not need_svt_from_live or ecu_svt_usable or vcm_svt_usable)
                                and (
                                    live.get("fa_xml")
                                    or ecu_svt_usable
                                    or vcm_svt_usable
                                    or live.get("swt_status") is not None
                                    or live.get("fsc_status") is not None
                                    or live.get("swt_entries") is not None
                                    or live.get("istep_triple")
                                    or live.get("istep_current")
                                    or live.get("istep_shipment")
                                )
                            )
                            if not live.get("ok"):
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup failed — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            # CRITICAL: Verify live connected car's VIN BEFORE checking SVT/FA completeness
                            # so wrong-vehicle / missing-VIN connections always report ERR_VIN_MISMATCH / ERR_VIN_UNVERIFIED!
                            live_vin = str(live.get("vin") or "").strip().upper()
                            if not live_vin:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Live VCM did not return a verifiable vehicle VIN (vin_error={live.get('vin_error')}); "
                                    f"refusing to save backup under requested VIN '{vin_clean}' to prevent cross-vehicle backup corruption.",
                                    extra={"live_vcm": live},
                                )
                            # CRITICAL: Require full 17-char exact live VIN match (never accept a 7-char serial suffix as the same car!)
                            if len(live_vin) != 17:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_UNVERIFIED",
                                    f"Connected vehicle returned non-17-char VIN '{live_vin}'; full 17-char live VIN is required to save Golden Backup under '{vin_clean}'.",
                                )
                            if live_vin != vin_clean:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_VIN_MISMATCH",
                                    f"Connected vehicle VIN '{live_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
                                )

                            if not has_vcm_data:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_BACKUP_FAILED",
                                    "Live VCM backup omitted required FA.xml / non-empty SVT_ist.xml — incomplete backup directory discarded.",
                                    extra={"live_vcm": live},
                                )

                            if live.get("fa_xml") and "fa_xml" not in manifest["files"]:
                                fa_p = out_dir / "FA.xml"
                                fa_p.write_text(str(live["fa_xml"]), encoding="utf-8")
                                manifest["files"]["fa_xml"] = str(fa_p)
                                manifest["sha256"]["fa_xml"] = sha256_file(fa_p)
                            if vcm_svt_usable:
                                svt_vcm = out_dir / "SVT_vcm.xml"
                                svt_vcm.write_text(str(vcm_svt_usable), encoding="utf-8")
                                manifest["files"]["svt_vcm_xml"] = str(svt_vcm)
                                manifest["sha256"]["svt_vcm_xml"] = sha256_file(svt_vcm)
                            ecu_svt_raw = ecu_svt_usable or vcm_svt_usable
                            svt_ist_source = "ecu_direct" if ecu_svt_usable else ("vcm_fallback" if ecu_svt_raw else "")
                            if ecu_svt_raw and (("svt_ist_xml" not in manifest["files"]) or eff_inc_ncds):
                                svt_ist = out_dir / "SVT_ist.xml"
                                svt_ist.write_text(str(ecu_svt_raw), encoding="utf-8")
                                manifest["files"]["svt_ist_xml"] = str(svt_ist)
                                manifest["sha256"]["svt_ist_xml"] = sha256_file(svt_ist)
                                manifest["svt_ist_source"] = svt_ist_source
                                if svt_ist_source == "vcm_fallback":
                                    manifest["svt_direct_read_failed"] = True
                                    manifest["partial"] = True
                                    manifest.setdefault("backup_warnings", []).append(
                                        "Direct ECU SVT read failed; SVT_ist.xml was populated from VCM fallback (topology unconfirmed from live ECUs)."
                                    )

                            vcm_json_p = out_dir / "live_vcm.json"
                            vcm_json_p.write_text(_json(live), encoding="utf-8")
                            manifest["files"]["live_vcm_json"] = str(vcm_json_p)
                            manifest["sha256"]["live_vcm_json"] = sha256_file(vcm_json_p)

                        if eff_inc_ncds:
                            ncds_dir = out_dir / "ncds"
                            ncds_dir.mkdir(parents=True, exist_ok=True)
                            ncd_res = esys_java.call(
                                "live_read_ncds",
                                _build_psdz_live_params(
                                    interface=interface,
                                    enet_ip=eff_ip_bkp,
                                    project=eff_proj,
                                    vehicle_info=eff_vinfo,
                                    vin=vin_clean,
                                    svt_file=manifest["files"].get("svt_ist_xml", ""),
                                    out_dir=str(ncds_dir),
                                ),
                                timeout_s=240.0,
                            )
                            lt_ncd_bkp = _latch_if_unresolved(ncd_res, owner="esys", operation="snapshot_backup_live_read_ncds", default_proc="java.exe")
                            if lt_ncd_bkp is not None:
                                shutil.rmtree(out_dir, ignore_errors=True)
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_ncds state; bus latched safely.",
                                    extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_ncd_bkp.get("persisted")), "unresolved_operation": lt_ncd_bkp},
                                )
                            saved_ncd_verified = 0
                            missing_ncd_paths: list[str] = []
                            for item in ncd_res.get("saved_ncds") or []:
                                p_str = item.get("path")
                                if p_str and Path(p_str).is_file():
                                    base_key = f"ncd_{item.get('diag_addr', 'xx')}_{item.get('cafd', 'caf')}"
                                    key = base_key
                                    dup_i = 2
                                    while key in manifest["files"]:
                                        key = f"{base_key}_{dup_i}"
                                        dup_i += 1
                                    manifest["files"][key] = str(Path(p_str))
                                    manifest["sha256"][key] = sha256_file(Path(p_str))
                                    saved_ncd_verified += 1
                                else:
                                    missing_ncd_paths.append(str(p_str or "<empty>"))
                            reported_ncd_count = int(ncd_res.get("count") or 0)
                            ncd_count_mismatch = (reported_ncd_count != saved_ncd_verified) or bool(missing_ncd_paths)
                            ncd_errors_all = list(ncd_res.get("errors") or [])
                            if missing_ncd_paths:
                                ncd_errors_all.append(f"Worker reported missing/non-existent NCD file(s): {missing_ncd_paths}")
                            if reported_ncd_count != saved_ncd_verified:
                                ncd_errors_all.append(
                                    f"NCD count mismatch: worker reported {reported_ncd_count}, verified on disk={saved_ncd_verified}."
                                )
                            manifest["ncd_backup"] = {
                                "ok": bool(ncd_res.get("ok")) and not ncd_count_mismatch and saved_ncd_verified > 0,
                                "count": saved_ncd_verified,
                                "worker_reported_count": reported_ncd_count,
                                "errors": ncd_errors_all,
                                **({"svt_source": manifest["svt_ist_source"]} if manifest.get("svt_ist_source") else {}),
                                **({"topology_unconfirmed": True} if manifest.get("svt_direct_read_failed") else {}),
                            }
                            manifest["ncd_count"] = saved_ncd_verified
                            if saved_ncd_verified == 0 or not ncd_res.get("ok") or ncd_count_mismatch:
                                has_fa_svt = "fa_xml" in manifest["files"] and "svt_ist_xml" in manifest["files"]
                                if manifest["ncd_count"] == 0 and not has_fa_svt:
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "error": "ERR_BACKUP_FAILED", "ncd_count": 0})
                                    except OSError:
                                        pass
                                    return err_response(
                                        "ERR_BACKUP_FAILED",
                                        "Live NCD backup failed (0 NCDs saved) — incomplete backup discarded.",
                                        extra={"ncd_backup": manifest["ncd_backup"]},
                                    )
                                manifest["ok"] = True
                                manifest["ncd_partial_failure"] = manifest["ncd_count"] > 0
                                manifest["partial"] = True
                                _write_vcm_backup_extras()
                                safety.sign_backup_manifest(manifest)
                                manifest_path = out_dir / "golden_manifest.json"
                                manifest_path.write_text(_json(manifest), encoding="utf-8")
                                ver_part = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                                if not ver_part.get("ok"):
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": ver_part})
                                    except OSError:
                                        pass
                                    return err_response("ERR_BACKUP_CORRUPT", "Preserved backup failed verification and was discarded.", extra={"verification": ver_part})
                                err_code = "ERR_NCD_BACKUP_PARTIAL" if manifest["ncd_count"] > 0 else "ERR_NCD_BACKUP_FAILED"
                                err_msg = (
                                    f"Live NCD backup partially failed ({manifest['ncd_count']} NCD(s) saved with errors); verified files were preserved in backup_dir."
                                    if manifest["ncd_count"] > 0
                                    else "Live NCD backup saved 0 NCDs (coding preflight will still require NCDs), but verified FA.xml & SVT_ist.xml were preserved in backup_dir."
                                )
                                audit_warn: str | None = None
                                try:
                                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "error_code": err_code, "ncd_count": manifest["ncd_count"]})
                                except OSError as audit_exc:
                                    audit_warn = f"Audit log write failed (verified backup preserved): {audit_exc}"
                                    manifest.setdefault("backup_warnings", []).append(audit_warn)
                                return err_response(
                                    err_code,
                                    err_msg,
                                    extra={
                                        "backup_dir": str(out_dir),
                                        "fa_svt_preserved": has_fa_svt,
                                        "ncd_count": manifest["ncd_count"],
                                        "ncd_backup": manifest["ncd_backup"],
                                        "verification": ver_part,
                                        **({"audit_warning": audit_warn, "backup_warnings": manifest["backup_warnings"]} if audit_warn else {}),
                                    },
                                )

            # Optional Full Backup extras (FP, FSC with descriptions, I-Steps) — all SHA-256 hashed in manifest!
            _write_vcm_backup_extras()

            # P1-19: Verify and atomically publish the base backup (FA + SVT + NCD + VCM extras)
            # BEFORE acquiring the separate EDIABAS bus lease for the optional DTC scan.
            manifest["ok"] = True
            manifest["manifest_version"] = 1
            if any(
                manifest.get(k) is v
                for k, v in (
                    ("fp_decode_ok", False),
                    ("isteps_backup_ok", False),
                    ("fsc_backup_ok", False),
                    ("isteps_partial", True),
                    ("svt_direct_read_failed", True),
                )
            ):
                manifest["extras_partial_failure"] = True
                manifest["partial"] = True
            safety.sign_backup_manifest(manifest)
            manifest_path = out_dir / "golden_manifest.json"
            atomic_write_text_durable(manifest_path, _json(manifest))
            base_verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
            if not base_verification.get("ok"):
                shutil.rmtree(out_dir, ignore_errors=True)
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": base_verification})
                err_detail = (
                    base_verification.get("error")
                    or "; ".join(base_verification.get("hash_errors") or [])
                    or "; ".join(base_verification.get("xml_errors") or [])
                    or "unknown verification failure"
                )
                return err_response(
                    "ERR_BACKUP_CORRUPT",
                    f"Golden Backup failed post-write verification and was discarded: {err_detail}",
                    extra={"verification": base_verification},
                )
            base_published = True

            dtc_backup_failed_err = ""
            dtc_backup_err_code = "ERR_DTC_BACKUP_FAILED"
            dtc_manifest_dirty = False
            dtc_session_close: dict[str, Any] | None = None
            if eff_inc_dtc and needs_live:
                try:
                    fa_bkp_series = _extract_series_from_fa(str(manifest["files"].get("fa_xml") or ""))
                    bkp_arch = _infer_vehicle_architecture(
                        series_hint=fa_bkp_series or eff_proj,
                        vin_hint=vin_clean,
                        ctx_prev=_fresh_vehicle_ctx(arbiter, vin_clean),
                    ) or "BN2020"
                    dtc_targets = list(UNIVERSAL_SCAN_GROUPS.get(bkp_arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))
                    if is_valid_vin(vin_clean) and bkp_arch not in ("BN2000_E_SERIES", "MOTORRAD"):
                        tci_bkp = (ista_kb.decode_vin_offline(vin_clean).get("type_code_info") or {})
                        if _is_confirmed_non_hybrid_single_dme_ice(vin_clean, tci_bkp):
                            dtc_targets = [
                                t for t in dtc_targets
                                if t.lower() not in ("g_motor2", "g_eme", "g_eme2", "g_sme", "g_ccu", "g_kle")
                            ]
                    dtc_scanner = orch.make_scanner(owner="ediabas", vin_hint=vin_clean)

                    def _scan_dtc_with_vin_check() -> Any:
                        # C06: ALWAYS initialize and verify full 17-char VIN on the SAME EDIABAS session
                        # before attributing DTCs to the backup manifest (even if live VCM/NCD already ran!),
                        # then pass init_first=False so scan_ecus cannot re-init onto a different vehicle!
                        init_v = ista_net.call("ediabas_init", {"interface": interface, "remote_host": eff_ip_bkp})
                        lt_iv = _latch_if_unresolved(init_v, owner="ediabas", operation="backup_dtc_init", default_proc="BmwIstaBridge.exe")
                        if lt_iv is not None:
                            raise UnresolvedExecutionError(
                                "DTC backup EDIABAS init ended in UNKNOWN/timeout state; bus latched safely.",
                                latch=lt_iv,
                                result=init_v,
                                operation="backup_dtc_init",
                            )
                        if not init_v.get("ok"):
                            return init_v
                        live_edi_vin = ""
                        probe_grps = (
                            ["g_mrzgw", "g_mrkomb", "g_mrmot"]
                            if bkp_arch == "MOTORRAD"
                            else (["d_cas", "d_zgm", "d_motor"] if bkp_arch == "BN2000_E_SERIES" else ["g_cas", "g_zgw", "g_motor"])
                        )
                        for pg in probe_grps:
                            for vjob in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                                vr = ista_net.call("ediabas_job", {"sgbd": pg, "job": vjob, "interface": interface, "remote_host": eff_ip_bkp})
                                lt_vr = _latch_if_unresolved(vr, owner="ediabas", operation=f"backup_vin_{pg}_{vjob}", default_proc="BmwIstaBridge.exe")
                                if lt_vr is not None:
                                    raise UnresolvedExecutionError(
                                        f"DTC backup VIN probe '{pg}.{vjob}' ended in UNKNOWN state; bus latched safely.",
                                        latch=lt_vr,
                                        result=vr,
                                    )
                                if vr.get("ok"):
                                    cand_v = _extract_ecu_vin_from_result(vr)
                                    if is_valid_vin(cand_v):
                                        if cand_v != vin_clean:
                                            return {
                                                "__vin_error__": (
                                                    "ERR_VIN_MISMATCH",
                                                    f"Live EDIABAS VIN '{cand_v}' does NOT match backup VIN '{vin_clean}'.",
                                                    cand_v,
                                                )
                                            }
                                        live_edi_vin = cand_v
                                        break
                            if live_edi_vin:
                                break
                        if not live_edi_vin:
                            return {
                                "__vin_error__": (
                                    "ERR_VIN_UNVERIFIED",
                                    f"Could not verify live 17-char VIN via EDIABAS before DTC snapshot for '{vin_clean}'.",
                                    "",
                                )
                            }

                        scan_vin_conflicts: list[tuple[str, str]] = []

                        def _verify_ident_vin(sgbd_g: str, real_prg: str, ident_r: dict[str, Any]) -> None:
                            c_vin = _extract_ecu_vin_from_result(ident_r)
                            if is_valid_vin(c_vin) and c_vin != vin_clean:
                                scan_vin_conflicts.append((real_prg or sgbd_g, c_vin))

                        scan_res = dtc_scanner.scan_ecus(
                            dtc_targets,
                            interface=interface,
                            remote_host=eff_ip_bkp,
                            op_prefix="backup_dtc",
                            init_first=False,
                            run_ident=True,
                            read_dtcs=True,
                            on_ident_hook=_verify_ident_vin,
                        )
                        if scan_vin_conflicts:
                            bad_ecu, bad_vin = scan_vin_conflicts[0]
                            return {
                                "__vin_error__": (
                                    "ERR_VIN_MISMATCH",
                                    f"EDIABAS DTC scan observed conflicting VIN '{bad_vin}' on ECU '{bad_ecu}' (expected '{vin_clean}'); refusing to attach foreign DTCs.",
                                    bad_vin,
                                )
                            }
                        return scan_res

                    dtc_summary = orch.execute_readonly(
                        owner="ediabas",
                        operation="vehicle_snapshot_backup_dtc",
                        interface=interface,
                        target_ip=eff_ip_bkp,
                        vin=vin_clean,
                        fn=_scan_dtc_with_vin_check,
                    )
                    raw_sc = (
                        dtc_summary.get("session_close")
                        if isinstance(dtc_summary, dict)
                        else getattr(dtc_summary, "session_close", None)
                    )
                    if isinstance(raw_sc, dict):
                        dtc_session_close = raw_sc
                    if isinstance(dtc_summary, dict) and "__vin_error__" in dtc_summary:
                        ve_code, ve_msg, obs_vin = dtc_summary["__vin_error__"]
                        # Base backup is already verified & atomically published on disk; preserve it
                        # without attaching foreign/unverified DTCs!
                        dtc_backup_err_code = ve_code
                        dtc_backup_failed_err = ve_msg
                        manifest["dtc_snapshot_status"] = "skipped_vin_unverified"
                        manifest["dtc_backup"] = {
                            "ok": False,
                            "status": "skipped_vin_unverified",
                            "vin_verified": False,
                            "error_code": ve_code,
                            "error": ve_msg,
                            **({"observed_vin": obs_vin} if obs_vin else {}),
                        }
                        manifest.setdefault("backup_warnings", []).append(ve_msg)
                        dtc_manifest_dirty = True
                    elif isinstance(dtc_summary, dict):
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {dtc_summary.get('error_text') or dtc_summary.get('error') or 'init_failed'}"
                        manifest["dtc_snapshot_status"] = "failed"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                        dtc_manifest_dirty = True
                    elif not dtc_summary.init_ok:
                        init_dtc = dtc_summary.init_result or {}
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {init_dtc.get('error_text') or init_dtc.get('error') or 'init_failed'}"
                        manifest["dtc_snapshot_status"] = "failed"
                        manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                        dtc_manifest_dirty = True
                    else:
                        dtc_snap = [
                            {
                                "sgbd": e.sgbd or e.group,
                                "group": e.group,
                                "dtc_read_ok": bool(e.dtc_read_ok),
                                **({"dtc_read_error": e.dtc_read_error} if not e.dtc_read_ok and e.dtc_read_error else {}),
                                "fault_count": len(e.faults) if e.dtc_read_ok else None,
                                **({"partial_fault_count": len(e.faults)} if not e.dtc_read_ok and e.faults else {}),
                                "faults": [
                                    {
                                        "fault_hex": f["fault_hex"],
                                        "text": f.get("ecu_text", ""),
                                        "status": f.get("status", ""),
                                        **({"raw_code": f["raw_code"]} if f.get("raw_code") is not None else {}),
                                        **({"unparsed_dtc": True} if f.get("unparsed_dtc") else {}),
                                    }
                                    for f in e.faults
                                ],
                            }
                            for e in dtc_summary.ecus
                            if e.responding and (e.dtc_read_ok or bool(e.faults))
                        ]
                        has_dtc_errors = (
                            (dtc_summary.dtc_reads_failed > 0)
                            or dtc_summary.budget_exceeded
                            or (not dtc_summary.ok)
                            or (dtc_summary.scan_status != "complete")
                        )
                        if dtc_snap:
                            dtc_p = out_dir / "DTC_snapshot.json"
                            atomic_write_text_durable(
                                dtc_p,
                                _json({
                                    "vin": vin_clean,
                                    "vin_verified_in_ediabas_session": True,
                                    "architecture": bkp_arch,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_ok": dtc_summary.dtc_reads_ok,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "ecus": dtc_snap,
                                }),
                            )
                            manifest["files"]["dtc_snapshot_json"] = str(dtc_p)
                            manifest["sha256"]["dtc_snapshot_json"] = sha256_file(dtc_p)
                            dtc_manifest_dirty = True
                            if has_dtc_errors:
                                dtc_backup_failed_err = (
                                    f"DTC snapshot incomplete (scan_status={dtc_summary.scan_status}, "
                                    f"ecus_read={len(dtc_snap)}/{dtc_summary.probed_ecus}, "
                                    f"dtc_reads_failed={dtc_summary.dtc_reads_failed}, failed_ecus={dtc_summary.dtc_failed_ecus})."
                                )
                                manifest["dtc_snapshot_status"] = "partial"
                                manifest["dtc_backup"] = {
                                    "ok": False,
                                    "status": "partial",
                                    "vin_verified": True,
                                    "partial_failure": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": dtc_summary.dtc_reads_failed,
                                    "dtc_failed_ecus": dtc_summary.dtc_failed_ecus,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                    "error": dtc_backup_failed_err,
                                }
                                manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings or [dtc_backup_failed_err])
                            else:
                                manifest["dtc_snapshot_status"] = "complete"
                                manifest["dtc_backup"] = {
                                    "ok": True,
                                    "status": "complete",
                                    "vin_verified": True,
                                    "ecus_read": len(dtc_snap),
                                    "probed_ecus": dtc_summary.probed_ecus,
                                    "responding_ecus": dtc_summary.responding_ecus,
                                    "dtc_reads_failed": 0,
                                    "scan_status": dtc_summary.scan_status,
                                    "coverage_ratio": dtc_summary.coverage_ratio,
                                }
                                if dtc_summary.warnings:
                                    manifest.setdefault("backup_warnings", []).extend(dtc_summary.warnings)
                        else:
                            dtc_backup_failed_err = "DTC snapshot read 0 responding ECUs; refusing to record empty DTC_snapshot.json as valid."
                            manifest["dtc_snapshot_status"] = "failed"
                            manifest["dtc_backup"] = {"ok": False, "vin_verified": True, "ecus_read": 0, "error": dtc_backup_failed_err}
                            manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                            dtc_manifest_dirty = True
                except UnresolvedExecutionError as unres_exc:
                    # P1-19: Preserve verified base backup AND preserve the UNKNOWN bus lock!
                    unres_msg = f"Optional DTC snapshot ended in UNKNOWN state ({unres_exc}); bus remains latched and verified base backup was preserved in backup_dir."
                    manifest["dtc_snapshot_status"] = "failed_unknown"
                    manifest["dtc_partial_failure"] = True
                    manifest["partial"] = True
                    manifest["dtc_backup"] = {
                        "ok": False,
                        "status": "failed_unknown",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": str(unres_exc),
                    }
                    manifest.setdefault("backup_warnings", []).append(unres_msg)
                    try:
                        safety.write_audit(
                            "vehicle_snapshot_backup",
                            {
                                "vin": vin_clean,
                                "backup_dir": str(out_dir),
                                "ok": False,
                                "base_backup_preserved": True,
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "error": str(unres_exc),
                            },
                        )
                    except OSError as audit_exc:
                        manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (base backup preserved): {audit_exc}")
                    manifest_extra = {k: v for k, v in manifest.items() if k != "ok"}
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        unres_msg,
                        extra={
                            "partial": True,
                            "execution_state": "UNKNOWN",
                            "bus_latched_unresolved": True,
                            "unresolved_operation": getattr(unres_exc, "latch", None) or arbiter.get_unresolved_operation(),
                            "base_backup_preserved": True,
                            "manifest_path": str(manifest_path),
                            "verification": base_verification,
                            **manifest_extra,
                        },
                    )
                except BusConflictError as bc_exc:
                    # P1-19: Preserve verified base backup when the separate DTC lease is denied!
                    bc_msg = f"Optional DTC snapshot failed due to bus conflict ({bc_exc}); verified base backup was preserved in backup_dir."
                    manifest["dtc_snapshot_status"] = "failed_bus_conflict"
                    manifest["dtc_partial_failure"] = True
                    manifest["partial"] = True
                    manifest["dtc_backup"] = {
                        "ok": False,
                        "status": "failed_bus_conflict",
                        "error_code": "ERR_BUS_CONFLICT",
                        "error": str(bc_exc),
                    }
                    manifest.setdefault("backup_warnings", []).append(bc_msg)
                    try:
                        safety.write_audit(
                            "vehicle_snapshot_backup",
                            {
                                "vin": vin_clean,
                                "backup_dir": str(out_dir),
                                "ok": False,
                                "base_backup_preserved": True,
                                "error_code": "ERR_BUS_CONFLICT",
                                "error": str(bc_exc),
                            },
                        )
                    except OSError as audit_exc:
                        manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (base backup preserved): {audit_exc}")
                    manifest_extra = {k: v for k, v in manifest.items() if k != "ok"}
                    return err_response(
                        "ERR_BUS_CONFLICT",
                        bc_msg,
                        extra={
                            "partial": True,
                            "base_backup_preserved": True,
                            "manifest_path": str(manifest_path),
                            "verification": base_verification,
                            **manifest_extra,
                        },
                    )
                except Exception as exc:
                    dtc_backup_failed_err = f"DTC snapshot failed: {exc}"
                    manifest["dtc_snapshot_status"] = "failed"
                    manifest["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                    manifest.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    dtc_manifest_dirty = True
                if isinstance(dtc_session_close, dict):
                    if isinstance(manifest.get("dtc_backup"), dict):
                        manifest["dtc_backup"]["session_close"] = dtc_session_close
                    if is_session_close_unresolved(dtc_session_close) or dtc_session_close.get("ok") is False:
                        sc_err_txt = str(dtc_session_close.get("error") or "EDIABAS session close failed or ended in UNKNOWN state.")
                        manifest.setdefault("backup_warnings", []).append(f"DTC snapshot EDIABAS session_close: {sc_err_txt}")
                        dtc_manifest_dirty = True

            verification = base_verification
            if dtc_manifest_dirty:
                manifest["manifest_version"] = 2
                manifest["dtc_partial_failure"] = bool(dtc_backup_failed_err)
                if manifest["dtc_partial_failure"]:
                    manifest["partial"] = True
                safety.sign_backup_manifest(manifest)
                atomic_write_text_durable(manifest_path, _json(manifest))
                verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                if not verification.get("ok"):
                    # Keep the directory intact if base was already published, but fail closed and report error.
                    err_detail = (
                        verification.get("error")
                        or "; ".join(verification.get("hash_errors") or [])
                        or "; ".join(verification.get("xml_errors") or [])
                        or "unknown verification failure"
                    )
                    return err_response(
                        "ERR_BACKUP_CORRUPT",
                        f"Updated Golden Backup manifest failed verification: {err_detail}",
                        extra={"backup_dir": str(out_dir), "manifest_path": str(manifest_path), "verification": verification},
                    )
            if dtc_backup_failed_err:
                sc_audit_fields: dict[str, Any] = {}
                if isinstance(dtc_session_close, dict):
                    sc_audit_fields["session_close_ok"] = bool(dtc_session_close.get("ok"))
                    if dtc_session_close.get("execution_state"):
                        sc_audit_fields["session_close_execution_state"] = dtc_session_close["execution_state"]
                    if "bus_latched_unresolved" in dtc_session_close:
                        sc_audit_fields["session_close_bus_latched"] = bool(dtc_session_close["bus_latched_unresolved"])
                try:
                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "base_backup_preserved": True, "error_code": dtc_backup_err_code, "error": dtc_backup_failed_err, **sc_audit_fields})
                except OSError as audit_exc:
                    manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (backup preserved): {audit_exc}")
                manifest_extra = {k: v for k, v in manifest.items() if k != "ok"}
                extra_err_payload: dict[str, Any] = {"partial": True, "base_backup_preserved": True, "manifest_path": str(manifest_path), "verification": verification, **manifest_extra}
                if isinstance(dtc_session_close, dict):
                    attach_session_close_to_result(extra_err_payload, dtc_session_close)
                return err_response(
                    dtc_backup_err_code,
                    f"{dtc_backup_failed_err} (verified FA/SVT/NCD files were preserved in backup_dir without unverified/empty DTC_snapshot.json).",
                    extra=extra_err_payload,
                )
            sc_ok_audit_fields: dict[str, Any] = {}
            if isinstance(dtc_session_close, dict):
                sc_ok_audit_fields["session_close_ok"] = bool(dtc_session_close.get("ok"))
                if dtc_session_close.get("execution_state"):
                    sc_ok_audit_fields["session_close_execution_state"] = dtc_session_close["execution_state"]
                if "bus_latched_unresolved" in dtc_session_close:
                    sc_ok_audit_fields["session_close_bus_latched"] = bool(dtc_session_close["bus_latched_unresolved"])
            try:
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": verification.get("ok"), "ncd_count": manifest["ncd_count"], **sc_ok_audit_fields})
            except OSError as audit_exc:
                manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (verified backup preserved): {audit_exc}")
            final_payload: dict[str, Any] = {"manifest_path": str(manifest_path), "verification": verification, **manifest}
            if isinstance(dtc_session_close, dict):
                attach_session_close_to_result(final_payload, dtc_session_close)
            return _json(final_payload)
        except Exception:
            if not base_published:
                shutil.rmtree(out_dir, ignore_errors=True)
            raise

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def vehicle_backups_manage(
        vin: VinReqParam,
        action: Annotated[str, Field(description="Backup action: 'list', 'verify', or 'rollback_plan'.")] = "list",
        backup_dir: Annotated[str, Field(description="Specific backup directory path (empty = latest backup for VIN).")] = "",
        target_ecus_hex: DiagAddrsParam = None,
    ) -> str:
        """Manage & verify Golden Backups for a VIN: `list` (with SHA-256 + XML integrity checks), `verify` (specific backup_dir), or `rollback_plan` (step-by-step FA + NCD restore plan)."""
        act = action.strip().lower()
        vin_clean = vin.strip().upper()
        if not is_valid_vin(vin_clean):
            return err_response("ERR_INVALID_INPUT", f"Invalid VIN '{vin}' (must be 17 alphanumeric characters)")

        if act == "list":
            list_res = safety.list_backups_with_status(vin_clean)
            if not list_res.get("ok"):
                return err_response(
                    str(list_res.get("error_code") or "ERR_BACKUP_DIR_UNREADABLE"),
                    str(list_res.get("error") or f"Cannot read backup directory for VIN {vin_clean}"),
                    extra={k: v for k, v in list_res.items() if k not in ("ok", "error_code", "error")},
                )
            return _json(list_res)

        if backup_dir and act in ("verify", "rollback_plan"):
            try:
                _assert_no_symlink_or_junction(Path(backup_dir), "backup_dir")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))

        if act == "verify":
            bdir: Path | None = None
            if backup_dir:
                bdir = Path(backup_dir)
            else:
                try:
                    bdir = safety.find_latest_backup(vin_clean, raise_on_dir_error=True)
                except OSError as exc:
                    return err_response(
                        "ERR_BACKUP_DIR_UNREADABLE",
                        f"Cannot access backup directory for VIN {vin_clean}: {exc}",
                        extra={"vin": vin_clean, "status": "permission_denied" if isinstance(exc, PermissionError) else "dir_unreadable", "complete": False},
                    )
                if not bdir or not bdir.exists():
                    list_res = safety.list_backups_with_status(vin_clean)
                    if not list_res.get("ok"):
                        return err_response(
                            str(list_res.get("error_code") or "ERR_BACKUP_DIR_UNREADABLE"),
                            str(list_res.get("error") or f"Cannot read backup directory for VIN {vin_clean}"),
                            extra={k: v for k, v in list_res.items() if k not in ("ok", "error_code", "error")},
                        )
                    listed = list_res.get("backups") or []
                    if listed:
                        cand_dir = listed[0].get("path") or listed[0].get("backup_dir")
                        if cand_dir:
                            bdir = Path(str(cand_dir))
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No backup directory found for VIN {vin_clean}")
            res = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            return _json(res)

        if act == "rollback_plan":
            fa_backup_required = bool(getattr(cfg.safety, "require_golden_backup", True))
            ncd_backup_required = (
                fa_backup_required
                and bool(getattr(cfg.safety, "require_ncd_backup_for_coding", True))
            )
            protected_dme = set(_protected_dme_addrs(cfg))
            explicit_mode = target_ecus_hex is not None
            selected_over_newer: Path | None = None

            def _req_cafds_for_ecu(svt_path: Path | None, ecu_norm_h: str) -> tuple[list[str], list[tuple[str, str]]]:
                if svt_path is None or not svt_path.exists() or not ecu_norm_h:
                    return [], []
                spec_strs, parse_err = resolve_coding_backup_cafds(svt_path, ecu_norm_h)
                if parse_err or not spec_strs:
                    return [], []
                specs: list[tuple[str, str]] = []
                for tok in spec_strs:
                    cid, cver = extract_cafd_id_and_version(tok)
                    if cid:
                        specs.append((cid, cver))
                return spec_strs, specs

            def _backup_covers_ecus_per_ecu(
                binfo: dict[str, Any],
                ecus_norm_set: set[str],
                cafds_by_ecu: dict[str, list[tuple[str, str]]],
            ) -> bool:
                if not ecus_norm_set:
                    has_any_b, _, _ = safety._evaluate_backup_ncd_coverage(binfo, set(), [])
                    return has_any_b
                for ea in sorted(ecus_norm_set):
                    has_any_e, miss_e, miss_c = safety._evaluate_backup_ncd_coverage(
                        binfo, {ea}, cafds_by_ecu.get(ea, [])
                    )
                    if not has_any_e or miss_e or miss_c:
                        return False
                return True

            def _find_fresh_backup_for_single_ecu(
                ecu_norm_h: str,
                req_strs: list[str],
                req_specs: list[tuple[str, str]],
            ) -> tuple[Path | None, list[str]]:
                if not ecu_norm_h:
                    return None, []
                cand = safety.find_latest_backup(
                    vin_clean,
                    require_both_fa_svt=True,
                    max_age_hours=cfg.safety.backup_max_age_hours,
                    require_valid_created_utc=True,
                    require_any_ncd=True,
                    required_ncd_ecus={ecu_norm_h},
                    required_ncd_cafds=set(req_strs) if req_strs else None,
                )
                if cand is None:
                    return None, []
                c_ver = safety.verify_backup_dir(cand, expected_vin=vin_clean)
                c_age = float(c_ver.get("age_hours_exact", c_ver.get("age_hours", 0.0)))
                has_c, miss_ce, miss_cc = safety._evaluate_backup_ncd_coverage(
                    c_ver, {ecu_norm_h}, req_specs
                )
                if not (
                    c_ver.get("ok")
                    and c_ver.get("has_both_fa_and_svt")
                    and c_ver.get("created_utc_valid")
                    and c_age <= float(cfg.safety.backup_max_age_hours)
                    and has_c
                    and not miss_ce
                    and not miss_cc
                ):
                    return None, []
                ncd_paths_e: list[str] = []
                for a_entry in c_ver.get("verified_ncds") or []:
                    if not isinstance(a_entry, dict):
                        continue
                    if normalize_ecu_hex(str(a_entry.get("ecu_norm") or a_entry.get("ecu_hex") or "")) == ecu_norm_h:
                        ap = str(a_entry.get("path") or "")
                        if ap:
                            ncd_paths_e.append(ap)
                return cand, sorted(dict.fromkeys(ncd_paths_e))

            if backup_dir:
                bdir = Path(backup_dir)
            else:
                try:
                    latest_any = safety.find_latest_backup(vin_clean, raise_on_dir_error=True)
                except OSError as exc:
                    return err_response(
                        "ERR_BACKUP_DIR_UNREADABLE",
                        f"Cannot access backup directory for VIN {vin_clean}: {exc}",
                        extra={"vin": vin_clean, "status": "permission_denied" if isinstance(exc, PermissionError) else "dir_unreadable", "complete": False},
                    )
                bdir = latest_any
                if bdir is not None and ncd_backup_required:
                    hint_ecus: set[str] | None = None
                    if explicit_mode and target_ecus_hex:
                        parsed_hints = {
                            normalize_ecu_hex(str(e or "").strip())
                            for e in target_ecus_hex
                            if normalize_ecu_hex(str(e or "").strip())
                        }
                        parsed_non_dme = parsed_hints - protected_dme
                        if parsed_non_dme:
                            hint_ecus = parsed_non_dme
                    latest_ver = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
                    latest_age_exact = float(latest_ver.get("age_hours_exact", latest_ver.get("age_hours", 0.0)))
                    latest_fresh = (
                        bool(latest_ver.get("ok"))
                        and bool(latest_ver.get("has_both_fa_and_svt"))
                        and bool(latest_ver.get("created_utc_valid"))
                        and latest_age_exact <= float(cfg.safety.backup_max_age_hours)
                    )
                    lv_svt_p: Path | None = None
                    svt_hint_ecus: set[str] = set()
                    if latest_ver.get("ok"):
                        lv_paths = latest_ver.get("verified_file_paths") or {}
                        lv_svt_raw = lv_paths.get("svt_ist_xml") or lv_paths.get("svt_vcm_xml") or ""
                        if lv_svt_raw and Path(str(lv_svt_raw)).exists():
                            lv_svt_p = Path(str(lv_svt_raw))
                            if not explicit_mode:
                                try:
                                    svt_hint_ecus = {
                                        normalize_ecu_hex(a)
                                        for a in _extract_ecus_from_svt(lv_svt_p)
                                        if normalize_ecu_hex(a) and normalize_ecu_hex(a) not in protected_dme
                                    }
                                except ET.ParseError:
                                    svt_hint_ecus = set()
                    check_ecus = hint_ecus if hint_ecus is not None else svt_hint_ecus
                    check_cafds_map = {
                        ea: _req_cafds_for_ecu(lv_svt_p, ea)[1]
                        for ea in check_ecus
                    }
                    latest_covers_all = latest_fresh and _backup_covers_ecus_per_ecu(latest_ver, check_ecus, check_cafds_map)
                    if not latest_covers_all:
                        ncd_cand: Path | None = None
                        if check_ecus:
                            for cand_p, cand_info in safety._list_verified_backup_pairs(vin_clean):
                                c_age = float(cand_info.get("age_hours_exact", cand_info.get("age_hours", 0.0)))
                                if (
                                    cand_info.get("ok")
                                    and cand_info.get("has_both_fa_and_svt")
                                    and cand_info.get("created_utc_valid")
                                    and c_age <= float(cfg.safety.backup_max_age_hours)
                                    and _backup_covers_ecus_per_ecu(cand_info, check_ecus, check_cafds_map)
                                ):
                                    ncd_cand = cand_p
                                    break
                        has_any_l, _, _ = safety._evaluate_backup_ncd_coverage(latest_ver, set(), [])
                        if ncd_cand is None and not explicit_mode and not (latest_fresh and has_any_l):
                            ncd_cand = safety.find_latest_backup(
                                vin_clean,
                                require_both_fa_svt=True,
                                max_age_hours=cfg.safety.backup_max_age_hours,
                                require_valid_created_utc=True,
                                require_any_ncd=True,
                            )
                        if ncd_cand is not None and ncd_cand != bdir:
                            selected_over_newer = bdir
                            bdir = ncd_cand
            if not bdir or not bdir.exists():
                return err_response("ERR_BACKUP_MISSING", f"No verified Golden Backup found for VIN {vin_clean}")
            ver = safety.verify_backup_dir(bdir, expected_vin=vin_clean)
            if not ver.get("ok"):
                return err_response("ERR_BACKUP_CORRUPT", f"Backup integrity failed: {ver}", extra={"verification": ver})
            # Always resolve FA/SVT strictly from SHA-256-verified manifest entries (NEVER raw unverified files on disk!)
            v_paths = ver.get("verified_file_paths") or {}
            fa_p = Path(str(v_paths["fa_xml"])) if v_paths.get("fa_xml") else None
            svt_raw_p = v_paths.get("svt_ist_xml") or v_paths.get("svt_vcm_xml") or ""
            svt_p = Path(str(svt_raw_p)) if svt_raw_p else None
            explicit_req: list[str] = []
            if explicit_mode:
                if len(target_ecus_hex or []) == 0:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "target_ecus_hex was explicitly provided as an empty list; omit target_ecus_hex to auto-discover ECUs from verified SVT, or provide valid 2-digit hex ECU addresses.",
                    )
                seen_norm_req: set[str] = set()
                invalid_req: list[str] = []
                for raw_e in (target_ecus_hex or []):
                    s_e = str(raw_e or "").strip()
                    n_e = normalize_ecu_hex(s_e)
                    if not s_e or not n_e:
                        invalid_req.append(str(raw_e))
                        continue
                    if n_e not in seen_norm_req:
                        seen_norm_req.add(n_e)
                        explicit_req.append(f"0x{n_e.upper()}")
                if invalid_req:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid ECU hex address(es) in target_ecus_hex: {invalid_req}. Provide valid 2-digit hex ECU addresses (e.g. '0x40').",
                    )
            rollback_warnings: list[str] = []
            if selected_over_newer is not None:
                rollback_warnings.append(
                    f"Latest backup ({selected_over_newer.name}) lacked required verified NCD coverage under SafetyGate policy; "
                    f"selected non-expired verified backup ({bdir.name}) instead."
                )

            ver_age_exact = float(ver.get("age_hours_exact", ver.get("age_hours", 0.0)))
            selected_backup_fresh = (
                bool(ver.get("ok"))
                and bool(ver.get("has_both_fa_and_svt"))
                and bool(ver.get("created_utc_valid"))
                and ver_age_exact <= float(cfg.safety.backup_max_age_hours)
            )
            # P1-18: Evaluate freshness via SafetyGate rules (without registering a plan) and resolve current SVT_ist
            latest_fresh_bdir = safety.find_latest_backup(
                vin_clean,
                require_both_fa_svt=True,
                max_age_hours=cfg.safety.backup_max_age_hours,
                require_valid_created_utc=True,
            )
            current_svt_p: Path | None = None
            if selected_backup_fresh and svt_p is not None and svt_p.exists():
                current_svt_p = svt_p
            elif latest_fresh_bdir is not None:
                lf_ver = ver if latest_fresh_bdir == bdir else safety.verify_backup_dir(latest_fresh_bdir, expected_vin=vin_clean)
                lf_paths = lf_ver.get("verified_file_paths") or {}
                lf_svt_raw = lf_paths.get("svt_ist_xml") or lf_paths.get("svt_vcm_xml") or ""
                if lf_svt_raw and Path(str(lf_svt_raw)).exists():
                    current_svt_p = Path(str(lf_svt_raw))
            current_svt_available = current_svt_p is not None
            eff_svt_p = current_svt_p if current_svt_p is not None else svt_p

            svt_ecus: list[str] = []
            if eff_svt_p is not None and eff_svt_p.exists():
                try:
                    ET.parse(eff_svt_p)
                except ET.ParseError as exc:
                    return err_response(
                        "ERR_BACKUP_CORRUPT",
                        f"Verified SVT XML '{eff_svt_p.name}' could not be parsed for rollback ECU discovery: {exc}",
                        extra={"verification": ver},
                    )
                svt_ecus = _extract_ecus_from_svt(eff_svt_p)
            svt_ecus_norm = {normalize_ecu_hex(a) for a in svt_ecus if normalize_ecu_hex(a)}
            raw_ecus = explicit_req if explicit_mode else svt_ecus
            ecus = [e for e in raw_ecus if normalize_ecu_hex(e) not in protected_dme]
            if explicit_mode and not ecus:
                return err_response(
                    "ERR_DME_PROTECTED",
                    f"All requested rollback target ECU(s) ({explicit_req}) are protected DME/DDE addresses ({sorted(protected_dme)}) and excluded from automatic rollback.",
                    extra={"blocked_by_safety": True, "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)]},
                )
            if not explicit_mode and raw_ecus and not ecus:
                rollback_warnings.append(
                    f"Verified SVT contains only protected DME/DDE address(es) ({raw_ecus}), which are excluded from automatic rollback; no VO-coding step generated."
                )
            elif not explicit_mode and not raw_ecus:
                rollback_warnings.append(
                    "No ECU diagnostic addresses found in verified SVT; pass explicit target_ecus_hex to generate per-ECU VO-coding steps (refusing to invent a default 0x40 target)."
                )

            # P1-18: Evaluate EVERY requested target ECU against SVT_ist (missing ECU -> blocked_steps, ready_for_execution=False)
            ecus_not_in_svt: list[str] = (
                [e for e in ecus if (not svt_ecus_norm or normalize_ecu_hex(e) not in svt_ecus_norm)]
                if explicit_mode
                else []
            )
            svt_present_ecus = [e for e in ecus if e not in ecus_not_in_svt]

            # Extract required CAFD versions per-ECU from current SVT_ist (never pool across ECUs!)
            required_cafds_by_ecu: dict[str, list[str]] = {}
            required_cafd_specs_by_ecu: dict[str, list[tuple[str, str]]] = {}
            for e in svt_present_ecus:
                en = normalize_ecu_hex(e)
                if not en:
                    continue
                r_strs, r_specs = _req_cafds_for_ecu(eff_svt_p, en)
                if r_strs:
                    required_cafds_by_ecu[e] = [s.upper() for s in r_strs]
                    required_cafd_specs_by_ecu[en] = r_specs

            # Evaluate per-ECU and per-exact-CAFD-version NCD coverage in the selected backup
            ncd_files: list[str] = []
            ncd_target_ecus: list[str] = []
            missing_ncd_ecus: list[str] = []
            missing_ncd_cafds_by_ecu: dict[str, list[str]] = {}
            for e in svt_present_ecus:
                en = normalize_ecu_hex(e)
                if not en:
                    continue
                req_specs = required_cafd_specs_by_ecu.get(en, [])
                has_any_e, miss_e, miss_c = safety._evaluate_backup_ncd_coverage(ver, {en}, req_specs)
                if has_any_e and not miss_e and not miss_c:
                    ncd_target_ecus.append(e)
                    for entry in ver.get("verified_ncds") or []:
                        if not isinstance(entry, dict):
                            continue
                        entry_norm = normalize_ecu_hex(str(entry.get("ecu_norm") or entry.get("ecu_hex") or ""))
                        p_str = str(entry.get("path") or "")
                        if p_str and entry_norm == en:
                            ncd_files.append(p_str)
                else:
                    missing_ncd_ecus.append(e)
                    if miss_c:
                        missing_ncd_cafds_by_ecu[e] = list(miss_c)
            ncd_files = sorted(dict.fromkeys(ncd_files))
            vo_eligible_ecus = list(missing_ncd_ecus)

            steps: list[dict[str, Any]] = []
            blocked_steps: list[str] = []
            alternate_ncd_backups: dict[str, dict[str, Any]] = {}

            # P1-18: Evaluate FA backup freshness using SafetyGate rules (without registering a plan)
            if fa_p is not None and fa_p.exists():
                fa_step: dict[str, Any] = {
                    "step": 1,
                    "action": "restore_vcm_fa",
                    "tool": "esys_read_vcm",
                    "params_preview": {"mode": "batch", "vcm_target": "WRITE_MASTER_FA", "write_file_path": str(fa_p), "vin": vin_clean, "dry_run": True},
                }
                if not fa_backup_required or selected_backup_fresh:
                    fa_step["ready"] = True
                    fa_step["blocked_by_safety_policy"] = False
                elif latest_fresh_bdir is not None:
                    fa_step["ready"] = True
                    fa_step["blocked_by_safety_policy"] = False
                    fa_step["safety_backup_dir"] = str(latest_fresh_bdir)
                    fa_step["note"] = (
                        f"Selected backup ({bdir.name}) is expired/stale (age={ver_age_exact:.4f}h, max={cfg.safety.backup_max_age_hours}h), "
                        f"but non-expired verified backup ({latest_fresh_bdir.name}) satisfies SafetyGate FA freshness."
                    )
                    rollback_warnings.append(str(fa_step["note"]))
                else:
                    fa_step["ready"] = False
                    fa_step["blocked_by_safety_policy"] = True
                    fa_step["blocker_reason"] = (
                        f"SafetyGate blocks VCM FA restore: selected backup ({bdir.name}) does not satisfy freshness/created_utc requirements "
                        f"(age={ver_age_exact:.4f}h, max={cfg.safety.backup_max_age_hours}h, created_utc_valid={ver.get('created_utc_valid')}) "
                        f"and no other non-expired verified Golden Backup exists for VIN {vin_clean}."
                    )
                    fa_step["required_before_execution"] = (
                        f"Run vehicle_snapshot_backup(vin='{vin_clean}') before restoring VCM FA."
                    )
                    blocked_steps.append("restore_vcm_fa")
                    rollback_warnings.append(str(fa_step["blocker_reason"]))
                steps.append(fa_step)

            for missing_ecu in ecus_not_in_svt:
                action_miss = f"verify_target_ecu_{missing_ecu}"
                miss_reason = (
                    f"Requested ECU {missing_ecu} is NOT present in verified SVT ({eff_svt_p.name if eff_svt_p else 'SVT_ist'}); "
                    "cannot verify required CAFD versions or execute restore safely."
                )
                steps.append({
                    "step": len(steps) + 1,
                    "action": action_miss,
                    "tool": "vehicle_snapshot_backup",
                    "target_ecu_hex": missing_ecu,
                    "ready": False,
                    "blocked_by_safety_policy": True,
                    "blocker_reason": miss_reason,
                    "required_before_execution": f"Run vehicle_snapshot_backup(vin='{vin_clean}', include_ncds=True) to capture current SVT_ist and verify ECU {missing_ecu}.",
                })
                blocked_steps.append(action_miss)
                rollback_warnings.append(miss_reason)

            if ncd_files:
                ncd_step: dict[str, Any] = {
                    "step": len(steps) + 1,
                    "action": "restore_ncd_fdl",
                    "tool": "esys_coding_execute",
                    "target_ecus_hex": ncd_target_ecus,
                    "available_ncds": ncd_files,
                    "note": "Use coding_type='ncd' with the exact ECU's backed-up .ncd file (protected DME addresses excluded by default).",
                }
                if ncd_backup_required and not selected_backup_fresh:
                    # Check EACH ECU individually (never pool NCD coverage across different ECUs!)
                    fresh_dirs_by_ecu: dict[str, str] = {}
                    uncovered_fresh_ecus: list[str] = []
                    for n_ecu in ncd_target_ecus:
                        n_en = normalize_ecu_hex(n_ecu)
                        r_strs_n = [s.lower() for s in required_cafds_by_ecu.get(n_ecu, [])]
                        r_specs_n = required_cafd_specs_by_ecu.get(n_en, [])
                        f_cand, f_ncds = _find_fresh_backup_for_single_ecu(n_en, r_strs_n, r_specs_n)
                        if f_cand is not None:
                            fresh_dirs_by_ecu[n_ecu] = str(f_cand)
                            alternate_ncd_backups[n_ecu] = {"backup_dir": str(f_cand), "ncd_files": f_ncds}
                        else:
                            uncovered_fresh_ecus.append(n_ecu)
                    if not uncovered_fresh_ecus and fresh_dirs_by_ecu:
                        ncd_step["ready"] = True
                        ncd_step["blocked_by_safety_policy"] = False
                        unique_dirs = sorted(set(fresh_dirs_by_ecu.values()))
                        ncd_step["safety_ncd_backup_dir"] = unique_dirs[0] if len(unique_dirs) == 1 else unique_dirs
                    else:
                        ncd_step["ready"] = False
                        ncd_step["blocked_by_safety_policy"] = True
                        ncd_step["missing_ncd_ecus"] = uncovered_fresh_ecus
                        ncd_step["blocker_reason"] = (
                            f"Selected backup ({bdir.name}) does not satisfy SafetyGate freshness/created_utc requirements "
                            f"(age={ver_age_exact:.4f}h, max={cfg.safety.backup_max_age_hours}h, created_utc_valid={ver.get('created_utc_valid')}) "
                            f"and no non-expired verified backup covers all required CAFD versions for ECU(s) {uncovered_fresh_ecus}."
                        )
                        blocked_steps.append("restore_ncd_fdl")
                        rollback_warnings.append(str(ncd_step["blocker_reason"]))
                else:
                    ncd_step["ready"] = True
                    ncd_step["blocked_by_safety_policy"] = False
                steps.append(ncd_step)

            if vo_eligible_ecus:
                if ncd_files:
                    rollback_warnings.append(
                        f"Backup has complete verified NCD coverage only for {ncd_target_ecus}; missing/incomplete NCDs for {vo_eligible_ecus} — "
                        + ("evaluated VO coding fallback step(s) against SafetyGate per-ECU CAFD coverage policy." if (fa_p and fa_p.exists() and svt_p and svt_p.exists()) else "FA/SVT unavailable for VO fallback!")
                    )
                if fa_p is not None and fa_p.exists() and svt_p is not None and svt_p.exists():
                    fdl_caveat = (
                        "VO coding (coding_type='fa') resets the ECU to factory FA defaults and CANNOT restore custom FDL coding changes."
                    )
                    for ecu_addr in vo_eligible_ecus:
                        ecu_norm_vo = normalize_ecu_hex(ecu_addr)
                        req_strs_vo = [s.lower() for s in required_cafds_by_ecu.get(ecu_addr, [])]
                        req_specs_vo = required_cafd_specs_by_ecu.get(ecu_norm_vo, [])
                        alt_bdir: Path | None = None
                        alt_ncds_for_ecu: list[str] = []
                        if ncd_backup_required and ecu_norm_vo:
                            alt_bdir, alt_ncds_for_ecu = _find_fresh_backup_for_single_ecu(
                                ecu_norm_vo, req_strs_vo, req_specs_vo
                            )
                        action_name = f"restore_vo_coding_{ecu_addr}"
                        miss_cafds_vo = missing_ncd_cafds_by_ecu.get(ecu_addr, [])
                        vo_step: dict[str, Any] = {
                            "step": len(steps) + 1,
                            "action": action_name,
                            "tool": "esys_coding_execute",
                            "restore_scope": "factory_fa_defaults_only",
                            "fdl_caveat": fdl_caveat,
                            "params_preview": {"vin": vin_clean, "fa_xml_path": str(fa_p), "svt_xml_path": str(svt_p), "ecu_diag_hex": ecu_addr, "coding_type": "fa", "dry_run": True},
                        }
                        if not ncd_backup_required:
                            vo_step["ready"] = True
                            vo_step["blocked_by_safety_policy"] = False
                            vo_step["note"] = fdl_caveat
                        elif alt_bdir is not None:
                            vo_step["ready"] = True
                            vo_step["blocked_by_safety_policy"] = False
                            vo_step["safety_ncd_backup_dir"] = str(alt_bdir)
                            if alt_ncds_for_ecu:
                                vo_step["alternate_ncd_files"] = alt_ncds_for_ecu
                            vo_step["note"] = (
                                f"Selected backup ({bdir.name}) lacks complete verified NCD coverage for {ecu_addr}, but non-expired verified backup "
                                f"({alt_bdir.name}) satisfies SafetyGate per-ECU CAFD coverage. Prefer coding_type='ncd' with the verified NCD(s) "
                                f"in {alt_bdir} to restore custom FDL changes; {fdl_caveat}"
                            )
                            alternate_ncd_backups[ecu_addr] = {
                                "backup_dir": str(alt_bdir),
                                "ncd_files": alt_ncds_for_ecu,
                            }
                            rollback_warnings.append(
                                f"{action_name}: selected backup ({bdir.name}) lacks complete verified NCD coverage for {ecu_addr}; "
                                f"non-expired verified backup ({alt_bdir.name}) covers {ecu_addr} (prefer NCD restore for custom FDL; {fdl_caveat})"
                            )
                        else:
                            vo_step["ready"] = False
                            vo_step["blocked_by_safety_policy"] = True
                            vo_step["missing_ncd_ecus"] = [ecu_addr]
                            if miss_cafds_vo:
                                vo_step["missing_ncd_cafds"] = miss_cafds_vo
                            cafd_detail = f" (missing required CAFD version(s): {', '.join(miss_cafds_vo)})" if miss_cafds_vo else ""
                            vo_step["blocker_reason"] = (
                                f"SafetyGate blocks coding for {ecu_addr}: no non-expired verified Golden Backup "
                                f"(max age {cfg.safety.backup_max_age_hours}h) contains SHA-256-verified NCD(s) for all required CAFD versions on {ecu_addr}{cafd_detail}."
                            )
                            vo_step["required_before_execution"] = (
                                f"Run vehicle_snapshot_backup(vin='{vin_clean}', include_ncds=True) before running esys_coding_execute for {ecu_addr}."
                            )
                            vo_step["note"] = f"{vo_step['blocker_reason']} {fdl_caveat}"
                            blocked_steps.append(action_name)
                            rollback_warnings.append(f"{action_name} BLOCKED by SafetyGate policy: {vo_step['blocker_reason']} {fdl_caveat}")
                        steps.append(vo_step)

            verification_required = (not current_svt_available) or bool(ecus_not_in_svt)
            if not current_svt_available:
                rollback_warnings.append(
                    "Current SVT_ist data is missing or expired; live SVT verification is required before executing rollback steps."
                )
            offline_complete = bool(
                ver.get("ok")
                and ver.get("has_both_fa_and_svt")
                and not ecus_not_in_svt
                and not missing_ncd_ecus
                and not missing_ncd_cafds_by_ecu
            )
            ready_for_execution = (not bool(blocked_steps)) and (not verification_required)

            steps.append({"step": len(steps) + 1, "action": "clear_transient_faults", "tool": "ediabas_clear_faults"})
            return _json({
                "ok": True,
                "vin": vin_clean,
                "backup_dir": str(bdir),
                "offline_complete": offline_complete,
                "current_svt_available": current_svt_available,
                "verification_required": verification_required,
                "ready_for_execution": ready_for_execution,
                "blocked_by_safety_policy": bool(blocked_steps),
                **({"blocked_steps": blocked_steps} if blocked_steps else {}),
                **({"selected_over_newer_incomplete_backup": str(selected_over_newer)} if selected_over_newer is not None else {}),
                **({"alternate_ncd_backups": alternate_ncd_backups} if alternate_ncd_backups else {}),
                "verification": ver,
                "dme_0x12_excluded": "12" in protected_dme,
                "protected_dme_excluded": [f"0x{a.upper()}" for a in sorted(protected_dme)],
                "ncd_covered_ecus": ncd_target_ecus,
                "missing_ncd_ecus": missing_ncd_ecus,
                **({"required_cafds_by_ecu": required_cafds_by_ecu} if required_cafds_by_ecu else {}),
                **({"missing_ncd_cafds_by_ecu": missing_ncd_cafds_by_ecu} if missing_ncd_cafds_by_ecu else {}),
                **({"ecus_not_in_svt": ecus_not_in_svt} if ecus_not_in_svt else {}),
                "warnings": rollback_warnings,
                "rollback_steps": steps,
            })

        return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Use 'list', 'verify', or 'rollback_plan'.")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def vehicle_safety_preflight(
        risk: Annotated[str, Field(description="Risk tier: read, clear_faults, service_actuation, coding, flash, fsc, security_lifecycle.")] = "read",
        vin: VinParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        target_ecus_hex: DiagAddrsParam = None,
        target_sgbd: Annotated[str, Field(description="Optional target EDIABAS SGBD name for DME/risk checks.")] = "",
        target_job: Annotated[str, Field(description="Optional target EDIABAS job name for risk classification.")] = "",
        allow_dme_flash: AllowDmeFlashParam = False,
        allow_engine_running: AllowEngineRunningParam = False,
        vehicle_speed_kmh: SpeedParam = None,
        gear_position: Annotated[str, Field(description="Optional gear selector position (e.g. 'P', 'N', 'D').")] = "",
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        action: Annotated[str, Field(description="Preflight action: evaluate, list_plans, revoke_plan, bus_status, clear_unresolved_bus_state.")] = "evaluate",
        plan_hash: Annotated[str, Field(description="Execution plan hash (or 'all') for action='revoke_plan'.")] = "",
        include_finished: Annotated[bool, Field(description="Include completed/expired plans when action='list_plans'.")] = False,
        operator_verified_ecu_state: Annotated[bool, Field(description="Confirm operator verified ECU state before clearing unresolved bus latch.")] = False,
    ) -> str:
        """Evaluate fail-closed safety checks (voltage window, RPM==0, standstill, VIN, DME 0x12/0x13 lock, verified Golden Backup) OR inspect/manage plans & bus state (`action='list_plans'|'revoke_plan'|'bus_status'|'clear_unresolved_bus_state'`)."""
        act = (action or "evaluate").strip().lower()
        if act == "list_plans":
            return _json(orch.list_execution_plans(include_finished=include_finished))
        if act == "revoke_plan":
            if not plan_hash.strip():
                return err_response("ERR_INVALID_INPUT", "plan_hash (or 'all') is required for action='revoke_plan'")
            return _json(orch.revoke_execution_plan(plan_hash))
        if act == "bus_status":
            return _json({"ok": True, "bus": arbiter.status(check_external=True), "unresolved_operation": arbiter.get_unresolved_operation()})
        if act == "clear_unresolved_bus_state":
            clr = arbiter.clear_unresolved_operation(operator_verified_ecu_state=operator_verified_ecu_state)
            try:
                safety.write_audit("bus_unresolved_clear", {"ok": clr.get("ok"), "cleared": clr.get("cleared"), "operator_verified_ecu_state": operator_verified_ecu_state})
            except Exception as audit_err:
                clr = dict(clr)
                clr["audit_write_ok"] = False
                clr["audit_write_error"] = f"{type(audit_err).__name__}: {audit_err}"
                clr["post_publish_error"] = {"stage": "audit_log", "error": f"{type(audit_err).__name__}: {audit_err}"}
            return _json(clr)
        if act != "evaluate":
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: 'evaluate', 'list_plans', 'revoke_plan', 'bus_status', 'clear_unresolved_bus_state'.")

        allowed_risks = ("read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle")
        r_norm = risk.strip().lower()
        if r_norm not in allowed_risks:
            return err_response("ERR_INVALID_INPUT", f"Unknown risk '{risk}'. Allowed: {list(allowed_risks)}")
        r: OperationRisk = r_norm  # type: ignore[assignment]
        t_max_age = orch._effective_telemetry_max_age(r)
        fresh_pf = _fresh_vehicle_ctx(arbiter, vin, voltage_max_age_s=t_max_age, rpm_max_age_s=t_max_age)
        raw_disc_pf = fresh_pf.get("discovered_ecus")
        disc_pf: dict[str, Any] = raw_disc_pf if isinstance(raw_disc_pf, dict) else {}
        dyn_eng_pf = {
            _extract_sgbd_stem(str(disc_pf.get(k) or ""))
            for k in _ENGINE_GROUP_KEYS
            if str(disc_pf.get(k) or "").strip()
        }
        tgt_stem_pf = _extract_sgbd_stem(target_sgbd) if target_sgbd else ""
        is_disc_dme_pf = bool(tgt_stem_pf and tgt_stem_pf in dyn_eng_pf)
        req_rpm_pf = True

        eff_vin, eff_v, eff_rpm, _, tel_verified, tel_source = orch.resolve_trusted_live_ctx(
            vin=vin,
            voltage_v=voltage_v,
            rpm=rpm,
            for_live_write=(r != "read"),
            require_rpm=req_rpm_pf,
            require_measured=(r != "read"),
            risk=r,
        )
        enforce_live = (r != "read") and bool(getattr(cfg.safety, "require_measured_telemetry_for_live_writes", True))
        snap_pf = orch.resolve_standstill_snapshot(
            fresh_pf,
            trust_only_live=enforce_live,
            fallback_speed_kmh=vehicle_speed_kmh,
            fallback_gear_position=gear_position,
        )
        res = safety.evaluate_preflight(
            risk=r,
            vin=eff_vin or vin,
            voltage_v=eff_v,
            rpm=eff_rpm,
            target_ecus_hex=target_ecus_hex,
            target_sgbd=target_sgbd,
            target_job=target_job,
            allow_dme_flash=allow_dme_flash,
            allow_engine_running=allow_engine_running,
            vehicle_speed_kmh=snap_pf["vehicle_speed_kmh"],
            gear_position=snap_pf["gear_position"],
            gear_conflict=snap_pf["gear_conflict"],
            has_egs=snap_pf["has_egs"],
            confirm_vehicle_stationary_pn_brake=confirm_vehicle_stationary_pn_brake,
            drivetrain=snap_pf["drivetrain"],
            discovered_dme_sgbd=is_disc_dme_pf,
            telemetry_verified=tel_verified,
            telemetry_source=tel_source,
            register_plan=False,
        )
        pf_dict = res.to_dict()
        pf_dict["plan_registered"] = False
        pf_dict["plan_hash"] = ""
        return _json({
            "ok": res.passed,
            "note": "Diagnostic preflight only; run target tool with dry_run=True to obtain its execution confirm_plan_hash.",
            "telemetry_sources": snap_pf["sources"],
            **pf_dict,
        })
