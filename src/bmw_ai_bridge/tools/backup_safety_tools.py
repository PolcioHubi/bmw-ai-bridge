"""Golden vehicle snapshot backup, backup management, and safety preflight tools."""

from __future__ import annotations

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
from ..diagnostics import VehicleFacts
from ..file_io import atomic_write_text_durable
from ..mcp_helpers import (
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    json_dumps as _json,
    unique_tag,
)
from ..mcp_helpers.responses import SNAPSHOT_WRITE_LOCAL_ANN
from ..measurement_policy import live_samples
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
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
)
from ..safety.backups import (
    find_fresh_backup_for_single_ecu,
    resolve_rollback_svt_context,
)
from ..server_helpers import (
    _ENGINE_GROUP_KEYS,
    _build_psdz_live_params,
    _extract_ecus_from_svt,
    _fresh_vehicle_ctx,
    _protected_dme_addrs,
    _resolve_esys_target,
    _resolve_live_ctx,
)
from ..server_helpers.backup_tool_helpers import (
    apply_dtc_snapshot_manifest_status,
    build_dtc_snapshot_entries,
    build_fsc_status_payload,
    build_rollback_fa_step,
    build_rollback_ncd_step,
    build_rollback_vo_steps,
    evaluate_ncd_backup_result,
    evaluate_rollback_svt_and_ncd_coverage,
    extract_session_close_audit_fields,
    format_verification_error_detail,
    parse_and_validate_isteps,
    parse_explicit_rollback_targets,
    prepare_dtc_manifest_candidate,
    publish_backup_manifest_durable,
    select_rollback_backup_dir,
    validate_manifest_candidate,
    validate_offline_fa_xml,
    validate_offline_svt_xml,
)
from ..server_helpers.coding_validation import compare_svt_metadata_and_software
from ..vin_policy import vins_agree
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
            fa_err_resp = validate_offline_fa_xml(offline_fa_xml, vin_clean)
            if fa_err_resp is not None:
                return fa_err_resp
        if offline_svt_xml:
            svt_err_resp = validate_offline_svt_xml(offline_svt_xml, vin_clean, require_embedded_vin=eff_inc_ncds)
            if svt_err_resp is not None:
                return svt_err_resp

        eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=offline_fa_xml, vin=vin_clean, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
        vin_dir = cfg.paths.backups_dir / vin_clean
        vin_dir.mkdir(parents=True, exist_ok=True)
        ts = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S_%f')}_{unique_tag().rsplit('_', 1)[-1]}"
        out_dir = vin_dir / ts
        out_dir.mkdir(parents=False, exist_ok=False)
        unpublished_marker = out_dir / ".unpublished"
        base_published = False
        cleanup_deferred = False

        def _write_unpublished(status: str, *, latch: dict[str, Any] | None = None) -> None:
            payload: dict[str, Any] = {"vin": vin_clean, "status": status, "operation": "snapshot_backup_live_read_ncds"}
            if latch:
                payload["pid"] = latch.get("pid")
                payload["latch_nonce"] = latch.get("latch_nonce")
            try:
                atomic_write_text_durable(unpublished_marker, _json(payload))
            except OSError:
                if status == "in_progress":
                    raise

        try:
            _write_unpublished("in_progress")
        except OSError as exc:
            try:
                out_dir.rmdir()
            except OSError:
                pass
            return err_response("ERR_BACKUP_PUBLICATION", f"Unable to mark the new backup as unpublished: {exc}")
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
                "artifact_provenance": {},
            }

            if offline_fa_xml:
                dst = out_dir / "FA.xml"
                dst.write_bytes(Path(offline_fa_xml).read_bytes())
                manifest["files"]["fa_xml"] = str(dst)
                manifest["sha256"]["fa_xml"] = sha256_file(dst)
                fa_imp_ts = datetime.now(timezone.utc).isoformat()
                manifest["fa_source"] = "offline_import"
                manifest["fa_acquired_utc"] = None
                manifest["artifact_provenance"]["fa"] = {
                    "source": "offline_import",
                    "acquired_utc": None,
                    "imported_utc": fa_imp_ts,
                }
            if offline_svt_xml:
                dst = out_dir / "SVT_ist.xml"
                dst.write_bytes(Path(offline_svt_xml).read_bytes())
                manifest["files"]["svt_ist_xml"] = str(dst)
                manifest["sha256"]["svt_ist_xml"] = sha256_file(dst)
                svt_imp_ts = datetime.now(timezone.utc).isoformat()
                manifest["svt_ist_source"] = "offline_import"
                manifest["svt_acquired_utc"] = None
                manifest["artifact_provenance"]["svt"] = {
                    "source": "offline_import",
                    "acquired_utc": None,
                    "imported_utc": svt_imp_ts,
                }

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
                    isteps_obj, isteps_status, isteps_warns, isteps_complete = parse_and_validate_isteps(live_vcm_data, vin_clean)
                    if isteps_obj is not None and isteps_status is not None:
                        ist_p = out_dir / "ISteps.json"
                        ist_p.write_text(_json(isteps_obj), encoding="utf-8")
                        manifest["files"]["isteps_json"] = str(ist_p)
                        manifest["sha256"]["isteps_json"] = sha256_file(ist_p)
                        manifest["isteps_status"] = isteps_status
                        if not isteps_complete:
                            manifest["isteps_partial"] = True
                            manifest["partial"] = True
                            manifest.setdefault("backup_warnings", []).extend(isteps_warns)
                    else:
                        manifest["isteps_backup_ok"] = False
                        manifest.setdefault("backup_warnings", []).extend(isteps_warns)

                if eff_inc_fsc and isinstance(live_vcm_data, dict) and "fsc_status_json" not in manifest["files"]:
                    fsc_obj = build_fsc_status_payload(live_vcm_data, vin_clean)
                    if fsc_obj is not None:
                        fsc_p = out_dir / "FSC_status.json"
                        fsc_p.write_text(_json(fsc_obj), encoding="utf-8")
                        manifest["files"]["fsc_status_json"] = str(fsc_p)
                        manifest["sha256"]["fsc_status_json"] = sha256_file(fsc_p)
                        silent = fsc_obj.get("swt_non_responded_ecus")
                        if silent:
                            manifest["fsc_partial"] = True
                            manifest.setdefault("backup_warnings", []).append(
                                f"{len(silent)} ECU(s) did not answer the FSC request, so FSC_status.json is incomplete: "
                                f"{', '.join(str(e.get('diag_addr')) for e in silent[:20])}."
                            )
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
                            if not is_valid_vin(live_vin):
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
                                fa_acq_ts = datetime.now(timezone.utc).isoformat()
                                manifest["fa_source"] = "ecu_direct"
                                manifest["fa_acquired_utc"] = fa_acq_ts
                                manifest["artifact_provenance"]["fa"] = {
                                    "source": "ecu_direct",
                                    "acquired_utc": fa_acq_ts,
                                }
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
                                svt_acq_ts = datetime.now(timezone.utc).isoformat()
                                manifest["svt_ist_source"] = svt_ist_source
                                manifest["svt_acquired_utc"] = svt_acq_ts
                                manifest["artifact_provenance"]["svt"] = {
                                    "source": svt_ist_source,
                                    "acquired_utc": svt_acq_ts,
                                }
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
                            lt_ncd_bkp = _latch_if_unresolved(
                                ncd_res, owner="esys", operation="snapshot_backup_live_read_ncds", default_proc="java.exe"
                            )
                            if lt_ncd_bkp is not None:
                                # #19: Do NOT rmtree while JVM may still be writing! Mark unpublished and defer cleanup until JVM exit.
                                cleanup_deferred = True
                                _write_unpublished("unpublished_unknown", latch=lt_ncd_bkp)
                                try:
                                    arbiter.attach_unresolved_stage_dir(str(out_dir))
                                except Exception:
                                    pass
                                return err_response(
                                    "ERR_EXECUTION_STATE_UNKNOWN",
                                    "vehicle_snapshot_backup aborted on UNKNOWN live_read_ncds state; bus latched safely and unpublished directory cleanup deferred until JVM exits.",
                                    extra={
                                        "execution_state": "UNKNOWN",
                                        "bus_latched_unresolved": bool(lt_ncd_bkp.get("persisted")),
                                        "unresolved_operation": lt_ncd_bkp,
                                        "unpublished_backup_dir": str(out_dir),
                                        "cleanup_deferred": True,
                                    },
                                )
                            saved_ncd_verified, ncd_count_mismatch = evaluate_ncd_backup_result(ncd_res, manifest)
                            if saved_ncd_verified > 0:
                                ncd_acq_ts = datetime.now(timezone.utc).isoformat()
                                manifest["ncd_source"] = "ecu_direct"
                                manifest["ncd_acquired_utc"] = ncd_acq_ts
                                manifest["artifact_provenance"]["ncd"] = {
                                    "source": "ecu_direct",
                                    "acquired_utc": ncd_acq_ts,
                                }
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
                                manifest["manifest_version"] = 1
                                manifest["ncd_partial_failure"] = manifest["ncd_count"] > 0
                                manifest["partial"] = True
                                _write_vcm_backup_extras()
                                # #26: Use the exact same durable atomic publication path + .unpublished removal
                                # for preserved partial NCD backups!
                                _part_man_path, ver_part = publish_backup_manifest_durable(
                                    out_dir,
                                    manifest,
                                    vin_clean=vin_clean,
                                    safety=safety,
                                    unpublished_marker=unpublished_marker,
                                )
                                if ver_part.get("published") is False:
                                    return err_response("ERR_BACKUP_PUBLICATION", "Verified partial backup retained in quarantine.",
                                                        extra={"backup_dir": str(out_dir), "verification": ver_part})
                                if not ver_part.get("ok"):
                                    shutil.rmtree(out_dir, ignore_errors=True)
                                    try:
                                        safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": ver_part})
                                    except OSError:
                                        pass
                                    return err_response("ERR_BACKUP_CORRUPT", "Preserved backup failed verification and was discarded.", extra={"verification": ver_part})
                                base_published = True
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
                    ("fsc_partial", True),
                    ("svt_direct_read_failed", True),
                )
            ):
                manifest["extras_partial_failure"] = True
                manifest["partial"] = True
            manifest_path, base_verification = publish_backup_manifest_durable(
                out_dir,
                manifest,
                vin_clean=vin_clean,
                safety=safety,
                unpublished_marker=unpublished_marker,
            )
            if base_verification.get("published") is False:
                return err_response("ERR_BACKUP_PUBLICATION", "Verified backup retained in quarantine.",
                                    extra={"backup_dir": str(out_dir), "verification": base_verification})
            if not base_verification.get("ok"):
                shutil.rmtree(out_dir, ignore_errors=True)
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "ok": False, "verification": base_verification})
                err_detail = format_verification_error_detail(base_verification)
                return err_response(
                    "ERR_BACKUP_CORRUPT",
                    f"Golden Backup failed post-write verification and was discarded: {err_detail}",
                    extra={"verification": base_verification},
                )
            base_published = True

            # #24: Build a deep-copied candidate manifest for optional DTC attachment so any error
            # during DTC write, hashing, candidate validation, or atomic os.replace leaves the
            # original verified base golden_manifest.json completely untouched on disk!
            dtc_candidate = prepare_dtc_manifest_candidate(manifest)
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
                                    from ..server_helpers.vin_telemetry import extract_ecu_vin_info

                                    vr_info = extract_ecu_vin_info(vr)
                                    foreign_vins = [
                                        v for v in (*vr_info["full_vins"], *vr_info["short_vins"]) if not vins_agree(vin_clean, v)
                                    ]
                                    if foreign_vins:
                                        return {
                                            "__vin_error__": (
                                                "ERR_VIN_MISMATCH",
                                                f"Live EDIABAS VIN probe '{pg}.{vjob}' returned VIN {foreign_vins} that does NOT match backup VIN '{vin_clean}'.",
                                                ",".join(foreign_vins),
                                            )
                                        }
                                    # A VIN from an incomplete response is not proof: the lost set could have contradicted it.
                                    if vr_info["verified_vin"]:
                                        live_edi_vin = str(vr_info["verified_vin"])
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
                            from ..server_helpers.vin_telemetry import extract_ecu_vin_info

                            v_info = extract_ecu_vin_info(ident_r)
                            ecu_lbl = real_prg or sgbd_g
                            for seen in (*v_info["full_vins"], *v_info["short_vins"]):
                                if not vins_agree(vin_clean, seen):
                                    scan_vin_conflicts.append((ecu_lbl, seen))

                        scan_res = dtc_scanner.scan_ecus(
                            dtc_targets,
                            interface=interface,
                            remote_host=eff_ip_bkp,
                            op_prefix="backup_dtc",
                            init_first=False,
                            run_ident=True,
                            read_dtcs=True,
                            on_ident_hook=_verify_ident_vin,
                            vehicle_facts=lambda: VehicleFacts(vin_clean, arbiter.is_known_dual_dme(vin_clean)),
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
                        dtc_candidate["dtc_snapshot_status"] = "skipped_vin_unverified"
                        dtc_candidate["dtc_backup"] = {
                            "ok": False,
                            "status": "skipped_vin_unverified",
                            "vin_verified": False,
                            "error_code": ve_code,
                            "error": ve_msg,
                            **({"observed_vin": obs_vin} if obs_vin else {}),
                        }
                        dtc_candidate.setdefault("backup_warnings", []).append(ve_msg)
                        dtc_manifest_dirty = True
                    elif isinstance(dtc_summary, dict):
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {dtc_summary.get('error_text') or dtc_summary.get('error') or 'init_failed'}"
                        dtc_candidate["dtc_snapshot_status"] = "failed"
                        dtc_candidate["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        dtc_candidate.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                        dtc_manifest_dirty = True
                    elif not dtc_summary.init_ok:
                        init_dtc = dtc_summary.init_result or {}
                        dtc_backup_failed_err = f"EDIABAS init failed during DTC snapshot: {init_dtc.get('error_text') or init_dtc.get('error') or 'init_failed'}"
                        dtc_candidate["dtc_snapshot_status"] = "failed"
                        dtc_candidate["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                        dtc_candidate.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                        dtc_manifest_dirty = True
                    else:
                        dtc_snap, has_dtc_errors = build_dtc_snapshot_entries(dtc_summary)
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
                            # #24: Compute hash BEFORE mutating candidate; add BOTH (file, sha256) ONLY after both succeed!
                            dtc_sha = sha256_file(dtc_p)
                            if not dtc_sha:
                                raise OSError(f"Computed empty SHA-256 for '{dtc_p}'")
                            dtc_candidate["files"]["dtc_snapshot_json"] = str(dtc_p)
                            dtc_candidate["sha256"]["dtc_snapshot_json"] = dtc_sha
                            dtc_manifest_dirty = True
                            dtc_backup_failed_err = apply_dtc_snapshot_manifest_status(dtc_candidate, dtc_summary, dtc_snap, has_dtc_errors)
                        else:
                            dtc_backup_failed_err = "DTC snapshot read 0 responding ECUs; refusing to record empty DTC_snapshot.json as valid."
                            dtc_candidate["dtc_snapshot_status"] = "failed"
                            dtc_candidate["dtc_backup"] = {"ok": False, "vin_verified": True, "ecus_read": 0, "error": dtc_backup_failed_err}
                            dtc_candidate.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                            dtc_manifest_dirty = True
                except UnresolvedExecutionError as unres_exc:
                    # P1-19: Preserve verified base backup AND preserve the UNKNOWN bus lock!
                    unres_msg = f"Optional DTC snapshot ended in UNKNOWN state ({unres_exc}); bus remains latched and verified base backup was preserved in backup_dir."
                    dtc_candidate["dtc_snapshot_status"] = "failed_unknown"
                    dtc_candidate["dtc_partial_failure"] = True
                    dtc_candidate["partial"] = True
                    dtc_candidate["dtc_backup"] = {
                        "ok": False,
                        "status": "failed_unknown",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "error": str(unres_exc),
                    }
                    dtc_candidate.setdefault("backup_warnings", []).append(unres_msg)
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
                        dtc_candidate.setdefault("backup_warnings", []).append(f"Audit log write failed (base backup preserved): {audit_exc}")
                    manifest_extra = {k: v for k, v in dtc_candidate.items() if k != "ok"}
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
                    dtc_candidate["dtc_snapshot_status"] = "failed_bus_conflict"
                    dtc_candidate["dtc_partial_failure"] = True
                    dtc_candidate["partial"] = True
                    dtc_candidate["dtc_backup"] = {
                        "ok": False,
                        "status": "failed_bus_conflict",
                        "error_code": "ERR_BUS_CONFLICT",
                        "error": str(bc_exc),
                    }
                    dtc_candidate.setdefault("backup_warnings", []).append(bc_msg)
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
                        dtc_candidate.setdefault("backup_warnings", []).append(f"Audit log write failed (base backup preserved): {audit_exc}")
                    manifest_extra = {k: v for k, v in dtc_candidate.items() if k != "ok"}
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
                    # #24: On any DTC write/hash exception, do NOT overwrite the base manifest on disk!
                    dtc_backup_failed_err = f"DTC snapshot failed: {exc}"
                    dtc_candidate["dtc_snapshot_status"] = "failed"
                    dtc_candidate["dtc_backup"] = {"ok": False, "error": dtc_backup_failed_err}
                    dtc_candidate.setdefault("backup_warnings", []).append(dtc_backup_failed_err)
                    dtc_manifest_dirty = False
                if isinstance(dtc_session_close, dict):
                    if isinstance(dtc_candidate.get("dtc_backup"), dict):
                        dtc_candidate["dtc_backup"]["session_close"] = dtc_session_close
                    if is_session_close_unresolved(dtc_session_close) or dtc_session_close.get("ok") is False:
                        sc_err_txt = str(dtc_session_close.get("error") or "EDIABAS session close failed or ended in UNKNOWN state.")
                        dtc_candidate.setdefault("backup_warnings", []).append(f"DTC snapshot EDIABAS session_close: {sc_err_txt}")
                        if not dtc_backup_failed_err:
                            dtc_manifest_dirty = True

            verification = base_verification
            effective_manifest = manifest
            if dtc_manifest_dirty:
                dtc_candidate["manifest_version"] = 2
                dtc_candidate["dtc_partial_failure"] = bool(dtc_backup_failed_err)
                if dtc_candidate["dtc_partial_failure"]:
                    dtc_candidate["partial"] = True
                safety.sign_backup_manifest(dtc_candidate)
                cand_ok, cand_err = validate_manifest_candidate(
                    dtc_candidate,
                    out_dir=out_dir,
                    vin_clean=vin_clean,
                    safety=safety,
                )
                if not cand_ok:
                    # #24: Candidate failed pre-publish validation -> leave base manifest untouched on disk!
                    dtc_backup_failed_err = (
                        f"{dtc_backup_failed_err}; candidate manifest validation failed: {cand_err}"
                        if dtc_backup_failed_err
                        else f"DTC candidate manifest validation failed (base manifest preserved untouched): {cand_err}"
                    )
                    verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                else:
                    try:
                        atomic_write_text_durable(manifest_path, _json(dtc_candidate))
                    except OSError as replace_exc:
                        # #24: Atomic replace failed -> base manifest remains untouched on disk!
                        dtc_backup_failed_err = (
                            f"{dtc_backup_failed_err}; manifest replace failed: {replace_exc}"
                            if dtc_backup_failed_err
                            else f"Failed to publish updated DTC manifest (base manifest preserved untouched): {replace_exc}"
                        )
                        verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                    else:
                        verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
                        effective_manifest = dtc_candidate
                        if not verification.get("ok"):
                            err_detail = format_verification_error_detail(verification)
                            return err_response(
                                "ERR_BACKUP_CORRUPT",
                                f"Updated Golden Backup manifest failed verification: {err_detail}",
                                extra={"backup_dir": str(out_dir), "manifest_path": str(manifest_path), "verification": verification},
                            )
            if dtc_backup_failed_err:
                sc_audit_fields = extract_session_close_audit_fields(dtc_session_close)
                try:
                    safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": False, "base_backup_preserved": True, "error_code": dtc_backup_err_code, "error": dtc_backup_failed_err, **sc_audit_fields})
                except OSError as audit_exc:
                    effective_manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (backup preserved): {audit_exc}")
                manifest_extra = {k: v for k, v in effective_manifest.items() if k != "ok"}
                extra_err_payload: dict[str, Any] = {
                    "partial": True,
                    "base_backup_preserved": True,
                    "dtc_error": dtc_backup_failed_err,
                    "manifest_path": str(manifest_path),
                    "verification": verification,
                    **manifest_extra,
                }
                if isinstance(dtc_session_close, dict):
                    attach_session_close_to_result(extra_err_payload, dtc_session_close)
                return err_response(
                    dtc_backup_err_code,
                    f"{dtc_backup_failed_err} (verified FA/SVT/NCD files were preserved in backup_dir without unverified/empty DTC_snapshot.json).",
                    extra=extra_err_payload,
                )
            sc_ok_audit_fields = extract_session_close_audit_fields(dtc_session_close)
            try:
                safety.write_audit("vehicle_snapshot_backup", {"vin": vin_clean, "backup_dir": str(out_dir), "ok": verification.get("ok"), "ncd_count": effective_manifest["ncd_count"], **sc_ok_audit_fields})
            except OSError as audit_exc:
                effective_manifest.setdefault("backup_warnings", []).append(f"Audit log write failed (verified backup preserved): {audit_exc}")
            final_payload: dict[str, Any] = {"manifest_path": str(manifest_path), "verification": verification, **effective_manifest}
            if isinstance(dtc_session_close, dict):
                attach_session_close_to_result(final_payload, dtc_session_close)
            return _json(final_payload)
        except Exception:
            if not base_published:
                active_latch = arbiter.get_unresolved_operation()
                if cleanup_deferred or (active_latch is not None and active_latch.get("active")):
                    _write_unpublished("unpublished_unknown", latch=active_latch)
                    try:
                        arbiter.attach_unresolved_stage_dir(str(out_dir))
                    except Exception:
                        pass
                else:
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

            def _find_fresh_backup_for_single_ecu(
                ecu_norm_h: str,
                req_strs: list[str],
                req_specs: list[tuple[str, str]],
            ) -> tuple[Path | None, list[str]]:
                return find_fresh_backup_for_single_ecu(
                    safety, vin_clean, cfg.safety.backup_max_age_hours, ecu_norm_h, req_strs, req_specs
                )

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
                    bdir, selected_over_newer = select_rollback_backup_dir(
                        safety=safety,
                        vin_clean=vin_clean,
                        latest_any=bdir,
                        explicit_mode=explicit_mode,
                        target_ecus_hex=target_ecus_hex,
                        protected_dme=protected_dme,
                        backup_max_age_hours=float(cfg.safety.backup_max_age_hours),
                    )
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
                explicit_req, exp_err = parse_explicit_rollback_targets(target_ecus_hex)
                if exp_err is not None:
                    return exp_err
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
                and any(candidate.resolve() == bdir.resolve() for candidate, _ in safety._list_verified_backup_pairs(vin_clean))
            )
            # #16: Separate restored FA/NCD artifact source (backup A) from verified current topology source (SVT_ist, e.g. newer backup B)
            svt_ctx = resolve_rollback_svt_context(
                safety,
                vin_clean,
                bdir,
                ver,
                svt_p,
                selected_backup_fresh,
                cfg.safety.backup_max_age_hours,
                compare_svts_fn=compare_svt_metadata_and_software,
            )
            latest_fresh_bdir: Path | None = svt_ctx["latest_fresh_bdir"]
            current_svt_backup_dir: Path | None = svt_ctx["current_svt_backup_dir"]
            eff_svt_p: Path | None = svt_ctx["eff_svt_p"]
            current_svt_source: str = str(svt_ctx["current_svt_source"])
            current_svt_available: bool = bool(svt_ctx["current_svt_available"])
            current_svt_verified: bool = bool(svt_ctx["current_svt_verified"])
            svt_topology_diverged: bool = bool(svt_ctx["svt_topology_diverged"])
            rollback_warnings.extend(svt_ctx["warnings"])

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

            # #17: Extract required CAFD versions per-ECU and evaluate per-ECU NCD coverage
            cov_res = evaluate_rollback_svt_and_ncd_coverage(
                safety=safety,
                ver=ver,
                eff_svt_p=eff_svt_p,
                svt_present_ecus=svt_present_ecus,
                ecus_not_in_svt=ecus_not_in_svt,
            )
            required_cafds_by_ecu: dict[str, list[str]] = cov_res["required_cafds_by_ecu"]
            required_cafd_specs_by_ecu: dict[str, list[tuple[str, str]]] = cov_res["required_cafd_specs_by_ecu"]
            svt_parse_errors_by_ecu: dict[str, str] = cov_res["svt_parse_errors_by_ecu"]
            cafd_requirement_status_by_ecu: dict[str, str] = cov_res["cafd_requirement_status_by_ecu"]
            ncd_files: list[str] = cov_res["ncd_files"]
            ncd_target_ecus: list[str] = cov_res["ncd_target_ecus"]
            missing_ncd_ecus: list[str] = cov_res["missing_ncd_ecus"]
            missing_ncd_cafds_by_ecu: dict[str, list[str]] = cov_res["missing_ncd_cafds_by_ecu"]
            vo_eligible_ecus = list(missing_ncd_ecus)

            steps: list[dict[str, Any]] = []
            blocked_steps: list[str] = []
            alternate_ncd_backups: dict[str, dict[str, Any]] = {}
            for ecu, status in cafd_requirement_status_by_ecu.items():
                if status != "empty":
                    continue
                reason = f"ECU {ecu} has no CAFD in the target SVT. Coding cannot be planned."
                rollback_warnings.append(reason)
                if explicit_mode:
                    svt_parse_errors_by_ecu[ecu] = reason

            # P1-18: Evaluate FA backup freshness using SafetyGate rules (without registering a plan)
            if fa_p is not None and fa_p.exists():
                fa_step, fa_blocked, fa_warns = build_rollback_fa_step(
                    fa_p=fa_p,
                    bdir=bdir,
                    ver=ver,
                    ver_age_exact=ver_age_exact,
                    vin_clean=vin_clean,
                    fa_backup_required=fa_backup_required,
                    selected_backup_fresh=selected_backup_fresh,
                    latest_fresh_bdir=latest_fresh_bdir,
                    backup_max_age_hours=float(cfg.safety.backup_max_age_hours),
                )
                steps.append(fa_step)
                blocked_steps.extend(fa_blocked)
                rollback_warnings.extend(fa_warns)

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

            for err_ecu, err_msg in svt_parse_errors_by_ecu.items():
                action_err = f"verify_svt_ecu_{err_ecu}"
                steps.append({
                    "step": len(steps) + 1,
                    "action": action_err,
                    "tool": "vehicle_snapshot_backup",
                    "target_ecu_hex": err_ecu,
                    "ready": False,
                    "blocked_by_safety_policy": True,
                    "blocker_reason": err_msg,
                    "required_before_execution": f"Resolve SVT topology ambiguity/corruption and re-run vehicle_snapshot_backup(vin='{vin_clean}', include_ncds=True).",
                })
                blocked_steps.append(action_err)
                rollback_warnings.append(err_msg)

            if ncd_files:
                ncd_step, ncd_blocked, ncd_warns = build_rollback_ncd_step(
                    step_num=len(steps) + 1,
                    bdir=bdir,
                    ver=ver,
                    ver_age_exact=ver_age_exact,
                    ncd_target_ecus=ncd_target_ecus,
                    ncd_files=ncd_files,
                    required_cafds_by_ecu=required_cafds_by_ecu,
                    required_cafd_specs_by_ecu=required_cafd_specs_by_ecu,
                    ncd_backup_required=ncd_backup_required,
                    selected_backup_fresh=selected_backup_fresh,
                    backup_max_age_hours=float(cfg.safety.backup_max_age_hours),
                    find_fresh_for_ecu=_find_fresh_backup_for_single_ecu,
                    alternate_ncd_backups=alternate_ncd_backups,
                )
                steps.append(ncd_step)
                blocked_steps.extend(ncd_blocked)
                rollback_warnings.extend(ncd_warns)

            if vo_eligible_ecus:
                vo_steps, vo_blocked, vo_warns = build_rollback_vo_steps(
                    start_step_num=len(steps) + 1,
                    bdir=bdir,
                    vin_clean=vin_clean,
                    fa_p=fa_p,
                    eff_svt_p=eff_svt_p,
                    ncd_files=ncd_files,
                    ncd_target_ecus=ncd_target_ecus,
                    vo_eligible_ecus=vo_eligible_ecus,
                    required_cafds_by_ecu=required_cafds_by_ecu,
                    required_cafd_specs_by_ecu=required_cafd_specs_by_ecu,
                    missing_ncd_cafds_by_ecu=missing_ncd_cafds_by_ecu,
                    ncd_backup_required=ncd_backup_required,
                    backup_max_age_hours=float(cfg.safety.backup_max_age_hours),
                    find_fresh_for_ecu=_find_fresh_backup_for_single_ecu,
                    alternate_ncd_backups=alternate_ncd_backups,
                )
                steps.extend(vo_steps)
                blocked_steps.extend(vo_blocked)
                rollback_warnings.extend(vo_warns)

            verification_required = (
                (not current_svt_available)
                or (not current_svt_verified)
                or bool(ecus_not_in_svt)
                or bool(svt_parse_errors_by_ecu)
            )
            if not current_svt_available and current_svt_source not in ("vcm_fallback", "offline_import", "unknown_legacy"):
                rollback_warnings.append(
                    "Current SVT_ist data is missing or expired; live SVT verification is required before executing rollback steps."
                )
            offline_complete = bool(
                ver.get("ok")
                and ver.get("has_both_fa_and_svt")
                and not ecus_not_in_svt
                and not svt_parse_errors_by_ecu
                and not missing_ncd_ecus
                and not missing_ncd_cafds_by_ecu
            )
            ready_for_execution = (not bool(blocked_steps)) and (not verification_required)

            steps.append({"step": len(steps) + 1, "action": "clear_transient_faults", "tool": "ediabas_clear_faults"})
            return _json({
                "ok": True,
                "vin": vin_clean,
                "backup_dir": str(bdir),
                "artifact_backup_dir": str(bdir),
                "current_svt_backup_dir": str(current_svt_backup_dir) if current_svt_backup_dir is not None else "",
                "current_svt_path": str(eff_svt_p) if eff_svt_p is not None else "",
                "current_svt_source": current_svt_source,
                "archival_valid": bool(ver.get("archival_valid", ver.get("ok"))),
                "live_topology_confirmed": bool(svt_ctx["current_svt_confirmed"]),
                "offline_complete": offline_complete,
                "current_svt_available": current_svt_available,
                "current_svt_verified": current_svt_verified,
                "svt_topology_diverged": svt_topology_diverged,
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
                **({"cafd_requirement_status_by_ecu": cafd_requirement_status_by_ecu} if cafd_requirement_status_by_ecu else {}),
                **({"svt_parse_errors_by_ecu": svt_parse_errors_by_ecu} if svt_parse_errors_by_ecu else {}),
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
        live_pf = live_samples(fresh_pf)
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
            # Same inputs as the write path, so that this preview never passes a sample the write would refuse.
            voltage_min_v=live_pf.voltage_min_v if eff_v is not None and (enforce_live or voltage_v is None) else None,
            voltage_max_v=live_pf.voltage_max_v if eff_v is not None and (enforce_live or voltage_v is None) else None,
            rpm=eff_rpm,
            rpm_conflict=(live_pf.rpm_conflict or None) if (enforce_live or rpm is None) else None,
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
