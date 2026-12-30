"""Pure helper functions for Golden Backup snapshot, manifest, offline import, and rollback planning."""

from __future__ import annotations

import copy
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable

from ..bmw_dictionaries import enrich_fsc_output
from ..file_io import atomic_write_text_durable
from ..mcp_helpers import err_response, json_dumps
from ..orchestrator import _assert_no_symlink_or_junction
from ..safety import (
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    normalize_ecu_hex,
    sha256_file,
    svt_vins_match_target,
    validate_fa_xml_restore_content,
    validate_svt_xml_restore_content,
)
from ..safety.backups import (
    backup_covers_ecus_per_ecu,
    collect_unique_ncd_manifest_entries,
)
from ..vin_policy import is_valid_full_vin
from .coding_validation import (
    SvtEcuCafdRequirement,
    resolve_svt_ecu_required_cafds,
)
from .svt_fa import _extract_ecus_from_svt

_ISTEP_RE = re.compile(r"^[A-Z0-9]{4}-\d{2}-\d{2}-\d{3}$", re.IGNORECASE)


def validate_offline_fa_xml(offline_fa_xml: str, vin_clean: str) -> str | None:
    """Validate an offline FA.xml file for vehicle_snapshot_backup; return err_response JSON or None."""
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
    if not is_valid_full_vin(fa_vin):
        return err_response(
            "ERR_VIN_UNVERIFIED",
            f"offline_fa_xml does not contain a valid 17-character vinLong (found '{fa_vin}'); refusing to save Golden Backup under '{vin_clean}'.",
        )
    if fa_vin != vin_clean:
        return err_response(
            "ERR_VIN_MISMATCH",
            f"offline_fa_xml vinLong '{fa_vin}' does NOT match requested backup VIN '{vin_clean}' — aborted to prevent cross-vehicle backup corruption.",
        )
    return None


def validate_offline_svt_xml(
    offline_svt_xml: str,
    vin_clean: str,
    *,
    require_embedded_vin: bool,
) -> str | None:
    """Validate an offline SVT_ist.xml file for vehicle_snapshot_backup; return err_response JSON or None."""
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
    if require_embedded_vin and not svt_vins:
        return err_response(
            "ERR_VIN_UNVERIFIED",
            "offline_svt_xml contains NO embedded VIN; refusing to use an unattributed offline SVT as the ECU list for live NCD backup "
            "(omit offline_svt_xml so live SVT is read directly from the connected vehicle, or pass an SVT with embedded target VIN).",
            extra={"svt_vins": svt_vins, "target_vin": vin_clean},
        )
    return None


def parse_and_validate_isteps(
    live_vcm_data: dict[str, Any],
    vin_clean: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[str], bool]:
    """Parse and validate I-Step triple from live_vcm_data.

    Returns ``(isteps_obj_or_none, isteps_status_or_none, warnings, isteps_complete)``.
    """
    raw_ist_trip = live_vcm_data.get("istep_triple")
    ist_trip: dict[str, Any] = raw_ist_trip if isinstance(raw_ist_trip, dict) else {}
    ist_ship_raw = str(ist_trip.get("shipment") or live_vcm_data.get("istep_shipment") or "").strip()
    ist_last_raw = str(ist_trip.get("last") or live_vcm_data.get("istep_last") or "").strip()
    ist_curr_raw = str(ist_trip.get("current") or live_vcm_data.get("istep_current") or "").strip()

    def _valid_istep(val: str) -> str:
        return val.upper() if (val and _ISTEP_RE.match(val)) else ""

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
        isteps_status = {
            "complete": isteps_complete,
            "shipment_valid": bool(ist_ship),
            "last_valid": bool(ist_last),
            "current_valid": bool(ist_curr),
            "invalid_fields": invalid_istep_fields,
            "missing_fields": missing_istep_fields,
        }
        warnings = (
            [f"ISteps.json is incomplete or had invalid I-Step values (invalid={invalid_istep_fields}, missing={missing_istep_fields})."]
            if not isteps_complete
            else []
        )
        return isteps_obj, isteps_status, warnings, isteps_complete
    return (
        None,
        None,
        [f"I-Step data was empty or invalid in live VCM response (invalid={invalid_istep_fields}; ISteps.json not written)."],
        False,
    )


def build_fsc_status_payload(live_vcm_data: dict[str, Any], vin_clean: str) -> dict[str, Any] | None:
    """Build and enrich FSC_status.json payload from live_vcm_data, or return None if empty."""
    swt_entries = live_vcm_data.get("swt_entries")
    swt_st = live_vcm_data.get("swt_status") if live_vcm_data.get("swt_status") is not None else swt_entries
    fsc_st = live_vcm_data.get("fsc_status") if live_vcm_data.get("fsc_status") is not None else swt_entries
    swt_ecu_cnt = live_vcm_data.get("swt_ecu_count")
    swt_ent_cnt = live_vcm_data.get("swt_entry_count")
    swt_xml_v = live_vcm_data.get("swt_xml")
    if not any(v is not None for v in (swt_st, fsc_st, swt_ecu_cnt, swt_ent_cnt, swt_xml_v)):
        return None
    fsc_obj: dict[str, Any] = {
        "vin": vin_clean,
        "swt_status": swt_st,
        "fsc_status": fsc_st,
        "swt_ecu_count": swt_ecu_cnt,
        "swt_entry_count": swt_ent_cnt,
    }
    if live_vcm_data.get("swt_non_responded_ecus"):
        fsc_obj["swt_non_responded_ecus"] = live_vcm_data["swt_non_responded_ecus"]
    if swt_xml_v:
        fsc_obj["swt_xml"] = swt_xml_v
    enrich_fsc_output(fsc_obj)
    return fsc_obj


def evaluate_ncd_backup_result(
    ncd_res: dict[str, Any],
    manifest: dict[str, Any],
) -> tuple[int, bool]:
    """Collect unique NCD manifest entries and populate manifest['ncd_backup'] / manifest['ncd_count'].

    Returns ``(saved_ncd_verified, ncd_count_mismatch)``.
    """
    ncd_collected = collect_unique_ncd_manifest_entries(ncd_res.get("saved_ncds") or [])
    manifest["files"].update(ncd_collected["files"])
    manifest["sha256"].update(ncd_collected["sha256"])
    saved_ncd_verified = int(ncd_collected["verified_count"])
    missing_ncd_paths = list(ncd_collected["missing_paths"])
    ncd_collision_errors = list(ncd_collected["collision_errors"])
    reported_ncd_count = int(ncd_res.get("count") or 0)
    ncd_count_mismatch = (
        (reported_ncd_count != saved_ncd_verified)
        or bool(missing_ncd_paths)
        or bool(ncd_collision_errors)
    )
    ncd_errors_all = list(ncd_res.get("errors") or []) + ncd_collision_errors
    if missing_ncd_paths:
        ncd_errors_all.append(f"Worker reported missing/non-existent NCD file(s): {missing_ncd_paths}")
    if reported_ncd_count != saved_ncd_verified:
        ncd_errors_all.append(
            f"NCD count mismatch: worker reported {reported_ncd_count}, verified unique on disk={saved_ncd_verified}."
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
    return saved_ncd_verified, ncd_count_mismatch


def build_dtc_snapshot_entries(dtc_summary: Any) -> tuple[list[dict[str, Any]], bool]:
    """Build DTC_snapshot.json ECU entries and determine whether any DTC read error occurred."""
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
    return dtc_snap, has_dtc_errors


def apply_dtc_snapshot_manifest_status(
    manifest: dict[str, Any],
    dtc_summary: Any,
    dtc_snap: list[dict[str, Any]],
    has_dtc_errors: bool,
) -> str:
    """Populate manifest['dtc_snapshot_status'] and manifest['dtc_backup']; return error message or ''."""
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
        return dtc_backup_failed_err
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
    return ""


def extract_session_close_audit_fields(dtc_session_close: dict[str, Any] | None) -> dict[str, Any]:
    """Extract standardized session_close audit metadata fields."""
    fields: dict[str, Any] = {}
    if isinstance(dtc_session_close, dict):
        fields["session_close_ok"] = bool(dtc_session_close.get("ok"))
        if dtc_session_close.get("execution_state"):
            fields["session_close_execution_state"] = dtc_session_close["execution_state"]
        if "bus_latched_unresolved" in dtc_session_close:
            fields["session_close_bus_latched"] = bool(dtc_session_close["bus_latched_unresolved"])
    return fields


def format_verification_error_detail(verification: dict[str, Any]) -> str:
    """Format a human-readable verification failure detail string."""
    return str(
        verification.get("error")
        or "; ".join(verification.get("hash_errors") or [])
        or "; ".join(verification.get("xml_errors") or [])
        or "unknown verification failure"
    )


def publish_backup_manifest_durable(
    out_dir: Path,
    manifest: dict[str, Any],
    *,
    vin_clean: str,
    safety: Any,
    unpublished_marker: Path,
) -> tuple[Path, dict[str, Any]]:
    """Single durable publication path for full AND preserved partial Golden Backups (#26).

    Signs the manifest, writes it durably via atomic rename, verifies it on disk,
    and removes `.unpublished` ONLY after verification succeeds.
    """
    safety.sign_backup_manifest(manifest)
    manifest_path = out_dir / "golden_manifest.json"
    atomic_write_text_durable(manifest_path, json_dumps(manifest))
    verification = safety.verify_backup_dir(out_dir, expected_vin=vin_clean)
    if verification.get("ok"):
        import time
        for attempt in range(3):
            try:
                unpublished_marker.unlink(missing_ok=True)
                verification["published"] = True
                break
            except OSError as exc:
                if attempt == 2:
                    verification.update(published=False, publication_error=str(exc))
                else:
                    time.sleep(0.025 * (attempt + 1))
    return manifest_path, verification


def prepare_dtc_manifest_candidate(base_manifest: dict[str, Any]) -> dict[str, Any]:
    """Return an isolated deep copy of a published base manifest for optional DTC attachment (#24)."""
    return copy.deepcopy(base_manifest)


def validate_manifest_candidate(
    candidate: dict[str, Any],
    *,
    out_dir: Path,
    vin_clean: str,
    safety: Any,
) -> tuple[bool, str]:
    """Validate a deep-copied candidate manifest BEFORE replacing golden_manifest.json on disk (#24)."""
    if candidate.get("ok") is not True:
        return False, "Candidate manifest ok != True"
    if str(candidate.get("vin") or "").strip().upper() != vin_clean:
        return False, f"Candidate manifest VIN '{candidate.get('vin')}' != '{vin_clean}'"
    files = candidate.get("files")
    sha_map = candidate.get("sha256")
    if not isinstance(files, dict) or not isinstance(sha_map, dict) or not files:
        return False, "Candidate manifest has missing or invalid files/sha256 maps"
    out_root = out_dir.resolve()
    for key, raw_p in files.items():
        if not isinstance(raw_p, str) or not raw_p.strip():
            return False, f"Candidate manifest has empty path for '{key}'"
        expected_sha = str(sha_map.get(key) or "").strip()
        if not expected_sha:
            return False, f"Candidate manifest missing SHA-256 hash entry for '{key}'"
        p = Path(raw_p.strip())
        if not p.is_absolute():
            p = out_dir / p
        try:
            p_res = p.resolve()
            p_res.relative_to(out_root)
            if not p_res.is_file() or p_res.stat().st_size <= 0:
                return False, f"Candidate manifest file '{key}' missing or empty: {p}"
            actual_sha = sha256_file(p_res)
        except (ValueError, OSError) as exc:
            return False, f"Candidate manifest file '{key}' unreadable/invalid: {exc}"
        if actual_sha != expected_sha:
            return False, f"Candidate manifest SHA-256 mismatch for '{key}'"
    for key in sha_map:
        if key not in files:
            return False, f"Candidate manifest has orphan sha256 entry '{key}' without matching file"
    claimed_hmac = str(candidate.get("manifest_hmac") or "").strip().lower()
    if not claimed_hmac:
        return False, "Candidate manifest missing manifest_hmac"
    try:
        expected_hmac = safety._compute_manifest_hmac(candidate)
    except Exception as exc:
        return False, f"Candidate manifest HMAC computation failed: {exc}"
    if claimed_hmac != expected_hmac:
        return False, "Candidate manifest HMAC mismatch"
    return True, ""


def filter_unpublished_backups(list_res: dict[str, Any]) -> dict[str, Any]:
    """Exclude unpublished in-progress / UNKNOWN backup directories and keep status consistent (#19, #26)."""
    raw_backups = list_res.get("backups")
    if not isinstance(raw_backups, list):
        return list_res
    filtered = [
        b for b in raw_backups
        if not (
            isinstance(b, dict)
            and b.get("path")
            and (Path(str(b["path"])) / ".unpublished").is_file()
        )
    ]
    out = {**list_res, "backups": filtered, "count": len(filtered)}
    if not filtered and out.get("status") == "ok":
        out["status"] = "empty_dir"
    return out


def select_rollback_backup_dir(
    *,
    safety: Any,
    vin_clean: str,
    latest_any: Path,
    explicit_mode: bool,
    target_ecus_hex: list[str] | None,
    protected_dme: set[str],
    backup_max_age_hours: float,
) -> tuple[Path, Path | None]:
    """Select best non-expired verified backup directory with NCD coverage for rollback_plan.

    Returns ``(selected_bdir, selected_over_newer_or_none)``.
    """
    bdir = latest_any
    selected_over_newer: Path | None = None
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
        and latest_age_exact <= float(backup_max_age_hours)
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
    check_cafds_map: dict[str, list[tuple[str, str]]] = {}
    lv_svt_parse_err = False
    without_cafd: set[str] = set()
    for ea in check_ecus:
        req_lv = req_cafds_for_ecu(lv_svt_p, ea)
        if req_lv.status == "parse_error":
            lv_svt_parse_err = True
            break
        if req_lv.status == "empty" and not explicit_mode:
            # The SVT proves that this ECU has nothing to code, so no backup can ever hold an NCD for it.
            without_cafd.add(ea)
            continue
        check_cafds_map[ea] = list(req_lv.cafd_specs)
    nothing_to_cover = bool(without_cafd) and without_cafd == check_ecus
    check_ecus = check_ecus - without_cafd
    latest_covers_all = (
        latest_fresh
        and not lv_svt_parse_err
        and (nothing_to_cover or backup_covers_ecus_per_ecu(latest_ver, check_ecus, check_cafds_map))
    )
    if not latest_covers_all:
        ncd_cand: Path | None = None
        if check_ecus and not lv_svt_parse_err:
            for cand_p, cand_info in safety._list_verified_backup_pairs(vin_clean):
                c_age = float(cand_info.get("age_hours_exact", cand_info.get("age_hours", 0.0)))
                if (
                    cand_info.get("ok")
                    and cand_info.get("has_both_fa_and_svt")
                    and cand_info.get("created_utc_valid")
                    and c_age <= float(backup_max_age_hours)
                    and backup_covers_ecus_per_ecu(cand_info, check_ecus, check_cafds_map)
                ):
                    ncd_cand = cand_p
                    break
        has_any_l, _, _ = safety._evaluate_backup_ncd_coverage(latest_ver, set(), [])
        if ncd_cand is None and not lv_svt_parse_err and not explicit_mode and not (latest_fresh and has_any_l):
            ncd_cand = safety.find_latest_backup(
                vin_clean,
                require_both_fa_svt=True,
                max_age_hours=backup_max_age_hours,
                require_valid_created_utc=True,
                require_any_ncd=True,
            )
        if ncd_cand is not None and ncd_cand != bdir:
            selected_over_newer = bdir
            bdir = ncd_cand
    return bdir, selected_over_newer


def parse_explicit_rollback_targets(target_ecus_hex: list[str] | None) -> tuple[list[str], str | None]:
    """Validate and deduplicate explicit target_ecus_hex for rollback_plan; returns (explicit_req, err_json)."""
    if len(target_ecus_hex or []) == 0:
        return [], err_response(
            "ERR_INVALID_INPUT",
            "target_ecus_hex was explicitly provided as an empty list; omit target_ecus_hex to auto-discover ECUs from verified SVT, or provide valid 2-digit hex ECU addresses.",
        )
    explicit_req: list[str] = []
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
        return [], err_response(
            "ERR_INVALID_INPUT",
            f"Invalid ECU hex address(es) in target_ecus_hex: {invalid_req}. Provide valid 2-digit hex ECU addresses (e.g. '0x40').",
        )
    return explicit_req, None


def req_cafds_for_ecu(svt_path: Path | None, ecu_norm_h: str) -> SvtEcuCafdRequirement:
    """Resolve required CAFD versions for a normalized ECU diagnostic hex from SVT."""
    if not ecu_norm_h:
        return SvtEcuCafdRequirement(
            status="parse_error",
            ecu_found=False,
            cafd_spec_strs=(),
            cafd_specs=(),
            parse_error="Empty ECU diagnostic hex",
        )
    return resolve_svt_ecu_required_cafds(svt_path, ecu_norm_h)


def evaluate_rollback_svt_and_ncd_coverage(
    *,
    safety: Any,
    ver: dict[str, Any],
    eff_svt_p: Path | None,
    svt_present_ecus: list[str],
    ecus_not_in_svt: list[str],
) -> dict[str, Any]:
    """Evaluate per-ECU required CAFD versions and verified NCD coverage in the selected backup."""
    required_cafds_by_ecu: dict[str, list[str]] = {}
    required_cafd_specs_by_ecu: dict[str, list[tuple[str, str]]] = {}
    svt_parse_errors_by_ecu: dict[str, str] = {}
    cafd_requirement_status_by_ecu: dict[str, str] = {}
    valid_svt_ecus: list[str] = []
    for e in svt_present_ecus:
        en = normalize_ecu_hex(e)
        if not en:
            continue
        req_e = req_cafds_for_ecu(eff_svt_p, en)
        cafd_requirement_status_by_ecu[e] = req_e.status
        if req_e.status == "parse_error":
            svt_parse_errors_by_ecu[e] = str(req_e.parse_error or "SVT CAFD parse error")
        elif req_e.status == "ecu_absent":
            if e not in ecus_not_in_svt:
                ecus_not_in_svt.append(e)
        elif req_e.status == "ok":
            valid_svt_ecus.append(e)
            if req_e.cafd_spec_strs:
                required_cafds_by_ecu[e] = [s.upper() for s in req_e.cafd_spec_strs]
                required_cafd_specs_by_ecu[en] = list(req_e.cafd_specs)

    ncd_files: list[str] = []
    ncd_target_ecus: list[str] = []
    missing_ncd_ecus: list[str] = []
    missing_ncd_cafds_by_ecu: dict[str, list[str]] = {}
    for e in valid_svt_ecus:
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
    return {
        "required_cafds_by_ecu": required_cafds_by_ecu,
        "required_cafd_specs_by_ecu": required_cafd_specs_by_ecu,
        "svt_parse_errors_by_ecu": svt_parse_errors_by_ecu,
        "cafd_requirement_status_by_ecu": cafd_requirement_status_by_ecu,
        "ncd_files": ncd_files,
        "ncd_target_ecus": ncd_target_ecus,
        "missing_ncd_ecus": missing_ncd_ecus,
        "missing_ncd_cafds_by_ecu": missing_ncd_cafds_by_ecu,
    }


def build_rollback_fa_step(
    *,
    fa_p: Path,
    bdir: Path,
    ver: dict[str, Any],
    ver_age_exact: float,
    vin_clean: str,
    fa_backup_required: bool,
    selected_backup_fresh: bool,
    latest_fresh_bdir: Path | None,
    backup_max_age_hours: float,
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Build step 1 (restore_vcm_fa) and return (step_dict, blocked_steps, warnings)."""
    blocked: list[str] = []
    warnings: list[str] = []
    fa_step: dict[str, Any] = {
        "step": 1,
        "action": "restore_vcm_fa",
        "tool": "esys_read_vcm",
        "params_preview": {"mode": "batch", "vcm_target": "WRITE_MASTER_FA", "write_file_path": str(fa_p), "vin": vin_clean, "dry_run": True},
    }
    if not fa_backup_required:
        fa_step["ready"] = True
        fa_step["blocked_by_safety_policy"] = False
    elif latest_fresh_bdir is not None:
        fa_step["ready"] = True
        fa_step["blocked_by_safety_policy"] = False
        fa_step["safety_backup_dir"] = str(latest_fresh_bdir)
        if selected_backup_fresh:
            fa_step["note"] = f"Selected backup ({bdir.name}) is verified and fresh enough for SafetyGate."
        else:
            fa_step["note"] = (
                f"Selected backup ({bdir.name}) is expired/stale (age={ver_age_exact:.4f}h, max={backup_max_age_hours}h), "
                f"but non-expired verified backup ({latest_fresh_bdir.name}) satisfies SafetyGate FA freshness."
            )
            warnings.append(str(fa_step["note"]))
    else:
        fa_step["ready"] = False
        fa_step["blocked_by_safety_policy"] = True
        fa_step["blocker_reason"] = (
            f"SafetyGate blocks VCM FA restore: selected backup ({bdir.name}) does not satisfy freshness/created_utc requirements "
            f"(age={ver_age_exact:.4f}h, max={backup_max_age_hours}h, created_utc_valid={ver.get('created_utc_valid')}) "
            f"and no other non-expired verified Golden Backup exists for VIN {vin_clean}."
        )
        fa_step["required_before_execution"] = (
            f"Run vehicle_snapshot_backup(vin='{vin_clean}') before restoring VCM FA."
        )
        blocked.append("restore_vcm_fa")
        warnings.append(str(fa_step["blocker_reason"]))
    return fa_step, blocked, warnings


def build_rollback_ncd_step(
    *,
    step_num: int,
    bdir: Path,
    ver: dict[str, Any],
    ver_age_exact: float,
    ncd_target_ecus: list[str],
    ncd_files: list[str],
    required_cafds_by_ecu: dict[str, list[str]],
    required_cafd_specs_by_ecu: dict[str, list[tuple[str, str]]],
    ncd_backup_required: bool,
    selected_backup_fresh: bool,
    backup_max_age_hours: float,
    find_fresh_for_ecu: Callable[[str, list[str], list[tuple[str, str]]], tuple[Path | None, list[str]]],
    alternate_ncd_backups: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Build restore_ncd_fdl step and return (step_dict, blocked_steps, warnings)."""
    blocked: list[str] = []
    warnings: list[str] = []
    ncd_step: dict[str, Any] = {
        "step": step_num,
        "action": "restore_ncd_fdl",
        "tool": "esys_coding_execute",
        "target_ecus_hex": ncd_target_ecus,
        "available_ncds": ncd_files,
        "note": "Use coding_type='ncd' with the exact ECU's backed-up .ncd file (protected DME addresses excluded by default).",
    }
    if ncd_backup_required:
        fresh_dirs_by_ecu: dict[str, str] = {}
        uncovered_fresh_ecus: list[str] = []
        for n_ecu in ncd_target_ecus:
            n_en = normalize_ecu_hex(n_ecu)
            r_strs_n = [s.lower() for s in required_cafds_by_ecu.get(n_ecu, [])]
            r_specs_n = required_cafd_specs_by_ecu.get(n_en, [])
            f_cand, f_ncds = find_fresh_for_ecu(n_en, r_strs_n, r_specs_n)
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
            selected_state = (
                f"Selected backup ({bdir.name}) is fresh but does not contain every required NCD"
                if selected_backup_fresh
                else f"Selected backup ({bdir.name}) does not satisfy SafetyGate freshness/created_utc requirements "
                f"(age={ver_age_exact:.4f}h, max={backup_max_age_hours}h, created_utc_valid={ver.get('created_utc_valid')})"
            )
            ncd_step["blocker_reason"] = (
                f"{selected_state} "
                f"and no non-expired verified backup covers all required CAFD versions for ECU(s) {uncovered_fresh_ecus}."
            )
            blocked.append("restore_ncd_fdl")
            warnings.append(str(ncd_step["blocker_reason"]))
    else:
        ncd_step["ready"] = True
        ncd_step["blocked_by_safety_policy"] = False
    return ncd_step, blocked, warnings


def build_rollback_vo_steps(
    *,
    start_step_num: int,
    bdir: Path,
    vin_clean: str,
    fa_p: Path | None,
    eff_svt_p: Path | None,
    ncd_files: list[str],
    ncd_target_ecus: list[str],
    vo_eligible_ecus: list[str],
    required_cafds_by_ecu: dict[str, list[str]],
    required_cafd_specs_by_ecu: dict[str, list[tuple[str, str]]],
    missing_ncd_cafds_by_ecu: dict[str, list[str]],
    ncd_backup_required: bool,
    backup_max_age_hours: float,
    find_fresh_for_ecu: Callable[[str, list[str], list[tuple[str, str]]], tuple[Path | None, list[str]]],
    alternate_ncd_backups: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Build per-ECU VO coding fallback steps and return (vo_steps, blocked_steps, warnings)."""
    vo_steps: list[dict[str, Any]] = []
    blocked: list[str] = []
    warnings: list[str] = []
    if ncd_files:
        warnings.append(
            f"Backup has complete verified NCD coverage only for {ncd_target_ecus}; missing/incomplete NCDs for {vo_eligible_ecus} — "
            + ("evaluated VO coding fallback step(s) against SafetyGate per-ECU CAFD coverage policy." if (fa_p and fa_p.exists() and eff_svt_p and eff_svt_p.exists()) else "FA/SVT unavailable for VO fallback!")
        )
    if not (fa_p is not None and fa_p.exists() and eff_svt_p is not None and eff_svt_p.exists()):
        return vo_steps, blocked, warnings

    fdl_caveat = (
        "VO coding (coding_type='fa') resets the ECU to factory FA defaults and CANNOT restore custom FDL coding changes."
    )
    next_step = start_step_num
    for ecu_addr in vo_eligible_ecus:
        ecu_norm_vo = normalize_ecu_hex(ecu_addr)
        req_strs_vo = [s.lower() for s in required_cafds_by_ecu.get(ecu_addr, [])]
        req_specs_vo = required_cafd_specs_by_ecu.get(ecu_norm_vo, [])
        alt_bdir: Path | None = None
        alt_ncds_for_ecu: list[str] = []
        if ncd_backup_required and ecu_norm_vo:
            alt_bdir, alt_ncds_for_ecu = find_fresh_for_ecu(ecu_norm_vo, req_strs_vo, req_specs_vo)
        action_name = f"restore_vo_coding_{ecu_addr}"
        miss_cafds_vo = missing_ncd_cafds_by_ecu.get(ecu_addr, [])
        vo_step: dict[str, Any] = {
            "step": next_step,
            "action": action_name,
            "tool": "esys_coding_execute",
            "restore_scope": "factory_fa_defaults_only",
            "fdl_caveat": fdl_caveat,
            "params_preview": {"vin": vin_clean, "fa_xml_path": str(fa_p), "svt_xml_path": str(eff_svt_p), "ecu_diag_hex": ecu_addr, "coding_type": "fa", "dry_run": True},
        }
        next_step += 1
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
            warnings.append(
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
                f"(max age {backup_max_age_hours}h) contains SHA-256-verified NCD(s) for all required CAFD versions on {ecu_addr}{cafd_detail}."
            )
            vo_step["required_before_execution"] = (
                f"Run vehicle_snapshot_backup(vin='{vin_clean}', include_ncds=True) before running esys_coding_execute for {ecu_addr}."
            )
            vo_step["note"] = f"{vo_step['blocker_reason']} {fdl_caveat}"
            blocked.append(action_name)
            warnings.append(f"{action_name} BLOCKED by SafetyGate policy: {vo_step['blocker_reason']} {fdl_caveat}")
        vo_steps.append(vo_step)
    return vo_steps, blocked, warnings
