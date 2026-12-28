"""Unified DTC observation aggregation and Markdown/JSON report helpers for pre-purchase audits (P1-44)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

from bmw_ai_bridge.mcp_helpers import unique_tag
from bmw_ai_bridge.safety import is_valid_vin


def build_prepurchase_dtc_observations(
    aud_scan: Any,
    *,
    airbag_grp: str,
) -> dict[str, Any]:
    """Build ONE unified DTC observation set from a vehicle scan for JSON, MCP warnings, and Markdown (P1-44).

    Distinguishes:
    - exact counts (complete FS_LESEN read),
    - lower-bound counts (`>= N` on partial reads where rows were decoded despite partial loss),
    - missing data (FS_LESEN failed with no decoded rows),
    - unparsed fault rows (marked separately).
    """
    observations: dict[str, dict[str, Any]] = {}
    dtc_counts_by_ecu: dict[str, int] = {}
    dtc_observed_counts_by_ecu: dict[str, int] = {}
    dtc_codes_by_ecu: dict[str, list[str]] = {}
    dtc_read_errors: dict[str, str] = {}
    dtc_failed_ecus: list[str] = []
    complete_ecus: list[str] = []
    partial_ecus: list[str] = []
    missing_ecus: list[str] = []
    acsm_warnings: list[str] = []

    observed_total = 0
    unparsed_total = 0

    for e in getattr(aud_scan, "ecus", []) or []:
        if not getattr(e, "responding", False):
            continue
        extra = getattr(e, "extra", None) or {}
        eff_prg = str(extra.get("eff_prg") or getattr(e, "sgbd", "") or getattr(e, "group", ""))
        grp = str(getattr(e, "group", ""))
        ecu_key = f"{grp}({eff_prg})"
        if ecu_key in observations:
            sfx = 2
            while f"{ecu_key}#{sfx}" in observations:
                sfx += 1
            ecu_key = f"{ecu_key}#{sfx}"

        decoded_codes: list[str] = []
        unparsed_codes: list[str] = []
        for f in getattr(e, "faults", []) or []:
            if not isinstance(f, dict):
                continue
            if f.get("fault_hex"):
                decoded_codes.append(str(f["fault_hex"]))
            elif f.get("unparsed_dtc"):
                raw_c = str(f.get("raw_code") or "").strip()
                unparsed_codes.append(f"UNPARSED:{raw_c}" if raw_c else "UNPARSED")

        all_codes = decoded_codes + unparsed_codes
        obs_cnt = len(all_codes)
        unp_cnt = len(unparsed_codes)
        observed_total += obs_cnt
        unparsed_total += unp_cnt

        read_ok = bool(getattr(e, "dtc_read_ok", False))
        read_err = str(getattr(e, "dtc_read_error", "") or "")
        is_partial_err = "partial" in read_err.lower()

        if read_ok:
            status = "complete"
            complete_ecus.append(ecu_key)
            dtc_counts_by_ecu[ecu_key] = obs_cnt
            dtc_observed_counts_by_ecu[ecu_key] = obs_cnt
            exact_cnt: int | None = obs_cnt
            min_cnt: int | None = obs_cnt
            display_cnt = str(obs_cnt)
            if unp_cnt > 0:
                display_cnt += f" (incl. {unp_cnt} unparsed)"
        elif obs_cnt > 0 or is_partial_err:
            status = "partial"
            partial_ecus.append(ecu_key)
            dtc_failed_ecus.append(ecu_key)
            dtc_read_errors[ecu_key] = read_err or "partial_worker_read_loss"
            dtc_observed_counts_by_ecu[ecu_key] = obs_cnt
            exact_cnt = None
            min_cnt = obs_cnt
            display_cnt = f">= {obs_cnt} (partial read)"
            if unp_cnt > 0:
                display_cnt += f" [incl. {unp_cnt} unparsed]"
        else:
            status = "missing"
            missing_ecus.append(ecu_key)
            dtc_failed_ecus.append(ecu_key)
            dtc_read_errors[ecu_key] = read_err or "FS_LESEN failed"
            exact_cnt = None
            min_cnt = None
            display_cnt = "N/A (read failed)"

        if all_codes:
            dtc_codes_by_ecu[ecu_key] = all_codes
            if grp == airbag_grp:
                qual = " from partial read" if status == "partial" else ""
                acsm_warnings.append(
                    f"ACSM/Airbag ({eff_prg}) has {'at least >= ' if status == 'partial' else ''}{obs_cnt} "
                    f"stored fault(s){qual} ({all_codes[:5]}) — inspect crash/restraint history."
                )

        observations[ecu_key] = {
            "ecu_key": ecu_key,
            "group": grp,
            "sgbd": eff_prg,
            "status": status,
            "exact_count": exact_cnt,
            "min_count": min_cnt,
            "observed_count": obs_cnt,
            "decoded_count": len(decoded_codes),
            "unparsed_count": unp_cnt,
            "codes": all_codes,
            "decoded_codes": decoded_codes,
            "unparsed_codes": unparsed_codes,
            "display_count": display_cnt,
            "error": dtc_read_errors.get(ecu_key, ""),
        }

    budget_exceeded = bool(getattr(aud_scan, "budget_exceeded", False))
    probed_ecus = int(getattr(aud_scan, "probed_ecus", 0) or 0)
    responding_ecus = int(getattr(aud_scan, "responding_ecus", 0) or 0)
    scan_status = str(getattr(aud_scan, "scan_status", "complete") or "complete")
    partial_scan_flag = bool(getattr(aud_scan, "partial_scan", False))
    dtc_scan_complete_flag = getattr(aud_scan, "dtc_scan_complete", True)
    has_scanned_read_gaps = bool(partial_ecus or missing_ecus or budget_exceeded)
    ident_incomplete = (
        partial_scan_flag
        or (scan_status != "complete")
        or (probed_ecus > 0 and responding_ecus < probed_ecus)
        or (dtc_scan_complete_flag is False)
    )
    exact_total_scanned_ecus: int | None = None if has_scanned_read_gaps else observed_total
    vehicle_is_lower_bound = bool(has_scanned_read_gaps or ident_incomplete)
    dtc_summary: dict[str, Any] = {
        "observed_total": observed_total,
        "exact_total": None if vehicle_is_lower_bound else observed_total,
        "exact_total_scanned_ecus": exact_total_scanned_ecus,
        "vehicle_lower_bound": observed_total,
        "vehicle_is_lower_bound": vehicle_is_lower_bound,
        "ident_incomplete": ident_incomplete,
        "unresponsive_required_ecus": max(0, probed_ecus - responding_ecus),
        "min_total": observed_total,
        "is_lower_bound": vehicle_is_lower_bound,
        "display_total": f">= {observed_total}" if vehicle_is_lower_bound else str(observed_total),
        "unparsed_total": unparsed_total,
        "complete_ecus": complete_ecus,
        "partial_ecus": partial_ecus,
        "missing_ecus": missing_ecus,
        "has_read_gaps": has_scanned_read_gaps,
    }

    return {
        "observations": observations,
        "dtc_summary": dtc_summary,
        "dtc_counts_by_ecu": dtc_counts_by_ecu,
        "dtc_observed_counts_by_ecu": dtc_observed_counts_by_ecu,
        "dtc_codes_by_ecu": dtc_codes_by_ecu,
        "dtc_read_errors": dtc_read_errors,
        "dtc_failed_ecus": dtc_failed_ecus,
        "acsm_warnings": acsm_warnings,
    }


def evaluate_prepurchase_dtc_verdict(
    vb: Any,
    *,
    dtc_summary: dict[str, Any],
    dtc_codes_by_ecu: dict[str, list[str]],
    dtc_counts_by_ecu: dict[str, int],
    audit_ok: bool,
    dtc_reads_ok: int,
    dtc_reads_failed: int,
    budget_exceeded: bool,
) -> None:
    """Record unified zero_stored_dtcs check on AuditVerdictBuilder from the single DTC summary (P1-44)."""
    observed_total = int(dtc_summary.get("observed_total") or 0)
    is_lower_bound = bool(dtc_summary.get("is_lower_bound"))
    unparsed_total = int(dtc_summary.get("unparsed_total") or 0)
    gaps = list(dtc_summary.get("partial_ecus") or []) + list(dtc_summary.get("missing_ecus") or [])
    if observed_total > 0:
        unp_note = f" (incl. {unparsed_total} unparsed row(s))" if unparsed_total > 0 else ""
        if is_lower_bound:
            vb.warn(
                "zero_stored_dtcs",
                f"Detected at least >= {observed_total} stored DTC(s){unp_note} across ECU(s) "
                f"({dtc_codes_by_ecu or dtc_counts_by_ecu}); incomplete/missing reads on {gaps} — "
                "inspect faults and unreadable modules before purchase.",
            )
        else:
            vb.warn(
                "zero_stored_dtcs",
                f"Detected {observed_total} stored DTC(s){unp_note} across ECU(s) "
                f"({dtc_codes_by_ecu or dtc_counts_by_ecu}); inspect faults before purchase.",
            )
    elif audit_ok and dtc_reads_ok >= 1 and dtc_reads_failed == 0 and not budget_exceeded and not is_lower_bound:
        vb.ok("zero_stored_dtcs", "0 stored DTCs across all scanned ECUs.")


def evaluate_cross_ecu_vins(
    ecu_vins: dict[str, str],
) -> tuple[dict[str, list[str]], dict[str, list[str]], list[str], list[str]]:
    """Partition cross-ECU VIN readings into full 17-char, short 7-char, and malformed lists."""
    unique_vin17: dict[str, list[str]] = {}
    unique_vin7: dict[str, list[str]] = {}
    short_vin_ecus: list[str] = []
    invalid_vin_ecus: list[str] = []
    for ecu_lbl, v_val in (ecu_vins or {}).items():
        vc = (v_val or "").strip().upper()
        if not vc or len(set(vc)) <= 1 or set(vc) <= set("0FXY* "):
            continue
        if is_valid_vin(vc):
            unique_vin17.setdefault(vc, []).append(ecu_lbl)
        elif len(vc) == 17:
            invalid_vin_ecus.append(f"{ecu_lbl}={vc}")
            continue
        elif len(vc) == 7:
            short_vin_ecus.append(f"{ecu_lbl}={vc}")
        v7 = vc[-7:] if len(vc) >= 7 else vc
        if v7 and len(set(v7)) > 1 and not set(v7) <= set("0FXY* "):
            unique_vin7.setdefault(v7, []).append(ecu_lbl)
    return unique_vin17, unique_vin7, short_vin_ecus, invalid_vin_ecus


def count_independent_vin17_sources(
    ecu_vins: dict[str, str],
    ecu_identities: dict[str, tuple[str, str] | None] | None = None,
) -> tuple[int, list[str], list[str]]:
    """Counts unique physical ECU identities that supplied a valid 17-char VIN (audit #23).

    Deduplicates aliases sharing `(real_prg, ecu_addr)` so one physical ECU cannot satisfy the
    >=2 independent VIN-source threshold. Never assumes independence when physical identity is unknown.
    Returns `(independent_count, verified_physical_ids, unknown_identity_labels)`.
    """
    verified_phys: list[str] = []
    seen_phys: set[str] = set()
    unknown_labels: list[str] = []
    for ecu_lbl, v_val in (ecu_vins or {}).items():
        vc = (v_val or "").strip().upper()
        if not vc or len(set(vc)) <= 1 or set(vc) <= set("0FXY* ") or not is_valid_vin(vc):
            continue
        if ecu_identities is None:
            if ecu_lbl not in unknown_labels:
                unknown_labels.append(ecu_lbl)
            continue
        phys = ecu_identities.get(ecu_lbl)
        if (
            isinstance(phys, tuple)
            and len(phys) == 2
            and str(phys[0] or "").strip()
            and str(phys[1] or "").strip()
        ):
            pid_str = f"{str(phys[0]).strip().lower()}@{str(phys[1]).strip().lower()}"
            if pid_str not in seen_phys:
                seen_phys.add(pid_str)
                verified_phys.append(pid_str)
        elif ecu_lbl not in unknown_labels:
            unknown_labels.append(ecu_lbl)
    independent_count = len(verified_phys) if verified_phys else (1 if unknown_labels else 0)
    return independent_count, verified_phys, unknown_labels


def build_partial_ediabas_snapshot(
    data: dict[str, Any],
    *,
    kind: str,
    missing_stages: list[str],
) -> dict[str, Any]:
    """Builds a bounded partial EDIABAS snapshot when a later optional PSdZ stage fails/returns UNKNOWN (#38)."""
    if kind == "health_report":
        faults = data.get("faults_summary")
        faults_list = list(faults)[:50] if isinstance(faults, list) else []
        return {
            "vin": data.get("vin", ""),
            "vin_verified": bool(data.get("vin_verified")),
            "voltage_v": data.get("voltage_v"),
            "rpm": data.get("rpm"),
            "architecture": data.get("architecture", ""),
            "scan_status": data.get("scan_status", "unknown"),
            "probed_ecus": data.get("probed_ecus", 0),
            "responding_ecus": data.get("responding_ecus", 0),
            "coverage_ratio": data.get("coverage_ratio", 0.0),
            "dtc_reads_ok": data.get("dtc_reads_ok", 0),
            "dtc_reads_failed": data.get("dtc_reads_failed", 0),
            "dtc_scan_complete": bool(data.get("dtc_scan_complete")),
            "fault_count": len(faults) if isinstance(faults, list) else 0,
            "faults_summary": faults_list,
            "warnings": list(data.get("warnings") or [])[:25],
            "missing_stages": list(missing_stages),
        }
    return {
        "vin": data.get("vin", ""),
        "vin_verified": bool(data.get("vin_verified")),
        "architecture": data.get("architecture", ""),
        "scan_status": data.get("scan_status", "unknown"),
        "probed_ecus": data.get("probed_ecus", 0),
        "responding_ecus": data.get("responding_ecus", 0),
        "coverage_ratio": data.get("coverage_ratio", 0.0),
        "dtc_reads_ok": data.get("dtc_reads_ok", 0),
        "dtc_reads_failed": data.get("dtc_reads_failed", 0),
        "dtc_summary": data.get("dtc_summary") or {},
        "dtc_counts_by_ecu": dict(data.get("dtc_counts_by_ecu") or {}),
        "ecu_vins": dict(data.get("ecu_vins") or {}),
        "odometer_sources": dict(data.get("odometer_sources") or {}),
        "operating_hours": data.get("operating_hours"),
        "warnings": list(data.get("warnings") or [])[:25],
        "missing_stages": list(missing_stages),
    }


def render_prepurchase_markdown(audit: dict[str, Any], vin_slug: str) -> str:
    """Render Markdown pre-purchase forensic report from the unified DTC observation set (P1-44)."""
    dtc_summary = audit.get("dtc_summary") or {}
    dtc_obs = audit.get("dtc_observations_by_ecu") or {}
    display_total = str(
        dtc_summary.get("display_total")
        if dtc_summary.get("display_total") is not None
        else sum((audit.get("dtc_counts_by_ecu") or {}).values())
    )
    unparsed_total = int(dtc_summary.get("unparsed_total") or 0)
    total_note = display_total
    if dtc_summary.get("has_read_gaps"):
        gap_cnt = len(dtc_summary.get("partial_ecus") or []) + len(dtc_summary.get("missing_ecus") or [])
        total_note += f" (lower bound — {gap_cnt} ECU(s) partial/missing)"
    elif dtc_summary.get("ident_incomplete"):
        scanned_ex = dtc_summary.get("exact_total_scanned_ecus")
        unresp = int(dtc_summary.get("unresponsive_required_ecus") or 0)
        total_note += f" (vehicle lower bound — {unresp} required ECU(s) unresponsive; scanned ECUs exact: {scanned_ex})"
    if unparsed_total > 0:
        total_note += f" [incl. {unparsed_total} unparsed]"

    dtc_rows: list[str] = []
    if dtc_obs:
        for ecu_key, obs in dtc_obs.items():
            cnt_txt = str(obs.get("display_count") or "N/A")
            codes = obs.get("codes") or []
            err = str(obs.get("error") or "")
            parts = [f"- `{ecu_key}`: {cnt_txt}"]
            if codes:
                parts.append(f"codes={codes}")
            if err:
                parts.append(f"error=`{err}`")
            dtc_rows.append(" | ".join(parts))
    else:
        for k, v in (audit.get("dtc_counts_by_ecu") or {}).items():
            dtc_rows.append(f"- `{k}`: {v}")
    if not dtc_rows:
        dtc_rows.append("- No responding ECUs scanned for DTCs.")

    md_lines = [
        f"# BMW Pre-Purchase Forensic Audit — {vin_slug}{'' if audit.get('vin_verified') else ' (VIN UNVERIFIED)'}",
        f"- **Verdict:** `{audit['verdict']}`",
        f"- **Timestamp (UTC):** {audit['created_utc']}",
        f"- **ECU Scan Status:** `{audit.get('scan_status', 'unknown')}` ({audit.get('responding_ecus', 0)}/{audit.get('probed_ecus', 0)} ECUs, coverage {float(audit.get('coverage_ratio') or 0.0):.1%})",
        f"- **Stored DTCs Total:** {total_note}",
        f"- **Odometer Sources:** {audit['odometer_sources'] or 'N/A'}",
        f"- **Engine Operating Hours:** {audit['operating_hours']} h | **Implied Avg Speed:** {audit['implied_avg_speed_kmh']} km/h",
        f"- **Cross-ECU VINs:** {audit['ecu_vins'] or 'N/A'}",
        "",
        "## Red Flags",
        *(f"- **RED FLAG:** {rf}" for rf in (audit.get("red_flags") or ["None detected."])),
        "",
        "## Warnings",
        *(f"- {w}" for w in (audit.get("warnings") or ["None."])),
        "",
        "## DTC Counts by ECU",
        *dtc_rows,
    ]
    return "\n".join(md_lines) + "\n"


def export_prepurchase_reports(
    audit: dict[str, Any],
    *,
    exports_dir: Path,
    vin_slug: str,
    json_serializer: Callable[[Any], str],
) -> dict[str, str]:
    """Write JSON and Markdown pre-purchase reports and return per-format export status."""
    aud_export_status: dict[str, str] = {}
    try:
        exports_dir.mkdir(parents=True, exist_ok=True)
    except OSError as mk_exc:
        audit.setdefault("warnings", []).append(f"Exports directory creation failed: {mk_exc}")
    tag = unique_tag()
    json_p = exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.json"
    md_p = exports_dir / f"pre_purchase_audit_{vin_slug}_{tag}.md"
    try:
        json_p.write_text(json_serializer(audit), encoding="utf-8")
        audit["export_json_path"] = str(json_p)
        aud_export_status["json"] = "ok"
    except OSError as j_exc:
        aud_export_status["json"] = f"error: {j_exc}"
        audit.setdefault("warnings", []).append(f"Pre-purchase JSON export failed: {j_exc}")
    md_content = render_prepurchase_markdown(audit, vin_slug)
    try:
        md_p.write_text(md_content, encoding="utf-8")
        audit["export_md_path"] = str(md_p)
        aud_export_status["markdown"] = "ok"
    except OSError as md_exc:
        aud_export_status["markdown"] = f"error: {md_exc}"
        audit.setdefault("warnings", []).append(f"Pre-purchase Markdown export failed: {md_exc}")
    audit["export_status"] = aud_export_status
    return aud_export_status
