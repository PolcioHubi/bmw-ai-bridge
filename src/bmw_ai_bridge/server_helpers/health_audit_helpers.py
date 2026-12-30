"""Pure helper functions for vehicle health reports and pre-purchase forensic audits."""

from __future__ import annotations

from dataclasses import dataclass
import math
import re
from typing import Any, Callable, Literal

from ..bmw_dictionaries import lookup_ecu_description
from ..diagnostics.powertrain import assess_powertrain_coverage
from ..mcp_helpers import (
    err_response,
    extract_first_value,
    extract_numeric_value,
    parse_finite_float,
)
from ..measurement_policy import merge_engine_banks
from ..presets import (
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
    UNIVERSAL_SCAN_GROUPS,
)
from ..safety import (
    is_valid_vin,
    normalize_ecu_hex,
)
from ..telemetry_completeness import assess_ediabas_telemetry_completeness
from .prepurchase_helpers import (
    count_independent_vin17_sources,
    evaluate_prepurchase_dtc_verdict,
)
from ..vin_policy import document_vin_matches, vins_agree, vins_conflict
from .vin_telemetry import _normalize_ecu_vin


def resolve_health_report_scan_targets(sm: str, arch: str) -> tuple[list[str], str]:
    """Resolve EDIABAS scan targets and effective architecture for a given scan_mode."""
    if sm == "f48_prg":
        return list(F48_UKL2_PRGS), "BN2020_F_G_I"
    if sm == "f48_groups":
        return list(F48_UKL2_GROUPS), "BN2020_F_G_I"
    if sm == "eseries":
        return list(UNIVERSAL_SCAN_GROUPS["BN2000_E_SERIES"]), "BN2000_E_SERIES"
    if sm == "motorrad":
        return list(UNIVERSAL_SCAN_GROUPS["MOTORRAD"]), "MOTORRAD"
    return list(UNIVERSAL_SCAN_GROUPS.get(arch, UNIVERSAL_SCAN_GROUPS["BN2020"])), arch


def build_health_report_voltage_probes(
    gw_grp: str,
    gw_candidates: list[str],
    motor_grp: str,
    is_eseries: bool,
) -> list[tuple[str, str, str]]:
    """Build ordered (sgbd, job, args) voltage probe list for vehicle_health_report."""
    volt_probes: list[tuple[str, str, str]] = []
    for cand_gw in [gw_grp] + [g for g in gw_candidates if g != gw_grp]:
        volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30L1"))
        volt_probes.append((cand_gw, "STATUS_LESEN", "ARG;SPANNUNG_KLEMMEN"))
    volt_probes += [
        (motor_grp, "STATUS_MESSWERTE_IBS", ""),
        (motor_grp, "STATUS_UBATT", ""),
        ("g_sme", "STATUS_LESEN", "ARG;SPANNUNG_KLEMME_30"),
    ]
    if is_eseries:
        volt_probes += [
            ("d_kombi", "STATUS_KLEMMENSPANNUNG", ""),
            ("d_kombi", "STATUS_BATTERIESPANNUNG", ""),
        ]
    return volt_probes


def merge_dual_dme_rpm_detailed(
    rpm: float | None,
    rpm1_measured_mono: float | None,
    rpm2: float | None,
    rpm2_measured_mono: float | None,
    *,
    rpm1_conflict: str | None = None,
    rpm2_conflict: str | None = None,
) -> tuple[float | None, float | None, str | None]:
    """Reconcile Bank 1 and Bank 2 DME RPM readings, preserving explicit `rpm_conflict` and oldest timestamp (#07)."""
    return merge_engine_banks(
        rpm, rpm1_measured_mono, rpm2, rpm2_measured_mono, conflict1=rpm1_conflict, conflict2=rpm2_conflict
    )


def merge_dual_dme_rpm(
    rpm: float | None,
    rpm1_measured_mono: float | None,
    rpm2: float | None,
    rpm2_measured_mono: float | None,
) -> tuple[float | None, float | None]:
    """Reconcile Bank 1 and Bank 2 DME RPM readings using conservative oldest timestamp."""
    out_rpm, out_mono, _conf = merge_dual_dme_rpm_detailed(rpm, rpm1_measured_mono, rpm2, rpm2_measured_mono)
    return out_rpm, out_mono


def build_ecu_info_record(
    sgbd: str,
    real_prg: str,
    ident: dict[str, Any],
    ecu_addr_val: Any,
    ecu_addr_present: bool,
    ser_val: str,
) -> dict[str, Any]:
    """Construct per-ECU serial / HW / SW identification record from EDIABAS IDENT."""
    ecu_desc_info = lookup_ecu_description(ecu_addr_val, real_prg or sgbd) if ecu_addr_present else None
    return {
        "sgbd": real_prg or sgbd,
        "group": sgbd,
        "diag_hex": ecu_desc_info["diag_hex"] if ecu_desc_info else (str(ecu_addr_val).strip() if ecu_addr_present else None),
        "description": ecu_desc_info["name"] if ecu_desc_info else None,
        "serial_number": ser_val or None,
        "part_number": extract_first_value(ident, ("ID_BMW_NR", "ID_ZB_NR", "BMW_NR", "PART_NUMBER")),
        "hw_version": extract_first_value(ident, ("ID_HW_NR", "HW_NR", "HARDWARE_VERSION")),
        "sw_version": extract_first_value(ident, ("ID_SW_NR_MCV", "ID_SW_NR_FSV", "SW_NR", "SOFTWARE_VERSION")),
        "coding_index": extract_first_value(ident, ("ID_COD_INDEX", "COD_INDEX")),
        "diag_index": extract_first_value(ident, ("ID_DIAG_INDEX", "DIAG_INDEX")),
        "manufacturing_date": extract_first_value(ident, ("ID_DATUM", "DATUM", "PROD_DATUM")),
        "supplier": extract_first_value(ident, ("ID_LIEF_TEXT", "LIEF_TEXT", "ID_LIEF_NR")),
    }


def build_health_report_ecu_entries(hr_scan: Any) -> list[dict[str, Any]]:
    """Build report['ecus'] summary entries from an EdiabasScanner scan result."""
    entries: list[dict[str, Any]] = []
    for e in hr_scan.ecus:
        if not e.responding:
            entries.append({"sgbd": e.group, "responding": False})
        elif not e.dtc_read_ok:
            ecu_info_rec = e.extra.get("ecu_info")
            entries.append({
                "sgbd": e.sgbd,
                "group": e.group,
                "responding": True,
                "dtc_read_ok": False,
                "dtc_read_error": e.dtc_read_error or "FS_LESEN failed",
                "fault_count": None,
                **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
            })
        else:
            ecu_info_rec = e.extra.get("ecu_info")
            entries.append({
                "sgbd": e.sgbd,
                "group": e.group,
                "responding": True,
                "dtc_read_ok": True,
                "fault_count": len(e.faults),
                **({"ecu_info": ecu_info_rec} if ecu_info_rec is not None else {}),
            })
    return entries


def evaluate_health_report_vin_consistency(
    *,
    hr_ecu_vins: dict[str, str],
    req_hr_vin_hint: str,
    disc_hr_vin: str,
    verified_hr_vin: str,
    eff_ip: str,
    report: dict[str, Any],
) -> tuple[bool, bool, str | None]:
    """Validate cross-ECU, discovery, and caller-hint VIN consistency for vehicle_health_report.

    Returns ``(hr_vin_mismatch, should_clear_arbiter_ctx, err_json_or_none)``.
    """
    hr_unique_vins: dict[str, list[str]] = {}
    for ecu_v_k, ecu_v_val in hr_ecu_vins.items():
        hr_unique_vins.setdefault(ecu_v_val, []).append(ecu_v_k)
    # Unverified readings count as well: one of them can prove another car although it cannot prove this one.
    hr_seen_vins = [v for v in (verified_hr_vin, *hr_unique_vins) if v]
    hr_vin_mismatch = vins_conflict(hr_seen_vins)
    should_clear = False
    if hr_ecu_vins:
        report["ecu_vins"] = hr_ecu_vins
    if hr_vin_mismatch:
        should_clear = True
        report["ok"] = False
        report["vin"] = ""
        report["vin_verified"] = False
        report["vin_mismatch"] = True
        report["conflicting_vins"] = hr_unique_vins
        report["vin_source"] = "conflicting_ecus"
        report["warnings"].append(
            f"CROSS-ECU VIN MISMATCH detected during health report: {hr_unique_vins}. Vehicle identity is NOT verified."
        )
        if req_hr_vin_hint:
            if not any(vins_agree(req_hr_vin_hint, uv) for uv in hr_unique_vins):
                return (
                    hr_vin_mismatch,
                    True,
                    err_response(
                        "ERR_VIN_MISMATCH",
                        f"Health report cross-ECU VINs {sorted(hr_unique_vins)} do NOT match requested vin_hint '{req_hr_vin_hint}'.",
                        extra={"requested_vin_hint": req_hr_vin_hint, "conflicting_vins": hr_unique_vins, "enet_ip": eff_ip},
                    ),
                )
    if is_valid_vin(disc_hr_vin) and not hr_vin_mismatch and vins_conflict([disc_hr_vin, *hr_seen_vins]):
        return (
            hr_vin_mismatch,
            True,
            err_response(
                "ERR_VIN_MISMATCH",
                f"Health report ENET discovery VIN '{disc_hr_vin}' does NOT match "
                + (f"ECU-verified VIN '{verified_hr_vin}'." if verified_hr_vin else f"the VINs seen on the ECUs {hr_seen_vins}."),
                extra={"discovered_vin": disc_hr_vin, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
            ),
        )
    if req_hr_vin_hint and not hr_vin_mismatch and any(not vins_agree(req_hr_vin_hint, v) for v in hr_seen_vins):
        return (
            hr_vin_mismatch,
            True,
            err_response(
                "ERR_VIN_MISMATCH",
                f"Health report target VIN '{verified_hr_vin or hr_seen_vins[0]}' does NOT match requested vin_hint '{req_hr_vin_hint}'.",
                extra={"requested_vin_hint": req_hr_vin_hint, "actual_vehicle_vin": verified_hr_vin, "enet_ip": eff_ip},
            ),
        )
    if req_hr_vin_hint and not verified_hr_vin:
        report["vin_verified"] = False
        report["vin_source"] = "unverified_hint"
        report["warnings"].append(
            f"Vehicle VIN was NOT verified by any responding ECU; caller-supplied vin_hint '{req_hr_vin_hint}' is UNVERIFIED and not attributed as vehicle VIN."
        )
    return hr_vin_mismatch, should_clear, None


def render_health_report_markdown(
    report: dict[str, Any],
    *,
    interface: str,
    eff_ip: str,
    targets_count: int,
) -> str:
    """Render Markdown summary for vehicle_health_report."""
    vin_display = (
        report["vin"]
        if report.get("vin_verified") and report.get("vin")
        else (f"UNVERIFIED (hint: {report['vin_hint']})" if report.get("vin_hint") else "UNKNOWN_VIN")
    )
    md_lines = [
        f"# BMW Vehicle Health Report — {vin_display}",
        f"- **Timestamp (UTC):** {report['created_utc']}",
        f"- **VIN Verified by ECU:** `{report.get('vin_verified', False)}` (`{report.get('vin_source', 'none')}`)",
        f"- **Interface / IP:** `{interface}` / `{eff_ip or 'auto'}`",
        f"- **KL30 Voltage:** {report.get('voltage_v')} V | **Engine RPM:** {report.get('rpm')}",
        f"- **Scan Status:** `{report.get('scan_status', 'unknown')}` (coverage: {float(report.get('coverage_ratio') or 0.0):.1%}, complete: `{report.get('dtc_scan_complete', False)}`)",
        f"- **Responding ECUs:** {report.get('responding_ecus', 0)} / {report.get('probed_ecus', targets_count)} | **DTC Reads OK / Failed:** {report.get('dtc_reads_ok', 0)} / {report.get('dtc_reads_failed', 0)}",
        f"- **Total Faults Found:** {len(report['faults_summary'])}",
        "",
        "## Active / Stored Faults (DTCs)",
    ]
    if not report["faults_summary"]:
        if report.get("dtc_reads_ok", 0) == 0:
            md_lines.append("- DTC scan FAILED on all responding ECUs — fault status UNKNOWN (do NOT assume zero faults).")
        elif report.get("dtc_reads_failed", 0) > 0:
            md_lines.append(
                f"- No faults recorded on {report['dtc_reads_ok']} ECU(s), BUT FS_LESEN failed on {report['dtc_reads_failed']} ECU(s): {report.get('dtc_failed_ecus')} (INCOMPLETE scan)."
            )
        elif not report.get("dtc_scan_complete"):
            md_lines.append(
                f"- No faults recorded on {report['dtc_reads_ok']} scanned ECU(s), BUT scan was INCOMPLETE (`scan_status={report.get('scan_status')}`); unprobed ECUs could still hold faults."
            )
        else:
            md_lines.append("- No faults recorded across responding ECUs.")
    else:
        for f in report["faults_summary"]:
            kb_titles = "; ".join(
                f"{k['title']}{' [model filter relaxed]' if k.get('model_filter_relaxed') else ''}"
                for k in (f.get("ista_kb_top") or [])
                if isinstance(k, dict) and k.get("title")
            )
            if (f.get("ista_kb_status") or {}).get("partial"):
                kb_titles = f"{kb_titles or 'n/a'} (KB lookup incomplete)"
            code_disp = (
                f"UNPARSED({f.get('raw_code') or 'unknown'})"
                if f.get("unparsed_dtc")
                else f"0x{f.get('fault_hex') or ''}"
            )
            md_lines.append(f"- **`{f.get('sgbd', '')}` `{code_disp}`**: {f.get('ecu_text', '')} ({f.get('status', '')}) — ISTA KB: {kb_titles or 'n/a'}")
        if report.get("dtc_reads_failed", 0) > 0:
            md_lines.append(f"- **WARNING:** FS_LESEN failed on {report['dtc_reads_failed']} additional ECU(s): {report.get('dtc_failed_ecus')}.")
        # Always disclose partial/incomplete ECU scan in Markdown even when DTCs were found (#579)
        if report.get("partial_scan") or not report.get("dtc_scan_complete") or report.get("scan_status") != "complete":
            md_lines.append(
                f"- **WARNING (INCOMPLETE SCAN):** `scan_status={report.get('scan_status')}`, "
                f"responding={report.get('responding_ecus', 0)}/{report.get('probed_ecus', targets_count)} "
                f"(coverage={float(report.get('coverage_ratio') or 0.0):.1%}); non-responding/unprobed ECUs could still hold faults."
            )
    if report.get("warnings"):
        md_lines.extend(["", "## Warnings"])
        for w_item in report["warnings"]:
            md_lines.append(f"- **WARNING:** {w_item}")
    return "\n".join(md_lines) + "\n"


def _measurements(sets: Any) -> list[tuple[str, float, str]]:
    """Pair numeric signals only with units belonging to the same field and row."""
    readings: list[tuple[str, float, str]] = []
    if not isinstance(sets, list):
        return readings
    for row in sets:
        if not isinstance(row, dict):
            continue
        fields = {str(k).upper(): v for k, v in row.items()}
        for name, raw in fields.items():
            if name.endswith(("_TEXT", "_UNIT", "_EINH", "_STATUS", "_INFO", "_ID", "_NAME", "_BEZ")) or isinstance(raw, bool):
                continue
            value = parse_finite_float(raw)
            if value is None:
                continue
            base = re.sub(r"_(?:WERT|VALUE|VAL)$", "", name)
            units = {str(fields[key]).strip().lower() for key in
                     (base + "_EINH", base + "_UNIT", name + "_EINH", name + "_UNIT") if fields.get(key)}
            if len(units) <= 1:
                readings.append((base, value, next(iter(units), "")))
    return readings


# Result names as they appear in BMW's own SGBDs (bdc/bcp history, sme* state of health and isolation), without `_WERT`.
_HISTORY_COUNT_RE = re.compile(r"STAT_ANZAHL_ERGEBNISSAETZE|STAT_IBS_USFG_HAEUFIGKEITSZAEHLER")
_SOH_RE = re.compile(
    r"(?:STAT_)?(?:HV_)?(?:SOH|ALTERUNG_(?:EL_)?KAPAZITAET)(?:_TS|_HVS)?|STAT_ALTERUNG_KAPA_(?:MIN|MEAN|MAX)_HVS"
)
_ISOLATION_RE = re.compile(
    r"(?:STAT_)?(?:HV_)?(?:ISO|ISOLATION(?:SWIDERSTAND)?|ISOLIERWIDERSTAND)(?:_G2X)?"
    r"|STAT_ISOWIDERSTAND(?:_EXT_TRG|_EXT_STD|_INT|_INTERN|_GESAMT)?"
)


def battery_history_count(sets: Any) -> float:
    """Highest number of recorded battery pre-damage events (0 when none was reported)."""
    return max((v for name, v, _ in _measurements(sets) if _HISTORY_COUNT_RE.fullmatch(name)), default=0.0)


def has_battery_measurement(sets: Any, probe: str) -> bool:
    """Require a numeric value for the requested diagnostic channel."""
    for name, value, unit in _measurements(sets):
        if value < 0:
            continue
        if probe == "soh" and _SOH_RE.fullmatch(name):
            if value <= 100 and unit in ("", "%", "percent", "prozent"):
                return True
        if probe == "isolation" and _ISOLATION_RE.fullmatch(name):
            if unit in ("", "ohm", "kohm", "mohm", "ω", "kω", "mω"):
                return True
        if probe == "history" and (
            "VORSCHAEDIGUNG" in name or "TIEFENTLADUNG" in name or name == "STAT_BATT_HIST" or _HISTORY_COUNT_RE.fullmatch(name)
        ):
            return True
    return False


def has_ediabas_data_payload(sets_obj: Any) -> bool:
    """Return True only if EDIABAS sets contain at least one non-header/non-metadata/non-telegram data field."""
    if not isinstance(sets_obj, list) or not sets_obj:
        return False
    header_only_keys = {
        "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT",
    }
    meta_suffixes = ("_EINH", "_UNIT", "_INFO", "_NAME", "_BEZ", "_VERSION")
    data_rows = sets_obj[1:] if len(sets_obj) > 1 else sets_obj
    for row in data_rows:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.startswith("_") or ku in header_only_keys or ku.endswith(meta_suffixes):
                continue
            if v not in (None, ""):
                return True
    return False


EdrSlotState = Literal["populated", "confirmed_empty", "unknown"]

_EDR_HEADER_ONLY_KEYS: frozenset[str] = frozenset({
    "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SGBD_VERSION", "ORIGIN", "ID", "TABELLE", "SAETZE", "SET", "OBJECT",
})
_EDR_META_SUFFIXES: tuple[str, ...] = ("_EINH", "_INFO", "_TEXT", "_UNIT", "_NAME", "_BEZ", "_ID", "_VERSION")


@dataclass(frozen=True)
class EdrSlotClassification:
    """Single 3-state ACSM EDR slot classification (#38): populated / confirmed_empty / unknown."""

    state: EdrSlotState
    reason: str = ""
    partial_read: bool = False


def classify_edr_slot(edr_res: Any, *, assess: Any | None = None) -> EdrSlotClassification:
    """Classify an ACSM EDR slot into 'populated', 'confirmed_empty', or 'unknown' (#38).

    - 'populated': any non-metadata data field carries non-zero/non-0xFF crash data (preserved even on partial read).
    - 'confirmed_empty': complete trusted read AND at least one recognized numeric/hex empty sentinel AND no unrecognized fields.
    - 'unknown': failed/incomplete read, empty/header-only/metadata-only (_TEXT/_ID) payload, or unrecognized text/type.
    """
    eff_assess = assess if assess is not None else assess_ediabas_telemetry_completeness(edr_res)
    sets_obj = edr_res.get("sets") if isinstance(edr_res, dict) else (edr_res if isinstance(edr_res, list) else None)
    data_rows: list[Any] = (
        sets_obj[1:]
        if isinstance(sets_obj, list) and len(sets_obj) > 1
        else (sets_obj if isinstance(sets_obj, list) else [])
    )
    recognized_empty_fields = 0
    unrecognized_fields: list[str] = []
    for row in data_rows:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.startswith("_") or ku in _EDR_HEADER_ONLY_KEYS or ku.endswith(_EDR_META_SUFFIXES):
                continue
            if v in (None, ""):
                continue
            if isinstance(v, bool):
                unrecognized_fields.append(str(k))
                continue
            if isinstance(v, (int, float)):
                if not math.isfinite(float(v)):
                    unrecognized_fields.append(str(k))
                    continue
                if v not in (0, 255, 65535, 0xFFFFFFFF):
                    return EdrSlotClassification(
                        state="populated",
                        reason=(str(eff_assess.reason or "") if not eff_assess.trusted else ""),
                        partial_read=not eff_assess.trusted,
                    )
                recognized_empty_fields += 1
                continue
            if isinstance(v, str):
                s_v = v.strip()
                if not s_v:
                    continue
                if not re.fullmatch(r"(?:0[xX])?[0-9A-Fa-f]+(?:[\s:,-]+(?:0[xX])?[0-9A-Fa-f]+)*", s_v):
                    unrecognized_fields.append(str(k))
                    continue
                raw_toks = [t for t in re.split(r"[\s:,-]+", s_v) if t]
                is_empty_hex = True
                for tok in raw_toks:
                    t_hx = tok[2:] if tok.lower().startswith("0x") else tok
                    if not t_hx:
                        continue
                    if len(t_hx) % 2 == 1:
                        t_hx = "0" + t_hx
                    if not all(t_hx[i : i + 2].upper() in ("00", "FF") for i in range(0, len(t_hx), 2)):
                        is_empty_hex = False
                        break
                if not is_empty_hex:
                    return EdrSlotClassification(
                        state="populated",
                        reason=(str(eff_assess.reason or "") if not eff_assess.trusted else ""),
                        partial_read=not eff_assess.trusted,
                    )
                recognized_empty_fields += 1
                continue
            unrecognized_fields.append(str(k))

    if not eff_assess.trusted:
        err_msg = (
            str(eff_assess.reason or "")
            or (str(edr_res.get("error_text") or edr_res.get("error") or "") if isinstance(edr_res, dict) else "")
            or "incomplete or failed EDR read"
        )
        return EdrSlotClassification(state="unknown", reason=err_msg, partial_read=True)
    if unrecognized_fields:
        return EdrSlotClassification(
            state="unknown",
            reason=f"unrecognized EDR payload format in field(s): {unrecognized_fields}",
        )
    if recognized_empty_fields > 0:
        return EdrSlotClassification(state="confirmed_empty")
    return EdrSlotClassification(state="unknown", reason="empty or metadata-only EDR payload")


def is_populated_edr(sets_obj: Any) -> bool:
    """Return True when an ACSM EDR slot carries non-zero/non-0xFF crash data (strictly ignoring raw _REQUEST/_RESPONSE telegrams)."""
    if not isinstance(sets_obj, list):
        return False
    return classify_edr_slot({"ok": True, "sets": sets_obj}).state == "populated"


def is_acsm_edr_supported_prg(ab_prg: str, airbag_grp: str) -> bool:
    """Return True if the airbag PRG supports STATUS_EDR_READ_PUBLIC_DATA_1/2."""
    return ab_prg in ("", airbag_grp.lower()) or bool(re.match(r"^acsm(?:4i|[56](?:$|\D))", ab_prg))


def resolve_hv_battery_probe_args(sme_prg: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return ordered (soh_args, iso_args) EDIABAS STATUS_LESEN arguments for an EV/PHEV SME PRG."""
    sme_low = sme_prg.lower()
    if sme_low == "sme_i1":
        return (
            ("ARG;ALTERUNG_KAPAZITAET_TS", "ARG;ALTERUNG_KAPAZITAET"),
            ("ARG;ISOLATION", "ARG;ISOLATIONSWIDERSTAND"),
        )
    if sme_low.startswith("hvs"):
        return (
            ("ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_EL_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET"),
            ("ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATION"),
        )
    return (
        ("ARG;ALTERUNG_KAPAZITAET", "ARG;ALTERUNG_KAPAZITAET_HVS", "ARG;ALTERUNG_KAPAZITAET_TS"),
        ("ARG;ISOLATIONSWIDERSTAND", "ARG;ISOLATIONSWIDERSTAND_G2X", "ARG;ISOLATION"),
    )


def read_gearbox_odometer(
    run_job: Callable[[str, dict[str, Any]], dict[str, Any]],
    egs_prg: str,
    transport: dict[str, Any],
    audit: dict[str, Any],
    vb: Any,
) -> None:
    """Reads the odometer copy of the gearbox and says so when there is none, because it is one of few independent sources.

    The argument is KILOMETERSTAND_WERT on the F-series boxes (GSB231, GS100A, GKEB23) and KILOMETERSTAND on the later ones
    (GSZFB1, GSZF04). An SGBD without the argument refuses the job before anything is sent.
    """
    reason = ""
    loss = ""
    for arg in ("KILOMETERSTAND_WERT", "KILOMETERSTAND"):
        res = run_job("egs_km", {"sgbd": egs_prg, "job": "STATUS_LESEN", "args": f"ARG;{arg}", **transport})
        assess = assess_ediabas_telemetry_completeness(res)
        km = extract_numeric_value(res, ("KILOMETER", "KM", "WEGSTRECKE", "WERT"))
        plausible = km is not None and 0 < km < 2_000_000
        if assess.trusted and plausible:
            audit["odometer_sources"]["egs_zf8hp_km"] = km
            return
        reason = f"implausible value {km}" if assess.trusted else str(res.get("job_status") or res.get("error_text") or assess.reason)
        if assess.has_data_loss:
            loss = assess.reason
            if plausible:
                audit.setdefault("untrusted_partial_odometer_sources", {})["egs_zf8hp_km"] = km
    if loss:
        audit.setdefault("incomplete_reads", {})["egs_zf8hp_km"] = f"{egs_prg}: {loss}"
    vb.unavailable(
        "gearbox_odometer",
        f"The gearbox ({egs_prg}) gave no usable odometer reading ({loss or reason}); its mileage was NOT compared with the other ECUs.",
        required_for_pass=False,
    )


def parse_dde_operating_hours(
    op_h: dict[str, Any],
    m_prg: str,
    audit: dict[str, Any],
    vb: Any,
) -> None:
    """Parse Diesel DDE STATUS_BETRIEBSSTUNDENZAEHLER result with strict completeness & unit verification (#36)."""
    op_assess = assess_ediabas_telemetry_completeness(op_h)
    hours = [(v, unit) for name, v, unit in _measurements(op_h.get("sets"))
             if "BETRIEBSSTUNDEN" in name or name in {"STUNDEN", "BETRIEBSZEIT"}]
    hrs_v, unit_raw = hours[0] if len(set(hours)) == 1 else (None, "")
    if not op_assess.trusted or hrs_v is None or hrs_v <= 0:
        reason_detail = f" ({op_assess.reason})" if op_assess.reason else ""
        if op_assess.has_data_loss:
            audit.setdefault("incomplete_reads", {})["dde_operating_hours"] = f"{m_prg}: {op_assess.reason}"
        vb.unavailable(
            "dde_operating_hours",
            f"Diesel DDE ({m_prg}) operating hours (STATUS_BETRIEBSSTUNDENZAEHLER) read was incomplete or returned no trusted positive value{reason_detail}; "
            "mileage-vs-hours plausibility check could NOT be verified.",
        )
        return
    if unit_raw in ("s", "sec", "sec.", "sek", "sek.", "sekunden", "seconds"):
        audit["operating_hours"] = round(hrs_v / 3600.0, 1)
        vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
    elif unit_raw in ("min", "min.", "minuten", "minutes"):
        audit["operating_hours"] = round(hrs_v / 60.0, 1)
        vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
    elif unit_raw in ("h", "std", "std.", "stunden", "hours"):
        audit["operating_hours"] = round(hrs_v, 1)
        vb.ok("dde_operating_hours", f"DDE operating hours: {audit['operating_hours']} h.")
    else:
        audit["operating_hours_raw"] = hrs_v
        audit["operating_hours_unit"] = unit_raw or "unknown"
        vb.unavailable(
            "dde_operating_hours",
            f"DDE ({m_prg}) returned operating time raw={hrs_v} without a recognized unit ('{unit_raw or 'missing'}'); "
            "skipping operating_hours conversion to avoid seconds/hours misinterpretation.",
        )


# Reads of live_ecu_health that the audit does not use and that many cars cannot answer. All other read errors, also
# unknown ones, keep the audit from PASS.
_OPTIONAL_PSDZ_READS = frozenset({
    "bat_haf_switch1", "bat_haf_switch1_failures", "msm_status", "secoc_state", "secoc_state_failures",
})


def evaluate_psdz_forensics_result(
    ph: dict[str, Any],
    *,
    audit: dict[str, Any],
    vb: Any,
    motor_grp: str,
    discovered_prgs: dict[str, str],
) -> None:
    """Evaluate a successful PSdZ live_ecu_health response into odometer_sources and AuditVerdictBuilder."""
    raw_ph_errs = ph.get("errors")
    ph_errs: dict[str, Any] = raw_ph_errs if isinstance(raw_ph_errs, dict) else {}
    odo = ph.get("odometer")
    has_odo = isinstance(odo, dict) and odo.get("ok") is not False and not odo.get("error") and any(
        type(odo.get(k)) in (int, float) and 0 <= odo[k] < 2_000_000 for k in ("ram_km", "eeprom_km", "kombi_display_km")
    )
    blocking_errs = {k: v for k, v in ph_errs.items() if k not in _OPTIONAL_PSDZ_READS}
    if blocking_errs or (ph.get("partial_errors") and not ph_errs) or not has_odo:
        vb.unavailable(
            "psdz_forensics_complete",
            f"PSdZ live forensics reported partial_errors={ph.get('partial_errors')} ({blocking_errs or 'sub-read failure'}); "
            "GWSZ odometer, VCM backup VIN, or ECU programming counters could NOT be completely verified.",
        )
    elif ph_errs:
        vb.ok(
            "psdz_forensics_complete",
            f"PSdZ live forensics read everything this audit needs. Optional reads that failed: {', '.join(sorted(ph_errs))}.",
        )
    else:
        vb.ok("psdz_forensics_complete", "PSdZ live forensics completed without partial errors.")
    odo = ph.get("odometer") or {}
    odo_err = (odo.get("error") if isinstance(odo, dict) else None) or ph_errs.get("odometer")
    if odo_err or not has_odo:
        vb.unavailable(
            "psdz_gwsz_odometer",
            f"PSdZ GWSZ odometer read failed ({odo_err or 'read failed'}); odometer cross-check is incomplete.",
        )
    for k in ("ram_km", "eeprom_km", "kombi_display_km"):
        if (
            isinstance(odo, dict)
            and isinstance(odo.get(k), (int, float))
            and not isinstance(odo.get(k), bool)
            and math.isfinite(float(odo[k]))
            and 0 < odo[k] < 2_000_000
        ):
            audit["odometer_sources"][f"gwsz_{k}"] = odo[k]
    if (
        isinstance(odo, dict)
        and isinstance(odo.get("eeprom_km"), (int, float))
        and not isinstance(odo.get("eeprom_km"), bool)
        and isinstance(odo.get("kombi_display_km"), (int, float))
        and not isinstance(odo.get("kombi_display_km"), bool)
        and math.isfinite(float(odo["eeprom_km"]))
        and math.isfinite(float(odo["kombi_display_km"]))
        and 0 < odo["eeprom_km"] < 2_000_000
        and 0 < odo["kombi_display_km"] < 2_000_000
    ):
        if abs(odo["eeprom_km"] - odo["kombi_display_km"]) > 500:
            vb.fail(
                "psdz_gwsz_kombi_match",
                f"ODOMETER DISCREPANCY: GWSZ EEPROM ({odo['eeprom_km']} km) vs KOMBI display ({odo['kombi_display_km']} km)!",
            )
    vcm_bkp_obj = ph.get("vcm_backup")
    vcm_bkp_vin = _normalize_ecu_vin(vcm_bkp_obj.get("vin")) if isinstance(vcm_bkp_obj, dict) else ""
    vcm_bkp_err = (vcm_bkp_obj.get("error") if isinstance(vcm_bkp_obj, dict) else None) or ph_errs.get("vcm_backup_vin") or ph_errs.get("vcm_backup")
    if not isinstance(vcm_bkp_obj, dict) or vcm_bkp_obj.get("ok") is False or vcm_bkp_err or not vcm_bkp_vin:
        vb.unavailable(
            "psdz_vcm_backup_vin",
            f"PSdZ VCM Backup VIN missing or read failed ({vcm_bkp_err or 'empty vcm_backup'}); VCM backup VIN could NOT be verified.",
        )
    elif audit["vin"]:
        if not document_vin_matches(vcm_bkp_vin, audit["vin"]):
            vb.fail("psdz_vcm_backup_vin", f"VCM BACKUP VIN MISMATCH: Backup={vcm_bkp_vin} vs Vehicle={audit['vin']}")
        elif is_valid_vin(audit["vin"]) and not is_valid_vin(vcm_bkp_vin):
            vb.unavailable(
                "psdz_vcm_backup_vin",
                f"PSdZ VCM Backup returned only partial/non-17-char VIN '{vcm_bkp_vin}' instead of full 17-char VIN '{audit['vin']}'; "
                "full VCM backup VIN prefix could NOT be verified.",
            )
        else:
            vb.ok("psdz_vcm_backup_vin", f"VCM Backup VIN matches vehicle ({vcm_bkp_vin}).")
    else:
        vb.unavailable("psdz_vcm_backup_vin", "Vehicle VIN unavailable to cross-check against VCM Backup VIN.")
    # The FA in the backup has its own VIN, which can name another car although the VIN entry was corrected.
    vcm_bkp_fa = vcm_bkp_obj.get("fa") if isinstance(vcm_bkp_obj, dict) else None
    vcm_bkp_fa_vin = _normalize_ecu_vin(vcm_bkp_fa.get("vin")) if isinstance(vcm_bkp_fa, dict) else ""
    if audit["vin"] and is_valid_vin(vcm_bkp_fa_vin) and not document_vin_matches(vcm_bkp_fa_vin, audit["vin"]):
        vb.fail("psdz_vcm_backup_fa_vin", f"VCM BACKUP FA VIN MISMATCH: Backup FA={vcm_bkp_fa_vin} vs Vehicle={audit['vin']}")

    ecu_ctx_raw = ph.get("ecu_context")
    ecu_ctx_err = ph.get("ecu_context_error") or ph_errs.get("ecu_context")
    if ecu_ctx_err or not isinstance(ecu_ctx_raw, list) or len(ecu_ctx_raw) == 0:
        vb.unavailable(
            "psdz_ecu_flash_counters",
            f"PSdZ ECU programming counter read failed or returned empty ecu_context ({ecu_ctx_err or 'empty ecu_context'}); flash cycle counts could NOT be verified.",
        )
    else:
        # Expect the DMEs this car must have, not only those the EDIABAS scan happened to reach: otherwise a silent
        # DME would also excuse its missing flash counter. Only a confirmed BEV has none.
        powertrain = audit.get("powertrain") or {}
        missing_engine_ecus = powertrain.get("missing_engine_ecus") or []
        expected_dme_addrs: set[str] = set()
        if motor_grp in discovered_prgs or powertrain.get("topology") != "bev":
            expected_dme_addrs.add("12")
        if any(g in discovered_prgs or g in missing_engine_ecus for g in ("g_motor2", "d_motor2")):
            expected_dme_addrs.add("13")
        dme_addrs_seen: set[str] = set()
        dme_counter_missing = False
        dme_high_flashes = False
        for ctx_ecu in ecu_ctx_raw:
            if not isinstance(ctx_ecu, dict):
                continue
            da_norm = normalize_ecu_hex(str(ctx_ecu.get("diag_addr") or "")).upper()
            if da_norm in ("12", "13"):
                dme_addrs_seen.add(da_norm)
                valid_fl_vals = [
                    float(fv)
                    for fv in (ctx_ecu.get("performed_flash_cycles"), ctx_ecu.get("prog_counter"))
                    if isinstance(fv, (int, float)) and not isinstance(fv, bool) and fv >= 0
                ]
                if not valid_fl_vals:
                    dme_counter_missing = True
                    vb.unavailable(
                        "psdz_ecu_flash_counters",
                        f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) returned missing/negative flash counter (performed_flash_cycles/prog_counter); tune/flash history could NOT be verified.",
                    )
                else:
                    max_fl = max(valid_fl_vals)
                    if max_fl >= 5:
                        dme_high_flashes = True
                        vb.warn(
                            "psdz_ecu_flash_counters",
                            f"Engine ECU 0x{da_norm} ({ctx_ecu.get('base_variant')}) has {int(max_fl) if max_fl.is_integer() else max_fl} flash/programming cycles (last: {ctx_ecu.get('last_programming_date')}) — verify OEM vs aftermarket tune.",
                        )
        missing_dme_addrs = sorted(expected_dme_addrs - dme_addrs_seen)
        if missing_dme_addrs:
            miss_lbl = ", ".join(f"0x{a}" for a in missing_dme_addrs)
            vb.unavailable(
                "psdz_ecu_flash_counters",
                f"PSdZ ecu_context is missing Engine ECU counter(s) for {miss_lbl} (seen: {sorted(dme_addrs_seen)}); DME flash/programming counter(s) could NOT be fully verified.",
            )
        elif not dme_counter_missing and not dme_high_flashes:
            vb.ok("psdz_ecu_flash_counters", f"PSdZ ECU programming counters verified ({len(ecu_ctx_raw)} ECU(s), {len(dme_addrs_seen)} DME/DDE).")


def evaluate_odometer_and_hours_plausibility(
    audit: dict[str, Any],
    vb: Any,
) -> list[float]:
    """Cross-check independent ECU odometer sources and Diesel DDE operating hours plausibility."""
    _odo_ecu_map = {
        "gwsz_ram_km": "gwsz",
        "gwsz_eeprom_km": "gwsz",
        "bdc_km": "gwsz",
        "gwsz_kombi_display_km": "kombi",
        "kombi_km": "kombi",
        "egs_zf8hp_km": "egs",
    }
    independent_odo_ecus: set[str] = set()
    odo_vals: list[float] = []
    for src_k, src_v in audit["odometer_sources"].items():
        if (
            isinstance(src_v, (int, float))
            and not isinstance(src_v, bool)
            and math.isfinite(float(src_v))
            and 0 < src_v < 2_000_000
        ):
            odo_vals.append(float(src_v))
            independent_odo_ecus.add(_odo_ecu_map.get(src_k, src_k))
    if len(odo_vals) >= 2 and (max(odo_vals) - min(odo_vals)) > 1500:
        vb.fail("cross_ecu_odometer_match", f"CROSS-ECU ODOMETER MISMATCH (>1500 km spread): {audit['odometer_sources']}")
    elif len(independent_odo_ecus) >= 2:
        vb.ok("cross_ecu_odometer_match", f"Cross-ECU odometer sources consistent across {sorted(independent_odo_ecus)} ({audit['odometer_sources']}).")
    elif len(odo_vals) >= 1 and audit["ok"]:
        vb.unavailable(
            "cross_ecu_odometer_match",
            f"Only 1 independent ECU odometer source read ({sorted(independent_odo_ecus)}: {audit['odometer_sources']}); at least 2 independent ECUs are required to cross-verify mileage for PASS.",
        )
    if (
        odo_vals
        and isinstance(audit["operating_hours"], (int, float))
        and not isinstance(audit["operating_hours"], bool)
        and math.isfinite(float(audit["operating_hours"]))
        and audit["operating_hours"] > 50
    ):
        avg_spd = round(max(odo_vals) / float(audit["operating_hours"]), 1)
        audit["implied_avg_speed_kmh"] = avg_spd
        if avg_spd < 18.0 or avg_spd > 115.0:
            vb.fail(
                "odometer_vs_hours_plausibility",
                f"ODOMETER vs OPERATING HOURS ANOMALY: {max(odo_vals):.0f} km / {audit['operating_hours']} h = {avg_spd} km/h avg (red-flag thresholds <18 or >115 km/h; typical range 25-85 km/h).",
            )
        elif avg_spd < 25.0 or avg_spd > 85.0:
            vb.warn(
                "odometer_vs_hours_plausibility",
                f"Implied average speed {avg_spd} km/h ({max(odo_vals):.0f} km / {audit['operating_hours']} h) is outside typical 25-85 km/h range — inspect driving profile and mileage history.",
            )
        else:
            vb.ok("odometer_vs_hours_plausibility", f"Implied avg speed {avg_spd} km/h within plausible range.")
    return odo_vals


def finalize_prepurchase_verdict(
    *,
    audit: dict[str, Any],
    vb: Any,
    aud_scan: Any,
    motor_grp: str,
    discovered_prgs: dict[str, str],
    odo_vals: list[float],
    ecu_vin_identities: dict[str, tuple[str, str] | None],
) -> None:
    """Evaluate powertrain/odometer/VIN17/DTC/coverage checks and populate final verdict fields on audit."""
    # `audit["powertrain"]` comes from the scan; without it only the answering groups are known, not the topology.
    powertrain = audit.get("powertrain") or assess_powertrain_coverage(
        discovered_prgs, topology="unknown", primary_group=motor_grp
    ).to_dict()
    engine_ecu_responded = bool(powertrain["complete"])
    audit["engine_ecu_responded"] = engine_ecu_responded
    if audit["ok"]:
        hv_note = (
            f" An HV ECU answered, but the drivetrain topology is '{powertrain['topology']}', and only a confirmed BEV has no engine ECU."
            if powertrain["hv_responded"]
            else ""
        )
        vb.require(
            "engine_ecu_responded",
            engine_ecu_responded,
            ok_message="Powertrain ECU responded.",
            fail_message=(
                f"Engine / powertrain ECU ({'/'.join(powertrain['missing_engine_ecus']) or motor_grp}) did not respond to IDENT; "
                f"powertrain VIN/faults could NOT be verified.{hv_note}"
            ),
            unavailable_on_fail=True,
        )
        vb.require(
            "odometer_available",
            bool(odo_vals),
            ok_message=f"Verified {len(odo_vals)} odometer source(s).",
            fail_message="No odometer reading could be retrieved from EGS or GWSZ/KOMBI; mileage consistency could NOT be verified.",
            unavailable_on_fail=True,
        )

    full_vin17_ecu_count, vin17_phys_ids, vin17_unknown_lbls = count_independent_vin17_sources(
        audit["ecu_vins"], ecu_vin_identities
    )
    audit["independent_vin17_sources"] = full_vin17_ecu_count
    if vin17_phys_ids:
        audit["vin17_physical_identities"] = vin17_phys_ids
    if vin17_unknown_lbls:
        audit["vin17_unknown_identity_labels"] = vin17_unknown_lbls
    evaluate_prepurchase_dtc_verdict(
        vb,
        dtc_summary=audit.get("dtc_summary") or {},
        dtc_codes_by_ecu=audit.get("dtc_codes_by_ecu") or {},
        dtc_counts_by_ecu=audit.get("dtc_counts_by_ecu") or {},
        audit_ok=bool(audit["ok"]),
        dtc_reads_ok=int(audit.get("dtc_reads_ok") or 0),
        dtc_reads_failed=int(audit.get("dtc_reads_failed") or 0),
        budget_exceeded=bool(aud_scan.budget_exceeded),
    )

    # Strict fail-closed PASS criteria enforced by AuditVerdictBuilder!
    sufficient_coverage = (
        audit["ok"]
        and audit["responding_ecus"] >= 2
        and engine_ecu_responded
        and is_valid_vin(audit["vin"])
        and full_vin17_ecu_count >= 2
        and len(odo_vals) >= 1
        and audit.get("dtc_reads_ok", 0) >= 1
        and audit.get("dtc_reads_failed", 0) == 0
        and not aud_scan.budget_exceeded
    )
    if audit["ok"]:
        if aud_scan.partial_scan or aud_scan.scan_status != "complete":
            vb.warn(
                "scan_completeness",
                f"Partial ECU scan during pre-purchase audit: {audit['responding_ecus']}/{audit['probed_ecus']} ECUs responded "
                f"(coverage={float(audit.get('coverage_ratio') or 0.0):.1%}, scan_status={audit.get('scan_status')}); non-responding ECUs were not checked.",
            )
        if sufficient_coverage:
            vb.ok("cross_ecu_coverage", f"Cross-ECU coverage verified ({audit['responding_ecus']} ECUs, {full_vin17_ecu_count} full-VIN ECUs).")
        else:
            vb.unavailable(
                "cross_ecu_coverage",
                f"Insufficient cross-ECU verification for PASS (responding_ecus={audit['responding_ecus']}, full_17char_vin_ecus={full_vin17_ecu_count}; require >=2 ECUs with full 17-char VIN).",
            )

    verdict_bundle = vb.build(vehicle_responded=audit["ok"])
    audit["red_flags"] = verdict_bundle["red_flags"]
    audit["warnings"] = verdict_bundle["warnings"]
    audit["verdict"] = verdict_bundle["verdict"]
    audit["audit_checks"] = verdict_bundle["audit_checks"]
    audit["required_checks_total"] = verdict_bundle["required_checks_total"]
    audit["required_checks_ok"] = verdict_bundle["required_checks_ok"]
