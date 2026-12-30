"""Pure stateless VIN normalization, KL30 voltage scaling, engine RPM, and EDIABAS probe helpers."""

from __future__ import annotations

import math
import re
from typing import Any, Literal

from ..measurement_policy import (
    METADATA_SUFFIXES as _VOLTAGE_META_SUFFIXES,  # noqa: F401  (these tables keep their old public names)
    RPM_EXCLUDE_RE as _RPM_EXCLUDE_TOKEN_RE,  # noqa: F401
    RPM_GENERIC_KEYS as _RPM_GENERIC_EXACT_KEYS,  # noqa: F401
    RPM_PRIMARY_HINTS as _RPM_PRIMARY_HINTS,  # noqa: F401
    VOLTAGE_EXCLUDE_RE as _VOLTAGE_EXCLUDE_TOKEN_RE,  # noqa: F401
    VOLTAGE_GENERIC_KEYS as _VOLTAGE_GENERIC_EXACT_KEYS,  # noqa: F401
    VOLTAGE_PRIMARY_HINTS as _VOLTAGE_KL30_PRIMARY_HINTS,  # noqa: F401
    VOLTAGE_SECONDARY_RE as _VOLTAGE_SECONDARY_KL30_RE,  # noqa: F401
    is_dead_supply_line,
    is_invalid_voltage_marker,
    is_rpm_unit,
    paired_unit,
    parse_reading,
    rpm_field_rank,
    voltage_field_rank,
    volts_from_reading,
    worst_case_voltage,
)
from ..mcp_helpers.responses import (
    _VIN_EXTRACT_KEYS_ORDERED as _VIN_EXTRACT_KEYS_ORDERED,
    classify_vin_candidates as classify_vin_candidates,
    collect_ediabas_vin_candidates as collect_ediabas_vin_candidates,
    err_response,
    normalize_ecu_vin as normalize_ecu_vin,
)
from ..mcp_helpers.ediabas_classifier import is_ediabas_job_mutating
from ..telemetry_completeness import (
    TelemetryReadAssessment as TelemetryReadAssessment,
    _JOB_UNSUPPORTED_TOKENS as _JOB_UNSUPPORTED_TOKENS,
    assess_ediabas_telemetry_completeness as assess_ediabas_telemetry_completeness,
    has_ediabas_read_loss as has_ediabas_read_loss,
)
from ..vin_policy import VinReadings

# Universal engine group keys (ICE, dual-DME V8/V12, E-series, Motorrad, i3 REx, generic DME/DDE addresses)
_ENGINE_GROUP_KEYS = ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013", "d_0010", "d_0014", "g_tee4")


_ENGINE_RPM_JOBS = (
    ("STATUS_LESEN", "ARG;INMOT"),
    ("STATUS_MOTORDREHZAHL", ""),
    ("STATUS_DREHZAHL", ""),
    ("STATUS_LESEN", "ARG;MOTORDREHZAHL"),
)


def engine_rpm_probes(group: str, prg: str) -> list[tuple[str, str, str]]:
    """Ordered `(sgbd, job, args)` probes for the speed of one engine ECU.

    Several E-series engines (MEVD17 of the E70, MSD85, ...) report it in STATUS_MESSWERTE only. That job is a read just for
    the SGBDs on the allow-list, so it goes to the resolved `prg`, never to the group.
    """
    probes = [(group, job, args) for job, args in _ENGINE_RPM_JOBS]
    if not is_ediabas_job_mutating("STATUS_MESSWERTE", prg, ""):
        probes.append((prg, "STATUS_MESSWERTE", ""))
    return probes


# Every automatic gearbox reports its own position under one of these arguments; an SGBD without the argument refuses the
# job before anything is sent. The lever comes last: it can only show that somebody is selecting a driving position.
GEAR_PROBES_FG = (
    ("STATUS_LESEN", "ARG;ISTGANG"),
    ("STATUS_LESEN", "ARG;POS_PRND"),
    ("STATUS_LESEN", "ARG;GANGANZEIGE"),
    ("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"),
)
GEAR_PROBES_E_SERIES = (("STATUS_GETRIEBEPOSITION", ""), ("STATUS_WH_POSITION", ""), ("STATUS_LESEN", "ARG;WAEHLHEBEL_STELLUNG"))


def extract_ecu_vin_info(res: Any) -> dict[str, Any]:
    """All VIN candidates of one EDIABAS response with their agreement flags and, if earned, `verified_vin` (#41)."""
    return collect_ediabas_vin_candidates(res)


def _extract_ecu_vin_from_result(res: Any) -> str:
    """Extracts the best observed VIN from an EDIABAS result, returning '' when the candidates contradict each other (#41)."""
    info = collect_ediabas_vin_candidates(res)
    return str(info.get("best_vin") or "")


class VinObservations:
    """VIN readings gathered over several probes of one vehicle or ECU, each with the probe it came from.

    Incomplete responses and short VINs verify nothing, but they stay on record: a value that contradicts the VIN
    accepted in the end must still be reported.
    """

    def __init__(self) -> None:
        self.readings = VinReadings()
        self.incomplete_reads: list[str] = []

    def add(self, info: dict[str, Any], *, source: str = "") -> None:
        for vin in (*info["full_vins"], *info["short_vins"]):
            self.readings.add(vin, source=source, complete=bool(info["read_complete"]))
        if not info["read_complete"] and (info["full_vins"] or info["short_vins"]):
            self.incomplete_reads.append(f"{source}: {info['read_loss_reason']}")

    @property
    def full_vins(self) -> list[str]:
        return self.readings.full_vins

    @property
    def short_vins(self) -> list[str]:
        return self.readings.short_vins

    @property
    def all_vins(self) -> list[str]:
        return self.readings.all_vins

    def classify(self, *references: str) -> dict[str, Any]:
        """Agreement of everything observed, together with reference VINs known from elsewhere (discovery, hint)."""
        compared = VinReadings(list(self.readings.readings))
        for ref in references:
            compared.add(ref, source="reference", complete=False)
        return {**compared.agreement(), "vin_sources": compared.sources()}


def ecu_vin_conflict_error(info: dict[str, Any], *, source: str = "", detail: str = "within one ECU response") -> str | None:
    """ERR_VIN_MISMATCH response when VIN candidates contradict each other, else None."""
    if not info["vin_conflict"] and not info["vin_suffix_conflict"]:
        return None
    kind = "full VINs" if info["vin_conflict"] else "VIN suffixes (last 7 characters)"
    return err_response(
        "ERR_VIN_MISMATCH",
        f"Conflicting {kind} {detail}{f' ({source})' if source else ''}: {[*info['full_vins'], *info['short_vins']]}.",
        extra={
            "vin_conflict": True,
            "vin_suffix_conflict": bool(info["vin_suffix_conflict"]),
            "full_vins": info["full_vins"],
            "short_vins": info["short_vins"],
            **({"vin_sources": info["vin_sources"]} if info.get("vin_sources") else {}),
        },
    )


GearEvidence = Literal["not_applicable", "measured", "conflict", "not_measured", "egs_unknown"]


def classify_gear_evidence(has_egs: bool | None, gear_position: str, gear_conflict: Any = None) -> GearEvidence:
    """Keeps "this car has no EGS" apart from "EGS presence unknown" and "EGS fitted, selector not measured"."""
    if gear_conflict:
        return "conflict"
    if (gear_position or "").strip():
        return "measured"
    if has_egs is None:
        return "egs_unknown"
    return "not_measured" if has_egs else "not_applicable"


def _is_hard_ediabas_init_error(res: Any) -> bool:
    """Returns True when an EDIABAS job failed due to transport/interface init failure (no point probing 30 more ECUs)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    ec = res.get("error_code")
    if ec == 37:
        return True
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return any(
        tok in err
        for tok in (
            "UNSUPPORTED EDIABAS INTERFACE",
            "STD:OBD (D-CAN) IS NOT INCLUDED",
            "IFH-0018",
            "IFH-0019",
            "IFH-0020",
            "IFH-0027",
            "IFH-0035",
            "IFH-0036",
        )
    )


def _normalize_ecu_vin(raw: Any) -> str:
    """Normalizes a VIN read from an ECU (handling 18-char CAS FGNR and 10-byte padded 7-char short VINs)."""
    return normalize_ecu_vin(raw)


def _scale_voltage_candidate(ku: str, val: float, upper_row: dict[str, Any]) -> float | None:
    """Converts a candidate numeric voltage reading to exact unrounded Volts using its `_EINH`/`_UNIT` metadata."""
    return volts_from_reading(val, paired_unit(ku, upper_row))


def _select_conservative_voltage(vals: list[float]) -> float | None:
    """Order-independent worst-case voltage of equal-rank readings (`measurement_policy.worst_case_voltage`)."""
    return worst_case_voltage(vals)


def _extract_voltage_candidates(job_res: dict[str, Any]) -> tuple[float | None, list[float]]:
    """Extracts `(conservative_volts, sorted_equal_rank_candidates)` with strict KL30/UBATT priority.

    Prevents:
    - arbitrary `STAT_SPANNUNG_*` fields (e.g. `STAT_SPANNUNG_SENSOR_WERT`, `STAT_SPANNUNG_KL15_WERT`) beating KL30/UBATT
    - mis-scaling `0.1 V` steps (e.g. raw `132` -> `13.2 V`, never `0.13 V`)
    - mistaking dead `mV` readings (e.g. raw `13` with `_EINH='mV'` -> `0.013 V`, never `13.0 V`)
    - premature rounding hiding sub-0.01 V threshold violations (e.g. `12.199 V` staying `< 12.2 V`)
    - EDIABAS set/field ordering masking a lower or overvoltage equal-rank KL30 channel.
    """
    if not assess_ediabas_telemetry_completeness(job_res).trusted:
        return None, []

    best_rank: tuple[int, int, int, int] | None = None
    best_vals: list[float] = []

    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        upper_row = {str(k).upper(): v for k, v in row.items()}
        for ku, v in upper_row.items():
            field_rank = voltage_field_rank(ku)
            num = parse_reading(v) if field_rank is not None else None
            if field_rank is None or num is None:
                continue
            if not math.isfinite(num):
                return None, []
            if num < 0.0:
                continue

            scaled = _scale_voltage_candidate(ku, num, upper_row)
            if scaled is None or scaled < 0.0 or is_invalid_voltage_marker(scaled):
                continue
            # Within the same KL30/UBATT tier, prefer explicit *_WERT and positive (>0V) channels over unused 0V lines
            rank = (*field_rank, 1 if is_dead_supply_line(scaled) else 0, 0 if ku.endswith("_WERT") else 1)
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best_vals = [scaled]
            elif rank == best_rank:
                best_vals.append(scaled)

    if not best_vals:
        return None, []
    return _select_conservative_voltage(best_vals), sorted(best_vals)


def _extract_voltage_bounds(job_res: dict[str, Any]) -> tuple[float | None, float | None, float | None, list[float]]:
    """Extracts `(conservative_volts, voltage_min_v, voltage_max_v, sorted_equal_rank_candidates)` (#06).

    Preserves both the exact unrounded minimum and maximum of the highest-priority KL30/UBATT
    reading class so downstream safety checks can independently evaluate undervoltage against
    configured `effective_min_voltage_v` and overvoltage/warning against `MAX_SAFE_VOLTAGE_V` /
    `ELEVATED_VOLTAGE_WARN_V`.
    """
    volts, cands = _extract_voltage_candidates(job_res)
    if not cands:
        return None, None, None, []
    return volts, cands[0], cands[-1], cands


def _extract_voltage_v(job_res: dict[str, Any]) -> float | None:
    """Extracts exact, order-independent conservative battery/KL30 voltage in Volts."""
    volts, _ = _extract_voltage_candidates(job_res)
    return volts


def _extract_engine_rpm_detail(job_res: dict[str, Any]) -> tuple[float | None, str | None, list[float]]:
    """Extracts `(rpm, rpm_conflict, all_values)` separating missing RPM from conflicting channels (#07).

    Never confirms exact `0.0` RPM when ANY credible channel reports a positive value (e.g. primary `0.0`
    and secondary `0.3` -> `rpm=None`, `rpm_conflict='zero_vs_positive(...)'`). For all-positive readings
    (engine running), returns the highest best-tier reading with `rpm_conflict=None`.
    A reading in a foreign unit is no engine speed; it proves neither zero nor a window, but it still blocks.
    """
    if not assess_ediabas_telemetry_completeness(job_res).trusted:
        return None, None, []

    all_vals: list[float] = []
    best_tier: int | None = None
    tier_vals: list[float] = []
    foreign_vals: list[float] = []

    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        upper_row = {str(k).upper(): v for k, v in row.items()}
        for k, v in row.items():
            ku = str(k).upper()
            tier = rpm_field_rank(ku)
            num = parse_reading(v) if tier is not None else None
            if tier is None or num is None:
                continue
            if not math.isfinite(num):
                return None, "nonfinite_rpm", sorted(all_vals)
            # Fail closed on negative RPM fault sentinels (e.g. -1, -32768) so they can never be masked as 0.0 RPM!
            if num < 0.0:
                return None, f"negative_rpm_sentinel({num})", sorted(all_vals + [num])

            if not is_rpm_unit(paired_unit(ku, upper_row)):
                foreign_vals.append(num)
                continue
            all_vals.append(num)
            if best_tier is None or tier < best_tier:
                best_tier = tier
                tier_vals = [num]
            elif tier == best_tier:
                tier_vals.append(num)

    turning = [val for val in foreign_vals if val > 0.0]
    if not tier_vals:
        # Something turns, though nobody can say how fast: a zero from the next job must not hide that.
        return (None, f"foreign_rpm_unit({sorted(turning)})", sorted(turning)) if turning else (None, None, [])
    if 0.0 in all_vals:
        all_vals += turning
    sorted_all = sorted(all_vals)
    has_zero = any(x == 0.0 for x in sorted_all)
    has_positive = any(x > 0.0 for x in sorted_all)
    if has_zero and has_positive:
        uniq = sorted(set(sorted_all))
        return None, f"zero_vs_positive({uniq})", sorted_all
    return max(tier_vals), None, sorted_all


def _extract_engine_rpm(job_res: dict[str, Any]) -> float | None:
    """Extracts actual engine RPM while rejecting target/setpoint (`SOLL`) and accessory speeds (fan/turbo/wheel).

    Fail-safe for SafetyGate: never returns a false 0 RPM from `STAT_SOLL_DREHZAHL_WERT`, and if allowed
    actual-RPM fields contradict each other (one reads 0.0 while another reads > 0.0 across tiers), returns
    None (unknown) so `engine_off` never passes on contradictory telemetry (#07, #156).
    """
    rpm, _conflict, _vals = _extract_engine_rpm_detail(job_res)
    return rpm

def _is_confirmed_non_hybrid_single_dme_ice(vin_str: str, tci: dict[str, Any]) -> bool:
    """True ONLY when VIN + typekey confirm a single-bank ICE engine with NO PHEV/EV hybrid drive."""
    v_u = (vin_str or "").strip().upper()
    if v_u.startswith("WBY"):
        return False
    ch_u = str(tci.get("chassis") or "").strip().upper().split(" ")[0]
    if ch_u in ("I01", "I12", "I15", "I20", "J01", "J03", "J05"):
        return False
    eng_u = str(tci.get("engine") or "").strip().upper()
    if not eng_u.startswith(("B37", "B38", "B46", "B47", "B48", "B57", "B58", "N20", "N26", "N47", "N55", "N57")):
        return False
    mdl_l = str(tci.get("model") or "").strip().lower()
    if not mdl_l:
        return False
    if re.search(
        r"(?:edrive|phev|hybrid|electric|iperformance|\bi[34578x]\b|(?:cooper|countryman|clubman|aceman)\s+s\s*e\b|(?:[xs]drive|\bm?)\d{2,3}x?l?e\b)",
        mdl_l,
    ):
        return False
    return True
