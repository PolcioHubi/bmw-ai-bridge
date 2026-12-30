"""Pure stateless VIN normalization, KL30 voltage scaling, engine RPM, and EDIABAS probe helpers."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any, Literal

from ..config import (
    ELEVATED_VOLTAGE_WARN_V,
    MAX_SAFE_VOLTAGE_V,
    MIN_VOLTAGE_FLASH_V,
)
from ..mcp_helpers.responses import (
    _VIN_EXTRACT_KEYS_ORDERED as _VIN_EXTRACT_KEYS_ORDERED,
    classify_vin_candidates,
    collect_ediabas_vin_candidates as collect_ediabas_vin_candidates,
    err_response,
    normalize_ecu_vin as normalize_ecu_vin,
)
from ..telemetry_completeness import (
    TelemetryReadAssessment as TelemetryReadAssessment,
    _JOB_UNSUPPORTED_TOKENS as _JOB_UNSUPPORTED_TOKENS,
    assess_ediabas_telemetry_completeness as assess_ediabas_telemetry_completeness,
    has_ediabas_read_loss as has_ediabas_read_loss,
)

# Universal engine group keys (ICE, dual-DME V8/V12, E-series, Motorrad, i3 REx, generic DME/DDE addresses)
_ENGINE_GROUP_KEYS = ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013", "d_0010", "d_0014", "g_tee4")


def extract_ecu_vin_info(res: Any) -> dict[str, Any]:
    """All VIN candidates of one EDIABAS response with their agreement flags and, if earned, `verified_vin` (#41)."""
    return collect_ediabas_vin_candidates(res)


def _extract_ecu_vin_from_result(res: Any) -> str:
    """Extracts the best observed VIN from an EDIABAS result, returning '' when the candidates contradict each other (#41)."""
    info = collect_ediabas_vin_candidates(res)
    return str(info.get("best_vin") or "")


@dataclass
class VinObservations:
    """VIN readings gathered over several probes of one vehicle or ECU.

    Incomplete responses and short VINs verify nothing, but they stay on record: a value that contradicts the VIN
    accepted in the end must still be reported.
    """

    full_vins: list[str] = field(default_factory=list)
    short_vins: list[str] = field(default_factory=list)
    incomplete_reads: list[str] = field(default_factory=list)

    def add(self, info: dict[str, Any], *, source: str = "") -> None:
        self.full_vins += [v for v in info["full_vins"] if v not in self.full_vins]
        self.short_vins += [v for v in info["short_vins"] if v not in self.short_vins]
        if not info["read_complete"] and (info["full_vins"] or info["short_vins"]):
            self.incomplete_reads.append(f"{source}: {info['read_loss_reason']}")

    @property
    def all_vins(self) -> list[str]:
        return [*self.full_vins, *self.short_vins]

    def classify(self, *references: str) -> dict[str, Any]:
        """Agreement of everything observed, together with reference VINs known from elsewhere (discovery, hint)."""
        refs = [r for r in references if r]
        return classify_vin_candidates(
            [*self.full_vins, *(r for r in refs if len(r) == 17)],
            [*self.short_vins, *(r for r in refs if len(r) == 7)],
        )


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


_VOLTAGE_KL30_PRIMARY_HINTS = (
    "KLEMME_30",
    "KLEMME30",
    "KL_30",
    "KL30",
    "KLEMMENSPANNUNG",
    "U_BATT",
    "UBATT",
    "VBATT",
    "V_BATT",
    "BATTERIESPANNUNG",
    "SPANNUNG_BATTERIE",
    "BATT_SPANNUNG",
    "BORDNETZSPANNUNG",
    "VERSORGUNGSSPANNUNG",
    "IBS_SPANNUNG",
    "SPANNUNG_IBS",
)


_VOLTAGE_GENERIC_EXACT_KEYS = frozenset({
    "STAT_SPANNUNG_WERT",
    "SPANNUNG_WERT",
    "STAT_SPANNUNG",
    "SPANNUNG",
    "U_KL30",
    "U_KL30_WERT",
    "STAT_U_KL30_WERT",
    "STAT_VERSORGUNG_WERT",
    "STAT_KLEMMENSPANNUNG_WERT",
})


_VOLTAGE_EXCLUDE_TOKEN_RE = re.compile(
    r"(?:^|_)(?:SENSOR|SONDE|LAMBDA|KL15|KL_15|KLEMME_15|KLEMME15|KLR|KL_R|KLEMME_R|"
    r"KL50|KL_50|KLEMME_50|KL58|KL_58|KLEMME_58|SOLL|TARGET|DIFF|OFFSET|MIN|MAX|"
    r"GRENZ|SCHWELLE|ZELLE|CELL|HV|HOCHVOLT|REF|DIAGNOSE|TEST|AKTOR|PWM|5V|3V3)(?:_|$)"
)


_VOLTAGE_SECONDARY_KL30_RE = re.compile(r"(?:^|_)(?:KL30[BF]|KLEMME_30[BF])(?:_|$)")


_VOLTAGE_META_SUFFIXES = ("_EINH", "_UNIT", "_TEXT", "_INFO", "_NAME", "_BEZ", "_ID", "_VERSION", "_STATUS")


def _scale_decimal_exact(val: float, divisor: str) -> float:
    """Divides a finite numeric reading by a decimal power without rounding or IEEE-754 scaling drift."""
    return float(Decimal(str(val)) / Decimal(divisor))


def _scale_voltage_candidate(ku: str, val: float, upper_row: dict[str, Any]) -> float | None:
    """Converts a candidate numeric voltage reading to exact unrounded Volts using its `_EINH`/`_UNIT` metadata."""
    stem = ku[:-5] if ku.endswith("_WERT") else ku
    raw_unit: Any = None
    # Strictly prefer exact stem-paired unit metadata so a neighboring sensor's mV unit never poisons KL30!
    for cand_uk in (f"{stem}_EINH", f"{stem}_UNIT", f"{ku}_EINH", f"{ku}_UNIT"):
        if cand_uk in upper_row and upper_row[cand_uk] not in (None, ""):
            raw_unit = upper_row[cand_uk]
            break
    if raw_unit is None:
        for generic_uk in ("EINH", "UNIT"):
            if generic_uk in upper_row and upper_row[generic_uk] not in (None, ""):
                raw_unit = upper_row[generic_uk]
                break

    if raw_unit is not None:
        u = re.sub(r"\s+", "", str(raw_unit).strip().lower()).replace(",", ".")
        if u:
            if u in ("mv", "millivolt", "millivolts", "0.001v", "1/1000v"):
                return _scale_decimal_exact(val, "1000")
            if u in ("100mv", "0.1v", "dv", "decivolt", "decivolts", "1/10v"):
                return _scale_decimal_exact(val, "10")
            if u in ("10mv", "0.01v", "cv", "centivolt", "centivolts", "1/100v"):
                return _scale_decimal_exact(val, "100")
            if u in ("v", "volt", "volts"):
                return float(val)
            # Explicit non-voltage unit (e.g. %, A, Ohm) — fail-closed
            return None

    # Unit-less fallback heuristics (only when ECU omitted _EINH/_UNIT)
    if val >= 1000.0:
        return _scale_decimal_exact(val, "1000")
    if 60.0 <= val <= 200.0:
        return _scale_decimal_exact(val, "10")
    if 200.0 < val < 1000.0:
        return _scale_decimal_exact(val, "1000")
    return float(val)


def _select_conservative_voltage(vals: list[float]) -> float | None:
    """Selects an order-independent, worst-case conservative voltage from equal-rank readings.

    Guarantees neither overvoltage (> MAX_SAFE_VOLTAGE_V) nor undervoltage (< MIN_VOLTAGE_FLASH_V /
    MIN_VOLTAGE_CODING_V) can be masked by EDIABAS set or field ordering.
    """
    if not vals:
        return None
    v_min = min(vals)
    v_max = max(vals)
    if v_max > MAX_SAFE_VOLTAGE_V:
        return v_max
    if v_min < MIN_VOLTAGE_FLASH_V:
        return v_min
    if v_max > ELEVATED_VOLTAGE_WARN_V:
        return v_max
    return v_min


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
            if ku.endswith(_VOLTAGE_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if _VOLTAGE_EXCLUDE_TOKEN_RE.search(ku):
                continue

            tier: int | None = None
            sub_tier = 0
            if any(h in ku for h in _VOLTAGE_KL30_PRIMARY_HINTS):
                tier = 0
                sub_tier = 1 if _VOLTAGE_SECONDARY_KL30_RE.search(ku) else 0
            elif ku in _VOLTAGE_GENERIC_EXACT_KEYS:
                tier = 1
            else:
                continue

            if isinstance(v, (int, float)):
                num = float(v)
            else:
                s = str(v).strip().replace(",", ".")
                if s.lower().lstrip("+-") in {"nan", "inf", "infinity"}:
                    return None, []
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num):
                return None, []
            if num < 0.0:
                continue

            scaled = _scale_voltage_candidate(ku, num, upper_row)
            if scaled is None or scaled < 0.0:
                continue
            # Within the same KL30/UBATT tier, prefer explicit *_WERT and positive (>0V) channels over unused 0V lines
            rank = (tier, sub_tier, 0 if scaled > 0.0 else 1, 0 if ku.endswith("_WERT") else 1)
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


_RPM_PRIMARY_HINTS = (
    "MOTORDREHZAHL",
    "MOTOR_DREHZAHL",
    "KURBELWELLE_DREHZAHL",
    "ENGINE_RPM",
    "ENGINE_SPEED",
    "N_MOT",
    "NMOT",
    "INMOT",
)


_RPM_GENERIC_EXACT_KEYS = frozenset({
    "STAT_DREHZAHL_WERT",
    "DREHZAHL_WERT",
    "STAT_DREHZAHL",
    "DREHZAHL",
    "STAT_RPM_WERT",
    "RPM_WERT",
    "STAT_RPM",
    "RPM",
    "STAT_IST_DREHZAHL_WERT",
    "STAT_DREHZAHL_IST_WERT",
    "IST_DREHZAHL_WERT",
    "DREHZAHL_IST_WERT",
})


_RPM_EXCLUDE_TOKEN_RE = re.compile(
    r"(?:^|_)(?:SOLL|TARGET|WUNSCH|ANFORDERUNG|MIN|MAX|GRENZ|SCHWELLE|DIFF|OFFSET|"
    r"LUEFTER|FAN|PUMPE|PUMP|TURBO|LADER|RAD|WHEEL|GETRIEBE|ABTRIEB|ANTRIEB|"
    r"KLIMA|KOMPRESSOR|GENERATOR|LICHTMASCHINE|VERDACHT|FEHLER|ERSATZ)(?:_|$)"
)


def _extract_engine_rpm_detail(job_res: dict[str, Any]) -> tuple[float | None, str | None, list[float]]:
    """Extracts `(rpm, rpm_conflict, all_values)` separating missing RPM from conflicting channels (#07).

    Never confirms exact `0.0` RPM when ANY credible channel reports a positive value (e.g. primary `0.0`
    and secondary `0.3` -> `rpm=None`, `rpm_conflict='zero_vs_positive(...)'`). For all-positive readings
    (engine running), returns the highest best-tier reading with `rpm_conflict=None`.
    """
    if not assess_ediabas_telemetry_completeness(job_res).trusted:
        return None, None, []

    all_vals: list[float] = []
    best_tier: int | None = None
    tier_vals: list[float] = []

    for row in job_res.get("sets") or []:
        if not isinstance(row, dict):
            continue
        for k, v in row.items():
            ku = str(k).upper()
            if ku.endswith(_VOLTAGE_META_SUFFIXES) or v in (None, "") or isinstance(v, bool):
                continue
            if _RPM_EXCLUDE_TOKEN_RE.search(ku):
                continue

            if any(h in ku for h in _RPM_PRIMARY_HINTS):
                tier = 0
            elif ku in _RPM_GENERIC_EXACT_KEYS:
                tier = 1
            else:
                continue

            if isinstance(v, (int, float)):
                num = float(v)
            else:
                s = str(v).strip().replace(",", ".")
                if s.lower().lstrip("+-") in {"nan", "inf", "infinity"}:
                    return None, "nonfinite_rpm", sorted(all_vals)
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num):
                return None, "nonfinite_rpm", sorted(all_vals)
            # Fail closed on negative RPM fault sentinels (e.g. -1, -32768) so they can never be masked as 0.0 RPM!
            if num < 0.0:
                return None, f"negative_rpm_sentinel({num})", sorted(all_vals + [num])

            all_vals.append(num)
            if best_tier is None or tier < best_tier:
                best_tier = tier
                tier_vals = [num]
            elif tier == best_tier:
                tier_vals.append(num)

    if not tier_vals:
        return None, None, []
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
