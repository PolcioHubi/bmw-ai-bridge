"""Pure stateless VIN normalization, KL30 voltage scaling, engine RPM, and EDIABAS probe helpers."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from ..config import (
    ELEVATED_VOLTAGE_WARN_V,
    MAX_SAFE_VOLTAGE_V,
    MIN_VOLTAGE_FLASH_V,
)
from ..safety import is_valid_vin


@dataclass(frozen=True)
class TelemetryReadAssessment:
    """Completeness assessment of an EDIABAS job response before trusting telemetry."""

    status: Literal["complete", "data_loss", "optional_ecu_missing", "sensor_absent", "job_failed"]
    trusted: bool
    has_data_loss: bool
    reason: str = ""


_JOB_UNSUPPORTED_TOKENS = (
    "SYS-0010",
    "BIP-0009",
    "JOB NOT FOUND",
    "JOB_NOT_FOUND",
    "UNKNOWN JOB",
    "UNKNOWN_JOB",
    "NO SUCH JOB",
    "ERROR_ECU_SERVICE_NOT_SUPPORTED",
    "ERROR_ECU_SUBFUNCTION_NOT_SUPPORTED",
    "SERVICE_NOT_SUPPORTED",
    "SUBFUNCTION_NOT_SUPPORTED",
    "NOT_SUPPORTED",
    "NOT SUPPORTED",
    "NOT AVAILABLE",
    "UNSUPPORTED",
)


def assess_ediabas_telemetry_completeness(
    res: Any,
    *,
    allow_broadcast_partial: bool = False,
) -> TelemetryReadAssessment:
    """Evaluates EDIABAS job completeness before recording trusted `live_ediabas` telemetry.

    Distinguishes:
      (a) read/data loss (`partial_ecu_errors`, `unread_sets_count > 0`, `unread_fields_count > 0`,
          `binary_truncated`, `result_sets_read_failed`, `data_loss`, `read_incomplete`, `api_ok=false`),
      (b) missing optional ECU in a multi-ECU functional broadcast scan (`allow_broadcast_partial=True`
          with zero unread sets/fields) or single-ECU `IFH-0009` not-fitted response,
      (c) sensor/job genuinely absent (`SYS-0010` / `NOT_SUPPORTED`), vs generic job failure.
    """
    if not isinstance(res, dict):
        return TelemetryReadAssessment("job_failed", trusted=False, has_data_loss=False, reason="non_dict_response")

    unread_sets = int(res.get("unread_sets_count") or 0)
    unread_fields = int(res.get("unread_fields_count") or 0)
    missing_status_sets = int(res.get("missing_ecu_job_status_sets") or 0)
    binary_truncated = bool(res.get("binary_truncated"))
    result_sets_failed = bool(res.get("result_sets_read_failed"))
    data_loss_flag = bool(res.get("data_loss"))
    read_incomplete_flag = bool(res.get("read_incomplete"))
    api_failed = res.get("api_ok") is False
    partial_ecu = bool(res.get("partial_ecu_errors"))

    is_pure_broadcast_optional = (
        allow_broadcast_partial
        and partial_ecu
        and not data_loss_flag
        and not read_incomplete_flag
        and not result_sets_failed
        and not binary_truncated
        and not api_failed
        and unread_sets <= 0
        and unread_fields <= 0
        and missing_status_sets <= 0
    )

    loss_reasons: list[str] = []
    if api_failed:
        loss_reasons.append("api_ok=false")
    if result_sets_failed:
        loss_reasons.append("result_sets_read_failed")
    if unread_sets > 0:
        loss_reasons.append(f"unread_sets_count={unread_sets}")
    if unread_fields > 0:
        loss_reasons.append(f"unread_fields_count={unread_fields}")
    if missing_status_sets > 0:
        loss_reasons.append(f"missing_ecu_job_status_sets={missing_status_sets}")
    if binary_truncated:
        loss_reasons.append("binary_truncated")
    if data_loss_flag:
        loss_reasons.append("data_loss")
    if read_incomplete_flag:
        loss_reasons.append("read_incomplete")
    if partial_ecu and not is_pure_broadcast_optional:
        loss_reasons.append("partial_ecu_errors")

    if loss_reasons:
        return TelemetryReadAssessment(
            "data_loss",
            trusted=False,
            has_data_loss=True,
            reason=", ".join(loss_reasons),
        )

    if res.get("ok") is not True:
        combined = " ".join(
            str(res.get(k) or "") for k in ("job_status", "error_code", "error_text", "error")
        ).upper()
        if re.search(r"\bIFH-0009\b", combined) or "NO RESPONSE FROM CONTROLUNIT" in combined:
            return TelemetryReadAssessment("optional_ecu_missing", trusted=False, has_data_loss=False, reason="ecu_not_fitted")
        if any(tok in combined for tok in _JOB_UNSUPPORTED_TOKENS):
            return TelemetryReadAssessment("sensor_absent", trusted=False, has_data_loss=False, reason="job_unsupported")
        return TelemetryReadAssessment(
            "job_failed",
            trusted=False,
            has_data_loss=False,
            reason=str(res.get("error_code") or res.get("job_status") or "ok=false"),
        )

    if is_pure_broadcast_optional:
        return TelemetryReadAssessment(
            "optional_ecu_missing",
            trusted=True,
            has_data_loss=False,
            reason="broadcast_optional_ecu_errors",
        )

    return TelemetryReadAssessment("complete", trusted=True, has_data_loss=False, reason="")


def has_ediabas_read_loss(res: Any, *, allow_broadcast_partial: bool = False) -> bool:
    """True when an EDIABAS response indicates partial/corrupted read or data loss."""
    return assess_ediabas_telemetry_completeness(res, allow_broadcast_partial=allow_broadcast_partial).has_data_loss


# Universal engine group keys (ICE, dual-DME V8/V12, E-series, Motorrad, i3 REx, generic DME/DDE addresses)
_ENGINE_GROUP_KEYS = ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013")


# Full 17-char VIN result keys checked BEFORE 7-char short VIN keys (e.g. cas.prg AIF_LESEN returns BOTH AIF_FG_NR_LANG and AIF_FG_NR,
# and cas.prg STATUS_FAHRGESTELLNUMMER returns FGNUMMER!).
_VIN_EXTRACT_KEYS_ORDERED = (
    "AIF_FG_NR_LANG",
    "CPS_VIN17",
    "FGNUMMER",
    "STAT_FGNR17_WERT",
    "FGNR17",
    "VIN17",
    "FAHRGESTELLNUMMER_LANG",
    "FAHRGESTELLNUMMER",
    "FGNR",
    "FG_NR",
    "VIN",
    "FAHRGESTELL",
    "CPS_VIN7",
    "AIF_FG_NR",
    "ID_FGN",
)


def _extract_ecu_vin_from_result(res: Any) -> str:
    """Extracts the best normalized VIN from an EDIABAS result, strictly preferring a valid 17-char VIN over 7-char serials."""
    if not isinstance(res, dict) or res.get("ok") is False or (res.get("ok") is None and res.get("error")):
        return ""
    short_fallback = ""
    sets = res.get("sets")
    rows = sets if isinstance(sets, list) else []
    for vk in _VIN_EXTRACT_KEYS_ORDERED:
        vku = vk.upper()
        matched_vals: list[Any] = []
        # Exact key match first across all sets, then safe suffix/prefix match excluding _STATUS/_TEXT/_EINH/_INFO noise
        for row in rows:
            if not isinstance(row, dict):
                continue
            for rk, rv in row.items():
                rku = str(rk).upper()
                if rku == vku and rv not in (None, ""):
                    matched_vals.append(rv)
        if not matched_vals:
            for row in rows:
                if not isinstance(row, dict):
                    continue
                for rk, rv in row.items():
                    rku = str(rk).upper()
                    if rku.startswith("_") or rku.endswith(("_STATUS", "_TEXT", "_EINH", "_INFO", "_UNIT", "_BEZ", "_NAME")):
                        continue
                    if vku in rku and rv not in (None, ""):
                        matched_vals.append(rv)
        for raw_val in matched_vals:
            cand = _normalize_ecu_vin(raw_val)
            if not cand or len(set(cand)) <= 1:
                continue
            if is_valid_vin(cand):
                return cand
            if (
                len(cand) == 7
                and re.fullmatch(r"[A-HJ-NPR-Z0-9]{7}", cand)
                and not (set(cand) <= set("0FXY"))
                and not short_fallback
            ):
                short_fallback = cand
    return short_fallback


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
    if raw is None:
        return ""
    s = str(raw).strip().upper()
    if len(s) == 18 and is_valid_vin(s[:17]):
        s = s[:17]
    if len(s) == 17 and len(set(s[:10])) == 1 and s[0] in ("0", "F", "X", "Y", "Z"):
        return s[10:]
    return s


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
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num) or num < 0.0:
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


def _extract_engine_rpm(job_res: dict[str, Any]) -> float | None:
    """Extracts actual engine RPM while rejecting target/setpoint (`SOLL`) and accessory speeds (fan/turbo/wheel).

    Fail-safe for SafetyGate: never returns a false 0 RPM from `STAT_SOLL_DREHZAHL_WERT`, and if allowed
    actual-RPM fields contradict each other (one reads 0 while another reads > 0 across tiers), returns
    None (unknown) so `engine_off` never passes on contradictory telemetry (#156).
    """
    if not assess_ediabas_telemetry_completeness(job_res).trusted:
        return None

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
                if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", s):
                    continue
                num = float(s)
            if not math.isfinite(num):
                continue
            # Fail closed on negative RPM fault sentinels (e.g. -1, -32768) so they can never be masked as 0.0 RPM!
            if num < 0.0:
                return None

            all_vals.append(num)
            if best_tier is None or tier < best_tier:
                best_tier = tier
                tier_vals = [num]
            elif tier == best_tier:
                tier_vals.append(num)

    if not tier_vals:
        return None
    has_zero = any(abs(x) <= 0.5 for x in all_vals)
    has_running = any(x > 0.5 for x in all_vals)
    if has_zero and has_running:
        return None
    return max(tier_vals)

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
