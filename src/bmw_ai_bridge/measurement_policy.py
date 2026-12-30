"""Pure Layer-0 judgement of live measurements: what one reading proves and which readings an operation needs.

Three questions, each answered in one place only:
  1. Did the reply arrive complete? -> `telemetry_completeness.assess_ediabas_telemetry_completeness`
  2. Is a field a known signal with a finite number in a known unit? -> the reading rules below
  3. Do the recorded samples allow this operation? -> `live_sample_failure` / `judge_voltage` / `judge_engine_speed`

Standstill (speed and gear, incl. what an operator may confirm by hand) is judged by `safety.standstill`; this module
only declares that both signals are needed. Thresholds and age limits come from `config`. No value is changed here
except by its declared unit.
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Literal

from .config import (
    ELEVATED_VOLTAGE_WARN_V,
    MAX_SAFE_VOLTAGE_V,
    MIN_VOLTAGE_CLEAR_FAULTS_V,
    MIN_VOLTAGE_CODING_V,
    MIN_VOLTAGE_FLASH_V,
    effective_min_voltage_v,
)

SignalName = Literal["voltage", "rpm", "speed", "gear"]

VEHICLE_STATE_SIGNALS: tuple[SignalName, ...] = ("voltage", "rpm", "speed", "gear")

# The only source that counts as a hardware interlock: this bridge read the ECU itself.
LIVE_SOURCE = "live_ediabas"

# Two equally ranked supply lines this far apart cannot both describe the battery.
VOLTAGE_SPREAD_CONFLICT_V = 0.5

MAX_ENGINE_RUNNING_WINDOW_RPM = 8000.0


# --- 1. One reading: name, number, unit ------------------------------------------------------------------------------

METADATA_SUFFIXES = ("_EINH", "_UNIT", "_TEXT", "_INFO", "_NAME", "_BEZ", "_ID", "_VERSION", "_STATUS")

VOLTAGE_PRIMARY_HINTS = (
    "KLEMME_30",
    "KLEMME30",
    "KL_30",
    "KL30",
    "KLEMMENSPANNUNG",
    "KLEMMEN_SPANNUNG_30",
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

VOLTAGE_GENERIC_KEYS = frozenset({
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

VOLTAGE_EXCLUDE_RE = re.compile(
    r"(?:^|_)(?:SENSOR|SONDE|LAMBDA|KL15|KL_15|KLEMME_15|KLEMME15|KLR|KL_R|KLEMME_R|"
    r"KL50|KL_50|KLEMME_50|KL58|KL_58|KLEMME_58|SOLL|TARGET|DIFF|OFFSET|MIN|MAX|"
    r"GRENZ|SCHWELLE|ZELLE|CELL|(?:KL)?30ELV|ELV|HV|HOCHVOLT|REF|DIAGNOSE|TEST|AKTOR|PWM|5V|3V3)(?:_|$)"
)

VOLTAGE_SECONDARY_RE = re.compile(r"(?:^|_)(?:KL30[BF]|KLEMME_30[BF]|KLEMMEN_SPANNUNG_30[BF])(?:_|$)")

# All bits set in the 16-bit millivolt value: the body controllers document it as "invalid", e.g. for an output that is not
# fitted (BDC_G05, BCP_SP21). It measures nothing, so it is neither a battery voltage nor an overvoltage.
INVALID_VOLTAGE_MARKER_V = 65.535

RPM_PRIMARY_HINTS = (
    "MOTORDREHZAHL",
    "MOTOR_DREHZAHL",
    "KURBELWELLE_DREHZAHL",
    "ENGINE_RPM",
    "ENGINE_SPEED",
    "N_MOT",
    "NMOT",
    "INMOT",
)

RPM_GENERIC_KEYS = frozenset({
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

RPM_EXCLUDE_RE = re.compile(
    r"(?:^|_)(?:SOLL|TARGET|WUNSCH|ANFORDERUNG|MIN|MAX|GRENZ|SCHWELLE|DIFF|OFFSET|"
    r"LUEFTER|FAN|PUMPE|PUMP|TURBO|LADER|RAD|WHEEL|GETRIEBE|ABTRIEB|ANTRIEB|"
    r"KLIMA|KOMPRESSOR|GENERATOR|LICHTMASCHINE|VERDACHT|FEHLER|ERSATZ)(?:_|$)"
)

_RPM_UNITS = frozenset({
    "", "rpm", "1/min", "/min", "u/min", "upm", "upmin", "umdr/min", "min-1", "min^-1", "r/min", "rev/min", "1/minute",
})

_NUMBER_RE = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?")


def finite_number(val: Any) -> float | None:
    """The value as float when it really is a finite number; None for None, bool, text, NaN and infinity."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        num = float(val)
    except OverflowError:
        return None
    return num if math.isfinite(num) else None


def parse_reading(raw: Any) -> float | None:
    """Number of one EDIABAS result field, which may arrive as text with a decimal comma.

    None means "this field holds no number". NaN and infinity are returned as they are: they mark a faulty reply, and
    the caller has to discard the whole reply instead of falling back to a neighbouring field.
    """
    if raw in (None, "") or isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        try:
            return float(raw)
        except OverflowError:
            return math.inf
    text = str(raw).strip().replace(",", ".")
    if text.lower().lstrip("+-") in {"nan", "inf", "infinity"}:
        return math.nan
    return float(text) if _NUMBER_RE.fullmatch(text) else None


def voltage_field_rank(name: str) -> tuple[int, int] | None:
    """Rank of a battery (KL30) voltage field, lower is better; None when the field is something else."""
    if name.endswith(METADATA_SUFFIXES) or VOLTAGE_EXCLUDE_RE.search(name):
        return None
    if any(h in name for h in VOLTAGE_PRIMARY_HINTS):
        return 0, (1 if VOLTAGE_SECONDARY_RE.search(name) else 0)
    return (1, 0) if name in VOLTAGE_GENERIC_KEYS else None


def rpm_field_rank(name: str) -> int | None:
    """Rank of an actual engine speed field, lower is better; None for setpoints, accessories and metadata."""
    if name.endswith(METADATA_SUFFIXES) or RPM_EXCLUDE_RE.search(name):
        return None
    if any(h in name for h in RPM_PRIMARY_HINTS):
        return 0
    return 1 if name in RPM_GENERIC_KEYS else None


def paired_unit(name: str, upper_row: Mapping[str, Any]) -> str:
    """Declared unit of a field, normalized; '' when the ECU sent none.

    The unit stored next to exactly this field wins, so that a neighbouring sensor in mV never rescales KL30.
    """
    stem = name[:-5] if name.endswith("_WERT") else name
    for key in (f"{stem}_EINH", f"{stem}_UNIT", f"{name}_EINH", f"{name}_UNIT", "EINH", "UNIT"):
        raw = upper_row.get(key)
        if raw not in (None, ""):
            return re.sub(r"\s+", "", str(raw).lower()).replace(",", ".")
    return ""


def scale_decimal_exact(val: float, divisor: str) -> float:
    """Divides by a decimal power without rounding or IEEE-754 drift, so 12.199 V never becomes 12.2 V."""
    return float(Decimal(str(val)) / Decimal(divisor))


def volts_from_reading(val: float, unit: str) -> float | None:
    """Exact volts of a reading; None when its declared unit is not a voltage."""
    if unit in ("mv", "millivolt", "millivolts", "0.001v", "1/1000v"):
        return scale_decimal_exact(val, "1000")
    if unit in ("100mv", "0.1v", "dv", "decivolt", "decivolts", "1/10v"):
        return scale_decimal_exact(val, "10")
    if unit in ("10mv", "0.01v", "cv", "centivolt", "centivolts", "1/100v"):
        return scale_decimal_exact(val, "100")
    if unit in ("v", "volt", "volts"):
        return float(val)
    if unit:
        return None
    # No unit was sent: the magnitude is the only hint left.
    if val >= 1000.0:
        return scale_decimal_exact(val, "1000")
    if 60.0 <= val <= 200.0:
        return scale_decimal_exact(val, "10")
    if 200.0 < val < 1000.0:
        return scale_decimal_exact(val, "1000")
    return float(val)


def is_invalid_voltage_marker(volts: float) -> bool:
    return abs(volts - INVALID_VOLTAGE_MARKER_V) < 0.0005


def is_rpm_unit(unit: str) -> bool:
    """True for a missing or an rpm unit; a zero in %, Hz or km/h does not prove that the engine stands still."""
    return unit.rstrip(".") in _RPM_UNITS


def worst_case_voltage(vals: Sequence[float]) -> float | None:
    """The reading that endangers a write most, independent of field order; equal-rank lines never hide each other."""
    if not vals:
        return None
    lowest, highest = min(vals), max(vals)
    if highest > MAX_SAFE_VOLTAGE_V:
        return highest
    if lowest < MIN_VOLTAGE_FLASH_V:
        return lowest
    return highest if highest > ELEVATED_VOLTAGE_WARN_V else lowest


def voltage_spread_conflict(vals: Sequence[float]) -> list[float] | None:
    """Distinct equal-rank readings when they are too far apart to describe one battery, else None."""
    if len(vals) > 1 and max(vals) - min(vals) >= VOLTAGE_SPREAD_CONFLICT_V:
        return sorted(set(vals))
    return None


def is_dead_supply_line(volts: float) -> bool:
    """A 0 V line is usually not connected: worth asking the next ECU, and recorded only when nobody knows better."""
    return volts <= 0.0


def shows_motion(speed_kmh: float | None) -> bool:
    """A positive speed blocks even when the reply was incomplete; a zero from such a reply proves nothing."""
    return speed_kmh is not None and speed_kmh > 0.0


# --- 1b. One reading: gearbox position ------------------------------------------------------------------------------

_GEAR_HINTS = ("WAEHLHEBEL", "STELLUNG", "GANG", "GEAR", "WH_POSITION", "GETRIEBEPOSITION", "FAHRSTUFE", "PRND")
_GEAR_META_SUFFIXES = ("_EINH", "_UNIT", "_INFO", "_MIN", "_MAX", "_STATUS", "_NAME", "_BEZ")

# The lever springs back to its rest position on most cars, so its text describes a hand movement, not the gearbox.
_LEVER_FIELD_RE = re.compile(r"WAEHLHEBEL|WH_POSITION")
# The engaged or displayed gear. "Neutral" here only means that no clutch is closed; the park lock is a separate matter.
_ENGAGED_GEAR_FIELD_RE = re.compile(r"ISTGANG|GANGANZEIGE")

_GEAR_WORDS = {
    "PARK": "P", "PARKEN": "P",
    "NEUT": "N", "NEUTRAL": "N", "LEERLAUF": "N",
    "DRIVE": "D", "FAHREN": "D",
    "REVERSE": "R", "RUECKWAERTS": "R",
}
# "P", "POSITION P", "P - parken", "D - dauer", "M - manuelle Schaltgasse"
_GEAR_LETTER_RE = re.compile(r"(?:(?:POSITION|STELLUNG) )?([PRNDSM])(?: - .*)?")
# What the ECUs say instead of a position. The umlaut may arrive in another code page.
_GEAR_NOT_MEASURED_RE = re.compile(r"UNG.{1,3}LTI|UNDEF|^FEHLER$|^DUNKELSCHALT|^NA$")
_DRIVING_LEVER_RE = re.compile(r"[DRSM]|M/S|M ?[+-]|N[DR]")
_DRIVING_GEAR_RE = re.compile(r"R|R.{1,3}CKW.{1,3}RTSGANG|(?:GANG )?[1-9]\d?|[1-9]\d?\. ?GANG")
_GEAR_TOKENS = frozenset({"P", "R", "N", "D", "S", "M", "L", "B", *_GEAR_WORDS, *(f"{c}{n}" for c in "MSD" for n in range(1, 9))})


@dataclass(frozen=True)
class GearReading:
    """What one gearbox reply proves.

    `position` is the position of the gearbox. `driving_hint` is a lever or gear that speaks for driving while the position
    itself was not reported: never a proof of Park or Neutral, yet enough to block.
    """

    position: str = ""
    conflict: tuple[str, ...] = ()
    driving_hint: str = ""


def _gear_label(raw: Any) -> str:
    """Short label of a gear text; '' when the ECU reports no valid value. An unknown text is kept, because it must block."""
    text = re.sub(r"\s+", " ", str(raw).strip().upper())
    if not text or _GEAR_NOT_MEASURED_RE.search(text):
        return ""
    letter = _GEAR_LETTER_RE.fullmatch(text)
    return letter.group(1) if letter else _GEAR_WORDS.get(text, text)


def read_gear(rows: Any, *, complete: bool = True) -> GearReading:
    """Judges the result sets of one gearbox reply. An incomplete reply can prove a driving position, never Park or Neutral."""
    labels: set[str] = set()
    numbers: set[str] = set()
    driving: set[str] = set()
    has_text = False
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        for key, raw in row.items():
            name = str(key).upper()
            if raw in (None, "") or isinstance(raw, bool) or name.endswith(_GEAR_META_SUFFIXES):
                continue
            if not any(h in name for h in _GEAR_HINTS):
                continue
            label = _gear_label(raw)
            is_text = name.endswith("_TEXT") or re.sub(r"\s+", " ", str(raw).strip().upper()) in _GEAR_TOKENS
            if _LEVER_FIELD_RE.search(name):
                if _DRIVING_LEVER_RE.fullmatch(label):
                    driving.add(label)
            elif _ENGAGED_GEAR_FIELD_RE.search(name):
                if is_text and _DRIVING_GEAR_RE.fullmatch(label):
                    driving.add(label)
            elif is_text:
                has_text = True
                labels.add(label)
            elif label:
                numbers.add(f"RAW:{label}")
    found = labels - {""}
    if not has_text:
        found = numbers  # a bare number without its text cannot be interpreted, so it blocks as it is
    if found and found <= {"P", "N"} and driving:
        return GearReading(conflict=tuple(sorted(found | driving)))
    if len(found) > 1:
        return GearReading(conflict=tuple(sorted(found)))
    if found:
        position = next(iter(found))
        return GearReading() if not complete and position in {"P", "N"} else GearReading(position=position)
    return GearReading(driving_hint=min(driving, default=""))


# --- 2. Two engine ECUs ----------------------------------------------------------------------------------------------


def _is_stamp(val: Any) -> bool:
    num = finite_number(val)
    return num is not None and num >= 0.0


def is_unproven_dual_dme_zero(rpm: Any, bank1_mono: Any, bank2_mono: Any) -> bool:
    """True for a zero RPM that both engine ECUs of a dual-DME car did not confirm; a positive RPM always counts."""
    num = finite_number(rpm)
    if rpm is None or (num is not None and num > 0.0):
        return False
    return not (_is_stamp(bank1_mono) and _is_stamp(bank2_mono))


def merge_engine_banks(
    rpm1: float | None,
    mono1: float | None,
    rpm2: float | None,
    mono2: float | None,
    *,
    conflict1: str | None = None,
    conflict2: str | None = None,
) -> tuple[float | None, float | None, str | None]:
    """`(rpm, measured_mono, rpm_conflict)` of a dual-DME car; the older of both readings sets the age.

    A running bank is believed on its own. Zero needs both banks, and a contradiction is reported, never resolved.
    """
    if conflict1 or conflict2:
        return None, None, "; ".join(c for c in (conflict1, conflict2) if c)
    if rpm1 is None or rpm2 is None:
        rpm, mono = (rpm2, mono2) if rpm1 is None else (rpm1, mono1)
        return (rpm, mono, None) if rpm is not None and rpm > 0.0 else (None, None, None)
    if (rpm1 > 0.0) != (rpm2 > 0.0):
        return None, None, f"dual_dme_mismatch(bank1={rpm1},bank2={rpm2})"
    stamps = [t for t in (mono1, mono2) if t is not None]
    return max(rpm1, rpm2), (min(stamps) if stamps else None), None


# --- 3. Recorded samples: age, source, channel -----------------------------------------------------------------------


def fresh_age_s(measured_mono: Any, now_mono: float, max_age_s: float) -> float | None:
    """Age of a sample that is still valid, else None. Samples are dated from before their request.

    A missing, unusable or future time proves nothing, so such a sample counts as expired.
    """
    measured = finite_number(measured_mono)
    if measured is None or not 0.0 <= now_mono - measured <= max_age_s:
        return None
    return now_mono - measured


def interface_family(raw_if: str) -> str:
    """Transport family of an interface name; two names of one family address the same channel."""
    low = (raw_if or "").strip().lower()
    if low in ("dcan", "k+dcan", "std:obd", "obd", "kcan", "kdcan", "omitec", "serial"):
        return "dcan"
    if "icom" in low:
        return "icom"
    if low in ("enet", "ethernet", "doip"):
        return "enet"
    return low


def channel_mismatch(ctx: Mapping[str, Any], interface: str, target_ip: str) -> str:
    """Reason why samples in `ctx` were read through another channel than the one about to be written, else ''."""
    verified_iface = str(ctx.get("interface") or "").strip().upper()
    verified_ip = str(ctx.get("target_ip") or "").strip()
    req_iface = (interface or "").strip().upper()
    req_ip = (target_ip or "").strip()
    if verified_iface and req_iface and interface_family(verified_iface) != interface_family(req_iface):
        return f"interface_mismatch(verified={verified_iface},requested={req_iface})"
    if verified_ip and (not req_ip or verified_ip.lower() != req_ip.lower()):
        return f"ip_mismatch(verified={verified_ip},requested={req_ip or 'AUTODETECT'})"
    return ""


@dataclass(frozen=True)
class LiveSamples:
    """Samples of a vehicle context that this bridge measured itself. Conflicts block whatever their source is."""

    voltage_v: Any = None
    voltage_min_v: Any = None
    voltage_max_v: Any = None
    rpm: Any = None
    rpm_conflict: str = ""
    speed_kmh: Any = None
    gear: str = ""
    gear_conflict: str = ""


def live_samples(ctx: Mapping[str, Any]) -> LiveSamples:
    """Filters a (fresh) vehicle context down to values with a live source; everything else counts as not measured."""

    def _live(key: str, source_key: str) -> Any:
        return ctx.get(key) if ctx.get(source_key) == LIVE_SOURCE else None

    return LiveSamples(
        voltage_v=_live("voltage_v", "voltage_source"),
        voltage_min_v=_live("voltage_min_v", "voltage_source"),
        voltage_max_v=_live("voltage_max_v", "voltage_source"),
        rpm=_live("rpm", "rpm_source"),
        rpm_conflict=str(ctx.get("rpm_conflict") or "").strip(),
        speed_kmh=_live("vehicle_speed_kmh", "speed_source"),
        gear=str(_live("gear_position", "gear_source") or "").strip(),
        gear_conflict=str(ctx.get("gear_conflict") or "").strip(),
    )


# --- 4. What an operation needs --------------------------------------------------------------------------------------


def is_read_only_risk(risk: str) -> bool:
    return str(risk or "").strip().lower() in ("read", "read_only")


def required_signals(risk: str, *, emergency_abort: bool = False) -> tuple[SignalName, ...]:
    """Signals a live operation needs; an unknown risk needs all of them.

    Every write needs all four. Reads show whatever there is, and an emergency abort must work without any measurement,
    because stopping a running write is safer than leaving it alone. `safety.standstill` decides when an explicit
    operator confirmation may stand in for speed or gear; nothing stands in for voltage or RPM.
    """
    return () if emergency_abort or is_read_only_risk(risk) else VEHICLE_STATE_SIGNALS


def missing_signals(values: Mapping[SignalName, Any]) -> list[str]:
    """Signals without a value, in a fixed order, for reports that show partial data with a warning."""
    return [name for name in VEHICLE_STATE_SIGNALS if name in values and values[name] in (None, "")]


def engine_may_run(risk: str, allow_engine_running: bool) -> bool:
    """The engine-running exception exists for service procedures only."""
    return bool(allow_engine_running) and risk == "service_actuation"


# --- 5. Verdicts shared by SafetyGate, the final check before dispatch and the tools ----------------------------------


@dataclass(frozen=True)
class VoltageVerdict:
    """Judgement of the lowest and the highest supply reading, each on its own."""

    required_v: float
    hard_floor_v: float
    max_v: float = MAX_SAFE_VOLTAGE_V
    warn_above_v: float = ELEVATED_VOLTAGE_WARN_V
    lowest_v: float | None = None
    highest_v: float | None = None
    invalid_detail: str = ""

    @property
    def missing(self) -> bool:
        return self.lowest_v is None or self.highest_v is None

    @property
    def below_floor(self) -> bool:
        return self.lowest_v is not None and self.lowest_v < self.hard_floor_v

    @property
    def below_required(self) -> bool:
        return self.lowest_v is not None and self.lowest_v < self.required_v

    @property
    def too_high(self) -> bool:
        return self.highest_v is not None and self.highest_v > self.max_v

    @property
    def elevated(self) -> bool:
        return self.highest_v is not None and not self.too_high and self.highest_v > self.warn_above_v

    @property
    def ok(self) -> bool:
        return not (self.missing or self.below_floor or self.below_required or self.too_high)


def judge_voltage(risk: str, cfg_or_safety: Any, voltage_v: Any, min_v: Any = None, max_v: Any = None) -> VoltageVerdict:
    """Compares exact, unrounded battery readings with the window of a risk. One unusable value spoils the sample."""
    risk_l = str(risk or "").strip().lower()
    floor = (
        MIN_VOLTAGE_CLEAR_FAULTS_V
        if risk_l == "clear_faults"
        else (MIN_VOLTAGE_FLASH_V if risk_l in ("flash", "security_lifecycle") else MIN_VOLTAGE_CODING_V)
    )
    required = effective_min_voltage_v(cfg_or_safety, risk_l)
    vals: list[float] = []
    for label, raw in (("voltage_v", voltage_v), ("voltage_min_v", min_v), ("voltage_max_v", max_v)):
        if raw is None:
            continue
        num = finite_number(raw)
        if num is None:
            return VoltageVerdict(required, floor, invalid_detail=f"{label}={raw!r}")
        vals.append(num)
    if not vals:
        return VoltageVerdict(required, floor)
    return VoltageVerdict(required, floor, lowest_v=min(vals), highest_v=max(vals))


EngineState = Literal["ok", "conflict", "missing", "invalid", "running", "window_undefined", "out_of_window"]


def running_window(window: Sequence[Any] | None) -> tuple[float, float] | None:
    """The approved RPM window of an engine-running procedure, or None when it is not a usable range above zero."""
    if window is None or len(window) != 2:
        return None
    low, high = finite_number(window[0]), finite_number(window[1])
    if low is None or high is None or not 0.0 < low <= high <= MAX_ENGINE_RUNNING_WINDOW_RPM:
        return None
    return low, high


def judge_engine_speed(
    rpm: Any,
    conflict: Any = "",
    *,
    may_run: bool = False,
    window: Sequence[Any] | None = None,
    must_be_off: bool = True,
) -> EngineState:
    """Judges a measured engine speed: exactly 0 RPM, or inside the window of an engine-running procedure."""
    limits = running_window(window) if may_run else None
    if may_run and limits is None:
        return "window_undefined"
    if str(conflict or "").strip():
        return "conflict"
    if rpm is None:
        return "missing"
    num = finite_number(rpm)
    if num is None:
        return "invalid"
    if limits is not None:
        return "ok" if limits[0] <= num <= limits[1] else "out_of_window"
    return "running" if must_be_off and num != 0.0 else "ok"


def live_sample_failure(
    samples: LiveSamples,
    *,
    risk: str,
    cfg_or_safety: Any,
    allow_engine_running: bool = False,
    window: Sequence[Any] | None = None,
) -> str:
    """Reason why voltage or RPM forbid sending a write now, or ''. Speed and gear follow in `safety.standstill`."""
    volts = judge_voltage(risk, cfg_or_safety, samples.voltage_v, samples.voltage_min_v, samples.voltage_max_v)
    if volts.missing:
        return "voltage_expired_or_missing"
    if not is_read_only_risk(risk):
        if volts.below_floor or volts.below_required:
            return f"voltage_out_of_range({volts.lowest_v:.3f}V,required>={volts.required_v:.1f}V)"
        if volts.too_high:
            return f"voltage_out_of_range({volts.highest_v:.3f}V,max<={volts.max_v:.1f}V)"
    safety_obj = getattr(cfg_or_safety, "safety", cfg_or_safety)
    state = judge_engine_speed(
        samples.rpm,
        samples.rpm_conflict,
        may_run=engine_may_run(risk, allow_engine_running),
        window=window,
        must_be_off=bool(getattr(safety_obj, "require_engine_off", True)),
    )
    if state == "ok":
        return ""
    if state == "conflict":
        return f"rpm_conflict({samples.rpm_conflict})"
    if state in ("missing", "invalid"):
        return "rpm_expired_or_missing"
    if state == "window_undefined":
        return "rpm_window_undefined"
    return f"{'engine_running' if state == 'running' else 'rpm_out_of_window'}({float(samples.rpm):.0f}RPM)"
