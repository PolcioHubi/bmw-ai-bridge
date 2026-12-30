"""Pure rules for cached live measurements: which samples exist, what channel they came from, what they prove."""

from __future__ import annotations

from typing import Any

_VOLTAGE_KEYS = ("voltage_v", "voltage_min_v", "voltage_max_v", "voltage_updated_mono", "voltage_source")
_RPM_KEYS = ("rpm", "rpm_updated_mono", "rpm_source", "rpm_bank1_updated_mono", "rpm_bank2_updated_mono")
_SPEED_KEYS = ("vehicle_speed_kmh", "speed_updated_mono", "speed_source")
_GEAR_KEYS = ("gear_position", "gear_updated_mono", "gear_source")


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


def drop_samples(
    ctx: dict[str, Any],
    *,
    voltage: bool = False,
    rpm: bool = False,
    speed: bool = False,
    gear: bool = False,
) -> None:
    """Removes cached measurements in place.

    `rpm_conflict` / `gear_conflict` stay: they are blockers, and only a fresh unambiguous reading may lift them.
    """
    for wanted, keys in ((voltage, _VOLTAGE_KEYS), (rpm, _RPM_KEYS), (speed, _SPEED_KEYS), (gear, _GEAR_KEYS)):
        if wanted:
            for key in keys:
                ctx.pop(key, None)


def _is_stamp(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool) and val >= 0.0


def is_unproven_dual_dme_zero(rpm: Any, bank1_mono: Any, bank2_mono: Any) -> bool:
    """True for a zero RPM that both engine ECUs of a dual-DME car did not confirm; a positive RPM always counts."""
    if not isinstance(rpm, (int, float)) or isinstance(rpm, bool) or rpm > 0.0:
        return False
    return not (_is_stamp(bank1_mono) and _is_stamp(bank2_mono))


def has_unproven_dual_dme_zero(ctx: dict[str, Any]) -> bool:
    """`is_unproven_dual_dme_zero` for the RPM sample stored in `ctx`."""
    return is_unproven_dual_dme_zero(ctx.get("rpm"), ctx.get("rpm_bank1_updated_mono"), ctx.get("rpm_bank2_updated_mono"))
