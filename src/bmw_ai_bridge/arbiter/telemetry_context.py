"""Which cached live measurements exist and how they are dropped; what they prove is judged by `measurement_policy`."""

from __future__ import annotations

from typing import Any

from ..measurement_policy import interface_family as interface_family
from ..measurement_policy import is_unproven_dual_dme_zero as is_unproven_dual_dme_zero

_VOLTAGE_KEYS = ("voltage_v", "voltage_min_v", "voltage_max_v", "voltage_updated_mono", "voltage_source")
_RPM_KEYS = ("rpm", "rpm_updated_mono", "rpm_source", "rpm_bank1_updated_mono", "rpm_bank2_updated_mono")
_SPEED_KEYS = ("vehicle_speed_kmh", "speed_updated_mono", "speed_source")
_GEAR_KEYS = ("gear_position", "gear_updated_mono", "gear_source")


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


def has_unproven_dual_dme_zero(ctx: dict[str, Any]) -> bool:
    """`is_unproven_dual_dme_zero` for the RPM sample stored in `ctx`."""
    return is_unproven_dual_dme_zero(ctx.get("rpm"), ctx.get("rpm_bank1_updated_mono"), ctx.get("rpm_bank2_updated_mono"))
