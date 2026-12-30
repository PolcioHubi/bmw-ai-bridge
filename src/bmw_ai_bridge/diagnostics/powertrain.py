"""Which engine ECUs a vehicle must have, and whether a scan really reached them."""

from __future__ import annotations

import re
from collections.abc import Collection
from dataclasses import dataclass
from typing import Any, Literal

PowertrainTopology = Literal["bev", "phev", "ice", "unknown"]

HV_GROUPS: frozenset[str] = frozenset({"g_eme", "g_eme2", "g_sme", "g_mrsme"})
PRIMARY_ENGINE_GROUPS: frozenset[str] = frozenset({"g_motor", "d_motor", "g_mrmot"})
SECOND_ENGINE_GROUPS: frozenset[str] = frozenset({"g_motor2", "d_motor2"})
# The i3 range extender has its own DME group instead of g_motor.
_RANGE_EXTENDER_GROUP = "g_re_dme"

_COMBUSTION_ENGINE_RE = re.compile(r"[A-Z]{1,2}\d{1,2}")
_PLUG_IN_MODEL_RE = re.compile(r"iperformance|\brex\b|\bi8\b|\d{2,3}l?e\b|cooper\s+se\s+all4", re.IGNORECASE)


@dataclass(frozen=True)
class VehicleFacts:
    """What the caller knows for certain about the scanned vehicle (never a hint)."""

    verified_vin: str = ""
    known_dual_dme: bool = False


@dataclass(frozen=True)
class PowertrainCoverage:
    """Reach of a scan over the powertrain; an answering HV ECU is not an answering engine ECU."""

    topology: PowertrainTopology
    engine_responded: bool
    hv_responded: bool
    missing_engine_ecus: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        """Every engine ECU this vehicle must have was reached; for a confirmed BEV, its HV system was."""
        if self.missing_engine_ecus:
            return False
        return self.engine_responded or (self.topology == "bev" and self.hv_responded)

    def to_dict(self) -> dict[str, Any]:
        return {
            "topology": self.topology,
            "engine_responded": self.engine_responded,
            "hv_responded": self.hv_responded,
            "missing_engine_ecus": list(self.missing_engine_ecus),
            "complete": self.complete,
        }


def classify_powertrain_topology(type_info: dict[str, Any] | None) -> PowertrainTopology:
    """Topology from the typekey table: `-` in the engine column means that the model has no combustion engine.

    An empty column, or a model sold with an optional range extender, proves nothing.
    """
    info = type_info or {}
    engine = str(info.get("engine") or "").strip().upper()
    model = str(info.get("model") or "").strip()
    if engine == "-":
        return "unknown" if re.search(r"\brex\b", model, re.IGNORECASE) else "bev"
    if not _COMBUSTION_ENGINE_RE.match(engine):
        return "unknown"
    return "phev" if _PLUG_IN_MODEL_RE.search(model) else "ice"


def assess_powertrain_coverage(
    responding_groups: Collection[str],
    *,
    topology: PowertrainTopology,
    known_dual_dme: bool = False,
    primary_group: str = "g_motor",
) -> PowertrainCoverage:
    """Compares the groups that answered IDENT with the engine ECUs the vehicle must have."""
    groups = {str(g).strip().lower() for g in responding_groups}
    engine_responded = bool(groups & (PRIMARY_ENGINE_GROUPS | {_RANGE_EXTENDER_GROUP}))
    missing: list[str] = []
    if topology != "bev":
        if not engine_responded:
            missing.append(primary_group)
        if known_dual_dme and not groups & SECOND_ENGINE_GROUPS:
            missing.append("d_motor2" if primary_group.startswith("d_") else "g_motor2")
    return PowertrainCoverage(
        topology=topology,
        engine_responded=engine_responded,
        hv_responded=bool(groups & HV_GROUPS),
        missing_engine_ecus=tuple(missing),
    )
