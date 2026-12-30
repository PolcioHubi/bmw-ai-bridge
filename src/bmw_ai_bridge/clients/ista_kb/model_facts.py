"""What a model filter such as `F48 B48A20O0` says about the attributes used in ISTA validity expressions."""

from __future__ import annotations

import re

from ...presets import normalize_chassis_code
from .validity_expr import Facts, Node, evaluate, values_of

# Brand of each chassis as paired with it in ISTA validities; every other E/F/G/U/NA chassis is a BMW PKW.
_MINI = frozenset(
    "F54 F55 F56 F57 F60 F65 F66 F67 J01 J05 R50 R52 R53 R55 R56 R57 R58 R59 R60 R61 U25".split()
)
_BMW_I = frozenset({"I01", "I12", "I15", "I20"})
_GROUP_BRANDS = frozenset({"BMW PKW", "BMW I", "MINI PKW", "ROLLS-ROYCE PKW"})
# B48A20O0: B48, 2.0 l, power class O, technical update 0. Shorter codes do not name the last three.
_FULL_ENGINE_RE = re.compile(r"[A-Z]\d{2}[A-Z](\d{2})([A-Z])(\d)")
_ENGINE_PART = {"MOTHubraumDrehmoment": 1, "MOTLeistungsklasse": 2, "MOTUeberarbeitung": 3}


def _brand_of(chassis: str) -> str:
    if chassis.startswith("RR"):
        return "ROLLS-ROYCE PKW"
    if chassis in _MINI:
        return "MINI PKW"
    if chassis in _BMW_I:
        return "BMW I"
    return "BMW PKW" if chassis[:1] in "EFGUN" else ""


def _all_agree(results: set[bool | None]) -> bool | None:
    return results.pop() if len(results) == 1 else None


def _brand(chassis: str, value: str) -> bool | None:
    known = _brand_of(chassis) if chassis else ""
    if known:
        return value == known
    # BMW engines are also listed for boats, Morgan or Ineos cars; a filter for this bridge never means those.
    return None if value in _GROUP_BRANDS or not value else False


def _engine(engines: list[str], name: str, value: str) -> bool | None:
    results: set[bool | None] = set()
    for engine in engines:
        if name in _ENGINE_PART:
            full = _FULL_ENGINE_RE.fullmatch(engine)
            results.add(full[_ENGINE_PART[name]] == value if full else None)
        elif engine.startswith(value):
            results.add(True)
        else:
            results.add(None if value.startswith(engine) else False)
    return _all_agree(results)


def _facts(chassis: str, engines: list[str]) -> Facts:
    def fact(name: str, op: str, value: str) -> bool | None:
        if op not in ("=", "!=", "<>") or not value:
            return None
        val = value.upper()
        known: bool | None = None
        if name == "EBezeichnung" and chassis:
            known = normalize_chassis_code(val) == chassis
        elif name == "Marke":
            known = _brand(chassis, val)
        elif engines and (name in ("MOTBaureihe", "MOTBezeichnung") or name in _ENGINE_PART):
            known = _engine(engines, name, val)
        return known if known is None or op == "=" else not known

    return fact


def assess_expression(node: Node, *, chassis: str = "", family_prefix: str = "", engines: list[str]) -> str:
    """'match', 'mismatch' or 'unverified' for the car a filter describes.

    A family filter (F4X) stands for any of its members, so one matching member is enough.
    """
    cars = [chassis]
    if family_prefix:
        named = {normalize_chassis_code(v) for v in values_of(node, "EBezeichnung")}
        cars = [*sorted(c for c in named if c.startswith(family_prefix)), f"{family_prefix}?"]
    results = {evaluate(node, _facts(car, engines)) for car in cars}
    if True in results:
        return "match"
    return "unverified" if None in results else "mismatch"
