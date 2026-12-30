"""Pure Layer-0 VIN policy: what a VIN reading is, and what several readings prove about the vehicle.

Every Python module asks this one for the format, the seven-character suffix, padding, placeholders and agreement.
The native workers keep their own independent check. Being well formed and belonging to this vehicle are separate
questions here; so is the check digit, which European BMW VINs need not satisfy.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Literal

FULL_VIN_LENGTH = 17
SHORT_VIN_LENGTH = 7
# ISO 3779 leaves out I, O and Q.
FULL_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{17}$")
SHORT_VIN_RE = re.compile(r"^[A-HJ-NPR-Z0-9]{7}$")
_VIN_TOKEN_RE = re.compile(r"(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])")

# What ECUs and exports store in an unprogrammed VIN field.
_PLACEHOLDER_CHARS = frozenset("0FXY* ")
# What ECUs put in front of a short VIN to fill a 17-character field.
_PADDING_CHARS = frozenset("0FXYZ*")
_PADDING_LENGTH = FULL_VIN_LENGTH - SHORT_VIN_LENGTH

VinKind = Literal["full", "short", "placeholder", "missing", "malformed"]
# "not_comparable": nothing disagrees, but no pair of full VINs proves the match either.
VinDecision = Literal["same_vehicle", "conflict", "not_comparable", "unknown"]


def normalize_vin(raw: Any) -> str:
    """Upper-case text without surrounding whitespace; "" for a missing value."""
    if raw is None or isinstance(raw, bool):
        return ""
    return str(raw).strip().upper()


def is_placeholder_vin(raw: Any) -> bool:
    """True for a filled field that holds no VIN: one repeated character, or fill characters only."""
    v = normalize_vin(raw)
    return bool(v) and (len(set(v)) == 1 or set(v) <= _PLACEHOLDER_CHARS)


def _padded_short_vin(v: str) -> str:
    """The short VIN inside a padded 17-character field, else ""."""
    if len(v) != FULL_VIN_LENGTH or v[0] not in _PADDING_CHARS or len(set(v[:_PADDING_LENGTH])) != 1:
        return ""
    tail = v[_PADDING_LENGTH:]
    return tail if SHORT_VIN_RE.fullmatch(tail) and len(set(tail)) > 1 else ""


def classify_vin(raw: Any) -> VinKind:
    """Kind of one VIN value as it stands. A padded short VIN is malformed until `normalize_ecu_vin` unpacks it."""
    v = normalize_vin(raw)
    if not v:
        return "missing"
    if is_placeholder_vin(v):
        return "placeholder"
    if FULL_VIN_RE.fullmatch(v):
        return "malformed" if _padded_short_vin(v) else "full"
    return "short" if SHORT_VIN_RE.fullmatch(v) else "malformed"


def is_valid_full_vin(raw: Any) -> bool:
    """True for a well-formed 17-character VIN. Says nothing about the check digit or about which car it is."""
    return classify_vin(raw) == "full"


def is_valid_short_vin(raw: Any) -> bool:
    """True for a well-formed seven-character VIN, which never authorises a write."""
    return classify_vin(raw) == "short"


def normalize_ecu_vin(raw: Any) -> str:
    """VIN text as an ECU returned it, without the 18th character of a CAS FGNR and without fill before a short VIN."""
    v = normalize_vin(raw)
    if len(v) == FULL_VIN_LENGTH + 1 and FULL_VIN_RE.fullmatch(v[:FULL_VIN_LENGTH]) and len(set(v[:FULL_VIN_LENGTH])) > 1:
        v = v[:FULL_VIN_LENGTH]
    return _padded_short_vin(v) or v


def vin_suffix(raw: Any) -> str:
    """The last seven characters, which a full and a short VIN have in common."""
    return normalize_vin(raw)[-SHORT_VIN_LENGTH:]


def find_full_vins(text: str) -> list[str]:
    """Every well-formed full VIN that stands alone in a text such as a folder name."""
    return [tok for tok in _VIN_TOKEN_RE.findall(text.upper()) if is_valid_full_vin(tok)]


@dataclass(frozen=True)
class VinReading:
    """One VIN value together with where it came from."""

    value: str
    kind: VinKind
    source: str = ""
    # False when part of the response was lost: the missing part could have held a contradicting VIN.
    complete: bool = True
    padded: bool = False

    @property
    def usable(self) -> bool:
        return self.kind in ("full", "short")


def read_vin(raw: Any, *, source: str = "", complete: bool = True) -> VinReading:
    """Turns a value from an ECU, a gateway or a document into a reading."""
    value = normalize_ecu_vin(raw)
    return VinReading(value, classify_vin(value), source, complete, padded=bool(_padded_short_vin(normalize_vin(raw))))


@dataclass
class VinReadings:
    """All VIN readings of one session. Nothing is ever dropped, so a later reply cannot lift an earlier conflict."""

    readings: list[VinReading] = field(default_factory=list)

    @classmethod
    def of(cls, values: Iterable[Any]) -> VinReadings:
        return cls([read_vin(v) for v in values])

    def add(self, raw: Any, *, source: str = "", complete: bool = True) -> VinReading:
        reading = read_vin(raw, source=source, complete=complete)
        self.readings.append(reading)
        return reading

    def _values(self, kind: VinKind) -> list[str]:
        return list(dict.fromkeys(r.value for r in self.readings if r.kind == kind))

    @property
    def full_vins(self) -> list[str]:
        return self._values("full")

    @property
    def short_vins(self) -> list[str]:
        return self._values("short")

    @property
    def all_vins(self) -> list[str]:
        return [*self.full_vins, *self.short_vins]

    @property
    def full_conflict(self) -> bool:
        return len(self.full_vins) > 1

    @property
    def suffix_conflict(self) -> bool:
        """The last seven characters disagree and a short VIN is involved; full VINs alone are a `full_conflict`."""
        return bool(self.short_vins) and len({vin_suffix(v) for v in self.all_vins}) > 1

    @property
    def conflict(self) -> bool:
        return self.full_conflict or self.suffix_conflict

    @property
    def decision(self) -> VinDecision:
        if self.conflict:
            return "conflict"
        if self.full_vins:
            return "same_vehicle"
        return "not_comparable" if any(r.kind in ("short", "malformed") for r in self.readings) else "unknown"

    @property
    def best_vin(self) -> str:
        """The VIN that everything agrees on, only as an observation: it may be short or come from an incomplete read."""
        return "" if self.conflict else next(iter(self.all_vins), "")

    @property
    def verified_vin(self) -> str:
        """The full VIN, when nothing disagrees with it and at least one complete response stated it."""
        if self.decision != "same_vehicle" or not any(r.kind == "full" and r.complete for r in self.readings):
            return ""
        return self.full_vins[0]

    def sources(self) -> dict[str, list[str]]:
        """Which sources stated which VIN."""
        out: dict[str, list[str]] = {}
        for r in self.readings:
            if r.usable and r.source and r.source not in out.setdefault(r.value, []):
                out[r.value].append(r.source)
        return {v: s for v, s in out.items() if s}

    def agreement(self) -> dict[str, Any]:
        """The decision in the shape that tool responses use."""
        return {
            "best_vin": self.best_vin,
            "full_vins": self.full_vins,
            "short_vins": self.short_vins,
            "vin_conflict": self.full_conflict,
            "vin_suffix_conflict": self.suffix_conflict,
        }


def vins_conflict(values: Iterable[Any]) -> bool:
    """True when the values cannot all belong to one vehicle. Missing values and placeholders never decide."""
    return VinReadings.of(values).conflict


def compare_vins(a: Any, b: Any) -> VinDecision:
    """Compares two values as they stand. Only two equal full VINs are the same vehicle; a matching suffix is not."""
    kinds = {classify_vin(a), classify_vin(b)}
    if kinds & {"missing", "placeholder"}:
        return "unknown"
    if "malformed" in kinds:
        return "not_comparable"
    if kinds == {"full"}:
        return "same_vehicle" if normalize_vin(a) == normalize_vin(b) else "conflict"
    return "not_comparable" if vin_suffix(a) == vin_suffix(b) else "conflict"


def vins_agree(a: Any, b: Any) -> bool:
    """True when both are real VINs and nothing in them disagrees. A short VIN agrees by suffix, which proves nothing."""
    usable = {"full", "short"}
    return classify_vin(a) in usable and classify_vin(b) in usable and compare_vins(a, b) != "conflict"


def document_vin_matches(document_vin: Any, target_vin: Any) -> bool:
    """True when a VIN written in an FA, SVT, TAL or backup may stand next to the target vehicle's full VIN.

    A document that names something unreadable is refused like one that names another car.
    """
    doc, target = normalize_vin(document_vin), normalize_vin(target_vin)
    return bool(doc) and (doc == target or (is_valid_full_vin(target) and vins_agree(doc, target)))


def document_vins_conflict(document_vins: Iterable[Any]) -> bool:
    """True when the VINs of one or more documents cannot describe one vehicle, unreadable extra values included."""
    distinct = list(dict.fromkeys(v for v in map(normalize_vin, document_vins) if v))
    if len(distinct) < 2:
        return False
    return any(classify_vin(v) not in ("full", "short") for v in distinct) or vins_conflict(distinct)


def hint_selects_vin(hint: Any, vin: Any) -> bool:
    """True when a VIN hint picks this vehicle: a full hint needs the same full VIN, a short one the same suffix."""
    return vins_agree(hint, vin) and (is_valid_short_vin(hint) or is_valid_full_vin(vin))


# ISO 3779 transliteration and weights of the North American check digit (position 9).
VIN_TRANSLIT: dict[str, int] = {
    "0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7, "8": 8, "9": 9,
    "A": 1, "B": 2, "C": 3, "D": 4, "E": 5, "F": 6, "G": 7, "H": 8,
    "J": 1, "K": 2, "L": 3, "M": 4, "N": 5, "P": 7, "R": 9,
    "S": 2, "T": 3, "U": 4, "V": 5, "W": 6, "X": 7, "Y": 8, "Z": 9,
}
VIN_WEIGHTS: tuple[int, ...] = (8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2)


def expected_nhtsa_check_digit(vin: Any) -> str | None:
    """The check digit that 49 CFR 565 asks for, or None when the value is not 17 VIN characters.

    Mandatory in North America only. It must never decide whether a VIN is valid or which vehicle it belongs to; the
    callers that need it are the VIN decoder and the E-Sys code path that enforces it.
    """
    v = normalize_vin(vin)
    if not FULL_VIN_RE.fullmatch(v):
        return None
    rem = sum(VIN_TRANSLIT[ch] * w for ch, w in zip(v, VIN_WEIGHTS)) % 11
    return "X" if rem == 10 else str(rem)


def has_valid_nhtsa_check_digit(vin: Any) -> bool:
    """True when position 9 holds the North American check digit."""
    expected = expected_nhtsa_check_digit(vin)
    return expected is not None and normalize_vin(vin)[8] == expected
