"""The caller identity PSdZ needs for TALs and some codings: from the bridge config, else from the installed E-Sys."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from pathlib import Path

from ..config import PSDZ_USE_CASES, PsdzIdentityConfig

# Config field -> key in Esys.properties. The key PlantID may also name another key, see _organisation_in_esys().
_ESYS_KEYS = {
    "dealer_id": "DealerID",
    "plant_id": "PlantID",
    "tester_serial": "ProgrammierGeraeteSeriennummer",
    "tester_usage_code": "Testereinsatzkennung",
    "programming_use_case": "ProgrammingSequenceUseCase",
}
_FLAGS = {name: "--" + name.replace("_", "-") for name in _ESYS_KEYS}
_MAX_SERIAL = 0xFFFFFFFE

# Commands whose result depends on the identity. The others give the same reply with or without it.
IDENTITY_COMMANDS = frozenset({
    "info", "calculate_svt_tal", "generate_ncd", "verify_ncd", "diff_ncd", "diff_fa_coding", "fwl_to_ncd", "patch_ncd", "patch_fdl",
    "sign_ncd", "idr_tal",
})


@dataclass(frozen=True)
class PsdzIdentity:
    """All five values, or none: PSdZ does not start with only some of them."""

    values: dict[str, str] = field(default_factory=dict, repr=False)
    warning: str = ""
    config_error: str = ""

    def worker_args(self) -> list[str]:
        return [part for name, value in self.values.items() for part in (_FLAGS[name], value)]


def esys_properties_path(esys_home: Path) -> Path:
    return esys_home / "config" / "Esys.properties"


def _read_properties(path: Path) -> dict[str, str]:
    # Java property files are ISO-8859-1. The keys used here have plain ASCII values without escapes or continued lines.
    found: dict[str, str] = {}
    for line in path.read_text(encoding="iso-8859-1").splitlines():
        match = re.match(r"\s*([A-Za-z]+)\s*[=:]\s*(.*?)\s*$", line)
        if match:
            found[match[1]] = match[2]
    return found


def _organisation_in_esys(props: dict[str, str]) -> str:
    """The PlantID that E-Sys gives to PSdZ. In its file, the key PlantID says where the number is (PropertyManager.getPlantID)."""
    selected = props.get("PlantID", "")
    if selected == "PlantID":
        return props.get("PlantIDhex", "")
    if selected == "SystemSupplierID":
        supplier = props.get("SystemSupplierIDdec", "")
        return str(int(supplier, 16)) if re.fullmatch(r"0*[0-9]{1,2}", supplier) else supplier
    return selected


def _hex(value: str) -> int | None:
    return int(value, 16) if re.fullmatch(r"[0-9A-Fa-f]{1,10}", value) else None


def _problems(values: dict[str, str]) -> dict[str, str]:
    """Field -> why PSdZ would refuse it. The reason never repeats the value."""
    bad: dict[str, str] = {}
    dealer, plant, serial = (_hex(values[k]) for k in ("dealer_id", "plant_id", "tester_serial"))
    if dealer is None or dealer > 0xFFFF:  # both numbers are stored in two bytes of the ECU fingerprint
        bad["dealer_id"] = "must be a hexadecimal number of up to 4 digits"
    if plant is None or plant > 0xFFFF:
        bad["plant_id"] = "must be a hexadecimal number of up to 4 digits"
    if not bad and (dealer == 0) == (plant == 0):
        bad["dealer_id/plant_id"] = "exactly one of the two must be 0"
    if serial is None or serial > _MAX_SERIAL:
        bad["tester_serial"] = "must be a hexadecimal number up to FFFFFFFE"
    if not re.fullmatch(r"[89A-F]", values["tester_usage_code"].upper()):
        bad["tester_usage_code"] = "must be one of 8, 9, A, B, C, D, E, F"
    if values["programming_use_case"].upper() not in PSDZ_USE_CASES:
        bad["programming_use_case"] = "must be one of " + ", ".join(PSDZ_USE_CASES)
    return bad


def _config_error(problems: dict[str, str]) -> str:
    return "Invalid [psdz] section in bridge.toml: " + "; ".join(f"{name} {why}" for name, why in problems.items()) + "."


def resolve_psdz_identity(config: PsdzIdentityConfig | None, esys_home: Path) -> PsdzIdentity:
    """Every empty config field takes the value of the installed E-Sys, as E-Sys itself gives it to PSdZ."""
    explicit = {f.name: str(getattr(config, f.name)) for f in fields(PsdzIdentityConfig)} if config is not None else {}
    explicit = {name: value for name, value in explicit.items() if value}
    if explicit.get("programming_use_case", PSDZ_USE_CASES[0]) not in PSDZ_USE_CASES:
        # Reported also without an E-Sys file: older configs allowed SERVICE and AFTERMARKET, and PSdZ does not start with them.
        return PsdzIdentity(config_error=_config_error({"programming_use_case": "must be one of " + ", ".join(PSDZ_USE_CASES)}))

    path = esys_properties_path(esys_home)
    try:
        props, unreadable = _read_properties(path), ""
    except OSError as exc:
        props, unreadable = {}, f" ({type(exc).__name__})"
    values = {name: props.get(key, "") for name, key in _ESYS_KEYS.items()}
    values["plant_id"] = _organisation_in_esys(props)
    values.update(explicit)
    # A dealer and a plant exclude each other: an organisation set in the config replaces the other one of the E-Sys file.
    for chosen, other in (("dealer_id", "plant_id"), ("plant_id", "dealer_id")):
        if _hex(explicit.get(chosen, "")) and other not in explicit:
            values[other] = "0"

    missing = [name for name, value in values.items() if not value]
    if missing:
        where = "; ".join(f"[psdz] {name} / {_ESYS_KEYS[name]}" for name in missing)
        return PsdzIdentity(warning=(
            f"PSdZ runs without a caller identity, so it cannot calculate a TAL or some codings. Missing: {where}. "
            f"Looked in bridge.toml and in {path}{unreadable}."
        ))
    problems = _problems(values)
    if any(part in explicit for name in problems for part in name.split("/")):
        return PsdzIdentity(config_error=_config_error(problems))
    if problems:
        return PsdzIdentity(warning=(
            f"PSdZ runs without a caller identity, so it cannot calculate a TAL or some codings. {path} has unusable values: "
            + "; ".join(f"{name} {why}" for name, why in problems.items()) + ". Correct them in E-Sys or set [psdz] in bridge.toml."
        ))
    for name in ("dealer_id", "plant_id", "tester_serial", "tester_usage_code", "programming_use_case"):
        values[name] = values[name].upper()
    return PsdzIdentity(values=values)
