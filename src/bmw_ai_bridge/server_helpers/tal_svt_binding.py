"""Checks that the software a TAL would write is the software named by the SVT_soll given together with it."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Collection, Iterator

from .coding_validation import (
    _INACTIVE_TAL_STATUSES,
    _TAL_CATEGORY_CANON,
    _local_tag,
    _parse_tal_diag_address,
    parse_svt_all_ecus,
)

# Categories that write software parts, and the part classes an SVT lists for every ECU.
_WRITING_CATEGORIES = frozenset({"blUpdate", "swDeploy", "cdDeploy"})
_COMPARED_CLASSES = frozenset({"BTLD", "SWFL", "CAFD"})
_MAX_LISTED = 20
# Categories whose transactions name a file in psdzdata/swe/<class>.
_FILE_CATEGORIES = frozenset({"blUpdate", "swDeploy", "cdDeploy", "ibaDeploy", "gatewayTableDeploy"})
_SWE_EXTENSIONS = {"cafd": "caf", "fafp": "fap"}


def _status(el: ET.Element) -> str:
    return next((v.strip().lower() for k, v in el.attrib.items() if _local_tag(k) == "status"), "")


def _part(el: ET.Element) -> tuple[str, str, int, int, int] | None:
    vals = {_local_tag(c.tag): (c.text or "").strip() for c in el}
    try:
        return (
            vals["processclass"].upper(), vals["id"].lower(),
            int(vals["mainversion"]), int(vals["subversion"]), int(vals["patchversion"]),
        )
    except (KeyError, ValueError):
        return None


def _active_writes(
    tal_root: ET.Element, in_scope_ecus: Collection[str], categories: Collection[str], allowed_categories: Collection[str] | None
) -> Iterator[tuple[str, str, ET.Element]]:
    """Yields (ECU, category, transaction) of every active write in scope; deletions are not writes."""
    allowed = None if allowed_categories is None else {c.lower() for c in allowed_categories}
    for line in (e for e in tal_root.iter() if _local_tag(e.tag) == "talline"):
        ecu = _parse_tal_diag_address(line)
        if ecu not in in_scope_ecus or _status(line) in _INACTIVE_TAL_STATUSES:
            continue
        for action in line:
            category = _TAL_CATEGORY_CANON.get(_local_tag(action.tag))
            if (
                category is None
                or category not in categories
                or (allowed is not None and category.lower() not in allowed)
                or _status(action) in _INACTIVE_TAL_STATUSES
            ):
                continue
            for ta in action:
                tag = _local_tag(ta.tag)
                if tag.endswith("ta") and "delete" not in tag and _status(ta) not in _INACTIVE_TAL_STATUSES:
                    yield ecu, category, ta


def _part_label(ecu: str, part: tuple[str, str, int, int, int]) -> str:
    return f"0x{ecu.upper()} {part[0]}-{part[1].upper()}-{part[2]:03d}_{part[3]:03d}_{part[4]:03d}"


def find_missing_swe_files(
    tal_path: Path, swe_dir: Path, tal_inspection: dict[str, Any], allowed_categories: Collection[str] | None
) -> dict[str, Any]:
    """Names the software files the TAL needs but the configured PSdZData does not contain (E-Sys stops with C201 then).

    It only warns: E-Sys can be set to another PSdZData folder than this server, and a signed local NCD can replace a CAFD.
    """
    if not swe_dir.is_dir():
        return {"swe_check": f"Not checked: '{swe_dir}' does not exist."}
    ecus = {str(e).lower().removeprefix("0x") for e in tal_inspection.get("effective_ecus_hex") or []}
    missing: dict[str, None] = {}
    for ecu, _category, ta in _active_writes(ET.parse(tal_path).getroot(), ecus, _FILE_CATEGORIES, allowed_categories):
        part_el = next((c for c in ta if _local_tag(c.tag) == "sgbmid"), None)
        part = _part(part_el) if part_el is not None else None
        if part is None:
            continue
        cls = part[0].lower()
        folder = swe_dir / cls
        version = f"{part[2]:03d}_{part[3]:03d}_{part[4]:03d}"
        # A few parts are stored as a folder without a file extension.
        names = (f"{cls}_{part[1]}.{_SWE_EXTENSIONS.get(cls, 'bin')}.{version}", f"{cls}_{part[1]}_{version}")
        if folder.is_dir() and not any((folder / n).exists() for n in names):
            missing[_part_label(ecu, part)] = None
    if not missing:
        return {}
    return {
        "missing_swe_count": len(missing),
        "missing_swe_files": list(missing)[:_MAX_LISTED],
        "missing_swe_warning": (
            f"{len(missing)} software file(s) of this TAL are missing in '{swe_dir}'. E-Sys will stop with C201 before flashing. "
            "Install the PSdZData that contains them. A missing CAFD is accepted only if a signed local NCD replaces it."
        ),
    }


def _written_part(ta: ET.Element) -> ET.Element | None:
    """The part one transaction writes. A bootloader updater names the bootloader it carries separately."""
    by_tag = {_local_tag(c.tag): c for c in ta}
    contained = by_tag.get("containedbootloader")
    return contained if contained is not None else by_tag.get("sgbmid")


def check_tal_against_svt_soll(
    tal_root: ET.Element,
    svt_soll_path: Path,
    *,
    in_scope_ecus: Collection[str],
    allowed_categories: Collection[str] | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Compares every active write of BTLD/SWFL/CAFD in scope with the SVT_soll entry of the same ECU.

    A TAL needs no VIN, so this comparison is what ties it to the given SVT_soll. Deletions are not compared, because
    a deleted part is by definition absent from SVT_soll.
    """
    ecus, err = parse_svt_all_ecus(svt_soll_path, allow_duplicates=True)
    if err is not None:
        return {}, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_SVT", "error": err}
    checked = 0
    foreign: list[str] = []
    for ecu, _category, ta in _active_writes(tal_root, in_scope_ecus, _WRITING_CATEGORIES, allowed_categories):
        part_el = _written_part(ta)
        part = _part(part_el) if part_el is not None else None
        if part is None or part[0] not in _COMPARED_CLASSES:
            continue
        checked += 1
        # Parts of smart actuators may be listed at the actuator itself or at its master.
        if not any(part in entry.svk_components for addr, entry in ecus.items() if addr[:2] == ecu):
            foreign.append(_part_label(ecu, part))
    info: dict[str, Any] = {"svt_soll": svt_soll_path.name, "parts_checked": checked, "parts_not_in_svt_soll": len(foreign)}
    if foreign:
        return info, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_TAL_SVT_MISMATCH",
            "error": (
                f"The TAL writes {len(foreign)} software part(s) that '{svt_soll_path.name}' does not list for the same ECU. "
                "The TAL and SVT_soll come from different calculations or different cars."
            ),
            "parts_not_in_svt_soll": foreign[:_MAX_LISTED],
            "remediation": "Calculate both files again in one esys_svt_tal_calculate call and pass them together.",
        }
    return info, None
