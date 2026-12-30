"""TAL line parsing: which ECU a line addresses, which of its actions would run, and what a filter leaves of them."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..safety.validators import master_ecu_hex, normalize_diag_address, normalize_tal_diag_address

_INACTIVE_TAL_STATUSES: frozenset[str] = frozenset(
    {"notexecutable", "excluded", "mustnotbetreated"}
)
# Statuses that mean the action is over or was never needed, so it cannot contradict a disabled parent.
_ENDED_TAL_STATUSES: frozenset[str] = frozenset({
    "inactive", "notrequired", "finished", "finishedwithwarnings", "finishedwitherror", "abortedbyerror", "abortedbyuser",
    "processed", "processedwitherror", "processedwithignorederror",
})

_TAL_CATEGORY_CANON: dict[str, str] = {
    # The TAL itself says blFlash; blUpdate is the name of the same category in the TAL filter.
    "blflash": "blUpdate",
    "blflashta": "blUpdate",
    "blupdate": "blUpdate",
    "blupdateta": "blUpdate",
    "bl_update": "blUpdate",
    "cddeploy": "cdDeploy",
    "cddeployta": "cdDeploy",
    "cd_deploy": "cdDeploy",
    "fscbackup": "fscBackup",
    "fscbackupta": "fscBackup",
    "fsc_backup": "fscBackup",
    "fscdeploy": "fscDeploy",
    "fscdeployta": "fscDeploy",
    "fsc_deploy": "fscDeploy",
    "fscdeployprehwd": "fscDeploy",
    "hwdeinstall": "hwDeinstall",
    "hwdeinstallta": "hwDeinstall",
    "hw_deinstall": "hwDeinstall",
    "hwinstall": "hwInstall",
    "hwinstallta": "hwInstall",
    "hw_install": "hwInstall",
    "idbackup": "idBackup",
    "idbackupta": "idBackup",
    "id_backup": "idBackup",
    "idrestore": "idRestore",
    "idrestoreta": "idRestore",
    "id_restore": "idRestore",
    "swdeploy": "swDeploy",
    "swdeployta": "swDeploy",
    "sw_deploy": "swDeploy",
    "ibadeploy": "ibaDeploy",
    "ibadeployta": "ibaDeploy",
    "iba_deploy": "ibaDeploy",
    "hddupdate": "hddUpdate",
    "hddupdateta": "hddUpdate",
    "hdd_update": "hddUpdate",
    "gatewaytabledeploy": "gatewayTableDeploy",
    "gatewaytabledeployta": "gatewayTableDeploy",
    "gateway_table_deploy": "gatewayTableDeploy",
    "ecuactivate": "ecuActivate",
    "ecuactivateta": "ecuActivate",
    "ecu_activate": "ecuActivate",
    "ecupoll": "ecuPoll",
    "ecupollta": "ecuPoll",
    "ecu_poll": "ecuPoll",
    "ecumirrordeploy": "ecuMirrorDeploy",
    "ecumirrordeployta": "ecuMirrorDeploy",
    "ecu_mirror_deploy": "ecuMirrorDeploy",
    "smactransferstart": "smacTransferStart",
    "smactransferstartta": "smacTransferStart",
    "smac_transfer_start": "smacTransferStart",
    "smactransferstatus": "smacTransferStatus",
    "smactransferstatusta": "smacTransferStatus",
    "smac_transfer_status": "smacTransferStatus",
    "sfadeploy": "sfaDeploy",
    "sfadeployta": "sfaDeploy",
    "sfa_deploy": "sfaDeploy",
}

_NON_ACTION_TAL_CHILD_TAGS = frozenset({
    "talline", "sgbmid", "sgbmids", "expectedsgbmids", "expectedsgbmid",
    "prerequisites", "prerequisite", "cause", "throwable", "target",
    "basevariant", "diagaddress", "diagaddr", "ecu", "identifier",
    "id", "mainversion", "subversion", "patchversion", "processclass",
    "comment", "description", "status", "metadata", "info",
})
_ACTION_TAG_SUFFIXES = (
    "deploy", "update", "backup", "restore", "install", "activate", "poll", "transfer", "action", "flash",
)


@dataclass(frozen=True)
class ParsedTalLine:
    """Canonical parsed representation of a single `<talLine>` element (P1-17)."""

    ecu_hex: str  # Canonical lowercase 2-hex (e.g. "5a") or ""
    status: str  # Normalized lowercase status
    is_active: bool
    active_categories: tuple[str, ...]
    has_explicit_categories: bool
    # Categories with a transaction that is switched on below a line or category that is switched off.
    conflicting_categories: tuple[str, ...] = ()
    raw_address: str = ""  # As written in the file, for messages only


def _local_tag(tag: str) -> str:
    return tag.split("}", 1)[-1].lower()


def _status(el: ET.Element) -> str:
    return next(((v or "").strip().lower() for k, v in el.attrib.items() if _local_tag(k) == "status"), "")


def _is_transaction(el: ET.Element) -> bool:
    """Every transaction element of tal.xsd is named ...TA (cdDeployTA, swDeleteTA, idRestoreLightTA)."""
    tag = _local_tag(el.tag)
    return tag.endswith("ta") and tag not in _NON_ACTION_TAL_CHILD_TAGS


def tal_line_address(el: ET.Element) -> str:
    """The one address a TAL line states: 2 hex digits, 6 for a smart actuator, "" when missing, invalid or contradictory.

    tal.xsd requires diagAddress on every talLine and PSdZ parses it as a hexadecimal number, so there is no TAL line
    without an ECU. Steps for the whole car are <TechnicalTALExecutionAction> elements beside the lines.
    """
    found = {
        normalize_diag_address(v)
        for k, v in el.attrib.items()
        if _local_tag(k) in ("diagaddress", "diagaddr")
    }
    return next(iter(found)) if len(found) == 1 else ""


def _parse_tal_diag_address(el: ET.Element) -> str:
    return master_ecu_hex(tal_line_address(el))


class _LineActions:
    """Collects the categories of one TAL line together with the state of everything above them."""

    def __init__(self, line: ET.Element) -> None:
        self.explicit = False
        self.active: dict[str, None] = {}
        self.conflicts: dict[str, None] = {}
        self.stated: set[str] = set()  # Categories that exist as an element, active or not
        self._own_tags = {child.tag for child in line}
        self._walk(line, disabled=_status(line) in _INACTIVE_TAL_STATUSES, category="")

    def _walk(self, parent: ET.Element, *, disabled: bool, category: str) -> None:
        for el in parent:
            tag = _local_tag(el.tag)
            # previousRun is the log of an earlier run, and a nested line is parsed on its own.
            if tag in ("talline", "previousrun"):
                continue
            canon = _TAL_CATEGORY_CANON.get(tag)
            status = _status(el)
            is_ta = _is_transaction(el)
            owner = canon or (category if is_ta else "")
            off = disabled or status in _INACTIVE_TAL_STATUSES
            if canon:
                self.explicit = True
                self.stated.add(canon)
                if not off and not self._all_transactions_off(el):
                    self.active[canon] = None
            elif (
                el.tag in self._own_tags
                and tag not in _NON_ACTION_TAL_CHILD_TAGS
                and tag.endswith(_ACTION_TAG_SUFFIXES)
            ):
                self.explicit = True
            # Only transactions run, so a category counts through the ones that leave their own status open.
            if owner and disabled and status and status not in _INACTIVE_TAL_STATUSES | _ENDED_TAL_STATUSES and (
                is_ta or any(_is_transaction(ta) and not _status(ta) for ta in el)
            ):
                self.conflicts[owner] = None
            self._walk(el, disabled=off, category=owner or category)

    @staticmethod
    def _all_transactions_off(category_el: ET.Element) -> bool:
        """PSdZ decides per transaction, so a category whose transactions are all switched off does nothing."""
        states = [_status(ta) for ta in category_el if _is_transaction(ta)]
        return bool(states) and all(s in _INACTIVE_TAL_STATUSES for s in states)


def parse_tal_lines(root: ET.Element) -> list[ParsedTalLine]:
    """Single canonical `<talLine>` parser supporting both `diagAddress` and `diagAddr` with normalized hex/status (P1-17)."""
    parsed: list[ParsedTalLine] = []
    for el in root.iter():
        if _local_tag(el.tag) != "talline":
            continue
        line_status = _status(el)
        actions = _LineActions(el)
        explicit = actions.explicit
        active = dict(actions.active)
        for ak, av in el.attrib.items():
            if _local_tag(ak) not in ("category", "categories"):
                continue
            for tok in re.split(r"[\s,;]+", str(av or "").strip()):
                if not tok:
                    continue
                # #14: Any explicit category token (even unrecognized) marks the line as explicit,
                # never falling back to implicit/unknown-action wildcard behavior.
                explicit = True
                canon = _TAL_CATEGORY_CANON.get(tok.lower())
                # The element says whether the action runs; the attribute only names it.
                if canon and canon not in actions.stated:
                    active[canon] = None

        parsed.append(
            ParsedTalLine(
                ecu_hex=_parse_tal_diag_address(el),
                status=line_status,
                is_active=line_status not in _INACTIVE_TAL_STATUSES,
                active_categories=tuple(active),
                has_explicit_categories=explicit,
                conflicting_categories=tuple(actions.conflicts),
                raw_address=" / ".join(
                    (v or "").strip() or "<empty>" for k, v in el.attrib.items() if _local_tag(k) in ("diagaddress", "diagaddr")
                ),
            )
        )
    return parsed


def filter_tal_lines(
    lines: Sequence[ParsedTalLine],
    *,
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
    allowed_categories: set[str] | frozenset[str] | None = None,
    active_only: bool = True,
    require_explicit_categories: bool = False,
) -> list[tuple[ParsedTalLine, tuple[str, ...]]]:
    """Filters parsed TAL lines normalizing ECU hex case BEFORE include/exclude set comparison (P1-17)."""
    inc_set = {normalize_tal_diag_address(a) for a in (include_ecus_hex or []) if normalize_tal_diag_address(a)}
    exc_set = {normalize_tal_diag_address(a) for a in (exclude_ecus_hex or []) if normalize_tal_diag_address(a)}
    allowed_lower = {c.lower() for c in allowed_categories} if allowed_categories is not None else None

    kept: list[tuple[ParsedTalLine, tuple[str, ...]]] = []
    for ln in lines:
        if active_only and not ln.is_active:
            continue
        if inc_set and (not ln.ecu_hex or ln.ecu_hex not in inc_set):
            continue
        if ln.ecu_hex and ln.ecu_hex in exc_set:
            continue
        if ln.has_explicit_categories:
            cats = tuple(
                c for c in ln.active_categories
                if allowed_lower is None or c.lower() in allowed_lower
            )
            if cats:
                kept.append((ln, cats))
        else:
            if require_explicit_categories:
                continue
            if allowed_lower is None or len(allowed_lower) > 0:
                kept.append((ln, ()))
    return kept


def active_global_tal_actions(root: ET.Element) -> list[str]:
    """Names the active steps for the whole car (<TechnicalTALExecutionAction>), which belong to no ECU and no filter."""
    return [
        next((v.strip() for k, v in el.attrib.items() if _local_tag(k) in ("name", "id") and v.strip()), "<unnamed>")
        for el in root
        if _local_tag(el.tag) == "technicaltalexecutionaction"
        and _status(el) not in _INACTIVE_TAL_STATUSES | _ENDED_TAL_STATUSES
    ]


def find_tal_scope_problem(
    lines: Sequence[ParsedTalLine],
    *,
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
    allowed_categories: set[str] | frozenset[str] | None = None,
) -> dict[str, Any] | None:
    """Refuses a TAL whose real scope cannot be told: active actions without one certain ECU, or contradictory statuses.

    Filters cannot make an unknown address safe, because nobody knows which ECU they would have to match. A contradiction
    counts only where the filter lets the action through: PSdZ does not skip an executable transaction just because its
    line is NotExecutable, and its own TALs never contain that mix.
    """
    unaddressed = [
        f"diagAddress={ln.raw_address or '<missing>'}: {', '.join(ln.active_categories) or 'unknown action'}"
        for ln in lines
        if not ln.ecu_hex and ln.is_active and (ln.active_categories or not ln.has_explicit_categories)
    ]
    if unaddressed:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_TAL_ADDRESS_UNRESOLVED",
            "error": (
                f"{len(unaddressed)} active TAL line(s) have a missing, invalid or contradictory ECU address, so the affected "
                f"ECU is unknown: {unaddressed[:10]}. Calculate the TAL again; do not add an address by hand."
            ),
            "unresolved_tal_lines": unaddressed[:50],
        }
    inc = {normalize_tal_diag_address(a) for a in (include_ecus_hex or [])} - {""}
    exc = {normalize_tal_diag_address(a) for a in (exclude_ecus_hex or [])} - {""}
    allowed = None if allowed_categories is None else {c.lower() for c in allowed_categories}
    conflicts = [
        f"{'0x' + ln.ecu_hex.upper() if ln.ecu_hex else 'unknown ECU'} {c}"
        for ln in lines
        if not (ln.ecu_hex and ((inc and ln.ecu_hex not in inc) or ln.ecu_hex in exc))
        for c in ln.conflicting_categories
        if allowed is None or c.lower() in allowed
    ]
    if conflicts:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_TAL_STATUS_CONFLICT",
            "error": (
                f"The TAL switches these actions off at the line or category but on at a step inside: {conflicts[:10]}. "
                "E-Sys may still run them, so the scope is not certain. Calculate the TAL again or exclude these ECUs."
            ),
            "conflicting_tal_actions": conflicts[:50],
        }
    return None


def check_tal_file_scope(
    tal_path: Path,
    *,
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
) -> dict[str, Any] | None:
    """`find_tal_scope_problem` for a TAL on disk; an unreadable file is refused too."""
    try:
        lines = parse_tal_lines(ET.parse(tal_path).getroot())
    except (ET.ParseError, OSError) as exc:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_TAL",
            "error": f"Cannot read TAL XML '{tal_path.name}': {exc}",
        }
    return find_tal_scope_problem(lines, include_ecus_hex=include_ecus_hex, exclude_ecus_hex=exclude_ecus_hex)
