"""The one judgement on whether a Golden Backup is usable, made from the record that `BackupVerifier.verify_backup_dir` returns.

The answer has separate parts, because "the archive is intact" and "this archive may protect a write" are different questions:
  - archive: manifest, seal, hashes, XML and VIN were verified,
  - SafetyGate use: the backup lies in the store of this computer, is published, complete enough and young enough,
  - topology: where its SVT came from and whether it proves the ECUs that are in the car now,
  - targets: original NCDs for exactly the ECUs and CAFD versions of the operation.
The restore plan and the SafetyGate both ask here, so for the same files at the same moment they cannot disagree. The judgement
is never stored: files, age and targets can change after a preview, so the gate asks again right before it consumes a plan.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .validators import normalize_ecu_hex, sha256_file

CafdSpec = tuple[str, str]  # (8 hex digits in lowercase, "NNN_NNN_NNN" or "" when the version is not known)

ARCHIVE_INVALID = "archive_invalid"
OUTSIDE_STORE = "outside_backup_store"
UNPUBLISHED = "unpublished"
FA_OR_SVT_MISSING = "fa_or_svt_missing"
CREATED_UTC_INVALID = "created_utc_invalid"
TOO_OLD = "too_old"
NO_NCD = "no_ncd"
ECU_NOT_COVERED = "ecu_not_covered"
CAFD_NOT_COVERED = "cafd_not_covered"

# Operations that must not start without a Golden Backup, and those that need FA and SVT in it.
RISKS_NEEDING_BACKUP: frozenset[str] = frozenset({"coding", "flash", "fsc", "security_lifecycle"})
_RISKS_NEEDING_FA_AND_SVT: frozenset[str] = frozenset({"coding", "flash", "security_lifecycle"})

_VALID_ARTIFACT_SOURCES: frozenset[str] = frozenset(
    {"ecu_direct", "vcm_fallback", "offline_import", "unknown_legacy"}
)


def _normalize_artifact_source(raw: Any) -> str:
    """Normalize per-artifact provenance source; missing/unrecognized values default to 'unknown_legacy' (#22)."""
    s = str(raw or "").strip().lower()
    return s if s in _VALID_ARTIFACT_SOURCES else "unknown_legacy"


@dataclass(frozen=True)
class BackupRequirement:
    """What an operation needs from the backup that protects it."""

    risk: str = ""
    max_age_hours: float | None = None
    fa_and_svt: bool = False
    valid_created_utc: bool = False
    any_ncd: bool = False
    ecus: frozenset[str] = frozenset()
    cafds_by_ecu: Mapping[str, Sequence[CafdSpec]] = field(default_factory=dict)
    # CAFDs of several ECUs whose owner the caller cannot name: each must be covered by one of `ecus`.
    unassigned_cafds: tuple[CafdSpec, ...] = ()


def operation_requirement(
    risk: str,
    max_age_hours: float,
    *,
    ecus: Iterable[str] = (),
    cafd_specs: Sequence[CafdSpec] = (),
    cafds_by_ecu: Mapping[str, Sequence[CafdSpec]] | None = None,
) -> BackupRequirement:
    """Requirement of one kind of operation. NCDs and targets only matter for coding, the only step that an NCD can undo."""
    base = BackupRequirement(
        risk=risk,
        max_age_hours=float(max_age_hours),
        fa_and_svt=risk in _RISKS_NEEDING_FA_AND_SVT,
        valid_created_utc=True,
    )
    if risk != "coding":
        return base
    norm = frozenset(n for n in (normalize_ecu_hex(e) for e in ecus) if n)
    by_ecu = {e: tuple(specs) for e, specs in (cafds_by_ecu or {}).items()}
    unassigned = tuple(cafd_specs)
    if unassigned and len(norm) == 1 and not by_ecu:
        by_ecu = {next(iter(norm)): unassigned}
        unassigned = ()
    return BackupRequirement(
        risk=base.risk,
        max_age_hours=base.max_age_hours,
        fa_and_svt=base.fa_and_svt,
        valid_created_utc=True,
        any_ncd=True,
        ecus=norm,
        cafds_by_ecu=by_ecu,
        unassigned_cafds=unassigned,
    )


@dataclass(frozen=True)
class BackupRefusal:
    code: str
    text: str


@dataclass(frozen=True)
class TargetCoverage:
    """Original NCDs of one ECU in this backup, compared with the CAFD versions that the operation touches."""

    ecu_hex: str
    covered: bool
    missing_cafds: tuple[str, ...] = ()
    ncd_files: tuple[str, ...] = ()
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "covered": self.covered,
            **({"missing_cafds": list(self.missing_cafds)} if self.missing_cafds else {}),
            **({"reason": self.reason} if self.reason else {}),
        }


@dataclass(frozen=True)
class BackupTopology:
    """The SVT_ist of a backup and how much it proves. An SVT_soll is a wish, not a reading, and is never used here."""

    path: Path | None
    source: str
    confirmed: bool
    reason: str = ""


@dataclass(frozen=True)
class BackupAssessment:
    backup_dir: Path
    archive_ok: bool
    refusals: tuple[BackupRefusal, ...]
    topology: BackupTopology
    targets: Mapping[str, TargetCoverage]
    missing_ecus: tuple[str, ...]
    missing_cafds: tuple[str, ...]
    age_hours: float | None
    info: Mapping[str, Any]

    @property
    def usable(self) -> bool:
        """True when this backup may protect the operation, which is the question of the SafetyGate."""
        return not self.refusals

    def explain(self) -> str:
        return " ".join(r.text for r in self.refusals)

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_dir": str(self.backup_dir),
            "archive_ok": self.archive_ok,
            "usable_by_safety_gate": self.usable,
            "refusals": [{"code": r.code, "reason": r.text} for r in self.refusals],
            "topology": {
                "source": self.topology.source,
                "confirmed": self.topology.confirmed,
                **({"reason": self.topology.reason} if self.topology.reason else {}),
            },
            **({"targets": {t.ecu_hex: t.to_dict() for t in self.targets.values()}} if self.targets else {}),
        }


def _evaluate_backup_ncd_coverage(
    binfo: Mapping[str, Any],
    req_ecus: set[str],
    req_cafd_specs: Sequence[CafdSpec],
) -> tuple[bool, list[str], list[str]]:
    """Single Source of Truth for checking verified NCD ECU and CAFD/version coverage in a Golden Backup.

    Returns `(has_any_ncd, missing_ecu_hex_list, missing_cafd_list)`.
    """
    have_ncd = {normalize_ecu_hex(x) for x in (binfo.get("verified_ncd_ecus") or []) if normalize_ecu_hex(x)}
    if not have_ncd:
        return False, [f"0x{a.upper()}" for a in sorted(req_ecus) if a], []
    missing_ecus = [f"0x{a.upper()}" for a in sorted(req_ecus) if a and a not in have_ncd]
    missing_cafds: list[str] = []
    if req_cafd_specs and not missing_ecus:
        cafds_map = binfo.get("verified_ncd_cafds_by_ecu") or {}
        vers_map = binfo.get("verified_ncd_cafd_versions_by_ecu") or {}
        pool_ecus = req_ecus if req_ecus else (set(cafds_map.keys()) | set(vers_map.keys()))
        covered_ids: set[str] = set()
        covered_vers: set[str] = set()
        for ea in pool_ecus:
            for c_item in (cafds_map.get(ea) or []):
                covered_ids.add(str(c_item).lower())
            for v_item in (vers_map.get(ea) or []):
                covered_vers.add(str(v_item).lower())
        for req_cid, req_ver in req_cafd_specs:
            if req_ver:
                if f"{req_cid}.{req_ver}" not in covered_vers:
                    missing_cafds.append(
                        f"{req_cid.upper()}.{req_ver}" if req_cid in covered_ids else req_cid.upper()
                    )
            elif req_cid not in covered_ids:
                missing_cafds.append(req_cid.upper())
    return True, missing_ecus, missing_cafds

def assess_target(info: Mapping[str, Any], ecu: str, cafd_specs: Sequence[CafdSpec]) -> TargetCoverage:
    """Checks one ECU on its own, so that an NCD of another ECU with the same CAFD never counts."""
    norm = normalize_ecu_hex(ecu)
    ecu_hex = f"0x{norm.upper()}" if norm else str(ecu)
    if not norm:
        return TargetCoverage(ecu_hex=ecu_hex, covered=False, reason="The ECU address is not valid.")
    has_any, missing_ecus, missing_cafds = _evaluate_backup_ncd_coverage(info, {norm}, cafd_specs)
    rejected = "; ".join(
        str(e.get("reason") or "") for e in (info.get("rejected_ncds") or []) if str(e.get("ecu_norm") or "") == norm
    )
    if not has_any or missing_ecus:
        return TargetCoverage(ecu_hex=ecu_hex, covered=False, reason=rejected or f"No verified original NCD for {ecu_hex}.")
    if missing_cafds:
        reason = f"No verified original NCD for CAFD(s) {', '.join(missing_cafds)} of {ecu_hex}."
        return TargetCoverage(
            ecu_hex=ecu_hex, covered=False, missing_cafds=tuple(missing_cafds), reason=f"{reason} {rejected}".strip()
        )
    files = {
        str(e.get("path") or "")
        for e in (info.get("verified_ncds") or [])
        if normalize_ecu_hex(str(e.get("ecu_norm") or e.get("ecu_hex") or "")) == norm
    }
    return TargetCoverage(ecu_hex=ecu_hex, covered=True, ncd_files=tuple(sorted(f for f in files if f)))


def assess_topology(info: Mapping[str, Any], max_age_hours: float | None) -> BackupTopology:
    """Decides whether the SVT of a backup shows the ECUs that are in the car now (#16, #22)."""
    paths = info.get("verified_file_paths") or {}
    raw_ist = str(paths.get("svt_ist_xml") or "")
    raw = raw_ist or str(paths.get("svt_vcm_xml") or "")
    if not raw or not Path(raw).exists():
        return BackupTopology(path=None, source="none", confirmed=False)
    path = Path(raw)
    prefix = f"Current SVT_ist in '{info.get('name') or 'backup'}'"
    suffix = "live SVT verification is required before execution."
    source = _normalize_artifact_source(info.get("svt_ist_source"))
    if source == "vcm_fallback" or info.get("svt_direct_read_failed") or not raw_ist:
        return BackupTopology(
            path, "vcm_fallback", False, f"{prefix} originates from VCM fallback (live ECU topology unconfirmed); {suffix}"
        )
    if source == "offline_import":
        return BackupTopology(
            path, source, False, f"{prefix} originates from offline import (not a live vehicle read); {suffix}"
        )
    if source != "ecu_direct":
        return BackupTopology(
            path, source, False,
            f"{prefix} originates from a legacy/unattributed backup (source='unknown_legacy', live ECU topology unconfirmed); {suffix}",
        )
    age = _hours(info.get("svt_age_hours"))
    fresh = info.get("svt_acquired_utc_valid") is True and age is not None and (max_age_hours is None or age <= float(max_age_hours))
    if fresh and info.get("live_topology_confirmed") is True:
        return BackupTopology(path, source, True)
    return BackupTopology(
        path, source, False,
        f"{prefix} lacks a fresh, valid acquisition timestamp (live ECU topology unconfirmed); {suffix}",
    )


def assess_backup(info: Mapping[str, Any], requirement: BackupRequirement) -> BackupAssessment:
    """Judges one verified backup record against one requirement. Reads no clock: the record holds the age at verification."""
    req = requirement
    backup_dir = Path(str(info.get("path") or ""))
    label = f"Golden Backup ({info.get('name') or backup_dir.name})"
    refusals: list[BackupRefusal] = []
    archive_ok = info.get("ok") is True
    age = _hours(info.get("age_hours_exact", info.get("age_hours")))
    if not archive_ok:
        parts = (
            str(info.get("error") or "").strip(),
            "; ".join(str(x) for x in (info.get("hash_errors") or [])),
            "; ".join(str(x) for x in (info.get("xml_errors") or [])),
        )
        why = "; ".join(p for p in parts if p) or "integrity verification failed"
        refusals.append(BackupRefusal(ARCHIVE_INVALID, f"{label} failed re-verification: {why}. Run vehicle_snapshot_backup again."))
    else:
        if info.get("in_backup_store") is not True:
            refusals.append(BackupRefusal(
                OUTSIDE_STORE,
                f"{label} lies outside the backup store of this bridge, so it can be read but cannot protect a write.",
            ))
        if info.get("published") is not True:
            refusals.append(BackupRefusal(
                UNPUBLISHED, f"{label} is not published (its .unpublished marker is still present), so it cannot protect a write."
            ))
    if req.fa_and_svt and not info.get("has_both_fa_and_svt"):
        refusals.append(BackupRefusal(
            FA_OR_SVT_MISSING,
            f"{label} is missing verified FA.xml and/or SVT XML required for '{req.risk}'. Run vehicle_snapshot_backup again.",
        ))
    if req.valid_created_utc and (info.get("created_utc_valid") is not True or age is None):
        refusals.append(BackupRefusal(
            CREATED_UTC_INVALID,
            f"{label} has a missing/invalid/future created_utc; its real age cannot be proven. Run vehicle_snapshot_backup again.",
        ))
    if req.max_age_hours is not None and age is not None and age > float(req.max_age_hours):
        shown = f"{age:.4f}h" if round(age, 1) <= float(req.max_age_hours) else f"{age:.1f}h"
        refusals.append(BackupRefusal(
            TOO_OLD,
            f"Latest {label} is {shown} old (max {req.max_age_hours:g}h). Run vehicle_snapshot_backup again before '{req.risk}'.",
        ))

    targets = {e: assess_target(info, e, req.cafds_by_ecu.get(e, ())) for e in sorted(req.ecus)}
    missing_ecus: list[str] = []
    missing_cafds: list[str] = []
    if req.any_ncd or req.ecus or req.unassigned_cafds:
        has_any, missing_ecus, missing_cafds = _evaluate_backup_ncd_coverage(info, set(req.ecus), req.unassigned_cafds)
        for target in targets.values():
            missing_cafds.extend(c for c in target.missing_cafds if c not in missing_cafds)
        rejected = "; ".join(
            str(e.get("reason") or "")
            for e in (info.get("rejected_ncds") or [])
            if not req.ecus or str(e.get("ecu_norm") or "") in req.ecus
        )
        note = f" Not accepted as backup: {rejected}." if rejected else ""
        if not has_any:
            missing_ecus = []
            refusals.append(BackupRefusal(
                NO_NCD,
                f"{label} contains no SHA-256-verified original NCD. Coding requires a restorable "
                f"NCD of the target ECU: run vehicle_snapshot_backup(include_ncds=True).{note}",
            ))
        if missing_ecus:
            refusals.append(BackupRefusal(
                ECU_NOT_COVERED,
                f"{label} has no verified original NCD for target ECU(s) {', '.join(missing_ecus)}. "
                f"Run vehicle_snapshot_backup(include_ncds=True).{note}",
            ))
        if missing_cafds:
            on_ecus = ", ".join(f"0x{a.upper()}" for a in sorted(req.ecus)) or "any ECU"
            refusals.append(BackupRefusal(
                CAFD_NOT_COVERED,
                f"{label} does NOT contain verified original NCD(s) for target CAFD(s) {', '.join(missing_cafds)} on ECU(s) {on_ecus}. "
                f"Run vehicle_snapshot_backup(include_ncds=True) before coding.{note}",
            ))
    return BackupAssessment(
        backup_dir=backup_dir,
        archive_ok=archive_ok,
        refusals=tuple(refusals),
        topology=assess_topology(info, req.max_age_hours),
        targets=targets,
        missing_ecus=tuple(missing_ecus),
        missing_cafds=tuple(missing_cafds),
        age_hours=age,
        info=info,
    )


def select_protecting_backup(source: Any, vin: str, requirement: BackupRequirement) -> BackupAssessment | None:
    """Newest backup that meets the requirement, or else the newest intact one with the reasons why it does not.

    `source` is a SafetyGate or a BackupVerifier. The chosen folder is verified once more, because it can change after the search.
    """
    found = source.find_latest_backup(vin, requirement=requirement)
    if found is None:
        found = source.find_latest_backup(vin, require_both_fa_svt=requirement.fa_and_svt)
    if found is None:
        return None
    return assess_backup(source.verify_backup_dir(found, expected_vin=vin), requirement)


def find_confirmed_topology(source: Any, vin: str, max_age_hours: float) -> Path | None:
    """SVT_ist of the newest backup that was read directly from the ECUs and is still fresh."""
    req = operation_requirement("security_lifecycle", max_age_hours)
    for _dir, info in source._list_verified_backup_pairs(vin):
        found = assess_backup(info, req)
        if found.usable and found.topology.confirmed:
            return found.topology.path
    return None


def resolve_rollback_svt_context(
    verifier: Any,
    vin_clean: str,
    selected_bdir: Path,
    selected_ver: dict[str, Any],
    selected_svt_p: Path | None,
    selected_backup_fresh: bool,
    max_age_hours: float,
    *,
    compare_svts_fn: Callable[[Path, Path], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Separates restored artifact source (backup A) from current topology source (SVT_ist, e.g. newer backup B) (#16)."""
    warnings: list[str] = []
    req = operation_requirement("security_lifecycle", max_age_hours)
    latest_fresh_bdir = verifier.find_latest_backup(vin_clean, requirement=req)
    latest: BackupAssessment | None = None
    if latest_fresh_bdir is not None:
        latest = assess_backup(
            selected_ver
            if latest_fresh_bdir == selected_bdir
            else verifier.verify_backup_dir(latest_fresh_bdir, expected_vin=vin_clean),
            req,
        )
        if not latest.usable:
            latest_fresh_bdir = None
            latest = None

    selected = assess_backup(selected_ver, req)
    selected_can_serve = bool(selected_backup_fresh and selected_svt_p is not None and selected_svt_p.exists())
    topo_bdir: Path | None = None
    topology: BackupTopology | None = None
    if selected_can_serve and (latest is None or _age_or_inf(selected) <= _age_or_inf(latest)):
        topo_bdir, topology = selected_bdir, selected.topology
    elif latest is not None:
        topo_bdir, topology = latest_fresh_bdir, latest.topology

    current_svt_p = topology.path if topology is not None else None
    current_svt_source = topology.source if topology is not None else "none"
    current_svt_confirmed = bool(topology is not None and topology.confirmed)
    if topology is not None and topology.reason:
        warnings.append(topology.reason)

    eff_svt_p = current_svt_p if current_svt_p is not None else selected_svt_p
    svt_topology_diverged = False
    if (
        topo_bdir is not None
        and topo_bdir != selected_bdir
        and selected_svt_p is not None
        and selected_svt_p.exists()
        and current_svt_p is not None
        and current_svt_p.exists()
    ):
        if compare_svts_fn is not None:
            cmp_res = compare_svts_fn(selected_svt_p, current_svt_p)
            if (not cmp_res.get("ok")) or bool(cmp_res.get("has_software_changes")):
                svt_topology_diverged = True
        elif sha256_file(selected_svt_p) != sha256_file(current_svt_p):
            svt_topology_diverged = True
        if svt_topology_diverged:
            warnings.append(
                f"Selected restore backup ({selected_bdir.name}) SVT differs from newer verified current topology "
                f"backup ({topo_bdir.name}); using newer SVT_ist for evaluation and params_preview, and requiring live verification before execution."
            )

    current_svt_available = bool(current_svt_p is not None and current_svt_confirmed)
    current_svt_verified = bool(current_svt_p is not None and current_svt_confirmed and not svt_topology_diverged)
    return {
        "latest_fresh_bdir": latest_fresh_bdir,
        "current_svt_backup_dir": topo_bdir,
        "current_svt_p": current_svt_p,
        "eff_svt_p": eff_svt_p,
        "current_svt_source": current_svt_source,
        "current_svt_available": current_svt_available,
        "current_svt_confirmed": current_svt_confirmed,
        "current_svt_verified": current_svt_verified,
        "svt_topology_diverged": svt_topology_diverged,
        "warnings": warnings,
    }

def _hours(raw: Any) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not math.isfinite(raw):
        return None
    return float(raw)


def _age_or_inf(assessment: BackupAssessment) -> float:
    return assessment.age_hours if assessment.age_hours is not None else math.inf
