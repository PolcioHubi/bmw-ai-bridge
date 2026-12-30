"""Tells whether a finished IDR backup can be restored on this computer, using the same checks as the restore itself."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..orchestrator import snapshots
from . import svt_fa

ERR_IDR_RESTORE_LIMIT = "ERR_IDR_RESTORE_LIMIT"


def check_idr_restore_readiness(backup_dir: Path, vin: str) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Returns the measured sizes and counts with their limits, and why a later restore would refuse this backup.

    Runs after the manifest is on disk, because the manifest itself is limited and also belongs to the restore snapshot.
    """
    max_manifest = svt_fa._IDR_MAX_MANIFEST_BYTES
    max_total = snapshots._MAX_SNAPSHOT_DIR_BYTES
    report: dict[str, Any] = {
        "max_manifest_bytes": max_manifest,
        "max_total_bytes": max_total,
        "max_data_files": svt_fa._IDR_MAX_SCAN_FILES,
        "max_xml_files": svt_fa._IDR_MAX_XML_SCAN,
        "counting": svt_fa.IDR_COUNT_RULE,
    }
    data_files, _vins, err = svt_fa._walk_idr_backup_dir(backup_dir)
    if err is not None:
        return report, err
    try:
        manifest_bytes = (backup_dir / svt_fa._IDR_MANIFEST_PRIMARY).stat().st_size
    except OSError as exc:
        return report, {"error_code": "ERR_IDR_MANIFEST_INVALID", "error": f"IDR manifest cannot be read back: {exc}"}
    report.update(
        manifest_bytes=manifest_bytes,
        total_bytes=manifest_bytes + sum(size for _p, _rel, size in data_files),
        data_files=len(data_files),
        xml_files=sum(1 for _p, rel, _size in data_files if svt_fa.is_idr_xml_file(rel)),
    )
    if manifest_bytes > max_manifest:
        return report, _limit(f"its manifest has {manifest_bytes} bytes and a restore reads at most {max_manifest}")
    try:
        snapshots._iter_bounded_dir_entries(backup_dir.resolve())
    except OSError as exc:
        if report["total_bytes"] > max_total:
            return report, _limit(f"it has {report['total_bytes']} bytes and a restore copies at most {max_total}")
        return report, {"error_code": "ERR_IDR_SCAN_FAILED", "error": str(exc)}
    return report, svt_fa._validate_idr_backup_vin_shared(str(backup_dir), vin, op_label="a later restore")


def _limit(why: str) -> dict[str, Any]:
    return {
        "error_code": ERR_IDR_RESTORE_LIMIT,
        "error": (
            f"The backup data was saved and is kept, but this program could not restore it: {why}. "
            "This is a limit on this computer, not a failed backup. Keep the folder unchanged and back up fewer ECUs per run "
            "if you need a restorable copy."
        ),
    }
