"""Unified ExecutionOrchestrator package with 100% backward-compatible re-exports."""

from __future__ import annotations

from .engine import ExecutionOrchestrator
from .models import (
    _NON_STEP_KEYS,
    _SERIAL_INTERFACES,
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _collect_nested_step_failures,
    _detect_unresolved_execution,
    _interface_family,
    _is_compatible_cached_target,
    _is_serial_interface,
    _valid_pid,
    extract_series_from_fa,
)
from .snapshots import (
    _MAX_SNAPSHOT_DIR_BYTES,
    _WIN_RESERVED_DEV_RE,
    _assert_no_symlink_or_junction,
    _is_benign_cloud_reparse_tag,
    _is_reparse_point_path,
    _raise_oserror,
    _snapshot_dir_recursive,
    capture_artifact_snapshots,
    cleanup_snapshot_dir,
    safe_file_sha,
    snapshot_file_artifacts,
)

__all__ = [
    "ExecutionOrchestrator",
    "GuardedPlanSpec",
    "LiveExecutionGrant",
    "ResolvedExecutionContext",
    "_MAX_SNAPSHOT_DIR_BYTES",
    "_NON_STEP_KEYS",
    "_SERIAL_INTERFACES",
    "_WIN_RESERVED_DEV_RE",
    "_assert_no_symlink_or_junction",
    "_collect_nested_step_failures",
    "_detect_unresolved_execution",
    "_interface_family",
    "_is_benign_cloud_reparse_tag",
    "_is_compatible_cached_target",
    "_is_reparse_point_path",
    "_is_serial_interface",
    "_raise_oserror",
    "_snapshot_dir_recursive",
    "_valid_pid",
    "capture_artifact_snapshots",
    "cleanup_snapshot_dir",
    "extract_series_from_fa",
    "safe_file_sha",
    "snapshot_file_artifacts",
]
