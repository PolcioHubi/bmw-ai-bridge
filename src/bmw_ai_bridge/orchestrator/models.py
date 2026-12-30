"""Data models and execution-state helpers for the unified ExecutionOrchestrator."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..arbiter import BusOwner
from ..diagnostics import is_unresolved_response
from ..safety import OperationRisk

_SERIAL_INTERFACES = frozenset({"DCAN", "KDCAN", "K+DCAN", "KCAN", "STD:OBD", "OBD", "SERIAL", "OMITEC"})


def _is_serial_interface(iface: str) -> bool:
    return (iface or "").strip().upper() in _SERIAL_INTERFACES


def _interface_family(iface: str) -> str:
    up = (iface or "").strip().upper()
    if not up:
        return ""
    if up in _SERIAL_INTERFACES:
        return "dcan"
    if "ICOM" in up:
        return "icom"
    if up in ("ENET", "ETHERNET", "DOIP"):
        return "enet"
    return up.lower()


def _is_compatible_cached_target(requested_iface: str, cached_iface: str, cached_target: str) -> bool:
    if not cached_target:
        return False
    req_if = (requested_iface or "").strip().upper()
    if not req_if:
        return True
    req_fam = _interface_family(req_if)
    if cached_iface:
        if req_fam != _interface_family(cached_iface):
            return False
    is_com_val = cached_target.strip().upper().startswith("COM")
    if (req_fam == "dcan") != is_com_val:
        return False
    return True


def _valid_pid(primary: Any, fallback: Any = None) -> int | None:
    for cand in (primary, fallback):
        if isinstance(cand, int) and not isinstance(cand, bool) and cand > 0:
            return int(cand)
    return None


def extract_series_from_fa(fa_xml_path: str) -> str:
    if not fa_xml_path:
        return ""
    p = Path(fa_xml_path)
    if not p.exists() or not p.is_file():
        return ""
    try:
        root = ET.parse(p).getroot()
        std_fa = next((e for e in root.iter() if e.tag.split("}")[-1] == "standardFA"), None)
        if std_fa is not None:
            return str(std_fa.get("series") or "").strip().upper()
    except Exception:
        pass
    return ""


@dataclass(frozen=True)
class ResolvedExecutionContext:
    vin: str
    voltage_v: float | None
    rpm: float | None
    enet_ip: str
    interface: str
    project: str
    vehicle_info: str
    drivetrain: str
    telemetry_verified: bool | None
    telemetry_source: str


@dataclass(frozen=True)
class LiveExecutionGrant:
    """Verified, one-shot execution grant passed to worker callables after SafetyGate + plan_hash pass."""

    plan_hash: str
    risk: OperationRisk
    vin: str
    allow_dme_write: bool
    allow_mutating_ta: bool
    artifact_hashes: dict[str, Any] = field(default_factory=dict)
    verified_snapshots: dict[str, str] = field(default_factory=dict)
    verified_snapshot_lists: dict[str, list[str]] = field(default_factory=dict)
    verified_path_map: dict[str, str] = field(default_factory=dict)


@dataclass(kw_only=True)
class GuardedPlanSpec:
    """Canonical specification for ANY mutating vehicle operation routed through ExecutionOrchestrator.

    Uses kw_only=True and requires `confirm_vehicle_stationary_pn_brake` explicitly (no silent False default!)
    so both Python runtime and mypy refuse any mutating tool that forgets standstill confirmation wiring.
    """

    audit_event: str
    op: str
    risk: OperationRisk
    bus_owner: BusOwner
    bus_operation: str
    confirm_vehicle_stationary_pn_brake: bool
    vin: str = ""
    interface: str = "ENET"
    enet_ip: str = ""
    project: str = ""
    vehicle_info: str = ""
    fa_xml_for_target: str = ""
    use_server: bool = False
    target_ecus_hex: list[str] = field(default_factory=list)
    target_cafd_ids: list[str] | None = None
    target_sgbd: str = ""
    fallback_sgbd: str = ""
    target_sgbds: list[str] = field(default_factory=list)
    target_job: str = ""
    target_jobs: list[str] = field(default_factory=list)
    allow_dme_flash: bool = False
    safe_dme_maintenance: bool = False
    allow_dme_write_override: bool | None = None
    allow_mutating_ta: bool = False
    allow_engine_running: bool = False
    engine_running_rpm_window: tuple[float, float] | None = None
    vehicle_speed_kmh: float | None = None
    gear_position: str = ""
    emergency_abort: bool = False
    require_rpm: bool = True
    require_measured_telemetry: bool = True
    artifact_paths: Mapping[str, str | list[str]] = field(default_factory=dict)
    # Files the dry-run callback created itself; they are hashed into the plan next to `artifact_paths`.
    generated_artifacts: dict[str, str] = field(default_factory=dict)
    extra_plan_fields: dict[str, Any] = field(default_factory=dict)
    blocked_message: str = ""
    ttl_s: float = 900.0


_NON_STEP_KEYS = frozenset({"preflight", "abl_inspection", "previous_unresolved_operation"})


def _collect_nested_step_failures(res: dict[str, Any], *, max_depth: int = 12) -> list[str]:
    """Recursively detects ANY nested sub-step dict (or list element) with ok is False, with depth & cycle guards."""
    failed: list[str] = []
    seen: set[int] = set()

    def _walk(obj: Any, path: str, depth: int) -> None:
        if obj is None:
            return
        if depth > max_depth:
            # Fail-closed: never silently ignore deeply nested structures beyond inspection limit!
            failed.append(f"{path}.<max_depth_exceeded>")
            return
        oid = id(obj)
        if oid in seen:
            return
        if isinstance(obj, dict):
            seen.add(oid)
            if path == "root":
                if obj.get("ok") is not True:
                    failed.append("root")
            elif obj.get("ok") is False:
                failed.append(path)
            for k, v in obj.items():
                ks = str(k)
                if ks in _NON_STEP_KEYS:
                    continue
                if isinstance(v, (dict, list)):
                    child_path = ks if path == "root" else f"{path}.{ks}"
                    _walk(v, child_path, depth + 1)
        elif isinstance(obj, list):
            seen.add(oid)
            for idx, item in enumerate(obj):
                if isinstance(item, (dict, list)):
                    _walk(item, f"{path}[{idx}]", depth + 1)

    _walk(res, "root", 0)
    return failed


def _detect_unresolved_execution(res: dict[str, Any], *, max_depth: int = 12) -> dict[str, Any] | None:
    """Recursively detects UNKNOWN / process_left_running / timeout outcomes at any nesting depth."""
    seen: set[int] = set()

    def _walk(obj: Any, depth: int) -> dict[str, Any] | None:
        if obj is None:
            return None
        if depth > max_depth:
            # Fail-closed: excessive nesting cannot be verified clean -> treat as UNKNOWN execution state!
            return {
                "execution_state": "UNKNOWN",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "error": f"Execution response exceeded max inspection depth ({max_depth}); failing closed to UNKNOWN.",
            }
        oid = id(obj)
        if oid in seen:
            return None
        if isinstance(obj, dict):
            seen.add(oid)
            if is_unresolved_response(obj):
                return obj
            for k, v in obj.items():
                if str(k) in _NON_STEP_KEYS:
                    continue
                if isinstance(v, (dict, list)):
                    hit = _walk(v, depth + 1)
                    if hit is not None:
                        return hit
        elif isinstance(obj, list):
            seen.add(oid)
            for item in obj:
                if isinstance(item, (dict, list)):
                    hit = _walk(item, depth + 1)
                    if hit is not None:
                        return hit
        return None

    return _walk(res, 0)
