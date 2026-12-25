"""Unified ExecutionOrchestrator implementation for guarded writes and read-only bus operations."""

from __future__ import annotations

import inspect
import math
import re
import time
from pathlib import Path
from typing import Any, Callable

from ..arbiter import _DEFAULT_MUTEX_NAME, BusConflictError, BusOwner, UnresolvedExecutionError, VehicleBusArbiter
from ..clients.esys_client import EsysClient, resolve_installed_esys_project
from ..clients.esys_java_client import EsysJavaWorkerClient
from ..clients.ista_client import IstaDotNetClient
from ..clients.ista_kb import IstaKnowledgeBase
from ..config import BridgeConfig
from ..diagnostics import EdiabasScanner
from ..presets import resolve_bmw_platform
from ..safety import OperationRisk, PreflightResult, SafetyGate, _extract_sgbd_stem, normalize_ecu_hex
from .models import (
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
from .snapshots import capture_artifact_snapshots, cleanup_snapshot_dir, safe_file_sha


class ExecutionOrchestrator:
    """Single unified execution orchestrator for MCP tools, CLI, and future Web UI.

    Enforces ONE consistent security & execution pipeline for ALL mutating vehicle operations:
      1. Trusted live telemetry resolution (live EDIABAS measurements; rejects caller spoofing on writes)
      2. Complete canonical plan payload construction (binds ALL transport/target/flag params + fresh SHA-256
         of EVERY referenced artifact file to eliminate parameter drift & TOCTOU tampering)
      3. Fail-closed SafetyGate preflight (risk tier, voltage, RPM==0, dual-DME 0x12/0x13, Golden Backup)
      4. Two-phase TTL one-shot plan authorization (dry_run=True registers; dry_run=False atomically consumes)
      5. Exclusive VehicleBusArbiter lease acquisition + HMAC operation-scoped worker grant
      6. Structured audit trail before/after execution + plan outcome tracking
    """

    def __init__(
        self,
        cfg: BridgeConfig,
        *,
        arbiter: VehicleBusArbiter | None = None,
        safety: SafetyGate | None = None,
        ista_kb: IstaKnowledgeBase | None = None,
        ista_net: IstaDotNetClient | None = None,
        esys_cli: EsysClient | None = None,
        esys_java: EsysJavaWorkerClient | None = None,
    ) -> None:
        self.cfg = cfg
        if arbiter is None:
            # Host-wide shared bus mutex & state file across ALL MCP installations on this physical machine
            m_name = getattr(cfg.safety, "bus_mutex_name", None)
            s_file_raw = str(getattr(cfg.safety, "bus_state_file", "") or "").strip()
            arbiter = VehicleBusArbiter(
                mutex_name=m_name if m_name is not None else _DEFAULT_MUTEX_NAME,
                state_file=Path(s_file_raw) if s_file_raw else None,
            )
        self.arbiter = arbiter
        self.safety = safety or SafetyGate(cfg)
        self.ista_kb = ista_kb or IstaKnowledgeBase(cfg)
        self.ista_net = ista_net or IstaDotNetClient(cfg)
        self.esys_cli = esys_cli or EsysClient(cfg)
        self.esys_java = esys_java or EsysJavaWorkerClient(cfg)
        self._install_client_bus_guards()

    def _bus_guard_pre_live(self, engine: str, cmd: str, params: dict[str, Any]) -> None:
        """By-construction pre-call guard: blocks EVERY live vehicle call while an unresolved bus latch is active."""
        unres = self.arbiter.get_unresolved_operation()
        if unres and unres.get("active"):
            op_name = str(unres.get("operation") or "unknown_operation")
            owner_name = str(unres.get("owner") or "unknown")
            raise UnresolvedExecutionError(
                f"Vehicle bus is LATCHED in UNKNOWN execution state from unresolved operation '{op_name}' "
                f"(owner={owner_name}). Refusing live '{engine}:{cmd}' BEFORE worker dispatch until operator "
                "verifies ECU state and clears the latch via vehicle_safety_preflight("
                "action='clear_unresolved_bus_state', operator_verified_ecu_state=True).",
                latch=unres,
                operation=f"{engine}:{cmd}",
            )

    def _bus_guard_on_unresolved(
        self,
        engine: str,
        cmd: str,
        params: dict[str, Any],
        res: dict[str, Any],
    ) -> None:
        """By-construction post-call auto-latch: immediately latches the bus on ANY UNKNOWN / detached live outcome."""
        if engine == "ista_net":
            owner: BusOwner = "ista_operation" if cmd in ("ista_test_automation", "ista_run_ta", "ista_run_abl") else "ediabas"
            default_proc = "TestAutomation.exe" if owner == "ista_operation" else "BmwIstaBridge.exe"
        elif engine == "esys_java":
            owner = "esys"
            default_proc = "java.exe"
        else:
            owner = "esys"
            default_proc = "E-Sys.exe"
        pid_int = _valid_pid(res.get("pid"))
        proc_name = str(res.get("process_name") or "").strip() or default_proc
        vin_val = str(params.get("vin") or "").strip().upper()
        if not vin_val:
            try:
                vin_val = str((self.arbiter.last_vehicle() or {}).get("vin") or "").strip().upper()
            except Exception:
                vin_val = ""
        err_code = str(res.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN")
        reason = str(
            res.get("error")
            or f"Live '{engine}:{cmd}' returned unresolved execution state (execution_state={res.get('execution_state')})."
        )
        latch = self.arbiter.mark_unresolved_operation(
            operation=f"{engine}:{cmd}",
            owner=owner,
            process_name=proc_name,
            pid=pid_int,
            vin=vin_val,
            error_code=err_code,
            reason=reason,
        )
        persisted_ok = bool(latch.get("persisted"))
        res["bus_latched_unresolved"] = persisted_ok
        if not persisted_ok:
            res["bus_latch_persist_failed"] = True
            res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
        res["unresolved_operation"] = latch
        res["ok"] = False

    def _install_client_bus_guards(self) -> None:
        for engine_name, client in (
            ("ista_net", self.ista_net),
            ("esys_java", self.esys_java),
            ("esys_cli", self.esys_cli),
        ):
            setter = getattr(client, "set_bus_guard", None)
            if callable(setter):
                setter(
                    lambda cmd, params, _eng=engine_name: self._bus_guard_pre_live(_eng, cmd, params),
                    lambda cmd, params, res, _eng=engine_name: self._bus_guard_on_unresolved(_eng, cmd, params, res),
                )

    def latch_unresolved_result(
        self,
        res: Any,
        *,
        owner: str,
        operation: str,
        default_proc: str = "",
        vin_hint: str = "",
        stage_dir_path: str = "",
    ) -> dict[str, Any] | None:
        """Single Source of Truth for latching UNKNOWN/left-running live results without clobbering an existing latch."""
        if not isinstance(res, dict):
            return None
        hit = _detect_unresolved_execution(res)
        if hit is None:
            return None
        existing = self.arbiter.get_unresolved_operation()
        prev_unres = res.get("unresolved_operation")
        existing_nonce = str((existing or {}).get("latch_nonce") or "")
        res_nonce = str(prev_unres.get("latch_nonce") or "") if isinstance(prev_unres, dict) else ""
        already_latched = bool(
            existing
            and existing.get("active")
            and (
                res.get("bus_latched_unresolved") is True
                or hit.get("bus_latched_unresolved") is True
                or (bool(existing_nonce) and res_nonce == existing_nonce)
            )
        )
        if already_latched and existing is not None:
            if stage_dir_path:
                self.arbiter.attach_unresolved_stage_dir(stage_dir_path)
                refreshed = self.arbiter.get_unresolved_operation()
                if refreshed and refreshed.get("active"):
                    existing = refreshed
            existing_out = dict(existing)
            if isinstance(prev_unres, dict) and isinstance(prev_unres.get("persisted"), bool):
                persisted_ok = prev_unres["persisted"]
                if not persisted_ok and prev_unres.get("persist_error") and "persist_error" not in existing_out:
                    existing_out["persist_error"] = prev_unres["persist_error"]
            elif isinstance(existing_out.get("persisted"), bool):
                persisted_ok = existing_out["persisted"]
            else:
                persisted_ok = not bool(getattr(self.arbiter, "_persist_failure_error", ""))
            existing_out["persisted"] = persisted_ok
            res.setdefault("bus_latched_unresolved", bool(existing_out["persisted"]))
            res["unresolved_operation"] = existing_out
            return existing_out
        pid_i = _valid_pid(hit.get("pid"), res.get("pid"))
        proc_name = str(hit.get("process_name") or res.get("process_name") or default_proc)
        reason = str(hit.get("error") or hit.get("error_text") or res.get("error") or "Live call returned UNKNOWN/timeout")
        lt = self.arbiter.mark_unresolved_operation(
            owner=owner,
            operation=operation,
            reason=reason,
            pid=pid_i,
            process_name=proc_name,
            vin=vin_hint,
            stage_dir_path=stage_dir_path,
        )
        res["bus_latched_unresolved"] = bool(lt.get("persisted"))
        res["unresolved_operation"] = lt
        return lt

    def protected_dme_addrs(self) -> list[str]:
        if not getattr(self.cfg.safety, "protect_dme", True):
            return []
        raw = getattr(self.cfg.safety, "protect_dme_addresses_hex", None) or [
            self.cfg.safety.protect_dme_address_hex,
            "13",
        ]
        out: list[str] = []
        for a in raw:
            n = normalize_ecu_hex(a)
            if n and n not in out:
                out.append(n)
        return out or ["12", "13"]

    def _effective_telemetry_max_age(self, risk: OperationRisk = "coding") -> float:
        """Returns strict bounded telemetry TTL (default 15s, hard cap 30s; flash/security_lifecycle hard cap 10s)."""
        raw_max_age = getattr(self.cfg.safety, "telemetry_max_age_seconds", None)
        try:
            cfg_age = float(raw_max_age) if raw_max_age is not None else 15.0
        except (TypeError, ValueError):
            cfg_age = 15.0
        hard_cap = 10.0 if risk in ("flash", "security_lifecycle") else 30.0
        return max(0.5, min(cfg_age, hard_cap))

    def assert_telemetry_fresh_before_mutation(
        self,
        spec: GuardedPlanSpec,
        ctx: ResolvedExecutionContext,
    ) -> dict[str, Any] | None:
        """Final pre-dispatch telemetry freshness & threshold check right before sending any live mutation (A01).

        Re-checks original monotonic timestamps (never refreshing them), VIN, target interface/IP,
        required live measurements, and safety thresholds without spawning a second bus client.
        Returns None when fresh & valid, or a fail-closed ERR_TELEMETRY_STALE error dict.
        """
        if (
            spec.emergency_abort
            or not spec.require_measured_telemetry
            or not self.cfg.safety.require_measured_telemetry_for_live_writes
        ):
            return None

        max_age = self._effective_telemetry_max_age(spec.risk)
        fresh_ctx = self.fresh_vehicle_ctx(ctx.vin, voltage_max_age_s=max_age, rpm_max_age_s=max_age)

        def _stale(reason: str) -> dict[str, Any]:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_TELEMETRY_STALE",
                "error": (
                    f"Live telemetry expired or failed final pre-mutation check for '{spec.op}' "
                    f"({reason}; max_age={max_age:.1f}s). Re-run vehicle_connect to refresh measurements."
                ),
                "risk": spec.risk,
                "telemetry_max_age_s": max_age,
                "telemetry_failure_reason": reason,
            }

        if not fresh_ctx:
            return _stale("vehicle_context_expired_or_missing")

        req_vin = (ctx.vin or "").strip().upper()
        ctx_vin = str(fresh_ctx.get("vin") or "").strip().upper()
        if req_vin and ctx_vin != req_vin:
            return _stale(f"vin_mismatch(expected={req_vin},actual={ctx_vin or 'NONE'})")

        verified_iface = str(fresh_ctx.get("interface") or "").strip().upper()
        verified_ip = str(fresh_ctx.get("target_ip") or "").strip()
        req_iface = (ctx.interface or "").strip().upper()
        req_ip = (ctx.enet_ip or "").strip()
        if verified_iface and req_iface and _interface_family(verified_iface) != _interface_family(req_iface):
            return _stale(f"interface_mismatch(verified={verified_iface},requested={req_iface})")
        if verified_ip and (not req_ip or verified_ip.lower() != req_ip.lower()):
            return _stale(f"ip_mismatch(verified={verified_ip},requested={req_ip or 'AUTODETECT'})")

        def _finite_float(val: Any) -> float | None:
            if val is None or isinstance(val, bool):
                return None
            try:
                fv = float(val)
            except (TypeError, ValueError):
                return None
            return fv if math.isfinite(fv) else None

        live_v = _finite_float(fresh_ctx.get("voltage_v")) if fresh_ctx.get("voltage_source") == "live_ediabas" else None
        if live_v is None:
            return _stale("voltage_expired_or_missing")
        if spec.risk == "clear_faults":
            if live_v < 10.5 or live_v > 15.8:
                return _stale(f"voltage_out_of_range({live_v:.2f}V)")
        elif spec.risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation"):
            hard_floor_v = 12.5 if spec.risk in ("flash", "security_lifecycle") else 11.5
            cfg_min_raw = (
                self.cfg.safety.min_voltage_flash_v
                if spec.risk in ("flash", "security_lifecycle")
                else self.cfg.safety.min_voltage_coding_v
            )
            cfg_min_f = _finite_float(cfg_min_raw)
            min_v = max(cfg_min_f, hard_floor_v) if cfg_min_f is not None else hard_floor_v
            if live_v < min_v or live_v > 15.8:
                return _stale(f"voltage_out_of_range({live_v:.2f}V,required>={min_v:.1f}V)")

        need_rpm = bool(spec.require_rpm or spec.allow_engine_running)
        if need_rpm:
            live_r = _finite_float(fresh_ctx.get("rpm")) if fresh_ctx.get("rpm_source") == "live_ediabas" else None
            if live_r is None:
                return _stale("rpm_expired_or_missing")
            eff_allow_running = bool(spec.allow_engine_running) and (spec.risk == "service_actuation")
            if eff_allow_running:
                win = list(spec.engine_running_rpm_window or [])
                lo_f = _finite_float(win[0]) if len(win) == 2 else None
                hi_f = _finite_float(win[1]) if len(win) == 2 else None
                if lo_f is None or hi_f is None or not (lo_f <= live_r <= hi_f):
                    return _stale(f"rpm_out_of_window({live_r:.0f}RPM)")
            elif self.cfg.safety.require_engine_off and live_r != 0.0:
                return _stale(f"engine_running({live_r:.0f}RPM)")

        live_speed = (
            _finite_float(fresh_ctx.get("vehicle_speed_kmh"))
            if fresh_ctx.get("speed_source") == "live_ediabas"
            else None
        )
        live_gear = (
            str(fresh_ctx.get("gear_position") or "").strip().upper()
            if fresh_ctx.get("gear_source") == "live_ediabas"
            else ""
        )
        live_gear_conflict = str(fresh_ctx.get("gear_conflict") or "").strip()
        if live_gear_conflict:
            return _stale(f"gear_conflict({live_gear_conflict})")
        if live_speed is not None:
            if abs(live_speed) > 0.5:
                return _stale(f"vehicle_moving({live_speed:.2f}km/h)")
        elif not spec.confirm_vehicle_stationary_pn_brake:
            return _stale("vehicle_speed_expired_or_missing")
        if live_gear:
            if live_gear not in {"P", "N", "PARK", "NEUTRAL"}:
                return _stale(f"gear_not_park_neutral({live_gear})")
        elif not spec.confirm_vehicle_stationary_pn_brake:
            has_egs_val = fresh_ctx.get("has_egs")
            speed_zero_ok = live_speed is not None and abs(live_speed) <= 0.5
            if not (has_egs_val is False and speed_zero_ok):
                return _stale("gear_position_expired_or_missing")

        return None

    def fresh_vehicle_ctx(
        self,
        vin: str = "",
        max_age_s: float = 300.0,
        voltage_max_age_s: float = 15.0,
        rpm_max_age_s: float = 15.0,
    ) -> dict[str, Any]:
        eff_max_age = max(float(max_age_s), float(voltage_max_age_s), float(rpm_max_age_s))
        return self.arbiter.get_fresh_context(
            vin=vin,
            max_age_s=eff_max_age,
            voltage_max_age_s=voltage_max_age_s,
            rpm_max_age_s=rpm_max_age_s,
        )

    def resolve_esys_target(
        self,
        *,
        project: str = "",
        vehicle_info: str = "",
        fa_xml_path: str = "",
        vin: str = "",
    ) -> tuple[str, str]:
        p = (project or "").strip()
        v = (vehicle_info or "").strip()
        if p or v:
            return resolve_installed_esys_project(self.cfg.paths.psdzdata_dir, project=p, vehicle_info=v)
        fa_series = extract_series_from_fa(fa_xml_path)
        if fa_series:
            ms = resolve_bmw_platform(fa_series, prefer_chassis=True).get("mainseries", "")
            if ms:
                return resolve_installed_esys_project(self.cfg.paths.psdzdata_dir, project=ms, vehicle_info=ms)
        ctx = self.fresh_vehicle_ctx(vin)
        ctx_ms = str(ctx.get("mainseries") or "").strip()
        if ctx_ms:
            return resolve_installed_esys_project(self.cfg.paths.psdzdata_dir, project=ctx_ms, vehicle_info=ctx_ms)
        ctx_ser = str(ctx.get("series") or "").strip()
        if ctx_ser:
            ms = resolve_bmw_platform(ctx_ser, prefer_chassis=True).get("mainseries", "")
            if ms:
                return resolve_installed_esys_project(self.cfg.paths.psdzdata_dir, project=ms, vehicle_info=ms)
        if vin and vin.strip():
            bdir = self.safety.find_latest_backup(vin.strip().upper())
            if bdir is not None and (bdir / "FA.xml").is_file():
                bkp_ser = extract_series_from_fa(str(bdir / "FA.xml"))
                if bkp_ser:
                    ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                    if ms:
                        return resolve_installed_esys_project(self.cfg.paths.psdzdata_dir, project=ms, vehicle_info=ms)
        return "", ""

    def resolve_live_ctx(
        self,
        *,
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        enet_ip: str = "",
        interface: str = "",
        voltage_max_age_s: float = 15.0,
    ) -> tuple[str, float | None, float | None, str]:
        ctx = self.fresh_vehicle_ctx(vin, voltage_max_age_s=voltage_max_age_s, rpm_max_age_s=voltage_max_age_s)
        eff_vin = (vin or str(ctx.get("vin") or "")).strip().upper()
        eff_v = voltage_v if voltage_v is not None else ctx.get("voltage_v")
        eff_rpm = rpm if rpm is not None else ctx.get("rpm")
        cached_ip = str(ctx.get("target_ip") or "").strip()
        cached_iface = str(ctx.get("interface") or "").strip()
        eff_ip = (
            enet_ip.strip()
            if (enet_ip or "").strip()
            else (cached_ip if _is_compatible_cached_target(interface, cached_iface, cached_ip) else "")
        )
        return eff_vin, eff_v, eff_rpm, eff_ip

    def resolve_trusted_live_ctx(
        self,
        *,
        vin: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        enet_ip: str = "",
        interface: str = "",
        for_live_write: bool = False,
        require_rpm: bool = True,
        require_measured: bool = True,
        risk: OperationRisk = "coding",
    ) -> tuple[str, float | None, float | None, str, bool | None, str]:
        max_age = self._effective_telemetry_max_age(risk) if for_live_write else max(60.0, self._effective_telemetry_max_age(risk))
        ctx = self.fresh_vehicle_ctx(vin, voltage_max_age_s=max_age, rpm_max_age_s=max_age)
        eff_vin = (vin or str(ctx.get("vin") or "")).strip().upper()
        cached_ip = str(ctx.get("target_ip") or "").strip()
        cached_iface = str(ctx.get("interface") or "").strip()
        eff_ip = (
            enet_ip.strip()
            if (enet_ip or "").strip()
            else (cached_ip if _is_compatible_cached_target(interface, cached_iface, cached_ip) else "")
        )

        live_v = ctx.get("voltage_v") if ctx.get("voltage_source") == "live_ediabas" else None
        live_r = ctx.get("rpm") if ctx.get("rpm_source") == "live_ediabas" else None

        if for_live_write and require_measured and self.cfg.safety.require_measured_telemetry_for_live_writes:
            v_ok = live_v is not None
            r_ok = (not require_rpm) or (live_r is not None)
            if v_ok and r_ok:
                return eff_vin, live_v, live_r, eff_ip, True, "live_ediabas"
            src = "caller_supplied_rejected" if (voltage_v is not None or rpm is not None) else "missing_live_measurement"
            return eff_vin, live_v, live_r, eff_ip, False, src

        eff_v = voltage_v if voltage_v is not None else live_v
        eff_rpm = rpm if rpm is not None else live_r
        if live_v is not None and voltage_v is None and (not require_rpm or (live_r is not None and rpm is None)):
            return eff_vin, eff_v, eff_rpm, eff_ip, True, "live_ediabas"
        if for_live_write:
            if not require_measured:
                return eff_vin, eff_v, eff_rpm, eff_ip, None, "telemetry_not_required"
            return eff_vin, eff_v, eff_rpm, eff_ip, False, "caller_supplied_config_override"
        return eff_vin, eff_v, eff_rpm, eff_ip, None, "dry_run_preview"

    def build_canonical_plan_payload(
        self,
        spec: GuardedPlanSpec,
        ctx: ResolvedExecutionContext,
        *,
        snapshot_paths: dict[str, str] | None = None,
        snapshot_lists: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Builds a complete, tamper-evident canonical plan payload binding ALL execution parameters & file SHA-256s."""
        artifacts: dict[str, Any] = {}
        live_snapshot_phase = snapshot_paths is not None or snapshot_lists is not None
        snap_map = snapshot_paths or {}
        snap_list_map = snapshot_lists or {}
        for key in sorted(spec.artifact_paths):
            val = spec.artifact_paths[key]
            if isinstance(val, list):
                cleaned = [str(x) for x in val if str(x)]
                if not cleaned:
                    artifacts[key] = []
                elif live_snapshot_phase:
                    snapped = snap_list_map.get(key)
                    if snapped is None or len(snapped) != len(cleaned) or any(not sp for sp in snapped):
                        raise OSError(
                            f"Missing or mismatched artifact snapshot list for '{key}' during live execution."
                        )
                    artifacts[key] = [{"path": p, "sha256": safe_file_sha(sp)} for p, sp in zip(cleaned, snapped)]
                else:
                    artifacts[key] = [{"path": p, "sha256": safe_file_sha(p)} for p in cleaned]
            elif val:
                p_str = str(val)
                if live_snapshot_phase:
                    snapped_single = snap_map.get(key)
                    if not snapped_single:
                        raise OSError(
                            f"Missing artifact snapshot for '{key}' ({p_str}) during live execution."
                        )
                    hash_target = snapped_single
                else:
                    hash_target = p_str
                artifacts[key] = {"path": p_str, "sha256": safe_file_sha(hash_target)}

        return {
            "op": spec.op,
            "risk": spec.risk,
            "vin": ctx.vin,
            "interface": ctx.interface,
            "enet_ip": ctx.enet_ip,
            "project": ctx.project,
            "vehicle_info": ctx.vehicle_info,
            "use_server": bool(spec.use_server),
            "target_ecus_hex": sorted(
                {normalize_ecu_hex(e) for e in (spec.target_ecus_hex or []) if normalize_ecu_hex(e)}
            ),
            "target_cafd_ids": sorted({str(c).strip().lower() for c in (spec.target_cafd_ids or []) if str(c).strip()}),
            "target_sgbd": (spec.target_sgbd or "").strip().lower(),
            "fallback_sgbd": (spec.fallback_sgbd or "").strip().lower(),
            "target_sgbds": sorted({str(s).strip().lower() for s in (spec.target_sgbds or []) if str(s).strip()}),
            "target_job": (spec.target_job or "").strip().upper(),
            "target_jobs": sorted({str(j).strip().upper() for j in (spec.target_jobs or []) if str(j).strip()}),
            "allow_dme_flash": bool(spec.allow_dme_flash),
            "allow_dme_write_override": spec.allow_dme_write_override,
            "allow_mutating_ta": bool(spec.allow_mutating_ta),
            "safe_dme_maintenance": bool(spec.safe_dme_maintenance),
            "allow_engine_running": bool(spec.allow_engine_running),
            "engine_running_rpm_window": list(spec.engine_running_rpm_window) if spec.engine_running_rpm_window else None,
            "confirm_vehicle_stationary_pn_brake": bool(spec.confirm_vehicle_stationary_pn_brake),
            "emergency_abort": bool(spec.emergency_abort),
            "artifacts": artifacts,
            "params": spec.extra_plan_fields,
        }

    def _safe_block_audit(self, event_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            self.safety.write_audit(event_name, payload)
            return {}
        except OSError as audit_err:
            return {"audit_write_error": str(audit_err)}

    def _resolve_and_preflight_spec(
        self,
        spec: GuardedPlanSpec,
        *,
        dry_run: bool,
        voltage_v: float | None,
        rpm: float | None,
        snapshot_paths: dict[str, str] | None = None,
        snapshot_lists: dict[str, list[str]] | None = None,
    ) -> tuple[ResolvedExecutionContext, dict[str, Any], PreflightResult]:
        req_iface = (spec.interface or "ENET").strip().upper()
        eff_vin, eff_v, eff_rpm, eff_ip, tel_ok, tel_src = self.resolve_trusted_live_ctx(
            vin=spec.vin,
            voltage_v=voltage_v,
            rpm=rpm,
            enet_ip=spec.enet_ip,
            interface=req_iface,
            for_live_write=not dry_run,
            # Engine-running procedures still REQUIRE a fresh measured RPM (checked against the procedure window)
            require_rpm=spec.require_rpm or spec.allow_engine_running,
            require_measured=spec.require_measured_telemetry,
            risk=spec.risk,
        )
        eff_proj, eff_vinfo = self.resolve_esys_target(
            project=spec.project,
            vehicle_info=spec.vehicle_info,
            fa_xml_path=spec.fa_xml_for_target,
            vin=eff_vin,
        )
        base_max_age = self._effective_telemetry_max_age(spec.risk)
        max_age = base_max_age if not dry_run else max(60.0, base_max_age)
        fresh_ctx = self.fresh_vehicle_ctx(eff_vin, voltage_max_age_s=max_age, rpm_max_age_s=max_age)
        drivetrain = str(fresh_ctx.get("drivetrain") or "")
        # On live writes with measured telemetry enforced, ensure target IP & transport family match where this VIN was verified!
        if (
            not dry_run
            and spec.require_measured_telemetry
            and self.cfg.safety.require_measured_telemetry_for_live_writes
            and not spec.emergency_abort
        ):
            if tel_ok is True:
                if (
                    not fresh_ctx
                    or fresh_ctx.get("voltage_source") != "live_ediabas"
                    or fresh_ctx.get("voltage_v") is None
                    or ((spec.require_rpm or spec.allow_engine_running) and (fresh_ctx.get("rpm_source") != "live_ediabas" or fresh_ctx.get("rpm") is None))
                ):
                    tel_ok = False
                    tel_src = "context_expired_during_check"
                    eff_v = None
                    eff_rpm = None
                else:
                    # Synchronize voltage/RPM with the freshly checked snapshot so mid-preflight drops/starts are never masked
                    eff_v = fresh_ctx.get("voltage_v")
                    if spec.require_rpm or spec.allow_engine_running:
                        eff_rpm = fresh_ctx.get("rpm")
            verified_ip = str(fresh_ctx.get("target_ip") or "").strip()
            verified_iface = str(fresh_ctx.get("interface") or "").strip().upper()
            req_ip = (eff_ip or "").strip()
            if verified_iface and _interface_family(verified_iface) != _interface_family(req_iface):
                tel_ok = False
                tel_src = f"interface_mismatch(verified={verified_iface},requested={req_iface})"
                eff_v = None
                eff_rpm = None
            elif verified_ip and (not req_ip or verified_ip.lower() != req_ip.lower()):
                tel_ok = False
                tel_src = f"ip_mismatch(verified={verified_ip},requested={req_ip or 'AUTODETECT'})"
                eff_v = None
                eff_rpm = None
        # Cross-check target_sgbd & fallback_sgbd against dynamically discovered engine PRGs (normalized stems!)
        disc_ecus = fresh_ctx.get("discovered_ecus") or {}
        dyn_engine_prgs = {
            _extract_sgbd_stem(str(disc_ecus.get(k) or ""))
            for k in ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013")
            if disc_ecus.get(k)
        }
        dyn_engine_prgs.discard("")
        raw_has_egs = fresh_ctx.get("has_egs")
        eff_dt_egs = str(fresh_ctx.get("drivetrain") or "").strip().lower()
        if isinstance(raw_has_egs, bool):
            has_egs: bool | None = raw_has_egs
        elif isinstance(disc_ecus, dict) and any(k in disc_ecus for k in ("g_egs", "d_egs")):
            has_egs = True
        elif str(fresh_ctx.get("architecture") or "").strip().upper() == "MOTORRAD" or eff_dt_egs == "bev":
            has_egs = False
        else:
            has_egs = None
        cand_stems = {
            _extract_sgbd_stem(sg)
            for sg in (spec.target_sgbd, spec.fallback_sgbd, *(spec.target_sgbds or []))
            if (sg or "").strip()
        }
        cand_stems.discard("")
        is_discovered_dme_sgbd = bool(cand_stems & dyn_engine_prgs)
        ctx_obj = ResolvedExecutionContext(
            vin=eff_vin,
            voltage_v=eff_v,
            rpm=eff_rpm,
            enet_ip=eff_ip,
            interface=req_iface,
            project=eff_proj,
            vehicle_info=eff_vinfo,
            drivetrain=drivetrain,
            telemetry_verified=tel_ok,
            telemetry_source=tel_src,
        )
        p_payload = self.build_canonical_plan_payload(
            spec,
            ctx_obj,
            snapshot_paths=snapshot_paths,
            snapshot_lists=snapshot_lists,
        )
        trust_only_live = (not dry_run) and bool(self.cfg.safety.require_measured_telemetry_for_live_writes)
        eff_speed = (
            fresh_ctx.get("vehicle_speed_kmh")
            if fresh_ctx.get("speed_source") == "live_ediabas"
            else (None if trust_only_live else spec.vehicle_speed_kmh)
        )
        eff_gear = (
            str(fresh_ctx.get("gear_position") or "")
            if fresh_ctx.get("gear_source") == "live_ediabas"
            else ("" if trust_only_live else spec.gear_position)
        )
        eff_gear_conflict = str(fresh_ctx.get("gear_conflict") or "").strip() or None
        extra_pf_kwargs: dict[str, Any] = {}
        supports_gear_conflict_kw = False
        try:
            pf_sig = inspect.signature(self.safety.evaluate_preflight)
            if "gear_conflict" in pf_sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in pf_sig.parameters.values()
            ):
                extra_pf_kwargs["gear_conflict"] = eff_gear_conflict
                supports_gear_conflict_kw = True
        except (TypeError, ValueError):
            pass
        pf = self.safety.evaluate_preflight(
            risk=spec.risk,
            vin=ctx_obj.vin,
            voltage_v=ctx_obj.voltage_v,
            rpm=ctx_obj.rpm,
            target_ecus_hex=list(spec.target_ecus_hex or []),
            target_cafd_ids=list(spec.target_cafd_ids or []),
            target_sgbd=spec.target_sgbd,
            fallback_sgbd=spec.fallback_sgbd,
            target_sgbds=list(spec.target_sgbds or []),
            target_job=spec.target_job,
            target_jobs=list(spec.target_jobs or []),
            allow_dme_flash=spec.allow_dme_flash,
            safe_dme_maintenance=spec.safe_dme_maintenance,
            discovered_dme_sgbd=is_discovered_dme_sgbd,
            allow_engine_running=spec.allow_engine_running,
            engine_running_rpm_window=spec.engine_running_rpm_window,
            vehicle_speed_kmh=eff_speed,
            gear_position=eff_gear,
            has_egs=has_egs,
            confirm_vehicle_stationary_pn_brake=spec.confirm_vehicle_stationary_pn_brake,
            emergency_abort=spec.emergency_abort,
            drivetrain=ctx_obj.drivetrain,
            telemetry_verified=ctx_obj.telemetry_verified,
            telemetry_source=ctx_obj.telemetry_source,
            plan_payload=p_payload,
            register_plan=False,
            **extra_pf_kwargs,
        )
        if eff_gear_conflict and not supports_gear_conflict_kw and spec.risk != "read" and not spec.emergency_abort:
            pf.passed = False
            pf.blockers.append(
                f"Conflicting transmission gear readings ({eff_gear_conflict}) detected; "
                "manual confirmation cannot override a gear sensor conflict. Re-run vehicle_connect for an unambiguous P/N reading."
            )
            pf.checks.append({"name": "gear_conflict_absent", "ok": False, "gear_conflict": eff_gear_conflict})
        return ctx_obj, p_payload, pf

    _EXECUTE_INSTR_RE = re.compile(r"(?:dry_run\s*=\s*false|confirm_plan_hash)", re.IGNORECASE)

    @classmethod
    def _scrub_failed_dry_run_instructions(
        cls,
        res: dict[str, Any],
        *,
        stale_hashes: tuple[str, ...],
        remediation_next_step: str,
    ) -> None:
        """Removes stale execute instructions/hashes from failed/rolled-back dry-run previews while preserving warnings (D01)."""
        hashes = tuple(h for h in stale_hashes if h)
        note_val = res.get("note")
        if isinstance(note_val, str) and (
            any(h in note_val for h in hashes) or cls._EXECUTE_INSTR_RE.search(note_val)
        ):
            res.pop("note", None)
        res["next_step"] = remediation_next_step

    def _execute_dry_run_phase(
        self,
        spec: GuardedPlanSpec,
        *,
        voltage_v: float | None,
        rpm: float | None,
        dry_run_fn: Callable[[ResolvedExecutionContext, PreflightResult], dict[str, Any]],
    ) -> dict[str, Any]:
        try:
            ctx, plan_payload, preflight = self._resolve_and_preflight_spec(
                spec,
                dry_run=True,
                voltage_v=voltage_v,
                rpm=rpm,
            )
        except OSError as art_err:
            return {
                "ok": False,
                "dry_run": True,
                "risk": spec.risk,
                "error_code": "ERR_ARTIFACT_UNREADABLE",
                "error": f"Failed to hash required artifact file/directory (fail-closed): {art_err}",
                "blocked_by_safety": True,
                "plan_registered": False,
                "next_step": "Verify that all required artifact files/directories exist and are readable, then re-run with dry_run=True to prepare a new execution plan.",
            }
        computed_hash = self.safety.compute_plan_hash(plan_payload)
        preflight.plan_hash = computed_hash
        res = dict(dry_run_fn(ctx, preflight))
        explicit_ok = res.get("ok") is True
        unresolved_dry = _detect_unresolved_execution(res)
        timed_out_dry = bool(res.get("timed_out"))
        failed_steps = _collect_nested_step_failures(res)
        # Fail-closed (#162): NEVER register an executable plan unless dry_run_fn explicitly returned ok=True,
        # no nested step failed, no timeout/unresolved execution occurred, SafetyGate preflight passed,
        # AND artifact hashes did not drift during dry_run_fn!
        artifact_drift_err = ""
        if explicit_ok and not failed_steps and not unresolved_dry and not timed_out_dry and preflight.passed and spec.artifact_paths:
            try:
                post_payload = self.build_canonical_plan_payload(spec, ctx)
                if self.safety.compute_plan_hash(post_payload) != computed_hash:
                    artifact_drift_err = (
                        f"Artifact file/directory contents changed during dry-run for '{spec.op}'; "
                        "refusing to register plan_hash (re-run dry_run=True)."
                    )
            except OSError as post_art_err:
                artifact_drift_err = (
                    f"Failed to re-verify artifact file/directory after dry-run for '{spec.op}': {post_art_err}"
                )
        registered_hash = ""
        if explicit_ok and not failed_steps and not unresolved_dry and not timed_out_dry and preflight.passed and not artifact_drift_err:
            plan_hash = self.safety.register_plan(plan_payload, risk=spec.risk, vin=ctx.vin, ttl_s=spec.ttl_s)
            registered_hash = plan_hash
            preflight.plan_hash = plan_hash
            res["plan_hash"] = plan_hash
            res["plan_registered"] = True
            res["plan_ttl_seconds"] = int(spec.ttl_s)
        else:
            res["ok"] = False
            res["plan_registered"] = False
            res.pop("plan_hash", None)
            res.pop("plan_ttl_seconds", None)
            preflight.plan_hash = ""
            remediation_next_step = (
                "Inspect the dry-run error details and resolve the issue, then re-run with dry_run=True to prepare a new execution plan."
            )
            if artifact_drift_err:
                res["blocked_by_safety"] = True
                res["error_code"] = "ERR_ARTIFACT_CHANGED_DURING_DRY_RUN"
                res["error"] = artifact_drift_err
                remediation_next_step = (
                    "Ensure input artifact files are stable and unmodified, then re-run with dry_run=True to prepare a fresh execution plan."
                )
            if not preflight.passed:
                res["blocked_by_safety"] = True
                res.setdefault("error_code", "ERR_SAFETY_BLOCKED")
                res.setdefault(
                    "error",
                    spec.blocked_message or f"SafetyGate preflight failed during dry-run for '{spec.op}'; no executable plan_hash was registered.",
                )
                remediation_next_step = (
                    "Resolve all SafetyGate preflight blockers (see 'preflight.blockers'), then re-run with dry_run=True to prepare a new execution plan."
                )
            if unresolved_dry:
                hit_dict = unresolved_dry if isinstance(unresolved_dry, dict) else {}
                existing_latch = self.arbiter.status().get("unresolved_operation")
                res_unres = res.get("unresolved_operation")
                existing_nonce = str(existing_latch.get("latch_nonce") or "") if isinstance(existing_latch, dict) else ""
                res_nonce = str(res_unres.get("latch_nonce") or "") if isinstance(res_unres, dict) else ""
                already_latched = bool(
                    isinstance(existing_latch, dict)
                    and existing_latch.get("active")
                    and (
                        res.get("bus_latched_unresolved") is True
                        or hit_dict.get("bus_latched_unresolved") is True
                        or (bool(existing_nonce) and res_nonce == existing_nonce)
                    )
                )
                if already_latched and isinstance(existing_latch, dict):
                    latch_dry = dict(existing_latch)
                    if isinstance(res_unres, dict) and isinstance(res_unres.get("persisted"), bool):
                        latch_dry["persisted"] = res_unres["persisted"]
                        if not res_unres["persisted"] and res_unres.get("persist_error") and "persist_error" not in latch_dry:
                            latch_dry["persist_error"] = res_unres["persist_error"]
                else:
                    pid_raw = hit_dict.get("pid") if hit_dict.get("pid") is not None else res.get("pid")
                    pid_int = (
                        int(pid_raw)
                        if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw > 0
                        else None
                    )
                    proc_nm = str(hit_dict.get("process_name") or res.get("process_name") or "")
                    latch_dry = self.arbiter.mark_unresolved_operation(
                        owner=spec.bus_owner,
                        operation=f"{spec.op}:dry_run",
                        reason=f"Dry-run for '{spec.op}' ended in unresolved/timed-out state ({unresolved_dry or 'timed_out'}).",
                        vin=ctx.vin,
                        pid=pid_int,
                        process_name=proc_nm,
                    )
                res["bus_latched_unresolved"] = bool(latch_dry.get("persisted", True))
                if latch_dry.get("persisted") is False:
                    res["bus_latch_persist_failed"] = True
                res["unresolved_operation"] = latch_dry
                res["execution_state"] = "UNKNOWN"
                res.setdefault("error_code", "ERR_DRY_RUN_UNRESOLVED")
                res.setdefault(
                    "error",
                    f"Dry-run for '{spec.op}' timed out or ended in an unresolved state ({unresolved_dry or 'timed_out'}); no executable plan_hash was registered and bus is latched.",
                )
                remediation_next_step = (
                    "Verify ECU/worker state and clear the unresolved bus latch via "
                    "vehicle_safety_preflight(action='clear_unresolved_bus_state', operator_verified_ecu_state=True), "
                    "then re-run with dry_run=True."
                )
            nested_only = [s for s in failed_steps if s != "root"]
            if nested_only:
                res["dry_run_failed_steps"] = nested_only
                res.setdefault("error_code", "ERR_DRY_RUN_FAILED")
                res.setdefault("error", f"Dry-run failed in step(s) {nested_only}; no executable plan_hash was registered.")
            elif not explicit_ok:
                res.setdefault("error_code", "ERR_DRY_RUN_FAILED")
                res.setdefault(
                    "error",
                    f"Dry-run for '{spec.op}' did not explicitly return ok=True; no executable plan_hash was registered.",
                )
            self._scrub_failed_dry_run_instructions(
                res,
                stale_hashes=(computed_hash,),
                remediation_next_step=remediation_next_step,
            )
        res["dry_run"] = True
        res["risk"] = spec.risk
        res["preflight"] = preflight.to_dict()
        try:
            self.safety.write_audit(
                spec.audit_event,
                {
                    "phase": "dry_run",
                    "op": spec.op,
                    "risk": spec.risk,
                    "vin": ctx.vin,
                    "plan_hash": res.get("plan_hash", ""),
                    "plan_registered": bool(res.get("plan_registered")),
                    "ok": bool(res.get("ok")),
                    "preflight_passed": preflight.passed,
                },
            )
        except OSError as audit_err:
            if registered_hash:
                self.safety.revoke_plan(registered_hash)
            res["ok"] = False
            res["plan_registered"] = False
            res.pop("plan_hash", None)
            res.pop("plan_ttl_seconds", None)
            preflight.plan_hash = ""
            res["preflight"] = preflight.to_dict()
            res["error_code"] = "ERR_AUDIT_WRITE_FAILED"
            res["error"] = f"Audit log write failed during dry-run; registered plan was revoked (fail-closed): {audit_err}"
            self._scrub_failed_dry_run_instructions(
                res,
                stale_hashes=(computed_hash, registered_hash),
                remediation_next_step=(
                    "Resolve the audit log write error (check audit directory permissions/storage), "
                    "then re-run with dry_run=True to register a new execution plan."
                ),
            )
            return res

        # D01: Emit explicit execution confirmation instructions ONLY AFTER plan registration AND audit persistence succeed.
        if registered_hash and res.get("plan_registered") is True:
            for msg_key in ("next_step", "note"):
                if isinstance(res.get(msg_key), str) and computed_hash and computed_hash in res[msg_key]:
                    res[msg_key] = res[msg_key].replace(computed_hash, registered_hash)
            cur_next = res.get("next_step")
            if not isinstance(cur_next, str) or not cur_next.strip() or registered_hash not in cur_next:
                res["next_step"] = (
                    f"Review preview and preflight, then re-call '{spec.op}' with dry_run=False, "
                    f"confirm_plan_hash='{registered_hash}'."
                )
        return res

    def _check_external_bus_holders(self, spec: GuardedPlanSpec, vin: str) -> dict[str, Any] | None:
        """Blocks live writes when external BMW GUI processes (ISTAGUI/IstaOperation/E-Sys) hold or may hold the bus."""
        if not (getattr(self.cfg.safety, "block_writes_on_external_bus_holders", True) and not spec.emergency_abort):
            return None
        use_managed_esys_srv = (
            spec.bus_owner == "esys"
            and spec.use_server
            and bool(self.arbiter.status().get("esys_server_connection_open"))
        )
        managed_esys_pids: set[int] = set()
        if use_managed_esys_srv:
            esys_obj = getattr(self, "esys_cli", None)
            getter = getattr(esys_obj, "get_managed_server_pids", None) if esys_obj is not None else None
            if callable(getter):
                managed_esys_pids = set(getter() or set())
        pid_filtered_supported = False
        if use_managed_esys_srv:
            try:
                ext = self.arbiter.external_bus_state(exclude_esys_pids=managed_esys_pids or None)
                pid_filtered_supported = True
            except TypeError:
                ext = self.arbiter.external_bus_state()
        else:
            ext = self.arbiter.external_bus_state()
        ext_state = str(ext.get("state") or "unknown")
        ext_procs = list(ext.get("processes") or [])
        if use_managed_esys_srv and ext_state == "present" and not pid_filtered_supported:
            # Legacy 0-arg test mock compatibility only; real external_bus_state already
            # excludes managed_esys_pids by exact PID/PPID so any remaining E-Sys(java.exe)
            # is a genuine parallel external E-Sys JVM and MUST block!
            other_procs = [p for p in ext_procs if p != "E-Sys(java.exe)"]
            if not other_procs:
                ext_state = "clear"
                ext_procs = []
            else:
                ext_procs = other_procs
        if ext_state == "present" or (
            ext_state != "clear" and not getattr(self.cfg.safety, "allow_unknown_external_bus_state", False)
        ):
            aud_ex = self._safe_block_audit(
                spec.audit_event,
                {"phase": "blocked_external_bus", "op": spec.op, "risk": spec.risk, "vin": vin, "external": ext},
            )
            return {
                "ok": False,
                "error_code": "ERR_BUS_CONFLICT_EXTERNAL",
                "error": (
                    f"External BMW tool(s) {ext_procs} may hold the vehicle bus "
                    f"(state={ext_state}). Close ISTA/E-Sys GUI before any live write."
                    if ext_state == "present"
                    else f"External bus-holder detection failed (state=unknown: {ext.get('error')}); refusing live write."
                ),
                "blocked_by_safety": True,
                "risk": spec.risk,
                "external_bus": ext,
                **aud_ex,
            }
        return None

    def execute_guarded(
        self,
        spec: GuardedPlanSpec,
        *,
        dry_run: bool,
        confirm_plan_hash: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        dry_run_fn: Callable[[ResolvedExecutionContext, PreflightResult], dict[str, Any]],
        live_fn: Callable[[ResolvedExecutionContext, PreflightResult, LiveExecutionGrant], dict[str, Any]],
        extra_block_details: Callable[[ResolvedExecutionContext], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Unified two-phase guarded execution pipeline for ALL mutating vehicle operations."""
        if dry_run:
            return self._execute_dry_run_phase(
                spec,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=dry_run_fn,
            )

        # Phase 2 (live): pre-check safety BEFORE touching bus (so blocked calls never disturb bus),
        # then acquire bus lease FIRST and atomically re-check preflight + consume plan INSIDE the lease!
        try:
            ctx_pre, plan_payload_pre, pf_pre = self._resolve_and_preflight_spec(
                spec,
                dry_run=False,
                voltage_v=voltage_v,
                rpm=rpm,
            )
        except OSError as art_err:
            aud_ex = self._safe_block_audit(
                spec.audit_event,
                {"phase": "blocked_artifact_unreadable", "op": spec.op, "risk": spec.risk, "error": str(art_err)},
            )
            return {
                "ok": False,
                "error_code": "ERR_ARTIFACT_UNREADABLE",
                "error": f"Failed to hash required artifact file/directory (fail-closed): {art_err}",
                "blocked_by_safety": True,
                "risk": spec.risk,
                **aud_ex,
            }
        if not pf_pre.passed:
            extra_blk = extra_block_details(ctx_pre) if extra_block_details else {}
            aud_ex = self._safe_block_audit(
                spec.audit_event,
                {
                    "phase": "blocked_safety",
                    "op": spec.op,
                    "risk": spec.risk,
                    "vin": ctx_pre.vin,
                    "blockers": pf_pre.blockers,
                },
            )
            return {
                **extra_blk,
                "ok": False,
                "error_code": "ERR_SAFETY_BLOCKED",
                "error": spec.blocked_message or f"SafetyGate blocked '{spec.op}' (risk={spec.risk}).",
                "blocked_by_safety": True,
                "risk": spec.risk,
                "preflight": pf_pre.to_dict(),
                **aud_ex,
            }

        # Non-consuming pre-validation of confirm_plan_hash before acquiring bus
        ok_pre, _, msg_pre = self.safety.verify_plan_hash(
            plan_payload_pre,
            confirm_plan_hash,
            require_registered=True,
            consume=False,
            expected_risk=spec.risk,
            expected_vin=ctx_pre.vin,
        )
        if not ok_pre:
            aud_ex = self._safe_block_audit(
                spec.audit_event,
                {
                    "phase": "blocked_plan_hash",
                    "op": spec.op,
                    "risk": spec.risk,
                    "vin": ctx_pre.vin,
                    "reason": msg_pre,
                },
            )
            return {
                "ok": False,
                "error_code": "ERR_PLAN_HASH_MISMATCH",
                "error": msg_pre,
                "blocked_by_safety": True,
                "risk": spec.risk,
                **aud_ex,
            }

        t0 = time.monotonic()
        exec_ok = False
        err_msg = ""
        consumed_hash = ""
        audit_vin = ctx_pre.vin
        session_close_info: dict[str, Any] | None = None
        res: dict[str, Any] | None = None
        try:
            with self.arbiter.acquire(
                spec.bus_owner,
                spec.bus_operation,
                interface=ctx_pre.interface,
                target_ip=ctx_pre.enet_ip,
                vin=ctx_pre.vin,
                use_esys_server=spec.use_server if spec.bus_owner == "esys" else None,
                emergency_abort=spec.emergency_abort,
            ):
                ext_block = self._check_external_bus_holders(spec, ctx_pre.vin)
                if ext_block is not None:
                    return ext_block
                # Verify shared bus_state.json is writable BEFORE starting any live mutating operation so an
                # emergency unresolved latch can NEVER silently fail to persist across processes!
                if not spec.emergency_abort:
                    st_ok, st_err = self.arbiter.verify_state_writable()
                    if not st_ok:
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {"phase": "blocked_bus_state_unwritable", "op": spec.op, "risk": spec.risk, "vin": ctx_pre.vin, "error": st_err},
                        )
                        return {
                            "ok": False,
                            "error_code": "ERR_BUS_STATE_UNWRITABLE",
                            "error": f"Refusing live write: shared bus state is not writable ({st_err}).",
                            "blocked_by_safety": True,
                            "risk": spec.risk,
                            **aud_ex,
                        }
                # Snapshot ALL single-file & list artifacts into a private immutable staging dir BEFORE hashing & plan-hash verification
                # so post-verification TOCTOU edits to user paths can NEVER reach live executors!
                stage_dir_path: Path | None = None
                keep_stage_dir = False
                verified_snaps: dict[str, str] = {}
                verified_snap_lists: dict[str, list[str]] = {}
                verified_path_map: dict[str, str] = {}
                try:
                    try:
                        stage_dir_path, verified_snaps, verified_snap_lists, verified_path_map = capture_artifact_snapshots(
                            spec.artifact_paths
                        )
                        ctx, plan_payload, preflight = self._resolve_and_preflight_spec(
                            spec,
                            dry_run=False,
                            voltage_v=voltage_v,
                            rpm=rpm,
                            snapshot_paths=verified_snaps,
                            snapshot_lists=verified_snap_lists,
                        )
                    except OSError as art_err:
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {"phase": "blocked_artifact_unreadable_in_lease", "op": spec.op, "risk": spec.risk, "vin": ctx_pre.vin, "error": str(art_err)},
                        )
                        return {
                            "ok": False,
                            "error_code": "ERR_ARTIFACT_UNREADABLE",
                            "error": f"Failed to hash required artifact file/directory (fail-closed): {art_err}",
                            "blocked_by_safety": True,
                            "risk": spec.risk,
                            **aud_ex,
                        }
                    audit_vin = ctx.vin or ctx_pre.vin
                    if not preflight.passed:
                        extra_blk = extra_block_details(ctx) if extra_block_details else {}
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {
                                "phase": "blocked_safety_in_lease",
                                "op": spec.op,
                                "risk": spec.risk,
                                "vin": audit_vin,
                                "blockers": preflight.blockers,
                            },
                        )
                        return {
                            **extra_blk,
                            "ok": False,
                            "error_code": "ERR_SAFETY_BLOCKED",
                            "error": spec.blocked_message or f"SafetyGate blocked '{spec.op}' (risk={spec.risk}).",
                            "blocked_by_safety": True,
                            "risk": spec.risk,
                            "preflight": preflight.to_dict(),
                            **aud_ex,
                        }
                    stale_before_consume = self.assert_telemetry_fresh_before_mutation(spec, ctx)
                    if stale_before_consume is not None:
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {
                                "phase": "blocked_telemetry_stale_before_consume",
                                "op": spec.op,
                                "risk": spec.risk,
                                "vin": audit_vin,
                                "reason": stale_before_consume.get("telemetry_failure_reason", ""),
                            },
                        )
                        return {
                            **stale_before_consume,
                            "preflight": preflight.to_dict(),
                            **aud_ex,
                        }
                    ok_h, expected_h, msg_h = self.safety.verify_plan_hash(
                        plan_payload,
                        confirm_plan_hash,
                        require_registered=True,
                        consume=True,
                        expected_risk=spec.risk,
                        expected_vin=ctx.vin,
                    )
                    if not ok_h:
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {
                                "phase": "blocked_plan_hash_in_lease",
                                "op": spec.op,
                                "risk": spec.risk,
                                "vin": audit_vin,
                                "reason": msg_h,
                            },
                        )
                        return {
                            "ok": False,
                            "error_code": "ERR_PLAN_HASH_MISMATCH",
                            "error": msg_h,
                            "blocked_by_safety": True,
                            "risk": spec.risk,
                            **aud_ex,
                        }
                    consumed_hash = expected_h
                    grant = LiveExecutionGrant(
                        plan_hash=expected_h,
                        risk=spec.risk,
                        vin=ctx.vin,
                        allow_dme_write=(
                            bool(spec.allow_dme_write_override)
                            if spec.allow_dme_write_override is not None
                            else bool(
                                spec.allow_dme_flash
                                or spec.safe_dme_maintenance
                                or not getattr(self.cfg.safety, "protect_dme", True)
                            )
                        ),
                        allow_mutating_ta=bool(spec.allow_mutating_ta),
                        artifact_hashes=dict(plan_payload.get("artifacts") or {}),
                        verified_snapshots=dict(verified_snaps),
                        verified_snapshot_lists=dict(verified_snap_lists),
                        verified_path_map=dict(verified_path_map),
                    )
                    default_proc_name = (
                        "BmwIstaBridge.exe"
                        if spec.bus_owner == "ediabas"
                        else (
                            "TestAutomation.exe"
                            if (spec.bus_owner == "ista_operation" and "test_automation" in spec.op.lower())
                            else (
                                "BmwIstaBridge.exe"
                                if spec.bus_owner == "ista_operation"
                                else ("E-Sys.exe" if spec.bus_owner == "esys" else spec.bus_owner)
                            )
                        )
                    )
                    keep_stage_dir = False
                    # Release any idle ENET EDIABAS worker right before live E-Sys/PSdZ or TestAutomation connects
                    # (after preflight/plan_hash succeeded, and never on emergency_abort).
                    if (
                        not spec.emergency_abort
                        and (
                            spec.bus_owner == "esys"
                            or (spec.bus_owner == "ista_operation" and "test_automation" in spec.op.lower())
                        )
                        and hasattr(self.ista_net, "release_enet_session")
                    ):
                        try:
                            self.ista_net.release_enet_session()
                        except Exception:
                            pass
                    stale_before_live = self.assert_telemetry_fresh_before_mutation(spec, ctx)
                    in_flight_marker_id = ""
                    if stale_before_live is not None:
                        aud_ex = self._safe_block_audit(
                            spec.audit_event,
                            {
                                "phase": "blocked_telemetry_stale_before_live",
                                "op": spec.op,
                                "risk": spec.risk,
                                "vin": audit_vin,
                                "reason": stale_before_live.get("telemetry_failure_reason", ""),
                            },
                        )
                        res = {**stale_before_live, **aud_ex}
                    else:
                        # B04: Atomically persist a durable in_flight_operation marker on disk BEFORE invoking live_fn!
                        if not spec.emergency_abort:
                            try:
                                inf_rec = self.arbiter.begin_in_flight_operation(
                                    owner=spec.bus_owner,
                                    operation=spec.bus_operation,
                                    plan_hash=consumed_hash,
                                    vin=ctx.vin,
                                    target_ip=ctx.enet_ip,
                                    interface=ctx.interface,
                                )
                                in_flight_marker_id = str(inf_rec.get("marker_id") or "")
                            except BusConflictError as inf_err:
                                aud_ex = self._safe_block_audit(
                                    spec.audit_event,
                                    {
                                        "phase": "blocked_in_flight_persist",
                                        "op": spec.op,
                                        "risk": spec.risk,
                                        "vin": audit_vin,
                                        "error": str(inf_err),
                                    },
                                )
                                return {
                                    "ok": False,
                                    "error_code": "ERR_BUS_STATE_UNWRITABLE",
                                    "error": f"Refusing live write: failed to persist durable in-flight marker ({inf_err}).",
                                    "blocked_by_safety": True,
                                    "risk": spec.risk,
                                    **aud_ex,
                                }
                        try:
                            res = dict(live_fn(ctx, preflight, grant))
                        except UnresolvedExecutionError:
                            if in_flight_marker_id:
                                self.arbiter.release_active_in_flight_owner(in_flight_marker_id)
                            # Client pre-call bus guard already blocked or latched execution; preserve stage_dir only if an active latch exists
                            if stage_dir_path is not None and self.arbiter.get_unresolved_operation() is not None:
                                keep_stage_dir = True
                                self.arbiter.attach_unresolved_stage_dir(str(stage_dir_path))
                            raise
                        except BaseException as live_exc:
                            # Any exception after plan consumption means a live write may already be in-flight -> latch bus fail-closed!
                            if in_flight_marker_id:
                                self.arbiter.release_active_in_flight_owner(in_flight_marker_id)
                            keep_stage_dir = True
                            exc_pid, exc_proc = self._detach_active_worker_for_latch(
                                spec.bus_owner,
                                interface=ctx.interface,
                                default_proc_name=default_proc_name,
                                close_stdin=True,
                            )
                            if exc_pid is not None:
                                self.arbiter.register_detached_worker(exc_pid, process_name=exc_proc)
                            latch_exc = self.arbiter.mark_unresolved_operation(
                                operation=spec.bus_operation,
                                owner=spec.bus_owner,
                                process_name=exc_proc,
                                pid=exc_pid,
                                vin=ctx.vin,
                                error_code="ERR_EXECUTION_STATE_UNKNOWN",
                                reason=f"Live operation '{spec.bus_operation}' aborted with exception {type(live_exc).__name__}: {live_exc}",
                                stage_dir_path=str(stage_dir_path) if stage_dir_path is not None else "",
                            )
                            try:
                                setattr(live_exc, "_bmw_unresolved_latch", latch_exc)
                                setattr(live_exc, "_bmw_unresolved_op", spec.bus_operation)
                            except Exception:
                                pass
                            raise
                    # If a live operation ended in UNKNOWN state (e.g. TestAutomation/E-Sys left running after timeout),
                    # latch the vehicle bus persistently BEFORE releasing the lease so no subsequent call can collide!
                    unres_hit = _detect_unresolved_execution(res)
                    if unres_hit is not None:
                        if in_flight_marker_id:
                            self.arbiter.release_active_in_flight_owner(in_flight_marker_id)
                        keep_stage_dir = True
                        cur_latch = self.arbiter.get_unresolved_operation()
                        already_latched = bool(
                            cur_latch
                            and cur_latch.get("active")
                            and (res.get("bus_latched_unresolved") is True or unres_hit.get("bus_latched_unresolved") is True)
                        )
                        if already_latched and cur_latch is not None:
                            # Preserve exact worker PID/creation_time/nonce from client-level latch; only attach deferred stage_dir
                            if stage_dir_path is not None:
                                self.arbiter.attach_unresolved_stage_dir(str(stage_dir_path))
                            res["bus_latched_unresolved"] = True
                            res.setdefault("unresolved_operation", cur_latch)
                        else:
                            pid_int_live = _valid_pid(unres_hit.get("pid"), res.get("pid"))
                            hit_proc = str(unres_hit.get("process_name") or res.get("process_name") or "").strip() or default_proc_name
                            latch = self.arbiter.mark_unresolved_operation(
                                operation=spec.bus_operation,
                                owner=spec.bus_owner,
                                process_name=hit_proc,
                                pid=pid_int_live,
                                vin=ctx.vin,
                                error_code=str(unres_hit.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
                                reason=str(unres_hit.get("error") or f"Live operation '{spec.bus_operation}' ended in UNKNOWN execution state."),
                                stage_dir_path=str(stage_dir_path) if stage_dir_path is not None else "",
                            )
                            persisted_ok = bool(latch.get("persisted"))
                            res["bus_latched_unresolved"] = persisted_ok
                            if not persisted_ok:
                                res["bus_latch_persist_failed"] = True
                                res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
                            res["unresolved_operation"] = latch
                        res["ok"] = False
                    elif in_flight_marker_id:
                        # B04: Resolved outcome (NOT UNKNOWN / NOT crash) -> atomically clear durable in_flight_operation marker!
                        self.arbiter.clear_in_flight_operation(marker_id=in_flight_marker_id)
                finally:
                    cleanup_snapshot_dir(stage_dir_path, keep=keep_stage_dir)
                    session_close_info = self._release_ediabas_session_and_capture(
                        owner=spec.bus_owner,
                        vin=audit_vin,
                    )
                    if session_close_info is not None and isinstance(res, dict):
                        res["session_close"] = session_close_info
            exec_ok = bool(res.get("ok"))
            res["dry_run"] = False
            res["risk"] = spec.risk
            res["plan_hash"] = consumed_hash
            res["preflight"] = preflight.to_dict()
            return res
        except BaseException as exc:
            err_msg = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            if consumed_hash:
                dur_ms = int(round((time.monotonic() - t0) * 1000.0))
                self.safety.mark_plan_outcome(consumed_hash, ok=exec_ok)
                try:
                    audit_payload: dict[str, Any] = {
                        "phase": "live",
                        "op": spec.op,
                        "risk": spec.risk,
                        "vin": audit_vin,
                        "plan_hash": consumed_hash,
                        "ok": exec_ok,
                        "duration_ms": dur_ms,
                        **({"error": err_msg} if err_msg else {}),
                    }
                    if session_close_info is not None:
                        audit_payload["session_close_ok"] = bool(session_close_info.get("ok"))
                        if session_close_info.get("execution_state"):
                            audit_payload["session_close_execution_state"] = session_close_info["execution_state"]
                        if "bus_latched_unresolved" in session_close_info:
                            audit_payload["session_close_bus_latched"] = bool(session_close_info["bus_latched_unresolved"])
                    self.safety.write_audit(spec.audit_event, audit_payload)
                except OSError as audit_err:
                    if isinstance(res, dict):
                        res["audit_write_error"] = str(audit_err)

    def _release_ediabas_session_and_capture(
        self,
        *,
        owner: BusOwner,
        vin: str = "",
    ) -> dict[str, Any] | None:
        """Releases EDIABAS session after a live op and explicitly surfaces any UNKNOWN close latch (B11).

        Keeps confirmed task outcome separate and never treats 'no worker running' as an error.
        """
        if owner not in ("ediabas", "ista_operation") or not hasattr(self.ista_net, "release_ediabas_session"):
            return None
        if self.arbiter.get_unresolved_operation() is not None:
            return None
        rel_exc_msg = ""
        rel_res: Any = None
        try:
            rel_res = self.ista_net.release_ediabas_session()
        except Exception as rel_exc:  # noqa: BLE001
            rel_exc_msg = f"{type(rel_exc).__name__}: {rel_exc}"
        after_latch = self.arbiter.get_unresolved_operation()
        if after_latch is None and isinstance(rel_res, dict) and _detect_unresolved_execution(rel_res) is not None:
            self.latch_unresolved_result(
                rel_res,
                owner=owner,
                operation="ediabas:ediabas_end",
                default_proc="BmwIstaBridge.exe",
                vin_hint=vin,
            )
            after_latch = self.arbiter.get_unresolved_operation()
        if after_latch is not None and after_latch.get("active"):
            persisted_ok = (
                bool(after_latch["persisted"])
                if isinstance(after_latch.get("persisted"), bool)
                else not bool(getattr(self.arbiter, "_persist_failure_error", ""))
            )
            out_sc: dict[str, Any] = {
                "ok": False,
                "execution_state": "UNKNOWN",
                "bus_latched_unresolved": persisted_ok,
                "unresolved_operation": dict(after_latch),
                "error_code": str(after_latch.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
                "error": str(
                    after_latch.get("reason")
                    or rel_exc_msg
                    or "EDIABAS session close (ediabas_end) ended in UNKNOWN execution state; vehicle bus is latched."
                ),
            }
            if not persisted_ok:
                out_sc["bus_latch_persist_failed"] = True
                out_sc["bus_latch_error"] = str(
                    after_latch.get("persist_error")
                    or getattr(self.arbiter, "_persist_failure_error", "")
                    or "Failed to persist unresolved bus latch."
                )
            return out_sc
        if isinstance(rel_res, dict):
            if rel_res.get("ok") is False:
                return {
                    "ok": False,
                    "released": bool(rel_res.get("released")),
                    "execution_state": str(rel_res.get("execution_state") or "FAILED"),
                    "error": str(rel_res.get("error") or rel_exc_msg or "EDIABAS session close failed."),
                }
            if rel_res.get("released") is True:
                return {"ok": True, "released": True, "execution_state": "RESOLVED"}
            return None
        if rel_res is True:
            return {"ok": True, "released": True, "execution_state": "RESOLVED"}
        return None

    def _detach_active_worker_for_latch(
        self,
        bus_owner: str,
        *,
        interface: str = "",
        default_proc_name: str = "",
        close_stdin: bool = True,
    ) -> tuple[int | None, str]:
        """Thread-safely captures & detaches the active (or just-detached) worker for the matching transport channel."""
        want_dcan = _is_serial_interface(interface)
        try:
            if bus_owner in ("ediabas", "ista_operation"):
                detach_fn = getattr(self.ista_net, "detach_active_or_last_worker", None)
                if callable(detach_fn):
                    pid, pname = detach_fn(dcan=want_dcan, close_stdin=close_stdin)
                    if isinstance(pid, int) and pid > 0:
                        return pid, (str(pname or "").strip() or default_proc_name or "BmwIstaBridge.exe")
                # Fallback for test doubles/mocks without detach_active_or_last_worker
                chan_order = (
                    ((True, getattr(self.ista_net, "_dcan_proc", None)), (False, getattr(self.ista_net, "_proc", None)))
                    if want_dcan
                    else ((False, getattr(self.ista_net, "_proc", None)), (True, getattr(self.ista_net, "_dcan_proc", None)))
                )
                for is_dcan, cand_p in chan_order:
                    if cand_p is not None and cand_p.poll() is None and isinstance(getattr(cand_p, "pid", None), int):
                        cleanup_fn = getattr(self.ista_net, "_cleanup_handles", None)
                        if callable(cleanup_fn):
                            try:
                                cleanup_fn(kill_if_alive=False, dcan=is_dcan, close_stdin=close_stdin)
                            except TypeError:
                                cleanup_fn(kill_if_alive=False, dcan=is_dcan)
                        return int(cand_p.pid), default_proc_name or "BmwIstaBridge.exe"
            elif bus_owner == "esys":
                detach_fn = getattr(self.esys_java, "detach_active_or_last_worker", None)
                if callable(detach_fn):
                    pid, pname = detach_fn()
                    if isinstance(pid, int) and pid > 0:
                        return pid, (str(pname or "").strip() or "java.exe")
                jp = getattr(self.esys_java, "_proc", None)
                if jp is not None and jp.poll() is None and isinstance(getattr(jp, "pid", None), int):
                    cleanup_fn = getattr(self.esys_java, "_cleanup_handles", None)
                    if callable(cleanup_fn):
                        cleanup_fn(kill_if_alive=False)
                    return int(jp.pid), "java.exe"
        except Exception:
            pass
        return None, default_proc_name

    def make_scanner(self, *, owner: BusOwner = "ediabas", vin_hint: str = "") -> EdiabasScanner:
        """Creates a unified EdiabasScanner wired to this orchestrator's ISTA client, KB, and fail-closed bus arbiter."""
        def _latch(res: dict[str, Any], op_tag: str) -> dict[str, Any]:
            pid_int = _valid_pid(res.get("pid"))
            proc_name = str(res.get("process_name") or "").strip() or "BmwIstaBridge.exe"
            v_use = (vin_hint or "").strip().upper()
            if not v_use:
                try:
                    v_use = str((self.arbiter.last_vehicle() or {}).get("vin") or "").strip().upper()
                except Exception:
                    v_use = ""
            raw_ec = res.get("error_code_str") or (
                res.get("error_code") if isinstance(res.get("error_code"), str) and str(res.get("error_code")).strip() else "ERR_EXECUTION_STATE_UNKNOWN"
            )
            raw_err = res.get("error_text") or res.get("error") or f"Read-only scan step '{op_tag}' returned UNKNOWN execution state."
            return self.arbiter.mark_unresolved_operation(
                operation=op_tag,
                owner=owner,
                process_name=proc_name,
                pid=pid_int,
                vin=v_use,
                error_code=str(raw_ec),
                reason=str(raw_err),
            )

        return EdiabasScanner(self.ista_net, ista_kb=self.ista_kb, latch_fn=_latch)

    def execute_readonly(
        self,
        *,
        owner: BusOwner,
        operation: str,
        fn: Callable[[], Any],
        interface: str = "ENET",
        target_ip: str = "",
        vin: str = "",
        use_esys_server: bool = False,
        default_process_name: str = "",
    ) -> Any:
        """Single unified bus-lease wrapper for ALL read-only live vehicle operations (mirroring execute_guarded for writes).

        Guarantees:
          1. Exclusive cross-thread & cross-process VehicleBusArbiter lease acquisition with target/server binding
          2. Automatic unresolved-execution detection & bus latching if ANY returned dict (or nested step) ended in
             UNKNOWN / process_left_running / detach_worker — even when a caller or mock bypassed client hooks
          3. Clean propagation of UnresolvedExecutionError for wrap_tool_errors without overwriting the original latch
        """
        default_proc = default_process_name or (
            "BmwIstaBridge.exe"
            if owner in ("ediabas", "ista_operation")
            else ("E-Sys.exe" if owner == "esys" else str(owner))
        )

        def _find_ro_unresolved(obj: Any) -> dict[str, Any] | None:
            if not isinstance(obj, dict):
                return None
            return _detect_unresolved_execution(obj, max_depth=32)

        with self.arbiter.acquire(
            owner,
            operation,
            interface=interface,
            target_ip=target_ip,
            vin=vin,
            use_esys_server=use_esys_server,
        ):
            res: Any = None
            try:
                if (
                    owner == "esys"
                    or (owner == "ista_operation" and "test_automation" in operation.lower())
                ) and hasattr(self.ista_net, "release_enet_session"):
                    try:
                        self.ista_net.release_enet_session()
                    except Exception:
                        pass
                try:
                    res = fn()
                except UnresolvedExecutionError:
                    raise
                except BaseException as ro_exc:
                    # If a live read-only vehicle op is interrupted (KeyboardInterrupt/CancelledError/SystemExit),
                    # detach any active worker and latch the bus so a subsequent call cannot collide with an in-flight session.
                    if isinstance(ro_exc, (KeyboardInterrupt, SystemExit)) or type(ro_exc).__name__ == "CancelledError":
                        ro_pid, ro_proc = self._detach_active_worker_for_latch(
                            owner,
                            interface=interface,
                            default_proc_name=default_proc,
                            close_stdin=True,
                        )
                        if ro_pid is not None:
                            self.arbiter.register_detached_worker(ro_pid, process_name=ro_proc)
                        self.arbiter.mark_unresolved_operation(
                            operation=operation,
                            owner=owner,
                            process_name=ro_proc,
                            pid=ro_pid,
                            vin=(vin or "").strip().upper(),
                            error_code="ERR_EXECUTION_STATE_UNKNOWN",
                            reason=f"Live read-only operation '{operation}' interrupted by {type(ro_exc).__name__}: {ro_exc}",
                        )
                    raise
                if isinstance(res, dict):
                    res = dict(res)
                    unres_hit = _find_ro_unresolved(res)
                    if unres_hit is not None:
                        cur_latch = self.arbiter.get_unresolved_operation()
                        if (
                            cur_latch
                            and cur_latch.get("active")
                            and (res.get("bus_latched_unresolved") is True or unres_hit.get("bus_latched_unresolved") is True)
                        ):
                            res["bus_latched_unresolved"] = True
                            res.setdefault("unresolved_operation", cur_latch)
                        else:
                            pid_int_ro = _valid_pid(unres_hit.get("pid"), res.get("pid"))
                            hit_proc = str(unres_hit.get("process_name") or res.get("process_name") or "").strip() or default_proc
                            latch = self.arbiter.mark_unresolved_operation(
                                operation=operation,
                                owner=owner,
                                process_name=hit_proc,
                                pid=pid_int_ro,
                                vin=(vin or "").strip().upper(),
                                error_code=str(unres_hit.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
                                reason=str(unres_hit.get("error") or f"Read-only operation '{operation}' ended in UNKNOWN execution state."),
                            )
                            res["bus_latched_unresolved"] = bool(latch.get("persisted"))
                            if not latch.get("persisted"):
                                res["bus_latch_persist_failed"] = True
                                res["bus_latch_error"] = str(latch.get("persist_error") or "Failed to persist unresolved bus latch.")
                            res["unresolved_operation"] = latch
                        res["ok"] = False
            finally:
                ro_close = self._release_ediabas_session_and_capture(
                    owner=owner,
                    vin=(vin or "").strip().upper(),
                )
                if ro_close is not None and isinstance(res, dict):
                    res["session_close"] = ro_close
            return res

    def list_execution_plans(self, *, include_finished: bool = False) -> dict[str, Any]:
        plans = self.safety.list_plans(include_finished=include_finished)
        return {"ok": True, "count": len(plans), "plans": plans}

    def revoke_execution_plan(self, plan_hash: str) -> dict[str, Any]:
        if plan_hash.strip().lower() == "all":
            n = self.safety.revoke_all_plans()
            self.safety.write_audit("plan_revoked", {"plan_hash": "all", "revoked_count": n})
            return {"ok": True, "revoked_count": n}
        ok = self.safety.revoke_plan(plan_hash)
        if ok:
            self.safety.write_audit("plan_revoked", {"plan_hash": plan_hash.strip().lower()})
        return {"ok": ok, "plan_hash": plan_hash.strip().lower(), "revoked": ok}

    def close(self) -> None:
        for obj in (self.ista_kb, self.ista_net, self.esys_java):
            try:
                obj.close()
            except Exception:
                pass
