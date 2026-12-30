from __future__ import annotations

import heapq
import json
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from ..config import (
    BridgeConfig,
    ELEVATED_VOLTAGE_WARN_V,
    MAX_SAFE_VOLTAGE_V,
    MIN_VOLTAGE_CLEAR_FAULTS_V,
    MIN_VOLTAGE_CODING_V,
    MIN_VOLTAGE_FLASH_V,
    effective_min_voltage_v,
    resolve_voltage_bounds,
)
from ..file_io import cross_process_file_lock
from .backups import (
    BackupVerifier,
    _backup_sort_key,
    _evaluate_backup_ncd_coverage,
    _safe_dir_mtime,
)
from .plans import ExecutionPlanRecord, PlanLedger
from .standstill import evaluate_standstill
from .validators import (
    SAFE_DME_MAINTENANCE_JOBS,
    OperationRisk,
    PreflightResult,
    _is_finite_number,
    extract_cafd_id_and_version,
    format_voltage_v,
    is_dme_sgbd,
    is_functional_broadcast_sgbd,
    is_valid_sgbd_name,
    is_valid_vin,
    normalize_ecu_hex,
    normalize_gear_conflict,
)


class SafetyGate:
    """Fail-closed safety gate, thread-safe audit logger, TTL one-shot plan-hash ledger, and Golden Backup verifier."""

    def __init__(self, cfg: BridgeConfig) -> None:
        self.cfg = cfg
        self._audit_lock = threading.Lock()
        self._plan_ledger = PlanLedger()
        self._plan_lock = self._plan_ledger._plan_lock
        self._plans: dict[str, ExecutionPlanRecord] = self._plan_ledger._plans
        self._backup_verifier = BackupVerifier(cfg, lock=self._audit_lock)

    # --- Plan ledger delegation ---

    def compute_plan_hash(self, payload: dict[str, Any]) -> str:
        return self._plan_ledger.compute_plan_hash(payload)

    def _prune_old_plans_locked(self, now_mono: float, *, max_records: int = 256) -> None:
        self._plan_ledger._prune_old_plans_locked(now_mono, max_records=max_records)

    def register_plan(
        self,
        payload: dict[str, Any],
        *,
        risk: str = "",
        vin: str = "",
        ttl_s: float = 900.0,
    ) -> str:
        return self._plan_ledger.register_plan(payload, risk=risk, vin=vin, ttl_s=ttl_s)

    def verify_plan_hash(
        self,
        payload: dict[str, Any],
        confirm_plan_hash: str,
        *,
        require_registered: bool = True,
        consume: bool = False,
        expected_risk: str | None = None,
        expected_vin: str | None = None,
    ) -> tuple[bool, str, str]:
        return self._plan_ledger.verify_plan_hash(
            payload,
            confirm_plan_hash,
            require_registered=require_registered,
            consume=consume,
            expected_risk=expected_risk,
            expected_vin=expected_vin,
        )

    def mark_plan_outcome(self, plan_hash: str, *, ok: bool, outcome: str = "") -> None:
        self._plan_ledger.mark_plan_outcome(plan_hash, ok=ok, outcome=outcome)

    def list_plans(self, *, include_finished: bool = False) -> list[dict[str, Any]]:
        return self._plan_ledger.list_plans(include_finished=include_finished)

    def revoke_plan(self, plan_hash: str) -> bool:
        return self._plan_ledger.revoke_plan(plan_hash)

    def revoke_all_plans(self) -> int:
        return self._plan_ledger.revoke_all_plans()

    # --- Golden Backup HMAC & verification delegation ---

    def _backup_hmac_key_path(self) -> Path:
        return self._backup_verifier._backup_hmac_key_path()

    def _load_or_create_backup_hmac_key(self) -> bytes:
        return self._backup_verifier._load_or_create_backup_hmac_key()

    def _load_existing_backup_hmac_key(self) -> bytes | None:
        return self._backup_verifier._load_existing_backup_hmac_key()

    def _compute_manifest_hmac(self, data: dict[str, Any], *, key_override: bytes | None = None) -> str:
        return self._backup_verifier._compute_manifest_hmac(data, key_override=key_override)

    def sign_backup_manifest(self, manifest: dict[str, Any]) -> str:
        return self._backup_verifier.sign_backup_manifest(manifest)

    def verify_backup_dir(self, backup_dir: Path, *, expected_vin: str = "") -> dict[str, Any]:
        return self._backup_verifier.verify_backup_dir(backup_dir, expected_vin=expected_vin)

    @staticmethod
    def _safe_dir_mtime(p: Path) -> float:
        return _safe_dir_mtime(p)

    @staticmethod
    def _backup_sort_key(info: dict[str, Any], backup_dir: Path) -> tuple[int, float, float, str]:
        return _backup_sort_key(info, backup_dir)

    def _list_verified_backup_pairs(
        self,
        vin_clean: str,
        *,
        raise_on_dir_error: bool = False,
    ) -> list[tuple[Path, dict[str, Any]]]:
        return self._backup_verifier._list_verified_backup_pairs(
            vin_clean,
            raise_on_dir_error=raise_on_dir_error,
            verify_fn=self.verify_backup_dir,
        )

    @staticmethod
    def _evaluate_backup_ncd_coverage(
        binfo: dict[str, Any],
        req_ecus: set[str],
        req_cafd_specs: list[tuple[str, str]],
    ) -> tuple[bool, list[str], list[str]]:
        return _evaluate_backup_ncd_coverage(binfo, req_ecus, req_cafd_specs)

    def list_backups(self, vin: str, *, raise_on_dir_error: bool = False) -> list[dict[str, Any]]:
        return self._backup_verifier.list_backups(
            vin,
            raise_on_dir_error=raise_on_dir_error,
            list_pairs_fn=self._list_verified_backup_pairs,
        )

    def list_backups_with_status(self, vin: str) -> dict[str, Any]:
        return self._backup_verifier.list_backups_with_status(
            vin,
            list_pairs_fn=self._list_verified_backup_pairs,
        )

    def find_latest_backup(
        self,
        vin: str,
        *,
        require_both_fa_svt: bool = False,
        max_age_hours: float | None = None,
        require_valid_created_utc: bool = False,
        require_any_ncd: bool = False,
        required_ncd_ecus: set[str] | None = None,
        required_ncd_cafds: set[str] | None = None,
        raise_on_dir_error: bool = False,
    ) -> Path | None:
        return self._backup_verifier.find_latest_backup(
            vin,
            require_both_fa_svt=require_both_fa_svt,
            max_age_hours=max_age_hours,
            require_valid_created_utc=require_valid_created_utc,
            require_any_ncd=require_any_ncd,
            required_ncd_ecus=required_ncd_ecus,
            required_ncd_cafds=required_ncd_cafds,
            raise_on_dir_error=raise_on_dir_error,
            list_pairs_fn=self._list_verified_backup_pairs,
        )

    # --- Fail-closed preflight evaluation ---

    def evaluate_preflight(
        self,
        *,
        risk: OperationRisk,
        vin: str,
        voltage_v: float | None = None,
        voltage_min_v: float | None = None,
        voltage_max_v: float | None = None,
        rpm: float | None = None,
        rpm_conflict: str | None = None,
        target_ecus_hex: list[str] | None = None,
        target_cafd_ids: list[str] | None = None,
        target_sgbd: str = "",
        fallback_sgbd: str = "",
        target_sgbds: list[str] | None = None,
        target_job: str = "",
        target_jobs: list[str] | None = None,
        allow_dme_flash: bool = False,
        safe_dme_maintenance: bool = False,
        discovered_dme_sgbd: bool = False,
        allow_engine_running: bool = False,
        engine_running_rpm_window: tuple[float, float] | list[float] | None = None,
        vehicle_speed_kmh: float | None = None,
        gear_position: str = "",
        gear_conflict: str | None = None,
        has_egs: bool | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        emergency_abort: bool = False,
        drivetrain: str = "",
        telemetry_verified: bool | None = None,
        telemetry_source: str = "",
        plan_payload: dict[str, Any] | None = None,
        register_plan: bool = True,
    ) -> PreflightResult:
        s = self.cfg.safety
        checks: list[dict[str, Any]] = []
        blockers: list[str] = []
        warnings: list[str] = []

        valid_risks = {"read", "clear_faults", "service_actuation", "coding", "flash", "fsc", "security_lifecycle"}
        risk_norm_str = str(risk or "").strip().lower()
        if risk_norm_str == "read_only":
            risk_norm_str = "read"
        if risk_norm_str not in valid_risks:
            vin_clean = (vin or "").strip().upper()
            blockers.append(f"Invalid risk tier '{risk}' (expected one of {sorted(valid_risks)}).")
            checks.append({"name": "risk_tier_valid", "ok": False, "value": str(risk)})
            return PreflightResult(
                passed=False,
                risk=risk,
                vin=vin_clean,
                checks=checks,
                blockers=blockers,
                warnings=warnings,
                plan_hash="",
            )
        risk = cast(OperationRisk, risk_norm_str)

        if emergency_abort:
            vin_clean = (vin or "").strip().upper()
            if vin_clean and not is_valid_vin(vin_clean):
                warnings.append(f"VIN '{vin}' is not a standard 17-char VIN during emergency abort.")
            warnings.append(
                "Emergency TAL abort active: mandatory post-abort ECU state verification (SVT_ist + FS_LESEN) required before any further operation."
            )
            checks.append({"name": "emergency_abort_mode", "ok": True, "vin": vin_clean})
            plan_hash = ""
            if plan_payload is not None:
                if register_plan:
                    plan_hash = self.register_plan(plan_payload, risk=risk, vin=vin_clean)
                else:
                    plan_hash = self.compute_plan_hash(plan_payload)
            return PreflightResult(
                passed=True,
                risk=risk,
                vin=vin_clean,
                checks=checks,
                blockers=blockers,
                warnings=warnings,
                plan_hash=plan_hash,
            )

        vin_clean = (vin or "").strip().upper()
        vin_ok = is_valid_vin(vin_clean)
        if not vin_ok:
            blockers.append(f"Invalid VIN '{vin}' (must be 17 alphanumeric characters).")
        checks.append({"name": "vin_format", "ok": vin_ok, "value": vin_clean})

        # Strict SGBD identifier syntax check (fail-closed on path/drive-relative/ADS/non-ASCII smuggling)
        pre_sgbd_candidates = [
            sg for sg in (target_sgbd, fallback_sgbd, *(target_sgbds or [])) if (sg or "").strip()
        ]
        invalid_sgbds = [sg for sg in pre_sgbd_candidates if not is_valid_sgbd_name(sg)]
        if invalid_sgbds:
            blockers.append(
                f"Invalid SGBD name(s) {invalid_sgbds}: must be pure ASCII identifier [A-Za-z0-9_.-] without path/drive/ADS characters."
            )
            checks.append({"name": "sgbd_syntax", "ok": False, "invalid_sgbds": invalid_sgbds})

        # Trusted live telemetry interlock: caller-supplied MCP arguments cannot spoof live vehicle voltage/RPM
        if risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation", "clear_faults"):
            if telemetry_verified is False:
                if s.require_measured_telemetry_for_live_writes:
                    blockers.append(
                        f"Voltage/RPM were NOT freshly measured from the live vehicle via EDIABAS "
                        f"(source='{telemetry_source or 'unverified'}'). Caller-supplied arguments are not trusted "
                        f"as a hardware interlock for '{risk}'. Run vehicle_connect() or vehicle_health_report() first."
                    )
                    checks.append({
                        "name": "telemetry_trust",
                        "ok": False,
                        "source": telemetry_source or "unverified",
                        "require_measured": True,
                    })
                else:
                    warnings.append(
                        f"Using unverified/caller-supplied telemetry (source='{telemetry_source or 'caller'}') because "
                        "safety.require_measured_telemetry_for_live_writes=False."
                    )
                    checks.append({
                        "name": "telemetry_trust",
                        "ok": True,
                        "source": telemetry_source or "caller_override",
                        "require_measured": False,
                    })
            elif telemetry_verified is True:
                checks.append({
                    "name": "telemetry_trust",
                    "ok": True,
                    "source": telemetry_source or "live_ediabas",
                    "require_measured": bool(s.require_measured_telemetry_for_live_writes),
                })

        # Voltage threshold + realistic upper/lower bounds (rejects bool/NaN/Inf/mV bugs; evaluates min and max independently #06)
        rpm_conflict_clean = str(rpm_conflict or "").strip()
        eff_v_min, eff_v_max, v_invalid_reason = resolve_voltage_bounds(voltage_v, voltage_min_v, voltage_max_v)
        if risk == "clear_faults":
            if v_invalid_reason is not None:
                blockers.append(f"Invalid battery voltage '{v_invalid_reason}'.")
                checks.append({"name": "battery_voltage", "ok": False, "actual_v": v_invalid_reason})
            elif eff_v_min is None or eff_v_max is None:
                blockers.append(
                    f"Battery voltage unknown; required {MIN_VOLTAGE_CLEAR_FAULTS_V:.1f}-{MAX_SAFE_VOLTAGE_V:.1f} V "
                    "before clearing ECU fault memory."
                )
                checks.append({
                    "name": "battery_voltage",
                    "ok": False,
                    "min_v": MIN_VOLTAGE_CLEAR_FAULTS_V,
                    "max_v": MAX_SAFE_VOLTAGE_V,
                    "actual_v": None,
                })
            else:
                low_fail = eff_v_min < MIN_VOLTAGE_CLEAR_FAULTS_V
                high_fail = eff_v_max > MAX_SAFE_VOLTAGE_V
                if low_fail:
                    blockers.append(
                        f"Unsafe battery voltage {format_voltage_v(eff_v_min)} V for clearing faults "
                        f"(safe window: {MIN_VOLTAGE_CLEAR_FAULTS_V:.1f}-{MAX_SAFE_VOLTAGE_V:.1f} V)."
                    )
                if high_fail:
                    blockers.append(
                        f"Unsafe battery overvoltage {format_voltage_v(eff_v_max)} V for clearing faults "
                        f"(safe window: {MIN_VOLTAGE_CLEAR_FAULTS_V:.1f}-{MAX_SAFE_VOLTAGE_V:.1f} V)."
                    )
                v_chk_cf: dict[str, Any] = {
                    "name": "battery_voltage",
                    "ok": not (low_fail or high_fail),
                    "min_v": MIN_VOLTAGE_CLEAR_FAULTS_V,
                    "max_v": MAX_SAFE_VOLTAGE_V,
                    "actual_v": float(voltage_v) if (voltage_v is not None and _is_finite_number(voltage_v)) else eff_v_min,
                }
                if eff_v_min != eff_v_max or voltage_min_v is not None or voltage_max_v is not None:
                    v_chk_cf["actual_min_v"] = eff_v_min
                    v_chk_cf["actual_max_v"] = eff_v_max
                checks.append(v_chk_cf)
            if s.require_engine_off:
                if rpm_conflict_clean:
                    blockers.append(
                        f"Conflicting engine RPM readings detected ({rpm_conflict_clean}); "
                        "refusing to clear ECU fault memory until a fresh consistent 0 RPM reading is obtained."
                    )
                    checks.append({"name": "engine_off", "ok": False, "actual_rpm": None, "rpm_conflict": rpm_conflict_clean})
                elif rpm is None:
                    blockers.append("Engine RPM unknown; engine MUST be OFF (RPM == 0, KL15) before clearing ECU fault memory.")
                    checks.append({"name": "engine_off", "ok": False, "actual_rpm": None})
                elif not _is_finite_number(rpm) or float(rpm) != 0.0:
                    blockers.append(f"Engine is running ({rpm} RPM); switch engine OFF (KL15) before clearing ECU fault memory.")
                    checks.append({"name": "engine_off", "ok": False, "actual_rpm": rpm})
                else:
                    checks.append({"name": "engine_off", "ok": True, "actual_rpm": rpm})
        elif risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation"):
            # Enforce immutable AGENTS.md §8 hard floors via shared SSOT helper (#34) and independent min/max bounds (#06)
            hard_floor_v = MIN_VOLTAGE_FLASH_V if risk in ("flash", "security_lifecycle") else MIN_VOLTAGE_CODING_V
            min_v = effective_min_voltage_v(s, risk)
            if v_invalid_reason is not None:
                blockers.append(f"Invalid battery voltage '{v_invalid_reason}'.")
                checks.append({"name": "battery_voltage", "ok": False, "required_v": min_v, "actual_v": v_invalid_reason})
            elif eff_v_min is None or eff_v_max is None:
                blockers.append(
                    f"Battery voltage unknown; required >= {min_v:.1f} V for '{risk}'."
                )
                checks.append({"name": "battery_voltage", "ok": False, "required_v": min_v, "actual_v": None})
            else:
                low_hard_fail = eff_v_min < hard_floor_v
                low_cfg_fail = eff_v_min < min_v
                high_fail = eff_v_max > MAX_SAFE_VOLTAGE_V
                if low_hard_fail:
                    blockers.append(
                        f"Unsafe battery voltage {format_voltage_v(eff_v_min)} V for '{risk}' "
                        f"(required >= {min_v:.1f} V, safe operating window {hard_floor_v:.1f}-{MAX_SAFE_VOLTAGE_V:.1f} V). "
                        "Connect a stabilized power supply (40-50A+ for flashing)."
                    )
                elif low_cfg_fail:
                    blockers.append(
                        f"Battery voltage {format_voltage_v(eff_v_min)} V is below required {min_v:.1f} V for '{risk}'. "
                        "Connect a stabilized power supply (40-50A+ for flashing)."
                    )
                if high_fail:
                    blockers.append(
                        f"Unsafe battery overvoltage {format_voltage_v(eff_v_max)} V for '{risk}' "
                        f"(safe operating window {hard_floor_v:.1f}-{MAX_SAFE_VOLTAGE_V:.1f} V). "
                        "Verify power supply setpoint."
                    )
                elif eff_v_max > ELEVATED_VOLTAGE_WARN_V:
                    warnings.append(
                        f"Battery voltage {format_voltage_v(eff_v_max)} V is elevated (> {ELEVATED_VOLTAGE_WARN_V:.1f} V); verify power supply setpoint."
                    )
                ok_v = not (low_hard_fail or low_cfg_fail or high_fail)
                v_chk: dict[str, Any] = {
                    "name": "battery_voltage",
                    "ok": ok_v,
                    "required_v": min_v,
                    "max_v": MAX_SAFE_VOLTAGE_V,
                    "actual_v": float(voltage_v) if (voltage_v is not None and _is_finite_number(voltage_v)) else eff_v_min,
                }
                if eff_v_min != eff_v_max or voltage_min_v is not None or voltage_max_v is not None:
                    v_chk["actual_min_v"] = eff_v_min
                    v_chk["actual_max_v"] = eff_v_max
                checks.append(v_chk)

        # Engine OFF / BEV standstill check (allow_engine_running ONLY permitted for service_actuation!)
        gear_conflict_clean = normalize_gear_conflict(gear_conflict)
        is_bev = (drivetrain or "").strip().lower() == "bev"
        eff_allow_running = bool(allow_engine_running) and (risk == "service_actuation")
        if eff_allow_running:
            warnings.append("Engine-running override active for service_actuation; vehicle MUST remain stationary in P/N with parking brake engaged.")
            # 1. Explicit RPM window + freshly measured engine speed inside window
            win = list(engine_running_rpm_window) if engine_running_rpm_window else []
            win_ok = (
                len(win) == 2
                and all(_is_finite_number(x) for x in win)
                and 0.0 < float(win[0]) <= float(win[1]) <= 8000.0
            )
            if not win_ok:
                blockers.append(
                    "Engine-running override is only permitted for approved service procedures with a defined RPM window "
                    "(e.g. ista_abl_session run_service_procedure); it cannot be applied to arbitrary jobs."
                )
                checks.append({"name": "engine_running_window", "ok": False, "window": win or None})
            else:
                lo, hi = float(win[0]), float(win[1])
                if rpm_conflict_clean:
                    blockers.append(
                        f"Conflicting engine RPM readings detected ({rpm_conflict_clean}); "
                        f"engine-running procedure requires a fresh consistent reading within {lo:.0f}-{hi:.0f} RPM."
                    )
                    checks.append({"name": "engine_running_window", "ok": False, "window": [lo, hi], "actual_rpm": None, "rpm_conflict": rpm_conflict_clean})
                elif rpm is None or not _is_finite_number(rpm):
                    blockers.append(
                        f"Engine-running procedure requires a fresh measured engine speed within {lo:.0f}-{hi:.0f} RPM; RPM unknown."
                    )
                    checks.append({"name": "engine_running_window", "ok": False, "window": [lo, hi], "actual_rpm": None})
                else:
                    in_win = lo <= float(rpm) <= hi
                    if not in_win:
                        blockers.append(
                            f"Measured engine speed {float(rpm):.0f} RPM is outside the required {lo:.0f}-{hi:.0f} RPM window."
                        )
                    checks.append({"name": "engine_running_window", "ok": in_win, "window": [lo, hi], "actual_rpm": rpm})

            # 2. Vehicle standstill verification (unified pure standstill evaluator — P0-02)
            st_running = evaluate_standstill(
                risk=risk,
                vehicle_speed_kmh=vehicle_speed_kmh,
                gear_position=gear_position,
                gear_conflict=gear_conflict_clean or None,
                has_egs=has_egs,
                confirm_vehicle_stationary_pn_brake=confirm_vehicle_stationary_pn_brake,
                allow_engine_running=True,
                target_sgbd=target_sgbd,
                fallback_sgbd=fallback_sgbd,
                target_job=target_job,
                target_sgbds=target_sgbds,
                target_jobs=target_jobs,
                telemetry_verified=telemetry_verified,
                require_measured_telemetry=bool(s.require_measured_telemetry_for_live_writes),
            )
            checks.extend(st_running.checks)
            blockers.extend(st_running.blockers)
            warnings.extend(st_running.warnings)
        if s.require_engine_off and risk in ("coding", "flash", "fsc", "security_lifecycle", "service_actuation") and not eff_allow_running:
            if rpm_conflict_clean:
                blockers.append(
                    f"Conflicting engine RPM readings detected ({rpm_conflict_clean}); "
                    f"refusing '{risk}' until a fresh consistent 0 RPM reading is obtained."
                )
                checks.append({
                    "name": "engine_off",
                    "ok": False,
                    "actual_rpm": None,
                    "rpm_conflict": rpm_conflict_clean,
                    "drivetrain": drivetrain or "unknown",
                })
            elif rpm is None:
                if is_bev:
                    blockers.append(f"BEV motor speed/standstill unknown; vehicle MUST be stationary (0 RPM / P) for '{risk}'.")
                else:
                    blockers.append(f"Engine RPM unknown; engine MUST be OFF (RPM == 0) for '{risk}'.")
                checks.append({"name": "engine_off", "ok": False, "actual_rpm": None, "drivetrain": drivetrain or "unknown"})
            elif not _is_finite_number(rpm):
                blockers.append(f"Invalid engine RPM reading '{rpm}'.")
                checks.append({"name": "engine_off", "ok": False, "actual_rpm": str(rpm)})
            else:
                ok_rpm = float(rpm) == 0.0
                if not ok_rpm:
                    blockers.append(
                        f"{'BEV drive motor active' if is_bev else 'Engine is running'} ({rpm} RPM). "
                        f"Ensure standstill / ignition ON (KL15) before '{risk}'."
                    )
                checks.append({"name": "engine_off", "ok": ok_rpm, "actual_rpm": rpm, "drivetrain": drivetrain or "ice"})

        # Universal standstill safety interlock for ALL mutating risks (unified pure standstill evaluator — P0-02).
        if risk != "read" and not eff_allow_running:
            st_mut = evaluate_standstill(
                risk=risk,
                vehicle_speed_kmh=vehicle_speed_kmh,
                gear_position=gear_position,
                gear_conflict=gear_conflict_clean or None,
                has_egs=has_egs,
                confirm_vehicle_stationary_pn_brake=confirm_vehicle_stationary_pn_brake,
                allow_engine_running=False,
                target_sgbd=target_sgbd,
                fallback_sgbd=fallback_sgbd,
                target_job=target_job,
                target_sgbds=target_sgbds,
                target_jobs=target_jobs,
                telemetry_verified=telemetry_verified,
                require_measured_telemetry=bool(s.require_measured_telemetry_for_live_writes),
            )
            checks.extend(st_mut.checks)
            blockers.extend(st_mut.blockers)
            warnings.extend(st_mut.warnings)

        # Universal DME/DDE protection (0x12 DME + 0x13 V8/V12 DME2 + Diesel DDE d40*-d95* + EV/REx + broadcast + dynamically discovered engine PRG)
        dme_prot_enabled = bool(getattr(s, "protect_dme", True))
        if dme_prot_enabled:
            protected_dme_set = {
                normalize_ecu_hex(a)
                for a in (getattr(s, "protect_dme_addresses_hex", None) or [s.protect_dme_address_hex, "13"])
                if normalize_ecu_hex(a)
            } or {"12", "13"}
        else:
            protected_dme_set = set()
        protected_labels = [f"0x{a.upper()}" for a in sorted(protected_dme_set)]
        norm_targets: set[str] = set()
        invalid_ecu_targets: list[str] = []
        for raw_e in (target_ecus_hex or []):
            if raw_e is None:
                continue
            if isinstance(raw_e, bool):
                invalid_ecu_targets.append(str(raw_e))
                continue
            if isinstance(raw_e, int):
                ne = normalize_ecu_hex(raw_e)
                if ne:
                    norm_targets.add(ne)
                else:
                    invalid_ecu_targets.append(str(raw_e))
                continue
            s_e = str(raw_e).strip()
            if not s_e:
                continue
            ne = normalize_ecu_hex(s_e)
            if ne:
                norm_targets.add(ne)
            else:
                invalid_ecu_targets.append(s_e)
        if invalid_ecu_targets:
            blockers.append(
                f"Invalid target_ecus_hex entry/entries {invalid_ecu_targets}: expected valid 2-digit hex ECU address(es) 0x00..0xFF."
            )
            checks.append({"name": "target_ecus_syntax", "ok": False, "invalid_ecus": invalid_ecu_targets})
        hit_dme_addrs = sorted(protected_dme_set & norm_targets)
        sgbd_candidates = list(pre_sgbd_candidates)
        is_broadcast = any(is_functional_broadcast_sgbd(sg) for sg in sgbd_candidates)
        any_dme_sgbd = bool(discovered_dme_sgbd) or any(is_dme_sgbd(sg) for sg in sgbd_candidates)
        all_target_jobs = [
            str(j).strip().upper()
            for j in ([target_job] + list(target_jobs or []))
            if str(j or "").strip()
        ]
        all_jobs_safe_dme = bool(all_target_jobs) and all(j in SAFE_DME_MAINTENANCE_JOBS for j in all_target_jobs)
        is_safe_dme_maint_allowed = (
            risk == "service_actuation"
            and not is_broadcast
            and (all_jobs_safe_dme or bool(safe_dme_maintenance))
        )
        targets_dme_addr = (
            dme_prot_enabled
            and risk in ("service_actuation", "coding", "flash", "fsc", "security_lifecycle")
            and bool(hit_dme_addrs)
            and not is_safe_dme_maint_allowed
        )
        targets_dme_sgbd = (
            dme_prot_enabled
            and risk in ("service_actuation", "coding", "flash", "fsc", "security_lifecycle")
            and any_dme_sgbd
            and not is_safe_dme_maint_allowed
        )

        if risk in ("flash", "security_lifecycle", "coding", "fsc") or targets_dme_sgbd or targets_dme_addr or ((any_dme_sgbd or bool(hit_dme_addrs)) and risk == "service_actuation"):
            if (targets_dme_addr or targets_dme_sgbd) and not allow_dme_flash:
                hit_str = ", ".join(f"0x{a.upper()}" for a in hit_dme_addrs) if hit_dme_addrs else "/".join(protected_labels)
                sg_lbl = target_sgbd or fallback_sgbd
                target_label = f"SGBD '{sg_lbl}' (DME/DDE {hit_str})" if targets_dme_sgbd else f"ECU {hit_str} (DME/DDE)"
                blockers.append(
                    f"{target_label} is protected by default to preserve OBD unlock / tune / bank sync. "
                    "Pass allow_dme_flash=True explicitly to override."
                )
                checks.append({"name": "dme_protection", "ok": False, "protected_ecus": protected_labels, "matched_ecus": [f"0x{a.upper()}" for a in hit_dme_addrs]})
            else:
                mode_lbl = (
                    "safe_dme_maintenance" if ((any_dme_sgbd or bool(hit_dme_addrs)) and is_safe_dme_maint_allowed and not allow_dme_flash)
                    else ("explicit_override" if allow_dme_flash else ("excluded_via_talfilter" if risk == "flash" else "not_targeted"))
                )
                checks.append({
                    "name": "dme_protection",
                    "ok": True,
                    "protected_ecus": protected_labels,
                    "mode": mode_lbl,
                })

        # Pre-parse target_cafd_ids for coding backup matching (fail closed on unparseable non-empty IDs;
        # preserve full CAFD version when supplied so older CAFD versions cannot satisfy newer targets)
        req_cafd_specs: list[tuple[str, str]] = []
        req_cafds_norm: list[str] = []
        invalid_cafds: list[str] = []
        for raw_c in (target_cafd_ids or []):
            s_c = str(raw_c or "").strip()
            if not s_c:
                continue
            cid, cver = extract_cafd_id_and_version(s_c)
            if cid:
                spec_tok = f"{cid}.{cver}" if cver else cid
                if spec_tok not in req_cafds_norm:
                    req_cafds_norm.append(spec_tok)
                    req_cafd_specs.append((cid, cver))
            else:
                invalid_cafds.append(s_c)
        if invalid_cafds and risk == "coding":
            blockers.append(
                f"Invalid target_cafd_ids entry/entries {invalid_cafds}: expected 8-hex CAFD identifier(s)."
            )
            checks.append({"name": "target_cafds_syntax", "ok": False, "invalid_cafds": invalid_cafds})
        elif risk == "coding" and s.require_golden_backup and target_cafd_ids is not None and not req_cafd_specs:
            # #13: Explicit empty target_cafd_ids must not bypass pre-change CAFD version backup verification
            blockers.append(
                "Empty target_cafd_ids for coding operation: pre-change CAFD version(s) from SVT_ist are required for backup verification."
            )
            checks.append({"name": "target_cafds_syntax", "ok": False, "empty_target_cafds": True})

        # Golden backup requirement (enforce BOTH FA.xml & SVT_ist.xml for coding/flash/security_lifecycle!)
        if s.require_golden_backup and risk in ("coding", "flash", "fsc", "security_lifecycle"):
            need_both = risk in ("coding", "flash", "security_lifecycle")
            # Prefer the newest backup that satisfies ALL criteria (freshness, valid created_utc, and required NCDs + CAFDs)
            # so a newer partial backup does not shadow a valid recent backup with verified NCDs for target CAFDs.
            latest = self.find_latest_backup(
                vin_clean,
                require_both_fa_svt=need_both,
                max_age_hours=s.backup_max_age_hours,
                require_valid_created_utc=True,
                require_any_ncd=(risk == "coding"),
                required_ncd_ecus=norm_targets if risk == "coding" else None,
                required_ncd_cafds=set(req_cafds_norm) if (risk == "coding" and req_cafds_norm) else None,
            )
            if latest is None:
                latest = self.find_latest_backup(vin_clean, require_both_fa_svt=need_both)
            if latest is None:
                blockers.append(
                    f"No verified Golden Backup {'(with both FA.xml & SVT_ist.xml) ' if need_both else ''}found for VIN {vin_clean} in {self.cfg.paths.backups_dir}. "
                    "Run vehicle_snapshot_backup first."
                )
                checks.append({"name": "golden_backup", "ok": False, "path": None, "require_both_fa_svt": need_both})
            else:
                binfo = self.verify_backup_dir(latest, expected_vin=vin_clean)
                age_h = float(binfo.get("age_hours", 0.0))
                age_h_exact = float(binfo.get("age_hours_exact", age_h))
                backup_ok = True
                if not binfo.get("ok"):
                    err_parts = [
                        str(binfo.get("error") or "").strip(),
                        "; ".join(str(x) for x in (binfo.get("hash_errors") or [])),
                        "; ".join(str(x) for x in (binfo.get("xml_errors") or [])),
                    ]
                    reason = "; ".join(p for p in err_parts if p) or "integrity verification failed"
                    blockers.append(
                        f"Golden Backup ({latest.name}) failed re-verification: {reason}. Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if need_both and not binfo.get("has_both_fa_and_svt"):
                    blockers.append(
                        f"Golden Backup ({latest.name}) is missing verified FA.xml and/or SVT XML required for '{risk}'. Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if not binfo.get("created_utc_valid"):
                    blockers.append(
                        f"Golden Backup ({latest.name}) has a missing/invalid/future created_utc; its real age cannot be proven. "
                        "Run vehicle_snapshot_backup again."
                    )
                    backup_ok = False
                if age_h_exact > float(s.backup_max_age_hours):
                    age_disp = f"{age_h_exact:.4f}h" if round(age_h_exact, 1) <= float(s.backup_max_age_hours) else f"{age_h:.1f}h"
                    blockers.append(
                        f"Latest Golden Backup ({latest.name}) is {age_disp} old "
                        f"(max {s.backup_max_age_hours}h). Run vehicle_snapshot_backup again before '{risk}'."
                    )
                    backup_ok = False
                missing_ncd_ecus: list[str] = []
                missing_ncd_cafds: list[str] = []
                if risk == "coding":
                    has_any_ncd, missing_ncd_ecus, missing_ncd_cafds = self._evaluate_backup_ncd_coverage(
                        binfo, norm_targets, req_cafd_specs
                    )
                    if not has_any_ncd:
                        blockers.append(
                            f"Golden Backup ({latest.name}) contains no SHA-256-verified original NCD. Coding requires a restorable "
                            "NCD of the target ECU: run vehicle_snapshot_backup(include_ncds=True)."
                        )
                        backup_ok = False
                        missing_ncd_ecus = []
                    else:
                        if missing_ncd_ecus:
                            blockers.append(
                                f"Golden Backup ({latest.name}) has no verified original NCD for target ECU(s) "
                                f"{', '.join(missing_ncd_ecus)}. Run vehicle_snapshot_backup(include_ncds=True)."
                            )
                            backup_ok = False
                        if missing_ncd_cafds:
                            ecu_desc = ", ".join(f"0x{a.upper()}" for a in sorted(norm_targets)) if norm_targets else "any ECU"
                            blockers.append(
                                f"Golden Backup ({latest.name}) does NOT contain verified original NCD(s) for target CAFD(s) "
                                f"{', '.join(missing_ncd_cafds)} on ECU(s) {ecu_desc}. "
                                "Run vehicle_snapshot_backup(include_ncds=True) before coding."
                            )
                            backup_ok = False
                checks.append({
                    "name": "golden_backup",
                    "ok": backup_ok,
                    "path": str(latest),
                    "age_hours": age_h,
                    "age_hours_exact": age_h_exact,
                    "max_age_hours": s.backup_max_age_hours,
                    "created_utc_valid": binfo.get("created_utc_valid"),
                    "has_fa": binfo.get("has_fa"),
                    "has_svt": binfo.get("has_svt"),
                    "ncd_count": binfo.get("ncd_count", 0),
                    "verified_ncd_ecus": binfo.get("verified_ncd_ecus", []),
                    **({"missing_ncd_ecus": missing_ncd_ecus} if missing_ncd_ecus else {}),
                    **({"missing_ncd_cafds": missing_ncd_cafds} if missing_ncd_cafds else {}),
                })

        canonical_payload = plan_payload or {"risk": risk, "vin": vin_clean, "target_ecus_hex": target_ecus_hex or []}
        if register_plan and not blockers:
            plan_hash = self.register_plan(canonical_payload, risk=risk, vin=vin_clean)
            plan_registered = True
            diagnostic_digest = ""
        else:
            plan_hash = ""
            plan_registered = False
            diagnostic_digest = "" if blockers else self.compute_plan_hash(canonical_payload)

        return PreflightResult(
            passed=len(blockers) == 0,
            risk=risk,
            vin=vin_clean,
            checks=checks,
            blockers=blockers,
            warnings=warnings,
            plan_hash=plan_hash,
            plan_registered=plan_registered,
            diagnostic_digest=diagnostic_digest,
        )

    # --- Thread-safe JSONL audit log ---

    def write_audit(self, event: str, payload: dict[str, Any]) -> Path:
        self.cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        now_utc = datetime.now(timezone.utc)
        day = now_utc.strftime("%Y-%m-%d")
        log_path = self.cfg.paths.audit_dir / f"audit_{day}.jsonl"
        entry = {
            "ts": now_utc.isoformat(),
            "event": event,
            "payload": payload,
        }
        line = json.dumps(entry, ensure_ascii=False, default=str) + "\n"
        # Appending is seek + write on Windows, so two server processes can overwrite each other's line without this lock.
        with self._audit_lock, cross_process_file_lock(self.cfg.paths.audit_dir / "audit.lock", timeout_s=5.0):
            last_err: OSError | None = None
            for attempt in range(5):
                try:
                    with log_path.open("a", encoding="utf-8") as f:
                        f.write(line)
                    last_err = None
                    break
                except PermissionError as exc:
                    last_err = exc
                    if attempt < 4:
                        time.sleep(0.02 * (attempt + 1))
            if last_err is not None:
                raise last_err
        return log_path

    _AUDIT_FILE_DATE_RE = re.compile(r"^audit_(\d{4}-\d{2}-\d{2})\.jsonl$")

    def read_recent_audit_with_metadata(self, limit: int = 30) -> dict[str, Any]:
        """Reads up to `limit` latest entries across recent UTC daily append-only JSONL audit logs with completeness metadata (D05)."""
        cap = max(1, min(int(limit), 200))
        audit_dir = self.cfg.paths.audit_dir
        read_errors: list[str] = []
        skipped_files_count = 0
        skipped_malformed_lines = 0
        files_scanned = 0

        try:
            exists = audit_dir.exists()
        except OSError as exc:
            err_msg = f"{audit_dir}: {type(exc).__name__}: {exc}"
            return {
                "limit": cap,
                "count": 0,
                "entries": [],
                "audit_dir_exists": False,
                "files_scanned": 0,
                "utc_dates_covered": [],
                "skipped_files_count": 0,
                "skipped_malformed_lines": 0,
                "read_errors": [err_msg],
                "complete": False,
            }

        if not exists:
            return {
                "limit": cap,
                "count": 0,
                "entries": [],
                "audit_dir_exists": False,
                "files_scanned": 0,
                "utc_dates_covered": [],
                "skipped_files_count": 0,
                "skipped_malformed_lines": 0,
                "read_errors": [],
                "complete": True,
            }

        try:
            if not audit_dir.is_dir():
                return {
                    "limit": cap,
                    "count": 0,
                    "entries": [],
                    "audit_dir_exists": True,
                    "files_scanned": 0,
                    "utc_dates_covered": [],
                    "skipped_files_count": 0,
                    "skipped_malformed_lines": 0,
                    "read_errors": [f"{audit_dir}: Audit path exists but is not a directory."],
                    "complete": False,
                }
            files = sorted(audit_dir.glob("audit_*.jsonl"), reverse=True)
        except OSError as exc:
            err_msg = f"{audit_dir}: {type(exc).__name__}: {exc}"
            return {
                "limit": cap,
                "count": 0,
                "entries": [],
                "audit_dir_exists": True,
                "files_scanned": 0,
                "utc_dates_covered": [],
                "skipped_files_count": 0,
                "skipped_malformed_lines": 0,
                "read_errors": [err_msg],
                "complete": False,
            }

        collected: list[tuple[float, int, str, dict[str, Any]]] = []
        seq = 0
        for log_path in files:
            m_fdate = self._AUDIT_FILE_DATE_RE.match(log_path.name)
            file_date = m_fdate.group(1) if m_fdate else ""
            try:
                # P2-10: Split strictly on physical LF/CRLF line endings (binary iteration),
                # never str.splitlines() which corrupts JSON values containing U+2028 / U+2029.
                with log_path.open("rb") as f_log:
                    for raw_line in f_log:
                        ln = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")
                        if not ln.strip():
                            continue
                        try:
                            parsed = json.loads(ln)
                        except json.JSONDecodeError:
                            skipped_malformed_lines += 1
                            continue
                        if not isinstance(parsed, dict):
                            skipped_malformed_lines += 1
                            continue
                        ts_val = -1.0
                        entry_date = file_date
                        raw_ts = str(parsed.get("ts") or parsed.get("timestamp_utc") or "").strip()
                        if raw_ts:
                            try:
                                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                                if dt.tzinfo is None:
                                    dt = dt.replace(tzinfo=timezone.utc)
                                else:
                                    dt = dt.astimezone(timezone.utc)
                                ts_val = dt.timestamp()
                                entry_date = dt.strftime("%Y-%m-%d")
                            except ValueError:
                                ts_val = -1.0
                        item = (ts_val, seq, entry_date, parsed)
                        if len(collected) < cap:
                            heapq.heappush(collected, item)
                        elif item > collected[0]:
                            heapq.heapreplace(collected, item)
                        seq += 1
            except OSError as exc:
                skipped_files_count += 1
                if len(read_errors) < 20:
                    read_errors.append(f"{log_path.name}: {type(exc).__name__}: {exc}")
                continue
            files_scanned += 1

        collected_sorted = sorted(collected, key=lambda item: (item[0], item[1]))
        selected = collected_sorted[-cap:]
        entries = [item[3] for item in selected]
        utc_dates_covered = sorted({item[2] for item in selected if item[2]})
        complete = (skipped_files_count == 0) and (skipped_malformed_lines == 0) and (not read_errors)
        return {
            "limit": cap,
            "count": len(entries),
            "entries": entries,
            "audit_dir_exists": True,
            "files_scanned": files_scanned,
            "utc_dates_covered": utc_dates_covered,
            "skipped_files_count": skipped_files_count,
            "skipped_malformed_lines": skipped_malformed_lines,
            "read_errors": read_errors,
            "complete": complete,
        }

    def read_recent_audit(self, limit: int = 30) -> list[dict[str, Any]]:
        result = self.read_recent_audit_with_metadata(limit=limit)
        return cast(list[dict[str, Any]], result["entries"])
