"""Unified pure standstill evaluation shared by SafetyGate and ExecutionOrchestrator (P0-02)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from ..config import MAX_STATIONARY_SPEED_KMH
from ..measurement_policy import engine_may_run
from .validators import (
    OperationRisk,
    _is_finite_number,
    _is_standstill_critical_service,
    normalize_gear_conflict,
)

_PARK_NEUTRAL_GEARS = frozenset({"P", "N", "PARK", "NEUTRAL"})

AUTO_TRANSMISSION_SA_CODES = frozenset({"205", "206", "2TB", "2TC", "2TE", "2TF", "2MK"})


def normalize_sa_code(code: str) -> str:
    """Canonicalizes BMW FA SA/SALAPA option codes so e.g. '0205', '205', 'S0205A', 'S205A', 'SA0205' all map to '205' (#10)."""
    c = str(code or "").strip().upper().lstrip("$+-")
    if len(c) == 6 and c.startswith("S0") and c.endswith("A"):
        c = c[2:-1]
    elif len(c) == 6 and c.startswith("SA0"):
        c = c[3:]
    elif len(c) == 5 and c.startswith("S0"):
        c = c[2:]
    elif len(c) == 5 and c.startswith("SA"):
        c = c[2:]
    elif len(c) == 5 and c[0] == "S" and c[-1] == "A":
        c = c[1:-1]
    elif len(c) == 4 and c[0] in ("S", "0"):
        c = c[1:]
    return c


def is_auto_transmission_sa(code: str) -> bool:
    """Returns True when a raw or normalized SA code indicates an automatic/DCT/SMG transmission (EGS fitted)."""
    norm = normalize_sa_code(code)
    return bool(norm) and norm in AUTO_TRANSMISSION_SA_CODES


@dataclass(frozen=True)
class StandstillEvaluation:
    """Result of pure standstill evaluation (no side effects, no plan registration)."""

    passed: bool
    checks: list[dict[str, Any]]
    blockers: list[str]
    warnings: list[str]
    failure_reason: str
    standstill_critical: bool


def resolve_has_egs(fresh_ctx: Mapping[str, Any] | None) -> bool | None:
    """Determines whether the vehicle has an EGS transmission ECU from cached vehicle context."""
    if not isinstance(fresh_ctx, Mapping) or not fresh_ctx:
        return None
    raw_has_egs = fresh_ctx.get("has_egs")
    if isinstance(raw_has_egs, bool):
        return raw_has_egs
    disc_ecus = fresh_ctx.get("discovered_ecus")
    if isinstance(disc_ecus, Mapping) and any(k in disc_ecus for k in ("g_egs", "d_egs")):
        return True
    eff_dt = str(fresh_ctx.get("drivetrain") or "").strip().lower()
    if str(fresh_ctx.get("architecture") or "").strip().upper() == "MOTORRAD" or eff_dt == "bev":
        return False
    return None


def _format_speed_failure_reason(vehicle_speed_kmh: Any) -> str:
    if _is_finite_number(vehicle_speed_kmh):
        return f"vehicle_moving({float(vehicle_speed_kmh):.2f}km/h)"
    return f"vehicle_speed_invalid({vehicle_speed_kmh})"


def evaluate_standstill(
    *,
    risk: OperationRisk,
    vehicle_speed_kmh: Any = None,
    gear_position: str = "",
    gear_conflict: str | None = None,
    has_egs: bool | None = None,
    confirm_vehicle_stationary_pn_brake: bool = False,
    allow_engine_running: bool = False,
    target_sgbd: str = "",
    fallback_sgbd: str = "",
    target_job: str = "",
    target_sgbds: Sequence[str] | None = None,
    target_jobs: Sequence[str] | None = None,
    telemetry_verified: bool | None = None,
    require_measured_telemetry: bool = True,
    standstill_critical_override: bool | None = None,
) -> StandstillEvaluation:
    """Single source of truth for vehicle standstill evaluation.

    Enforces exact 0.0 km/h (MAX_STATIONARY_SPEED_KMH), Park/Neutral gear, unambiguous
    gear sensor readings (gear_conflict always blocks), and stricter measurement rules
    for engine-running and standstill-critical procedures, while preserving exceptions
    for confirmed ``has_egs is False`` (manual transmission / BEV / Motorrad).
    """
    checks: list[dict[str, Any]] = []
    blockers: list[str] = []
    warnings: list[str] = []
    failure_reasons: list[str] = []

    if risk == "read":
        return StandstillEvaluation(
            passed=True,
            checks=checks,
            blockers=blockers,
            warnings=warnings,
            failure_reason="",
            standstill_critical=False,
        )

    gear_conflict_clean = normalize_gear_conflict(gear_conflict)
    eff_allow_running = engine_may_run(risk, allow_engine_running)

    if eff_allow_running:
        speed_ok = True
        speed_verified = vehicle_speed_kmh is not None
        if vehicle_speed_kmh is None:
            if telemetry_verified is True and require_measured_telemetry:
                speed_ok = False
                blockers.append(
                    "Engine-running live procedure requires a fresh measured vehicle speed == 0 km/h "
                    "(from DSC via vehicle_connect); live vehicle speed is currently unknown."
                )
                failure_reasons.append("vehicle_speed_expired_or_missing")
            elif require_measured_telemetry:
                warnings.append(
                    "Live vehicle speed is currently unknown; live execution will require a fresh measured 0 km/h reading from DSC."
                )
        else:
            if not _is_finite_number(vehicle_speed_kmh) or float(vehicle_speed_kmh) != MAX_STATIONARY_SPEED_KMH:
                speed_ok = False
                blockers.append(
                    f"Vehicle is moving or speed invalid ({vehicle_speed_kmh} km/h); vehicle MUST be stationary (0 km/h) for engine-running procedure."
                )
                failure_reasons.append(_format_speed_failure_reason(vehicle_speed_kmh))
        checks.append({
            "name": "vehicle_speed_zero",
            "ok": speed_ok,
            "verified": speed_verified,
            "actual_speed_kmh": vehicle_speed_kmh,
        })

        gear_clean = (gear_position or "").strip().upper()
        gear_ok = True
        gear_verified = bool(gear_clean) and not gear_conflict_clean
        if gear_conflict_clean:
            gear_ok = False
            blockers.append(
                f"Conflicting transmission gear readings detected ({gear_conflict_clean}); "
                "refusing engine-running procedure until a fresh unambiguous Park/Neutral (P/N) reading is obtained "
                "(cannot be overridden by confirm_vehicle_stationary_pn_brake=True)."
            )
            failure_reasons.insert(0, f"gear_conflict({gear_conflict_clean})")
        elif not gear_clean:
            if telemetry_verified is True and require_measured_telemetry:
                if (
                    has_egs is False
                    and speed_ok
                    and speed_verified
                    and confirm_vehicle_stationary_pn_brake
                ):
                    warnings.append(
                        "No EGS transmission ECU detected (manual transmission / Motorrad); proceeding with engine-running "
                        "procedure based on verified 0 km/h speed and explicit operator P/N + parking brake confirmation."
                    )
                else:
                    gear_ok = False
                    blockers.append(
                        "Engine-running live procedure requires a fresh measured transmission position in Park/Neutral (P/N) "
                        "(from EGS via vehicle_connect); live gear position is currently unknown."
                    )
                    failure_reasons.append("gear_position_expired_or_missing")
            elif require_measured_telemetry:
                warnings.append(
                    "Live gear selector position is currently unknown; live execution will require a fresh measured P/N reading from EGS."
                )
        elif gear_clean not in _PARK_NEUTRAL_GEARS:
            gear_ok = False
            blockers.append(
                f"Transmission selector '{gear_position}' is NOT in Park/Neutral (P/N); shift to P/N before engine-running procedure."
            )
            failure_reasons.append(f"gear_not_park_neutral({gear_clean})")
        gear_check_running: dict[str, Any] = {
            "name": "gear_park_neutral",
            "ok": gear_ok,
            "verified": gear_verified,
            "actual_gear": gear_clean or None,
        }
        if gear_conflict_clean:
            gear_check_running["gear_conflict"] = gear_conflict_clean
        checks.append(gear_check_running)

        if not confirm_vehicle_stationary_pn_brake:
            blockers.append(
                "Engine-running service procedure requires explicit standstill confirmation: "
                "pass confirm_vehicle_stationary_pn_brake=True ONLY after confirming vehicle speed is 0 km/h, "
                "transmission is in P/N, and the parking brake is firmly engaged."
            )
            failure_reasons.append("standstill_confirmation_required")
        checks.append({
            "name": "standstill_pn_brake_confirmed",
            "ok": bool(confirm_vehicle_stationary_pn_brake),
            "confirmed": bool(confirm_vehicle_stationary_pn_brake),
        })

        return StandstillEvaluation(
            passed=not blockers,
            checks=checks,
            blockers=blockers,
            warnings=warnings,
            failure_reason=failure_reasons[0] if failure_reasons else "",
            standstill_critical=False,
        )

    standstill_critical = (
        bool(standstill_critical_override)
        if standstill_critical_override is not None
        else (
            risk in ("service_actuation", "coding")
            and _is_standstill_critical_service(
                target_sgbd,
                fallback_sgbd,
                target_job,
                target_sgbds=list(target_sgbds) if target_sgbds is not None else None,
                target_jobs=list(target_jobs) if target_jobs is not None else None,
            )
        )
    )

    if vehicle_speed_kmh is not None:
        if not _is_finite_number(vehicle_speed_kmh) or float(vehicle_speed_kmh) != MAX_STATIONARY_SPEED_KMH:
            blockers.append(
                f"Vehicle is moving or speed invalid ({vehicle_speed_kmh} km/h); vehicle MUST be stationary (0 km/h) before '{risk}'."
            )
            checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": vehicle_speed_kmh})
            failure_reasons.append(_format_speed_failure_reason(vehicle_speed_kmh))
        else:
            checks.append({"name": "vehicle_speed_zero", "ok": True, "actual_speed_kmh": float(vehicle_speed_kmh)})
    elif telemetry_verified is True and require_measured_telemetry:
        if standstill_critical:
            blockers.append(
                "Chassis/brake/body/airbag/drivetrain service actuation requires a fresh measured vehicle speed == 0 km/h (from DSC via vehicle_connect)."
            )
            checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": None})
            failure_reasons.append("vehicle_speed_expired_or_missing")
        elif confirm_vehicle_stationary_pn_brake:
            warnings.append(
                f"Live vehicle speed is unknown; proceeding with '{risk}' only because operator explicitly confirmed physical standstill (0 km/h, P/N + brake)."
            )
            checks.append({"name": "vehicle_speed_zero", "ok": True, "actual_speed_kmh": None, "operator_confirmed_standstill": True})
        else:
            blockers.append(
                f"Live vehicle speed (km/h) was not measured via DSC/vehicle_connect; refusing '{risk}' without verified 0 km/h standstill "
                "(re-run vehicle_connect to read live wheel speed, or pass confirm_vehicle_stationary_pn_brake=True ONLY if DSC is offline during recovery and vehicle is physically stationary in P/N)."
            )
            checks.append({"name": "vehicle_speed_zero", "ok": False, "actual_speed_kmh": None})
            failure_reasons.append("vehicle_speed_expired_or_missing")
    elif risk in ("flash", "coding", "fsc", "security_lifecycle", "clear_faults"):
        warnings.append(
            f"Live vehicle speed is unknown; ensure vehicle is physically stationary (0 km/h, P/N) before '{risk}'."
        )

    gear_clean_mut = (gear_position or "").strip().upper()
    if gear_conflict_clean:
        blockers.append(
            f"Conflicting transmission gear readings detected ({gear_conflict_clean}); "
            f"refusing '{risk}' until a fresh unambiguous Park/Neutral (P/N) reading is obtained "
            "(cannot be overridden by confirm_vehicle_stationary_pn_brake=True)."
        )
        checks.append({
            "name": "gear_park_neutral",
            "ok": False,
            "actual_gear": gear_clean_mut or None,
            "gear_conflict": gear_conflict_clean,
        })
        failure_reasons.insert(0, f"gear_conflict({gear_conflict_clean})")
    elif gear_clean_mut:
        if gear_clean_mut not in _PARK_NEUTRAL_GEARS:
            blockers.append(
                f"Transmission selector '{gear_position}' is NOT in Park/Neutral (P/N); shift to P/N before '{risk}'."
            )
            checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": gear_clean_mut})
            failure_reasons.append(f"gear_not_park_neutral({gear_clean_mut})")
        else:
            checks.append({"name": "gear_park_neutral", "ok": True, "actual_gear": gear_clean_mut})
    elif telemetry_verified is True and require_measured_telemetry:
        speed_zero_verified = (
            vehicle_speed_kmh is not None
            and _is_finite_number(vehicle_speed_kmh)
            and float(vehicle_speed_kmh) == MAX_STATIONARY_SPEED_KMH
        )
        if standstill_critical:
            if has_egs is False and speed_zero_verified and confirm_vehicle_stationary_pn_brake:
                warnings.append(
                    "No EGS transmission ECU detected (manual transmission / Motorrad); proceeding with standstill-critical "
                    "service actuation based on verified 0 km/h DSC speed and explicit operator neutral + brake confirmation."
                )
                checks.append({
                    "name": "gear_park_neutral",
                    "ok": True,
                    "actual_gear": None,
                    "manual_no_egs_confirmed": True,
                })
            else:
                blockers.append(
                    "Chassis/brake/body/airbag/drivetrain service actuation requires a fresh measured Park/Neutral (P/N) gear position (from EGS via vehicle_connect)."
                )
                checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": None})
                failure_reasons.append("gear_position_expired_or_missing")
        elif has_egs is False and speed_zero_verified:
            warnings.append(
                f"No EGS transmission ECU detected (BEV / manual transmission / Motorrad); proceeding with '{risk}' based on verified 0 km/h DSC wheel speed."
            )
            checks.append({
                "name": "gear_park_neutral",
                "ok": True,
                "actual_gear": None,
                "no_egs_speed_zero_verified": True,
            })
        elif confirm_vehicle_stationary_pn_brake:
            warnings.append(
                f"Live transmission gear (P/N) is unknown; proceeding with '{risk}' only because operator explicitly confirmed physical standstill (0 km/h, P/N + brake)."
            )
            checks.append({"name": "gear_park_neutral", "ok": True, "actual_gear": None, "operator_confirmed_standstill": True})
        else:
            blockers.append(
                f"Live transmission gear (P/N) was not measured via EGS/vehicle_connect; refusing '{risk}' without verified Park/Neutral "
                "(re-run vehicle_connect to read live EGS gear, or pass confirm_vehicle_stationary_pn_brake=True ONLY for manual transmission / EGS-offline recovery when physically stationary in P/N with parking brake engaged)."
            )
            checks.append({"name": "gear_park_neutral", "ok": False, "actual_gear": None})
            failure_reasons.append("gear_position_expired_or_missing")
    elif risk in ("flash", "coding", "fsc", "security_lifecycle"):
        warnings.append(
            f"Live transmission gear (P/N) is unknown; ensure selector is in Park/Neutral with parking brake engaged before '{risk}'."
        )

    if standstill_critical:
        if not confirm_vehicle_stationary_pn_brake:
            blockers.append(
                "DSC/EPB/brake/body/airbag/drivetrain service actuation or ECU reset requires explicit standstill confirmation: "
                "pass confirm_vehicle_stationary_pn_brake=True ONLY after confirming vehicle is stationary (0 km/h), in P/N, and secured."
            )
            failure_reasons.append("standstill_confirmation_required")
        checks.append({
            "name": "standstill_pn_brake_confirmed",
            "ok": bool(confirm_vehicle_stationary_pn_brake),
            "confirmed": bool(confirm_vehicle_stationary_pn_brake),
            "standstill_critical_target": True,
        })

    return StandstillEvaluation(
        passed=not blockers,
        checks=checks,
        blockers=blockers,
        warnings=warnings,
        failure_reason=failure_reasons[0] if failure_reasons else "",
        standstill_critical=standstill_critical,
    )
