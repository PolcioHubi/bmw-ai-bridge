"""Hands out the plan token of a finished dry run and takes it back. Validity itself is decided by `safety/plans.py`."""

from __future__ import annotations

import re
from typing import Any

from ..safety import PreflightResult, SafetyGate
from ..safety.plans import PlanRegistryFullError
from .models import GuardedPlanSpec

_EXECUTE_INSTR_RE = re.compile(r"(?:dry_run\s*=\s*false|confirm_plan_hash)", re.IGNORECASE)


def register_dry_run_plan(
    safety: SafetyGate,
    spec: GuardedPlanSpec,
    vin: str,
    plan_payload: dict[str, Any],
    res: dict[str, Any],
    preflight: PreflightResult,
) -> tuple[str, str]:
    """Registers the previewed plan and puts its token into the reply. Returns `(token, "")` or `("", why the registry refused)`."""
    try:
        plan_hash = safety.register_plan(plan_payload, risk=spec.risk, vin=vin, ttl_s=spec.ttl_s)
    except PlanRegistryFullError as exc:
        return "", str(exc)
    preflight.plan_hash = plan_hash
    preflight.plan_registered = True
    preflight.diagnostic_digest = ""
    res.update(safety.issued_plan(plan_hash))
    return plan_hash, ""


def _scrub_failed_dry_run_instructions(
    res: dict[str, Any],
    *,
    stale_hashes: tuple[str, ...],
    remediation_next_step: str,
) -> None:
    """Removes stale execute instructions/hashes from failed/rolled-back dry-run previews while preserving warnings (D01)."""
    hashes = tuple(h for h in stale_hashes if h)
    note_val = res.get("note")
    if isinstance(note_val, str) and (
        any(h in note_val for h in hashes) or _EXECUTE_INSTR_RE.search(note_val)
    ):
        res.pop("note", None)
    res["next_step"] = remediation_next_step


def invalidate_dry_run_plan(
    safety: SafetyGate,
    res: dict[str, Any],
    preflight: PreflightResult,
    *,
    registered_hash: str = "",
    stale_hashes: tuple[str, ...] = (),
    remediation_next_step: str = "",
) -> None:
    """Single invalidation path for failed or audit-rolled-back dry-runs (#32, #44)."""
    if registered_hash:
        safety.revoke_plan(registered_hash)
    res["ok"] = False
    res["plan_registered"] = False
    res.pop("plan_hash", None)
    res.pop("plan_ttl_seconds", None)
    preflight.plan_hash = ""
    preflight.plan_registered = False
    preflight.diagnostic_digest = ""
    res["preflight"] = preflight.to_dict()
    _scrub_failed_dry_run_instructions(
        res,
        stale_hashes=stale_hashes,
        remediation_next_step=(
            remediation_next_step
            or "Resolve the dry-run or registration error, then re-run with dry_run=True to register a new execution plan."
        ),
    )
