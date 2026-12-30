from __future__ import annotations

import copy
import hashlib
import hmac
import json
import math
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


@dataclass
class ExecutionPlanRecord:
    plan_hash: str
    op: str
    risk: str
    vin: str
    created_utc: str
    expires_at_mono: float
    expires_utc: str
    ttl_s: float
    status: Literal["pending", "consumed", "revoked", "expired"] = "pending"
    consumed_utc: str = ""
    execution_ok: bool | None = None
    execution_outcome: str = ""  # OutcomeState of the one execution, from operation_outcome.py
    payload: dict[str, Any] = field(default_factory=dict)
    content_hash: str = ""

    def is_due(self, now_mono: float) -> bool:
        """True when a pending plan has reached its end; the exact end already counts as expired."""
        return self.status == "pending" and self.expires_at_mono <= now_mono

    def to_summary(self, now_mono: float) -> dict[str, Any]:
        eff_status = "expired" if self.is_due(now_mono) else self.status
        rem_s = max(0.0, round(self.expires_at_mono - now_mono, 1)) if eff_status == "pending" else 0.0
        return {
            "plan_hash": self.plan_hash,
            "op": self.op,
            "risk": self.risk,
            "vin": self.vin,
            "status": eff_status,
            "created_utc": self.created_utc,
            "expires_utc": self.expires_utc,
            "ttl_remaining_s": rem_s,
            "consumed_utc": self.consumed_utc or None,
            "execution_ok": self.execution_ok,
            "execution_outcome": self.execution_outcome or None,
        }


# Alias for callers importing PlanRecord from safety.plans
PlanRecord = ExecutionPlanRecord

DEFAULT_MAX_PLAN_RECORDS = 256


class PlanRegistryFullError(RuntimeError):
    """Raised when all execution plan ledger slots are occupied by active pending plans (P2-09)."""


class PlanLedger:
    """Thread-safe TTL one-shot execution plan-hash ledger, the only place that decides whether a plan is still valid.

    States only move away from "pending" and never back: an operation that ended without proof keeps its token consumed.
    A valid plan is a necessary condition only. The caller still checks the live state of the vehicle before every write.
    """

    def __init__(
        self,
        *,
        max_records: int = DEFAULT_MAX_PLAN_RECORDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        # Monotonic, so that setting the PC clock cannot extend a plan. Read under the lock, after any wait for it.
        self._clock = clock or (lambda: time.monotonic())
        self._plan_lock = threading.Lock()
        self._plans: dict[str, ExecutionPlanRecord] = {}
        self._max_records = max(1, int(max_records))

    def compute_plan_hash(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def _refresh_expired_locked(self, now_mono: float) -> None:
        for rec in self._plans.values():
            if rec.is_due(now_mono):
                rec.status = "expired"

    def _prune_old_plans_locked(
        self,
        now_mono: float,
        *,
        max_records: int | None = None,
        reserve_slots: int = 0,
    ) -> None:
        # Refresh expired pending plans under lock, then evict finished (expired/consumed/revoked)
        # records BEFORE ever considering active pending plans (active pending plans are never evicted, P2-09).
        self._refresh_expired_locked(now_mono)
        eff_max = self._max_records if max_records is None else max(1, int(max_records))
        target_cap = max(0, eff_max - max(0, int(reserve_slots)))
        if len(self._plans) <= target_cap:
            return
        finished = sorted(
            ((k, rec) for k, rec in self._plans.items() if rec.status != "pending"),
            key=lambda kv: kv[1].expires_at_mono,
        )
        to_evict = len(self._plans) - target_cap
        for k, _ in finished[:to_evict]:
            self._plans.pop(k, None)

    def register_plan(
        self,
        payload: dict[str, Any],
        *,
        risk: str = "",
        vin: str = "",
        ttl_s: float = 900.0,
    ) -> str:
        """Registers a canonical dry-run execution plan with TTL and returns a fresh, unique 16-char plan_hash token.

        Every dry-run gets a NEW random token bound to the canonical content hash, so re-registering an identical
        payload can NEVER resurrect a previously consumed/revoked/expired one-shot authorization.
        Reserves capacity before inserting (never exceeds max_records) and raises PlanRegistryFullError if all
        slots are occupied by active pending plans (P2-09).
        """
        content_hash = self.compute_plan_hash(payload)
        # The record keeps its own copy: a caller that edits its payload later must not change what was approved.
        stored_payload = copy.deepcopy(payload)
        eff_ttl = max(30.0, float(ttl_s))
        if not math.isfinite(eff_ttl):
            raise ValueError("An execution plan needs a finite validity period.")
        eff_risk = (risk or str(payload.get("risk") or "")).strip().lower()
        eff_vin = (vin or str(payload.get("vin") or "")).strip().upper()
        op_name = str(payload.get("op") or "unknown")
        with self._plan_lock:
            now_mono = self._clock()
            now_wall = time.time()
            self._prune_old_plans_locked(now_mono, reserve_slots=1)
            if len(self._plans) >= self._max_records:
                raise PlanRegistryFullError(
                    f"Execution plan registry is full ({len(self._plans)}/{self._max_records} active pending plans). "
                    "Revoke or execute pending plans before registering a new plan."
                )
            while True:
                ph = hashlib.sha256(f"{content_hash}|{secrets.token_hex(16)}".encode("utf-8")).hexdigest()[:16]
                if ph not in self._plans:
                    break
            self._plans[ph] = ExecutionPlanRecord(
                plan_hash=ph,
                op=op_name,
                risk=eff_risk,
                vin=eff_vin,
                created_utc=datetime.fromtimestamp(now_wall, tz=timezone.utc).isoformat(),
                expires_at_mono=now_mono + eff_ttl,
                expires_utc=datetime.fromtimestamp(now_wall + eff_ttl, tz=timezone.utc).isoformat(),
                ttl_s=eff_ttl,
                status="pending",
                payload=stored_payload,
                content_hash=content_hash,
            )
        return ph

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
        """Verifies a one-shot plan token: registered record, canonical content hash, risk, VIN, TTL & ledger status."""
        content_hash = self.compute_plan_hash(payload)
        supplied = (confirm_plan_hash or "").strip().lower()
        if not supplied:
            return (
                False,
                "",
                "Missing confirm_plan_hash. Run with dry_run=True first and pass the returned plan_hash.",
            )
        with self._plan_lock:
            now_mono = self._clock()
            self._prune_old_plans_locked(now_mono)
            rec = self._plans.get(supplied)
            if rec is None:
                return (
                    False,
                    "",
                    (
                        f"Plan '{supplied}' was not previewed via dry_run=True in this session (or was evicted). Run with dry_run=True first."
                        if require_registered
                        else "confirm_plan_hash does not match the current plan (parameters or artifact file contents changed). "
                        "Re-run dry_run=True to preview exact parameters."
                    ),
                )
            if not hmac.compare_digest(rec.content_hash.encode("utf-8"), content_hash.encode("utf-8")):
                return (
                    False,
                    "",
                    f"confirm_plan_hash '{supplied}' does not match the current plan (parameters or artifact file contents changed). "
                    "Re-run dry_run=True to preview exact parameters.",
                )
            if rec.status == "consumed":
                return (
                    False,
                    "",
                    f"Plan '{supplied}' was already consumed at {rec.consumed_utc} (one-shot token). Re-run dry_run=True for a new authorization.",
                )
            if rec.status == "revoked":
                return (
                    False,
                    "",
                    f"Plan '{supplied}' was revoked. Re-run dry_run=True to create a new execution plan.",
                )
            if rec.status != "pending":  # due plans were marked expired by the prune above, at this same instant
                return (
                    False,
                    "",
                    f"Previewed plan '{supplied}' has expired (>{int(rec.ttl_s // 60)} min). Re-run with dry_run=True first.",
                )
            if expected_risk is not None and rec.risk != expected_risk.strip().lower():
                return (
                    False,
                    "",
                    f"Plan '{supplied}' risk tier mismatch: registered='{rec.risk}', current='{expected_risk}'. Re-run dry_run=True.",
                )
            if expected_vin is not None and rec.vin != expected_vin.strip().upper():
                return (
                    False,
                    "",
                    f"Plan '{supplied}' VIN mismatch: registered='{rec.vin}', current='{expected_vin}'. Re-run dry_run=True.",
                )
            if consume:
                rec.status = "consumed"
                rec.consumed_utc = datetime.now(timezone.utc).isoformat()
        return True, supplied, ""

    def issued_plan(self, plan_hash: str) -> dict[str, Any]:
        """Reply fields of a plan that was just registered, with the validity the ledger really granted."""
        with self._plan_lock:
            rec = self._plans[plan_hash]
            return {"plan_hash": rec.plan_hash, "plan_registered": True, "plan_ttl_seconds": int(rec.ttl_s)}

    def plan_params(self, plan_hash: str, *, op: str) -> dict[str, Any]:
        """Copy of the `params` that were previewed for this token, or {} when no such plan of this operation is known.

        This finds files that the preview reserved. It is no approval: `verify_plan_hash` still decides about the token.
        """
        with self._plan_lock:
            rec = self._plans.get((plan_hash or "").strip().lower())
            if rec is None or rec.op != op:
                return {}
            params = rec.payload.get("params")
            return copy.deepcopy(params) if isinstance(params, dict) else {}

    def mark_plan_outcome(self, plan_hash: str, *, ok: bool, outcome: str = "") -> None:
        ph = (plan_hash or "").strip().lower()
        if not ph:
            return
        with self._plan_lock:
            rec = self._plans.get(ph)
            if rec is not None and rec.status == "consumed":  # nothing else was executed
                rec.execution_ok = bool(ok)
                rec.execution_outcome = outcome

    def list_plans(self, *, include_finished: bool = False) -> list[dict[str, Any]]:
        with self._plan_lock:
            now_mono = self._clock()
            self._prune_old_plans_locked(now_mono)
            out = []
            for rec in self._plans.values():
                s = rec.to_summary(now_mono)
                if include_finished or s["status"] == "pending":
                    out.append(s)
        out.sort(key=lambda x: x["created_utc"], reverse=True)
        return out

    def revoke_plan(self, plan_hash: str) -> bool:
        ph = (plan_hash or "").strip().lower()
        with self._plan_lock:
            now_mono = self._clock()
            self._refresh_expired_locked(now_mono)
            rec = self._plans.get(ph)
            if rec is not None and rec.status == "pending":
                rec.status = "revoked"
                return True
        return False

    def revoke_all_plans(self) -> int:
        count = 0
        with self._plan_lock:
            now_mono = self._clock()
            self._refresh_expired_locked(now_mono)
            for rec in self._plans.values():
                if rec.status == "pending":
                    rec.status = "revoked"
                    count += 1
        return count
