"""The one decision on what a live operation did to the vehicle: what was sent, what is proven, what must happen next.

Pure functions over a worker or tool reply. Nothing here starts a process, touches the bus lock or writes a file: the
orchestrator applies the decision, the arbiter keeps the lock and the tools show it.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

OutcomeState = Literal["NOT_SENT", "CONFIRMED_REJECTED", "CONFIRMED_OK", "CONFIRMED_FAILED", "PARTIAL", "UNKNOWN"]

# Reply parts that describe checks made before the operation, not steps of it.
_NON_STEP_KEYS = frozenset({"preflight", "abl_inspection", "previous_unresolved_operation"})
_PRE_SEND_READ_KEYS = frozenset({
    "preflight",
    "abl_inspection",
    "previous_unresolved_operation",
    "before",
    "before_is",
    "after",
    "after_is",
})
_POST_SEND_LOSS_TOKENS = frozenset({
    "PARTIAL_READ_LOSS",
    "MISSING_JOB_STATUS",
    "ERR_PARTIAL_READ_LOSS",
    "ERR_MISSING_JOB_STATUS",
    "RESULT_SETS_READ_FAILED",
})
# JOB_STATUS texts that do not prove the ECU refused a write: the reply was missing, still pending or malformed, or the
# ECU failed while already writing. Keep identical to AmbiguousMutatingJobStatusTokens in WorkerSafetyGuard.cs.
_AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS = (
    "NO_RESPONSE", "RESPONSE_PENDING", "INCORRECT_LEN", "INCORRECT_RESPONSE_ID",
    "RESPONSE_NOT_", "ERROR_ECU_RESPONSE_", "PROGRAMMING_FAILURE", "ERROR_VERIFY",
)
_TA_PRE_LAUNCH_ERROR_CODES = frozenset({
    "ERR_TELEMETRY_STALE", "ERR_SAFETY_BLOCKED", "ERR_TA_SNAPSHOT_INCOMPLETE", "ERR_INVALID_INPUT", "ERR_FILE_NOT_FOUND",
})
_EDIABAS_PRE_SEND_ERROR_CODES = frozenset({92, 95, 110})
_EDIABAS_PRE_SEND_TEXT_MARKERS = (
    "SYS-0002",
    "SYS-0005",
    "OBJECT FILE NOT FOUND",
    "SGBD FILE NOT FOUND",
)


def is_unresolved_response(res: Any) -> bool:
    """Single source of truth for detecting UNKNOWN / detached / left-running live execution outcomes."""
    if not isinstance(res, dict):
        return False
    ec = str(res.get("error_code") or "").strip().upper()
    return (
        res.get("unresolved") is True
        or res.get("process_left_running") is True
        or res.get("detach_worker") is True
        or res.get("bus_latched_unresolved") is True
        or (res.get("timed_out") is True and (res.get("process_left_running") is not False or res.get("tree_terminated") is False))
        or str(res.get("execution_state") or "").strip().upper() == "UNKNOWN"
        or str(res.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
        or ec in ("ERR_EXECUTION_STATE_UNKNOWN", "ERR_EDIABAS_RESULT_UNKNOWN")
        or (ec == "ERR_WORKER_TIMEOUT" and (res.get("process_left_running") is not False or res.get("tree_terminated") is False))
    )


def detect_unresolved_execution(res: dict[str, Any], *, max_depth: int = 12) -> dict[str, Any] | None:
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


def _outcome_text(obj: Mapping[str, Any]) -> str:
    return str(obj.get("execution_outcome") or "").strip().upper()


def _contradicts_not_sent(obj: dict[str, Any]) -> bool:
    """True when one reply says both that nothing left and that the job was sent; neither statement can be trusted."""
    return _outcome_text(obj) == "NOT_SENT" and (obj.get("job_sent") is True or obj.get("ta_process_launched") is True)


def _is_undocumented_post_dispatch_ediabas_error(obj: dict[str, Any]) -> bool:
    """True when a mutating EDIABAS result failed after dispatch without documented ECU JOB_STATUS or NOT_SENT (#01)."""
    if obj.get("ok") is not False or obj.get("blocked_by_safety") is True:
        return False
    # TestAutomation payloads are classified by _is_unconfirmed_post_launch_ta_result, not EDIABAS JOB_STATUS (#27).
    if (
        "ta_process_launched" in obj
        or "parsed_results" in obj
        or "correlated_report_files" in obj
        or "log_scan_status" in obj
    ):
        return False
    eo = str(obj.get("execution_outcome") or "").strip().upper()
    if eo == "NOT_SENT":
        return False
    if obj.get("job_sent") is False or obj.get("pre_send") is True:
        return False
    js = str(obj.get("job_status") or "").strip()
    js_list = obj.get("job_statuses")
    has_js_list = isinstance(js_list, list) and any(
        str(x or "").strip() and str(x or "").strip().upper() not in _POST_SEND_LOSS_TOKENS for x in js_list
    )
    has_documented_js = bool(js and js.upper() not in _POST_SEND_LOSS_TOKENS) or has_js_list
    if has_documented_js:
        return False
    raw_ec = obj.get("error_code")
    err_txt = f"{obj.get('error_text') or ''} {obj.get('error') or ''}".upper()
    is_prebus_sgbd_missing = (
        obj.get("job_sent") is not True
        and (
            (isinstance(raw_ec, int) and not isinstance(raw_ec, bool) and raw_ec in _EDIABAS_PRE_SEND_ERROR_CODES)
            or any(m in err_txt for m in _EDIABAS_PRE_SEND_TEXT_MARKERS)
        )
    )
    if is_prebus_sgbd_missing:
        return False
    if (
        obj.get("ediabas_error_code") is not None
        or obj.get("api_ok") is False
        or obj.get("job_sent") is True
        or eo == "CONFIRMED_REJECTED"
        or (isinstance(raw_ec, int) and not isinstance(raw_ec, bool))
    ):
        return True
    if ("sgbd" in obj and "job" in obj) and (
        not isinstance(raw_ec, str)
        or not raw_ec.strip().upper().startswith("ERR_")
        or any(tok in err_txt for tok in ("IFH-", "API-", "NET-", "BIP-"))
    ):
        return True
    return False


def _is_ambiguous_mutating_job_status(obj: dict[str, Any]) -> bool:
    """True when a sent write job ended with a JOB_STATUS that leaves open whether the ECU carried it out."""
    if obj.get("ok") is True or "job" not in obj or str(obj.get("execution_outcome") or "").strip().upper() == "NOT_SENT":
        return False
    from .mcp_helpers.ediabas_classifier import is_ediabas_job_mutating

    if not is_ediabas_job_mutating(str(obj.get("job") or "")):
        return False
    listed = obj.get("job_statuses")
    statuses = [str(s or "").strip().upper() for s in (obj.get("job_status"), *(listed if isinstance(listed, list) else []))]
    # An OKAY next to an error means part of the job was carried out, so it is no clean rejection either. EdiabasBridge.Jobs.cs
    # applies the same rule.
    if "OKAY" in statuses and any(s and s != "OKAY" for s in statuses):
        return True
    return any(tok in s for s in statuses for tok in _AMBIGUOUS_MUTATING_JOB_STATUS_TOKENS)


def _is_unconfirmed_post_launch_ta_result(obj: dict[str, Any]) -> bool:
    """True when a mutating TestAutomation run launched a process and finished without confirmed outcome (#27)."""
    if obj.get("ok") is not False or obj.get("blocked_by_safety") is True:
        return False
    eo = str(obj.get("execution_outcome") or "").strip().upper()
    if eo in ("NOT_SENT", "CONFIRMED_REJECTED", "CONFIRMED_OK"):
        return False
    if obj.get("ta_process_launched") is False:
        return False
    launched = obj.get("ta_process_launched") is True or (
        "exit_code" in obj
        and ("log_scan_status" in obj or "parsed_results" in obj or "result_dir" in obj)
    )
    if not launched:
        return False
    ec = str(obj.get("error_code") or "").strip().upper()
    return (
        obj.get("execution_confirmed") is False
        or str(obj.get("log_scan_status") or "").strip().lower() == "incomplete"
        or obj.get("pre_snapshot_complete") is False
        or obj.get("post_snapshot_complete") is False
        or ec in ("ERR_STALE_OR_MISSING_TA_REPORT", "ERR_TA_SNAPSHOT_INCOMPLETE", "ERR_EXECUTION_STATE_UNKNOWN")
    )


def detect_unresolved_mutating_result(
    res: dict[str, Any],
    *,
    bus_owner: str = "",
    max_depth: int = 12,
) -> dict[str, Any] | None:
    """Detects UNKNOWN / unresolved post-send outcomes including EDIABAS read-loss, missing JOB_STATUS, & unconfirmed post-launch TA (#01, #27)."""
    hit = detect_unresolved_execution(res, max_depth=max_depth)
    if hit is not None:
        return hit
    is_ed = bus_owner in ("ediabas", "ista_operation")
    seen: set[int] = set()

    def _walk(obj: Any, depth: int, ro: bool) -> dict[str, Any] | None:
        if obj is None or depth > max_depth or id(obj) in seen:
            return None
        if isinstance(obj, dict):
            seen.add(id(obj))
            if (
                obj.get("unresolved") is True
                or str(obj.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
                or obj.get("mutating_read_loss") is True
                or obj.get("broadcast_mutating_missing_status") is True
            ):
                return obj
            if not ro and _contradicts_not_sent(obj):
                return obj
            # A write that ran out of time may still have reached the ECU, even when its process is gone by now.
            if not ro and obj.get("timed_out") is True and _outcome_text(obj) != "NOT_SENT":
                return obj
            if not ro:
                ec = str(obj.get("error_code") or "").strip().upper()
                js = str(obj.get("job_status") or "").strip().upper()
                rlr = str(obj.get("result_loss_reason") or "").strip().upper()
                if (
                    ec in _POST_SEND_LOSS_TOKENS
                    or js in _POST_SEND_LOSS_TOKENS
                    or rlr in _POST_SEND_LOSS_TOKENS
                    or (is_ed and obj.get("partial_read_loss") is True)
                    or (is_ed and _is_undocumented_post_dispatch_ediabas_error(obj))
                    or (is_ed and _is_ambiguous_mutating_job_status(obj))
                    or (bus_owner == "ista_operation" and _is_unconfirmed_post_launch_ta_result(obj))
                ):
                    return obj
            for k, v in obj.items():
                ks = str(k)
                if ks not in ("preflight", "abl_inspection", "previous_unresolved_operation") and isinstance(v, (dict, list)):
                    found = _walk(v, depth + 1, ro or ks in _PRE_SEND_READ_KEYS)
                    if found is not None:
                        return found
        elif isinstance(obj, list):
            seen.add(id(obj))
            for item in obj:
                if isinstance(item, (dict, list)):
                    found = _walk(item, depth + 1, ro)
                    if found is not None:
                        return found
        return None

    return _walk(res, 0, False)


def require_definite_outcome(res: dict[str, Any]) -> dict[str, Any]:
    """Marks a live reply without a boolean `ok` as UNKNOWN; nobody may read a missing verdict as a clean rejection."""
    if isinstance(res.get("ok"), bool):
        return res
    if res.get("execution_outcome") == "NOT_SENT" or res.get("blocked_by_safety") is True:
        res["ok"] = False
        return res
    res.update(
        {
            "ok": False,
            "unresolved": True,
            "execution_state": "UNKNOWN",
            "reported_ok": repr(res.get("ok"))[:64],
        }
    )
    res.setdefault("error_code", "ERR_EXECUTION_STATE_UNKNOWN")
    res.setdefault("error", "The live operation returned no boolean 'ok', so its effect on the vehicle is unknown.")
    return res


@dataclass(frozen=True)
class OperationOutcome:
    """What is known about one live operation. The same object feeds the reply, the audit log, the plan and the bus lock."""

    state: OutcomeState
    reason_code: str = ""
    reason: str = ""
    completed_steps: tuple[str, ...] = ()
    attempted_targets: tuple[str, ...] = ()
    unexecuted_targets: tuple[str, ...] = ()
    # The reply part that made the state UNKNOWN; it names the process that may still be running.
    evidence: dict[str, Any] | None = None

    @property
    def keeps_bus_locked(self) -> bool:
        return self.state == "UNKNOWN"

    @property
    def requires_verification(self) -> bool:
        """The vehicle may have changed in a way the reply does not fully describe, so read it before writing again."""
        return self.state in ("UNKNOWN", "PARTIAL", "CONFIRMED_FAILED")

    def to_dict(self) -> dict[str, Any]:
        """Reply form without raw evidence, which may hold worker output."""
        return {
            "state": self.state,
            **({"reason_code": self.reason_code} if self.reason_code else {}),
            **({"completed_steps": list(self.completed_steps)} if self.completed_steps else {}),
            **({"attempted_targets": list(self.attempted_targets)} if self.attempted_targets else {}),
            **({"unexecuted_targets": list(self.unexecuted_targets)} if self.unexecuted_targets else {}),
            "requires_verification": self.requires_verification,
            "keeps_bus_locked": self.keeps_bus_locked,
        }


def _step_names(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(v.get("sgbd") or v.get("step") or v.get("name") or "step") if isinstance(v, dict) else str(v) for v in value)


def classify_operation_outcome(res: dict[str, Any], *, bus_owner: str = "") -> OperationOutcome:
    """Decides the outcome of a mutating operation from its reply.

    The order is the rule: any unresolved step makes the whole operation UNKNOWN, NOT_SENT needs an empty list of sent steps,
    and only a reply without open targets confirms success.
    """
    inner = res.get("execution")
    primary: Mapping[str, Any] = inner if isinstance(inner, dict) else {}

    def _field(name: str) -> Any:
        return res.get(name, primary.get(name))

    raw_code = _field("error_code")
    code = str(raw_code).strip() if raw_code is not None and not isinstance(raw_code, bool) else ""
    text = str(_field("error") or _field("error_text") or "")
    completed = _step_names(_field("completed_steps"))
    attempted = _step_names(_field("attempted_targets")) or _step_names(_field("executed_steps"))
    open_targets = _step_names(_field("unexecuted_targets"))

    def _outcome(state: OutcomeState, reason_code: str = code, evidence: dict[str, Any] | None = None) -> OperationOutcome:
        return OperationOutcome(state, reason_code, text, completed, attempted, open_targets, evidence)

    hit = detect_unresolved_mutating_result(res, bus_owner=bus_owner)
    if hit is not None:
        return _outcome("UNKNOWN", code or "ERR_EXECUTION_STATE_UNKNOWN", hit)
    stated = str(_field("execution_outcome") or "").strip().upper()
    sent = bool(completed or attempted)
    if res.get("ok") is True:
        return _outcome("PARTIAL" if open_targets or _field("partial_ok") is True else "CONFIRMED_OK")
    if stated == "NOT_SENT" or res.get("blocked_by_safety") is True:
        return _outcome("PARTIAL" if sent else "NOT_SENT")
    if stated.startswith("PARTIAL") or completed or (sent and open_targets):
        return _outcome("PARTIAL")
    if stated == "CONFIRMED_REJECTED":
        return _outcome("CONFIRMED_REJECTED")
    # A final error that says neither "refused without effect" nor "never sent": the effects are not described.
    return _outcome("CONFIRMED_FAILED", code or "ERR_OPERATION_FAILED")


def classify_test_automation_outcome(run_res: dict[str, Any], *, abl_proof: Mapping[str, Any] | None = None) -> OperationOutcome:
    """Decides the outcome of a mutating TestAutomation run (#27).

    The exit code and a clean report prove that the run ended, not that a requested ABL ran: with `abl_proof` the report must
    also name that ABL as completed.
    """
    code = str(run_res.get("error_code") or "").strip().upper()
    text = str(run_res.get("error") or "")
    stated = _outcome_text(run_res)
    launched = run_res.get("ta_process_launched")
    hit = detect_unresolved_mutating_result(run_res, bus_owner="ista_operation")
    if hit is not None:
        return OperationOutcome("UNKNOWN", code or "ERR_EXECUTION_STATE_UNKNOWN", text, evidence=hit)
    ran = launched is True or any(k in run_res for k in ("exit_code", "parsed_results", "log_scan_status", "stdout_tail"))
    if not ran and (
        stated == "NOT_SENT" or launched is False or run_res.get("blocked_by_safety") is True or code in _TA_PRE_LAUNCH_ERROR_CODES
    ):
        return OperationOutcome("NOT_SENT", code, text)
    snapshots_complete = run_res.get("pre_snapshot_complete") is True and run_res.get("post_snapshot_complete") is True
    if run_res.get("ok") is True and run_res.get("execution_confirmed") is True and snapshots_complete:
        if abl_proof is not None and abl_proof.get("abl_executed") is not True:
            why = str(abl_proof.get("reason") or "The report does not prove that the requested ABL was executed.")
            return OperationOutcome("UNKNOWN", "ERR_ABL_EXECUTION_UNPROVEN", why, evidence=run_res)
        return OperationOutcome("CONFIRMED_OK")
    # A failed report step cannot exclude effects of earlier steps, so a rejection needs an explicit statement of no effects.
    if stated == "CONFIRMED_REJECTED" and run_res.get("no_effects_confirmed") is True and run_res.get("ok") is False and snapshots_complete:
        return OperationOutcome("CONFIRMED_REJECTED", code, text)
    return OperationOutcome("UNKNOWN", code or "ERR_EXECUTION_STATE_UNKNOWN", text, evidence=run_res)
