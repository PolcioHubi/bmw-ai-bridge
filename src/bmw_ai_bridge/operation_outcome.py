"""The one decision on what a live operation did to the vehicle: what was sent, what is proven, what must happen next.

Pure functions over a worker or tool reply. Nothing here starts a process, touches the bus lock or writes a file: the
orchestrator applies the decision, the arbiter keeps the lock and the tools show it.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any, Literal

OutcomeState = Literal["NOT_SENT", "CONFIRMED_REJECTED", "CONFIRMED_OK", "CONFIRMED_FAILED", "PARTIAL", "UNKNOWN"]
TransportState = Literal["NOT_REPORTED", "NOT_SENT", "SENT", "ANSWER_LOST", "CONTRADICTORY"]
ProcessState = Literal["NOT_REPORTED", "ENDED", "LEFT_RUNNING"]
ProcedureState = Literal["NOT_STARTED", "CONFIRMED", "REJECTED", "FAILED", "PARTIAL", "UNPROVEN"]
SessionCloseState = Literal["NOT_REPORTED", "CLOSED", "FAILED", "UNKNOWN"]

_UNKNOWN_CODE = "ERR_EXECUTION_STATE_UNKNOWN"
_STALE_CODE = "ERR_TELEMETRY_STALE"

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
    "INCORRECT_LIN_", "ROUTINE_NOT_COMPLETE",  # the same doubts on LIN, and a KWP request that is still being carried out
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
# "Job not found" proves nothing by itself, because EDIABAS also reports it from inside a running job. The worker checks the
# SGBD and adds NOT_SENT when the job really never started.
_EDIABAS_JOB_NOT_FOUND_CODE = 98
_EDIABAS_JOB_NOT_FOUND_MARKER = "SYS-0008"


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


def detect_unanswered(res: Any) -> dict[str, Any] | None:
    """Like `detect_unresolved_execution`, but a timeout counts even when the process is gone: a series may not go on after it."""
    if not isinstance(res, dict):
        return None
    return detect_unresolved_execution(res) or (res if res.get("timed_out") is True else None)


def _outcome_text(obj: Mapping[str, Any]) -> str:
    return str(obj.get("execution_outcome") or "").strip().upper()


def _contradicts_not_sent(obj: Mapping[str, Any]) -> bool:
    """True when one reply says both that nothing left and that the job was sent; neither statement can be trusted."""
    says_not_sent = _outcome_text(obj) == "NOT_SENT" or obj.get("blocked_by_safety") is True
    return says_not_sent and (obj.get("job_sent") is True or obj.get("ta_process_launched") is True)


def _names_pre_send_file_error(obj: Mapping[str, Any]) -> bool:
    """True when EDIABAS could not load the SGBD, which it reports before any telegram leaves."""
    if obj.get("job_sent") is True:
        return False
    raw = obj.get("error_code")
    text = f"{obj.get('error_text') or ''} {obj.get('error') or ''}".upper()
    return (isinstance(raw, int) and not isinstance(raw, bool) and raw in _EDIABAS_PRE_SEND_ERROR_CODES) or any(
        m in text for m in _EDIABAS_PRE_SEND_TEXT_MARKERS
    )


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
    if _names_pre_send_file_error(obj):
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


def is_missing_sgbd_or_job(res: Any) -> bool:
    """True when a write job provably never ran because its SGBD or job does not exist, so another SGBD may be tried."""
    if not isinstance(res, dict) or res.get("ok") is True or res.get("timed_out") is True or res.get("job_status"):
        return False
    if detect_unresolved_mutating_result(res, bus_owner="ediabas") is not None:
        return False
    text = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    job_missing = res.get("error_code") == _EDIABAS_JOB_NOT_FOUND_CODE or _EDIABAS_JOB_NOT_FOUND_MARKER in text
    return _names_pre_send_file_error(res) or (job_missing and _outcome_text(res) == "NOT_SENT")


def is_refused_before_send(res: Any) -> bool:
    """True when the client stopped a request at its own last check. Any sign of sending or doubt in the same reply wins."""
    if not isinstance(res, dict) or res.get("ok") is True or is_unresolved_response(res) or _contradicts_not_sent(res):
        return False
    stated = _outcome_text(res)
    # A worker guard refuses before it touches the interface and states no outcome of its own.
    return stated == "NOT_SENT" or (not stated and (res.get("blocked_by_safety") is True or res.get("error_code") == _STALE_CODE))


def is_stale_refusal(res: Any) -> bool:
    """True when the last telemetry check stopped the request, so a series of requests has to end here."""
    return is_refused_before_send(res) and res.get("error_code") == _STALE_CODE


# --- Building replies --------------------------------------------------------------------------------------------------


def unknown_fields(error_code: str = _UNKNOWN_CODE) -> dict[str, Any]:
    """The fields that mark a reply as UNKNOWN. Every marked reply carries all of them, so no reader depends on a single one."""
    return {
        "ok": False,
        "execution_state": "UNKNOWN",
        "execution_outcome": "UNKNOWN",
        "unresolved": True,
        "error_code": error_code or _UNKNOWN_CODE,
    }


def unknown_reply(error: str, base: Mapping[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    """A reply for a request that may have left the computer and whose effect nobody can prove."""
    return {**(base or {}), **unknown_fields(), "error": error, **extra}


def process_fields(*parts: Any, default_name: str = "BmwIstaBridge.exe") -> dict[str, Any]:
    """The process an unresolved reply leaves behind. PID and name always come from the same part of the reply."""
    known = [p for p in parts if isinstance(p, dict)]
    named = next((p for p in known if p.get("pid") or p.get("process_name")), {})
    return {
        "process_left_running": any(bool(p.get("process_left_running")) for p in known),
        "pid": named.get("pid"),
        "process_name": named.get("process_name") or default_name,
    }


def latched_fields(latch: Mapping[str, Any] | None) -> dict[str, Any]:
    """Reply fields for a call that ended in doubt and already locked the bus."""
    return {
        "execution_state": "UNKNOWN",
        "bus_latched_unresolved": bool((latch or {}).get("persisted")),
        **({"unresolved_operation": latch} if latch is not None else {}),
    }


def not_sent(base: Mapping[str, Any] | None = None, *, steps: StepRecorder | None = None, **extra: Any) -> dict[str, Any]:
    """A refusal that proves nothing left. With a sent step, or doubt in `base`, the result says that instead of NOT_SENT."""
    given: dict[str, Any] = {**(base or {}), **extra, "ok": False}
    if steps is not None and steps.dispatched:
        if not given.get("completed_steps"):
            given.pop("completed_steps", None)  # the refusal knows only itself, the recorder knows the earlier steps
        return steps.describe({**given, "execution_outcome": "NOT_SENT"})
    given.setdefault("completed_steps", [])
    stated = _outcome_text(given)
    if stated == "UNKNOWN" or is_unresolved_response(given) or _contradicts_not_sent({**given, "execution_outcome": "NOT_SENT"}):
        return {**given, **unknown_fields()}
    if any(given.get(k) for k in ("completed_steps", "attempted_targets", "executed_steps")):
        return {**given, "execution_outcome": "PARTIAL"}
    return {**given, "execution_outcome": "NOT_SENT"}


def mark_surviving_process_tree(res: Any) -> None:
    """Marks a run as UNKNOWN when its process tree was not confirmed to have ended, whatever else the reply says."""
    if isinstance(res, dict) and res.get("tree_terminated") is False:
        res.update(unknown_fields(), process_left_running=True)


@dataclass
class OperationStep:
    """One request of a procedure. It counts as sent from the moment before the call until a reply proves otherwise."""

    target: str
    step: str = ""
    outcome: OutcomeState = "UNKNOWN"

    @property
    def name(self) -> str:
        return f"{self.target}:{self.step}" if self.target and self.step else self.target or self.step

    def to_dict(self) -> dict[str, Any]:
        return {**({"sgbd": self.target} if self.target else {}), **({"step": self.step} if self.step else {}), "outcome": self.outcome}


class StepRecorder:
    """Keeps what a procedure of several requests has sent, so that no early end can claim that nothing left.

    Sent: UNKNOWN until answered, then CONFIRMED_OK or CONFIRMED_REJECTED. Not executed: a step that is not listed at all.
    """

    def __init__(self, bus_owner: str = "") -> None:
        self._bus_owner = bus_owner
        self.steps: list[OperationStep] = []

    def run(self, target: str, step: str, send: Callable[[], Any]) -> Any:
        """Sends one step. It is recorded before the call, because after an exception the request may still have left."""
        entry = OperationStep(target, step)
        self.steps.append(entry)
        try:
            res = send()
        except BaseException as exc:
            self.annotate(exc)
            raise
        never_ran = self._bus_owner in ("ediabas", "ista_operation") and is_missing_sgbd_or_job(res)
        if never_ran or is_refused_before_send(res):
            self.steps.remove(entry)
        elif isinstance(res, dict) and isinstance(res.get("ok"), bool) and not self.is_unresolved(res):
            entry.outcome = "CONFIRMED_OK" if res["ok"] else "CONFIRMED_REJECTED"
        return res

    def is_unresolved(self, res: Any) -> bool:
        return isinstance(res, dict) and detect_unresolved_mutating_result(res, bus_owner=self._bus_owner) is not None

    @property
    def dispatched(self) -> bool:
        return bool(self.steps)

    @property
    def unresolved(self) -> bool:
        return any(s.outcome == "UNKNOWN" for s in self.steps)

    @property
    def confirmed(self) -> list[str]:
        return [s.name for s in self.steps if s.outcome == "CONFIRMED_OK"]

    @property
    def targets(self) -> list[str]:
        """Every target that was sent something, once, in order."""
        return list(dict.fromkeys(s.target or s.step for s in self.steps))

    def stop(self, refusal: Mapping[str, Any], unexecuted: list[str], **extra: Any) -> dict[str, Any]:
        """The reply for a series that ends before its next step: NOT_SENT only while the list of sent steps is empty."""
        given = {
            **refusal,
            **extra,
            "ok": False,
            "attempted_targets": self.targets,
            "unexecuted_targets": unexecuted,
            "do_not_retry_vehicle_operation": self.dispatched,
        }
        if not self.dispatched:
            return not_sent(given)
        label = "PARTIAL_STALE_ABORT" if given.get("error_code") == _STALE_CODE else "PARTIAL"
        return self.describe({**given, "execution_outcome": label})

    def annotate(self, exc: BaseException) -> None:
        """Tells the exception handler which steps were already answered; the latch must name what not to repeat."""
        try:
            setattr(exc, "_bmw_completed_steps", self.confirmed)
            setattr(exc, "_bmw_answered_steps", [s.name for s in self.steps if s.outcome != "UNKNOWN"])
        except Exception:  # an exception type may forbid new attributes
            pass

    def describe(self, reply: dict[str, Any]) -> dict[str, Any]:
        """Adds the sent steps to a reply that ends the procedure and withdraws a claim they contradict."""
        if not self.dispatched:
            return reply
        stated = _outcome_text(reply)
        if self.unresolved:
            if stated != "UNKNOWN":
                reply = {**reply, **unknown_fields(str(reply.get("error_code") or ""))}
        elif reply.get("ok") is not True:
            if stated == "NOT_SENT" or (not stated and (self.confirmed or reply.get("blocked_by_safety") is True)):
                reply = {**reply, "execution_outcome": "PARTIAL"}
        if reply.get("ok") is not True:
            reply.setdefault("executed_steps", [s.to_dict() for s in self.steps])
            reply.setdefault("completed_steps", self.confirmed)
        return reply


def with_step_record(live: Callable[..., dict[str, Any]], *, bus_owner: str = "") -> Callable[..., dict[str, Any]]:
    """Wraps a live callback that takes a StepRecorder as last argument, so that every way out reports the sent steps."""

    def _live(*args: Any) -> dict[str, Any]:
        steps = StepRecorder(bus_owner)
        try:
            return steps.describe(live(*args, steps))
        except BaseException as exc:
            steps.annotate(exc)
            raise

    return _live


# --- Deciding ----------------------------------------------------------------------------------------------------------


def classify_session_close(close: Any) -> SessionCloseState:
    """Judges closing the EDIABAS session. It never changes the outcome of the operation, but UNKNOWN keeps the bus locked."""
    if not isinstance(close, dict):
        return "NOT_REPORTED"
    if detect_unresolved_execution(close) is not None:
        return "UNKNOWN"
    if close.get("skipped") is True:
        return "NOT_REPORTED"
    return "FAILED" if close.get("ok") is False else "CLOSED"


def is_session_close_unresolved(close: Any) -> bool:
    return classify_session_close(close) == "UNKNOWN"


def _without_session_close(res: dict[str, Any]) -> dict[str, Any]:
    """The reply as it was before an uncertain session close was written into it."""
    close = res.get("session_close")
    if not isinstance(close, dict):
        return res
    out = {k: v for k, v in res.items() if k != "session_close"}
    own_latch = out.get("unresolved_operation")
    if is_session_close_unresolved(close) and (own_latch is None or own_latch == close.get("unresolved_operation")):
        out.pop("bus_latched_unresolved", None)
        out.pop("unresolved_operation", None)
    return out


def require_definite_outcome(res: dict[str, Any]) -> dict[str, Any]:
    """Marks a live reply without a boolean `ok` as UNKNOWN; nobody may read a missing verdict as a clean rejection."""
    if isinstance(res.get("ok"), bool):
        return res
    if res.get("execution_outcome") == "NOT_SENT" or res.get("blocked_by_safety") is True:
        res["ok"] = False
        return res
    res.update(unknown_fields(str(res.get("error_code") or "")), reported_ok=repr(res.get("ok"))[:64])
    res.setdefault("error", "The live operation returned no boolean 'ok', so its effect on the vehicle is unknown.")
    return res


@dataclass(frozen=True)
class OutcomeFacts:
    """The separate kinds of evidence behind a decision. None of them can stand in for another one."""

    transport: TransportState = "NOT_REPORTED"
    process: ProcessState = "NOT_REPORTED"
    procedure: ProcedureState = "UNPROVEN"
    completed: tuple[str, ...] = ()
    attempted: tuple[str, ...] = ()
    unexecuted: tuple[str, ...] = ()
    session_close: SessionCloseState = "NOT_REPORTED"


def decide_outcome(facts: OutcomeFacts) -> OutcomeState:
    """The order is the rule: any open question makes the whole operation UNKNOWN, NOT_SENT needs an empty list of sent steps,
    and only a confirmation without open targets is a success. `session_close` is left out on purpose."""
    if facts.transport in ("ANSWER_LOST", "CONTRADICTORY") or facts.process == "LEFT_RUNNING" or facts.procedure == "UNPROVEN":
        return "UNKNOWN"
    sent = bool(facts.completed or facts.attempted)
    if facts.procedure == "CONFIRMED":
        return "PARTIAL" if facts.unexecuted else "CONFIRMED_OK"
    if facts.procedure == "PARTIAL":
        return "PARTIAL"
    if facts.transport == "NOT_SENT":
        return "PARTIAL" if sent else "NOT_SENT"
    if facts.completed or (sent and facts.unexecuted):
        return "PARTIAL"
    return "CONFIRMED_REJECTED" if facts.procedure == "REJECTED" else "CONFIRMED_FAILED"


@dataclass(frozen=True)
class OperationOutcome:
    """What is known about one live operation. The same object feeds the reply, the audit log, the plan and the bus lock."""

    state: OutcomeState
    reason_code: str = ""
    reason: str = ""
    facts: OutcomeFacts = OutcomeFacts()
    # The reply part that made the state UNKNOWN; it names the process that may still be running.
    evidence: dict[str, Any] | None = None

    @property
    def completed_steps(self) -> tuple[str, ...]:
        return self.facts.completed

    @property
    def attempted_targets(self) -> tuple[str, ...]:
        return self.facts.attempted

    @property
    def unexecuted_targets(self) -> tuple[str, ...]:
        return self.facts.unexecuted

    @property
    def keeps_bus_locked(self) -> bool:
        return self.state == "UNKNOWN" or self.facts.session_close == "UNKNOWN"

    @property
    def requires_verification(self) -> bool:
        """The vehicle may have changed in a way the reply does not fully describe, so read it before writing again."""
        return self.state in ("UNKNOWN", "PARTIAL", "CONFIRMED_FAILED")

    def with_session_close(self, close: Any) -> OperationOutcome:
        """The same decision after the session was closed; the state of the operation itself stays as decided."""
        return replace(self, facts=replace(self.facts, session_close=classify_session_close(close)))

    def reply_fields(self) -> dict[str, Any]:
        """The top-level fields of a tool reply that show this decision."""
        marks: dict[str, Any] = (
            {**unknown_fields(self.reason_code), "do_not_retry_vehicle_operation": True}
            if self.state == "UNKNOWN"
            else {"execution_outcome": self.state, **({"error_code": self.reason_code} if self.reason_code else {})}
        )
        return {**marks, "ok": self.state == "CONFIRMED_OK", **({"error": self.reason} if self.reason else {})}

    def to_dict(self) -> dict[str, Any]:
        """Reply form without raw evidence, which may hold worker output."""
        return {
            "state": self.state,
            **({"reason_code": self.reason_code} if self.reason_code else {}),
            **({"completed_steps": list(self.completed_steps)} if self.completed_steps else {}),
            **({"attempted_targets": list(self.attempted_targets)} if self.attempted_targets else {}),
            **({"unexecuted_targets": list(self.unexecuted_targets)} if self.unexecuted_targets else {}),
            "transport": self.facts.transport,
            "process": self.facts.process,
            "procedure": self.facts.procedure,
            "session_close": self.facts.session_close,
            "requires_verification": self.requires_verification,
            "keeps_bus_locked": self.keeps_bus_locked,
        }


def _step_names(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(str(v.get("sgbd") or v.get("step") or v.get("name") or "step") if isinstance(v, dict) else str(v) for v in value)


def _transport_of(part: Mapping[str, Any]) -> TransportState:
    """How far the request in this reply part got."""
    if _contradicts_not_sent(part):
        return "CONTRADICTORY"
    texts = {str(part.get(k) or "").strip().upper() for k in ("error_code", "job_status", "result_loss_reason")}
    if part.get("timed_out") is True or part.get("partial_read_loss") is True or texts & (_POST_SEND_LOSS_TOKENS | {"ERR_WORKER_TIMEOUT"}):
        return "ANSWER_LOST"
    if part.get("job_sent") is True or part.get("ta_process_launched") is True or part.get("job_status") or "exit_code" in part:
        return "SENT"
    return "NOT_REPORTED"


def _process_of(part: Mapping[str, Any]) -> ProcessState:
    if part.get("process_left_running") is True or part.get("detach_worker") is True or part.get("tree_terminated") is False:
        return "LEFT_RUNNING"
    ended = part.get("process_left_running") is False or part.get("tree_terminated") is True or part.get("exit_code") is not None
    return "ENDED" if ended else "NOT_REPORTED"


def classify_operation_outcome(res: dict[str, Any], *, bus_owner: str = "") -> OperationOutcome:
    """Collects the evidence in the reply of a mutating operation and decides its outcome."""
    reply = _without_session_close(res)
    inner = reply.get("execution")
    primary: Mapping[str, Any] = inner if isinstance(inner, dict) else {}

    def _field(name: str) -> Any:
        return reply.get(name, primary.get(name))

    raw_code = _field("error_code")
    code = str(raw_code).strip() if raw_code is not None and not isinstance(raw_code, bool) else ""
    text = str(_field("error") or _field("error_text") or "")
    facts = OutcomeFacts(
        completed=_step_names(_field("completed_steps")),
        attempted=_step_names(_field("attempted_targets")) or _step_names(_field("executed_steps")),
        unexecuted=_step_names(_field("unexecuted_targets")) or _step_names(_field("unconfirmed_steps")),
        session_close=classify_session_close(res.get("session_close")),
    )
    stated = str(_field("execution_outcome") or "").strip().upper()
    partial = _field("partial_ok") is True or stated.startswith("PARTIAL")
    hit = detect_unresolved_mutating_result(reply, bus_owner=bus_owner)
    if hit is None and reply.get("ok") is True and stated in ("NOT_SENT", "CONFIRMED_REJECTED"):
        hit = reply  # success of something that never left or that the ECU refused
    if hit is not None:
        facts = replace(facts, transport=_transport_of(hit), process=_process_of(hit), procedure="UNPROVEN")
    elif reply.get("ok") is True:
        facts = replace(facts, transport="SENT", process=_process_of({**primary, **reply}), procedure="PARTIAL" if partial else "CONFIRMED")
    elif stated == "NOT_SENT" or reply.get("blocked_by_safety") is True:
        facts = replace(facts, transport="NOT_SENT", procedure="PARTIAL" if partial else "NOT_STARTED")
    else:
        # A final error that says neither "refused without effect" nor "never sent": the effects are not described.
        ended: ProcedureState = "PARTIAL" if partial else ("REJECTED" if stated == "CONFIRMED_REJECTED" else "FAILED")
        facts = replace(facts, transport="SENT", process=_process_of({**primary, **reply}), procedure=ended)
    state = decide_outcome(facts)
    if state == "UNKNOWN":
        return OperationOutcome(state, code or _UNKNOWN_CODE, text, facts, hit if hit is not None else reply)
    return OperationOutcome(state, code or ("ERR_OPERATION_FAILED" if state == "CONFIRMED_FAILED" else ""), text, facts)


def classify_exception_outcome(exc: BaseException, *, latch: Mapping[str, Any] | None = None) -> OperationOutcome:
    """Decides a live operation that ended with an exception instead of a reply: the request may have left, so UNKNOWN."""
    known = latch or {}
    steps = getattr(exc, "_bmw_completed_steps", None) or known.get("completed_steps")
    answered = _step_names(getattr(exc, "_bmw_answered_steps", None))
    completed = _step_names(steps)
    reason = str(known.get("reason") or f"{type(exc).__name__}: {exc}")
    facts = OutcomeFacts(completed=completed, attempted=answered)
    return OperationOutcome(decide_outcome(facts), str(known.get("error_code") or _UNKNOWN_CODE)[:128], reason, facts)


def classify_test_automation_outcome(run_res: dict[str, Any], *, abl_proof: Mapping[str, Any] | None = None) -> OperationOutcome:
    """Decides the outcome of a mutating TestAutomation run (#27).

    The exit code and a clean report prove that the run ended, not that a requested ABL ran: with `abl_proof` the report must
    also name that ABL as completed.
    """
    code = str(run_res.get("error_code") or "").strip().upper()
    text = str(run_res.get("error") or "")
    stated = _outcome_text(run_res)
    launched = run_res.get("ta_process_launched")
    transport, process = _transport_of(run_res), _process_of(run_res)
    hit = detect_unresolved_mutating_result(run_res, bus_owner="ista_operation")

    def _decided(procedure: ProcedureState, reason_code: str = code, reason: str = text) -> OperationOutcome:
        facts = OutcomeFacts("NOT_SENT" if procedure == "NOT_STARTED" else transport, process, procedure)
        state = decide_outcome(facts)
        if state == "UNKNOWN":
            return OperationOutcome(state, reason_code or _UNKNOWN_CODE, reason, facts, hit if hit is not None else run_res)
        return OperationOutcome(state, reason_code, reason, facts)

    if hit is not None:
        return _decided("UNPROVEN")
    ran = launched is True or any(k in run_res for k in ("exit_code", "parsed_results", "log_scan_status", "stdout_tail"))
    if not ran and (
        stated == "NOT_SENT" or launched is False or run_res.get("blocked_by_safety") is True or code in _TA_PRE_LAUNCH_ERROR_CODES
    ):
        return _decided("NOT_STARTED")
    snapshots_complete = run_res.get("pre_snapshot_complete") is True and run_res.get("post_snapshot_complete") is True
    if run_res.get("ok") is True and run_res.get("execution_confirmed") is True and snapshots_complete:
        if abl_proof is not None and abl_proof.get("abl_executed") is not True:
            why = str(abl_proof.get("reason") or "The report does not prove that the requested ABL was executed.")
            return _decided("UNPROVEN", "ERR_ABL_EXECUTION_UNPROVEN", why)
        return _decided("CONFIRMED", "", "")
    # A failed report step cannot exclude effects of earlier steps, so a rejection needs an explicit statement of no effects.
    if stated == "CONFIRMED_REJECTED" and run_res.get("no_effects_confirmed") is True and run_res.get("ok") is False and snapshots_complete:
        return _decided("REJECTED")
    return _decided("UNPROVEN")
