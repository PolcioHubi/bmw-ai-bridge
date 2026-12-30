"""The message contract with the native workers: version, commands, transport shapes and the checks on every reply.

Pure functions and constants. `contracts/worker/` holds the same contract for readers and tests; it is not packaged, so
nothing here may read it. A test compares the two, and both workers, with each other.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from .operation_outcome import not_sent, require_definite_outcome

# Raise PROTOCOL_VERSION when a message changes its meaning, together with PsdzWorkerContract.java, WorkerContract.cs and
# contracts/worker/. MIN_PROTOCOL_VERSION is the oldest version this side still speaks.
PROTOCOL_VERSION = 1
MIN_PROTOCOL_VERSION = 1
# Compiled into both workers, so that doctor can tell an outdated build without starting it.
CONTRACT_MARKER = f"bmw-ai-bridge-worker-contract/{PROTOCOL_VERSION}"

HANDSHAKE_COMMAND = "hello"

ERR_REQUEST_INVALID = "ERR_WORKER_REQUEST_INVALID"
ERR_COMMAND_UNKNOWN = "ERR_WORKER_COMMAND_UNKNOWN"
ERR_PROTOCOL_INCOMPATIBLE = "ERR_WORKER_PROTOCOL_INCOMPATIBLE"
ERR_HANDSHAKE_FAILED = "ERR_WORKER_HANDSHAKE_FAILED"
ERR_REPLY_INVALID = "ERR_WORKER_REPLY_INVALID"
ERR_PSDZ_INIT_FAILED = "ERR_PSDZ_INIT_FAILED"

REBUILD_REMEDIATION = "Rebuild the native workers with setup.ps1, restart the bridge and run `bmw-ai-bridge doctor`."

CommandClass = Literal["lifecycle", "offline_read", "offline_write", "live_read", "mutating"]

ESYS_JAVA = "esys-java"
ISTA_DOTNET = "ista-dotnet"

# What a command does with the parameters that make it strongest. Without an agreed version a worker serves only `lifecycle`
# (never refused, because a session or a process must always be allowed to end) and `offline_read`.
# `unlock_gateway` and `perform_auth_service29` turn any `live_read` of the Java worker into a write; its client knows that.
COMMANDS: dict[str, dict[str, CommandClass]] = {
    ESYS_JAVA: {
        "hello": "lifecycle",
        "quit": "lifecycle",
        "exit": "lifecycle",
        "info": "offline_read",
        "list_targets": "offline_read",
        "decrypt_caf": "offline_read",
        "inspect_caf": "offline_read",
        "decode_blocks": "offline_read",
        "ncd_to_fdl": "offline_read",
        "detect_caf_for_swe": "offline_read",
        "verify_ncd": "offline_read",
        "diff_ncd": "offline_read",
        "odx_inspect": "offline_read",
        "parse_fa_stream": "offline_read",
        "decode_fa_fp": "offline_read",
        "diff_fa_coding": "offline_read",
        "inspect_tal": "offline_read",
        "diff_svt": "offline_read",
        "kis_lookup": "offline_read",
        "programming_protection": "offline_read",
        "find_swe_files": "offline_read",
        "generate_ncd": "offline_write",
        "fwl_to_ncd": "offline_write",
        "sign_ncd": "offline_write",
        "patch_ncd": "offline_write",
        "patch_fdl": "offline_write",
        "calculate_svt_tal": "offline_write",
        "live_discover_vehicles": "live_read",
        "live_read_vcm": "live_read",
        "live_read_ncds": "live_read",
        "live_ecu_health": "live_read",
        "live_kds_check": "live_read",
        "live_programming_token_request": "live_read",
        "live_secure_diagnostics": "mutating",
        "idr_tal": "mutating",
    },
    ISTA_DOTNET: {
        "hello": "lifecycle",
        "shutdown": "lifecycle",
        "ediabas_end": "lifecycle",
        "ping": "offline_read",
        "db_health": "offline_read",
        "db_query": "offline_read",
        "sgbd_catalog": "offline_read",
        "sgbd_inspect_job": "offline_read",
        "sgbd_inspect_table": "offline_read",
        "ediabas_lookup_dtc": "offline_read",
        "abl_catalog": "offline_read",
        "abl_inspect": "offline_read",
        "ista_op_inspect": "offline_read",
        "ista_read_sessions": "offline_read",
        "ista_parse_ta_result": "offline_read",
        "ista_build_ta_config": "offline_write",
        "enet_discover": "live_read",
        "ediabas_init": "live_read",
        "ediabas_job": "mutating",
        "ista_test_automation": "mutating",
    },
}

# Reply fields without which "ok": true does not prove that a write was carried out. "*" covers every command not named.
WRITE_EVIDENCE: dict[str, dict[str, tuple[str, ...]]] = {
    ESYS_JAVA: {"*": ("connection_close_ok",), "live_secure_diagnostics": ("auth_ok", "connection_close_ok")},
    ISTA_DOTNET: {"*": ("execution_outcome",)},
}


@dataclass(frozen=True)
class TransportShape:
    """Names of the envelope fields on the wire. `params` is None when the parameters lie next to the envelope fields."""

    request_id: str
    protocol_version: str
    command_echo: str
    params: str | None
    command: str = "cmd"


TRANSPORTS: dict[str, TransportShape] = {
    ESYS_JAVA: TransportShape("_req_id", "_protocol_version", "_cmd", None),
    ISTA_DOTNET: TransportShape("id", "protocol_version", "cmd", "params"),
}


def build_request(
    worker: str, command: str, params: Mapping[str, Any], *, request_id: str, protocol_version: int | None
) -> dict[str, Any]:
    """One request in the shape its worker expects. Without an agreed version the field is left out, as old clients did."""
    shape = TRANSPORTS[worker]
    # The envelope comes last, so that a parameter can never overwrite it.
    out: dict[str, Any] = {shape.params: dict(params)} if shape.params else dict(params)
    out.pop(shape.protocol_version, None)
    out[shape.command] = command
    out[shape.request_id] = request_id
    if protocol_version is not None:
        out[shape.protocol_version] = protocol_version
    return out


def not_sent_reply(error_code: str, error: str) -> dict[str, Any]:
    """The refusal of a request that never left this process."""
    return not_sent(error_code=error_code, error=f"{error} Nothing was sent.", remediation=REBUILD_REMEDIATION)


@dataclass(frozen=True)
class WorkerAgreement:
    """What one running worker process and this client agreed on. `version` None: no common version."""

    worker: str
    version: int | None
    commands: frozenset[str] = field(default_factory=frozenset)
    build: str = ""
    reason: str = ""

    def refusal(self, command: str) -> dict[str, Any] | None:
        """None when `command` may be sent to this worker, otherwise the NOT_SENT reply for the caller."""
        command_class = COMMANDS[self.worker].get(command, "mutating")
        if command_class == "lifecycle" or (self.version is None and command_class == "offline_read"):
            return None
        if self.version is None:
            return not_sent_reply(
                ERR_PROTOCOL_INCOMPATIBLE,
                f"The {self.worker} worker does not speak protocol version {PROTOCOL_VERSION} ({self.reason}), "
                f"so '{command}' is refused.",
            )
        if command not in self.commands:
            return not_sent_reply(ERR_COMMAND_UNKNOWN, f"The running {self.worker} worker does not know the command '{command}'.")
        return None


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def read_handshake(worker: str, reply: Mapping[str, Any]) -> WorkerAgreement:
    """Turns the reply to `hello` into an agreement. Anything but a complete, matching answer gives no common version."""

    def _none(reason: str) -> WorkerAgreement:
        return WorkerAgreement(worker, None, reason=reason)

    if reply.get("ok") is not True:
        return _none("it is an older build without the version handshake")
    low, high, commands = reply.get("protocol_min"), reply.get("protocol_max"), reply.get("commands")
    if reply.get("worker") != worker:
        return _none(f"it introduced itself as {str(reply.get('worker'))[:40]!r}")
    if not (_is_int(low) and _is_int(high) and isinstance(commands, dict) and commands):
        return _none("its handshake reply is incomplete")
    assert isinstance(low, int) and isinstance(high, int)
    common = min(PROTOCOL_VERSION, high)
    if low > high or common < max(MIN_PROTOCOL_VERSION, low):
        return _none(f"it supports versions {low} to {high}")
    return WorkerAgreement(worker, common, frozenset(str(c) for c in commands), build=str(reply.get("build") or ""))


ReplyKind = Literal["noise", "other_request", "unmatched_error", "reply"]


def read_reply_line(worker: str, line: str, request_id: str) -> tuple[ReplyKind, dict[str, Any]]:
    """Sorts one stdout line: only `reply` answers the open request, whatever else a late or damaged line claims."""
    text = line.strip()
    if not text.startswith("{"):
        return "noise", {}
    try:
        msg = json.loads(text)
    except (ValueError, RecursionError):
        return "noise", {}
    if not isinstance(msg, dict):
        return "noise", {}
    found = msg.get(TRANSPORTS[worker].request_id)
    if found == request_id:
        return "reply", msg
    if not found and msg.get("ok") is False:
        return "unmatched_error", msg
    return "other_request", msg


def _reply_problem(worker: str, command: str, msg: Mapping[str, Any], *, mutating: bool, echo: tuple[Any, Any], version: int | None) -> str:
    """Names the first contract violation of a reply that has the right request id and a boolean `ok`, or returns ''."""
    echoed_version, echoed_command = echo
    if echoed_version is not None and echoed_version != version:
        return f"protocol version {echoed_version!r} instead of {version!r}"
    if echoed_command is not None and echoed_command != command:
        return f"answer to the command {echoed_command!r} instead of {command!r}"
    outcome = msg.get("execution_outcome")
    if outcome is not None and not isinstance(outcome, str):
        return f"execution_outcome of the wrong type: {outcome!r}"
    stated = (outcome or "").strip().upper()
    if msg["ok"] is True:
        if stated not in ("", "CONFIRMED_OK"):
            return f"ok=true together with execution_outcome={stated}"
        if msg.get("blocked_by_safety") is True:
            return "ok=true together with blocked_by_safety=true"
        if mutating:
            needed = WRITE_EVIDENCE[worker].get(command, WRITE_EVIDENCE[worker]["*"])
            missing = [name for name in needed if msg.get(name) in (None, "")]
            if missing:
                return f"ok=true without the evidence field(s) {', '.join(missing)}"
    elif mutating and stated == "CONFIRMED_OK":
        return "ok=false together with execution_outcome=CONFIRMED_OK"
    if stated == "NOT_SENT" and (msg.get("job_sent") is True or msg.get("ta_process_launched") is True):
        return "execution_outcome=NOT_SENT although the job was sent"
    return ""


def check_reply(
    worker: str, command: str, msg: dict[str, Any], *, live: bool, mutating: bool, version: int | None
) -> dict[str, Any]:
    """Removes the envelope echo and makes a reply that breaks the contract safe to read.

    A write with such a reply is UNKNOWN: it was sent, and nothing trustworthy says what happened. The same holds for any live
    command without a boolean `ok`. Everything else becomes a plain failure.
    """
    shape = TRANSPORTS[worker]
    echo = (msg.pop(shape.protocol_version, None), msg.pop(shape.command_echo, None))
    reported = msg.get("ok")
    if not isinstance(reported, bool):
        problem = f"Invalid non-boolean 'ok' field from worker: {reported!r}"[:200] if "ok" in msg else "No 'ok' field from worker"
        msg["protocol_error"] = problem
        if live:
            return require_definite_outcome(msg)
    else:
        problem = _reply_problem(worker, command, msg, mutating=mutating, echo=echo, version=version)
        if not problem:
            return msg
        msg["protocol_error"] = problem
        if mutating:
            for name in ("error_code", "execution_outcome", "error"):
                if msg.get(name) is not None:
                    msg[f"reported_{name}"] = msg[name]
            msg.update(
                {
                    "ok": False,
                    "reported_ok": reported,
                    "unresolved": True,
                    "execution_state": "UNKNOWN",
                    "execution_outcome": "UNKNOWN",
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "error": f"The {worker} worker answered '{command}' with a contradictory reply ({problem}); the effect is unknown.",
                }
            )
            return msg
    msg["ok"] = False
    msg.setdefault("error_code", ERR_REPLY_INVALID)
    msg.setdefault("error", f"The {worker} worker broke the message contract: {problem}")
    return msg
