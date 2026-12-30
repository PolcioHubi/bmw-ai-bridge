"""One decision on the outcome of a live operation, seen the same way by the reply, the plan, the bus lock and the log."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.clients._worker_ipc import BusGuardMixin
from bmw_ai_bridge.operation_outcome import classify_operation_outcome, classify_test_automation_outcome, is_unresolved_response
from tests.test_audit_outcome_reporting import _live_audit, _spec
from tests.test_audit_outcome_reporting import _run as _guarded

SRC = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge"

JOB: dict[str, Any] = {"sgbd": "BDC_BODY1", "job": "STEUERGERAETE_RESET"}

# (reply, bus owner, state, needs verification)
REPLIES: list[tuple[str, dict[str, Any], str, str]] = [
    ("sent and confirmed", {"ok": True, **JOB, "job_status": "OKAY", "execution_outcome": "CONFIRMED_OK"}, "ediabas", "CONFIRMED_OK"),
    ("refused by the ECU", {"ok": False, **JOB, "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "execution_outcome": "CONFIRMED_REJECTED"},
     "ediabas", "CONFIRMED_REJECTED"),
    ("never sent", {"ok": False, "execution_outcome": "NOT_SENT", "error_code": "ERR_TELEMETRY_STALE"}, "ediabas", "NOT_SENT"),
    ("blocked before sending", {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED"}, "esys", "NOT_SENT"),
    ("no answer to a write", {"ok": False, **JOB, "job_status": "ERROR_ECU_NO_RESPONSE", "execution_outcome": "CONFIRMED_REJECTED"},
     "ediabas", "UNKNOWN"),
    ("timeout after sending", {"ok": False, **JOB, "timed_out": True, "process_left_running": False, "tree_terminated": True},
     "ediabas", "UNKNOWN"),
    ("says not sent and sent", {"ok": False, **JOB, "job_sent": True, "execution_outcome": "NOT_SENT"}, "ediabas", "UNKNOWN"),
    ("one step of several unknown", {"ok": True, "steps": [{"ok": True}, {"ok": False, "execution_state": "UNKNOWN"}]}, "esys", "UNKNOWN"),
    ("stopped after the first reset", {"ok": False, "execution_outcome": "PARTIAL_STALE_ABORT", "attempted_targets": ["g_kombi"],
                                      "unexecuted_targets": ["g_cas"]}, "ista_operation", "PARTIAL"),
    ("claims not sent but lists a sent step", {"ok": False, "execution_outcome": "NOT_SENT", "attempted_targets": ["g_kombi"]},
     "ista_operation", "PARTIAL"),
    ("success with targets left", {"ok": True, "completed_steps": ["g_kombi"], "unexecuted_targets": ["g_cas"]}, "ediabas", "PARTIAL"),
    ("E-Sys ended with an error", {"ok": False, "exit_code": 3, "error": "TAL finished with errors"}, "esys", "CONFIRMED_FAILED"),
]


@pytest.mark.parametrize(("reply", "owner", "state"), [pytest.param(r, o, s, id=i) for i, r, o, s in REPLIES])
def test_state_of_recorded_replies(reply: dict[str, Any], owner: str, state: str) -> None:
    before = json.dumps(reply)
    out = classify_operation_outcome(reply, bus_owner=owner)
    assert out.state == state
    assert out.keeps_bus_locked is (state == "UNKNOWN") and (out.evidence is not None) is (state == "UNKNOWN")
    assert out.requires_verification is (state in ("UNKNOWN", "PARTIAL", "CONFIRMED_FAILED"))
    assert json.dumps(reply) == before  # a decision never edits its evidence


def test_a_timed_out_read_before_the_write_is_no_unknown_write() -> None:
    read = {"ok": False, "job": "FS_LESEN", "timed_out": True, "process_left_running": False, "tree_terminated": True}
    reply = {"ok": False, "execution_outcome": "NOT_SENT", "before": read}
    assert classify_operation_outcome(reply, bus_owner="ediabas").state == "NOT_SENT"


CLEAN_RUN: dict[str, Any] = {
    "ok": True, "exit_code": 0, "ta_process_launched": True, "execution_confirmed": True,
    "pre_snapshot_complete": True, "post_snapshot_complete": True,
}


@pytest.mark.parametrize(
    ("run", "proof", "state", "code"),
    [
        (CLEAN_RUN, None, "CONFIRMED_OK", ""),
        (CLEAN_RUN, {"abl_executed": True}, "CONFIRMED_OK", ""),
        (CLEAN_RUN, {"abl_executed": False, "reason": "other module"}, "UNKNOWN", "ERR_ABL_EXECUTION_UNPROVEN"),
        ({**CLEAN_RUN, "post_snapshot_complete": False}, {"abl_executed": True}, "UNKNOWN", "ERR_EXECUTION_STATE_UNKNOWN"),
        ({"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}, None, "NOT_SENT", "ERR_FILE_NOT_FOUND"),
        ({"ok": False, "exit_code": 1, "error_code": "ERR_FILE_NOT_FOUND"}, None, "UNKNOWN", "ERR_FILE_NOT_FOUND"),
    ],
)
def test_test_automation_needs_proof_of_the_requested_abl(run: dict[str, Any], proof: Any, state: str, code: str) -> None:
    out = classify_test_automation_outcome(run, abl_proof=proof)
    assert (out.state, out.reason_code) == (state, code)


def test_clients_and_tools_agree_on_an_unresolved_reply() -> None:
    # The client guard used to miss the last three, although the tools treated them as unresolved.
    for reply in (
        {"execution_state": "UNKNOWN"},
        {"ok": False, "timed_out": True},
        {"ok": False, "error_code": "ERR_WORKER_TIMEOUT"},
        {"ok": False, "bus_latched_unresolved": True},
    ):
        assert BusGuardMixin._is_unresolved_result(reply) is is_unresolved_response(reply) is True
    gone = {"ok": False, "timed_out": True, "process_left_running": False, "tree_terminated": True}
    assert BusGuardMixin._is_unresolved_result(gone) is False


@pytest.mark.parametrize(("reply", "owner", "state"), [pytest.param(r, o, s, id=i) for i, r, o, s in REPLIES])
def test_reply_plan_lock_and_log_state_the_same(tmp_path: Path, reply: dict[str, Any], owner: str, state: str) -> None:
    sent: list[int] = []

    def _live(_c: Any, _p: Any, _g: Any) -> dict[str, Any]:
        sent.append(1)
        return json.loads(json.dumps(reply))

    cfg, arbiter, safety, go = _guarded(tmp_path, _live, spec=_spec(bus_owner=owner))
    res = go()
    assert res["operation_outcome"]["state"] == state, res
    [plan] = [p for p in safety.list_plans(include_finished=True) if p["plan_hash"] == res["plan_hash"]]
    assert (plan["execution_outcome"], plan["status"], plan["execution_ok"]) == (state, "consumed", res["ok"])
    assert _live_audit(cfg)["operation_outcome"]["state"] == state
    assert (arbiter.get_unresolved_operation() is not None) is (state == "UNKNOWN")
    assert res["ok"] is (reply["ok"] and state != "UNKNOWN")
    if state == "UNKNOWN":
        assert res["do_not_retry_vehicle_operation"] is True
        again = go()
        assert again["ok"] is False and again["error_code"] != "ERR_EXECUTION_STATE_UNKNOWN", again
    assert sent == [1]


def test_exception_after_sending_is_unknown_for_plan_and_log(tmp_path: Path) -> None:
    def _live(_c: Any, _p: Any, _g: Any) -> dict[str, Any]:
        raise RuntimeError("pipe closed")

    cfg, arbiter, safety, go = _guarded(tmp_path, _live)
    with pytest.raises(RuntimeError):
        go()
    [plan] = safety.list_plans(include_finished=True)
    assert plan["execution_outcome"] == "UNKNOWN" and arbiter.get_unresolved_operation()
    assert _live_audit(cfg)["execution_outcome"] == "UNKNOWN"


def test_unknown_session_close_keeps_the_lock_of_a_confirmed_operation(tmp_path: Path) -> None:
    net = SimpleNamespace(
        call=lambda *_a, **_k: {"ok": True},
        ediabas_end=lambda: {"ok": False, "unresolved": True, "execution_state": "UNKNOWN", "error": "no answer"},
    )
    cfg, arbiter, _safety, go = _guarded(tmp_path, lambda _c, _p, _g: {"ok": True, **JOB, "job_status": "OKAY"}, ista_net=net)
    res = go()
    assert res["operation_outcome"]["state"] == "CONFIRMED_OK" and res["session_close_unresolved"] is True
    assert arbiter.get_unresolved_operation() and _live_audit(cfg)["session_close_execution_state"] == "UNKNOWN"


def test_the_unresolved_rule_exists_once() -> None:
    """A second list of UNKNOWN signs is how the client guard and the tools drifted apart."""
    signs = {"process_left_running", "detach_worker", "ERR_EDIABAS_RESULT_UNKNOWN"}
    owners = []
    for path in SRC.rglob("*.py"):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(fn, ast.FunctionDef):
                words = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                if signs <= words:
                    owners.append(f"{path.name}:{fn.name}")
    assert owners == ["operation_outcome.py:is_unresolved_response"]
