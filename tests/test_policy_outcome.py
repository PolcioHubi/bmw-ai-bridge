"""One interpretation of an operation's outcome: separate evidence, reply builders, multi-step procedures and their owner."""

from __future__ import annotations

import ast
import itertools
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, get_args

import pytest

from bmw_ai_bridge import operation_outcome as oo
from bmw_ai_bridge.arbiter import UnresolvedExecutionError
from bmw_ai_bridge.clients._worker_ipc import WorkerNotStartedError
from bmw_ai_bridge.operation_outcome import (
    OutcomeFacts,
    StepRecorder,
    classify_exception_outcome,
    classify_operation_outcome,
    classify_session_close,
    decide_outcome,
    is_missing_sgbd_or_job,
    is_refused_before_send,
    not_sent,
    unknown_reply,
    with_step_record,
)
from bmw_ai_bridge.tools.ediabas_tools import register_ediabas_tools
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools
from tests.test_audit2_f1_p0_bus import TEST_VIN, _make_stack, _seed_fresh_ctx
from tests.test_audit2_outcome_fixes import OKAY, REJECTED, STALE, _run_tool
from tests.test_audit_outcome_reporting import _live_audit, _spec
from tests.test_audit_outcome_reporting import _run as _guarded

SRC = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge"
CASES = json.loads((Path(__file__).parent / "fixtures" / "operation_outcomes.json").read_text(encoding="utf-8"))
NO_ANSWER = {"ok": False, "job_status": "ERROR_ECU_NO_RESPONSE", "execution_outcome": "CONFIRMED_REJECTED"}
CLOSE_LOST = {"ok": False, "execution_state": "UNKNOWN", "error": "no answer"}


# --- Evidence and decision --------------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_recorded_replies(case: dict[str, Any]) -> None:
    before = json.dumps(case["reply"])
    out = classify_operation_outcome(case["reply"], bus_owner=case["owner"])
    f = out.facts
    assert [out.state, f.transport, f.process, f.procedure, f.session_close] == case["expect"]
    assert out.keeps_bus_locked is (out.state == "UNKNOWN" or f.session_close == "UNKNOWN")
    assert (out.evidence is not None) is (out.state == "UNKNOWN")
    assert json.dumps(case["reply"]) == before


def test_decision_holds_for_every_combination_of_evidence() -> None:
    scopes = [((), (), ()), (("a",), (), ()), ((), ("a",), ()), ((), ("a",), ("b",)), (("a",), ("a",), ("b",)), ((), (), ("b",))]
    kinds = [get_args(t) for t in (oo.TransportState, oo.ProcessState, oo.ProcedureState)]
    for transport, process, procedure, (done, tried, left) in itertools.product(*kinds, scopes):
        facts = OutcomeFacts(transport, process, procedure, done, tried, left)
        state = decide_outcome(facts)
        is_open = transport in ("ANSWER_LOST", "CONTRADICTORY") or process == "LEFT_RUNNING" or procedure == "UNPROVEN"
        assert (state == "UNKNOWN") is is_open, facts
        if state == "NOT_SENT":
            assert transport == "NOT_SENT" and not done and not tried, facts
        if state == "CONFIRMED_OK":
            assert procedure == "CONFIRMED" and not left, facts
        for close in get_args(oo.SessionCloseState):
            assert decide_outcome(OutcomeFacts(transport, process, procedure, done, tried, left, close)) == state


@pytest.mark.parametrize(
    ("close", "state"),
    [
        (None, "NOT_REPORTED"),
        ({"ok": True, "skipped": True, "reason": "bus_already_latched_unresolved"}, "NOT_REPORTED"),
        ({"ok": True, "not_running": True}, "CLOSED"),
        ({"ok": False, "error_code": "ERR_SESSION_CLOSE_FAILED"}, "FAILED"),
        ({"execution_state": "UNKNOWN"}, "UNKNOWN"),
        ({"process_left_running": True}, "UNKNOWN"),
        ({"bus_latched_unresolved": True}, "UNKNOWN"),
        ({"ok": False, "error_code": "ERR_EXECUTION_STATE_UNKNOWN"}, "UNKNOWN"),
        ({"ok": False, "channels": [{"ok": True}, {"unresolved": True}]}, "UNKNOWN"),
        ({"ok": True, "timed_out": True}, "UNKNOWN"),
    ],
)
def test_session_close_has_its_own_state(close: Any, state: str) -> None:
    assert classify_session_close(close) == state


# --- Building replies -------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("base", "outcome"),
    [
        (STALE, "NOT_SENT"),
        ({**STALE, "execution_outcome": "NOT_SENT", "completed_steps": []}, "NOT_SENT"),
        ({**STALE, "execution_outcome": "UNKNOWN"}, "UNKNOWN"),
        ({**STALE, "process_left_running": True}, "UNKNOWN"),
        ({**STALE, "job_sent": True}, "UNKNOWN"),
        ({**STALE, "ta_process_launched": True}, "UNKNOWN"),
        ({**STALE, "attempted_targets": ["g_kombi"]}, "PARTIAL"),
    ],
)
def test_not_sent_is_only_said_without_any_sign_of_sending(base: dict[str, Any], outcome: str) -> None:
    reply = not_sent(base)
    assert (reply["ok"], reply["execution_outcome"]) == (False, outcome)
    assert classify_operation_outcome(reply, bus_owner="ediabas").state == outcome


@pytest.mark.parametrize(
    ("answer", "listed"),
    [
        (OKAY, "CONFIRMED_OK"),
        (REJECTED, "CONFIRMED_REJECTED"),
        (NO_ANSWER, "UNKNOWN"),
        ({"ok": False, "timed_out": True, "process_left_running": False, "tree_terminated": True}, "UNKNOWN"),
        ({}, "UNKNOWN"),
        (None, "UNKNOWN"),
        ({**STALE, "execution_state": "UNKNOWN"}, "UNKNOWN"),
        (STALE, None),
        ({"ok": False, "error_code": 92, "error_text": "SYS-0002: ECU OBJECT FILE NOT FOUND"}, None),
    ],
)
def test_recorder_never_forgets_a_sent_step(answer: Any, listed: str | None) -> None:
    steps = StepRecorder("ediabas")
    steps.run("g_kombi", "FS_LOESCHEN", lambda: {"job": "FS_LOESCHEN", **answer} if answer else answer)
    assert [s.outcome for s in steps.steps] == ([listed] if listed else [])
    reply = not_sent(STALE, steps=steps)
    state = classify_operation_outcome(reply, bus_owner="ediabas").state
    assert state == reply["execution_outcome"] == ("NOT_SENT" if listed is None else "UNKNOWN" if listed == "UNKNOWN" else "PARTIAL")


def test_a_dropped_doubt_is_put_back_into_the_reply() -> None:
    def live(steps: StepRecorder) -> dict[str, Any]:
        steps.run("g_kombi", "STEUERGERAETE_RESET", lambda: {"job": "STEUERGERAETE_RESET", **NO_ANSWER})
        return {"ok": True, "note": "the tool forgot what the ECU did not say"}

    reply = with_step_record(live, bus_owner="ediabas")()
    assert (reply["ok"], reply["execution_outcome"]) == (False, "UNKNOWN")


def test_local_error_after_a_confirmed_step_is_partial() -> None:
    def live(steps: StepRecorder) -> dict[str, Any]:
        steps.run("", "idr_tal", lambda: {"ok": True})
        return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED"}

    reply = with_step_record(live, bus_owner="esys")()
    assert reply["completed_steps"] == ["idr_tal"]
    assert classify_operation_outcome(reply, bus_owner="esys").state == "PARTIAL"


def test_exception_carries_the_answered_steps_into_the_decision() -> None:
    def live(steps: StepRecorder) -> dict[str, Any]:
        steps.run("g_kombi", "RESET", lambda: OKAY)
        steps.run("g_dsc", "RESET", lambda: REJECTED)
        return steps.run("g_cas", "RESET", lambda: (_ for _ in ()).throw(TimeoutError("no reply")))

    with pytest.raises(TimeoutError) as err:
        with_step_record(live, bus_owner="ediabas")()
    out = classify_exception_outcome(err.value)
    assert (out.state, out.completed_steps, out.attempted_targets) == ("UNKNOWN", ("g_kombi:RESET",), ("g_kombi:RESET", "g_dsc:RESET"))


@pytest.mark.parametrize(
    ("reply", "missing"),
    [
        ({"ok": False, "error_code": 92}, True),
        ({"ok": False, "error_text": "SYS-0005: OBJECT FILE NOT FOUND"}, True),
        ({"ok": False, "error_code": 98, "error_text": "SYS-0008: JOB NOT FOUND", "execution_outcome": "NOT_SENT"}, True),
        ({"ok": False, "error_code": 98, "error_text": "SYS-0008: JOB NOT FOUND"}, False),
        ({"ok": False, "error_code": 92, "job_sent": True}, False),
        ({"ok": False, "error_code": 92, "job_status": "ERROR_ECU_REJECTED"}, False),
        ({"ok": False, "error_code": 92, "timed_out": True}, False),
        ({"ok": False, "error_code": 19, "execution_outcome": "NOT_SENT"}, False),
    ],
)
def test_only_a_missing_sgbd_or_job_allows_another_sgbd(reply: dict[str, Any], missing: bool) -> None:
    assert is_missing_sgbd_or_job({"sgbd": "bdc", "job": "STEUERN_RESET", **reply}) is missing


def test_refusal_needs_a_plain_statement() -> None:
    assert is_refused_before_send(STALE) and is_refused_before_send({"ok": False, "execution_outcome": "NOT_SENT"})
    guard = {"ok": False, "blocked_by_safety": True, "blocked_by_worker_guard": True, "error_code": "ERR_WORKER_DME_BLOCKED"}
    assert is_refused_before_send(guard) and not is_refused_before_send({**guard, "job_sent": True})
    for doubt in ({"execution_outcome": "API_ERROR"}, {"unresolved": True}, {"job_sent": True}, {"ok": True}):
        assert not is_refused_before_send({**STALE, **doubt})


# --- Procedures of several steps --------------------------------------------------------------------------------------


def _reboot(tmp_path: Path, answers: dict[str, Any], targets: list[str]) -> tuple[dict[str, Any], dict[str, Any], list[str]]:
    sent: list[str] = []

    def answer(sgbd: str, job: str) -> dict[str, Any]:
        sent.append(sgbd)
        reply = answers.get(sgbd, OKAY)
        if isinstance(reply, Exception):
            raise reply
        return reply

    live, audit = _run_tool(tmp_path, register_ista_live_tools, "ista_abl_session", answer, action="reboot_ecus", ecu_sgbds=targets)
    return live, audit, sent


@pytest.mark.parametrize(
    ("second", "state", "sent"),
    [
        (STALE, "PARTIAL", 2),
        (REJECTED, "PARTIAL", 3),
        (NO_ANSWER, "UNKNOWN", 2),
        ({"ok": False, "timed_out": True, "process_left_running": False, "tree_terminated": True}, "UNKNOWN", 2),
        (TimeoutError("no reply"), "UNKNOWN", 2),
    ],
)
def test_an_error_after_the_first_reset_is_neither_success_nor_not_sent(tmp_path: Path, second: Any, state: str, sent: int) -> None:
    live, audit, calls = _reboot(tmp_path, {"g_dsc": second}, ["g_kombi", "g_dsc", "g_cas"])
    assert live["ok"] is False and audit["operation_outcome"]["state"] == state, live
    assert len(calls) == sent
    if isinstance(second, Exception):
        assert live["unresolved_operation"]["completed_steps"] == ["g_kombi:STEUERGERAETE_RESET"]
    else:
        assert live["operation_outcome"] == audit["operation_outcome"] and "g_kombi" in live["completed_steps"]


def test_first_reset_refused_before_sending_is_not_sent(tmp_path: Path) -> None:
    live, audit, _calls = _reboot(tmp_path, {"g_kombi": STALE}, ["g_kombi", "g_dsc"])
    assert audit["operation_outcome"]["state"] == live["execution_outcome"] == "NOT_SENT"
    assert (live["attempted_targets"], live["unexecuted_targets"]) == ([], ["g_kombi", "g_dsc"])


def test_a_partly_failed_clear_is_partial(tmp_path: Path) -> None:
    replies = {("d_dsc", "FS_LOESCHEN"): REJECTED}
    live, audit = _run_tool(tmp_path, register_ediabas_tools, "ediabas_clear_faults", lambda sg, job: replies.get((sg, job), OKAY),
                            sgbd_list=["d_kombi", "d_dsc"])
    assert (live["ok"], live["completed_steps"], audit["operation_outcome"]["state"]) == (False, ["d_kombi"], "PARTIAL")


def _service_procedure() -> tuple[str, str, str]:
    from bmw_ai_bridge.presets import ALL_SERVICE_PROCEDURES

    for key, proc in ALL_SERVICE_PROCEDURES.items():
        if proc.get("mutating") and proc.get("fallback_grp") and not proc.get("allow_engine_running"):
            return key, str(proc["sgbd"]).lower(), str(proc["fallback_grp"]).lower()
    pytest.skip("no mutating service procedure with a fallback group")


@pytest.mark.parametrize(
    ("primary", "fallback", "used", "state"),
    [
        ({"ok": False, "error_code": 98, "error_text": "SYS-0008: JOB NOT FOUND", "execution_outcome": "NOT_SENT"}, OKAY, True, "CONFIRMED_OK"),
        ({"ok": False, "error_code": 98, "error_text": "SYS-0008: JOB NOT FOUND"}, OKAY, False, "UNKNOWN"),
        ({"ok": False, "error_code": 92, "error_text": "SYS-0002: X"}, STALE, True, "NOT_SENT"),
        ({"ok": False, "error_code": 92, "error_text": "SYS-0002: X"}, NO_ANSWER, True, "UNKNOWN"),
        (REJECTED, OKAY, False, "CONFIRMED_REJECTED"),
    ],
)
def test_service_procedure_uses_the_fallback_only_after_a_write_that_never_ran(
    tmp_path: Path, primary: dict[str, Any], fallback: dict[str, Any], used: bool, state: str
) -> None:
    key, first, second = _service_procedure()
    sent: list[str] = []
    live, audit = _run_tool(
        tmp_path, register_ista_live_tools, "ista_abl_session",
        lambda sg, _job: (sent.append(sg), primary if sg == first else fallback)[1], action="run_service_procedure", procedure_name=key,
    )
    assert sent == ([first, second] if used else [first])
    assert audit["operation_outcome"]["state"] == state, live
    assert live["ok"] is (state == "CONFIRMED_OK")


# --- Session close and exceptions -------------------------------------------------------------------------------------


def _close_raises() -> dict[str, Any]:
    raise RuntimeError("pipe closed")


@pytest.mark.parametrize("close", [lambda: dict(CLOSE_LOST), _close_raises], ids=["no answer", "exception"])
def test_uncertain_close_keeps_the_lock_beside_a_confirmed_write(tmp_path: Path, close: Any) -> None:
    net = SimpleNamespace(call=lambda *_a, **_k: {"ok": True}, ediabas_end=close)
    cfg, arbiter, safety, go = _guarded(tmp_path, lambda _c, _p, _g: {"job": "STEUERGERAETE_RESET", **OKAY}, ista_net=net)
    res = go()
    [plan] = safety.list_plans(include_finished=True)
    decided = res["operation_outcome"]
    assert res["ok"] is True and decided["state"] == plan["execution_outcome"] == "CONFIRMED_OK"
    assert (decided["session_close"], decided["keeps_bus_locked"]) == ("UNKNOWN", True)
    assert _live_audit(cfg)["operation_outcome"] == decided
    assert arbiter.get_unresolved_operation()["active"] is True and res["do_not_retry_vehicle_operation"] is True


def test_uncertain_close_does_not_turn_a_refusal_into_an_unknown_write(tmp_path: Path) -> None:
    net = SimpleNamespace(call=lambda *_a, **_k: {"ok": True}, ediabas_end=lambda: dict(CLOSE_LOST))
    cfg, arbiter, safety, go = _guarded(tmp_path, lambda _c, _p, _g: not_sent(STALE), ista_net=net)
    res = go()
    [plan] = safety.list_plans(include_finished=True)
    assert res["operation_outcome"]["state"] == plan["execution_outcome"] == _live_audit(cfg)["operation_outcome"]["state"] == "NOT_SENT"
    assert res["operation_outcome"]["keeps_bus_locked"] is True and arbiter.get_unresolved_operation()["active"] is True


def test_a_close_reported_by_the_tool_itself_is_latched(tmp_path: Path) -> None:
    _cfg, arbiter, _safety, go = _guarded(tmp_path, lambda _c, _p, _g: {"ok": True, "session_close": dict(CLOSE_LOST)})
    res = go()
    assert res["operation_outcome"]["state"] == "CONFIRMED_OK"
    assert arbiter.get_unresolved_operation()["operation"] == "ediabas:ediabas_end"


@pytest.mark.parametrize("error", [RuntimeError("pipe"), KeyboardInterrupt(), UnresolvedExecutionError("x", latch={"active": True, "error_code": "ERR_X"})])
def test_lock_plan_and_log_of_an_exception_share_one_decision(tmp_path: Path, error: BaseException) -> None:
    def live(_c: Any, _p: Any, _g: Any, steps: StepRecorder) -> dict[str, Any]:
        steps.run("g_kombi", "RESET", lambda: OKAY)
        raise error

    cfg, arbiter, safety, go = _guarded(tmp_path, with_step_record(live, bus_owner="ediabas"))
    with pytest.raises(type(error)):
        go()
    log, [plan] = _live_audit(cfg), safety.list_plans(include_finished=True)
    assert log["operation_outcome"]["state"] == log["execution_outcome"] == plan["execution_outcome"] == "UNKNOWN"
    assert (log["completed_steps_count"], log["operation_outcome"]["completed_steps"]) == (1, ["g_kombi:RESET"])
    if not isinstance(error, UnresolvedExecutionError):
        latch = arbiter.get_unresolved_operation()
        assert latch["error_code"] == log["error_code"] and "g_kombi:RESET" in latch["reason"]


@pytest.mark.parametrize("answered", [True, False])
def test_missing_worker_after_an_answered_step_is_not_called_not_sent(tmp_path: Path, answered: bool) -> None:
    def live(_c: Any, _p: Any, _g: Any, steps: StepRecorder) -> dict[str, Any]:
        if answered:
            steps.run("g_kombi", "RESET", lambda: REJECTED)
        return steps.run("g_dsc", "RESET", lambda: (_ for _ in ()).throw(WorkerNotStartedError("gone")))

    _cfg, arbiter, _safety, go = _guarded(tmp_path, with_step_record(live, bus_owner="ediabas"))
    if answered:
        with pytest.raises(WorkerNotStartedError):
            go()
        assert arbiter.get_unresolved_operation()["active"] is True
    else:
        assert go()["operation_outcome"]["state"] == "NOT_SENT" and arbiter.get_unresolved_operation() is None


def test_abl_missing_in_the_report_is_unknown_in_the_reply() -> None:
    run = {"ok": True, "exit_code": 0, "ta_process_launched": True, "execution_confirmed": True,
           "pre_snapshot_complete": True, "post_snapshot_complete": True}
    fields = oo.classify_test_automation_outcome(run, abl_proof={"abl_executed": False, "reason": "other module"}).reply_fields()
    assert (fields["ok"], fields["execution_outcome"], fields["error_code"]) == (False, "UNKNOWN", "ERR_ABL_EXECUTION_UNPROVEN")
    assert fields["unresolved"] is True and fields["do_not_retry_vehicle_operation"] is True


def test_guarded_run_with_a_success_that_was_never_sent_locks_the_bus(tmp_path: Path) -> None:
    _cfg, arbiter, _safety, go = _guarded(tmp_path, lambda _c, _p, _g: {"ok": True, "execution_outcome": "NOT_SENT"}, spec=_spec())
    assert go()["ok"] is False and arbiter.get_unresolved_operation()["active"] is True


def test_read_only_call_keeps_a_raised_close_as_a_plain_error(tmp_path: Path) -> None:
    net = SimpleNamespace(call=lambda *_a, **_k: {"ok": True}, ediabas_end=_close_raises)
    _cfg, arbiter, _safety, orch, _ctx, _mcp = _make_stack(tmp_path, ista_net=net)
    _seed_fresh_ctx(arbiter)
    res = orch.execute_readonly(owner="ediabas", operation="read", vin=TEST_VIN, fn=lambda: {"ok": True})
    assert res["session_close"]["execution_state"] == "FAILED" and arbiter.get_unresolved_operation() is None


# --- Architecture -----------------------------------------------------------------------------------------------------

_STATES = {"UNKNOWN", "NOT_SENT", "CONFIRMED_OK", "CONFIRMED_REJECTED", "CONFIRMED_FAILED", "PARTIAL", "PARTIAL_STALE_ABORT"}
_SIGNS = {"process_left_running", "detach_worker", "unresolved", "tree_terminated", "timed_out", "execution_state", "execution_outcome",
          "job_sent", "ta_process_launched", "bus_latched_unresolved"}
# Every use that is left in tools/ and server_helpers/, with the reason why it decides nothing on its own.
_ALLOWED = {
    ("context.py", "_infer_vehicle_architecture"): "UNKNOWN is a vehicle architecture from presets.py",
    ("health_audit_tools.py", "vehicle_pre_purchase_audit"): "UNKNOWN is a vehicle architecture; the latch flag is only copied",
    ("ista_live_tools.py", "ista_vehicle_test"): "UNKNOWN is a vehicle architecture",
    ("svt_fa.py", "_resolve_esys_target"): "UNKNOWN is a vehicle architecture",
    ("svt_fa.py", "_tal_has_id_backup_step"): "UNKNOWN is the label of a TAL line without an ECU address",
    ("context.py", "release_ediabas_session_status"): "copies the latch flag into the audit record",
    ("health_audit_tools.py", "vehicle_health_report"): "copies the latch flag into the reply",
    ("backup_tool_helpers.py", "extract_session_close_audit_fields"): "copies the close state into the audit record",
    ("esys_security_tools.py", "esys_ecu_advanced"): "copies process facts of server_start into the audit record",
    ("ista_live_tools.py", "_reboot_live"): "copies timed_out of a reset that was already judged",
    ("ista_live_helpers.py", "_classify_mutating_ta_outcome"): "writes the state decided by classify_test_automation_outcome",
    ("ista_live_helpers.py", "_enforce_new_ta_report_artifact"): "withdraws a worker confirmation of a read-only run; never adds one",
}


def test_tools_and_helpers_make_no_outcome_decision_of_their_own() -> None:
    found: set[tuple[str, str]] = set()
    lines: list[str] = []

    def walk(node: ast.AST, owner: str, name: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            owner = node.name
        hit = isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in _STATES
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
            hit = isinstance(node.args[0], ast.Constant) and node.args[0].value in _SIGNS
        if isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            hit = isinstance(node.slice, ast.Constant) and node.slice.value in {"unresolved", "execution_state", "execution_outcome"}
        if hit:
            found.add((name, owner))
            lines.append(f"{name}:{getattr(node, 'lineno', 0)} in {owner}")
        for child in ast.iter_child_nodes(node):
            walk(child, owner, name)

    for folder in ("tools", "server_helpers"):
        for path in sorted((SRC / folder).glob("*.py")):
            walk(ast.parse(path.read_text(encoding="utf-8")), "", path.name)
    assert found - set(_ALLOWED) == set(), "decide this in operation_outcome.py, or explain it in _ALLOWED: " + "; ".join(lines)
    assert set(_ALLOWED) - found == set(), "these entries are no longer needed"


def test_the_pure_module_depends_on_no_higher_layer() -> None:
    tree = ast.parse((SRC / "operation_outcome.py").read_text(encoding="utf-8"))
    relative = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level}
    assert relative == {"mcp_helpers.ediabas_classifier"}  # the list of writing EDIABAS jobs, itself without imports of the bridge


def test_unknown_marks_are_complete() -> None:
    assert {"ok", "execution_state", "execution_outcome", "unresolved", "error_code", "error"} <= set(unknown_reply("x"))
