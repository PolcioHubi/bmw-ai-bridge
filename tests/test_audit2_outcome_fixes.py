"""Outcome bookkeeping: what was sent (D03), the reboot plan (D04), process data (D09), E-Sys logs (D10), late sends (A04)."""

from __future__ import annotations

import io
import json
import queue
import re
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients import _worker_ipc
from bmw_ai_bridge.clients._worker_ipc import requests_sent_count
from bmw_ai_bridge.clients.esys.client import EsysClient
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.orchestrator.post_exec import bus_guard_on_unresolved, latch_unresolved_result
from bmw_ai_bridge.tools import ediabas_tools
from bmw_ai_bridge.tools.ediabas_tools import register_ediabas_tools
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools
from tests.test_audit2_f1_p0_bus import TEST_VIN, _make_arbiter, _make_cfg, _make_stack, _seed_fresh_ctx
from tests.test_wave3_ipc_workers import _ResponsiveProc

IP = "169.254.1.1"
STALE = {"ok": False, "blocked_by_safety": True, "error_code": "ERR_TELEMETRY_STALE", "telemetry_failure_reason": "test"}
REJECTED = {"ok": False, "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "job_statuses": ["ERROR_ECU_CONDITIONS_NOT_CORRECT"],
            "execution_outcome": "CONFIRMED_REJECTED", "error_text": "ECU JOB_STATUS error: ERROR_ECU_CONDITIONS_NOT_CORRECT"}
OKAY = {"ok": True, "job_status": "OKAY", "job_statuses": ["OKAY"], "execution_outcome": "CONFIRMED_OK", "sets": [{"JOB_STATUS": "OKAY"}]}
ABSENT = {"ok": False, "error_code": 19, "ediabas_error_code": 19, "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT", "execution_outcome": "API_ERROR"}
LOST = {"ok": False, "error_code": 3, "error_text": "IFH-0003: DATATRANSMISSION TO INTERFACE DISTURBED", "execution_outcome": "API_ERROR"}


@pytest.fixture(autouse=True)
def _no_foreign_bmw_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    # The live gate asks external_bus_state(); an E-Sys JVM of another test run on this PC would block the live step.
    monkeypatch.setattr(VehicleBusArbiter, "external_bus_state", lambda *_a, **_k: {"state": "clear", "processes": [], "error": ""})


def _run_tool(tmp_path: Path, register: Any, tool: str, answer: Any, **kw: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """Dry run and live run of a tool; `answer(sgbd, job)` replies to every EDIABAS job. Returns the reply and its audit record."""

    def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        if cmd != "ediabas_job":
            return {"ok": True}
        return {"sgbd": p["sgbd"], "job": p["job"], **answer(str(p["sgbd"]).lower(), str(p["job"]))}

    net = SimpleNamespace(call=call, ediabas_end=lambda: {"ok": True, "not_running": True})
    _cfg, arbiter, safety, _orch, ctx, mcp = _make_stack(tmp_path, ista_net=net)
    _seed_fresh_ctx(arbiter)
    audits: list[dict[str, Any]] = []
    write = safety.write_audit
    safety.write_audit = lambda ev, rec: (audits.append(rec), write(ev, rec))[1]  # type: ignore[method-assign]
    register(mcp, ctx)
    kw = {"vin": TEST_VIN, "interface": "ENET", "enet_ip": IP, "confirm_vehicle_stationary_pn_brake": True, **kw}
    dry = json.loads(mcp.tools[tool](dry_run=True, **kw))
    live = json.loads(mcp.tools[tool](dry_run=False, confirm_plan_hash=dry["plan_hash"], **kw))
    return live, [a for a in audits if a.get("phase") == "live"][-1]


# --- D03: clearing fault memories -------------------------------------------------------------------------------------


def _clear(tmp_path: Path, replies: dict[tuple[str, str], dict[str, Any]], info: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    return _run_tool(tmp_path, register_ediabas_tools, "ediabas_clear_faults", lambda sg, job: replies.get((sg, job), OKAY),
                     sgbd_list=["d_kombi", "d_dsc"], include_info_memory=info)


def _steps(live: dict[str, Any]) -> list[tuple[str, str, str, bool]]:
    return [(s["sgbd"], s["step"], s["outcome"], s["verified"]) for s in live["executed_steps"]]


def test_d03_a_refused_clear_was_sent(tmp_path: Path) -> None:
    live, audit = _clear(tmp_path, {("d_kombi", "FS_LOESCHEN"): REJECTED, ("d_dsc", "FS_LOESCHEN"): STALE})
    assert live["execution_outcome"] == audit["execution_outcome"] == "PARTIAL_STALE_ABORT", live
    assert live["do_not_retry_vehicle_operation"] is audit["do_not_retry_vehicle_operation"] is True
    assert _steps(live) == [("d_kombi", "FS_LOESCHEN", "CONFIRMED_REJECTED", False)]
    assert live["attempted_targets"] == ["d_kombi"] and live["unexecuted_targets"] == ["d_dsc"]
    assert audit["attempted_targets_count"] == 1 and live["pre_clear_snapshot_path"]


def test_d03_abort_between_fault_and_info_memory_lists_the_finished_step(tmp_path: Path) -> None:
    live, _audit = _clear(tmp_path, {("d_kombi", "IS_LOESCHEN"): STALE}, info=True)
    assert (live["execution_outcome"], live["do_not_retry_vehicle_operation"], live["partial_ok"]) == ("PARTIAL_STALE_ABORT", True, True), live
    assert _steps(live) == [("d_kombi", "FS_LOESCHEN", "CONFIRMED_OK", False)] and live["completed_steps"] == []


def test_d03_nothing_sent_stays_not_sent(tmp_path: Path) -> None:
    live, audit = _clear(tmp_path, {("d_kombi", "FS_LOESCHEN"): STALE})
    assert live["execution_outcome"] == audit["execution_outcome"] == "NOT_SENT"
    assert (live["do_not_retry_vehicle_operation"], live["executed_steps"], live["attempted_targets"]) == (False, [], [])


@pytest.mark.parametrize("fail_at", [1, 2])
def test_d03_snapshot_failure_tells_what_was_already_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fail_at: int) -> None:
    writes = {"n": 0}
    real = ediabas_tools.atomic_write_text_durable

    def write(path: Any, text: str, *a: Any, **k: Any) -> Any:
        if "pre_clear_dtc" in str(path):
            writes["n"] += 1
            if writes["n"] == fail_at:
                raise OSError("disk full")
        return real(path, text, *a, **k)

    monkeypatch.setattr(ediabas_tools, "atomic_write_text_durable", write)
    live, _audit = _clear(tmp_path, {("d_kombi", "FS_LOESCHEN"): REJECTED})
    assert live["error_code"] == "ERR_BACKUP_WRITE_FAILED"
    assert (live.get("execution_outcome") == "NOT_SENT") is (fail_at == 1)
    assert live["do_not_retry_vehicle_operation"] is (fail_at == 2)
    assert live["unexecuted_targets"] == (["d_kombi", "d_dsc"] if fail_at == 1 else ["d_dsc"])


def test_d03_complete_clear_lists_verified_steps(tmp_path: Path) -> None:
    live, _audit = _clear(tmp_path, {})
    assert live["ok"] is True, live
    assert _steps(live) == [("d_kombi", "FS_LOESCHEN", "CONFIRMED_OK", True), ("d_dsc", "FS_LOESCHEN", "CONFIRMED_OK", True)]


# --- D04: rebooting all ECUs ------------------------------------------------------------------------------------------


def _reboot(tmp_path: Path, idents: dict[str, dict[str, Any]]) -> tuple[dict[str, Any], list[str]]:
    resets: list[str] = []

    def answer(sgbd: str, job: str) -> dict[str, Any]:
        if job == "STEUERGERAETE_RESET":
            resets.append(sgbd)
            return OKAY
        return idents.get(sgbd, OKAY)

    return _run_tool(tmp_path, register_ista_live_tools, "ista_abl_session", answer, action="reboot_ecus", ecu_sgbds=["ALL"])[0], resets


BCP = {**OKAY, "sets": [{"VARIANTE": "BCP_SP21"}, {"JOB_STATUS": "OKAY"}]}
ZGW = {**OKAY, "sets": [{"VARIANTE": "ZGW_01"}, {"JOB_STATUS": "OKAY"}]}


@pytest.mark.parametrize(
    ("idents", "last", "skipped"),
    [
        ({"g_zgw": ABSENT}, ["g_cas"], ["g_zgw"]),
        ({"g_cas": ABSENT, "g_zgw": BCP}, ["g_zgw"], ["g_cas"]),
        ({}, ["g_cas", "g_zgw"], []),
    ],
)
def test_d04_known_gateway_is_reset_last(tmp_path: Path, idents: dict[str, Any], last: list[str], skipped: list[str]) -> None:
    live, resets = _reboot(tmp_path, idents)
    assert live["ok"] is True, live
    assert resets[-len(last):] == last and len(resets) == live["rebooted_ok"]
    assert "g_motor" not in resets and "g_motor" in live["excluded_dme_sgbds"]
    assert [r["sgbd"] for r in live["results"] if r.get("skipped")] == skipped


@pytest.mark.parametrize(
    ("idents", "code"),
    [
        ({"g_cas": ABSENT, "g_zgw": ABSENT}, "ERR_IDENT_FAILED"),
        ({"g_cas": ABSENT, "g_zgw": ZGW}, "ERR_IDENT_FAILED"),
        ({"g_cas": LOST}, "ERR_TRANSPORT_ERROR"),
        ({"g_zgw": LOST}, "ERR_TRANSPORT_ERROR"),
        ({"g_cas": ABSENT, "g_zgw": LOST}, "ERR_TRANSPORT_ERROR"),
        ({"g_cas": {"ok": False, "execution_outcome": "UNKNOWN", "process_left_running": True}}, "ERR_EXECUTION_STATE_UNKNOWN"),
    ],
)
def test_d04_unclear_gateway_starts_no_reset(tmp_path: Path, idents: dict[str, Any], code: str) -> None:
    live, resets = _reboot(tmp_path, idents)
    assert resets == [] and (live["ok"], live["error_code"], live["rebooted_ok"]) == (False, code, 0), live
    assert live["attempted_targets"] == [] and "g_kombi" in live["unexecuted_targets"]
    assert live["execution_outcome"] == ("UNKNOWN" if code == "ERR_EXECUTION_STATE_UNKNOWN" else "NOT_SENT")


def test_d04_a_later_failure_names_the_ecus_already_reset(tmp_path: Path) -> None:
    live, resets = _reboot(tmp_path, {"g_kombi": LOST})
    assert resets and live["attempted_targets"] == [r["sgbd"] for r in live["results"] if r.get("ok")] == resets
    assert live["do_not_retry_vehicle_operation"] is True and live.get("execution_outcome") != "NOT_SENT"


# --- D09: name and PID belong to one process --------------------------------------------------------------------------


@pytest.mark.parametrize("parent_exited", [True, False])
@pytest.mark.parametrize("how", ["timeout", "eof", "silent_exit"])
def test_d09_process_name_and_pid_are_a_pair(tmp_path: Path, parent_exited: bool, how: str) -> None:
    if how == "silent_exit" and not parent_exited:
        pytest.skip("this branch is reached only after the bridge has exited")
    client = IstaDotNetClient(_make_cfg(tmp_path))
    q: queue.Queue[str | None] = queue.Queue()
    if how == "eof":
        q.put(None)
    proc = MagicMock(pid=999_999_7, returncode=0)
    proc.poll.return_value = 0 if how == "silent_exit" else None

    def cleanup(**_kw: Any) -> dict[str, bool]:
        proc.poll.return_value = 0 if parent_exited else None
        return {"parent_exited": parent_exited, "tree_terminated": False, "tree_kill_confirmed": False}

    client._cleanup_handles = cleanup  # type: ignore[method-assign, assignment]
    client._ensure_started = lambda **_kw: (proc, q)  # type: ignore[method-assign]
    arbiter = _make_arbiter(tmp_path, name=f"d09_{how}_{parent_exited}")
    client.set_bus_guard(None, lambda cmd, params, res: bus_guard_on_unresolved(arbiter, "ista_net", cmd, params, res))
    res = client.call("ista_test_automation", {"config_json_path": str(tmp_path / "ro.json"), "dry_run": False}, timeout_s=0.05)
    assert (res["execution_state"], res["process_left_running"]) == ("UNKNOWN", True)
    expected = ("TestAutomation.exe", None) if parent_exited else ("BmwIstaBridge.exe", 9999997)
    assert (res["process_name"], res["pid"]) == expected, res
    assert (res["parent_process_name"], res["parent_pid"], res["child_process_name"], res["child_pid"]) == (
        "BmwIstaBridge.exe", 9999997, "TestAutomation.exe", None)
    latch = arbiter.get_unresolved_operation() or {}
    assert (latch["logical_process_name"], latch["pid"]) == expected


def test_d09_the_childs_own_report_keeps_its_pid(tmp_path: Path) -> None:
    arbiter = _make_arbiter(tmp_path, name="d09_two")
    hit = {"ok": False, "execution_state": "UNKNOWN", "process_name": "TestAutomation.exe", "pid": None}
    outer = {"ok": False, "pid": 9999997, "process_name": "BmwIstaBridge.exe"}
    latch_unresolved_result(arbiter, {**outer, "run": hit}, owner="ista_operation", operation="t")
    latch = arbiter.get_unresolved_operation() or {}
    assert (latch["logical_process_name"], latch["pid"]) == ("TestAutomation.exe", None)
    arbiter2 = _make_arbiter(tmp_path, name="d09_three")
    latch_unresolved_result(arbiter2, {**outer, "run": dict(hit, pid=9999998)}, owner="ista_operation", operation="t")
    assert (arbiter2.get_unresolved_operation() or {})["pid"] == 9999998


# --- D10 and A04: the E-Sys command line client -----------------------------------------------------------------------


class _Popen:
    """E-Sys.bat stand-in."""

    started: list[list[str]] = []
    hang = False
    dies_on_kill = True

    def __init__(self, args: list[str], **_kw: Any) -> None:
        type(self).started.append(args)
        self.pid, self.returncode, self.stdout, self.stderr = 9999001, (None if self.hang else 0), io.StringIO(""), io.StringIO("")

    def poll(self) -> int | None:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None:
            raise subprocess.TimeoutExpired("E-Sys.bat", timeout or 0)
        return self.returncode

    def communicate(self, timeout: float | None = None) -> tuple[str, str]:
        self.wait(timeout)
        return "", ""

    def terminate(self) -> None:
        if self.dies_on_kill:
            self.returncode = 1

    kill = terminate


@pytest.fixture
def esys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    cfg = _make_cfg(tmp_path)
    cfg.paths.esys_bat.write_text("", encoding="utf-8")
    monkeypatch.setattr(subprocess, "Popen", type("P", (_Popen,), {"started": []}))
    monkeypatch.setattr("bmw_ai_bridge.clients.esys.client._resolve_kill_process_tree", lambda: (lambda _pid: True))
    return EsysClient(cfg)


def _log(res: dict[str, Any]) -> dict[str, str]:
    head = Path(res["log_file"]).read_text(encoding="utf-8").split("\n\n")[0]
    return dict(line.split(": ", 1) for line in head.splitlines())


@pytest.mark.parametrize("server_pid", [None, 9999002])
def test_d10_server_timeout_log_and_reply_agree(esys: Any, server_pid: int | None) -> None:
    subprocess.Popen.hang = True  # type: ignore[attr-defined]
    if server_pid:
        esys._managed_server_proc = SimpleNamespace(pid=server_pid, poll=lambda: None)
    res = esys.run_batch(["-readsvt", "a", "b"], use_server=True, dry_run=False, timeout_s=0, mutating=False)
    log = _log(res)
    assert (res["execution_state"], res["process_left_running"], res["client_process_left_running"]) == ("UNKNOWN", True, False), res
    assert (res["client_pid"], res["server_pid"], res["server_process_state"]) == (9999001, server_pid, "RUNNING" if server_pid else "UNKNOWN")
    assert (log["COMMAND_STATE"], log["PROCESS_LEFT_RUNNING"]) == ("UNKNOWN", "True")
    assert log["CLIENT"].endswith("left_running=False") and log["SERVER"] == f"{res['server_process_state']} pid={server_pid}"
    assert "Batch Server" in log["REASON"]


def test_d10_plain_client_timeout_and_success(esys: Any) -> None:
    ok = esys.run_batch(["-readsvt", "a", "b"], dry_run=False, mutating=False)
    assert ok["ok"] is True and (_log(ok)["COMMAND_STATE"], _log(ok)["PROCESS_LEFT_RUNNING"], _log(ok)["SERVER"]) == ("FINISHED", "False", "NOT_USED pid=None")
    subprocess.Popen.hang = True  # type: ignore[attr-defined]
    ended = esys.run_batch(["-readsvt", "a", "b"], dry_run=False, timeout_s=0, mutating=False)
    assert ended["error_code"] == "ERR_WORKER_TIMEOUT" and _log(ended)["COMMAND_STATE"] == "FAILED"
    assert (_log(ended)["PROCESS_LEFT_RUNNING"], ended["client_process_left_running"]) == ("False", False)
    running = esys.run_batch(["-talexecution", "a"], dry_run=False, timeout_s=0, mutating=True)
    assert (running["execution_state"], _log(running)["COMMAND_STATE"]) == ("UNKNOWN", "UNKNOWN")
    assert running["client_process_left_running"] is True and _log(running)["CLIENT"].endswith("left_running=True")


@pytest.mark.parametrize("slow", [True, False])
def test_a04_esys_checks_the_measurements_after_opening_its_logs(esys: Any, monkeypatch: pytest.MonkeyPatch, slow: bool) -> None:
    fresh = {"yes": True}
    real_open = Path.open

    def slow_open(self: Path, *a: Any, **k: Any) -> Any:
        if slow and self.name.endswith(".stderr.log") and a[:1] == ("w",):
            fresh["yes"] = False  # opening the second log took longer than the measurements stay valid
        return real_open(self, *a, **k)

    monkeypatch.setattr(Path, "open", slow_open)
    sent = requests_sent_count()
    res = esys.run_batch(["-talexecution", "a"], dry_run=False, mutating=True, assert_fresh=lambda: None if fresh["yes"] else dict(STALE))
    if slow:
        assert (res["execution_outcome"], res["error_code"]) == ("NOT_SENT", "ERR_TELEMETRY_STALE")
        assert subprocess.Popen.started == [] and requests_sent_count() == sent  # type: ignore[attr-defined]
        assert not list(esys.cfg.paths.audit_dir.glob("*.std*.log"))
    else:
        assert len(subprocess.Popen.started) == 1 and requests_sent_count() == sent + 1  # type: ignore[attr-defined]


# --- A04: the two persistent workers ----------------------------------------------------------------------------------


def _worker_client(tmp_path: Path, kind: str) -> tuple[Any, _ResponsiveProc, Any]:
    proc = _ResponsiveProc(4242, id_key="id" if kind == "ista" else "_req_id")
    client: Any = (IstaDotNetClient if kind == "ista" else EsysJavaWorkerClient)(_make_cfg(tmp_path))
    client._ensure_started = lambda **_kw: (proc, proc.q)

    def send(assert_fresh: Any, *, timeout_s: float = 10.0) -> dict[str, Any]:
        if kind == "ista":
            return client.call("ediabas_job", {"sgbd": "bdc_g11", "job": "STEUERGERAETE_RESET"}, timeout_s=timeout_s, authorize_write=True, assert_fresh=assert_fresh)
        return client.call("live_reset_ecus", {"vin": TEST_VIN}, timeout_s=timeout_s, mutating=True, assert_fresh=assert_fresh)

    return client, proc, send


@pytest.mark.parametrize("kind", ["ista", "java"])
def test_a04_the_request_is_serialised_before_the_last_check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str) -> None:
    _client, proc, send = _worker_client(tmp_path, kind)
    order: list[str] = []
    real = json.dumps
    monkeypatch.setattr(json, "dumps", lambda *a, **k: (order.append("dumps"), real(*a, **k))[1])
    res = send(lambda: order.append("check"))
    assert res["ok"] is True and len(proc.commands_received) == 1
    assert order[order.index("dumps") + 1] == "check", order


@pytest.mark.parametrize("kind", ["ista", "java"])
@pytest.mark.parametrize("expires", [True, False])
def test_a04_a_late_writer_thread_sends_nothing_unchecked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, expires: bool) -> None:
    _client, proc, send = _worker_client(tmp_path, kind)
    monkeypatch.setattr(_worker_ipc, "MAX_SEND_START_DELAY_S", 0.05)
    state = {"fresh": True, "delays": 1}
    real_run = threading.Thread.run

    def late_run(self: threading.Thread) -> None:
        if "stdin-write" in self.name and state["delays"]:
            state["delays"] -= 1
            time.sleep(0.2)
            state["fresh"] = not expires
        real_run(self)

    monkeypatch.setattr(threading.Thread, "run", late_run)
    sent = requests_sent_count()
    res = send(lambda: None if state["fresh"] else dict(STALE))
    if expires:
        assert (res["execution_outcome"], res["error_code"]) == ("NOT_SENT", "ERR_TELEMETRY_STALE"), res
        assert proc.stdin.written == [] and requests_sent_count() == sent
    else:  # still fresh at the second check, so the same request leaves exactly once
        assert res["ok"] is True and len(proc.commands_received) == 1 and requests_sent_count() == sent + 1


@pytest.mark.parametrize("kind", ["ista", "java"])
def test_a04_a_write_that_began_stays_unknown(tmp_path: Path, kind: str) -> None:
    client, proc, send = _worker_client(tmp_path, kind)
    release = threading.Event()
    proc.stdin.write = lambda _data: release.wait(30)  # type: ignore[assignment, method-assign]
    client._cleanup_handles = lambda **_kw: {"parent_exited": False, "tree_terminated": False}
    real = _worker_ipc.GuardedStdinWrite.send
    try:
        _worker_ipc.GuardedStdinWrite.send = lambda self, _t: real(self, lambda: 0.2)  # type: ignore[method-assign]
        res = send(lambda: None)
    finally:
        _worker_ipc.GuardedStdinWrite.send = real  # type: ignore[method-assign]
        release.set()
    assert (res["ok"], res["execution_state"]) == (False, "UNKNOWN"), res


def test_a04_a_writer_that_never_ran_is_abandoned_for_good() -> None:
    written: list[int] = []
    gate = threading.Event()
    guard = _worker_ipc.GuardedStdinWrite(lambda: written.append(1), name="t")
    run = guard._run
    guard._run = lambda checked: (gate.wait(5), run(checked))[1]  # type: ignore[method-assign, func-returns-value]
    res = guard.send(lambda: 0.05)
    gate.set()
    assert guard.thread is not None
    guard.thread.join(5)
    assert res is not None and res["execution_outcome"] == "NOT_SENT" and written == []


def test_a04_no_sample_is_stamped_after_its_reply_in_these_tools() -> None:
    for name in ("ediabas_tools", "ista_live_tools"):
        text = (Path(ediabas_tools.__file__).parent / f"{name}.py").read_text(encoding="utf-8")
        assert not re.search(r"measured_mono\s*=\s*time\.monotonic", text)
