"""Latches, audit records and scan errors must survive a second process, an exception, a refusal and a missed deadline."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import UnresolvedExecutionError, VehicleBusArbiter
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.diagnostics import EdiabasScanner
from bmw_ai_bridge.mcp_helpers import wrap_tool_errors
from bmw_ai_bridge.orchestrator import GuardedPlanSpec
from tests.test_audit2_f1_p0_bus import TEST_VIN, _make_stack, _seed_fresh_ctx
from tests.test_wave3_dotnet_worker import _require_worker_exe

IP = "169.254.1.1"

# --- S2: two processes, one failed write -----------------------------------------------------------------------------


def _pair(tmp_path: Path) -> tuple[VehicleBusArbiter, VehicleBusArbiter]:
    make = lambda: VehicleBusArbiter(state_file=tmp_path / "bus.json", mutex_name=f"Local\\bmw_s2_{tmp_path.name}")  # noqa: E731
    return make(), make()


def test_latch_of_another_process_survives_our_failed_write(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ours, other = _pair(tmp_path)
    with monkeypatch.context() as mp:
        mp.setattr("bmw_ai_bridge.arbiter.bus_arbiter.write_shared_state_file", lambda *_a, **_k: (False, False, "disk full", OSError("disk full")))
        assert ours.mark_unresolved_operation(operation="ours_1")["persisted"] is False
    assert other.mark_unresolved_operation(operation="other")["persisted"] is True
    assert ours.mark_unresolved_operation(operation="ours_2")["persisted"] is True
    on_disk = {e["operation"] for e in json.loads((tmp_path / "bus.json").read_text(encoding="utf-8"))["unresolved_operations"]}
    assert on_disk == {"ours_1", "other", "ours_2"}


# --- S3: two servers, one audit file ---------------------------------------------------------------------------------

_WRITER = """
import sys
from pathlib import Path
from types import SimpleNamespace
from bmw_ai_bridge.safety import SafetyGate
import threading
gate = SafetyGate.__new__(SafetyGate)
gate.cfg = SimpleNamespace(paths=SimpleNamespace(audit_dir=Path(sys.argv[1])))
gate._audit_lock = threading.Lock()
print("ready", flush=True); sys.stdin.readline()
for i in range(150):
    gate.write_audit("t", {"who": sys.argv[2], "i": i, "pad": "x" * 200})
"""


def test_no_audit_record_is_lost_between_two_processes(tmp_path: Path) -> None:
    procs = [
        subprocess.Popen([sys.executable, "-c", _WRITER, str(tmp_path), who], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        for who in ("a", "b", "c")
    ]
    for p in procs:
        assert p.stdout is not None and p.stdout.readline().strip() == "ready"
    for p in procs:
        assert p.stdin is not None
        p.stdin.write("go\n")
        p.stdin.flush()
    assert [p.wait(timeout=60) for p in procs] == [0, 0, 0]
    rows = [json.loads(ln)["payload"] for f in tmp_path.glob("audit_*.jsonl") for ln in f.read_text(encoding="utf-8").splitlines()]
    assert len({(r["who"], r["i"]) for r in rows}) == len(rows) == 450


# --- S4: out of time is not an ECU fault -----------------------------------------------------------------------------


@pytest.mark.parametrize("late_job", ["IDENT", "FS_LESEN", "FS_LESEN_DETAIL", "ediabas_lookup_dtc"])
def test_a_call_that_was_never_sent_is_reported_as_out_of_time(late_job: str) -> None:
    def call(cmd: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        job = (params or {}).get("job") or cmd
        if job == late_job:
            return {"ok": False, "error_code": "ERR_SCAN_BUDGET", "execution_outcome": "NOT_SENT"}
        row = {"JOB_STATUS": "OKAY", "VARIANTE": "BDC", "F_ORT_NR": "801C10", "F_ORT_TEXT": "x"}
        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, row]}

    s = EdiabasScanner(SimpleNamespace(call=call)).scan_ecus(
        ["g_cas"], interface="ENET", remote_host=IP, include_freeze_frames=True, decode_prg_dtcs=True, max_duration_s=100
    )
    assert s.budget_exceeded is True and s.dtc_scan_complete is False
    entries = json.dumps([e.__dict__ for e in s.ecus], default=str)
    assert "FS_LESEN failed" not in entries
    text = entries + " ".join(s.warnings)
    for wrong in ("enrichment failed", "Freeze frame read (FS_LESEN_DETAIL) failed", "returned ok=False"):
        assert wrong not in text
    if late_job == "FS_LESEN":
        assert s.ecus[0].dtc_read_error == "budget_exceeded"
    if late_job == "IDENT":
        assert s.ecus[0].extra["error"] == "budget_exceeded"


# --- W4: shortened catalogue answers say so --------------------------------------------------------------------------


def test_catalogue_says_when_it_was_cut(tmp_path: Path) -> None:
    cfg = _make_stack(tmp_path)[0]
    cfg.workers.ista_dotnet_exe = _require_worker_exe()
    client = IstaDotNetClient(cfg)
    try:
        cut = client.call("sgbd_catalog", {"query": "", "limit": 1})
        if not cut.get("ok"):
            pytest.skip("No ISTA Ecu folder on this computer")
        assert cut["truncated"] is True and cut["matched_count"] == cut["total_prg_count"] + cut["total_grp_count"]
        one = client.call("sgbd_catalog", {"query": cut["matches"][0]["file"], "limit": 500, "inspect_sgbd": "g_zgw", "job_limit": 1})
        assert one["truncated"] is False and one["matched_count"] == len(one["matches"])
        if one.get("inspected_ok"):
            assert one["jobs_truncated"] is (one["matched_jobs_count"] > 1)
        table = client.call("sgbd_inspect_table", {"sgbd": "bdc_body", "table_name": "FORTTEXTE", "limit": 1})
        if table.get("ok"):
            assert table["rows_truncated"] is (table["matched_rows"] > 1) and table["truncated"] is False
    finally:
        client.close()


# --- E2, E3, E5: guarded execution -----------------------------------------------------------------------------------


def _spec(**kw: Any) -> GuardedPlanSpec:
    return GuardedPlanSpec(
        audit_event="ediabas_run_job", op="ediabas_job", risk="service_actuation", bus_owner=kw.pop("bus_owner", "ediabas"),
        bus_operation="ediabas_bdc_RESET", vin=TEST_VIN, interface="ENET", enet_ip=IP, target_sgbd="bdc", target_job="STEUERGERAETE_RESET",
        confirm_vehicle_stationary_pn_brake=True, require_rpm=True, **kw,
    )


def _run(tmp_path: Path, live_fn: Any, *, ista_net: Any = None, spec: GuardedPlanSpec | None = None) -> tuple[Any, Any, Any, Any]:
    cfg, arbiter, safety, orch, _ctx, _mcp = _make_stack(tmp_path, ista_net=ista_net)
    _seed_fresh_ctx(arbiter)
    spec = spec or _spec()
    plan = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=live_fn)["plan_hash"]
    go = lambda: orch.execute_guarded(  # noqa: E731
        spec, dry_run=False, confirm_plan_hash=plan, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=live_fn
    )
    return cfg, arbiter, safety, go


def _live_audit(cfg: Any) -> dict[str, Any]:
    rows = [json.loads(ln)["payload"] for f in cfg.paths.audit_dir.glob("audit_*.jsonl") for ln in f.read_text(encoding="utf-8").splitlines()]
    return [r for r in rows if r.get("phase") == "live"][-1]


@pytest.mark.parametrize("error", [RuntimeError("worker died"), UnresolvedExecutionError("latched", latch={"active": True, "error_code": "ERR_X"})])
def test_audit_of_an_exception_says_unknown(tmp_path: Path, error: Exception) -> None:
    def live(_c: Any, _p: Any, _g: Any) -> Any:
        raise error

    cfg, _arbiter, _safety, go = _run(tmp_path, live)
    with pytest.raises(type(error)):
        go()
    rec = _live_audit(cfg)
    assert (rec["ok"], rec["execution_outcome"], rec["unresolved"], rec["do_not_retry_vehicle_operation"]) == (False, "UNKNOWN", True, True)


def test_lost_audit_record_of_an_exception_reaches_the_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def live(_c: Any, _p: Any, _g: Any) -> Any:
        monkeypatch.setattr(safety, "write_audit", lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk full")))
        raise RuntimeError("worker died")

    _cfg, _arbiter, safety, go = _run(tmp_path, live)
    res = json.loads(wrap_tool_errors(go)())
    assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN" and res["unresolved_operation"]["active"] is True
    assert res["audit_write_ok"] is False and "disk full" in res["audit_write_error"]


@pytest.mark.parametrize("reply", [{}, {"ok": None}, {"ok": "true"}, {"ok": 1}, {"status": "done"}])
def test_a_reply_without_a_verdict_latches_the_bus(tmp_path: Path, reply: dict[str, Any]) -> None:
    _cfg, arbiter, _safety, go = _run(tmp_path, lambda _c, _p, _g: dict(reply))
    res = go()
    assert (res["ok"], res["execution_outcome"], res["bus_latched_unresolved"]) == (False, "UNKNOWN", True)
    assert arbiter.get_unresolved_operation()["active"] is True


@pytest.mark.parametrize("reply", [{"execution_outcome": "NOT_SENT"}, {"blocked_by_safety": True}, {"ok": False, "error": "refused"}])
def test_a_proven_refusal_does_not_latch(tmp_path: Path, reply: dict[str, Any]) -> None:
    _cfg, arbiter, _safety, go = _run(tmp_path, lambda _c, _p, _g: dict(reply))
    assert go()["ok"] is False
    assert arbiter.get_unresolved_operation() is None


def _never(_c: Any, _p: Any, _g: Any) -> Any:
    raise AssertionError("must not be sent")


def test_refusal_shows_the_latch_left_by_closing_the_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    net = SimpleNamespace(
        call=lambda *_a, **_k: {"ok": True},
        ediabas_end=lambda: {"ok": False, "unresolved": True, "execution_state": "UNKNOWN", "error": "no answer"},
    )
    _cfg, arbiter, safety, go = _run(tmp_path, _never, ista_net=net)
    real = safety.verify_plan_hash
    monkeypatch.setattr(safety, "verify_plan_hash", lambda *a, **k: (False, "", "expired") if k.get("consume") else real(*a, **k))
    res = go()
    assert res["error_code"] == "ERR_PLAN_HASH_MISMATCH" and res["session_close_unresolved"] is True
    assert res["bus_latched_unresolved"] is True and res["unresolved_operation"]["active"] is True
    assert "refused and not sent" in res["session_close_warning"]
    assert arbiter.get_unresolved_operation()["active"] is True


def test_latch_left_by_handing_the_bus_over_is_named(tmp_path: Path) -> None:
    held: dict[str, Any] = {}
    net = SimpleNamespace(
        call=lambda *_a, **_k: {"ok": True}, ediabas_end=lambda: {"ok": True, "not_running": True},
        release_enet_session=lambda: held["arbiter"].mark_unresolved_operation(operation="shutdown", reason="worker survived"),
    )
    _cfg, arbiter, _safety, go = _run(tmp_path, _never, ista_net=net, spec=_spec(bus_owner="esys"))
    held["arbiter"] = arbiter
    res = go()
    assert res["ok"] is False and res["error_code"] == "ERR_BUS_CONFLICT"
    assert res["unresolved_operation"]["operation"] == "shutdown" and "not writable" not in res["error"]
