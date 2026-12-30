"""An operation that provably never left the computer must not latch the bus, and a doubtful one still must."""

from __future__ import annotations

import json
import struct
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.clients._worker_ipc import WorkerNotStartedError, note_request_sent
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista_client import IstaDotNetClient
from bmw_ai_bridge.orchestrator import GuardedPlanSpec
from bmw_ai_bridge.tools.esys_vcm_tal_tools import register_esys_vcm_tal_tools
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools
from tests.test_audit2_f1_p0_bus import TEST_VIN, _make_stack, _seed_fresh_ctx
from tests.test_wave3_dotnet_worker import _B10_HARNESS_CS, _compile_cs, _find_csc, _require_worker_exe

IP = "169.254.1.1"


# --- W2: a mistyped SGBD or job name, checked in the built worker -----------------------------------------------------

_MAIN = r"""
    private static int Main(string[] argv)
    {
        Console.OutputEncoding = new System.Text.UTF8Encoding(false);
        _stateMode = 1;
        _code = int.Parse(argv[3]);
        _text = argv[4];
        var b = CreateSeededBridge(argv[0]);
        Dictionary<string, object> r;
        try { r = b.RunJob(argv[1], argv[2], "", "", "ENET", "169.254.1.10", 5000); }
        catch (UnresolvedEdiabasOperationException) { r = new Dictionary<string, object>(); r["execution_outcome"] = "UNKNOWN"; }
        r["api_job_calls"] = _apiJobCalls;
        Console.WriteLine(new JavaScriptSerializer().Serialize(r));
        return 0;
    }
}
"""


def _harness_source() -> str:
    src = _B10_HARNESS_CS[: _B10_HARNESS_CS.index("    private static int Main()")]
    for old, new in (
        ("CreateSeededBridge()", "CreateSeededBridge(string ecu)"),
        (r'@"C:\nonexistent\ecu"', "ecu"),
        ("FakeApiErrorCode(uint handle)\n    {\n        return 0;", "FakeApiErrorCode(uint handle)\n    {\n        return _code;"),
        (
            "FakeApiErrorText(uint handle, byte[] buf, int bufsize)\n    {\n",
            "FakeApiErrorText(uint handle, byte[] buf, int bufsize)\n    {\n        Encoding.ASCII.GetBytes(_text, 0, _text.Length, buf, 0);\n",
        ),
        ("    private static int _apiEndCalls = 0;", '    private static int _code = 0;\n    private static string _text = "";\n    private static int _apiEndCalls = 0;'),
    ):
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    return src + _MAIN


def _prg(*jobs: str) -> bytes:
    head = bytearray(0x94)
    struct.pack_into("<I", head, 0x88, 0x94)
    records = b"".join(bytes(b ^ 0xF7 for b in name.encode().ljust(64, b"\0")) + b"\0" * 4 for name in jobs)
    return bytes(head) + struct.pack("<I", len(jobs)) + records


@pytest.fixture(scope="module")
def worker_run(tmp_path_factory: pytest.TempPathFactory) -> Any:
    worker = _require_worker_exe()
    root = tmp_path_factory.mktemp("w2")
    ecu = root / "Ecu"
    ecu.mkdir()
    (ecu / "bdc_g11.prg").write_bytes(_prg("IDENT", "STEUERGERAETE_RESET"))
    (ecu / "broken.prg").write_bytes(b"not a BEST/2 file")
    (ecu / "g_zgw.grp").write_bytes(_prg("IDENTIFIKATION"))
    (root / "H.cs").write_text(_harness_source(), encoding="utf-8")
    _compile_cs(_find_csc(), root / "H.cs", root / "H.exe", extra_refs=[worker])
    (root / "BmwIstaBridge.exe").write_bytes(worker.read_bytes())

    def run(sgbd: str, job: str, code: int = 0, text: str = "", ecu_dir: Path = ecu) -> dict[str, Any]:
        proc = subprocess.run(
            [str(root / "H.exe"), str(ecu_dir), sgbd, job, str(code), text], capture_output=True, text=True, encoding="utf-8", timeout=30
        )
        assert proc.returncode == 0, proc.stdout + proc.stderr
        return json.loads(proc.stdout.strip())

    return run


@pytest.mark.parametrize(
    ("sgbd", "job", "code", "marker"),
    [("bdc_g1l", "STEUERGERAETE_RESET", 92, "SYS-0002"), ("bdc_g11", "STEUERGERAETE_RESTE", 98, "SYS-0008")],
)
def test_worker_refuses_a_mistyped_write_before_it_leaves(worker_run: Any, sgbd: str, job: str, code: int, marker: str) -> None:
    r = worker_run(sgbd, job)
    assert (r["ok"], r["execution_outcome"], r["error_code"], r["api_job_calls"]) == (False, "NOT_SENT", code, 0)
    assert marker in r["error_text"]


@pytest.mark.parametrize(("code", "text"), [(98, "SYS-0008: JOB NOT FOUND"), (92, "SYS-0002: ECU OBJECT FILE NOT FOUND")])
def test_worker_trusts_ediabas_that_a_group_never_ran_the_job(worker_run: Any, code: int, text: str) -> None:
    r = worker_run("g_zgw", "STEUERGERAETE_RESET", code, text)
    assert (r["execution_outcome"], r["ediabas_error_code"], r["api_job_calls"]) == ("NOT_SENT", code, 1)
    assert "execution_state" not in r


@pytest.mark.parametrize(
    ("sgbd", "job", "code", "text"),
    [
        ("g_zgw", "STEUERGERAETE_RESET", 19, "IFH-0009: NO RESPONSE FROM CONTROLUNIT"),
        ("g_zgw", "STEUERGERAETE_RESET", 98, "IFH-0009: NO RESPONSE FROM CONTROLUNIT"),
        ("bdc_g11", "steuergeraete_reset", 19, "IFH-0009: NO RESPONSE FROM CONTROLUNIT"),
        ("broken", "STEUERGERAETE_RESET", 19, "IFH-0009: NO RESPONSE FROM CONTROLUNIT"),
    ],
)
def test_worker_keeps_every_other_failed_write_unknown(worker_run: Any, sgbd: str, job: str, code: int, text: str) -> None:
    r = worker_run(sgbd, job, code, text)
    assert (r["execution_outcome"], r["api_job_calls"]) == ("UNKNOWN", 1)


def test_worker_draws_no_conclusion_without_the_sgbd_folder(worker_run: Any, tmp_path: Path) -> None:
    r = worker_run("bdc_g11", "STEUERGERAETE_RESET", 19, "IFH-0009: NO RESPONSE FROM CONTROLUNIT", ecu_dir=tmp_path / "missing")
    assert (r["execution_outcome"], r["api_job_calls"]) == ("UNKNOWN", 1)


# --- E4: a worker that is not installed ------------------------------------------------------------------------------


def _spec() -> GuardedPlanSpec:
    return GuardedPlanSpec(
        audit_event="ediabas_run_job", op="ediabas_job", risk="service_actuation", bus_owner="ediabas",
        bus_operation="ediabas_bdc_STEUERGERAETE_RESET", vin=TEST_VIN, interface="ENET", enet_ip=IP,
        target_sgbd="bdc", target_job="STEUERGERAETE_RESET", confirm_vehicle_stationary_pn_brake=True, require_rpm=True,
    )


def _live(tmp_path: Path, live_fn: Any) -> tuple[Any, Any]:
    _cfg, arbiter, _safety, orch, _ctx, _mcp = _make_stack(tmp_path)
    _seed_fresh_ctx(arbiter)
    plan = orch.execute_guarded(_spec(), dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=live_fn)["plan_hash"]
    return arbiter, lambda: orch.execute_guarded(
        _spec(), dry_run=False, confirm_plan_hash=plan, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=live_fn
    )


@pytest.mark.parametrize("client_cls", [IstaDotNetClient, EsysJavaWorkerClient])
def test_missing_worker_does_not_latch_the_bus(tmp_path: Path, client_cls: Any) -> None:
    cfg = _make_stack(tmp_path / "cfg")[0]
    cfg.workers.ista_dotnet_exe = tmp_path / "missing.exe"
    cfg.workers.esys_java_classes = tmp_path / "missing"
    client = client_cls(cfg)
    arbiter, run = _live(tmp_path, lambda _c, _p, _g: {"ok": bool(client._ensure_started())})
    res = run()
    assert (res["ok"], res["execution_outcome"], res["error_code"]) == (False, "NOT_SENT", "ERR_WORKER_NOT_STARTED")
    assert arbiter.get_unresolved_operation() is None


def _sent_then_missing(_c: Any, _p: Any, _g: Any) -> dict[str, Any]:
    note_request_sent()
    raise WorkerNotStartedError("gone")


def _other_missing_file(_c: Any, _p: Any, _g: Any) -> dict[str, Any]:
    raise FileNotFoundError("some other file")


@pytest.mark.parametrize("live_fn", [_sent_then_missing, _other_missing_file])
def test_anything_less_certain_still_latches_the_bus(tmp_path: Path, live_fn: Any) -> None:
    arbiter, run = _live(tmp_path, live_fn)
    with pytest.raises(FileNotFoundError):
        run()
    assert (arbiter.get_unresolved_operation() or {}).get("active") is True


# --- N2: g_cas and g_zgw exclude each other --------------------------------------------------------------------------


@pytest.mark.parametrize("zgw_answers", [True, False])
def test_reboot_all_skips_the_missing_gateway_only_when_the_other_one_answers(tmp_path: Path, zgw_answers: bool) -> None:
    def call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
        p = params or {}
        sgbd = str(p.get("sgbd") or "").lower()
        if cmd == "ediabas_job" and (sgbd == "g_cas" or (sgbd == "g_zgw" and not zgw_answers)):
            return {"ok": False, "sgbd": sgbd, "job": p.get("job"), "error_code": 19, "ediabas_error_code": 19,
                    "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT", "execution_outcome": "API_ERROR"}
        # g_zgw replaces g_cas only on a car with a BCP, so its IDENT has to name one
        return {"ok": True, "sgbd": sgbd, "job": p.get("job"), "job_status": "OKAY", "execution_outcome": "CONFIRMED_OK",
                "sets": [{"VARIANTE": "BCP_SP21" if sgbd == "g_zgw" else sgbd.upper()}, {"JOB_STATUS": "OKAY"}]}

    net = SimpleNamespace(call=call, ediabas_end=lambda: {"ok": True, "not_running": True})
    _cfg, arbiter, _safety, _orch, ctx, mcp = _make_stack(tmp_path, ista_net=net)
    _seed_fresh_ctx(arbiter)
    register_ista_live_tools(mcp, ctx)
    kw: dict[str, Any] = {"action": "reboot_ecus", "ecu_sgbds": ["ALL"], "vin": TEST_VIN, "interface": "ENET", "enet_ip": IP,
                          "confirm_vehicle_stationary_pn_brake": True}
    dry = json.loads(mcp.tools["ista_abl_session"](dry_run=True, **kw))
    assert dry.get("plan_hash"), dry
    live = json.loads(mcp.tools["ista_abl_session"](dry_run=False, confirm_plan_hash=dry["plan_hash"], **kw))
    by_sgbd = {r["sgbd"].lower(): r for r in live["results"]}
    if zgw_answers:
        assert by_sgbd["g_cas"]["reason"] == "optional_ecu_not_fitted", live
        assert by_sgbd["g_zgw"]["ok"] is True
    else:
        assert live["ok"] is False
        assert "skipped" not in by_sgbd.get("g_cas", {}), live


# --- N3: java mode reads only what the worker knows ------------------------------------------------------------------


@pytest.mark.parametrize("target", ["SVT_SMAC", "FP", "BACKUP_FA", "STATUS"])
def test_java_vcm_refuses_targets_it_would_have_answered_with_other_data(tmp_path: Path, target: str) -> None:
    calls: list[Any] = []
    java = SimpleNamespace(call=lambda *a, **k: calls.append(a) or {"ok": True})
    *_rest, ctx, mcp = _make_stack(tmp_path, esys_java=java)
    register_esys_vcm_tal_tools(mcp, ctx)
    res = json.loads(mcp.tools["esys_read_vcm"](vcm_target=target, mode="java", vin=TEST_VIN, enet_ip=IP))
    assert (res["ok"], res["error_code"]) == (False, "ERR_INVALID_INPUT")
    assert not calls
