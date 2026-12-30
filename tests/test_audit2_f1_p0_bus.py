"""Wave 1B regression tests for Audit 2 findings #01, #02, #03, #04, #05, #15, #19, and #26.

All tests run strictly offline with synthetic fixtures, controllable monotonic clocks,
and isolated temporary directories.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import UnresolvedExecutionError, VehicleBusArbiter
from bmw_ai_bridge.arbiter.state_store import cleanup_deferred_stage_dirs, write_shared_state_file
from bmw_ai_bridge.clients.esys_java_client import EsysJavaWorkerClient
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec, LiveExecutionGrant, ResolvedExecutionContext
from bmw_ai_bridge.orchestrator.post_exec import bus_guard_on_unresolved
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.tools.backup_safety_tools import register_backup_safety_tools
from bmw_ai_bridge.tools.context import ServerContext
from bmw_ai_bridge.tools.ediabas_tools import register_ediabas_tools
from bmw_ai_bridge.tools.esys_fa_svt_tools import register_esys_fa_svt_tools
from bmw_ai_bridge.tools.esys_vcm_tal_tools import register_esys_vcm_tal_tools
from bmw_ai_bridge.tools.health_audit_tools import register_health_audit_tools
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools
from bmw_ai_bridge.tools.setup_tools import register_setup_tools


TEST_VIN = "WBA3A5C50CF256981"


class _FakeMcp:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **_kwargs: Any):
        def _dec(fn: Any) -> Any:
            self.tools[fn.__name__] = fn
            return fn

        return _dec


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.esys_home = tmp_path / "esys"
    cfg.paths.esys_data = tmp_path / "esys_data"
    cfg.paths.ista_home = tmp_path / "ista"
    for d in (
        cfg.paths.data_dir,
        cfg.paths.backups_dir,
        cfg.paths.exports_dir,
        cfg.paths.audit_dir,
        cfg.paths.psdzdata_dir,
        cfg.paths.esys_home,
        cfg.paths.ista_release_bin,
    ):
        d.mkdir(parents=True, exist_ok=True)
    cfg.safety.require_golden_backup_before_coding = False
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.telemetry_max_age_seconds = 15.0
    return cfg


def _make_arbiter(tmp_path: Path, name: str = "state") -> VehicleBusArbiter:
    return VehicleBusArbiter(
        state_file=tmp_path / f"{name}_bus_state.json",
        mutex_name=f"Local\\bmw_ai_bridge_test_{name}_{os.getpid()}_{time.time_ns()}",
    )


def _seed_fresh_ctx(arbiter: VehicleBusArbiter, *, now_mono: float | None = None, vin: str = TEST_VIN) -> None:
    t = time.monotonic() if now_mono is None else now_mono
    arbiter.record_vehicle_context(
        vin=vin,
        interface="ENET",
        target_ip="169.254.1.1",
        voltage_v=13.6,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        voltage_measured_mono=t,
        rpm_measured_mono=t,
        speed_measured_mono=t,
        gear_measured_mono=t,
        architecture="BN2020",
        has_egs=True,
        telemetry_source="live_ediabas",
    )


@pytest.fixture(autouse=True)
def _stub_external_bus(monkeypatch: pytest.MonkeyPatch) -> None:
    clear = lambda *_a, **_k: {"state": "clear", "processes": []}  # noqa: E731
    monkeypatch.setattr(VehicleBusArbiter, "detect_external_bus_holders", clear, raising=False)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.detect_external_bus_holders", clear, raising=False)


def _seed_golden_backup(safety: SafetyGate, cfg: BridgeConfig, vin: str = TEST_VIN) -> Path:
    from datetime import datetime, timezone

    from bmw_ai_bridge.safety.validators import sha256_file

    bdir = cfg.paths.backups_dir / vin / "20260101_000000_000000_seed"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_p = bdir / "FA.xml"
    svt_p = bdir / "SVT_ist.xml"
    fa_p.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?><fa><header><vinLong>{vin}</vinLong></header><standardFA><salapa>205</salapa></standardFA></fa>',
        encoding="utf-8",
    )
    svt_p.write_text(
        '<?xml version="1.0" encoding="UTF-8"?><svt><standardSVT><ecu><ID><diagAddress>10</diagAddress></ID><baseVariant>ZGM</baseVariant></ecu></standardSVT></svt>',
        encoding="utf-8",
    )
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": vin,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "ncd_count": 0,
        "files": {"fa_xml": str(fa_p), "svt_ist_xml": str(svt_p)},
        "sha256": {"fa_xml": sha256_file(fa_p), "svt_ist_xml": sha256_file(svt_p)},
    }
    safety.sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return bdir


def _make_stack(
    tmp_path: Path,
    *,
    ista_net: Any = None,
    esys_cli: Any = None,
    esys_java: Any = None,
    name: str = "stack",
) -> tuple[BridgeConfig, VehicleBusArbiter, SafetyGate, ExecutionOrchestrator, ServerContext, _FakeMcp]:
    cfg = _make_cfg(tmp_path)
    arbiter = _make_arbiter(tmp_path, name=name)
    safety = SafetyGate(cfg)
    if ista_net is None:
        ista_net = SimpleNamespace(call=lambda *_a, **_k: {"ok": True}, ediabas_end=lambda: {"ok": True, "not_running": True})
    if esys_cli is None:
        esys_cli = SimpleNamespace(
            run_batch=lambda *_a, **_k: {"ok": True},
            write_connection_config=lambda **_k: tmp_path / "data" / "exports" / "connection.properties",
            write_istufen_file=lambda **_k: tmp_path / "data" / "exports" / "istufen.txt",
        )
    if esys_java is None:
        esys_java = SimpleNamespace(call=lambda *_a, **_k: {"ok": True})
    ista_kb = SimpleNamespace(decode_vin_offline=lambda _v: {"type_code_info": {"chassis": "F30"}})
    orch = ExecutionOrchestrator(
        cfg=cfg,
        safety=safety,
        arbiter=arbiter,
        ista_kb=ista_kb,  # type: ignore[arg-type]
        ista_net=ista_net,
        esys_cli=esys_cli,
        esys_java=esys_java,
    )
    ctx = ServerContext(cfg, orch)
    mcp = _FakeMcp()
    return cfg, arbiter, safety, orch, ctx, mcp


# ---------------------------------------------------------------------------
# #01 (P0) — Undocumented post-dispatch EDIABAS API errors
# ---------------------------------------------------------------------------


def test_01_ediabas_undocumented_api_error_latches_unknown_and_persists_reload(tmp_path: Path) -> None:
    cfg, arbiter, safety, orch, _ctx, _mcp = _make_stack(tmp_path, name="f01_unres")
    _seed_fresh_ctx(arbiter)

    spec = GuardedPlanSpec(
        audit_event="ediabas_run_job",
        op="ediabas_job",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_bdc_STEUERGERAETE_RESET",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.1",
        target_sgbd="bdc",
        target_job="STEUERGERAETE_RESET",
        confirm_vehicle_stationary_pn_brake=True,
        require_rpm=True,
    )
    dry = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
    plan_hash = dry["plan_hash"]

    calls = 0

    def _live_undocumented_err(_c: Any, _p: Any, _g: LiveExecutionGrant) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        # Simulates legacy/undocumented post-dispatch API error (even if mislabeled CONFIRMED_REJECTED without JOB_STATUS)
        return {
            "ok": False,
            "api_ok": False,
            "execution_outcome": "CONFIRMED_REJECTED",
            "ediabas_error_code": 19,
            "error_code": 19,
            "error_text": "IFH-0009: NO RESPONSE FROM CONTROLUNIT",
            "sgbd": "bdc",
            "job": "STEUERGERAETE_RESET",
        }

    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=plan_hash,
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=_live_undocumented_err,
    )
    assert calls == 1, "Must NEVER auto-retry mutating EDIABAS job"
    assert res["ok"] is False
    assert res["execution_state"] == "UNKNOWN"
    assert res["execution_outcome"] == "UNKNOWN"
    assert res["unresolved"] is True
    assert res["ediabas_error_code"] == 19
    assert res["do_not_retry_vehicle_operation"] is True
    assert res["bus_latched_unresolved"] is True

    # Reload a brand-new arbiter from the same on-disk state file -> latch MUST persist!
    reloaded = VehicleBusArbiter(
        state_file=arbiter._state_file,
        mutex_name=arbiter._mutex_name,
    )
    unres_disk = reloaded.get_unresolved_operation()
    assert unres_disk is not None and unres_disk.get("active") is True


@pytest.mark.parametrize(
    ("payload", "expected_ok"),
    [
        (
            {
                "ok": False,
                "execution_outcome": "CONFIRMED_REJECTED",
                "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT",
                "error": "ECU rejected conditions",
                "sgbd": "bdc",
                "job": "STEUERGERAETE_RESET",
            },
            False,
        ),
        (
            {
                "ok": False,
                "execution_outcome": "NOT_SENT",
                "error_code": 92,
                "error_text": "SYS-0002: ECU OBJECT FILE NOT FOUND",
                "sgbd": "bdc",
                "job": "STEUERGERAETE_RESET",
            },
            False,
        ),
        (
            {
                "ok": True,
                "execution_outcome": "CONFIRMED_OK",
                "job_status": "OKAY",
                "sgbd": "bdc",
                "job": "STEUERGERAETE_RESET",
            },
            True,
        ),
    ],
)
def test_01_documented_rejection_not_sent_and_ok_do_not_latch_unknown(
    tmp_path: Path, payload: dict[str, Any], expected_ok: bool
) -> None:
    _cfg, arbiter, _safety, orch, _ctx, _mcp = _make_stack(tmp_path, name=f"f01_{expected_ok}_{payload.get('execution_outcome')}")
    _seed_fresh_ctx(arbiter)

    spec = GuardedPlanSpec(
        audit_event="ediabas_run_job",
        op="ediabas_job",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_bdc_STEUERGERAETE_RESET",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.1",
        target_sgbd="bdc",
        target_job="STEUERGERAETE_RESET",
        confirm_vehicle_stationary_pn_brake=True,
        require_rpm=True,
    )
    dry = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})
    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=dry["plan_hash"],
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=lambda _c, _p, _g: dict(payload),
    )
    assert res["ok"] is expected_ok, res
    assert res.get("execution_state") != "UNKNOWN"
    assert res.get("unresolved") is not True
    assert arbiter.get_unresolved_operation() is None


# ---------------------------------------------------------------------------
# #02 (P0) — Freshness across all sequences
# ---------------------------------------------------------------------------


def test_02_reboot_ecus_stale_after_init_and_between_targets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    sent_resets: list[str] = []

    def _fake_ista_call(cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            now[0] += 20.0  # Telemetry expires during worker/EDIABAS init!
            return {"ok": True}
        if cmd == "ediabas_job" and p.get("job") == "STEUERGERAETE_RESET":
            af = kwargs.get("assert_fresh")
            if callable(af):
                st = af()
                if st is not None:
                    return dict(st)
            sent_resets.append(str(p.get("sgbd")))
            return {"ok": True, "job_status": "OKAY"}
        return {"ok": True}

    ista_net = SimpleNamespace(call=_fake_ista_call, ediabas_end=lambda: {"ok": True, "not_running": True})
    _cfg, arbiter, _safety, _orch, ctx, mcp = _make_stack(tmp_path, ista_net=ista_net, name="f02_rb_init")
    register_ista_live_tools(mcp, ctx)
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    orig_v_ts = arbiter._last_vehicle["voltage_updated_mono"]

    tool = mcp.tools["ista_abl_session"]
    dry = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["bdc", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=True)
    )
    assert dry["ok"] is True
    live = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["bdc", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry["plan_hash"])
    )
    assert live["ok"] is False
    assert live["error_code"] == "ERR_TELEMETRY_STALE"
    assert live["execution_outcome"] == "NOT_SENT"
    assert live["completed_steps"] == []
    assert live["unexecuted_targets"] == ["kombi", "bdc"]
    assert sent_resets == []
    assert arbiter._last_vehicle["voltage_updated_mono"] == orig_v_ts, "Original timestamp must NEVER be refreshed without a new measurement"

    # Case B: Fresh during init & target 1 ("bdc"), expires between target 1 and target 2 ("kombi")
    now[0] = 2000.0
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    sent_resets.clear()

    def _fake_ista_call_between(cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        if cmd == "ediabas_job" and p.get("job") == "STEUERGERAETE_RESET":
            af = kwargs.get("assert_fresh")
            if callable(af):
                st = af()
                if st is not None:
                    return dict(st)
            sent_resets.append(str(p.get("sgbd")))
            now[0] += 20.0  # Expire right after first ECU reset!
            return {"ok": True, "job_status": "OKAY"}
        return {"ok": True}

    ista_net.call = _fake_ista_call_between
    dry2 = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["bdc", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=True)
    )
    live2 = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["bdc", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry2["plan_hash"])
    )
    assert live2["ok"] is False
    assert live2["error_code"] == "ERR_TELEMETRY_STALE"
    assert live2["partial_ok"] is True
    assert live2["execution_outcome"] != "NOT_SENT"
    assert live2["completed_steps"] == ["kombi"]
    assert live2["unexecuted_targets"] == ["bdc"]
    assert sent_resets == ["kombi"]


def test_02_reboot_ecus_all_stale_after_ident(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [3000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    sent_resets: list[str] = []

    def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kwargs: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "ediabas_init":
            return {"ok": True}
        if cmd == "ediabas_job" and p.get("job") == "IDENT":
            now[0] += 20.0  # Expire during IDENT before STEUERGERAETE_RESET!
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        if cmd == "ediabas_job" and p.get("job") == "STEUERGERAETE_RESET":
            sent_resets.append(str(p.get("sgbd")))
            return {"ok": True, "job_status": "OKAY"}
        return {"ok": True}

    ista_net = SimpleNamespace(call=_fake_call, ediabas_end=lambda: {"ok": True, "not_running": True})
    _cfg, arbiter, _safety, _orch, ctx, mcp = _make_stack(tmp_path, ista_net=ista_net, name="f02_ident")
    register_ista_live_tools(mcp, ctx)
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    tool = mcp.tools["ista_abl_session"]
    dry = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["ALL"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=True)
    )
    live = json.loads(
        tool(action="reboot_ecus", ecu_sgbds=["ALL"], vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry["plan_hash"])
    )
    assert live["ok"] is False
    assert live["error_code"] == "ERR_TELEMETRY_STALE"
    assert sent_resets == []


def test_02_ed_live_vcm_write_and_emergency_abort_semantics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    now = [4000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    ed_sent: list[str] = []

    def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        af = kwargs.get("assert_fresh")
        # Simulate worker startup delay expiring telemetry before stdin send
        now[0] += 20.0
        if callable(af):
            st = af()
            if st is not None:
                return dict(st)
        ed_sent.append(cmd)
        return {"ok": True, "job_status": "OKAY"}

    ista_net = SimpleNamespace(call=_fake_ista, ediabas_end=lambda: {"ok": True, "not_running": True})
    vcm_sent: list[list[str]] = []
    expire_conn_cfg = [False]

    def _slow_conn_cfg(**_k: Any) -> Path:
        if expire_conn_cfg[0]:
            now[0] += 20.0  # Expire during live connection.properties prep!
        p = tmp_path / "data" / "exports" / "connection.properties"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("target=ENET\n", encoding="utf-8")
        return p

    esys_cli = SimpleNamespace(
        run_batch=lambda args, **kw: (vcm_sent.append(list(args)) if not kw.get("dry_run") else None) or {"ok": True},
        write_connection_config=_slow_conn_cfg,
        write_istufen_file=lambda **_k: tmp_path / "data" / "exports" / "istufen.txt",
    )
    cfg, arbiter, safety, orch, ctx, mcp = _make_stack(tmp_path, ista_net=ista_net, esys_cli=esys_cli, name="f02_ed_vcm")
    _seed_golden_backup(safety, cfg, TEST_VIN)
    register_ediabas_tools(mcp, ctx)
    register_esys_vcm_tal_tools(mcp, ctx)

    # 1. ediabas_run_job mutating passes assert_fresh -> 0 sends when worker startup expires telemetry
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    ed_tool = mcp.tools["ediabas_run_job"]
    dry_ed = json.loads(
        ed_tool(sgbd="bdc", job="STEUERGERAETE_RESET", vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=True)
    )
    live_ed = json.loads(
        ed_tool(sgbd="bdc", job="STEUERGERAETE_RESET", vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry_ed["plan_hash"])
    )
    assert live_ed["ok"] is False
    assert live_ed["error_code"] == "ERR_TELEMETRY_STALE"
    assert ed_sent == []

    # 2. VCM write expires during prep -> 0 batch sends
    now[0] = 5000.0
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    fa_file = cfg.paths.exports_dir / "fa.xml"
    fa_file.write_text(f"<fa><vin>{TEST_VIN}</vin></fa>", encoding="utf-8")
    vcm_tool = mcp.tools["esys_read_vcm"]
    dry_vcm = json.loads(
        vcm_tool(mode="batch", vcm_target="WRITE_MASTER_ISTUFEN", istep_shipment="F020-16-07-500", istep_last="F020-16-07-500", istep_current="F020-23-07-500", vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", project="F020_23_07_500", vehicle_info="F020", confirm_vehicle_stationary_pn_brake=True, dry_run=True)
    )
    assert dry_vcm["ok"] is True, dry_vcm
    expire_conn_cfg[0] = True
    now[0] = 5000.0
    _seed_fresh_ctx(arbiter, now_mono=now[0])
    live_vcm = json.loads(
        vcm_tool(mode="batch", vcm_target="WRITE_MASTER_ISTUFEN", istep_shipment="F020-16-07-500", istep_last="F020-16-07-500", istep_current="F020-23-07-500", vin=TEST_VIN, interface="ENET", enet_ip="169.254.1.1", project="F020_23_07_500", vehicle_info="F020", confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry_vcm["plan_hash"])
    )
    assert live_vcm["ok"] is False
    assert live_vcm["error_code"] == "ERR_TELEMETRY_STALE"
    assert vcm_sent == []

    # 3. Emergency abort semantics stay separate (never blocked by stale telemetry!)
    now[0] += 999.0
    abort_spec = GuardedPlanSpec(
        audit_event="esys_server_abort_tal",
        op="server_abort_tal",
        risk="flash",
        bus_owner="esys",
        bus_operation="esys_server_abort_tal",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.1",
        confirm_vehicle_stationary_pn_brake=False,
        emergency_abort=True,
        require_rpm=False,
        require_measured_telemetry=False,
    )
    rctx = ResolvedExecutionContext(
        vin=TEST_VIN,
        voltage_v=13.6,
        rpm=0.0,
        enet_ip="169.254.1.1",
        interface="ENET",
        project="",
        vehicle_info="",
        drivetrain="",
        telemetry_verified=False,
        telemetry_source="",
    )
    assert orch.assert_telemetry_fresh_before_mutation(abort_spec, rctx) is None


# ---------------------------------------------------------------------------
# #03 (P1) — Durable fsync before os.replace
# ---------------------------------------------------------------------------


def test_03_fsync_error_on_start_gives_zero_sends_and_preserves_prior_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cfg, arbiter, _safety, orch, _ctx, _mcp = _make_stack(tmp_path, name="f03_start")
    _seed_fresh_ctx(arbiter)

    # Seed valid initial state on disk
    ok_init, _, _, _ = write_shared_state_file(
        arbiter._state_file, {"session_generation": 7, "in_flight_operation": None}, apply_acl=False
    )
    assert ok_init is True
    prior_bytes = arbiter._state_file.read_bytes()

    spec = GuardedPlanSpec(
        audit_event="ediabas_run_job",
        op="ediabas_job",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_bdc_RESET",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.1",
        target_sgbd="bdc",
        target_job="STEUERGERAETE_RESET",
        confirm_vehicle_stationary_pn_brake=True,
        require_rpm=True,
    )
    dry = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})

    def _boom_fsync(_fd: int) -> None:
        raise OSError("EIO: simulated fsync failure before os.replace")

    monkeypatch.setattr(os, "fsync", _boom_fsync)
    sends = 0

    def _live(_c: Any, _p: Any, _g: LiveExecutionGrant) -> dict[str, Any]:
        nonlocal sends
        sends += 1
        return {"ok": True}

    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=dry["plan_hash"],
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=_live,
    )
    assert sends == 0, "fsync failure on begin_in_flight_operation MUST cause 0 vehicle sends"
    assert res["ok"] is False
    assert res["error_code"] == "ERR_BUS_STATE_UNWRITABLE"
    assert arbiter._state_file.read_bytes() == prior_bytes, "Previous on-disk state file must be preserved untouched"


def test_03_fsync_error_on_finish_preserves_ecu_result_and_retains_lock_no_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _cfg, arbiter, _safety, orch, _ctx, _mcp = _make_stack(tmp_path, name="f03_finish")
    _seed_fresh_ctx(arbiter)

    spec = GuardedPlanSpec(
        audit_event="ediabas_run_job",
        op="ediabas_job",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_bdc_RESET",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip="169.254.1.1",
        target_sgbd="bdc",
        target_job="STEUERGERAETE_RESET",
        confirm_vehicle_stationary_pn_brake=True,
        require_rpm=True,
    )
    dry = orch.execute_guarded(spec, dry_run=True, dry_run_fn=lambda _c, _p: {"ok": True}, live_fn=lambda _c, _p, _g: {"ok": True})

    real_fsync = os.fsync
    fail_fsync = [False]

    def _cond_fsync(fd: int) -> None:
        if fail_fsync[0]:
            raise OSError("EIO: simulated fsync failure on clear_in_flight")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _cond_fsync)
    sends = 0

    def _live(_c: Any, _p: Any, _g: LiveExecutionGrant) -> dict[str, Any]:
        nonlocal sends
        sends += 1
        fail_fsync[0] = True  # Fail fsync only when clearing in_flight after ECU succeeds!
        return {"ok": True, "job_status": "OKAY"}

    res = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=dry["plan_hash"],
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=_live,
    )
    assert sends == 1, "Must NOT retry vehicle operation on finish fsync failure"
    assert res["ok"] is False
    assert res["ecu_operation_ok"] is True
    assert res["ecu_outcome"] == "RESOLVED_OK"
    assert res["arbiter_state_persisted"] is False
    assert res["arbiter_clear_failed"] is True
    assert res["bus_lock_retained"] is True
    assert res["do_not_retry_vehicle_operation"] is True
    # Prior file on disk MUST still contain active in_flight_operation (not replaced!)
    on_disk = json.loads(arbiter._state_file.read_text(encoding="utf-8"))
    assert isinstance(on_disk.get("in_flight_operation"), dict)
    assert on_disk["in_flight_operation"].get("active") is True


# ---------------------------------------------------------------------------
# #04 (P1) — Retire idle worker channel on UNKNOWN (ENET & D-CAN)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("use_dcan", [False, True])
def test_04_retire_idle_worker_channel_on_unknown_exits_naturally_on_eof(
    tmp_path: Path, use_dcan: bool
) -> None:
    cfg = _make_cfg(tmp_path)
    arbiter = _make_arbiter(tmp_path, name=f"f04_{'dcan' if use_dcan else 'enet'}")
    client = IstaDotNetClient(cfg)
    client.set_bus_guard(
        lambda _c, _p: None,
        lambda c, p, r: bus_guard_on_unresolved(arbiter, "ista_net", c, p, r),
    )

    # Lightweight Python subprocess that mimics BmwIstaBridge.exe returning a complete UNKNOWN response
    # with worker_idle_after_unknown=True / process_left_running=False and then waiting on stdin EOF.
    worker_script = (
        "import json, sys\n"
        "line = sys.stdin.readline()\n"
        "req = json.loads(line)\n"
        "resp = {'id': req['id'], 'ok': False, 'execution_state': 'UNKNOWN', 'execution_outcome': 'UNKNOWN', "
        "'unresolved': True, 'worker_idle_after_unknown': True, 'process_left_running': False, 'error': 'lost status'}\n"
        "sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "sys.stdout.flush()\n"
        "sys.stdin.readline()\n"  # Blocks until Python closes stdin (EOF), then exits cleanly with code 0!
        "sys.exit(0)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-u", "-c", worker_script],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    import queue

    q: queue.Queue[str | None] = queue.Queue()
    det_ev = threading.Event()
    rt = threading.Thread(target=client._stdout_pump, args=(proc.stdout, q, det_ev), daemon=True)
    rt.start()
    if use_dcan:
        client._dcan_proc = proc
        client._dcan_stdout_q = q
        client._dcan_reader_thread = rt
        client._dcan_detach_ev = det_ev
    else:
        client._proc = proc
        client._stdout_q = q
        client._reader_thread = rt
        client._detach_ev = det_ev

    try:
        res = client.call(
            "ediabas_job",
            {"sgbd": "bdc", "job": "STEUERGERAETE_RESET", "interface": "STD:OBD" if use_dcan else "ENET"},
            timeout_s=10.0,
            use_dcan_worker=use_dcan,
        )
        assert res["ok"] is False
        assert res["execution_state"] == "UNKNOWN"
        assert res["worker_channel_retired"] is True
        assert res["pid"] == proc.pid
        # Exact channel must be retired from the client pool
        if use_dcan:
            assert client._dcan_proc is None
        else:
            assert client._proc is None
        # Process MUST exit naturally with code 0 due to stdin EOF (never force-killed!)
        rc = proc.wait(timeout=5.0)
        assert rc == 0
        # Arbiter lock MUST NOT be auto-cleared
        unres = arbiter.get_unresolved_operation()
        assert unres is not None and unres.get("active") is True
        assert unres.get("pid") == proc.pid
        # Operator confirmation still required to clear after process exited
        refused = arbiter.clear_unresolved_operation(operator_verified_ecu_state=False)
        assert refused["ok"] is False
        cleared = arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
        assert cleared["ok"] is True and cleared["cleared"] is True
    finally:
        if proc.poll() is None:
            proc.kill()
        client.close()


# ---------------------------------------------------------------------------
# #05 (P1) — Propagate Java connection_close_state="unknown"
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("primary_payload", "expected_primary_ok", "expected_primary_err"),
    [
        (
            {
                "ok": True,
                "vin": TEST_VIN,
                "connection_close_ok": False,
                "connection_close_state": "unknown",
                "connection_close_error": "IOException: connection reset during close()",
                "pid": 43210,
            },
            True,
            None,
        ),
        (
            {
                "ok": False,
                "error_code": "ERR_PSDZ_FAULT",
                "error": "NRC 0x22 conditionsNotCorrect",
                "connection_close_ok": False,
                "connection_close_state": "unknown",
                "connection_close_error": "SocketException: close() failed",
                "pid": 43211,
            },
            False,
            "NRC 0x22 conditionsNotCorrect",
        ),
    ],
)
def test_05_esys_java_connection_close_unknown_preserves_both_and_latches_arbiter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    primary_payload: dict[str, Any],
    expected_primary_ok: bool,
    expected_primary_err: str | None,
) -> None:
    cfg = _make_cfg(tmp_path)
    arbiter = _make_arbiter(tmp_path, name=f"f05_{expected_primary_ok}")
    client = EsysJavaWorkerClient(cfg)

    def _pre_guard(cmd: str, _params: dict[str, Any]) -> None:
        unres = arbiter.get_unresolved_operation()
        if unres is not None and unres.get("active"):
            raise UnresolvedExecutionError(f"Blocked '{cmd}' due to active unresolved latch")

    client.set_bus_guard(
        _pre_guard,
        lambda c, p, r: bus_guard_on_unresolved(arbiter, "esys_java", c, p, r),
    )
    monkeypatch.setattr(client, "_call_unlocked", lambda *_a, **_k: dict(primary_payload))

    res = client.call("live_read_vcm", {"vin": TEST_VIN})
    assert res["ok"] is False
    assert res["primary_ok"] is expected_primary_ok
    if expected_primary_err is not None:
        assert res["primary_error"] == expected_primary_err
        assert res["primary_error_code"] == "ERR_PSDZ_FAULT"
    assert res["connection_close_ok"] is False
    assert res["connection_close_state"] == "unknown"
    assert res["connection_close_error"] == primary_payload["connection_close_error"]
    assert res["bus_latched_unresolved"] is True
    assert arbiter.get_unresolved_operation() is not None

    # Subsequent live operation MUST wait / be blocked until connection state is resolved!
    with pytest.raises(UnresolvedExecutionError):
        client.call("live_read_vcm", {"vin": TEST_VIN})


# ---------------------------------------------------------------------------
# #15 (P1) — Uniform VCM partial-write reporting
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backup_mode", ["error", "unknown", "exception", "stale"])
def test_15_vcm_fa_partial_write_uniform_across_all_step2_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backup_mode: str
) -> None:
    now = [6000.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    # Minimal valid FA XML with header vinLong attribute and SALAPA element
    fa_src = tmp_path / "exports" / "FA_src.xml"
    fa_src.parent.mkdir(parents=True, exist_ok=True)
    fa_src.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<fa xmlns="http://bmw.com/2005/psdz.data.fa">\n'
        f'  <header vinLong="{TEST_VIN}"/>\n'
        '  <standardFA>\n'
        '    <salapa>205</salapa>\n'
        '  </standardFA>\n'
        '</fa>\n',
        encoding="utf-8",
    )
    master_calls = 0
    backup_calls = 0

    def _run_batch(args: list[str], **kw: Any) -> dict[str, Any]:
        nonlocal master_calls, backup_calls
        if kw.get("dry_run"):
            return {"ok": True, "dry_run": True, "cmd": args}
        if "-writeVcmMaster" in args:
            master_calls += 1
            if backup_mode == "stale":
                now[0] += 30.0  # Expire telemetry right after Master succeeds!
            return {"ok": True, "exit_code": 0}
        if "-writeVcmBackup" in args:
            backup_calls += 1
            if backup_mode == "error":
                return {"ok": False, "exit_code": 1, "error_code": "ERR_ESYS_FAILED", "error": "backup write rejected"}
            if backup_mode == "unknown":
                return {"ok": False, "execution_state": "UNKNOWN", "unresolved": True, "error": "backup timed out"}
            if backup_mode == "exception":
                raise RuntimeError("simulated pipe break during backup write")
        return {"ok": True}

    esys_cli = SimpleNamespace(
        run_batch=_run_batch,
        write_connection_config=lambda **_k: tmp_path / "exports" / "connection.properties",
    )
    esys_java = SimpleNamespace(
        call=lambda cmd, *_a, **_k: {"ok": True, "valid_b": True, "fp_error_b": None}
    )
    cfg, arbiter, safety, _orch, ctx, mcp = _make_stack(
        tmp_path, esys_cli=esys_cli, esys_java=esys_java, name=f"f15_{backup_mode}"
    )
    _seed_golden_backup(safety, cfg, TEST_VIN)
    register_esys_fa_svt_tools(mcp, ctx)
    _seed_fresh_ctx(arbiter, now_mono=now[0])

    fa_tool = mcp.tools["esys_fa_edit"]
    dry = json.loads(
        fa_tool(
            fa_xml_path=str(fa_src),
            add_salapa=["6NS"],
            validate_with_psdz=True,
            write_to_vcm=True,
            write_backup_too=True,
            vin=TEST_VIN,
            interface="ENET",
            enet_ip="169.254.1.1",
            project="F020_23_07_500",
            vehicle_info="F020",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert dry["ok"] is True, dry
    live = json.loads(
        fa_tool(
            fa_xml_path=str(fa_src),
            add_salapa=["6NS"],
            validate_with_psdz=True,
            write_to_vcm=True,
            write_backup_too=True,
            vin=TEST_VIN,
            interface="ENET",
            enet_ip="169.254.1.1",
            project="F020_23_07_500",
            vehicle_info="F020",
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=False,
            confirm_plan_hash=dry["plan_hash"],
        )
    )
    assert master_calls == 1, "Master must be executed exactly once"
    assert live["ok"] is False
    assert live["partial_ok"] is True
    assert live["completed_steps"] == ["vcm_write_master"]
    assert live["vcm_write_master"]["ok"] is True
    assert live["vcm_write_backup"]["ok"] is False
    assert "do not repeat vcm master" in str(live.get("error") or "").lower()
    if backup_mode == "stale":
        assert backup_calls == 0
        assert live["error_code"] == "ERR_TELEMETRY_STALE"
    elif backup_mode in ("unknown", "exception"):
        assert backup_calls == 1
        assert live["execution_state"] == "UNKNOWN"
        assert arbiter.get_unresolved_operation() is not None
    else:
        assert backup_calls == 1


# ---------------------------------------------------------------------------
# #19 (P1) — Defer NCD backup dir cleanup on UNKNOWN
# ---------------------------------------------------------------------------


def test_19_ncd_backup_unknown_defers_cleanup_and_excludes_from_discovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured_ncd_dir: list[Path] = []
    fake_pid = 55555

    def _fake_java_call(cmd: str, params: dict[str, Any] | None = None, **_k: Any) -> dict[str, Any]:
        p = params or {}
        if cmd == "live_read_vcm":
            svt_xml = (
                f'<?xml version="1.0" encoding="UTF-8"?>'
                f'<svt><standardSVT><ecu><ID><diagAddress>10</diagAddress></ID><baseVariant>ZGM</baseVariant></ecu></standardSVT></svt>'
            )
            return {
                "ok": True,
                "vin": TEST_VIN,
                "fa_xml": f'<?xml version="1.0" encoding="UTF-8"?><fa><vinLong>{TEST_VIN}</vinLong></fa>',
                "svt_xml": svt_xml,
                "ecu_svt_xml": svt_xml,
            }
        if cmd == "live_read_ncds":
            captured_ncd_dir.append(Path(str(p.get("out_dir"))))
            return {
                "ok": False,
                "execution_state": "UNKNOWN",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "process_left_running": True,
                "pid": fake_pid,
                "process_name": "java.exe",
                "error": "Timed out during live_read_ncds; JVM still writing",
            }
        return {"ok": True}

    esys_java = SimpleNamespace(call=_fake_java_call)
    cfg, arbiter, safety, _orch, ctx, mcp = _make_stack(tmp_path, esys_java=esys_java, name="f19_ncd")
    register_backup_safety_tools(mcp, ctx)

    snap_tool = mcp.tools["vehicle_snapshot_backup"]
    manage_tool = mcp.tools["vehicle_backups_manage"]

    res = json.loads(
        snap_tool(
            vin=TEST_VIN,
            interface="ENET",
            enet_ip="169.254.1.1",
            project="F020_23_07_500",
            vehicle_info="F020",
            include_ncds=True,
            include_dtc=False,
        )
    )
    assert res["ok"] is False
    assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
    assert res["cleanup_deferred"] is True
    unpub_dir = Path(res["unpublished_backup_dir"])
    assert unpub_dir.is_dir(), "Unpublished backup dir MUST NOT be deleted while JVM may still be writing"
    assert (unpub_dir / ".unpublished").is_file()

    # Simulate delayed JVM write AFTER UNKNOWN returned
    assert len(captured_ncd_dir) == 1
    (captured_ncd_dir[0] / "late_write.ncd").write_bytes(b"\x01\x02\x03")
    assert (captured_ncd_dir[0] / "late_write.ncd").is_file()

    # Must NEVER be selected as a ready backup or listed as an active backup
    assert safety.find_latest_backup(TEST_VIN) is None
    listed = json.loads(manage_tool(vin=TEST_VIN, action="list"))
    assert listed["ok"] is True
    assert listed["count"] == 0

    # cleanup_deferred_stage_dirs must refuse arbitrary directories!
    unrelated = tmp_path / "keep_me"
    unrelated.mkdir()
    cleanup_deferred_stage_dirs([str(unrelated)])
    assert unrelated.is_dir()

    # Once JVM exits and operator confirms, arbiter clears the lock and cleans up the deferred unpublished dir
    monkeypatch.setattr("bmw_ai_bridge.arbiter._is_pid_alive", lambda *_a, **_k: False)
    cleared = arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
    assert cleared["ok"] is True and cleared["cleared"] is True
    assert not unpub_dir.exists(), "Deferred unpublished dir should be cleaned up once JVM exit is confirmed"


# ---------------------------------------------------------------------------
# #26 (P2) — Dual-ECU RPM oldest timestamp
# ---------------------------------------------------------------------------


def test_26_dual_dme_rpm_oldest_timestamp_and_conflict_handling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [100.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    # Direct arbiter test: Bank 1 at t=100.0, Bank 2 at t=110.0 -> effective timestamp is 100.0 (oldest)
    now[0] = 110.0
    arbiter = _make_arbiter(tmp_path, name="f26_direct")
    arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip="169.254.1.1",
        voltage_v=13.5,
        rpm=0.0,
        voltage_measured_mono=110.0,
        rpm_measured_mono=110.0,
        rpm_bank1_measured_mono=100.0,
        rpm_bank2_measured_mono=110.0,
        telemetry_source="live_ediabas",
    )
    assert arbiter._last_vehicle["rpm_updated_mono"] == 100.0
    # At t=116.0 with rpm_max_age_s=15.0, Bank 1 is 16s old -> RPM MUST be expired even though Bank 2 is only 6s old!
    now[0] = 116.0
    fresh = arbiter.get_fresh_context(vin=TEST_VIN, voltage_max_age_s=15.0, rpm_max_age_s=15.0)
    assert "rpm" not in fresh
    assert fresh.get("voltage_v") == 13.5

    # End-to-end vehicle_connect test across dual-DME cases
    def _run_connect_case(rpm1: float | None, rpm2: float | None, *, delay_s: float = 10.0) -> tuple[dict[str, Any], VehicleBusArbiter]:
        now[0] = 500.0

        def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_k: Any) -> dict[str, Any]:
            p = params or {}
            sg = str(p.get("sgbd") or "").lower()
            job = str(p.get("job") or "").upper()
            if cmd == "ediabas_init":
                return {"ok": True}
            if sg == "f01" and job == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VIN": TEST_VIN}]}
            if sg == "g_zgm" and job == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "zgm_01", "VIN": TEST_VIN}]}
            if sg == "g_zgm" and job == "STATUS_LESEN":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.4}]}
            if sg == "g_motor" and job == "IDENT":
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd172"}]}
            if sg == "g_motor" and job == "STATUS_LESEN":
                if rpm1 is None:
                    return {"ok": False, "error_text": "IFH-0009"}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": rpm1}]}
            if sg == "g_motor2" and job == "IDENT":
                now[0] += delay_s
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd172_2"}]}
            if sg == "g_motor2" and job == "STATUS_LESEN":
                if rpm2 is None:
                    return {"ok": False, "error_text": "IFH-0009"}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": rpm2}]}
            return {"ok": False, "error_text": "IFH-0009"}

        ista_net = SimpleNamespace(call=_fake_call, ediabas_end=lambda: {"ok": True, "not_running": True})
        _c, arb, _s, _o, ctx, mcp = _make_stack(tmp_path, ista_net=ista_net, name=f"f26_{rpm1}_{rpm2}")
        register_setup_tools(mcp, ctx)
        out = json.loads(mcp.tools["vehicle_connect"](interface="ENET", enet_ip="169.254.1.1"))
        return out, arb

    # Two zeros: oldest timestamp (500.0, NOT 510.0)
    out_zz, arb_zz = _run_connect_case(0.0, 0.0, delay_s=10.0)
    assert out_zz["rpm"] == 0.0
    assert arb_zz._last_vehicle["rpm_updated_mono"] == 500.0

    # Bank 1 higher than Bank 2: max value (900.0), oldest timestamp (500.0)
    out_hi, arb_hi = _run_connect_case(900.0, 850.0, delay_s=10.0)
    assert out_hi["rpm"] == 900.0
    assert arb_hi._last_vehicle["rpm_updated_mono"] == 500.0

    # Contradictory (0 vs running): fail-closed rpm=None
    out_conf, arb_conf = _run_connect_case(0.0, 800.0, delay_s=10.0)
    assert out_conf["rpm"] is None
    assert "rpm" not in arb_conf._last_vehicle

    # Missing Bank 2 when Bank 1 is 0: fail-closed rpm=None
    out_miss2, arb_miss2 = _run_connect_case(0.0, None, delay_s=10.0)
    assert out_miss2["rpm"] is None
    assert "rpm" not in arb_miss2._last_vehicle

    # Missing Bank 1 when Bank 2 is running (850.0): uses Bank 2 timestamp (510.0)
    out_miss1, arb_miss1 = _run_connect_case(None, 850.0, delay_s=10.0)
    assert out_miss1["rpm"] == 850.0
    assert arb_miss1._last_vehicle["rpm_updated_mono"] == 510.0

    # Verify health_audit_tools dual-DME path also uses oldest timestamp
    now[0] = 700.0

    def _fake_hr_call(cmd: str, params: dict[str, Any] | None = None, **_k: Any) -> dict[str, Any]:
        p = params or {}
        sg = str(p.get("sgbd") or "").lower()
        job = str(p.get("job") or "").upper()
        if cmd == "ediabas_init":
            return {"ok": True}
        if sg == "g_zgm" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "zgm_01", "VIN": TEST_VIN}]}
        if sg == "g_zgm" and job == "STATUS_LESEN":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_KLEMME_30_WERT": 13.5}]}
        if sg == "g_motor" and job == "IDENT":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd172", "VIN": TEST_VIN}]}
        if sg == "g_motor" and job == "STATUS_LESEN":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if sg == "g_motor2" and job == "IDENT":
            now[0] += 8.0
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "mevd172_2", "VIN": TEST_VIN}]}
        if sg == "g_motor2" and job == "STATUS_LESEN":
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_MOTORDREHZAHL_WERT": 0.0}]}
        if job in ("FS_LESEN", "IS_LESEN"):
            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        return {"ok": False, "error_text": "IFH-0009"}

    ista_hr = SimpleNamespace(call=_fake_hr_call, ediabas_end=lambda: {"ok": True, "not_running": True})
    _c_hr, arb_hr, _s_hr, _o_hr, ctx_hr, mcp_hr = _make_stack(tmp_path, ista_net=ista_hr, name="f26_hr")
    register_health_audit_tools(mcp_hr, ctx_hr)
    hr_out = json.loads(
        mcp_hr.tools["vehicle_health_report"](
            interface="ENET",
            enet_ip="169.254.1.1",
            vin_hint=TEST_VIN,
            include_psdz_ecu_health=False,
        )
    )
    assert hr_out["rpm"] == 0.0
    assert arb_hr._last_vehicle["rpm_updated_mono"] == 700.0
