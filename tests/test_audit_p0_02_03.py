"""Offline regression tests for Audit P0-02, P0-03, and P0-04 (orchestrator side)."""

from __future__ import annotations

import io
import json
import queue
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig, PathsConfig, WorkersConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.safety.standstill import evaluate_standstill
from bmw_ai_bridge.tools.context import ServerContext
from bmw_ai_bridge.tools.ediabas_tools import register_ediabas_tools
from bmw_ai_bridge.tools.esys_fa_svt_tools import register_esys_fa_svt_tools
from bmw_ai_bridge.tools.ista_live_tools import register_ista_live_tools

TEST_VIN = "WBA11111111111111"
TEST_IP = "169.254.1.10"


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


class _DummyMCP:
    def __init__(self) -> None:
        self.tools: dict[str, Any] = {}

    def tool(self, **_kwargs: Any):
        def _dec(fn):
            self.tools[fn.__name__] = fn
            return fn
        return _dec


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    data_dir = tmp_path / "data"
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=tmp_path / "esys",
            psdz_home=tmp_path / "psdz",
            ista_home=tmp_path / "ista",
            ediabas_bin=tmp_path / "ediabas_bin",
            ediabas_ecu=tmp_path / "ediabas_ecu",
            ista_sqlitedbs=tmp_path / "sqlitedbs",
            ista_testmodules=tmp_path / "testmodules",
            java_home=tmp_path / "java",
            data_dir=data_dir,
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=tmp_path / "BmwIstaBridge.exe",
            esys_java_classes=tmp_path / "java_classes",
        ),
    )
    cfg.ensure_data_dirs()
    cfg.safety.bus_mutex_name = ""
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.block_writes_on_external_bus_holders = False
    cfg.safety.require_golden_backup = False
    cfg.safety.telemetry_max_age_seconds = 15.0
    return cfg


def _make_orch(tmp_path: Path, *, cfg: BridgeConfig | None = None) -> tuple[BridgeConfig, ExecutionOrchestrator]:
    cfg = cfg or _make_cfg(tmp_path)
    arb = VehicleBusArbiter(mutex_name="", state_file=Path(cfg.safety.bus_state_file))
    sg = SafetyGate(cfg)
    orch = ExecutionOrchestrator(cfg, arbiter=arb, safety=sg)
    return cfg, orch


def _seed_vehicle(
    arb: VehicleBusArbiter,
    *,
    voltage_v: float = 13.8,
    rpm: float = 0.0,
    speed_kmh: float | None = 0.0,
    gear: str | None = "P",
    gear_conflict: str = "",
    has_egs: bool | None = True,
) -> None:
    arb.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip=TEST_IP,
        voltage_v=voltage_v,
        rpm=rpm,
        vehicle_speed_kmh=speed_kmh,
        gear_position=gear or "",
        gear_conflict=gear_conflict or None,
        has_egs=has_egs,
        telemetry_source="live_ediabas",
    )


# =============================================================================
# P0-02: Unified standstill evaluation (SafetyGate + Orchestrator)
# =============================================================================


@pytest.mark.parametrize(
    ("speed", "expected_ok"),
    [
        (0.0, True),
        (0.1, False),
        (-0.1, False),
        (0.5, False),
    ],
)
def test_p0_02_exact_zero_speed_enforced_in_both_gate_and_orchestrator(
    tmp_path: Path,
    speed: float,
    expected_ok: bool,
) -> None:
    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=speed, gear="P", has_egs=True)

    spec = GuardedPlanSpec(
        audit_event="test_op",
        op="coding_op",
        risk="coding",
        bus_owner="esys",
        bus_operation="esys_coding",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        confirm_vehicle_stationary_pn_brake=True,
    )
    pf = orch.safety.evaluate_preflight(
        risk=spec.risk,
        vin=TEST_VIN,
        voltage_v=13.8,
        rpm=0.0,
        vehicle_speed_kmh=speed,
        gear_position="P",
        has_egs=True,
        confirm_vehicle_stationary_pn_brake=True,
        telemetry_verified=True,
        telemetry_source="live_ediabas",
        register_plan=False,
    )
    assert pf.passed is expected_ok

    ctx = orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)[0]
    plans_before = len(orch.safety._plans)
    stale = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
    assert (stale is None) is expected_ok
    if not expected_ok:
        assert stale is not None
        assert stale["error_code"] == "ERR_TELEMETRY_STALE"
        assert "vehicle_moving" in stale["telemetry_failure_reason"]
    # Re-running final check must never register a new plan
    assert len(orch.safety._plans) == plans_before


def test_p0_02_independent_expiry_of_gear_or_speed_after_preflight_cannot_be_bypassed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(5000.0)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.bus_arbiter.time.monotonic", clock)

    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=800.0, speed_kmh=0.0, gear="P", has_egs=True)

    spec_running = GuardedPlanSpec(
        audit_event="test_service",
        op="service_engine_running",
        risk="service_actuation",
        bus_owner="ista_operation",
        bus_operation="service_running",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        target_sgbd="dsc_g20",
        target_job="STEUERN_ENTLUEFTUNG",
        allow_engine_running=True,
        engine_running_rpm_window=(600.0, 1200.0),
        confirm_vehicle_stationary_pn_brake=True,
    )
    ctx_run, _, pf_run = orch._resolve_and_preflight_spec(spec_running, dry_run=False, voltage_v=None, rpm=None)
    assert pf_run.passed is True
    assert orch.assert_telemetry_fresh_before_mutation(spec_running, ctx_run) is None

    # Advance clock past 15s TTL, refresh ONLY voltage, RPM, and speed -> gear expires independently!
    clock.advance(20.0)
    orch.arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip=TEST_IP,
        voltage_v=13.8,
        rpm=800.0,
        vehicle_speed_kmh=0.0,
        has_egs=True,
        telemetry_source="live_ediabas",
    )
    stale_gear = orch.assert_telemetry_fresh_before_mutation(spec_running, ctx_run)
    assert stale_gear is not None
    assert stale_gear["error_code"] == "ERR_TELEMETRY_STALE"
    assert stale_gear["telemetry_failure_reason"] == "gear_position_expired_or_missing"

    # Now advance clock again and refresh ONLY voltage, RPM, and gear -> speed expires independently!
    clock.advance(20.0)
    orch.arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip=TEST_IP,
        voltage_v=13.8,
        rpm=800.0,
        gear_position="P",
        has_egs=True,
        telemetry_source="live_ediabas",
    )
    stale_speed = orch.assert_telemetry_fresh_before_mutation(spec_running, ctx_run)
    assert stale_speed is not None
    assert stale_speed["error_code"] == "ERR_TELEMETRY_STALE"
    assert stale_speed["telemetry_failure_reason"] == "vehicle_speed_expired_or_missing"

    # Same for standstill-critical service_actuation (engine OFF, DSC target) with confirm_vehicle_stationary_pn_brake=True
    spec_crit = GuardedPlanSpec(
        audit_event="test_dsc",
        op="service_dsc_bleed",
        risk="service_actuation",
        bus_owner="ista_operation",
        bus_operation="service_dsc",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        target_sgbd="dsc_g20",
        target_job="STEUERN_ENTLUEFTUNG",
        confirm_vehicle_stationary_pn_brake=True,
    )
    orch.arbiter.record_vehicle_context(
        vin=TEST_VIN,
        interface="ENET",
        target_ip=TEST_IP,
        voltage_v=13.8,
        rpm=0.0,
        gear_position="P",
        has_egs=True,
        telemetry_source="live_ediabas",
    )
    stale_crit_speed = orch.assert_telemetry_fresh_before_mutation(spec_crit, ctx_run)
    assert stale_crit_speed is not None
    assert stale_crit_speed["telemetry_failure_reason"] == "vehicle_speed_expired_or_missing"


def test_p0_02_gear_conflict_and_confirmed_no_egs_exception(tmp_path: Path) -> None:
    cfg, orch = _make_orch(tmp_path)
    spec = GuardedPlanSpec(
        audit_event="test_dsc",
        op="service_dsc",
        risk="service_actuation",
        bus_owner="ista_operation",
        bus_operation="service_dsc",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        target_sgbd="dsc_g20",
        target_job="STEUERN_ENTLUEFTUNG",
        confirm_vehicle_stationary_pn_brake=True,
    )

    # 1) Gear conflict blocks unconditionally even with confirm_vehicle_stationary_pn_brake=True and speed=0.0
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", gear_conflict="P vs D", has_egs=True)
    ctx, _, pf = orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    assert pf.passed is False
    stale = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
    assert stale is not None
    assert "gear_conflict" in stale["telemetry_failure_reason"]

    # 2) Confirmed has_egs=False (manual transmission / Motorrad / BEV) with exact 0.0 km/h + confirmation is preserved
    ev = evaluate_standstill(
        risk="service_actuation",
        vehicle_speed_kmh=0.0,
        gear_position="",
        gear_conflict=None,
        has_egs=False,
        confirm_vehicle_stationary_pn_brake=True,
        target_sgbd="dsc_g20",
        target_job="STEUERN_ENTLUEFTUNG",
        telemetry_verified=True,
        require_measured_telemetry=True,
    )
    assert ev.passed is True


# =============================================================================
# P0-03: Freshness deadline re-check before each independent send
# =============================================================================


def test_p0_03_vcm_master_expires_before_vcm_backup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(2000.0)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.bus_arbiter.time.monotonic", clock)

    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    fa_src = tmp_path / "FA.xml"
    fa_src.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?><faList><fa vinLong="{TEST_VIN}"><standardFA series="F048"><eCodes><eCode>205</eCode></eCodes></standardFA></fa></faList>',
        encoding="utf-8",
    )

    batch_calls: list[list[str]] = []

    def _fake_write_conn(**_kw: Any) -> Path:
        p = tmp_path / "conn.properties"
        p.write_text("target=ENET\n", encoding="utf-8")
        return p

    def _fake_run_batch(args: list[str], *, use_server: bool = False, dry_run: bool = True, log_prefix: str = "") -> dict[str, Any]:
        batch_calls.append(list(args))
        if not dry_run and "-writeVcmMaster" in args:
            # Master write succeeds, but takes 12s (exceeding 10s security_lifecycle cap!)
            clock.advance(12.0)
        return {"ok": True, "args": list(args), "dry_run": dry_run}

    orch.esys_cli.write_connection_config = _fake_write_conn  # type: ignore[method-assign]
    orch.esys_cli.run_batch = _fake_run_batch  # type: ignore[method-assign]
    orch.esys_java.call = lambda *_a, **_kw: {"ok": True, "valid_b": True}  # type: ignore[method-assign]

    mcp = _DummyMCP()
    register_esys_fa_svt_tools(mcp, ServerContext(cfg, orch))
    fa_tool = mcp.tools["esys_fa_edit"]

    dry_raw = fa_tool(
        fa_xml_path=str(fa_src),
        add_salapa=["322"],
        write_to_vcm=True,
        write_backup_too=True,
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        project="F056_24_07_500",
        vehicle_info="F056",
        confirm_vehicle_stationary_pn_brake=True,
        dry_run=True,
    )
    dry = json.loads(dry_raw)
    assert dry["ok"] is True, dry
    plan_hash = dry["plan_hash"]
    batch_calls.clear()

    live_raw = fa_tool(
        fa_xml_path=str(fa_src),
        add_salapa=["322"],
        write_to_vcm=True,
        write_backup_too=True,
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        project="F056_24_07_500",
        vehicle_info="F056",
        confirm_vehicle_stationary_pn_brake=True,
        dry_run=False,
        confirm_plan_hash=plan_hash,
    )
    live = json.loads(live_raw)
    assert live["ok"] is False
    assert live["partial_ok"] is True
    assert live["error_code"] == "ERR_TELEMETRY_STALE"
    assert live["completed_steps"] == ["vcm_write_master"]
    assert live["vcm_write_master"]["ok"] is True
    assert live["vcm_write_backup"]["skipped"] is True
    # Backup must NEVER have been called!
    assert len(batch_calls) == 1
    assert "-writeVcmMaster" in batch_calls[0]
    assert not any("-writeVcmBackup" in c for c in batch_calls)


def test_p0_03_slow_worker_startup_blocks_before_stdin_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(3000.0)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.bus_arbiter.time.monotonic", clock)

    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    spec = GuardedPlanSpec(
        audit_event="test_service",
        op="service_slow_start",
        risk="service_actuation",
        bus_owner="ista_operation",
        bus_operation="service_slow_start",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        confirm_vehicle_stationary_pn_brake=True,
    )
    ctx, _, _ = orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
    fresh_chk = orch.make_freshness_checker(spec, ctx)
    assert fresh_chk() is None

    written_payloads: list[str] = []

    class _FakeStdin:
        def write(self, data: str) -> int:
            written_payloads.append(data)
            return len(data)

        def flush(self) -> None:
            pass

    fake_proc = SimpleNamespace(pid=4242, stdin=_FakeStdin(), poll=lambda: None)
    fake_q: queue.Queue[str | None] = queue.Queue()

    client = IstaDotNetClient(cfg)

    def _slow_ensure_started(*, startup_timeout_s: float = 20.0, dcan: bool = False):
        # Worker cold startup takes 18s -> exceeds 15s telemetry TTL!
        clock.advance(18.0)
        client._worker_auth_token = "tok123"
        return fake_proc, fake_q

    client._ensure_started = _slow_ensure_started  # type: ignore[method-assign]

    res = client.call(
        "ediabas_job",
        {"sgbd": "bkombi", "job": "STEUERN_RESET", "interface": "ENET", "remote_host": TEST_IP},
        authorize_write=True,
        plan_hash="abc123",
        assert_fresh=fresh_chk,
    )
    assert res["ok"] is False
    assert res["error_code"] == "ERR_TELEMETRY_STALE"
    # Nothing was written to worker stdin!
    assert written_payloads == []


def test_p0_03_dtc_clear_loop_expires_after_snapshot_and_between_ecus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(4000.0)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.bus_arbiter.time.monotonic", clock)

    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.5, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    mcp = _DummyMCP()
    register_ediabas_tools(mcp, ServerContext(cfg, orch))
    clr_tool = mcp.tools["ediabas_clear_faults"]

    # --- Case A: Clock expires during FS_LESEN / snapshot before first FS_LOESCHEN ---
    calls_a: list[tuple[str, str]] = []

    def _fake_call_a(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        job = str(params.get("job") or "")
        sgbd = str(params.get("sgbd") or "")
        calls_a.append((sgbd, job))
        if job == "FS_LESEN":
            clock.advance(20.0)  # Exceeds 15s TTL before FS_LOESCHEN
            return {"ok": True, "job_status": "OKAY", "sets": [{"JOB_STATUS": "OKAY"}]}
        return {"ok": True, "job_status": "OKAY", "sets": []}

    orch.ista_net.call = _fake_call_a  # type: ignore[method-assign]
    dry_a = json.loads(clr_tool(sgbd_list=["ihka", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip=TEST_IP, confirm_vehicle_stationary_pn_brake=True, dry_run=True))
    assert dry_a["ok"] is True
    live_a = json.loads(clr_tool(sgbd_list=["ihka", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip=TEST_IP, confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry_a["plan_hash"]))
    assert live_a["ok"] is False
    assert live_a["error_code"] == "ERR_TELEMETRY_STALE"
    assert live_a["cleared_ok"] == 0
    assert live_a["aborted_before_sgbd"] == "ihka"
    assert live_a["aborted_before_step"] == "FS_LOESCHEN"
    assert not any(job == "FS_LOESCHEN" for _, job in calls_a)

    # --- Case B: ECU 1 clears & verifies, then clock expires before ECU 2's FS_LOESCHEN ---
    _seed_vehicle(orch.arbiter, voltage_v=13.5, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)
    calls_b: list[tuple[str, str]] = []

    def _fake_call_b(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        job = str(params.get("job") or "")
        sgbd = str(params.get("sgbd") or "")
        calls_b.append((sgbd, job))
        if sgbd == "kombi" and job == "FS_LESEN":
            clock.advance(20.0)
        return {"ok": True, "job_status": "OKAY", "sets": [{"JOB_STATUS": "OKAY"}]}

    orch.ista_net.call = _fake_call_b  # type: ignore[method-assign]
    dry_b = json.loads(clr_tool(sgbd_list=["ihka", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip=TEST_IP, confirm_vehicle_stationary_pn_brake=True, dry_run=True))
    assert dry_b["ok"] is True
    live_b = json.loads(clr_tool(sgbd_list=["ihka", "kombi"], vin=TEST_VIN, interface="ENET", enet_ip=TEST_IP, confirm_vehicle_stationary_pn_brake=True, dry_run=False, confirm_plan_hash=dry_b["plan_hash"]))
    assert live_b["ok"] is False
    assert live_b["partial_ok"] is True
    assert live_b["cleared_ok"] == 1
    assert live_b["completed_steps"] == ["ihka"]
    assert live_b["aborted_before_sgbd"] == "kombi"
    assert live_b["error_code"] == "ERR_TELEMETRY_STALE"
    assert ("ihka", "FS_LOESCHEN") in calls_b
    assert ("kombi", "FS_LOESCHEN") not in calls_b


def test_p0_03_fallback_group_aborts_on_expiry_in_service_procedure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _FakeClock(6000.0)
    monkeypatch.setattr("bmw_ai_bridge.arbiter.bus_arbiter.time.monotonic", clock)

    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    mcp = _DummyMCP()
    register_ista_live_tools(mcp, ServerContext(cfg, orch))
    abl_tool = mcp.tools["ista_abl_session"]

    called_sgbds: list[str] = []

    def _fake_call(cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        sgbd = str(params.get("sgbd") or "")
        called_sgbds.append(sgbd)
        # Primary SGBD fails with pre-bus SYS-0002 while taking 20s -> telemetry expires before fallback!
        clock.advance(20.0)
        return {"ok": False, "error_code": 92, "error_text": "SYS-0002: OBJECT FILE NOT FOUND"}

    orch.ista_net.call = _fake_call  # type: ignore[method-assign]

    dry = json.loads(
        abl_tool(
            action="run_service_procedure",
            procedure_name="universal_battery_register",
            vin=TEST_VIN,
            interface="ENET",
            enet_ip=TEST_IP,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=True,
        )
    )
    assert dry["ok"] is True, dry
    live = json.loads(
        abl_tool(
            action="run_service_procedure",
            procedure_name="universal_battery_register",
            vin=TEST_VIN,
            interface="ENET",
            enet_ip=TEST_IP,
            confirm_vehicle_stationary_pn_brake=True,
            dry_run=False,
            confirm_plan_hash=dry["plan_hash"],
        )
    )
    assert live["ok"] is False
    assert live["error_code"] == "ERR_TELEMETRY_STALE"
    assert live.get("fallback_skipped_grp")
    # Fallback SGBD must NEVER have been called!
    assert len(called_sgbds) == 1


# =============================================================================
# P0-04 (orchestrator side): Preserve in-flight lock / UNKNOWN latch on unresolved EDIABAS
# =============================================================================


@pytest.mark.parametrize(
    "ediabas_result",
    [
        {"ok": False, "unresolved": True, "error": "post-send result lost"},
        {"ok": False, "execution_outcome": "UNKNOWN", "error": "unknown post-send state"},
        {"ok": False, "error_code": "PARTIAL_READ_LOSS", "error": "result sets lost after mutating send"},
        {"ok": False, "error_code": "MISSING_JOB_STATUS", "error": "JOB_STATUS missing after mutating send"},
        {"ok": False, "job_status": "MISSING_JOB_STATUS", "error": "missing status"},
    ],
)
def test_p0_04_orchestrator_preserves_in_flight_latch_on_unresolved_ediabas(
    tmp_path: Path,
    ediabas_result: dict[str, Any],
) -> None:
    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    spec = GuardedPlanSpec(
        audit_event="ediabas_mut",
        op="ediabas_mut_op",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_mut_op",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        confirm_vehicle_stationary_pn_brake=True,
    )
    dry = orch.execute_guarded(
        spec,
        dry_run=True,
        confirm_plan_hash="",
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=lambda _c, _p, _g: {"ok": True},
    )
    assert dry["ok"] is True

    live = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=dry["plan_hash"],
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=lambda _c, _p, _g: dict(ediabas_result),
    )
    assert live["ok"] is False
    assert live["execution_state"] == "UNKNOWN"
    assert live["execution_outcome"] == "UNKNOWN"
    assert live["bus_latched_unresolved"] is True

    # Verify durable state on disk STILL holds the unresolved latch and in-flight marker (even after reload!)
    state_disk = json.loads(Path(cfg.safety.bus_state_file).read_text(encoding="utf-8"))
    assert state_disk.get("in_flight_operation") is not None
    reloaded = VehicleBusArbiter(mutex_name="", state_file=Path(cfg.safety.bus_state_file))
    unres = reloaded.get_unresolved_operation()
    assert unres is not None
    assert unres.get("active") is True


def test_p0_04_orchestrator_clears_in_flight_on_confirmed_denial(tmp_path: Path) -> None:
    cfg, orch = _make_orch(tmp_path)
    _seed_vehicle(orch.arbiter, voltage_v=13.8, rpm=0.0, speed_kmh=0.0, gear="P", has_egs=True)

    spec = GuardedPlanSpec(
        audit_event="ediabas_mut",
        op="ediabas_mut_op",
        risk="service_actuation",
        bus_owner="ediabas",
        bus_operation="ediabas_mut_op",
        vin=TEST_VIN,
        interface="ENET",
        enet_ip=TEST_IP,
        confirm_vehicle_stationary_pn_brake=True,
    )
    dry = orch.execute_guarded(
        spec,
        dry_run=True,
        confirm_plan_hash="",
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=lambda _c, _p, _g: {"ok": True},
    )
    live = orch.execute_guarded(
        spec,
        dry_run=False,
        confirm_plan_hash=dry["plan_hash"],
        dry_run_fn=lambda _c, _p: {"ok": True},
        live_fn=lambda _c, _p, _g: {"ok": False, "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "error": "ECU denied"},
    )
    assert live["ok"] is False
    assert live.get("bus_latched_unresolved") is not True
    state_disk = json.loads(Path(cfg.safety.bus_state_file).read_text(encoding="utf-8"))
    assert state_disk.get("in_flight_operation") is None
    assert orch.arbiter.get_unresolved_operation() is None
