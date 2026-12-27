"""Offline regression tests for Wave 4B audit findings: P1-23, P1-24, P1-25, P1-26, P1-31, P1-32."""

from __future__ import annotations

import json
import subprocess
import types
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import BusConflictError, VehicleBusArbiter
from bmw_ai_bridge.clients import _worker_ipc
from bmw_ai_bridge.clients.esys.client import EsysClient
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import load_config
from bmw_ai_bridge.diagnostics import ScanSummary
from bmw_ai_bridge.diagnostics.dtc import is_unresolved_response
from bmw_ai_bridge.doctor import run_setup
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.server import create_server


VIN_TEST = "WBA12345678901234"


def _make_orch(tmp_path: Path, tag: str, *, require_measured: bool = False) -> ExecutionOrchestrator:
    cfg = load_config()
    cfg.paths.data_dir = tmp_path / f"data_{tag}"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.esys_home = tmp_path / f"esys_{tag}"
    cfg.paths.esys_home.mkdir(parents=True, exist_ok=True)
    (cfg.paths.esys_home / "E-Sys.bat").write_text("@echo off\n", encoding="utf-8")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W4B_{tag}_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / f"bus_{tag}.json")
    cfg.safety.require_measured_telemetry_for_live_writes = require_measured
    return ExecutionOrchestrator(cfg)


# =============================================================================
# P1-23: EDIABAS session close status preservation
# =============================================================================


def test_p1_23_ediabas_end_not_running_mixed_channels_and_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = _make_orch(tmp_path, "p1_23_channels")
    try:
        client = IstaDotNetClient(orch.cfg)
        # 1. No worker running -> not_running=True, ok=True, release_ediabas_session() is False
        nr = client.ediabas_end()
        assert nr == {"ok": True, "released": False, "not_running": True}
        assert client.release_ediabas_session() is False

        # 2. Mixed 2 channels: ENET succeeds (released=True), D-CAN fails (ok=False)
        class _AliveProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid

            def poll(self) -> None:
                return None

        client._proc = _AliveProc(1111)  # type: ignore[assignment]
        client._dcan_proc = _AliveProc(2222)  # type: ignore[assignment]

        def _fake_call_unlocked(cmd: str, params: dict[str, Any], *, timeout_s: float = 2.0, use_dcan_worker: bool = False, is_live_cmd: bool = True) -> dict[str, Any]:
            if not use_dcan_worker:
                return {"ok": True, "released": True}
            return {"ok": False, "error": "dcan channel close failed"}

        monkeypatch.setattr(client, "_call_unlocked", _fake_call_unlocked)
        mixed = client.ediabas_end()
        assert mixed["ok"] is False
        assert mixed["released"] is True
        assert mixed["not_running"] is False
        assert "dcan channel close failed" in mixed["error"]
        # release_ediabas_session MUST NOT treat ok=False + released=True as True!
        assert client.release_ediabas_session() is False

        # Orchestrator execute_readonly MUST preserve channel error in session_close (never turn into RESOLVED)
        orch.ista_net = client
        ro_res = orch.execute_readonly(
            owner="ediabas",
            operation="test_mixed_close",
            vin=VIN_TEST,
            fn=lambda: {"ok": True, "value": 42},
        )
        assert ro_res["ok"] is True
        assert ro_res["value"] == 42
        assert ro_res["session_close"]["ok"] is False
        assert ro_res["session_close"]["released"] is True
        assert "dcan channel close failed" in ro_res["session_close"]["error"]
        assert orch.arbiter.get_unresolved_operation() is None

        # 3. Exception during ediabas_end without bus latch MUST NOT disappear
        monkeypatch.setattr(orch.ista_net, "ediabas_end", lambda: (_ for _ in ()).throw(RuntimeError("pipe broken")))
        ro_exc = orch.execute_readonly(
            owner="ediabas",
            operation="test_exc_close",
            vin=VIN_TEST,
            fn=lambda: {"ok": True, "value": 99},
        )
        assert ro_exc["ok"] is True
        assert ro_exc["session_close"]["ok"] is False
        assert ro_exc["session_close"]["execution_state"] == "FAILED"
        assert "RuntimeError: pipe broken" in ro_exc["session_close"]["error"]
        assert orch.arbiter.get_unresolved_operation() is None
    finally:
        orch.close()


def _make_scan_summary() -> ScanSummary:
    return ScanSummary(
        ok=True,
        init_ok=True,
        init_result={"ok": True},
        scan_status="complete",
        probed_ecus=1,
        responding_ecus=1,
        dtc_reads_ok=1,
        dtc_reads_failed=0,
        dtc_failed_ecus=[],
        dtc_scan_complete=True,
        coverage_ratio=1.0,
        partial_scan=False,
        discovered_ecus={"g_zgw": "ZGW_01"},
        ecus=[],
        faults_summary=[],
        warnings=[],
        budget_exceeded=False,
        elapsed_s=0.05,
    )


def test_p1_23_scan_summary_and_backup_preserve_unknown_session_close(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = _make_orch(tmp_path, "p1_23_scan_summary")
    try:
        # Simulate ediabas_end timing out in UNKNOWN state
        def _timeout_ediabas_end() -> dict[str, Any]:
            return {
                "ok": False,
                "released": False,
                "not_running": False,
                "timed_out": True,
                "execution_state": "UNKNOWN",
                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                "process_left_running": True,
                "pid": 9876,
                "process_name": "BmwIstaBridge.exe",
                "error": "ediabas_end timed out waiting for worker",
            }

        monkeypatch.setattr(orch.ista_net, "ediabas_end", _timeout_ediabas_end)

        summary = orch.execute_readonly(
            owner="ediabas",
            operation="test_scan_summary_close",
            vin=VIN_TEST,
            fn=_make_scan_summary,
        )
        assert isinstance(summary, ScanSummary)
        sc = getattr(summary, "session_close", None)
        assert isinstance(sc, dict)
        assert sc["ok"] is False
        assert sc["execution_state"] == "UNKNOWN"
        assert sc["bus_latched_unresolved"] is True
        latch = orch.arbiter.get_unresolved_operation()
        assert latch is not None and latch.get("active") is True

        # Use a fresh orchestrator to verify full vehicle_snapshot_backup MCP report + audit log preserve UNKNOWN close!
        orch2 = _make_orch(tmp_path, "p1_23_backup")
        try:
            monkeypatch.setattr(orch2.ista_net, "ediabas_end", _timeout_ediabas_end)
            mcp = create_server(orchestrator=orch2)
            tools = mcp._tool_manager._tools

            fa_xml = tmp_path / "FA.xml"
            svt_xml = tmp_path / "SVT_ist.xml"
            fa_xml.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<faList xmlns="http://bmw.com/2005/psdz.data.fa">'
                f'<id name="FA"/><header vinLong="{VIN_TEST}"/>'
                '<standardFA series="F048" typeKey="HT31" timeCriteria="0716" colourCode="0300" fabricCode="KCSW">'
                '<saCodes><saCode>5AC</saCode></saCodes>'
                '</standardFA></faList>\n',
                encoding="utf-8",
            )
            svt_xml.write_text(
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<svt xmlns="http://bmw.com/2005/psdz.data.svt">'
                '<ecuList><ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
                '<standardSvk><progDepChecked>true</progDepChecked><sgbmId><processClass>CAFD</processClass><id>000017BE</id>'
                '<mainVersion>42</mainVersion><subVersion>0</subVersion><patchVersion>1</patchVersion></sgbmId></standardSvk></ecu></ecuList></svt>\n',
                encoding="utf-8",
            )
            monkeypatch.setattr(orch2.arbiter, "detect_external_bus_holders", lambda: [])

            monkeypatch.setattr(
                orch2.esys_java,
                "call",
                lambda cmd, params=None, **kw: {
                    "ok": True,
                    "vin": VIN_TEST,
                    "fa_xml": fa_xml.read_text(encoding="utf-8"),
                    "ecu_svt_xml": svt_xml.read_text(encoding="utf-8"),
                    "vcm_svt_xml": svt_xml.read_text(encoding="utf-8"),
                },
            )
            monkeypatch.setattr(
                orch2.ista_net,
                "call",
                lambda cmd, params=None, **kw: (
                    {"ok": True, "vin": VIN_TEST, "results": [{"STAT_FAHRGESTELLNUMMER": VIN_TEST, "JOB_STATUS": "OKAY"}]}
                    if cmd == "ediabas_job"
                    else {"ok": True}
                ),
            )

            class _FakeScanner:
                def scan_ecus(self, *a: Any, **kw: Any) -> ScanSummary:
                    return _make_scan_summary()

            monkeypatch.setattr(orch2, "make_scanner", lambda **kw: _FakeScanner())

            raw_bkp = tools["vehicle_snapshot_backup"].fn(
                vin=VIN_TEST,
                include_ncds=False,
                include_dtc=True,
                enet_ip="169.254.1.1",
                project="S15A",
                vehicle_info="S15A",
            )
            bkp = json.loads(raw_bkp)
            assert "session_close" in bkp, bkp
            assert bkp["session_close"]["execution_state"] == "UNKNOWN"
            assert bkp["session_close_unresolved"] is True
            assert bkp["bus_latched_unresolved"] is True
            assert orch2.arbiter.get_unresolved_operation() is not None

            audits = orch2.safety.read_recent_audit(limit=10)
            bkp_audits = [a for a in audits if a.get("event") == "vehicle_snapshot_backup"]
            assert bkp_audits
            last_aud = bkp_audits[-1]["payload"]
            assert last_aud["session_close_ok"] is False
            assert last_aud["session_close_execution_state"] == "UNKNOWN"
            assert last_aud["session_close_bus_latched"] is True
        finally:
            orch2.close()
    finally:
        orch.close()


# =============================================================================
# P1-24: Surface clear_in_flight_operation failure
# =============================================================================


@pytest.mark.parametrize("ecu_succeeds", [True, False])
def test_p1_24_clear_in_flight_failure_surfaces_in_mcp_and_audit_without_retry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ecu_succeeds: bool,
) -> None:
    orch = _make_orch(tmp_path, f"p1_24_{ecu_succeeds}", require_measured=False)
    try:
        spec = GuardedPlanSpec(
            audit_event="test_live_op",
            op="test_mut",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="test_mut_op",
            vin=VIN_TEST,
            interface="ENET",
            enet_ip="169.254.1.1",
            confirm_vehicle_stationary_pn_brake=True,
        )
        dry = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.4,
            rpm=0,
            dry_run_fn=lambda ctx, pf: {"ok": True},
            live_fn=lambda ctx, pf, grant: {"ok": True},
        )
        assert dry["ok"] is True and dry["plan_registered"] is True
        plan_hash = dry["plan_hash"]

        # Force durable arbiter state write failure ONLY when clearing the in-flight marker (after live_fn ran)
        orig_write = orch.arbiter._write_shared_state
        live_invocations = {"count": 0}

        def _fail_on_clear(*, critical: bool = False) -> bool:
            if not critical and live_invocations["count"] >= 1:
                orch.arbiter._persist_failure_error = "simulated disk full on clear_in_flight"
                orch.arbiter._state_corrupt_error = "simulated disk full on clear_in_flight"
                return False
            return orig_write(critical=critical)

        monkeypatch.setattr(orch.arbiter, "_write_shared_state", _fail_on_clear)
        monkeypatch.setattr(orch.arbiter, "detect_external_bus_holders", lambda: [])

        def _live_fn(ctx: Any, pf: Any, grant: Any) -> dict[str, Any]:
            live_invocations["count"] += 1
            if ecu_succeeds:
                return {"ok": True, "job_status": "OKAY"}
            return {"ok": False, "error_code": "ERR_ECU_REJECTED", "error": "ECU refused job (0x22)"}

        res = orch.execute_guarded(
            spec,
            dry_run=False,
            confirm_plan_hash=plan_hash,
            voltage_v=13.4,
            rpm=0,
            dry_run_fn=lambda ctx, pf: {"ok": True},
            live_fn=_live_fn,
        )
        # Vehicle operation MUST NEVER be retried
        assert live_invocations["count"] == 1, f"live_fn not invoked: {res}"
        assert res["ok"] is False
        assert res["ecu_operation_ok"] is ecu_succeeds
        assert res["ecu_outcome"] == ("RESOLVED_OK" if ecu_succeeds else "RESOLVED_FAILED")
        assert res["arbiter_state_persisted"] is False
        assert res["arbiter_clear_failed"] is True
        assert res["verification_required"] is True
        assert res["bus_lock_retained"] is True
        assert res["do_not_retry_vehicle_operation"] is True
        assert "simulated disk full" in res["arbiter_state_error"]
        if not ecu_succeeds:
            assert res["error_code"] == "ERR_ECU_REJECTED"

        # Audit log MUST report the exact same separated ECU outcome & arbiter failure
        audits = [a for a in orch.safety.read_recent_audit(limit=10) if a.get("event") == "test_live_op"]
        assert audits
        aud_p = audits[-1]["payload"]
        assert aud_p["ok"] is False
        assert aud_p["ecu_operation_ok"] is ecu_succeeds
        assert aud_p["arbiter_state_persisted"] is False
        assert aud_p["arbiter_clear_failed"] is True
        assert aud_p["verification_required"] is True
        assert aud_p["bus_lock_retained"] is True
        assert aud_p["do_not_retry_vehicle_operation"] is True

        # Bus MUST remain locked fail-closed for the next operation!
        with pytest.raises(BusConflictError):
            with orch.arbiter.acquire("ediabas", "next_op", vin=VIN_TEST):
                pass
    finally:
        orch.close()


# =============================================================================
# P1-25: E-Sys read-only timeout cleanup contract
# =============================================================================


def test_p1_25_esys_readonly_timeout_tree_killed_vs_parent_only_vs_server_vs_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orch = _make_orch(tmp_path, "p1_25")
    try:
        esys = EsysClient(orch.cfg)

        class _FakeTimeoutPopen:
            pid = 43210

            def __init__(self, *a: Any, **kw: Any) -> None:
                self.returncode: int | None = None
                self.stdout = None
                self.stderr = None
                self._terminated = False

            def communicate(self, timeout: float | None = None) -> tuple[str, str]:
                if not self._terminated:
                    raise subprocess.TimeoutExpired(cmd="E-Sys.bat", timeout=timeout or 1)
                return ("", "")

            def wait(self, timeout: float | None = None) -> int:
                if self._terminated:
                    return 1
                raise subprocess.TimeoutExpired(cmd="E-Sys.bat", timeout=timeout or 1)

            def poll(self) -> int | None:
                return 1 if self._terminated else None

            def terminate(self) -> None:
                self._terminated = True
                self.returncode = 1

            def kill(self) -> None:
                self._terminated = True
                self.returncode = 1

        # Case 1: Full process tree confirmed terminated -> process_left_running=False, NO bus latch!
        def _fake_popen_tree_ok(*a: Any, **kw: Any) -> _FakeTimeoutPopen:
            p = _FakeTimeoutPopen(*a, **kw)
            return p

        monkeypatch.setattr(subprocess, "Popen", _fake_popen_tree_ok)

        def _kill_tree_ok(pid: int) -> bool:
            return True

        monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", _kill_tree_ok)
        res_clean = orch.execute_readonly(
            owner="esys",
            operation="esys_ro_tree_ok",
            vin=VIN_TEST,
            fn=lambda: esys.run_batch(["-readVcmMaster", "FA"], use_server=False, dry_run=False, timeout_s=1),
        )
        assert res_clean["ok"] is False
        assert res_clean["timed_out"] is True
        assert res_clean["error_code"] == "ERR_WORKER_TIMEOUT"
        assert res_clean["process_left_running"] is False
        assert res_clean["tree_terminated"] is True
        assert is_unresolved_response(res_clean) is False
        assert orch.arbiter.get_unresolved_operation() is None

        # Case 2: Only parent exited (kill_process_tree returns False) -> UNKNOWN + bus latch!
        monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", lambda pid: False)
        res_parent_only = orch.execute_readonly(
            owner="esys",
            operation="esys_ro_parent_only",
            vin=VIN_TEST,
            fn=lambda: esys.run_batch(["-readVcmMaster", "FA"], use_server=False, dry_run=False, timeout_s=1),
        )
        assert res_parent_only["ok"] is False
        assert res_parent_only["execution_state"] == "UNKNOWN"
        assert res_parent_only["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert res_parent_only["process_left_running"] is True
        assert res_parent_only["tree_terminated"] is False
        assert is_unresolved_response(res_parent_only) is True
        assert orch.arbiter.get_unresolved_operation() is not None

        # Case 3: Live read-only with Batch Server (use_server=True) -> UNKNOWN + bus latch even if thin forwarder exits!
        orch_srv = _make_orch(tmp_path, "p1_25_srv")
        try:
            monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", lambda pid: True)
            res_srv = orch_srv.execute_readonly(
                owner="esys",
                operation="esys_ro_server",
                vin=VIN_TEST,
                use_esys_server=True,
                fn=lambda: esys.run_batch(["-readVcmMaster", "FA"], use_server=True, dry_run=False, timeout_s=1),
            )
            assert res_srv["ok"] is False
            assert res_srv["execution_state"] == "UNKNOWN"
            assert res_srv["process_left_running"] is True
            assert orch_srv.arbiter.get_unresolved_operation() is not None
        finally:
            orch_srv.close()

        # Case 4: Mutating command (-talexecution) -> NEVER kills process tree!
        killed_mut: list[int] = []
        monkeypatch.setattr("bmw_ai_bridge.clients.esys_client._kill_process_tree", lambda pid: killed_mut.append(pid) or True)
        res_mut = esys.run_batch(["-talexecution", "dummy.properties"], use_server=False, dry_run=False, timeout_s=1)
        assert res_mut["ok"] is False
        assert res_mut["execution_state"] == "UNKNOWN"
        assert res_mut["process_left_running"] is True
        assert killed_mut == []
    finally:
        orch.close()


# =============================================================================
# P1-26: Diagnostic preflight parity & non-active plan_hash
# =============================================================================


def test_p1_26_diagnostic_preflight_gear_conflict_parity_and_empty_plan_hash(tmp_path: Path) -> None:
    orch = _make_orch(tmp_path, "p1_26", require_measured=True)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # Populate vehicle context with live telemetry AND gear_conflict
        orch.arbiter.record_vehicle_context(
            vin=VIN_TEST,
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.5,
            rpm=0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            gear_conflict="EGS=P vs FEM=D",
            gear_conflict_source="live_ediabas",
            telemetry_source="live_ediabas",
            has_egs=True,
        )

        # 1. Both diagnostic preflight AND guarded preflight MUST deny on gear_conflict!
        diag_conflict = json.loads(
            tools["vehicle_safety_preflight"].fn(
                risk="service_actuation",
                vin=VIN_TEST,
                target_sgbd="g_dsc",
                target_job="STEUERN_TEST",
                confirm_vehicle_stationary_pn_brake=True,
            )
        )
        assert diag_conflict["ok"] is False
        assert diag_conflict["passed"] is False
        assert diag_conflict["plan_registered"] is False
        assert diag_conflict["plan_hash"] == ""
        assert any("conflict" in b.lower() for b in diag_conflict["blockers"])

        spec = GuardedPlanSpec(
            audit_event="test_gc",
            op="test_gc",
            risk="service_actuation",
            bus_owner="ediabas",
            bus_operation="test_gc",
            vin=VIN_TEST,
            interface="ENET",
            enet_ip="169.254.1.1",
            target_sgbd="g_dsc",
            target_job="STEUERN_TEST",
            confirm_vehicle_stationary_pn_brake=True,
        )
        _, _, guarded_pf = orch._resolve_and_preflight_spec(spec, dry_run=False, voltage_v=None, rpm=None)
        assert guarded_pf.passed is False
        assert any("conflict" in b.lower() for b in guarded_pf.blockers)

        # 2. Clear gear_conflict -> diagnostic preflight passes, returns plan_registered=False, plan_hash="",
        #    non-empty diagnostic_digest, and registers ZERO plans!
        orch.arbiter.record_vehicle_context(
            vin=VIN_TEST,
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.5,
            rpm=0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            gear_conflict="",
            telemetry_source="live_ediabas",
            has_egs=True,
        )
        diag_ok = json.loads(
            tools["vehicle_safety_preflight"].fn(
                risk="clear_faults",
                vin=VIN_TEST,
                confirm_vehicle_stationary_pn_brake=True,
            )
        )
        assert diag_ok["ok"] is True
        assert diag_ok["passed"] is True
        assert diag_ok["plan_registered"] is False
        assert diag_ok["plan_hash"] == ""
        assert isinstance(diag_ok.get("diagnostic_digest"), str) and len(diag_ok["diagnostic_digest"]) >= 16
        assert diag_ok["telemetry_sources"]["gear_source"] == "live_ediabas"
        assert orch.safety.list_plans(include_finished=True) == []
    finally:
        orch.close()


# =============================================================================
# P1-31: Registry write tracking & rollback in doctor.py
# =============================================================================


class _FakeWinregKey:
    def __init__(self, reg: "_FakeWinreg", subkey: str) -> None:
        self._reg = reg
        self.subkey = subkey

    def __enter__(self) -> "_FakeWinregKey":
        return self

    def __exit__(self, *a: Any) -> None:
        return None


class _FakeWinreg:
    HKEY_LOCAL_MACHINE = 0x80000002
    HKEY_CURRENT_USER = 0x80000001
    REG_SZ = 1
    REG_EXPAND_SZ = 2

    def __init__(
        self,
        initial: dict[str, dict[str, tuple[Any, int]]],
        *,
        fail_on_write_call: int | None = None,
        fail_on_delete_value: str | None = None,
        external_mutate_on_write_call: tuple[int, str, str, tuple[Any, int]] | None = None,
    ) -> None:
        self.store: dict[str, dict[str, tuple[Any, int]]] = {k: dict(v) for k, v in initial.items()}
        self.write_calls = 0
        self.fail_on_write_call = fail_on_write_call
        self.fail_on_delete_value = fail_on_delete_value
        self.external_mutate_on_write_call = external_mutate_on_write_call

    def CreateKey(self, hkey: int, subkey: str) -> _FakeWinregKey:
        self.store.setdefault(subkey, {})
        return _FakeWinregKey(self, subkey)

    def QueryValueEx(self, key: _FakeWinregKey, name: str) -> tuple[Any, int]:
        bucket = self.store.get(key.subkey, {})
        if name not in bucket:
            raise FileNotFoundError(name)
        return bucket[name]

    def SetValueEx(self, key: _FakeWinregKey, name: str, reserved: int, vtype: int, value: Any) -> None:
        self.write_calls += 1
        if self.external_mutate_on_write_call is not None:
            trig, mut_sk, mut_vn, mut_pair = self.external_mutate_on_write_call
            if self.write_calls == trig:
                self.store.setdefault(mut_sk, {})[mut_vn] = mut_pair
        if self.fail_on_write_call is not None and self.write_calls == self.fail_on_write_call:
            raise PermissionError(f"Simulated registry write failure on call #{self.write_calls}")
        self.store.setdefault(key.subkey, {})[name] = (value, vtype)

    def DeleteValue(self, key: _FakeWinregKey, name: str) -> None:
        if self.fail_on_delete_value is not None and name == self.fail_on_delete_value:
            raise OSError(f"Simulated rollback DeleteValue failure on {name}")
        bucket = self.store.get(key.subkey, {})
        if name not in bucket:
            raise FileNotFoundError(name)
        del bucket[name]


def test_p1_31_registry_partial_write_tracking_and_controlled_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import bmw_ai_bridge.doctor as doctor_mod

    cfg = load_config()
    cfg.paths.data_dir = tmp_path / "doc_data"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    sk1 = r"SOFTWARE\BMWGroup\ISPI\Rheingold"
    sk2 = r"SOFTWARE\WOW6432Node\BMWGroup\ISPI\Rheingold"

    # Case A: Fail on 2nd SetValueEx -> 1st write tracked AND rolled back to previous value/type; unrelated value untouched!
    fake_a = _FakeWinreg(
        {
            sk1: {
                "BMW.Rheingold.Programming.Enabled": ("false", _FakeWinreg.REG_EXPAND_SZ),
                "UnrelatedSetting": ("keep_me", _FakeWinreg.REG_SZ),
            }
        },
        fail_on_write_call=2,
    )
    monkeypatch.setattr(doctor_mod, "winreg", fake_a)
    monkeypatch.setattr(doctor_mod, "_HKLM", fake_a.HKEY_LOCAL_MACHINE)
    res_a = run_setup(cfg, enable_ista_programming=True)
    assert res_a["ok"] is False
    assert len(res_a["partial_registry_writes"]) == 1
    assert res_a["partial_registry_writes"][0]["value_name"] == "BMW.Rheingold.Programming.Enabled"
    assert res_a["registry_rollback"]["attempted"] is True
    assert res_a["registry_rollback"]["ok"] is True
    assert fake_a.store[sk1]["BMW.Rheingold.Programming.Enabled"] == ("false", _FakeWinreg.REG_EXPAND_SZ)
    assert fake_a.store[sk1]["UnrelatedSetting"] == ("keep_me", _FakeWinreg.REG_SZ)

    # Case B: Fail on 6th SetValueEx (2nd value in 2nd subkey) + external mutation on 1st value ->
    # 5 writes tracked; 4 restored/deleted; externally mutated value NOT clobbered!
    fake_b = _FakeWinreg(
        {
            sk1: {"BMW.Rheingold.Programming.Enabled": ("false", _FakeWinreg.REG_SZ)},
            sk2: {},
        },
        fail_on_write_call=6,
        external_mutate_on_write_call=(6, sk1, "BMW.Rheingold.Programming.ExpertMode", ("external_val", _FakeWinreg.REG_SZ)),
    )
    monkeypatch.setattr(doctor_mod, "winreg", fake_b)
    res_b = run_setup(cfg, enable_ista_programming=True)
    assert res_b["ok"] is False
    assert len(res_b["partial_registry_writes"]) == 5
    assert res_b["registry_rollback"]["ok"] is True
    assert fake_b.store[sk1]["BMW.Rheingold.Programming.Enabled"] == ("false", _FakeWinreg.REG_SZ)
    assert fake_b.store[sk1]["BMW.Rheingold.Programming.ExpertMode"] == ("external_val", _FakeWinreg.REG_SZ)
    assert "BMW.Rheingold.ISTAGUI.enableENETprogramming" not in fake_b.store[sk1]
    assert "BMW.Rheingold.Programming.PsdzDataPath" not in fake_b.store[sk1]
    assert "BMW.Rheingold.Programming.Enabled" not in fake_b.store[sk2]

    # Case C: Rollback failure on one value -> reported in remaining_writes, other entries still rolled back!
    fake_c = _FakeWinreg(
        {sk1: {"BMW.Rheingold.Programming.Enabled": ("false", _FakeWinreg.REG_SZ)}},
        fail_on_write_call=3,
        fail_on_delete_value="BMW.Rheingold.Programming.ExpertMode",
    )
    monkeypatch.setattr(doctor_mod, "winreg", fake_c)
    res_c = run_setup(cfg, enable_ista_programming=True)
    assert res_c["ok"] is False
    assert len(res_c["partial_registry_writes"]) == 2
    assert res_c["registry_rollback"]["ok"] is False
    assert len(res_c["registry_rollback"]["remaining_writes"]) == 1
    assert res_c["registry_rollback"]["remaining_writes"][0]["value_name"] == "BMW.Rheingold.Programming.ExpertMode"
    # First value was still restored even though second value's rollback failed!
    assert fake_c.store[sk1]["BMW.Rheingold.Programming.Enabled"] == ("false", _FakeWinreg.REG_SZ)
    # Failed rollback value matches actual registry state
    assert fake_c.store[sk1]["BMW.Rheingold.Programming.ExpertMode"] == ("true", _FakeWinreg.REG_SZ)


# =============================================================================
# P1-32: Preserve local publication outcome on post-publish audit error
# =============================================================================


def test_p1_32_post_publish_audit_errors_preserve_local_outcomes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    orch = _make_orch(tmp_path, "p1_32")
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 1. revoke_execution_plan (single + all)
        h1 = orch.safety.register_plan({"op": "t1"}, risk="clear_faults", vin=VIN_TEST)
        h2 = orch.safety.register_plan({"op": "t2"}, risk="clear_faults", vin=VIN_TEST)

        def _boom_audit(event: str, payload: dict[str, Any]) -> Path:
            raise OSError("disk full on audit log")

        monkeypatch.setattr(orch.safety, "write_audit", _boom_audit)

        rev1 = orch.revoke_execution_plan(h1)
        assert rev1["ok"] is True and rev1["revoked"] is True and rev1["plan_hash"] == h1
        assert rev1["audit_write_ok"] is False
        assert rev1["post_publish_error"]["stage"] == "audit_log"

        rev_all = orch.revoke_execution_plan("all")
        assert rev_all["ok"] is True and rev_all["revoked_count"] == 1
        assert rev_all["audit_write_ok"] is False
        assert rev_all["post_publish_error"]["stage"] == "audit_log"

        # 2. clear_unresolved_bus_state
        orch.arbiter.mark_unresolved_operation(
            owner="ediabas",
            operation="test_op",
            reason="simulated",
            vin=VIN_TEST,
        )
        clr = json.loads(
            tools["vehicle_safety_preflight"].fn(
                action="clear_unresolved_bus_state",
                operator_verified_ecu_state=True,
            )
        )
        assert clr["ok"] is True and clr["cleared"] is True
        assert clr["audit_write_ok"] is False
        assert clr["post_publish_error"]["stage"] == "audit_log"
        assert orch.arbiter.get_unresolved_operation() is None

        # 3. bridge_setup
        setup_calls = {"n": 0}
        monkeypatch.setattr(
            "bmw_ai_bridge.tools.setup_tools.run_setup",
            lambda *a, **kw: (setup_calls.__setitem__("n", setup_calls["n"] + 1) or {"ok": True, "actions": ["configured"]}),
        )
        bs = json.loads(tools["bridge_setup"].fn())
        assert setup_calls["n"] == 1
        assert bs["ok"] is True
        assert bs["actions"] == ["configured"]
        assert bs["audit_write_ok"] is False
        assert bs["post_publish_error"]["stage"] == "audit_log"

        # 4. esys_fa_edit (local write_to_vcm=False)
        fa_src = tmp_path / "source_fa.xml"
        fa_src.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<faList xmlns="http://bmw.com/2005/psdz.data.fa">'
            f'<id name="FA"/><header vinLong="{VIN_TEST}"/>'
            '<standardFA series="F048" typeKey="HT31" timeCriteria="0716" colourCode="0300" fabricCode="KCSW">'
            '<saCodes><saCode>5AC</saCode></saCodes>'
            '</standardFA></faList>\n',
            encoding="utf-8",
        )
        fa_res = json.loads(
            tools["esys_fa_edit"].fn(
                fa_xml_path=str(fa_src),
                add_salapa=["8KL"],
                validate_with_psdz=False,
                write_to_vcm=False,
            )
        )
        assert fa_res["ok"] is True, fa_res
        assert Path(fa_res["edited_fa"]).exists()
        assert fa_res["audit_write_ok"] is False
        assert fa_res["post_publish_error"]["stage"] == "audit_log"
    finally:
        orch.close()
