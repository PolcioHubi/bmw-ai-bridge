"""Regression tests for Audit 3 Wave 1B (#27 [P0], #28 [P1], #29 [P1], #30 [P1]).

Covers:
- #27 [P0]: 4-state TestAutomation execution_outcome (NOT_SENT, CONFIRMED_REJECTED,
  CONFIRMED_OK, UNKNOWN), post-launch unconfirmed mutating TA -> UNKNOWN + durable
  bus latch surviving MCP restart, without misclassifying pre-launch or offline results.
- #28 [P1]: Pre-launch snapshot completeness gate blocking mutating TA launch in both
  Python and C# on access error / file-cap overflow, while allowing valid new/empty dirs.
- #29 [P1]: C#<->Python final_report_file / correlated_report_files contract, relative
  path resolution against result_dir, and strict requirement that final_report_file
  itself exists and changed in this run.
- #30 [P1]: Read-only TA IPC loss separating parent_exited vs tree_terminated, keeping
  process_left_running=True and bus latch unless tree_terminated=True, never killing
  mutating writes.
"""

from __future__ import annotations

import copy
import json
import os
import queue
import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge.arbiter import VehicleBusArbiter
from bmw_ai_bridge.clients._worker_ipc import terminate_and_reap_process
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.orchestrator.engine import ExecutionOrchestrator
from bmw_ai_bridge.orchestrator.models import GuardedPlanSpec
from bmw_ai_bridge.orchestrator.post_exec import detect_unresolved_mutating_result
from bmw_ai_bridge.server_helpers.ista_live_helpers import (
    _classify_mutating_ta_outcome,
    _enforce_new_ta_report_artifact,
    _extract_bound_report_paths,
    _extract_final_report_paths,
    _snapshot_result_dir_detailed,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
TA_RUNNER_CS = REPO_ROOT / "workers" / "ista-dotnet" / "Ista" / "IstaOperationBridge.TaRunner.cs"
PROGRAM_CS = REPO_ROOT / "workers" / "ista-dotnet" / "Program.cs"


def _isolated_cfg(tmp_path: Path) -> BridgeConfig:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
    cfg.safety.bus_state_file = str(tmp_path / "bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_F1B_{tmp_path.name}"
    return cfg


# =============================================================================
# #27 [P0]: 4-state TA execution_outcome + UNKNOWN + durable latch across restart
# =============================================================================
class TestAudit3F27TaUnknownOutcome:
    def test_pre_launch_errors_stay_not_sent_and_do_not_latch(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        pre = _snapshot_result_dir_detailed(rdir)

        for raw in (
            {"ok": False, "error_code": "ERR_TELEMETRY_STALE", "error": "telemetry stale"},
            {
                "ok": False,
                "error_code": "ERR_TA_SNAPSHOT_INCOMPLETE",
                "ta_process_launched": False,
                "execution_outcome": "NOT_SENT",
                "error": "snapshot incomplete",
            },
            {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": "blocked"},
        ):
            out = _enforce_new_ta_report_artifact(raw, rdir, pre, is_mutating=True)
            assert out["ok"] is False
            assert out["execution_outcome"] == "NOT_SENT"
            assert out["ta_process_launched"] is False
            assert out["unresolved"] is False
            assert out.get("execution_state") != "UNKNOWN"
            assert detect_unresolved_mutating_result(out, bus_owner="ista_operation") is None

    def test_confirmed_rejected_with_verified_report_does_not_latch(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        pre = _snapshot_result_dir_detailed(rdir)
        rep = rdir / "rejected_report.xml"
        rep.write_text("<report status='ERROR'/>", encoding="utf-8")

        worker_res = {
            "ok": False,
            "ta_process_launched": True,
            "exit_code": 1,
            "log_scan_status": "error_detected",
            "pre_snapshot_complete": True,
            "post_snapshot_complete": True,
            "execution_confirmed": False,
            "execution_outcome": "CONFIRMED_REJECTED",
            "no_effects_confirmed": True,
            "correlated_report_files": [str(rep)],
            "parsed_results": {
                "ok": True,
                "status": "error",
                "partial": False,
                "skipped_source_files": 0,
                "pre_snapshot_complete": True,
                "post_snapshot_complete": True,
                "correlated_report_files": [str(rep)],
            },
            "error": "TestAutomation exited with code 1, parsed report status is 'error'.",
        }
        out = _enforce_new_ta_report_artifact(worker_res, rdir, pre, is_mutating=True)
        assert out["ok"] is False
        assert out["ta_process_launched"] is True
        assert out["execution_outcome"] == "CONFIRMED_REJECTED"
        assert out["unresolved"] is False
        assert out.get("execution_state") != "UNKNOWN"
        assert detect_unresolved_mutating_result(out, bus_owner="ista_operation") is None

    def test_post_launch_no_report_becomes_unknown_and_triggers_latch(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        pre = _snapshot_result_dir_detailed(rdir)

        worker_res = {
            "ok": False,
            "ta_process_launched": True,
            "exit_code": 0,
            "stdout_tail": "finished",
            "log_scan_status": "clean",
            "pre_snapshot_complete": True,
            "post_snapshot_complete": True,
            "execution_confirmed": False,
            "parsed_results": {"ok": True, "status": "empty", "correlated_report_files": []},
            "error": "TestAutomation exited with code 0, but generated no fresh post-start report files.",
        }
        out = _enforce_new_ta_report_artifact(worker_res, rdir, pre, is_mutating=True)
        assert out["ok"] is False
        assert out["ta_process_launched"] is True
        assert out["execution_state"] == "UNKNOWN"
        assert out["execution_outcome"] == "UNKNOWN"
        assert out["unresolved"] is True
        assert out["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert out["stdout_tail"] == "finished"
        assert out["exit_code"] == 0
        assert detect_unresolved_mutating_result(out, bus_owner="ista_operation") is not None

    def test_post_launch_incomplete_log_scan_becomes_unknown(self) -> None:
        worker_res = {
            "ok": False,
            "ta_process_launched": True,
            "exit_code": 0,
            "log_scan_status": "incomplete",
            "log_scan_error": "io_read_error",
            "execution_confirmed": False,
            "parsed_results": {"status": "error", "correlated_report_files": ["C:\\res\\r.xml"]},
            "error": "console log scan incomplete",
        }
        out = _classify_mutating_ta_outcome(worker_res)
        assert out["ok"] is False
        assert out["execution_state"] == "UNKNOWN"
        assert out["execution_outcome"] == "UNKNOWN"
        assert out["unresolved"] is True
        assert out["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert out["log_scan_error"] == "io_read_error"
        assert detect_unresolved_mutating_result(out, bus_owner="ista_operation") is not None

    def test_post_launch_stale_report_rejected_by_python_becomes_unknown(self, tmp_path: Path) -> None:
        rdir = tmp_path / "ta_res"
        rdir.mkdir()
        stale = rdir / "stale.xml"
        stale.write_text("<old/>", encoding="utf-8")
        pre = _snapshot_result_dir_detailed(rdir)

        worker_res = {
            "ok": True,
            "ta_process_launched": True,
            "exit_code": 0,
            "pre_snapshot_complete": True, "post_snapshot_complete": True, "execution_confirmed": True,
            "final_report_file": str(stale),
            "correlated_report_files": [str(stale)],
        }
        out = _enforce_new_ta_report_artifact(worker_res, rdir, pre, is_mutating=True)
        assert out["ok"] is False
        assert out["execution_state"] == "UNKNOWN"
        assert out["execution_outcome"] == "UNKNOWN"
        assert out["unresolved"] is True
        assert out["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert out["diagnostic_error_code"] == "ERR_STALE_OR_MISSING_TA_REPORT"
        assert detect_unresolved_mutating_result(out, bus_owner="ista_operation") is not None

    def test_offline_parse_ta_result_not_misclassified_as_unknown(self) -> None:
        offline_res = {
            "ok": False,
            "status": "empty",
            "execution_confirmed": False,
            "result_dir": "C:\\exports\\ta_offline",
            "error": "No report files found",
        }
        assert detect_unresolved_mutating_result(offline_res, bus_owner="ista_operation") is None

    def test_unclassified_raw_post_launch_ta_failure_detected_and_persists_across_mcp_restart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _isolated_cfg(tmp_path)
        cfg.safety.require_golden_backup = False
        orch = ExecutionOrchestrator(cfg)
        monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda **_kw: {"state": "clear", "processes": [], "error": ""})
        orch.arbiter.record_vehicle_context(
            vin="WBA3A5C50CF256987",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.4,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_source="live_ediabas",
        )

        spec = GuardedPlanSpec(
            audit_event="ista_test_automation",
            op="ista_test_automation",
            risk="service_actuation",
            bus_owner="ista_operation",
            bus_operation="ista_test_automation",
            vin="WBA3A5C50CF256987",
            interface="ENET",
            enet_ip="169.254.1.1",
            allow_mutating_ta=True,
            confirm_vehicle_stationary_pn_brake=True,
        )
        try:
            dry = orch.execute_guarded(
                spec,
                dry_run=True,
                voltage_v=13.4,
                rpm=0.0,
                dry_run_fn=lambda _c, _p: {"ok": True, "dry_run": True},
                live_fn=lambda _c, _p, _g: {"ok": True},
            )
            plan_hash = dry["plan_hash"]

            def _live_unconfirmed(_c: Any, _p: Any, _g: Any) -> dict[str, Any]:
                return {
                    "ok": False,
                    "ta_process_launched": True,
                    "exit_code": 0,
                    "execution_confirmed": False,
                    "execution_state": "UNKNOWN",
                    "execution_outcome": "UNKNOWN",
                    "unresolved": True,
                    "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                    "process_left_running": False,
                    "stdout_tail": "TA exited without report",
                    "error": "No fresh report generated",
                }

            live = orch.execute_guarded(
                spec,
                dry_run=False,
                confirm_plan_hash=plan_hash,
                voltage_v=13.4,
                rpm=0.0,
                dry_run_fn=lambda _c, _p: {"ok": True},
                live_fn=_live_unconfirmed,
            )
            assert live["ok"] is False
            assert live["execution_state"] == "UNKNOWN"
            assert live["bus_latched_unresolved"] is True

            # Simulate MCP server restart: brand-new VehicleBusArbiter reading persisted bus_state_file
            restarted_arbiter = VehicleBusArbiter(
                state_file=Path(cfg.safety.bus_state_file),
                mutex_name=cfg.safety.bus_mutex_name,
            )
            unresolved_after = restarted_arbiter.get_unresolved_operations()
            assert len(unresolved_after) >= 1
            st = restarted_arbiter.status()
            assert len(st.get("unresolved_operations") or []) >= 1
            with pytest.raises(Exception) as exc_info:
                with restarted_arbiter.acquire("ista_operation", "retry_ta", interface="ENET"):
                    pass
            assert "unresolved" in str(exc_info.value).lower() or "unknown" in str(exc_info.value).lower()
        finally:
            orch.close()


# =============================================================================
# #28 [P1]: Block mutating TA launch when pre-launch snapshot is incomplete
# =============================================================================
class TestAudit3F28PreLaunchSnapshotGate:
    def test_new_and_empty_dirs_are_complete_while_cap_overflow_and_file_are_incomplete(
        self, tmp_path: Path
    ) -> None:
        # 1. Valid new (non-existent) directory
        new_dir = tmp_path / "brand_new_ta_dir"
        snap_new = _snapshot_result_dir_detailed(new_dir)
        assert snap_new["complete"] is True
        assert snap_new["dir_exists"] is False

        # 2. Valid existing empty directory
        empty_dir = tmp_path / "empty_ta_dir"
        empty_dir.mkdir()
        snap_empty = _snapshot_result_dir_detailed(empty_dir)
        assert snap_empty["complete"] is True
        assert snap_empty["dir_exists"] is True
        assert snap_empty["files"] == {}

        # 3. Max-files cap overflow
        cap_dir = tmp_path / "cap_ta_dir"
        cap_dir.mkdir()
        for i in range(4):
            (cap_dir / f"f{i}.xml").write_text("<x/>", encoding="utf-8")
        snap_cap = _snapshot_result_dir_detailed(cap_dir, max_files=2)
        assert snap_cap["complete"] is False
        assert snap_cap["truncated"] is True

        # 4. Path is a regular file (not a directory) -> incomplete
        not_dir = tmp_path / "not_a_dir.txt"
        not_dir.write_text("file", encoding="utf-8")
        snap_file = _snapshot_result_dir_detailed(not_dir)
        assert snap_file["complete"] is False

    def test_stat_permission_error_marks_snapshot_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rdir = tmp_path / "perm_dir"
        rdir.mkdir()
        target = rdir / "locked.xml"
        target.write_text("<x/>", encoding="utf-8")

        orig_stat = Path.stat

        def _fail_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "locked.xml":
                raise PermissionError("access denied")
            return orig_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", _fail_stat)
        snap = _snapshot_result_dir_detailed(rdir)
        assert snap["complete"] is False
        assert any("stat:locked.xml" in e for e in snap["errors"])

    def test_mutating_ta_tool_refuses_launch_when_pre_snapshot_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bmw_ai_bridge.tools import ista_live_tools

        res_dir = tmp_path / "ta_out"
        res_dir.mkdir()
        cfg_file = tmp_path / "ta_mut.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "TestAutomationResult": str(res_dir),
                    "VehicleVin": "WBA3A5C50CF256987",
                    "Actions": [{"Type": "ExecuteMeasurePlanAction"}],
                }
            ),
            encoding="utf-8",
        )

        # Register tools on a lightweight dummy MCP collector
        tools: dict[str, Any] = {}

        class _DummyMcp:
            def tool(self, **_kw: Any) -> Any:
                def _dec(fn: Any) -> Any:
                    tools[fn.__name__] = fn
                    return fn
                return _dec

        cfg = _isolated_cfg(tmp_path)
        cfg.safety.require_golden_backup = False
        orch = ExecutionOrchestrator(cfg)
        safety = orch.safety
        arbiter = orch.arbiter
        monkeypatch.setattr(arbiter, "external_bus_state", lambda **_kw: {"state": "clear", "processes": [], "error": ""})
        arbiter.record_vehicle_context(
            vin="WBA3A5C50CF256987",
            interface="ENET",
            target_ip="169.254.1.1",
            voltage_v=13.4,
            rpm=0.0,
            vehicle_speed_kmh=0.0,
            gear_position="P",
            telemetry_source="live_ediabas",
        )

        fake_net = MagicMock()
        fake_net.call.return_value = {"ok": True, "dry_run": True}

        ctx = MagicMock()
        ctx.cfg = cfg
        ctx.orch = orch
        ctx.arbiter = arbiter
        ctx.safety = safety
        ctx.ista_net = fake_net
        ctx.wrap_tool_errors = lambda fn: fn
        ctx._bounded = lambda obj, **_kw: json.dumps(obj)
        ctx._bounded_ro = lambda obj, **_kw: json.dumps(obj)
        ctx._latch_if_unresolved = lambda *_a, **_kw: None
        ctx._allowed_ta_result_roots = lambda: (tmp_path,)

        ista_live_tools.register_ista_live_tools(_DummyMcp(), ctx)
        abl_session = tools["ista_abl_session"]

        try:
            # Step 1: dry_run to obtain plan_hash
            dry_raw = abl_session(
                action="test_automation",
                test_automation_config_json=str(cfg_file),
                dry_run=True,
                vin="WBA3A5C50CF256987",
                enet_ip="169.254.1.1",
                voltage_v=13.4,
                rpm=0.0,
                allow_dme_flash=True,
                confirm_vehicle_stationary_pn_brake=True,
            )
            dry_res = json.loads(dry_raw)
            assert dry_res["ok"] is True, dry_res
            plan_hash = dry_res["plan_hash"]

            # Step 2: Force incomplete pre-launch snapshot before live launch
            fake_net.call.reset_mock()
            monkeypatch.setattr(
                ista_live_tools,
                "_snapshot_result_dir_detailed",
                lambda _p, **_kw: {
                    "files": {},
                    "complete": False,
                    "truncated": True,
                    "errors": ["max_files_limit_reached:10000"],
                    "skipped_symlinks": 0,
                    "dir_exists": True,
                    "max_files": 10000,
                },
            )
            live_raw = abl_session(
                action="test_automation",
                test_automation_config_json=str(cfg_file),
                dry_run=False,
                confirm_plan_hash=plan_hash,
                vin="WBA3A5C50CF256987",
                enet_ip="169.254.1.1",
                voltage_v=13.4,
                rpm=0.0,
                allow_dme_flash=True,
                confirm_vehicle_stationary_pn_brake=True,
            )
            live_res = json.loads(live_raw)
            assert live_res["ok"] is False
            assert live_res["error_code"] == "ERR_TA_SNAPSHOT_INCOMPLETE"
            assert live_res["ta_process_launched"] is False
            assert live_res["execution_outcome"] == "NOT_SENT"
            # Critical: TestAutomation worker MUST NOT be launched!
            fake_net.call.assert_not_called()
            assert arbiter.get_unresolved_operations() == []
        finally:
            orch.close()

    def test_csharp_gates_pre_launch_snapshot_completeness(self) -> None:
        prog = PROGRAM_CS.read_text(encoding="utf-8")
        runner = TA_RUNNER_CS.read_text(encoding="utf-8")
        assert 'pre_launch_snapshot_complete' in prog
        assert 'callerPreSnapComplete' in prog
        assert 'bool preLaunchSnapshotComplete = true' in runner
        assert 'if (isMutating && !preSnapshotComplete)' in runner
        assert '"ERR_TA_SNAPSHOT_INCOMPLETE"' in runner
        assert 'File.Exists(LongPath(rootDir))' in runner


# =============================================================================
# #29 [P1]: C# <-> Python final_report_file / correlated_report_files contract
# =============================================================================
class TestAudit3F29FinalReportContract:
    def test_extracts_canonical_csharp_fields_and_resolves_relative_paths(self, tmp_path: Path) -> None:
        rdir = tmp_path / "res"
        (rdir / "sub").mkdir(parents=True)
        final_p = rdir / "sub" / "final_report.xml"
        other_p = rdir / "aux_report.xml"
        final_p.write_text("<ok/>", encoding="utf-8")
        other_p.write_text("<aux/>", encoding="utf-8")

        payload = {
            "ok": True,
            "final_report_file": "sub/final_report.xml",
            "correlated_report_files": ["sub/final_report.xml", str(other_p)],
            "parsed_results": {
                "final_report_file": "sub/final_report.xml",
                "correlated_report_files": ["sub/final_report.xml", str(other_p)],
            },
        }
        finals = _extract_final_report_paths(payload, rdir)
        bounds = _extract_bound_report_paths(payload, rdir)
        exp_final = os.path.normcase(str(final_p.resolve()))
        exp_other = os.path.normcase(str(other_p.resolve()))
        assert finals == [exp_final]
        assert exp_final in bounds
        assert exp_other in bounds

    def test_missing_or_unchanged_final_report_file_refused_even_if_other_xml_changed(
        self, tmp_path: Path
    ) -> None:
        rdir = tmp_path / "res"
        rdir.mkdir()
        stale_final = rdir / "final_report.xml"
        stale_final.write_text("<old/>", encoding="utf-8")
        pre = _snapshot_result_dir_detailed(rdir)

        # Another XML file is created in this run, while indicated final_report_file is unchanged!
        other_xml = rdir / "other_step.xml"
        other_xml.write_text("<step status='OK'/>", encoding="utf-8")

        csharp_payload_unchanged = {
            "ok": True,
            "pre_snapshot_complete": True, "post_snapshot_complete": True, "execution_confirmed": True,
            "final_report_file": str(stale_final),
            "correlated_report_files": [str(stale_final), str(other_xml)],
            "parsed_results": {
                "final_report_file": str(stale_final),
                "correlated_report_files": [str(stale_final), str(other_xml)],
            },
        }
        out_ro = _enforce_new_ta_report_artifact(csharp_payload_unchanged, rdir, pre)
        assert out_ro["ok"] is False
        assert out_ro["execution_confirmed"] is False
        assert out_ro["error_code"] == "ERR_STALE_OR_MISSING_TA_REPORT"

        # Case 2: final_report_file vanished (deleted) while other_step.xml changed
        stale_final.unlink()
        out_missing = _enforce_new_ta_report_artifact(csharp_payload_unchanged, rdir, pre, is_mutating=True)
        assert out_missing["ok"] is False
        assert out_missing["execution_confirmed"] is False
        assert out_missing["execution_state"] == "UNKNOWN"
        assert out_missing["execution_outcome"] == "UNKNOWN"
        assert out_missing["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert out_missing["diagnostic_error_code"] == "ERR_STALE_OR_MISSING_TA_REPORT"

    def test_fresh_relative_final_report_file_confirmed(self, tmp_path: Path) -> None:
        rdir = tmp_path / "res"
        rdir.mkdir()
        pre = _snapshot_result_dir_detailed(rdir)

        fresh_final = rdir / "run_final.xml"
        fresh_final.write_text("<TestAutomationResult status='OK'/>", encoding="utf-8")

        csharp_payload = {
            "ok": True,
            "pre_snapshot_complete": True, "post_snapshot_complete": True, "execution_confirmed": True,
            "final_report_file": "run_final.xml",
            "correlated_report_files": ["run_final.xml"],
            "parsed_results": {
                "final_report_file": "run_final.xml",
                "correlated_report_files": ["run_final.xml"],
            },
        }
        out = _enforce_new_ta_report_artifact(csharp_payload, rdir, pre, is_mutating=True)
        assert out["ok"] is True
        assert out["execution_confirmed"] is True
        assert out["execution_outcome"] == "CONFIRMED_OK"
        assert len(out["bound_report_artifacts"]) == 1


# =============================================================================
# #30 [P1]: Read-only TA IPC loss: separate parent_exited vs tree_terminated
# =============================================================================
class TestAudit3F30TaProcessTreeTermination:
    def test_terminate_and_reap_separates_parent_exited_and_tree_terminated(self) -> None:
        class _FakeProc:
            pid = 4242

            def __init__(self) -> None:
                self._exited = False

            def poll(self) -> int | None:
                return 0 if self._exited else None

            def wait(self, timeout: float | None = None) -> int:
                self._exited = True
                return 0

            def terminate(self) -> None:
                self._exited = True

            def kill(self) -> None:
                self._exited = True

        # Tree kill failed, parent exited -> parent_exited=True, tree_terminated=False
        r_partial = terminate_and_reap_process(_FakeProc(), kill_tree_fn=lambda _pid: False)
        assert r_partial["parent_exited"] is True
        assert r_partial["tree_terminated"] is False

        # Tree kill succeeded and parent exited -> both True
        r_full = terminate_and_reap_process(_FakeProc(), kill_tree_fn=lambda _pid: True)
        assert r_full["parent_exited"] is True
        assert r_full["tree_terminated"] is True

    def _make_fake_client(
        self,
        tmp_path: Path,
        *,
        q_items: list[str | None],
        poll_return: int | None,
        cleanup_return: dict[str, bool],
    ) -> tuple[IstaDotNetClient, list[dict[str, Any]]]:
        cfg = _isolated_cfg(tmp_path)
        client = IstaDotNetClient(cfg)
        q: queue.Queue[str | None] = queue.Queue()
        for item in q_items:
            q.put(item)

        fake_proc = MagicMock()
        fake_proc.pid = 7777
        fake_proc.returncode = poll_return
        fake_proc.poll.return_value = poll_return
        fake_proc.stdin = MagicMock()

        client._proc = fake_proc
        client._stdout_q = q
        client._detach_ev = threading.Event()
        client._stderr_log_path = tmp_path / "stderr.log"

        cleanup_calls: list[dict[str, Any]] = []

        def _fake_cleanup(*, kill_if_alive: bool = True, dcan: bool = False, close_stdin: bool = True) -> dict[str, bool]:
            cleanup_calls.append({"kill_if_alive": kill_if_alive, "dcan": dcan, "close_stdin": close_stdin})
            if cleanup_return.get("parent_exited"):
                fake_proc.poll.return_value = 0
                fake_proc.returncode = 0
            return dict(cleanup_return)

        client._cleanup_handles = _fake_cleanup  # type: ignore[method-assign]
        client._ensure_started = lambda **_kw: (fake_proc, q)  # type: ignore[method-assign]
        return client, cleanup_calls

    def test_ro_ta_timeout_parent_exited_but_tree_not_terminated_returns_unknown(
        self, tmp_path: Path
    ) -> None:
        client, calls = self._make_fake_client(
            tmp_path,
            q_items=[],
            poll_return=0,
            cleanup_return={"parent_exited": True, "tree_terminated": False, "tree_kill_confirmed": False},
        )
        res = client.call(
            "ista_test_automation",
            {"config_json_path": str(tmp_path / "ro.json"), "dry_run": False},
            timeout_s=0.05,
            authorize_write=False,
        )
        assert calls and calls[0]["kill_if_alive"] is True
        assert res["ok"] is False
        assert res["execution_state"] == "UNKNOWN"
        assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert res["process_left_running"] is True
        assert res["parent_exited"] is True
        assert res["tree_terminated"] is False

    def test_ro_ta_timeout_both_parent_and_tree_terminated_raises_timeout_without_latch(
        self, tmp_path: Path
    ) -> None:
        client, calls = self._make_fake_client(
            tmp_path,
            q_items=[],
            poll_return=None,
            cleanup_return={"parent_exited": True, "tree_terminated": True, "tree_kill_confirmed": True},
        )
        with pytest.raises(TimeoutError):
            client.call(
                "ista_test_automation",
                {"config_json_path": str(tmp_path / "ro.json"), "dry_run": False},
                timeout_s=0.05,
                authorize_write=False,
            )
        assert calls and calls[0]["kill_if_alive"] is True

    def test_ro_ta_eof_without_response_frame_latches_unknown(self, tmp_path: Path) -> None:
        client, _calls = self._make_fake_client(
            tmp_path,
            q_items=[None],
            poll_return=0,
            cleanup_return={"parent_exited": True, "tree_terminated": False, "tree_kill_confirmed": False},
        )
        res = client.call(
            "ista_test_automation",
            {"config_json_path": str(tmp_path / "ro.json"), "dry_run": False},
            timeout_s=1.0,
            authorize_write=False,
        )
        assert res["ok"] is False
        assert res["execution_state"] == "UNKNOWN"
        assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
        assert res["process_left_running"] is True
        assert res["parent_exited"] is True
        assert res["tree_terminated"] is False

    def test_mutating_ta_timeout_never_kills_process_tree(self, tmp_path: Path) -> None:
        client, calls = self._make_fake_client(
            tmp_path,
            q_items=[],
            poll_return=None,
            cleanup_return={"parent_exited": False, "tree_terminated": False, "tree_kill_confirmed": False},
        )
        res = client.call(
            "ista_test_automation",
            {"config_json_path": str(tmp_path / "mut.json"), "dry_run": False},
            timeout_s=0.05,
            authorize_write=True,
            allow_mutating_ta=True,
        )
        assert calls and calls[0]["kill_if_alive"] is False
        assert res["ok"] is False
        assert res["execution_state"] == "UNKNOWN"
        assert res["process_left_running"] is True
        assert res["parent_exited"] is False
        assert res["tree_terminated"] is False
