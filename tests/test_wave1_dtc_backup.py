"""Wave 1A regression tests for C01, C02, C03 (DTC backup/dedup/IS verification) and D02 (ediabas_run_job timeout_ms plan binding)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.file_io import atomic_write_file, atomic_write_text_durable
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.server import create_server

VIN_TEST = "WBXHT3C30G5E48324"
IP_TEST = "169.254.10.20"


def _setup_live_env(
    cfg: BridgeConfig,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[ExecutionOrchestrator, dict[str, Any]]:
    orch = ExecutionOrchestrator(cfg)
    mcp = create_server(orchestrator=orch)
    tools = mcp._tool_manager._tools
    monkeypatch.setattr(
        orch.arbiter,
        "external_bus_state",
        lambda: {"state": "clear", "processes": [], "error": ""},
    )
    orch.arbiter.record_vehicle_context(
        vin=VIN_TEST,
        interface="ENET",
        target_ip=IP_TEST,
        voltage_v=13.4,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )
    return orch, tools


class TestC01DurablePreClearSnapshot:
    def test_atomic_write_text_durable_propagates_fsync_error_and_preserves_prior_file(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = tmp_path / "snapshot.json"
        prior_content = '{"vin":"PRIOR","ecus":{"bdc":{"ok":true}}}'
        target.write_text(prior_content, encoding="utf-8")

        def _boom_fsync(_fd: int) -> None:
            raise OSError("simulated fsync I/O failure")

        monkeypatch.setattr(os, "fsync", _boom_fsync)

        with pytest.raises(OSError, match="simulated fsync I/O failure"):
            atomic_write_text_durable(target, '{"vin":"NEW","ecus":{}}')

        # Prior snapshot must remain completely intact and no temp files left behind
        assert target.read_text(encoding="utf-8") == prior_content
        assert [p.name for p in tmp_path.iterdir()] == ["snapshot.json"]

        # Non-strict atomic_write_file preserves legacy suppression when strict_fsync=False
        atomic_write_file(
            target,
            lambda p: p.write_text('{"vin":"NON_STRICT"}', encoding="utf-8"),
            strict_fsync=False,
        )
        assert target.read_text(encoding="utf-8") == '{"vin":"NON_STRICT"}'

    @pytest.mark.parametrize("fail_mode", ["write", "fsync", "replace"])
    def test_first_ecu_snapshot_failure_aborts_before_fs_loeschen(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
        fail_mode: str,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[tuple[str, str]] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    seen_jobs.append((str(p.get("sgbd")), str(p.get("job")).upper()))
                    if str(p.get("job")).upper() == "FS_LESEN":
                        return {
                            "ok": True,
                            "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x8041B6", "F_ORT_TEXT": "Lamp fault"}],
                        }
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry

            if fail_mode == "write":
                import bmw_ai_bridge.tools.ediabas_tools as ed_mod

                def _fail_write(*_a: Any, **_kw: Any) -> None:
                    raise OSError("ENOSPC: disk full")

                monkeypatch.setattr(ed_mod, "atomic_write_text_durable", _fail_write)
            elif fail_mode == "fsync":
                import bmw_ai_bridge.tools.ediabas_tools as ed_mod

                real_fsync = os.fsync
                real_durable = ed_mod.atomic_write_text_durable
                in_snapshot = [False]

                def _fail_fsync(fd: int) -> None:
                    if in_snapshot[0]:
                        raise OSError("EIO: fsync failed")
                    real_fsync(fd)

                def _scoped_durable(path: Any, *a: Any, **kw: Any) -> Any:
                    if "pre_clear_dtc_" in str(path):
                        in_snapshot[0] = True
                        try:
                            return real_durable(path, *a, **kw)
                        finally:
                            in_snapshot[0] = False
                    return real_durable(path, *a, **kw)

                monkeypatch.setattr(os, "fsync", _fail_fsync)
                monkeypatch.setattr(ed_mod, "atomic_write_text_durable", _scoped_durable)
            else:
                real_replace = os.replace

                def _fail_replace(src: Any, dst: Any) -> None:
                    if "pre_clear_dtc_" in str(dst):
                        raise OSError("EXDEV: replace failed")
                    real_replace(src, dst)

                monkeypatch.setattr(os, "replace", _fail_replace)

            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False, live
            assert live.get("error_code") == "ERR_BACKUP_WRITE_FAILED", live
            assert live.get("cleared_ok") == 0, live
            assert not live.get("pre_clear_snapshot_path"), live
            # Zero FS_LOESCHEN or IS_LOESCHEN calls and second ECU never touched
            assert seen_jobs == [("bdc", "FS_LESEN")], seen_jobs
        finally:
            orch.close()

    def test_second_ecu_snapshot_failure_aborts_and_preserves_first_ecu_snapshot(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[tuple[str, str]] = []
            fs_reads: dict[str, int] = {}

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    sg = str(p.get("sgbd"))
                    jb = str(p.get("job")).upper()
                    seen_jobs.append((sg, jb))
                    if jb == "FS_LESEN":
                        fs_reads[sg] = fs_reads.get(sg, 0) + 1
                        if fs_reads[sg] == 1:
                            code = "0x8041B6" if sg == "bdc" else "0x140010"
                            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": code}]}
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8", "dsc"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry

            import bmw_ai_bridge.tools.ediabas_tools as ed_mod

            real_durable = ed_mod.atomic_write_text_durable
            write_calls = {"n": 0}

            def _fail_on_second_snapshot(path: Path, text: str, **kw: Any) -> None:
                write_calls["n"] += 1
                if write_calls["n"] >= 2:
                    # Simulate fsync failure via atomic_write_text_durable after 1st ECU succeeded
                    raise OSError("ENOSPC on second ECU snapshot")
                real_durable(path, text, **kw)

            monkeypatch.setattr(ed_mod, "atomic_write_text_durable", _fail_on_second_snapshot)

            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8", "dsc"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False, live
            assert live.get("error_code") == "ERR_BACKUP_WRITE_FAILED", live
            assert live.get("partial_ok") is True, live
            assert live.get("cleared_ok") == 1, live
            assert live.get("total") == 3, live
            # First ECU cleared + verified; second ECU read pre-clear only (0 FS_LOESCHEN); third ECU never touched!
            assert seen_jobs == [
                ("bdc", "FS_LESEN"),
                ("bdc", "FS_LOESCHEN"),
                ("bdc", "FS_LESEN"),
                ("dme_bx8", "FS_LESEN"),
            ], seen_jobs
            assert len(live["results"]) == 2
            assert live["results"][0]["sgbd"] == "bdc" and live["results"][0]["verified"] is True
            assert live["results"][1]["sgbd"] == "dme_bx8" and live["results"][1]["clear_fs"] is None

            # Prior snapshot on disk must still be valid JSON with ECU 1's pre-clear DTCs intact
            snap_path = Path(str(live.get("pre_clear_snapshot_path") or ""))
            assert snap_path.is_file(), live
            snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
            assert list(snap_data["ecus"].keys()) == ["bdc"]
            assert "8041B6" in json.dumps(snap_data["ecus"]["bdc"])
            # No redundant rewrite happened after ECU 1 succeeded
            assert write_calls["n"] == 2
        finally:
            orch.close()


class TestC02DeduplicateTargets:
    def test_duplicate_case_variants_deduplicated_in_preview_and_live(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[tuple[str, str]] = []
            fs_read_counts: dict[str, int] = {}

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    sg = str(p.get("sgbd"))
                    jb = str(p.get("job")).upper()
                    seen_jobs.append((sg, jb))
                    if jb == "FS_LESEN":
                        fs_read_counts[sg] = fs_read_counts.get(sg, 0) + 1
                        if fs_read_counts[sg] == 1:
                            code = "0x8041B6" if sg == "bdc" else "0x140010"
                            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": code}]}
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "BDC", "dme_bx8"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry
            assert dry["sgbd_list"] == ["bdc", "dme_bx8"], dry
            assert dry.get("deduplicated_targets_removed") == ["BDC"], dry

            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "BDC", "dme_bx8"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is True, live
            assert live["total"] == 2 and live["cleared_ok"] == 2, live
            assert [r["sgbd"] for r in live["results"]] == ["bdc", "dme_bx8"]
            clear_calls = [sg for sg, jb in seen_jobs if jb == "FS_LOESCHEN"]
            assert clear_calls == ["bdc", "dme_bx8"], seen_jobs

            snap_path = Path(str(live.get("pre_clear_snapshot_path") or ""))
            assert snap_path.is_file()
            snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
            assert list(snap_data["ecus"].keys()) == ["bdc", "dme_bx8"]
            assert "8041B6" in json.dumps(snap_data["ecus"]["bdc"])
            assert "140010" in json.dumps(snap_data["ecus"]["dme_bx8"])
        finally:
            orch.close()

    def test_group_and_concrete_prg_are_not_merged(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_clears: list[str] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    if str(p.get("job")).upper() == "FS_LOESCHEN":
                        seen_clears.append(str(p.get("sgbd")))
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["g_cas", "bdc"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True
            assert dry["sgbd_list"] == ["g_cas", "bdc"], dry

            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["g_cas", "bdc"],
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is True and live["total"] == 2 and live["cleared_ok"] == 2
            assert seen_clears == ["g_cas", "bdc"]
        finally:
            orch.close()


class TestC03InfoMemoryVerification:
    def test_fs_loeschen_normal_denial_blocks_is_loeschen(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[tuple[str, str]] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    sg = str(p.get("sgbd"))
                    jb = str(p.get("job")).upper()
                    seen_jobs.append((sg, jb))
                    if jb == "FS_LOESCHEN":
                        return {"ok": False, "job_status": "ERROR_ECU_CONDITIONS_NOT_CORRECT", "error": "Denied"}
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True

            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False and live["cleared_ok"] == 0, live
            assert not any(jb == "IS_LOESCHEN" for _, jb in seen_jobs), seen_jobs
            assert seen_jobs == [("bdc", "FS_LESEN"), ("bdc", "IS_LESEN"), ("bdc", "FS_LOESCHEN")], seen_jobs
            rec = live["results"][0]
            assert rec["fs_verified"] is False
            assert rec["is_verified"] is False
            assert rec["verified"] is False
            assert rec["clear_is"] is None
        finally:
            orch.close()

    def test_fs_loeschen_unknown_halts_entire_batch(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[tuple[str, str]] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    p = params or {}
                    sg = str(p.get("sgbd"))
                    jb = str(p.get("job")).upper()
                    seen_jobs.append((sg, jb))
                    if jb == "FS_LOESCHEN":
                        return {
                            "ok": False,
                            "timed_out": True,
                            "execution_state": "UNKNOWN",
                            "process_left_running": True,
                            "pid": 4242,
                        }
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc", "dme_bx8"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False
            assert live.get("execution_state") == "UNKNOWN"
            assert seen_jobs == [("bdc", "FS_LESEN"), ("bdc", "IS_LESEN"), ("bdc", "FS_LOESCHEN")], seen_jobs
        finally:
            orch.close()

    def test_remaining_is_entries_prevent_verified_true(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            fs_count = {"n": 0}
            is_count = {"n": 0}

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job")).upper()
                    if jb == "FS_LESEN":
                        fs_count["n"] += 1
                        if fs_count["n"] == 1:
                            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x8041B6"}]}
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                    if jb == "IS_LESEN":
                        is_count["n"] += 1
                        # Info memory entry remains even after IS_LOESCHEN!
                        return {
                            "ok": True,
                            "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x93076A", "F_ORT_TEXT": "Info persistent"}],
                        }
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False and live["cleared_ok"] == 0, live
            rec = live["results"][0]
            assert rec["fs_verified"] is True, rec
            assert rec["is_verified"] is False, rec
            assert rec["verified"] is False, rec
            assert rec["remaining_is_dtcs"] == ["93076A"], rec
            assert rec["remaining_is_count"] == 1, rec
            assert "remaining" in str(rec.get("is_verification_note") or "").lower(), rec
        finally:
            orch.close()

    def test_unsupported_is_lesen_reports_unverified_is_with_note(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            seen_jobs: list[str] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job")).upper()
                    seen_jobs.append(jb)
                    if jb == "IS_LESEN":
                        return {
                            "ok": False,
                            "job_status": "ERROR_JOB_NOT_FOUND",
                            "error_text": "SYS-0010: JOB NOT FOUND",
                        }
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False and live["cleared_ok"] == 0, live
            # P1-20: NEVER invoke IS_LOESCHEN when IS_LESEN is unsupported!
            assert seen_jobs.count("IS_LOESCHEN") == 0, seen_jobs
            assert seen_jobs == ["FS_LESEN", "IS_LESEN", "FS_LOESCHEN", "FS_LESEN"], seen_jobs
            rec = live["results"][0]
            assert rec["fs_verified"] is True, rec
            assert rec["fs"]["verified"] is True, rec
            assert rec["clear_is"] is None, rec
            assert rec["is_verified"] is False, rec
            assert rec["verified"] is False, rec
            assert rec.get("is_skipped_reason"), rec
            note = str(rec.get("is_verification_note") or "")
            assert "IS_LESEN" in note and "not support" in note.lower(), rec
        finally:
            orch.close()

    def test_complete_fs_and_is_clear_verifies_both_and_persists_separate_snapshots(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            counts: dict[str, int] = {}
            seen_jobs: list[str] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job")).upper()
                    seen_jobs.append(jb)
                    counts[jb] = counts.get(jb, 0) + 1
                    if jb == "FS_LESEN":
                        if counts[jb] == 1:
                            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x8041B6"}]}
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                    if jb == "IS_LESEN":
                        if counts[jb] == 1:
                            return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"I_ORT_NR": "0x93076A"}]}
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is True and live["cleared_ok"] == 1, live
            assert seen_jobs == ["FS_LESEN", "IS_LESEN", "FS_LOESCHEN", "IS_LOESCHEN", "FS_LESEN", "IS_LESEN"], seen_jobs
            rec = live["results"][0]
            assert rec["fs_verified"] is True
            assert rec["is_verified"] is True
            assert rec["verified"] is True
            assert rec["remaining_dtc_count"] == 0
            assert rec["remaining_is_count"] == 0

            # Verify persisted pre-clear snapshot separates FS_LESEN and IS_LESEN
            snap_path = Path(str(live.get("pre_clear_snapshot_path") or ""))
            assert snap_path.is_file()
            snap_data = json.loads(snap_path.read_text(encoding="utf-8"))
            assert "8041B6" in json.dumps(snap_data["ecus"]["bdc"])
            assert "93076A" not in json.dumps(snap_data["ecus"]["bdc"])
            assert "93076A" in json.dumps(snap_data["info_memory"]["bdc"])
        finally:
            orch.close()


class TestD02RunJobTimeoutBinding:
    def test_changing_timeout_ms_invalidates_plan_hash_and_clamped_equivalents_match(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        orch, tools = _setup_live_env(cfg, monkeypatch)
        try:
            called_params: list[dict[str, Any]] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    called_params.append(dict(params or {}))
                    return {"ok": True, "job_status": "OKAY", "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            # 1. Dry-run preview exposes normalized timeout_ms; changing it in live invalidates plan_hash
            dry1 = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=30000,
                    dry_run=True,
                )
            )
            assert dry1["ok"] is True and dry1.get("plan_hash"), dry1
            assert dry1.get("timeout_ms") == 30000, dry1

            live_mismatch = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=60000,
                    dry_run=False,
                    confirm_plan_hash=dry1["plan_hash"],
                )
            )
            assert live_mismatch["ok"] is False, live_mismatch
            assert live_mismatch.get("error_code") == "ERR_PLAN_HASH_MISMATCH", live_mismatch
            assert called_params == [], called_params

            # 2. Equivalent lower-clamped timeout values (500 -> 1000 and 1000 -> 1000) match!
            dry_low = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=500,
                    dry_run=True,
                )
            )
            assert dry_low["ok"] is True and dry_low.get("plan_hash"), dry_low
            assert dry_low.get("timeout_ms") == 1000, dry_low

            live_low = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=1000,
                    dry_run=False,
                    confirm_plan_hash=dry_low["plan_hash"],
                )
            )
            assert live_low["ok"] is True, live_low
            assert len(called_params) == 1 and called_params[0]["timeout_ms"] == 1000

            # 3. Equivalent upper-clamped timeout values (999999 -> 300000 and 300000 -> 300000) match!
            dry_high = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=999999,
                    dry_run=True,
                )
            )
            assert dry_high["ok"] is True and dry_high.get("plan_hash"), dry_high
            assert dry_high.get("timeout_ms") == 300000, dry_high

            live_high = json.loads(
                tools["ediabas_run_job"].fn(
                    sgbd="bdc",
                    job="STEUERN_BATTERIETAUSCH_REGISTRIEREN",
                    vin=VIN_TEST,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    timeout_ms=300000,
                    dry_run=False,
                    confirm_plan_hash=dry_high["plan_hash"],
                )
            )
            assert live_high["ok"] is True, live_high
            assert len(called_params) == 2 and called_params[1]["timeout_ms"] == 300000
        finally:
            orch.close()
