"""Wave 3C regression tests: C08 (full 17-char VIN), C09 (shared result_dir & pre-registration),
C10 (per-attempt reserved dir + pre-launch snapshot), C13 (bounded 16 MiB+1 TA config read),
and C02 (case-insensitive ECU reset deduplication).
"""

from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.arbiter as _arb_mod
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.mcp_helpers.ta_classifier import (
    classify_test_automation_config,
    extract_test_automation_result_dir,
    validate_test_automation_target_binding,
)
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.tools.ista_live_tools import (
    _TA_CONFIG_MAX_BYTES,
    _diff_result_dir_snapshot,
    _read_bounded_ta_config,
    _snapshot_result_dir,
)

VIN_A = "WBA5R1C07LFH12345"
VIN_B = "WBXHT3C30G5E00001"
IP_A = "169.254.1.10"


def _make_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[BridgeConfig, ExecutionOrchestrator, dict[str, Any]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "w3c_data"
    cfg.safety.bus_state_file = str(tmp_path / "w3c_bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W3C_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_golden_backup = True
    for d in (cfg.paths.data_dir, cfg.paths.exports_dir, cfg.paths.backups_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Create verified Golden Backup for VIN_A
    bdir = cfg.paths.backups_dir / VIN_A / "20261225_180000"
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = bdir / "FA.xml"
    svt_file = bdir / "SVT_ist.xml"
    ncd_file = bdir / "CAFD_000017BE_000_000_001.ncd"
    fa_file.write_text(
        f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_A}"/><standardFA series="G020"/></fa></faList>',
        encoding="utf-8",
    )
    svt_file.write_text(
        f'<?xml version="1.0"?><svt><vin>{VIN_A}</vin><ecu diagAddress="40"/></svt>',
        encoding="utf-8",
    )
    ncd_file.write_bytes(b"\x01\x02\x03\x04")
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": VIN_A,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "has_fa": True,
        "has_svt": True,
        "ncd_count": 1,
        "files": {
            "fa_xml": str(fa_file),
            "svt_ist_xml": str(svt_file),
            "ncd_40_000017be": str(ncd_file),
        },
        "sha256": {
            "fa_xml": sha256_file(fa_file),
            "svt_ist_xml": sha256_file(svt_file),
            "ncd_40_000017be": sha256_file(ncd_file),
        },
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda **_kw: {"state": "clear", "processes": [], "error": ""})
    monkeypatch.setattr(_arb_mod, "_has_live_process_by_name", lambda _img: False)
    monkeypatch.setattr(_arb_mod, "_is_pid_alive", lambda *_a, **_kw: False)

    orch.arbiter.record_vehicle_context(
        vin=VIN_A,
        interface="ENET",
        target_ip=IP_A,
        voltage_v=13.8,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )
    return cfg, orch, tools


# =============================================================================
# C08 — Unambiguous full 17-char VIN required for mutating TestAutomation
# =============================================================================


class TestC08MutatingTaFullVinBinding:
    def test_missing_vin_rejected_for_mutating_allowed_for_readonly(self, tmp_path: Path) -> None:
        cfg_p = tmp_path / "no_vin.json"
        cfg_p.write_text(
            json.dumps({
                "TestAutomationResult": str(tmp_path / "res"),
                "VehiclesActions": [{"Actions": [{"Name": "TestAction", "Parameters": {}}]}],
            }),
            encoding="utf-8",
        )
        # Mutating / require_full_vin MUST reject missing VIN
        err_mut = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", is_mutating=True,
        )
        assert err_mut is not None and "17-character" in err_mut

        err_req = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", require_full_vin=True,
        )
        assert err_req is not None and "17-character" in err_req

        # Read-only stays relaxed
        err_ro = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", is_mutating=False,
        )
        assert err_ro is None

    def test_short_7_char_vin_suffix_rejected_for_mutating_allowed_for_readonly(self, tmp_path: Path) -> None:
        cfg_p = tmp_path / "short_vin.json"
        cfg_p.write_text(
            json.dumps({
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A[-7:]}},
                        {"Name": "TestAction", "Parameters": {}},
                    ]
                }]
            }),
            encoding="utf-8",
        )
        err_mut = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", is_mutating=True,
        )
        assert err_mut is not None and "7-character" in err_mut

        # Read-only still accepts matching 7-char suffix
        err_ro = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", is_mutating=False,
        )
        assert err_ro is None

    def test_conflicting_vin_fields_rejected_for_mutating(self, tmp_path: Path) -> None:
        cfg_p = tmp_path / "conflict_vin.json"
        cfg_p.write_text(
            json.dumps({
                "Vin": VIN_A,
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"VehicleVin": VIN_B}},
                        {"Name": "TestAction", "Parameters": {}},
                    ]
                }]
            }),
            encoding="utf-8",
        )
        err_mut = validate_test_automation_target_binding(
            cfg_p, expected_ip=IP_A, expected_vin=VIN_A, expected_interface="ENET", is_mutating=True,
        )
        assert err_mut is not None and "Conflicting VIN" in err_mut

    def test_full_17_char_matching_vin_accepted_for_mutating(self, tmp_path: Path) -> None:
        cfg_p = tmp_path / "full_vin.json"
        cfg_p.write_text(
            json.dumps({
                "TestAutomationResult": str(tmp_path / "res"),
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A}},
                        {"Name": "TestAction", "Parameters": {}},
                    ]
                }]
            }),
            encoding="utf-8",
        )
        err_mut = validate_test_automation_target_binding(
            cfg_p,
            expected_ip=IP_A,
            expected_vin=VIN_A,
            expected_interface="ENET",
            allowed_result_roots=(tmp_path,),
            is_mutating=True,
            require_full_vin=True,
            require_result_dir=True,
        )
        assert err_mut is None

    def test_e2e_mutating_ta_rejects_short_vin_and_accepts_full_vin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            worker_calls: list[tuple[str, dict[str, Any]]] = []
            monkeypatch.setattr(
                orch.ista_net,
                "call",
                lambda cmd, params=None, **kw: (worker_calls.append((cmd, dict(params or {}))) or {"ok": True}),
            )

            short_cfg = cfg.paths.exports_dir / "ta_short.json"
            short_cfg.write_text(
                json.dumps({
                    "TestAutomationResult": str(cfg.paths.exports_dir / "res_short"),
                    "VehiclesActions": [{
                        "Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A[-7:]}},
                            {"Name": "TestAction", "Parameters": {}},
                        ]
                    }]
                }),
                encoding="utf-8",
            )
            r_short = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(short_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=True,
            ))
            assert r_short["ok"] is False
            assert r_short["error_code"] == "ERR_SAFETY_BLOCKED"
            assert r_short.get("plan_registered") is False
            assert len(worker_calls) == 0

            full_cfg = cfg.paths.exports_dir / "ta_full.json"
            full_cfg.write_text(
                json.dumps({
                    "TestAutomationResult": str(cfg.paths.exports_dir / "res_full"),
                    "VehiclesActions": [{
                        "Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A}},
                            {"Name": "TestAction", "Parameters": {}},
                        ]
                    }]
                }),
                encoding="utf-8",
            )
            r_full = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(full_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=True,
            ))
            assert r_full["ok"] is True
            assert r_full.get("plan_registered") is True
            assert len(r_full.get("plan_hash", "")) == 16
        finally:
            orch.close()


# =============================================================================
# C09 — Shared result-dir extraction & pre-registration enforcement
# =============================================================================


class TestC09ResultDirExtractionAndEnforcement:
    def test_extract_test_automation_result_dir_variants(self, tmp_path: Path) -> None:
        valid_dir = str(tmp_path / "out_res")
        assert extract_test_automation_result_dir(
            json.dumps({"TestAutomationResult": valid_dir}).encode("utf-8")
        ) == valid_dir
        # Case-insensitive key + UTF-8 BOM
        bom_bytes = b"\xef\xbb\xbf" + json.dumps({"testautomationresult": f"  {valid_dir}  "}).encode("utf-8")
        assert extract_test_automation_result_dir(bom_bytes) == valid_dir
        # Missing, empty, whitespace, alternate key, non-string, duplicate keys -> ""
        assert extract_test_automation_result_dir(b"{}") == ""
        assert extract_test_automation_result_dir(json.dumps({"TestAutomationResult": "   "}).encode("utf-8")) == ""
        assert extract_test_automation_result_dir(json.dumps({"ResultDir": valid_dir}).encode("utf-8")) == ""
        assert extract_test_automation_result_dir(json.dumps({"result_dir": valid_dir}).encode("utf-8")) == ""
        assert extract_test_automation_result_dir(json.dumps({"TestAutomationResult": 123}).encode("utf-8")) == ""
        assert extract_test_automation_result_dir(
            f'{{"TestAutomationResult": "{valid_dir}", "testautomationresult": "{valid_dir}"}}'.encode("utf-8")
        ) == ""

    @pytest.mark.parametrize(
        "extra_root",
        [
            {},
            {"TestAutomationResult": ""},
            {"TestAutomationResult": "   "},
            {"ResultDir": "C:\\temp\\alt_only"},
        ],
    )
    def test_mutating_ta_missing_or_empty_result_dir_rejected_before_registration(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        extra_root: dict[str, Any],
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            worker_calls: list[Any] = []
            monkeypatch.setattr(
                orch.ista_net,
                "call",
                lambda cmd, params=None, **kw: (worker_calls.append((cmd, params)) or {"ok": True}),
            )
            bad_cfg = cfg.paths.exports_dir / "ta_no_resdir.json"
            payload: dict[str, Any] = {
                **extra_root,
                "VehiclesActions": [{
                    "Actions": [
                        {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A}},
                        {"Name": "TestAction", "Parameters": {}},
                    ]
                }],
            }
            bad_cfg.write_text(json.dumps(payload), encoding="utf-8")

            r_dry = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(bad_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=True,
            ))
            assert r_dry["ok"] is False
            assert r_dry["error_code"] == "ERR_SAFETY_BLOCKED"
            assert r_dry.get("plan_registered") is False
            assert orch.safety.list_plans() == []
            assert len(worker_calls) == 0

            r_live = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(bad_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=False,
                confirm_plan_hash="deadbeefdeadbeef",
            ))
            assert r_live["ok"] is False
            assert r_live["error_code"] == "ERR_SAFETY_BLOCKED"
            assert len(worker_calls) == 0
        finally:
            orch.close()

    def test_workflow_mode_run_does_not_fabricate_unconfigured_result_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            worker_calls: list[tuple[str, dict[str, Any]]] = []
            monkeypatch.setattr(
                orch.ista_net,
                "call",
                lambda cmd, params=None, **kw: (worker_calls.append((cmd, dict(params or {}))) or {"ok": True}),
            )

            ro_cfg = cfg.paths.exports_dir / "ro_no_resdir.json"
            ro_cfg.write_text(
                json.dumps({
                    "VehiclesActions": [{
                        "Actions": [{"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A}}]
                    }]
                }),
                encoding="utf-8",
            )

            # Without caller result_dir: must NOT fabricate ro_cfg.parent!
            r_run = json.loads(tools["ista_test_automation_workflow"].fn(
                mode="run",
                config_json_path=str(ro_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                dry_run=False,
            ))
            assert r_run["ok"] is True
            assert not r_run.get("result_dir"), f"Fabricated result_dir reported: {r_run.get('result_dir')}"
            assert str(ro_cfg.parent) != str(r_run.get("result_dir") or "")

            # With caller result_dir on unmodified JSON lacking TestAutomationResult: MUST reject with 0 worker calls!
            worker_calls.clear()
            r_conflict = json.loads(tools["ista_test_automation_workflow"].fn(
                mode="run",
                config_json_path=str(ro_cfg),
                result_dir=str(cfg.paths.exports_dir / "caller_invented"),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                dry_run=False,
            ))
            assert r_conflict["ok"] is False
            assert r_conflict["error_code"] == "ERR_INVALID_INPUT"
            assert len(worker_calls) == 0
        finally:
            orch.close()


# =============================================================================
# C10 — Per-attempt reserved result dir bound to plan_hash + pre-launch snapshot
# =============================================================================


class TestC10PerAttemptResultDirAndSnapshot:
    def test_two_abl_dry_runs_reserve_distinct_dirs_and_live_reuses_exact_planned_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            launched_configs: list[dict[str, Any]] = []

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "abl_inspect":
                    return {
                        "ok": True,
                        "abl_name": "ABL_TEST_C10",
                        "referenced_sgbds": ["bdc"],
                        "referenced_ediabas_jobs": ["STATUS_LESEN"],
                        "interaction_hints": [],
                    }
                if cmd == "ista_build_ta_config":
                    out_p = Path(p["out_config_path"])
                    res_d = Path(p["result_dir"])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    res_d.mkdir(parents=True, exist_ok=True)
                    sim = {
                        "TestAutomationResult": str(res_d),
                        "VehiclesActions": [{
                            "Actions": [
                                {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": p["vin"]}},
                                {"Name": "SearchAction", "Parameters": {}},
                            ]
                        }],
                    }
                    out_p.write_text(json.dumps(sim), encoding="utf-8")
                    return {
                        "ok": True,
                        "config_path": str(out_p),
                        "result_dir": str(res_d),
                        "abl_direct_execution_supported": True,
                        "supports_search_action": True,
                    }
                if cmd == "ista_test_automation":
                    if not p.get("dry_run", True):
                        cfg_bytes = Path(p["config_json_path"]).read_bytes()
                        rdir = Path(extract_test_automation_result_dir(cfg_bytes))
                        launched_configs.append({"params": dict(p), "result_dir": str(rdir)})
                        rdir.mkdir(parents=True, exist_ok=True)
                        (rdir / "report_attempt.xml").write_text("<report status='completed'/>", encoding="utf-8")
                        return {
                            "ok": True,
                            "dry_run": False,
                            "execution_confirmed": True,
                            "pre_snapshot_complete": True,
                            "post_snapshot_complete": True,
                            "final_report_file": str(rdir / "report_attempt.xml"),
                            "parsed_results": {
                                "ok": True,
                                "status": "ok",
                                "abl_executions": [{"name": "ABL_TEST_C10", "status": "completed"}],
                            },
                        }
                    return {"ok": True, "dry_run": True}
                return {"ok": False}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)

            dry1 = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_TEST_C10",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            dry2 = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_TEST_C10",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert dry1["ok"] is True and dry2["ok"] is True, (dry1, dry2)
            assert dry1["plan_hash"] != dry2["plan_hash"]
            assert dry1["result_dir"] != dry2["result_dir"]
            assert dry1["config_path"] != dry2["config_path"]
            assert dry1["attempt_tag"] != dry2["attempt_tag"]

            # Live execution for plan #1 MUST reuse plan #1's EXACT reserved result_dir (NOT plan #2 or a 3rd random dir!)
            live1 = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_TEST_C10",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=False,
                confirm_plan_hash=dry1["plan_hash"],
            ))
            assert live1["ok"] is True, live1
            assert Path(live1["result_dir"]).resolve() == Path(dry1["result_dir"]).resolve()
            assert len(launched_configs) == 1
            assert Path(launched_configs[0]["result_dir"]).resolve() == Path(dry1["result_dir"]).resolve()
        finally:
            orch.close()

    def test_external_ta_config_rejects_stale_report_and_accepts_new_report_preserving_old(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            shared_res_dir = cfg.paths.exports_dir / "ext_ta_res"
            shared_res_dir.mkdir(parents=True, exist_ok=True)
            old_report = shared_res_dir / "previous_report.xml"
            old_report.write_text("<report>old attempt</report>", encoding="utf-8")

            ext_cfg = cfg.paths.exports_dir / "ext_ta_mut.json"
            ext_cfg.write_text(
                json.dumps({
                    "TestAutomationResult": str(shared_res_dir),
                    "VehiclesActions": [{
                        "Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": VIN_A}},
                            {"Name": "TestAction", "Parameters": {}},
                        ]
                    }],
                }),
                encoding="utf-8",
            )

            mode_state = {"write_new": False}
            seen_pre_snaps: list[list[dict[str, Any]]] = []

            def _fake_ta(cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "ista_test_automation" and not p.get("dry_run", True):
                    seen_pre_snaps.append(list(p.get("pre_launch_snapshot") or []))
                    if mode_state["write_new"]:
                        (shared_res_dir / "fresh_report.xml").write_text("<report>new attempt</report>", encoding="utf-8")
                    return {
                        "ok": True, "exit_code": 0, "execution_confirmed": True,
                        "pre_snapshot_complete": True, "post_snapshot_complete": True,
                        "final_report_file": str(shared_res_dir / "fresh_report.xml" if mode_state["write_new"] else old_report),
                    }
                return {"ok": True, "dry_run": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ta)

            # Attempt 1: worker exits ok=True WITHOUT creating any new report -> MUST FAIL CLOSED & keep old_report!
            dry_a = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(ext_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=True,
            ))
            assert dry_a["ok"] is True

            live_stale = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(ext_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=False,
                confirm_plan_hash=dry_a["plan_hash"],
            ))
            assert live_stale["ok"] is False
            assert live_stale["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN"
            assert live_stale.get("diagnostic_error_code") == "ERR_STALE_OR_MISSING_TA_REPORT"
            assert live_stale.get("execution_state") == "UNKNOWN"
            assert live_stale.get("unresolved") is True
            assert old_report.exists() and old_report.read_text(encoding="utf-8") == "<report>old attempt</report>"
            assert len(seen_pre_snaps) == 1 and len(seen_pre_snaps[0]) == 1

            # #27: Attempt 1 latched the bus on UNKNOWN post-launch TA outcome; operator clears latch before Attempt 2.
            clr_latch = orch.arbiter.clear_unresolved_operation(operator_verified_ecu_state=True)
            assert clr_latch["ok"] is True, clr_latch

            # Attempt 2: worker creates a NEW report -> MUST PASS & preserve old_report!
            mode_state["write_new"] = True
            dry_b = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(ext_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=True,
            ))
            assert dry_b["ok"] is True

            live_fresh = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(ext_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=True,
                dry_run=False,
                confirm_plan_hash=dry_b["plan_hash"],
            ))
            assert live_fresh["ok"] is True, live_fresh
            assert live_fresh.get("new_report_artifact_count") == 1
            assert old_report.exists()
        finally:
            orch.close()

    def test_snapshot_helpers_detect_new_and_modified_files(self, tmp_path: Path) -> None:
        rdir = tmp_path / "snap_dir"
        rdir.mkdir()
        f1 = rdir / "a.xml"
        f1.write_text("alpha", encoding="utf-8")
        pre = _snapshot_result_dir(rdir)
        assert _diff_result_dir_snapshot(pre, _snapshot_result_dir(rdir)) == []

        f2 = rdir / "b.xml"
        f2.write_text("beta", encoding="utf-8")
        diff_new = _diff_result_dir_snapshot(pre, _snapshot_result_dir(rdir))
        assert len(diff_new) == 1 and diff_new[0].endswith("b.xml")


# =============================================================================
# C13 — Bounded single-pass 16 MiB + 1 TA config read + BOM handling
# =============================================================================


class TestC13BoundedTaConfigRead:
    def test_exact_16_mib_passes_and_16_mib_plus_1_rejected_with_bom(self, tmp_path: Path) -> None:
        bom = b"\xef\xbb\xbf"
        prefix = bom + b'{"TestAutomationResult":"C:\\\\temp\\\\r","VehiclesActions":[{"Actions":[{"Name":"WaitAction"}]}],"Description":"'
        suffix = b'"}'

        # Exact 16 MiB (including BOM) MUST pass!
        exact_pad_len = _TA_CONFIG_MAX_BYTES - len(prefix) - len(suffix)
        assert exact_pad_len > 0
        exact_path = tmp_path / "exact_16mib.json"
        exact_path.write_bytes(prefix + (b"A" * exact_pad_len) + suffix)
        assert exact_path.stat().st_size == _TA_CONFIG_MAX_BYTES

        raw_exact = _read_bounded_ta_config(exact_path)
        assert len(raw_exact) == _TA_CONFIG_MAX_BYTES
        assert extract_test_automation_result_dir(raw_exact) == "C:\\temp\\r"
        risk, _, _ = classify_test_automation_config(exact_path, config_bytes=raw_exact)
        assert risk == "read"

        # 16 MiB + 1 byte MUST be rejected cleanly before UTF-8 decoding!
        over_path = tmp_path / "over_16mib.json"
        over_path.write_bytes(prefix + (b"A" * (exact_pad_len + 1)) + suffix)
        assert over_path.stat().st_size == _TA_CONFIG_MAX_BYTES + 1

        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            _read_bounded_ta_config(over_path)

    def test_e2e_oversized_ta_config_rejected_without_calling_worker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            worker_calls: list[Any] = []
            monkeypatch.setattr(
                orch.ista_net,
                "call",
                lambda cmd, params=None, **kw: (worker_calls.append((cmd, params)) or {"ok": True}),
            )
            big_cfg = cfg.paths.exports_dir / "huge_ta.json"
            big_cfg.write_bytes(b" " * (_TA_CONFIG_MAX_BYTES + 1))

            r_sess = json.loads(tools["ista_abl_session"].fn(
                action="test_automation",
                test_automation_config_json=str(big_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                dry_run=True,
            ))
            assert r_sess["ok"] is False
            assert r_sess["error_code"] == "ERR_SAFETY_BLOCKED"
            assert len(worker_calls) == 0

            r_wf = json.loads(tools["ista_test_automation_workflow"].fn(
                mode="run",
                config_json_path=str(big_cfg),
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                dry_run=True,
            ))
            assert r_wf["ok"] is False
            assert r_wf["error_code"] == "ERR_SAFETY_BLOCKED"
            assert len(worker_calls) == 0
        finally:
            orch.close()


# =============================================================================
# C02 — Case-insensitive ECU reset target deduplication
# =============================================================================


class TestC02RebootEcusCaseInsensitiveDedup:
    def test_bdc_case_variants_deduplicate_to_single_target_and_single_reset(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            reset_calls: list[str] = []

            def _fake_ediabas(cmd: str, params: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "ediabas_init":
                    return {"ok": True}
                if cmd == "ediabas_job" and p.get("job") == "STEUERGERAETE_RESET":
                    reset_calls.append(str(p.get("sgbd")))
                    return {"ok": True, "job_status": "OKAY"}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ediabas)

            dry = json.loads(tools["ista_abl_session"].fn(
                action="reboot_ecus",
                ecu_sgbds=["bdc", "BDC"],
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert dry["ok"] is True, dry
            assert dry["target_sgbds"] == ["bdc"]

            live = json.loads(tools["ista_abl_session"].fn(
                action="reboot_ecus",
                ecu_sgbds=["bdc", "BDC"],
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=False,
                confirm_plan_hash=dry["plan_hash"],
            ))
            assert live["ok"] is True, live
            assert reset_calls == ["bdc"]
            assert live["rebooted_ok"] == 1
        finally:
            orch.close()

    def test_dedup_preserves_order_and_does_not_merge_group_with_specific_prg(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            dry = json.loads(tools["ista_abl_session"].fn(
                action="reboot_ecus",
                ecu_sgbds=["entrynav", "G_CAS", "cas", "ENTRYNAV", "g_cas", "CAS"],
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert dry["ok"] is True, dry
            # entrynav first (non-gateway), then both G_CAS (group) and cas (specific PRG) preserved without merging!
            assert dry["target_sgbds"] == ["entrynav", "G_CAS", "cas"]
        finally:
            orch.close()
