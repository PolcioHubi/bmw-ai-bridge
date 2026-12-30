"""Wave 4B regression tests covering audit findings C04, C05, C06, C07, and D04."""

from __future__ import annotations

import copy
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

import bmw_ai_bridge.arbiter as _arb_mod
from bmw_ai_bridge.clients.ista.client import IstaDotNetClient
from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner, evaluate_ediabas_result_completeness
from bmw_ai_bridge.mcp_helpers.ta_classifier import extract_test_automation_result_dir
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.tools.ista_live_tools import (
    _VALID_ABL_SESSION_ACTIONS,
    _verify_abl_execution_evidence,
)

VIN_A = "WBA5R1C07LFH12345"
VIN_B = "WBXHT3C30G5E48324"
IP_A = "169.254.1.10"

REPO_ROOT = Path(__file__).resolve().parents[1]


def _make_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    with_golden_backup: bool = True,
) -> tuple[BridgeConfig, ExecutionOrchestrator, dict[str, Any]]:
    cfg = copy.deepcopy(load_config())
    cfg.paths.data_dir = tmp_path / "w4b_data"
    cfg.safety.bus_state_file = str(tmp_path / "w4b_bus_state.json")
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W4B_{tmp_path.name}"
    cfg.safety.require_measured_telemetry_for_live_writes = True
    cfg.safety.require_golden_backup = True
    for d in (cfg.paths.data_dir, cfg.paths.exports_dir, cfg.paths.backups_dir, cfg.paths.audit_dir):
        d.mkdir(parents=True, exist_ok=True)

    if with_golden_backup:
        bdir = cfg.paths.backups_dir / VIN_A / "20261225_190000"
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
# C04 — Functional scan completeness requires non-empty comparable ECU sets
# =============================================================================


class TestC04FunctionalScanCompleteness:
    def _run_func(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        ident_res: dict[str, Any],
        fs_res: dict[str, Any],
    ) -> dict[str, Any]:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            def _fake_call(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "ediabas_job":
                    job = str(p.get("job") or "").upper()
                    if job == "IDENT_FUNKTIONAL":
                        return ident_res
                    if job == "FS_LESEN_FUNKTIONAL":
                        return fs_res
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_call)
            return json.loads(tools["ista_vehicle_test"].fn(
                interface="ENET",
                enet_ip=IP_A,
                scan_mode="functional",
                series_hint="G020",
            ))
        finally:
            orch.close()

    def test_global_status_only_ident_with_one_fs_ecu_is_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ident_res = {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
        fs_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12", "F_ORT_NR": "0x118001"},
            ],
        }
        res = self._run_func(tmp_path, monkeypatch, ident_res, fs_res)
        assert res["transport_ok"] is True
        assert res["ident_ecu_count"] == 0
        assert res["fs_ecu_count"] == 1
        assert res["comparable_ecu_sets"] is False
        assert res["dtc_scan_complete"] is False
        assert res["partial_scan"] is True
        # Partially read DTCs MUST be preserved
        assert res["fs_lesen_funktional"]["sets"][1]["F_ORT_NR"] == "0x118001"

    def test_okay_row_without_address_or_variant_marks_unidentified_and_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ident_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12"},
                {"JOB_STATUS": "OKAY", "EXTRA": "mystery_row"},
            ],
        }
        fs_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12"},
            ],
        }
        res = self._run_func(tmp_path, monkeypatch, ident_res, fs_res)
        assert res["unidentified_rows"] == 1
        assert res["dtc_scan_complete"] is False
        assert res["partial_scan"] is True
        assert any(f["status"] == "UNIDENTIFIED_ECU" for f in res["functional_failed_sets"])

    def test_missing_ecu_in_fs_marks_incomplete_and_preserves_partial_dtcs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ident_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x40"},
            ],
        }
        fs_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12", "F_ORT_NR": "0x8040B9"},
            ],
        }
        res = self._run_func(tmp_path, monkeypatch, ident_res, fs_res)
        assert res["missing_fs_ecus"] == ["0x40"]
        assert res["dtc_scan_complete"] is False
        assert res["partial_scan"] is True
        assert res["fs_lesen_funktional"]["sets"][1]["F_ORT_NR"] == "0x8040B9"

    def test_incomparable_identifier_types_addr_vs_variant_is_incomplete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ident_res = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY"}, {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12"}],
        }
        fs_res = {
            "ok": True,
            "sets": [{"JOB_STATUS": "OKAY"}, {"JOB_STATUS": "OKAY", "VARIANTE": "DME_BAC2"}],
        }
        res = self._run_func(tmp_path, monkeypatch, ident_res, fs_res)
        assert res["comparable_ecu_sets"] is False
        assert res["dtc_scan_complete"] is False
        assert res["partial_scan"] is True

    def test_matching_non_empty_comparable_sets_is_complete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ident_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": 0x12},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "40"},
            ],
        }
        fs_res = {
            "ok": True,
            "sets": [
                {"JOB_STATUS": "OKAY"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x12", "F_ORT_NR": "0x118001"},
                {"JOB_STATUS": "OKAY", "ID_SG_ADR": "0x40"},
            ],
        }
        res = self._run_func(tmp_path, monkeypatch, ident_res, fs_res)
        assert res["ok"] is True
        assert res["dtc_read_ok"] is True
        assert res["comparable_ecu_sets"] is True
        assert res["unidentified_rows"] == 0
        assert res["missing_fs_ecus"] == []
        assert res["dtc_scan_complete"] is True
        assert res["partial_scan"] is False


# =============================================================================
# C05 — Check completeness flags on FS_LESEN_DETAIL freeze frames
# =============================================================================


class TestC05FreezeFrameCompleteness:
    def test_shared_completeness_evaluator_catches_all_truncation_flags(self) -> None:
        assert evaluate_ediabas_result_completeness({"ok": True, "sets": [{}]}) == []
        reasons = evaluate_ediabas_result_completeness({
            "ok": True,
            "sets_truncated": True,
            "fields_truncated": True,
            "binary_truncated": True,
            "unread_sets_count": 2,
            "unread_fields_count": 1,
            "missing_ecu_job_status_sets": 1,
            "partial_ecu_errors": True,
        })
        for expected in (
            "sets_truncated",
            "unread_sets_count=2",
            "fields_truncated",
            "unread_fields_count=1",
            "binary_truncated",
            "missing_ecu_job_status_sets=1",
            "partial_ecu_errors",
        ):
            assert expected in reasons

    @pytest.mark.parametrize(
        "ff_extra,expected_reason_substr",
        [
            ({"unread_fields_count": 1, "fields_truncated": True}, "fields_truncated"),
            ({"binary_truncated": True}, "binary_truncated"),
            ({"sets_truncated": True, "unread_sets_count": 1}, "sets_truncated"),
            ({"missing_ecu_job_status_sets": 1}, "missing_ecu_job_status_sets=1"),
            ({"partial_ecu_errors": True}, "partial_ecu_errors"),
        ],
    )
    def test_partial_freeze_frame_keeps_dtc_and_propagates_to_summary(
        self,
        ff_extra: dict[str, Any],
        expected_reason_substr: str,
    ) -> None:
        class _FakeNet:
            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                job = str(params.get("job") or "").upper()
                if cmd == "ediabas_init":
                    return {"ok": True}
                if job == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_body", "ID_SG_ADR": "0x40"}]}
                if job == "FS_LESEN":
                    return {"ok": True, "sets": [{} , {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Battery voltage low"}]}
                if job == "FS_LESEN_DETAIL":
                    return {"ok": True, "sets": [{}, {"F_UW_KM": 54321}], **ff_extra}
                return {"ok": True}

        scanner = EdiabasScanner(_FakeNet())
        summary = scanner.scan_ecus(
            ["g_cas"],
            interface="ENET",
            remote_host=IP_A,
            include_freeze_frames=True,
        )
        assert summary.ok is True
        assert len(summary.faults_summary) == 1
        fault = summary.faults_summary[0]
        # Parsed DTC code MUST remain intact!
        assert fault["fault_hex"] == "8040B9"
        assert fault["freeze_frame"] == [{}, {"F_UW_KM": 54321}]
        assert fault["detail_partial"] is True
        assert any(expected_reason_substr in r for r in fault["detail_partial_reasons"])
        assert len(summary.partial_detail_frames) == 1
        assert summary.partial_detail_frames[0]["fault_hex"] == "8040B9"
        assert any("FS_LESEN_DETAIL" in w and "8040B9" in w for w in summary.warnings)

    def test_complete_freeze_frame_and_failed_freeze_frame(self) -> None:
        class _FakeNet:
            def __init__(self, fail_ff: bool) -> None:
                self._fail_ff = fail_ff

            def call(self, cmd: str, params: dict[str, Any], **_kw: Any) -> dict[str, Any]:
                job = str(params.get("job") or "").upper()
                if job == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_body", "ID_SG_ADR": "0x40"}]}
                if job == "FS_LESEN":
                    return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Test"}]}
                if job == "FS_LESEN_DETAIL":
                    if self._fail_ff:
                        return {"ok": False, "error_text": "ECU_REJECTED"}
                    return {"ok": True, "sets": [{}, {"F_UW_KM": 12345}]}
                return {"ok": True}

        s_ok = EdiabasScanner(_FakeNet(fail_ff=False)).scan_ecus(
            ["g_cas"], interface="ENET", remote_host=IP_A, include_freeze_frames=True,
        )
        assert s_ok.faults_summary[0]["fault_hex"] == "8040B9"
        assert s_ok.faults_summary[0]["detail_partial"] is False
        assert s_ok.partial_detail_frames == []

        s_fail = EdiabasScanner(_FakeNet(fail_ff=True)).scan_ecus(
            ["g_cas"], interface="ENET", remote_host=IP_A, include_freeze_frames=True,
        )
        assert s_fail.faults_summary[0]["fault_hex"] == "8040B9"
        assert s_fail.faults_summary[0]["freeze_frame"] is None
        assert "ECU_REJECTED" in s_fail.faults_summary[0]["freeze_frame_error"]
        assert s_fail.partial_detail_frames == []

    def test_vehicle_test_tool_propagates_partial_detail_frames(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            def _fake_vt(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                jb = str(p.get("job") or "").upper()
                if jb == "IDENT":
                    return {"ok": True, "sets": [{"VARIANTE": "bdc_body", "ID_SG_ADR": "0x40"}]}
                if jb == "FS_LESEN":
                    return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Battery"}]}
                if jb == "FS_LESEN_DETAIL":
                    return {"ok": True, "sets": [{}, {"F_UW_KM": 111}], "binary_truncated": True}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_vt)
            res = json.loads(tools["ista_vehicle_test"].fn(
                interface="ENET",
                enet_ip=IP_A,
                sgbd_list=["g_cas"],
                scan_mode="groups",
                include_freeze_frames=True,
                decode_faults=False,
            ))
            assert res["ok"] is True
            assert len(res["partial_detail_frames"]) == 1
            dtc_row = res["ecus"][0]["dtcs"][0]
            assert dtc_row["fault_hex"] == "8040B9"
            assert dtc_row["detail_partial"] is True
            assert "binary_truncated" in dtc_row["detail_partial_reasons"]
        finally:
            orch.close()


# =============================================================================
# C06 — Verify VIN in the same EDIABAS session used for backup DTC scan
# =============================================================================


class TestC06BackupDtcSameSessionVinVerification:
    def _mock_live_vcm_and_ncd(self, vin: str) -> Any:
        fa_xml = f'<?xml version="1.0"?><faList><fa><header vinLong="{vin}"/><standardFA series="G020" typeKey="5R1C"/></fa></faList>'
        svt_xml = f'<?xml version="1.0"?><svt><vin>{vin}</vin><ecu diagAddress="40"/></svt>'

        def _fake_java(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            p = params or {}
            if cmd == "live_read_vcm":
                return {"ok": True, "vin": vin, "fa_xml": fa_xml, "ecu_svt_xml": svt_xml}
            if cmd == "live_read_ncds":
                out_d = Path(p["out_dir"])
                ncd_p = out_d / "40_000017be.ncd"
                ncd_p.write_bytes(b"\x01\x02\x03\x04")
                return {"ok": True, "count": 1, "saved_ncds": [{"diag_addr": "40", "cafd": "000017be", "path": str(ncd_p)}]}
            return {"ok": True}

        return _fake_java

    def test_vin_mismatch_on_ediabas_after_live_vcm_preserves_vcm_and_skips_foreign_dtcs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            monkeypatch.setattr(orch.esys_java, "call", self._mock_live_vcm_and_ncd(VIN_A))

            fs_called = {"n": 0}

            def _fake_ediabas_wrong_car(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "ediabas_init":
                    return {"ok": True}
                if cmd == "ediabas_job":
                    jb = str(p.get("job") or "").upper()
                    if jb == "FS_LESEN":
                        fs_called["n"] += 1
                    if jb in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                        return {"ok": True, "sets": [{"FGNR": VIN_B, "VARIANTE": "bdc_body"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ediabas_wrong_car)

            res = json.loads(tools["vehicle_snapshot_backup"].fn(
                vin=VIN_A, include_ncds=True, include_dtc=True, enet_ip=IP_A,
            ))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_VIN_MISMATCH"
            assert res["dtc_snapshot_status"] == "skipped_vin_unverified"
            assert res["partial"] is True
            assert res["dtc_partial_failure"] is True
            assert fs_called["n"] == 0, "Foreign car DTCs must never be scanned after VIN mismatch"
            assert "dtc_snapshot_json" not in res["files"]
            assert not (Path(res["backup_dir"]) / "DTC_snapshot.json").exists()
            # Prior valid VCM + NCD backup data MUST be preserved and pass verification!
            assert res["verification"]["ok"] is True
            assert Path(res["files"]["fa_xml"]).is_file()
            assert Path(res["files"]["svt_ist_xml"]).is_file()
            assert res["ncd_count"] == 1
        finally:
            orch.close()

    def test_unverified_ediabas_vin_after_live_vcm_preserves_backup_with_skipped_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            monkeypatch.setattr(orch.esys_java, "call", self._mock_live_vcm_and_ncd(VIN_A))
            monkeypatch.setattr(
                orch.ista_net,
                "call",
                lambda cmd, params=None, **_kw: {"ok": True, "sets": [{}]} if cmd == "ediabas_job" else {"ok": True},
            )

            res = json.loads(tools["vehicle_snapshot_backup"].fn(
                vin=VIN_A, include_ncds=True, include_dtc=True, enet_ip=IP_A,
            ))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_VIN_UNVERIFIED"
            assert res["dtc_snapshot_status"] == "skipped_vin_unverified"
            assert "dtc_snapshot_json" not in res["files"]
            assert res["verification"]["ok"] is True
            assert res["ncd_count"] == 1
        finally:
            orch.close()

    def test_matching_vin_inits_once_and_attaches_verified_dtc_snapshot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            monkeypatch.setattr(orch.esys_java, "call", self._mock_live_vcm_and_ncd(VIN_A))

            init_count = {"n": 0}

            def _fake_ediabas_same_car(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "ediabas_init":
                    init_count["n"] += 1
                    return {"ok": True}
                if cmd == "ediabas_job":
                    jb = str(p.get("job") or "").upper()
                    sg = str(p.get("sgbd") or "").lower()
                    if jb in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN"):
                        return {"ok": True, "sets": [{"FGNR": VIN_A}]}
                    if jb == "IDENT":
                        return {"ok": True, "sets": [{"FGNR": VIN_A, "VARIANTE": sg, "ID_SG_ADR": "0x40"}]}
                    if jb == "FS_LESEN":
                        return {"ok": True, "sets": [{}, {"F_ORT_NR": "0x8040B9", "F_ORT_TEXT": "Test fault"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ediabas_same_car)

            res = json.loads(tools["vehicle_snapshot_backup"].fn(
                vin=VIN_A, include_ncds=True, include_dtc=True, enet_ip=IP_A,
            ))
            assert res["ok"] is True, res
            assert init_count["n"] == 1, f"Expected exactly 1 ediabas_init (init_first=False on scanner), got {init_count['n']}"
            assert res["dtc_snapshot_status"] == "complete"
            assert res["dtc_backup"]["vin_verified"] is True
            assert "dtc_snapshot_json" in res["files"]
            dtc_doc = json.loads(Path(res["files"]["dtc_snapshot_json"]).read_text(encoding="utf-8"))
            assert dtc_doc["vin"] == VIN_A
            assert dtc_doc["vin_verified_in_ediabas_session"] is True
        finally:
            orch.close()


# =============================================================================
# C07 — Honest execute_abl limitation & positive execution proof
# =============================================================================


class TestC07ExecuteAblLimitationAndProof:
    def test_dry_run_surfaces_search_action_limitation_and_unsupported_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            gen_warning = (
                "BMW TestAutomation.exe SearchAction only searches generated therapyplan/vehicle XML reports "
                "and does NOT directly launch arbitrary ABL Testmodule DLLs."
            )

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "abl_inspect":
                    return {"ok": True, "abl_name": "ABL_TEST_C07", "referenced_sgbds": ["bdc"], "referenced_ediabas_jobs": ["STATUS_LESEN"]}
                if cmd == "ista_build_ta_config":
                    out_p = Path(p["out_config_path"])
                    res_d = Path(p["result_dir"])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    res_d.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps({
                        "TestAutomationResult": str(res_d),
                        "VehiclesActions": [{"Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": p["vin"]}},
                            {"Name": "SearchAction", "Parameters": {}},
                        ]}],
                    }), encoding="utf-8")
                    return {
                        "ok": True,
                        "config_path": str(out_p),
                        "result_dir": str(res_d),
                        "supports_search_action": True,
                        "abl_direct_execution_supported": False,
                        "supported": False,
                        "limitation": gen_warning,
                        "warnings": [gen_warning],
                    }
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)
            res = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_TEST_C07",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert res["ok"] is False
            assert res["supported"] is False
            assert res["abl_direct_execution_supported"] is False
            assert res["error_code"] == "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED"
            assert res["plan_registered"] is False
            assert "plan_hash" not in res
            assert any("SearchAction" in w for w in res.get("warnings", []))
        finally:
            orch.close()

    def test_search_action_unavailable_returns_unsupported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "abl_inspect":
                    return {"ok": True, "abl_name": "ABL_NO_SEARCH", "referenced_sgbds": ["bdc"], "referenced_ediabas_jobs": ["STATUS_LESEN"]}
                if cmd == "ista_build_ta_config":
                    out_p = Path(p["out_config_path"])
                    res_d = Path(p["result_dir"])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    res_d.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps({
                        "TestAutomationResult": str(res_d),
                        "VehiclesActions": [{"Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": p["vin"]}},
                            {"Name": "FinalizeTestAction", "Parameters": None},
                        ]}],
                    }), encoding="utf-8")
                    return {
                        "ok": True,
                        "config_path": str(out_p),
                        "result_dir": str(res_d),
                        "supports_search_action": False,
                        "warnings": ["Installed TestAutomation.exe does not support SearchAction."],
                    }
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)
            res = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_NO_SEARCH",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert res["ok"] is False
            assert res["supported"] is False
            assert res["supports_search_action"] is False
            assert res["error_code"] == "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED"
            assert res["plan_registered"] is False
        finally:
            orch.close()

    def test_safety_gate_dme_block_preserved_alongside_limitation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            def _fake_dme(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                p = params or {}
                if cmd == "abl_inspect":
                    return {"ok": True, "abl_name": "ABL_DME_CALIBRATE", "referenced_sgbds": ["dme_bx8"], "dme_referenced_sgbds": ["dme_bx8"], "referenced_ediabas_jobs": ["STEUERN_ROUTINE"]}
                if cmd == "ista_build_ta_config":
                    out_p = Path(p["out_config_path"])
                    res_d = Path(p["result_dir"])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    res_d.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps({
                        "TestAutomationResult": str(res_d),
                        "VehiclesActions": [{"Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": p["vin"]}},
                            {"Name": "SearchAction", "Parameters": {}},
                        ]}],
                    }), encoding="utf-8")
                    return {"ok": True, "config_path": str(out_p), "result_dir": str(res_d), "abl_direct_execution_supported": False}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_dme)
            res = json.loads(tools["ista_abl_session"].fn(
                action="execute_abl",
                abl_name="ABL_DME_CALIBRATE",
                vin=VIN_A,
                interface="ENET",
                enet_ip=IP_A,
                allow_dme_flash=False,
                confirm_vehicle_stationary_pn_brake=True,
                dry_run=True,
            ))
            assert res["ok"] is False
            assert res["blocked_by_safety"] is True
            assert res["error_code"] == "ERR_SAFETY_BLOCKED"
            assert res["supported"] is False
            assert res["plan_registered"] is False
        finally:
            orch.close()

    @pytest.mark.parametrize("module, status, proven", [
        ("", "", False),
        ("ABL_DIFFERENT_MOD", "completed", False),
        ("ABL_TARGET_MOD", "planned", False),
        ("ABL_TARGET_MOD", "completed", True),
    ])
    def test_live_exit_zero_requires_positive_proof_of_requested_abl(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, module: str, status: str, proven: bool,
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch)
        try:
            scenario = {"parsed_results": None}
            called_cmds: list[str] = []

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                called_cmds.append(cmd)
                p = params or {}
                if cmd == "abl_inspect":
                    return {"ok": True, "abl_name": "ABL_TARGET_MOD", "referenced_sgbds": ["bdc"], "referenced_ediabas_jobs": ["STATUS_LESEN"]}
                if cmd == "ista_build_ta_config":
                    out_p = Path(p["out_config_path"])
                    res_d = Path(p["result_dir"])
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    res_d.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(json.dumps({
                        "TestAutomationResult": str(res_d),
                        "VehiclesActions": [{"Actions": [
                            {"Name": "VehicleIdentificationAndTestAction", "Parameters": {"Vin": p["vin"]}},
                            {"Name": "ExecuteAblAction", "Parameters": {"Module": "ABL_TARGET_MOD"}},
                        ]}],
                    }), encoding="utf-8")
                    return {
                        "ok": True,
                        "config_path": str(out_p),
                        "result_dir": str(res_d),
                        "abl_direct_execution_supported": True,
                    }
                if cmd == "ista_test_automation":
                    if not p.get("dry_run", True):
                        rdir = Path(extract_test_automation_result_dir(Path(p["config_json_path"]).read_bytes()))
                        rdir.mkdir(parents=True, exist_ok=True)
                        (rdir / "report.xml").write_text("<report status='completed'/>", encoding="utf-8")
                        return {
                            "ok": True, "exit_code": 0, "parsed_results": scenario["parsed_results"],
                            "ta_process_launched": True, "execution_confirmed": True,
                            "pre_snapshot_complete": True, "post_snapshot_complete": True,
                            "final_report_file": str(rdir / "report.xml"),
                        }
                    return {"ok": True, "dry_run": True}
                return {"ok": False}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)

            def _run_pair(parsed_res: dict[str, Any]) -> dict[str, Any]:
                scenario["parsed_results"] = parsed_res
                dry = json.loads(tools["ista_abl_session"].fn(
                    action="execute_abl",
                    abl_name="ABL_TARGET_MOD",
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    allow_dme_flash=True,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                ))
                assert dry["ok"] is True and dry.get("plan_hash"), dry
                return json.loads(tools["ista_abl_session"].fn(
                    action="execute_abl",
                    abl_name="ABL_TARGET_MOD",
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    allow_dme_flash=True,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                ))

            # Use an isolated bus per scenario. An unproven attempt must prevent the next live attempt.
            result = _run_pair({
                "ok": True, "status": "ok",
                "test_plan_items": [{"id": module, "status": status}] if module else [],
            })
            assert result["ok"] is proven, result
            assert result["abl_executed"] is proven
            assert result["operation_outcome"]["state"] == ("CONFIRMED_OK" if proven else "UNKNOWN")
            if proven:
                assert result["abl_execution_proof"]["evidence_count"] == 1
                assert result["execution_outcome"] == "CONFIRMED_OK"
                assert not orch.arbiter.get_unresolved_operation()
            else:
                assert result["error_code"] == "ERR_ABL_EXECUTION_UNPROVEN"
                assert result["execution_outcome"] == "UNKNOWN"
                assert result["do_not_retry_vehicle_operation"] is True
                assert result["bus_latched_unresolved"] is True
                assert orch.arbiter.get_unresolved_operation()
                if module == "ABL_DIFFERENT_MOD":
                    assert module in result["abl_execution_proof"]["other_modules"]
            # Never silently falls back to ediabas_job!
            assert "ediabas_job" not in called_cmds
        finally:
            orch.close()

    def test_verify_abl_evidence_unit_rejects_prefix_collision_and_partial_report(self) -> None:
        p_prefix = _verify_abl_execution_evidence(
            {"parsed_results": {"ok": True, "status": "ok", "test_plan_items": [{"id": "ABL_FOO_2", "status": "completed"}]}},
            "ABL_FOO",
        )
        assert p_prefix["abl_executed"] is False

        p_partial = _verify_abl_execution_evidence(
            {"parsed_results": {"ok": True, "partial": True, "status": "ok", "test_plan_items": [{"id": "ABL_FOO", "status": "completed"}]}},
            "ABL_FOO",
        )
        assert p_partial["abl_executed"] is False

    def test_dotnet_worker_build_ta_config_execute_abl_reports_limitation_and_unsupported(
        self, tmp_path: Path
    ) -> None:
        cfg = copy.deepcopy(load_config())
        if not cfg.workers.ista_dotnet_exe.exists():
            pytest.skip("BmwIstaBridge.exe not built")
        cfg.paths.data_dir = tmp_path / "w4b_worker_data"
        cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        cli = IstaDotNetClient(cfg)
        try:
            out_cfg = cfg.paths.exports_dir / "w4b_abl.json"
            res_dir = cfg.paths.exports_dir / "w4b_abl_res"
            res = cli.call("ista_build_ta_config", {
                "workflow": "execute_abl",
                "abl_name": "ABL_TEST_WORKER_C07",
                "vin": VIN_A,
                "interface": "ENET",
                "out_config_path": str(out_cfg),
                "result_dir": str(res_dir),
            })
            assert res["ok"] is True, res
            assert res["abl_direct_execution_supported"] is False
            assert res["supported"] is False
            assert "limitation" in res and res["limitation"]
            warnings_txt = " ".join(res.get("warnings") or [])
            assert "start_session" not in warnings_txt
            assert "action='catalog'" not in warnings_txt
            assert "SearchAction" in warnings_txt
        finally:
            cli.close()


# =============================================================================
# D04 — Valid ABL action hints (no 'catalog' or 'start_session')
# =============================================================================


class TestD04ValidAblActionHints:
    def test_no_invalid_action_hints_in_owned_python_and_csharp_sources(self) -> None:
        py_src = (REPO_ROOT / "src" / "bmw_ai_bridge" / "tools" / "ista_live_tools.py").read_text(encoding="utf-8")
        cs_src = (REPO_ROOT / "workers" / "ista-dotnet" / "Ista" / "IstaOperationBridge.TaConfig.cs").read_text(encoding="utf-8")

        for label, src in (("ista_live_tools.py", py_src), ("IstaOperationBridge.TaConfig.cs", cs_src)):
            assert "start_session" not in src, f"Invalid action 'start_session' found in {label}"
            assert "action='catalog'" not in src and 'action="catalog"' not in src, f"Invalid action 'catalog' found in {label}"
            for m in re.finditer(r"action\s*=\s*['\"]([a-zA-Z0-9_]+)['\"]", src):
                hint_act = m.group(1)
                assert hint_act in _VALID_ABL_SESSION_ACTIONS, f"Invalid action hint '{hint_act}' in {label}"

    def test_taconfig_warning_does_not_auto_redirect_to_mutating_action(self) -> None:
        cs_src = (REPO_ROOT / "workers" / "ista-dotnet" / "Ista" / "IstaOperationBridge.TaConfig.cs").read_text(encoding="utf-8")
        assert "run_service_procedure" not in cs_src
        assert "action='search'" in cs_src
        assert "action='service_procedures'" in cs_src

    def test_invalid_actions_rejected_with_valid_action_list(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _cfg, orch, tools = _make_env(tmp_path, monkeypatch, with_golden_backup=False)
        try:
            for bad_act in ("catalog", "start_session"):
                res = json.loads(tools["ista_abl_session"].fn(action=bad_act))
                assert res["ok"] is False
                assert res["error_code"] == "ERR_INVALID_INPUT"
                assert "search" in res["error"]
                assert "start_session" not in res["error"].split("Valid:")[-1]
                assert "catalog" not in res["error"].split("Valid:")[-1]
        finally:
            orch.close()
