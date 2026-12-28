"""Regression tests for Wave 3C Audit Findings: P1-18, P1-19, and P1-20.

- P1-18: Restore plan completeness & readiness (every requested ECU & exact CAFD versions,
         FA freshness via SafetyGate rules without plan registration, no cross-ECU pooling,
         offline_complete vs ready_for_execution & verification_required).
- P1-19: Atomic base backup publication before optional DTC scan (preserve verified base
         backup on BusConflictError, UnresolvedExecutionError with UNKNOWN latch preserved,
         and foreign VIN; attach verified DTCs via manifest_version=2 on matching VIN).
- P1-20: Never invoke IS_LOESCHEN without complete durably persisted IS_LESEN backup
         (unsupported, partial/incomplete, failed, or unpersisted IS_LESEN => 0 IS_LOESCHEN calls,
         independent FS_LOESCHEN result + explicit is_skipped_reason).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.arbiter import BusConflictError, UnresolvedExecutionError
from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server

VIN_A = "WBXHT3C30G5E48324"
VIN_FOREIGN = "WBA5R1C07LFH99999"
IP_TEST = "169.254.1.10"


@pytest.fixture(autouse=True)
def _configure_f3b_cfg(cfg: BridgeConfig) -> None:
    cfg.safety.require_golden_backup = True
    cfg.safety.require_ncd_backup_for_coding = True
    cfg.safety.backup_max_age_hours = 24
    cfg.safety.block_writes_on_external_bus_holders = False


def _make_svt_xml(vin: str, ecus_cafds: dict[str, list[tuple[str, int, int, int]]]) -> str:
    ecu_blocks: list[str] = []
    for ecu_hex, cafds in ecus_cafds.items():
        addr = ecu_hex.lower().removeprefix("0x").zfill(2)
        parts = []
        for cid, ma, su, pa in cafds:
            parts.append(
                f"<partIdentification><processClass>CAFD</processClass>"
                f"<id>{cid.lower()}</id>"
                f"<mainVersion>{ma}</mainVersion>"
                f"<subVersion>{su}</subVersion>"
                f"<patchVersion>{pa}</patchVersion></partIdentification>"
            )
        ecu_blocks.append(
            f'<ecu><diagnosticAddress physicalOffset="{int(addr, 16)}" physicalOffsetAsHex="{addr}"/>'
            f"<standardSVK>{''.join(parts)}</standardSVK></ecu>"
        )
    return f'<?xml version="1.0" encoding="UTF-8"?><svt vin="{vin}"><ecuList>{"".join(ecu_blocks)}</ecuList></svt>'


def _make_fa_xml(vin: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33">'
        "<salapaElement>544</salapaElement></standardFA></fa></faList>"
    )


def _create_signed_backup(
    cfg: BridgeConfig,
    vin: str,
    name: str,
    *,
    created_ts: float,
    svt_ecus_cafds: dict[str, list[tuple[str, int, int, int]]],
    ncds: list[tuple[str, str]] | None = None,
) -> Path:
    bdir = cfg.paths.backups_dir / vin / name
    bdir.mkdir(parents=True, exist_ok=True)
    fa_p = bdir / "FA.xml"
    svt_p = bdir / "SVT_ist.xml"
    fa_p.write_text(_make_fa_xml(vin), encoding="utf-8")
    svt_p.write_text(_make_svt_xml(vin, svt_ecus_cafds), encoding="utf-8")
    files: dict[str, str] = {"fa_xml": str(fa_p), "svt_ist_xml": str(svt_p)}
    shas: dict[str, str] = {"fa_xml": sha256_file(fa_p), "svt_ist_xml": sha256_file(svt_p)}
    ncd_count = 0
    if ncds:
        ndir = bdir / "ncds"
        ndir.mkdir(parents=True, exist_ok=True)
        for ecu_hex, cafd_tok in ncds:
            en = ecu_hex.lower().removeprefix("0x").zfill(2)
            fname = f"ECU_{en.upper()}_cafd_{cafd_tok}.ncd"
            np = ndir / fname
            np.write_bytes(f"NCD:{en}:{cafd_tok}\n".encode("ascii"))
            key = f"ncd_{en}_{cafd_tok.replace('-', '_')}"
            files[key] = str(np)
            shas[key] = sha256_file(np)
            ncd_count += 1
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": vin,
        "created_utc": datetime.fromtimestamp(created_ts, tz=timezone.utc).isoformat(),
        "svt_ist_source": "ecu_direct",
        "ncd_count": ncd_count,
        "files": files,
        "sha256": shas,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    os.utime(bdir, (created_ts, created_ts))
    return bdir


# =============================================================================
# P1-18: Restore plan completeness & readiness
# =============================================================================


class TestP118RestorePlanCompleteness:
    def test_missing_target_ecu_in_svt_is_blocked(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_760_500_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        bdir = _create_signed_backup(
            cfg,
            VIN_A,
            "20261201_100000_fresh",
            created_ts=fixed_now - 120.0,
            svt_ecus_cafds={"0x40": [("000017be", 42, 10, 10)]},
            ncds=[("0x40", "000017be-042_010_010")],
        )
        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=str(bdir),
                    target_ecus_hex=["0x40", "0x63"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["ready_for_execution"] is False, rb
            assert rb["offline_complete"] is False, rb
            assert rb["verification_required"] is True, rb
            assert rb["blocked_by_safety_policy"] is True, rb
            assert "verify_target_ecu_0x63" in rb["blocked_steps"], rb
            assert rb["ecus_not_in_svt"] == ["0x63"], rb
        finally:
            orch.close()

    def test_two_cafd_versions_with_only_one_ncd_is_blocked(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_760_500_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        bdir = _create_signed_backup(
            cfg,
            VIN_A,
            "20261201_100000_one_of_two",
            created_ts=fixed_now - 120.0,
            svt_ecus_cafds={
                "0x40": [("000017be", 42, 10, 10), ("000017bf", 10, 2, 1)],
                "0x60": [("000017bf", 10, 2, 1)],
            },
            # Put second CAFD on 0x60 (different ECU!) to prove NCDs are NEVER pooled across ECUs
            ncds=[
                ("0x40", "000017be-042_010_010"),
                ("0x60", "000017bf-010_002_001"),
            ],
        )
        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=str(bdir),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["ready_for_execution"] is False, rb
            assert rb["offline_complete"] is False, rb
            assert rb["blocked_by_safety_policy"] is True, rb
            assert "restore_vo_coding_0x40" in rb["blocked_steps"], rb
            assert "0x40" in rb["missing_ncd_ecus"], rb
            assert "0x40" in rb["missing_ncd_cafds_by_ecu"], rb
            assert any("000017BF" in c for c in rb["missing_ncd_cafds_by_ecu"]["0x40"]), rb
        finally:
            orch.close()

    def test_stale_fa_backup_blocks_fa_step_and_separates_offline_completeness(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_760_500_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        stale_bdir = _create_signed_backup(
            cfg,
            VIN_A,
            "20261129_100000_stale_full",
            created_ts=fixed_now - (48 * 3600.0),
            svt_ecus_cafds={"0x40": [("000017be", 42, 10, 10)]},
            ncds=[("0x40", "000017be-042_010_010")],
        )
        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=str(stale_bdir),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            # Complete offline, but NOT ready for live execution due to expired backup & missing current SVT!
            assert rb["offline_complete"] is True, rb
            assert rb["current_svt_available"] is False, rb
            assert rb["verification_required"] is True, rb
            assert rb["ready_for_execution"] is False, rb
            assert rb["blocked_by_safety_policy"] is True, rb
            assert "restore_vcm_fa" in rb["blocked_steps"], rb
            assert "restore_ncd_fdl" in rb["blocked_steps"], rb
            fa_step = next(s for s in rb["rollback_steps"] if s["action"] == "restore_vcm_fa")
            assert fa_step["ready"] is False and fa_step["blocked_by_safety_policy"] is True, fa_step
            # Must NOT register any SafetyGate execution plan!
            plans = orch.list_execution_plans(include_finished=True)
            assert plans.get("count", 0) == 0, plans
        finally:
            orch.close()

    def test_alternate_fresh_backup_satisfies_stale_selection_and_full_fresh_set_is_ready(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_760_500_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        stale_bdir = _create_signed_backup(
            cfg,
            VIN_A,
            "20261129_100000_stale",
            created_ts=fixed_now - (48 * 3600.0),
            svt_ecus_cafds={"0x40": [("000017be", 42, 10, 10), ("000017bf", 10, 2, 1)]},
            ncds=[
                ("0x40", "000017be-042_010_010"),
                ("0x40", "000017bf-010_002_001"),
            ],
        )
        fresh_bdir = _create_signed_backup(
            cfg,
            VIN_A,
            "20261201_100000_fresh",
            created_ts=fixed_now - 300.0,
            svt_ecus_cafds={"0x40": [("000017be", 42, 10, 10), ("000017bf", 10, 2, 1)]},
            ncds=[
                ("0x40", "000017be-042_010_010"),
                ("0x40", "000017bf-010_002_001"),
            ],
        )
        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            # 1. Explicit stale backup with alternate fresh backup covering FA + both CAFD versions
            rb_alt = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=str(stale_bdir),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb_alt["ok"] is True, rb_alt
            assert rb_alt["offline_complete"] is True, rb_alt
            assert rb_alt["current_svt_available"] is True, rb_alt
            assert rb_alt["verification_required"] is False, rb_alt
            assert rb_alt["ready_for_execution"] is True, rb_alt
            assert rb_alt["blocked_by_safety_policy"] is False, rb_alt
            fa_step = next(s for s in rb_alt["rollback_steps"] if s["action"] == "restore_vcm_fa")
            assert fa_step["ready"] is True and fa_step["safety_backup_dir"] == str(fresh_bdir), fa_step

            # 2. Direct complete fresh backup
            rb_full = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=str(fresh_bdir),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb_full["ok"] is True, rb_full
            assert rb_full["offline_complete"] is True, rb_full
            assert rb_full["current_svt_available"] is True, rb_full
            assert rb_full["verification_required"] is False, rb_full
            assert rb_full["ready_for_execution"] is True, rb_full
            assert rb_full["blocked_by_safety_policy"] is False, rb_full
            assert rb_full["ncd_covered_ecus"] == ["0x40"], rb_full
            assert rb_full["missing_ncd_ecus"] == [], rb_full
        finally:
            orch.close()


# =============================================================================
# P1-19: Atomic base backup before optional DTC scan
# =============================================================================


class TestP119AtomicBaseBackupBeforeDtc:
    def _mock_live_vcm_and_ncd(self, orch: ExecutionOrchestrator, monkeypatch: pytest.MonkeyPatch) -> None:
        svt_xml = _make_svt_xml(VIN_A, {"0x40": [("000017be", 42, 10, 10)]})
        fa_xml = _make_fa_xml(VIN_A)

        def _fake_esys(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "fa_xml": fa_xml,
                    "ecu_svt_xml": svt_xml,
                    "vcm_svt_xml": svt_xml,
                }
            if cmd == "live_read_ncds":
                out_d = Path(str((params or {}).get("out_dir") or ""))
                out_d.mkdir(parents=True, exist_ok=True)
                ncd_f = out_d / "ECU_40_cafd_000017be-042_010_010.ncd"
                ncd_f.write_bytes(b"VALID_NCD_PAYLOAD\n")
                return {
                    "ok": True,
                    "count": 1,
                    "saved_ncds": [{"diag_addr": "40", "cafd": "000017be-042_010_010", "path": str(ncd_f)}],
                    "errors": [],
                }
            return {"ok": True}

        monkeypatch.setattr(orch.esys_java, "call", _fake_esys)

    def test_dtc_bus_conflict_preserves_verified_base_backup(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        try:
            self._mock_live_vcm_and_ncd(orch, monkeypatch)
            tools = create_server(orchestrator=orch)._tool_manager._tools

            def _raise_conflict(**_kw: Any) -> Any:
                raise BusConflictError("Second lease denied: bus busy with external tool.")

            monkeypatch.setattr(orch, "execute_readonly", _raise_conflict)

            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    include_ncds=True,
                    include_dtc=True,
                )
            )
            assert res["ok"] is False, res
            assert res["error_code"] == "ERR_BUS_CONFLICT", res
            assert res["partial"] is True, res
            assert res["base_backup_preserved"] is True, res
            bdir = Path(res["backup_dir"])
            assert bdir.is_dir(), bdir
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert ver["has_both_fa_and_svt"] is True, ver
            assert ver["ncd_count"] == 1, ver
            assert "dtc_snapshot_json" not in ver["verified_files"], ver
            assert not (bdir / "DTC_snapshot.json").exists()
        finally:
            orch.close()

    def test_dtc_unknown_preserves_base_backup_and_unknown_latch(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        try:
            self._mock_live_vcm_and_ncd(orch, monkeypatch)
            tools = create_server(orchestrator=orch)._tool_manager._tools

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {
                        "ok": False,
                        "timed_out": True,
                        "execution_state": "UNKNOWN",
                        "process_left_running": True,
                        "pid": 9999,
                    }
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)

            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    include_ncds=True,
                    include_dtc=True,
                )
            )
            assert res["ok"] is False, res
            assert res["error_code"] == "ERR_EXECUTION_STATE_UNKNOWN", res
            assert res["execution_state"] == "UNKNOWN", res
            assert res["bus_latched_unresolved"] is True, res
            assert res["base_backup_preserved"] is True, res
            # UNKNOWN bus lock MUST remain active!
            latch = orch.arbiter.get_unresolved_operation()
            assert latch is not None, "UNKNOWN bus lock was unexpectedly cleared!"
            # Base backup MUST remain intact and verifiable on disk!
            bdir = Path(res["backup_dir"])
            assert bdir.is_dir(), bdir
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert ver["ncd_count"] == 1, ver
            assert "dtc_snapshot_json" not in ver["verified_files"], ver
        finally:
            orch.close()

    def test_dtc_foreign_vin_preserves_base_backup_without_foreign_dtcs(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        try:
            self._mock_live_vcm_and_ncd(orch, monkeypatch)
            tools = create_server(orchestrator=orch)._tool_manager._tools

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_init":
                    return {"ok": True}
                if cmd == "ediabas_job":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "STAT_FAHRGESTELLNUMMER": VIN_FOREIGN}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)

            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    include_ncds=True,
                    include_dtc=True,
                )
            )
            assert res["ok"] is False, res
            assert res["error_code"] == "ERR_VIN_MISMATCH", res
            assert res["base_backup_preserved"] is True, res
            bdir = Path(res["backup_dir"])
            assert bdir.is_dir(), bdir
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert ver["ncd_count"] == 1, ver
            assert "dtc_snapshot_json" not in ver["verified_files"], ver
            assert not (bdir / "DTC_snapshot.json").exists()
        finally:
            orch.close()

    def test_dtc_matching_vin_updates_manifest_version_2(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        try:
            self._mock_live_vcm_and_ncd(orch, monkeypatch)
            tools = create_server(orchestrator=orch)._tool_manager._tools

            def _fake_ista(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd in ("ediabas_init", "ediabas_end"):
                    return {"ok": True, "released": True}
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job") or "").upper()
                    if jb in ("STATUS_FAHRGESTELLNUMMER", "CPS_LESEN", "C_FG_LESEN", "IDENT"):
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "bdc", "FGNR": VIN_A}]}
                    if jb == "FS_LESEN":
                        return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_NR": "0x8041B6"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_ista)

            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    include_ncds=True,
                    include_dtc=True,
                )
            )
            assert res["ok"] is True, res
            assert res["manifest_version"] == 2, res
            bdir = Path(res["backup_dir"])
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert "dtc_snapshot_json" in ver["verified_files"], ver
            assert (bdir / "DTC_snapshot.json").is_file()
        finally:
            orch.close()


# =============================================================================
# P1-20: No IS_LOESCHEN without persisted IS_LESEN backup
# =============================================================================


def _setup_clear_faults_env(cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch) -> tuple[ExecutionOrchestrator, dict[str, Any]]:
    orch = ExecutionOrchestrator(cfg)
    orch.arbiter.record_vehicle_context(
        vin=VIN_A,
        interface="ENET",
        target_ip=IP_TEST,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        telemetry_source="live_ediabas",
    )
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": []})
    tools = create_server(orchestrator=orch)._tool_manager._tools
    return orch, tools


class TestP120NoIsLoeschenWithoutPersistedIsLesen:
    @pytest.mark.parametrize(
        "case_name,is_resp",
        [
            (
                "unsupported",
                {"ok": False, "job_status": "ERROR_JOB_NOT_FOUND", "error_text": "SYS-0010: JOB NOT FOUND"},
            ),
            (
                "partial_read_loss",
                {"ok": True, "unread_sets_count": 1, "sets": [{"JOB_STATUS": "OKAY"}]},
            ),
            (
                "failed_generic",
                {"ok": False, "job_status": "ERROR_ECU_BUSY_REPEAT_REQUEST", "error": "Busy"},
            ),
        ],
    )
    def test_zero_is_loeschen_calls_and_independent_fs_result(
        self,
        cfg: BridgeConfig,
        monkeypatch: pytest.MonkeyPatch,
        case_name: str,
        is_resp: dict[str, Any],
    ) -> None:
        orch, tools = _setup_clear_faults_env(cfg, monkeypatch)
        try:
            seen_jobs: list[str] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job") or "").upper()
                    seen_jobs.append(jb)
                    if jb == "IS_LESEN":
                        return dict(is_resp)
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True, dry
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert seen_jobs.count("IS_LOESCHEN") == 0, (case_name, seen_jobs)
            assert seen_jobs == ["FS_LESEN", "IS_LESEN", "FS_LOESCHEN", "FS_LESEN"], (case_name, seen_jobs)
            assert live["ok"] is False, live
            rec = live["results"][0]
            assert rec["fs_verified"] is True, rec
            assert rec["fs"]["verified"] is True, rec
            assert rec["clear_is"] is None, rec
            assert rec["is_verified"] is False, rec
            assert rec["verified"] is False, rec
            assert rec.get("is_skipped_reason"), rec
        finally:
            orch.close()

    def test_unpersisted_snapshot_causes_zero_is_loeschen_calls(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools = _setup_clear_faults_env(cfg, monkeypatch)
        try:
            seen_jobs: list[str] = []

            def _fake_net(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
                if cmd == "ediabas_job":
                    jb = str((params or {}).get("job") or "").upper()
                    seen_jobs.append(jb)
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
                return {"ok": True}

            monkeypatch.setattr(orch.ista_net, "call", _fake_net)
            monkeypatch.setattr(
                "bmw_ai_bridge.tools.ediabas_tools.atomic_write_text_durable",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError("Disk full")),
            )

            dry = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            live = json.loads(
                tools["ediabas_clear_faults"].fn(
                    sgbd_list=["bdc"],
                    include_info_memory=True,
                    vin=VIN_A,
                    enet_ip=IP_TEST,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=False,
                    confirm_plan_hash=dry["plan_hash"],
                )
            )
            assert live["ok"] is False and live["error_code"] == "ERR_BACKUP_WRITE_FAILED", live
            assert seen_jobs.count("IS_LOESCHEN") == 0, seen_jobs
            assert seen_jobs.count("FS_LOESCHEN") == 0, seen_jobs
            assert seen_jobs == ["FS_LESEN", "IS_LESEN"], seen_jobs
            assert live["results"][0].get("is_skipped_reason"), live["results"][0]
        finally:
            orch.close()
