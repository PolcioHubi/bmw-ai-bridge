"""Wave 1B regression tests for A10 (TAL idBackup isolation/manifest) and A11 (IDR readiness & single manifest owner)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import svt_fa as _svt_fa_mod

VIN_A = "WBA5R1C07LFH99001"
VIN_B = "WBA5R1C07LFH99002"
IP_A = "169.254.1.10"


def _make_idr_env(
    cfg: BridgeConfig,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    tal_xml_body: str,
) -> tuple[ExecutionOrchestrator, dict[str, Any], dict[str, Path]]:
    """Builds an isolated orchestrator + signed Golden Backup + FA/SVT/TAL fixtures for offline IDR tests."""
    cfg.paths.data_dir = tmp_path / "data"
    cfg.paths.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.safety.bus_mutex_name = f"Local\\BmwAiBridge_W1B_{tmp_path.name}"
    cfg.safety.bus_state_file = str(tmp_path / "w1b_bus_state.json")
    cfg.safety.require_measured_telemetry_for_live_writes = False

    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)

    fa = work / "FA.xml"
    fa.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><id>1</id><standardFA vinLong="{VIN_A}" typeKey="HT33" timeCriteria="0716">'
        f"<saCodes><saCode>5A4</saCode></saCodes></standardFA></faList>",
        encoding="utf-8",
    )
    svt = work / "SVT_soll.xml"
    svt.write_text(
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<svt><ecu><diagnosticAddress physicalOffsetAsHex="40"/>'
        "<standardSGBMID><processClass>BTLD</processClass><id>00002418</id>"
        "<mainVersion>061</mainVersion><subVersion>010</subVersion><patchVersion>010</patchVersion></standardSGBMID>"
        "<standardSGBMID><processClass>CAFD</processClass><id>000017BE</id>"
        "<mainVersion>062</mainVersion><subVersion>010</subVersion><patchVersion>112</patchVersion></standardSGBMID>"
        "</ecu></svt>",
        encoding="utf-8",
    )
    tal = work / "TAL.xml"
    tal.write_text(tal_xml_body, encoding="utf-8")

    # Create signed Golden Backup for VIN_A covering ECU 0x40
    gate = SafetyGate(cfg)
    bdir = cfg.paths.backups_dir / VIN_A / "golden_b1"
    (bdir / "ncds").mkdir(parents=True, exist_ok=True)
    b_fa = bdir / "FA.xml"
    b_svt = bdir / "SVT_ist.xml"
    b_ncd = bdir / "ncds" / "ECU_40_BDC_BODY_cafd_000017be.caf.062_010_112.ncd"
    b_fa.write_text(fa.read_text(encoding="utf-8"), encoding="utf-8")
    b_svt.write_text(svt.read_text(encoding="utf-8"), encoding="utf-8")
    b_ncd.write_bytes(b"NCD_BACKUP_000017BE")
    g_man: dict[str, Any] = {
        "ok": True,
        "vin": VIN_A,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "files": {
            "fa_xml": str(b_fa),
            "svt_ist_xml": str(b_svt),
            "ncd_0x40_cafd_000017be.caf.062_010_112": str(b_ncd),
        },
        "sha256": {
            "fa_xml": sha256_file(b_fa),
            "svt_ist_xml": sha256_file(b_svt),
            "ncd_0x40_cafd_000017be.caf.062_010_112": sha256_file(b_ncd),
        },
    }
    gate.sign_backup_manifest(g_man)
    (bdir / "golden_manifest.json").write_text(json.dumps(g_man), encoding="utf-8")

    orch = ExecutionOrchestrator(cfg)
    tools = create_server(orchestrator=orch)._tool_manager._tools
    monkeypatch.setattr(orch.arbiter, "external_bus_state", lambda: {"state": "clear", "processes": [], "error": ""})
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
    return orch, tools, {"fa": fa, "svt": svt, "tal": tal}


def _extract_idr_path_from_exec_cfg(cfg_path: Path) -> Path:
    txt = cfg_path.read_text(encoding="utf-8", errors="replace")
    m = re.search(r"^IDR_BACKUP_PATH\s*=\s*(.+)$", txt, re.MULTILINE)
    assert m is not None, f"IDR_BACKUP_PATH missing in {cfg_path}:\n{txt}"
    # Unescape Java properties backslashes (\\ -> \)
    raw = m.group(1).strip().replace("\\\\", "\\").replace("\\:", ":")
    return Path(raw)


class TestWave1A10TalIdBackup:
    def test_tal_success_without_id_backup_step_does_not_write_manifest(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><cdDeploy/></talLine></tal>',
        )
        try:
            fresh_dir = cfg.paths.backups_dir / VIN_A / "idr_no_step"
            monkeypatch.setattr(
                orch.esys_cli,
                "run_batch",
                lambda args, **kw: {"ok": True, "exit_code": 0, "args": list(args), "dry_run": bool(kw.get("dry_run"))},
            )
            dry = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(fresh_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry
            assert dry["idr_backup_plan"]["tal_has_id_backup"] is False

            live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(fresh_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert live["ok"] is True and live["execution"]["ok"] is True, live
            assert live["idr_backup_created"] is False
            assert live["idr_backup_result"]["status"] == "not_executed"
            assert "idr_manifest" not in live
            assert not (fresh_dir / "idr_manifest.json").exists()
        finally:
            orch.close()

    def test_tal_with_id_backup_but_empty_dir_does_not_write_manifest(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idBackup/></talLine></tal>',
        )
        try:
            fresh_dir = cfg.paths.backups_dir / VIN_A / "idr_empty_out"
            monkeypatch.setattr(
                orch.esys_cli,
                "run_batch",
                lambda args, **kw: {"ok": True, "exit_code": 0, "args": list(args), "dry_run": bool(kw.get("dry_run"))},
            )
            dry = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(fresh_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry["idr_backup_plan"]["tal_has_id_backup"] is True, dry

            live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(fresh_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert live["ok"] is True and live["execution"]["ok"] is True, live
            assert live["idr_backup_created"] is False
            assert live["idr_backup_result"]["status"] == "no_files_created"
            assert "idr_manifest" not in live
            assert not (fresh_dir / "idr_manifest.json").exists()
        finally:
            orch.close()

    def test_preexisting_foreign_vin_dir_refused_in_dry_run_and_before_live_run_and_left_untouched(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idBackup/></talLine></tal>',
        )
        try:
            # 1. Pre-existing directory populated with VIN_B backup is refused in dry-run (no plan registered!)
            existing_dir = cfg.paths.backups_dir / "shared_idr_slot"
            existing_dir.mkdir(parents=True, exist_ok=True)
            orig_data = b"VIN_B_PRECIOUS_IDR_PAYLOAD"
            orig_data_p = existing_dir / "ecu_40_idr.bin"
            orig_data_p.write_bytes(orig_data)
            orig_man = json.dumps({"vin": VIN_B, "status": "completed", "files": ["ecu_40_idr.bin"]}, indent=2)
            orig_man_p = existing_dir / "idr_manifest.json"
            orig_man_p.write_text(orig_man, encoding="utf-8")

            live_batch_calls: list[list[str]] = []
            monkeypatch.setattr(
                orch.esys_cli,
                "run_batch",
                lambda args, **kw: (live_batch_calls.append(list(args)) if not kw.get("dry_run") else None) or {"ok": True},
            )
            dry_bad = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(existing_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_bad["ok"] is False
            assert dry_bad["error_code"] == "ERR_IDR_DIR_NOT_EMPTY"
            assert dry_bad["plan_registered"] is False
            assert orig_man_p.read_text(encoding="utf-8") == orig_man
            assert orig_data_p.read_bytes() == orig_data

            # 2. Directory empty at dry-run, then populated with VIN_B backup BEFORE live run -> refused BEFORE -talexecution!
            raced_dir = cfg.paths.backups_dir / "raced_idr_slot"
            raced_dir.mkdir(parents=True, exist_ok=True)
            dry_ok = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(raced_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_ok["ok"] is True and dry_ok.get("plan_hash"), dry_ok

            raced_data_p = raced_dir / "ecu_40_vin_b.bin"
            raced_data_p.write_bytes(orig_data)
            raced_man_p = raced_dir / "idr_manifest.json"
            raced_man_p.write_text(orig_man, encoding="utf-8")

            live_blocked = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path=str(raced_dir),
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry_ok["plan_hash"],
                    dry_run=False,
                )
            )
            assert live_blocked["ok"] is False
            assert live_blocked["error_code"] == "ERR_IDR_DIR_NOT_EMPTY"
            assert live_batch_calls == [], "Live -talexecution must NOT launch when IDR target directory became non-empty!"
            assert raced_man_p.read_text(encoding="utf-8") == orig_man
            assert raced_data_p.read_bytes() == orig_data
        finally:
            orch.close()

    def test_valid_new_idr_files_produce_atomic_manifest_with_sha256_and_auto_derived_dir(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idBackup/></talLine></tal>',
        )
        try:
            def _fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
                if not kw.get("dry_run"):
                    cfg_p = Path(args[args.index("-talexecution") + 1])
                    idr_out = _extract_idr_path_from_exec_cfg(cfg_p)
                    assert idr_out.is_dir() and list(idr_out.iterdir()) == []
                    (idr_out / "ecu_40_data.bin").write_bytes(b"IDR_DATA_BLOCK_1")
                    (idr_out / "nested").mkdir(parents=True, exist_ok=True)
                    (idr_out / "nested" / "cert.dat").write_bytes(b"IDR_CERT_BLOCK_2")
                return {"ok": True, "exit_code": 0, "args": list(args), "dry_run": bool(kw.get("dry_run"))}

            monkeypatch.setattr(orch.esys_cli, "run_batch", _fake_batch)

            # Auto-derived reserved directory (idr_backup_path="") bound to plan hash!
            dry = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path="",
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry.get("plan_hash"), dry
            assert dry["idr_backup_plan"]["tal_has_id_backup"] is True
            preview = dry["idr_backup_plan"]
            assert preview["reserved_backup_dir"] is None and preview["preview_only"] is True
            template = Path(preview["backup_dir_template"])
            assert template.name == "idr_tal_PLAN_HASH_PREFIX"
            assert _extract_idr_path_from_exec_cfg(Path(dry["tal_exec_config"])) == template
            assert not template.exists()

            live = json.loads(
                tools["esys_tal_execute"].fn(
                    vin=VIN_A,
                    fa_xml_path=str(files["fa"]),
                    svt_soll_xml_path=str(files["svt"]),
                    tal_xml_path=str(files["tal"]),
                    include_ecus_hex=["0x40"],
                    allow_id_backup=True,
                    allow_id_restore=False,
                    idr_backup_path="",
                    project="F056_26_03_550_V_004_000_000",
                    vehicle_info="F056",
                    enet_ip=IP_A,
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry["plan_hash"],
                    dry_run=False,
                )
            )
            assert live["ok"] is True and live["execution"]["ok"] is True, live
            assert live["idr_backup_created"] is True
            res_idr = live["idr_backup_result"]
            reserved_dir = Path(str(res_idr["backup_dir"]))
            assert dry["plan_hash"][:16] in reserved_dir.name
            assert res_idr["status"] == "completed"
            assert res_idr["vin"] == VIN_A
            assert res_idr["files"] == ["ecu_40_data.bin", "nested/cert.dat"]
            man_p = Path(str(live["idr_manifest"]))
            assert man_p.is_file()
            man = json.loads(man_p.read_text(encoding="utf-8"))
            assert man["status"] == "completed"
            assert man["vin"] == VIN_A
            assert man["files"] == ["ecu_40_data.bin", "nested/cert.dat"]
            assert man["sha256"]["ecu_40_data.bin"] == sha256_file(reserved_dir / "ecu_40_data.bin")
            assert man["sha256"]["nested/cert.dat"] == sha256_file(reserved_dir / "nested" / "cert.dat")

            # Newly created IDR backup passes shared restore validation for VIN_A and fails for VIN_B
            assert _svt_fa_mod._validate_idr_backup_vin_shared(str(reserved_dir), VIN_A) is None
            err_b = _svt_fa_mod._validate_idr_backup_vin_shared(str(reserved_dir), VIN_B)
            assert err_b is not None and err_b["error_code"] == "ERR_VIN_MISMATCH"
        finally:
            orch.close()


class TestWave1A11IdrReadinessAndSingleManifestOwner:
    def test_xml_only_dir_without_manifest_rejected_before_plan_registration(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idRestore/></talLine></tal>',
        )
        try:
            xml_only = cfg.paths.backups_dir / VIN_A / "idr_xml_only"
            xml_only.mkdir(parents=True, exist_ok=True)
            (xml_only / "FA.xml").write_text(
                f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_A}"/></fa></faList>',
                encoding="utf-8",
            )
            (xml_only / "payload.bin").write_bytes(b"IDR_RAW_PAYLOAD")

            r = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(xml_only),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r["ok"] is False
            assert r["error_code"] == "ERR_VIN_MISMATCH"
            assert r["plan_registered"] is False
            assert "plan_hash" not in r
        finally:
            orch.close()

    def test_conflicting_xml_vs_manifest_vin_rejected_before_plan_registration(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idRestore/></talLine></tal>',
        )
        try:
            conflict_dir = cfg.paths.backups_dir / VIN_A / "idr_conflict"
            conflict_dir.mkdir(parents=True, exist_ok=True)
            payload = conflict_dir / "payload.bin"
            payload.write_bytes(b"VALID_BYTES")
            (conflict_dir / "idr_manifest.json").write_text(
                json.dumps({
                    "vin": VIN_A,
                    "status": "completed",
                    "files": ["payload.bin"],
                    "sha256": {"payload.bin": sha256_file(payload)},
                }),
                encoding="utf-8",
            )
            (conflict_dir / "foreign_fa.xml").write_text(
                f'<?xml version="1.0"?><faList><fa><header vinLong="{VIN_B}"/></fa></faList>',
                encoding="utf-8",
            )

            r = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(conflict_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r["ok"] is False
            assert r["error_code"] == "ERR_VIN_MISMATCH"
            assert r["plan_registered"] is False
            assert "plan_hash" not in r
        finally:
            orch.close()

    @pytest.mark.parametrize("bad_status", ["tal_planned", "planned_only"])
    def test_non_completed_manifest_rejected_for_restore_live(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_status: str
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idRestore/></talLine></tal>',
        )
        try:
            planned_dir = cfg.paths.backups_dir / VIN_A / f"idr_{bad_status}"
            planned_dir.mkdir(parents=True, exist_ok=True)
            (planned_dir / "idr_manifest.json").write_text(
                json.dumps({"vin": VIN_A, "status": bad_status, "files": [], "sha256": {}}),
                encoding="utf-8",
            )
            r = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(planned_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert r["ok"] is False
            assert r["error_code"] == "ERR_IDR_BACKUP_INCOMPLETE"
            assert r["plan_registered"] is False
            assert "plan_hash" not in r
        finally:
            orch.close()

    def test_valid_completed_manifest_passes_and_tampered_sha256_rejected(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idRestore/></talLine></tal>',
        )
        try:
            good_dir = cfg.paths.backups_dir / VIN_A / "idr_completed_good"
            good_dir.mkdir(parents=True, exist_ok=True)
            data_f = good_dir / "ecu_40_idr.bin"
            data_f.write_bytes(b"AUTHENTIC_IDR_DATA_BYTES")
            (good_dir / "idr_backup_manifest.json").write_text(
                json.dumps({
                    "vin": VIN_A,
                    "status": "completed",
                    "files": ["ecu_40_idr.bin"],
                    "sha256": {"ecu_40_idr.bin": sha256_file(data_f)},
                }),
                encoding="utf-8",
            )

            dry = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(good_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry["ok"] is True and dry["plan_registered"] is True and dry.get("plan_hash"), dry

            # Tamper data file -> must fail with ERR_IDR_INTEGRITY_FAILED before registering plan!
            data_f.write_bytes(b"TAMPERED_IDR_DATA_BYTES!")
            dry_tampered = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(good_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_tampered["ok"] is False
            assert dry_tampered["error_code"] == "ERR_IDR_INTEGRITY_FAILED"
            assert dry_tampered["plan_registered"] is False
        finally:
            orch.close()

    def test_backup_live_single_atomic_writer_distinguishes_tal_planned_vs_completed_and_surfaces_oserror(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch, tools, files = _make_idr_env(
            cfg,
            tmp_path,
            monkeypatch,
            tal_xml_body='<?xml version="1.0"?><tal><talLine diagAddress="40"><idBackup/></talLine></tal>',
        )
        try:
            # 1. backup_live producing TAL only (no backup data files) -> status='tal_planned', NOT valid for restore_live!
            plan_only_dir = cfg.paths.backups_dir / VIN_A / "idr_bkp_planned"
            def _fake_java_plan(cmd: str, p: dict[str, Any], **kw: Any) -> dict[str, Any]:
                Path(p["out_tal_file"]).write_text('<tal><talLine diagAddress="40"><idBackup/></talLine></tal>', encoding="utf-8")
                return {"ok": True, "mode": "backup_live", "backup_dir": str(p["backup_dir"])}

            monkeypatch.setattr(orch.esys_java, "call", _fake_java_plan)
            dry_p = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(plan_only_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_p["ok"] is True and dry_p.get("plan_hash"), dry_p
            live_p = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(plan_only_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry_p["plan_hash"],
                    dry_run=False,
                )
            )
            assert live_p["ok"] is True, live_p
            assert live_p["generated_only"] is True and live_p["restore_executed"] is False
            assert live_p["idr_backup_status"] == "tal_planned"
            assert live_p["idr_backup_ready_for_restore"] is False
            man_planned = json.loads((plan_only_dir / "idr_manifest.json").read_text(encoding="utf-8"))
            assert man_planned["status"] == "tal_planned" and man_planned["vin"] == VIN_A and man_planned["files"] == []

            # Subsequent restore_live against tal_planned dir MUST be rejected before plan registration!
            rest_rej = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(plan_only_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert rest_rej["ok"] is False and rest_rej["error_code"] == "ERR_IDR_BACKUP_INCOMPLETE"
            assert rest_rej["plan_registered"] is False

            # 2. backup_live where actual backup data files are written -> status='completed' + SHA-256 -> valid for restore_live!
            comp_dir = cfg.paths.backups_dir / VIN_A / "idr_bkp_completed"

            def _fake_java_writes_files(cmd: str, p: dict[str, Any] | None = None, **kw: Any) -> dict[str, Any]:
                bdir = Path(str((p or {})["backup_dir"]))
                bdir.mkdir(parents=True, exist_ok=True)
                (bdir / "ecu_40_backup.bin").write_bytes(b"REAL_LIVE_IDR_DATA")
                return _fake_java_plan(cmd, p or {}, **kw)

            monkeypatch.setattr(orch.esys_java, "call", _fake_java_writes_files)
            dry_c = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(comp_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_c["ok"] is True and dry_c.get("plan_hash"), dry_c
            live_c = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(comp_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry_c["plan_hash"],
                    dry_run=False,
                )
            )
            assert live_c["ok"] is True, live_c
            assert live_c["idr_backup_status"] == "completed"
            assert live_c["idr_backup_ready_for_restore"] is True
            assert live_c["idr_backup_files"] == ["ecu_40_backup.bin"]
            assert live_c["idr_backup_sha256"]["ecu_40_backup.bin"] == sha256_file(comp_dir / "ecu_40_backup.bin")

            rest_ok = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="restore_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(comp_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert rest_ok["ok"] is True and rest_ok["plan_registered"] is True, rest_ok

            # 3. Disk error during atomic manifest publish MUST NOT be swallowed!
            err_dir = cfg.paths.backups_dir / VIN_A / "idr_bkp_disk_err"
            dry_e = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(err_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    dry_run=True,
                )
            )
            assert dry_e["ok"] is True and dry_e.get("plan_hash"), dry_e

            def _raise_disk_full(*_a: Any, **_kw: Any) -> None:
                raise OSError("Simulated ENOSPC disk full")

            monkeypatch.setattr(_svt_fa_mod, "atomic_write_text", _raise_disk_full)
            live_e = json.loads(
                tools["esys_svt_tal_calculate"].fn(
                    idr_mode="backup_live",
                    tal_xml_path=str(files["tal"]),
                    idr_backup_path=str(err_dir),
                    vin=VIN_A,
                    interface="ENET",
                    enet_ip=IP_A,
                    target_selector="S15A",
                    vehicle_info="S15A",
                    voltage_v=13.8,
                    rpm=0.0,
                    confirm_vehicle_stationary_pn_brake=True,
                    confirm_plan_hash=dry_e["plan_hash"],
                    dry_run=False,
                )
            )
            assert live_e["ok"] is False
            assert live_e["error_code"] == "ERR_IDR_MANIFEST_WRITE_FAILED"
            assert live_e["idr_backup_ready_for_restore"] is False
        finally:
            orch.close()

    def test_java_worker_matches_python_idr_readiness_and_has_no_duplicate_manifest_writer(self) -> None:
        java_path = Path(__file__).resolve().parent.parent / "workers" / "esys-java" / "PsdzLiveVehicleService.java"
        src = java_path.read_text(encoding="utf-8")
        # Single manifest owner: Java must NOT write idr_manifest.json itself
        assert 'writeStringAtomically(new File(backupDir, "idr_manifest.json")' not in src
        # Java restore_live validation parity: checks status=='completed', sha256, XML foreign VINs, and non-empty data files
        assert "validateIdrDirForRestore" in src
        assert '"completed".equals(st)' in src
        assert "extractVinsFromXmlFile" in src
        assert "sha256FileHex" in src
        assert "nonManifestDataFiles" in src
