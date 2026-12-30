"""An individual-data plan must stay usable after its temporary snapshot is gone, and save where the bridge looks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.safety import sha256_file
from bmw_ai_bridge.server_helpers.idr_restore_sources import point_restore_sources_at
from tests.test_wave1_idr_backup import IP_A, VIN_A, _make_idr_env


def _restore_step(addr: str, source: str) -> str:
    return (
        f'<talLine diagAddress="{addr}"><idRestore status="Executable">'
        f'<idRestoreTA status="Executable" memoryObjectIdentifier="" memorySize="0" loadFromFile="{source}"/></idRestore></talLine>'
    )


def _make_backup(cfg: BridgeConfig) -> Path:
    bdir = cfg.paths.backups_dir / VIN_A / "idr R&D"
    bdir.mkdir(parents=True)
    (bdir / "ecu40.bin").write_bytes(b"DATA")
    (bdir / "IDBackup.bak").write_text(
        f'<ApplicationBackupData VIN="{VIN_A}"><applicationData><ecuID baseVariantName="BDC" diagnosticAddress="64"/>'
        '<memoryObjects memoryObjectIdentifier="01" memorySize="4" savedToFile="ecu40.bin"/></applicationData></ApplicationBackupData>',
        encoding="utf-8",
    )
    names = ["IDBackup.bak", "ecu40.bin"]
    (bdir / "idr_manifest.json").write_text(
        json.dumps({"schema_version": 2, "vin": VIN_A, "status": "completed", "files": names,
                    "sha256": {n: sha256_file(bdir / n) for n in names}}),
        encoding="utf-8",
    )
    return bdir


def _call(tools: dict[str, Any], mode: str, tal: Path, bdir: Path, **kw: Any) -> dict[str, Any]:
    return json.loads(
        tools["esys_svt_tal_calculate"].fn(
            idr_mode=mode, tal_xml_path=str(tal), idr_backup_path=str(bdir), vin=VIN_A, interface="ENET", enet_ip=IP_A,
            target_selector="S15A", vehicle_info="S15A", voltage_v=13.8, rpm=0.0, confirm_vehicle_stationary_pn_brake=True, **kw,
        )
    )


def _plan(cfg, tmp_path, monkeypatch, emit):
    """Runs dry run + confirmed restore plan; `emit(p)` returns the TAL that PSdZ would write."""
    orch, tools, files = _make_idr_env(cfg, tmp_path, monkeypatch, tal_xml_body='<tal><talLine diagAddress="40"><idRestore/></talLine></tal>')
    seen: dict[str, Any] = {}

    def fake_java(cmd: str, p: dict[str, Any], **kw: Any) -> dict[str, Any]:
        seen.update(p)
        Path(p["out_tal_file"]).write_text(f"<tal>{emit(p)}</tal>", encoding="utf-8")
        return {"ok": True, "mode": p["mode"], "backup_dir": p["backup_dir"], "out_tal_file": p["out_tal_file"]}

    try:
        bdir = _make_backup(cfg)
        monkeypatch.setattr(orch.esys_java, "call", fake_java)
        dry = _call(tools, "restore_live", files["tal"], bdir, dry_run=True)
        assert dry["ok"] is True and dry.get("plan_hash"), dry
        res = _call(tools, "restore_live", files["tal"], bdir, dry_run=False, confirm_plan_hash=dry["plan_hash"])
    finally:
        orch.close()
    return res, bdir, seen


def _psdz_source(p: dict[str, Any]) -> str:
    return str(Path(p["backup_dir"]) / "IDBackup.bak").replace("&", "&amp;")


def test_restore_plan_names_the_real_backup_after_the_snapshot_is_deleted(cfg, tmp_path, monkeypatch) -> None:
    res, bdir, seen = _plan(cfg, tmp_path, monkeypatch, lambda p: _restore_step("40", _psdz_source(p)))
    assert res["ok"] is True, res
    assert Path(seen["backup_dir"]) != bdir and not Path(seen["backup_dir"]).exists()
    assert [Path(s["source"]) for s in res["id_restore_sources"]] == [(bdir / "IDBackup.bak").resolve()]
    assert Path(res["id_restore_sources"][0]["source"]).is_file()
    assert seen["backup_dir"] not in Path(res["out_tal_file"]).read_text(encoding="utf-8")


def test_ecus_without_individual_data_are_reported_not_refused(cfg, tmp_path, monkeypatch) -> None:
    step = '<talLine diagAddress="{}"><idBackup/></talLine>'
    orch, tools, files = _make_idr_env(cfg, tmp_path, monkeypatch, tal_xml_body=f"<tal>{step.format(40)}{step.format(60)}</tal>")

    def fake_java(cmd: str, p: dict[str, Any], **kw: Any) -> dict[str, Any]:
        Path(p["out_tal_file"]).write_text(f"<tal>{step.format(40)}</tal>", encoding="utf-8")
        return {"ok": True, "mode": p["mode"], "backup_dir": p["backup_dir"], "out_tal_file": p["out_tal_file"]}

    monkeypatch.setattr(orch.esys_java, "call", fake_java)
    bdir = cfg.paths.backups_dir / VIN_A / "idr_new"
    try:
        dry = _call(tools, "backup_live", files["tal"], bdir, dry_run=True)
        assert dry["ok"] is True, dry
        res = _call(tools, "backup_live", files["tal"], bdir, dry_run=False, confirm_plan_hash=dry["plan_hash"])
    finally:
        orch.close()
    assert res["ok"] is True, res
    assert res["omitted_ecus_hex"] == ["0x60"]


@pytest.mark.parametrize("emit", [lambda p: "", lambda p: _restore_step("40", _psdz_source(p)) + _restore_step("78", _psdz_source(p))])
def test_empty_plan_or_unconfirmed_ecu_is_refused(cfg, tmp_path, monkeypatch, emit) -> None:
    res, _, _ = _plan(cfg, tmp_path, monkeypatch, emit)
    assert res["ok"] is False and res["error_code"] == "ERR_INVALID_TAL"
    assert not res.get("executed_steps") and not res.get("completed_steps"), "writing a TAL file is no step on the vehicle"


def test_generated_source_outside_the_snapshot_is_refused(cfg, tmp_path, monkeypatch) -> None:
    res, _, _ = _plan(cfg, tmp_path, monkeypatch, lambda p: _restore_step("40", str(tmp_path / "x" / "IDBackup.bak")))
    assert res["ok"] is False and res["error_code"] == "ERR_IDR_SOURCE_UNVERIFIED"


def test_backup_changed_during_generation_is_refused(cfg, tmp_path, monkeypatch) -> None:
    def emit(p: dict[str, Any]) -> str:
        (cfg.paths.backups_dir / VIN_A / "idr R&D" / "ecu40.bin").write_bytes(b"EVIL")
        return _restore_step("40", _psdz_source(p))

    res, _, _ = _plan(cfg, tmp_path, monkeypatch, emit)
    assert res["ok"] is False


def test_only_the_source_attribute_is_rewritten(tmp_path: Path) -> None:
    snap, real = tmp_path / "snap", tmp_path / "real"
    snap.mkdir()
    real.mkdir()
    tal = tmp_path / "t.xml"
    body = '<tal xmlns="urn:x"><!-- keep --><a note="{0}"/><b loadFromFile=""/><c loadFromFile="{1}"/></tal>'
    tal.write_text(body.format(snap, snap / "IDBackup.bak"), encoding="utf-8")
    assert point_restore_sources_at(tal, snap, real) is None
    assert tal.read_text(encoding="utf-8") == body.format(snap, real.resolve() / "IDBackup.bak")


def test_flash_run_tells_esys_where_to_save_individual_data(cfg, tmp_path, monkeypatch) -> None:
    orch, tools, files = _make_idr_env(
        cfg, tmp_path, monkeypatch, tal_xml_body='<tal><talLine diagAddress="40"><idBackup/></talLine></tal>'
    )
    calls: list[list[str]] = []
    folder_existed: list[bool] = []

    def fake_batch(args: list[str], **kw: Any) -> dict[str, Any]:
        if not kw.get("dry_run"):
            calls.append(args)
            folder_existed.append(Path(args[args.index("-idrbackup") + 1]).is_dir())
        return {"ok": True, "exit_code": 0, "dry_run": bool(kw.get("dry_run"))}

    def run(**kw: Any) -> dict[str, Any]:
        return json.loads(
            tools["esys_tal_execute"].fn(
                vin=VIN_A, fa_xml_path=str(files["fa"]), svt_soll_xml_path=str(files["svt"]), tal_xml_path=str(files["tal"]),
                include_ecus_hex=["0x40"], allow_id_backup=True, project="F056_26_03_550_V_004_000_000", vehicle_info="F056",
                enet_ip=IP_A, voltage_v=13.8, rpm=0.0, confirm_vehicle_stationary_pn_brake=True, **kw,
            )
        )

    monkeypatch.setattr(orch.esys_cli, "run_batch", fake_batch)
    try:
        dry = run(dry_run=True)
        assert dry["ok"] is True, dry
        run(dry_run=False, confirm_plan_hash=dry["plan_hash"])
    finally:
        orch.close()
    assert len(calls) == 1 and folder_existed == [True]
    assert cfg.paths.backups_dir in Path(calls[0][calls[0].index("-idrbackup") + 1]).parents
