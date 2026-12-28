"""Wave 1C regression tests for audit findings D06, A18, and A12."""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.server import create_server
from tests._helpers import _sample_f48_fa_xml

REPO_ROOT = Path(__file__).resolve().parents[1]
VIN_W1C = "WBXHT3C30G5E48324"


def _make_backup(
    cfg: BridgeConfig,
    vin: str,
    name: str,
    *,
    created_ts: float,
    dir_mtime_ts: float | None = None,
    svt_ecus: list[str] | None = None,
    ncd_ecus: list[str] | None = None,
) -> Path:
    """Create a cryptographically signed Golden Backup with exact timestamps and optional NCDs."""
    bdir = cfg.paths.backups_dir / vin / name
    bdir.mkdir(parents=True, exist_ok=True)
    fa_file = _sample_f48_fa_xml(bdir / "FA.xml", vin=vin)

    ecus_list = svt_ecus or ["40"]
    ecus_xml = "".join(
        f'<ecu><diagnosticAddress physicalOffsetAsHex="{e.lower().removeprefix("0x")}"/>'
        f'<standardSGBMID><processClass>CAFD</processClass><id>000017B{idx:X}</id>'
        '<mainVersion>85</mainVersion><subVersion>10</subVersion><patchVersion>28</patchVersion>'
        '</standardSGBMID></ecu>'
        for idx, e in enumerate(ecus_list)
    )
    svt_file = bdir / "SVT_ist.xml"
    svt_file.write_text(
        f'<?xml version="1.0" encoding="UTF-8"?><svt vin="{vin}">{ecus_xml}</svt>',
        encoding="utf-8",
    )

    files: dict[str, str] = {
        "fa_xml": str(fa_file),
        "svt_ist_xml": str(svt_file),
    }
    shas: dict[str, str] = {
        "fa_xml": sha256_file(fa_file),
        "svt_ist_xml": sha256_file(svt_file),
    }
    ncd_count = 0
    if ncd_ecus:
        ncds_dir = bdir / "ncds"
        ncds_dir.mkdir(parents=True, exist_ok=True)
        for idx, raw_ecu in enumerate(ncd_ecus):
            ecu_hex = raw_ecu.lower().removeprefix("0x").zfill(2)
            cafd_id = f"000017b{idx:x}"
            ncd_file = ncds_dir / f"0x{ecu_hex}_cafd_{cafd_id}.caf.085_010_028.ncd"
            ncd_file.write_text(f"S00A0000{cafd_id.upper()}550A1CA5\nS804000000FB\n", encoding="utf-8")
            key = f"ncd_{ecu_hex}_cafd_{cafd_id}.caf.085_010_028"
            files[key] = str(ncd_file)
            shas[key] = sha256_file(ncd_file)
            ncd_count += 1

    created_iso = datetime.fromtimestamp(created_ts, tz=timezone.utc).isoformat()
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": vin,
        "created_utc": created_iso,
        "svt_ist_source": "ecu_direct",
        "files": files,
        "sha256": shas,
        "ncd_count": ncd_count,
    }
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    mtime_val = dir_mtime_ts if dir_mtime_ts is not None else created_ts
    os.utime(bdir, (mtime_val, mtime_val))
    return bdir


# =============================================================================
# [P1] D06: Local backup HMAC key ignored by .gitignore; community data tracked
# =============================================================================


def test_d06_gitignore_ignores_hmac_key_only() -> None:
    def _git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-c", "safe.directory=*", *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )

    hmac_ign = _git("check-ignore", "-v", "data/.backup_manifest_hmac.key")
    assert hmac_ign.returncode == 0, f"Expected HMAC key to be ignored: {hmac_ign.stdout!r} {hmac_ign.stderr!r}"
    assert "/data/.backup_manifest_hmac.key" in hmac_ign.stdout

    # Confirm the key is NOT tracked in the Git index
    ls_res = _git("ls-files", "--error-unmatch", "data/.backup_manifest_hmac.key")
    assert ls_res.returncode != 0, "HMAC key must NOT be tracked in Git index!"

    # Community data files/directories in data/ must remain unignored
    for tracked_path in (
        "data/opencafdmap/LICENSE",
        "data/opencafdmap/README.md",
        "data/cheatsheets/",
    ):
        chk = _git("check-ignore", "-v", tracked_path)
        assert chk.returncode == 1, f"Expected {tracked_path} NOT to be ignored, got: {chk.stdout!r}"


# =============================================================================
# [P2] A18: Exact unrounded backup age comparison in backups.py and gate.py
# =============================================================================


def test_a18_exact_backup_age_limit_and_plus_one_second(
    cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    max_h = 24
    cfg.safety.backup_max_age_hours = max_h
    fixed_now = 1_760_000_000.0
    monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

    gate = SafetyGate(cfg)

    # 1. Exact TTL boundary (created_utc == now - max_h * 3600): MUST PASS in both places
    exact_ts = fixed_now - (max_h * 3600.0)
    bdir_exact = _make_backup(cfg, VIN_W1C, "20261201_exact", created_ts=exact_ts, ncd_ecus=["0x40"])

    ver_exact = gate.verify_backup_dir(bdir_exact, expected_vin=VIN_W1C)
    assert ver_exact["ok"] is True
    assert ver_exact["age_hours_exact"] == pytest.approx(float(max_h), abs=1e-9)
    assert ver_exact["age_hours"] == round(float(max_h), 2)

    found_exact = gate.find_latest_backup(
        VIN_W1C,
        require_both_fa_svt=True,
        max_age_hours=max_h,
        require_valid_created_utc=True,
        require_any_ncd=True,
        required_ncd_ecus={"40"},
    )
    assert found_exact == bdir_exact

    pf_exact = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_W1C,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        target_ecus_hex=["0x40"],
        telemetry_verified=True,
        telemetry_source="live_ediabas",
        register_plan=False,
    )
    assert pf_exact.passed is True, pf_exact.blockers
    bkp_chk_exact = next(c for c in pf_exact.checks if c["name"] == "golden_backup")
    assert bkp_chk_exact["ok"] is True
    assert bkp_chk_exact["age_hours_exact"] == pytest.approx(float(max_h), abs=1e-9)

    # 2. +1 second past TTL (would round to 24.00 at 2 decimals!): MUST REJECT in both places
    # Advance wall clock by 1 second so the same backup is now 24h + 1s old
    monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now + 1.0)

    ver_over = gate.verify_backup_dir(bdir_exact, expected_vin=VIN_W1C)
    assert ver_over["ok"] is True
    assert ver_over["age_hours"] == float(max_h)  # rounded presentation hides the +1s
    assert ver_over["age_hours_exact"] > float(max_h)

    found_over = gate.find_latest_backup(
        VIN_W1C,
        require_both_fa_svt=True,
        max_age_hours=max_h,
        require_valid_created_utc=True,
        require_any_ncd=True,
        required_ncd_ecus={"40"},
    )
    assert found_over is None, "find_latest_backup must reject backup 1 second past TTL"

    pf_over = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_W1C,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        target_ecus_hex=["0x40"],
        telemetry_verified=True,
        telemetry_source="live_ediabas",
        register_plan=False,
    )
    assert pf_over.passed is False, "SafetyGate.evaluate_preflight must reject backup 1 second past TTL"
    bkp_chk_over = next(c for c in pf_over.checks if c["name"] == "golden_backup")
    assert bkp_chk_over["ok"] is False
    assert bkp_chk_over["age_hours_exact"] > float(max_h)
    assert any("max 24h" in b for b in pf_over.blockers), pf_over.blockers


def test_a18_dir_mtime_plus_one_second_also_rejected(
    cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    max_h = 12
    cfg.safety.backup_max_age_hours = max_h
    fixed_now = 1_760_100_000.0
    monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

    # Manifest created_utc is fresh, but directory mtime is 12h + 1s old
    _make_backup(
        cfg,
        VIN_W1C,
        "20261202_mtime_over",
        created_ts=fixed_now - 60.0,
        dir_mtime_ts=fixed_now - (max_h * 3600.0 + 1.0),
        ncd_ecus=["0x40"],
    )
    gate = SafetyGate(cfg)
    assert gate.find_latest_backup(VIN_W1C, max_age_hours=max_h) is None
    pf = gate.evaluate_preflight(
        risk="coding",
        vin=VIN_W1C,
        voltage_v=13.5,
        rpm=0.0,
        vehicle_speed_kmh=0.0,
        gear_position="P",
        target_ecus_hex=["0x40"],
        telemetry_verified=True,
        telemetry_source="live_ediabas",
        register_plan=False,
    )
    assert pf.passed is False
    assert any("max 12h" in b for b in pf.blockers), pf.blockers


# =============================================================================
# [P1] A12: Align rollback_plan VO restore suggestions with SafetyGate NCD check
# =============================================================================


def test_a12_rollback_plan_selects_and_points_to_earlier_full_ncd_backup(
    cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_now = 1_760_200_000.0
    monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

    # Earlier non-expired full backup with verified NCD for 0x40
    full_bdir = _make_backup(
        cfg,
        VIN_W1C,
        "20261201_100000_full",
        created_ts=fixed_now - 3600.0,
        svt_ecus=["40"],
        ncd_ecus=["0x40"],
    )
    # Newer backup with FA+SVT only (0 NCDs)
    fa_svt_only = _make_backup(
        cfg,
        VIN_W1C,
        "20261201_120000_fasvt_only",
        created_ts=fixed_now - 60.0,
        svt_ecus=["40"],
        ncd_ecus=[],
    )

    orch = ExecutionOrchestrator(cfg)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        # 1. Auto-select (backup_dir omitted): selects the earlier full backup with NCD
        rb_auto = json.loads(
            tools["vehicle_backups_manage"].fn(vin=VIN_W1C, action="rollback_plan", target_ecus_hex=["0x40"])
        )
        assert rb_auto["ok"] is True, rb_auto
        assert rb_auto["backup_dir"] == str(full_bdir)
        assert rb_auto["selected_over_newer_incomplete_backup"] == str(fa_svt_only)
        assert rb_auto["ready_for_execution"] is True
        assert rb_auto["blocked_by_safety_policy"] is False
        assert rb_auto["ncd_covered_ecus"] == ["0x40"]
        assert rb_auto["missing_ncd_ecus"] == []
        ncd_step = next(s for s in rb_auto["rollback_steps"] if s["action"] == "restore_ncd_fdl")
        assert ncd_step["ready"] is True
        assert ncd_step["blocked_by_safety_policy"] is False

        # 2. Explicit backup_dir=fa_svt_only: VO step points to earlier full_bdir & includes FDL caveat
        rb_explicit = json.loads(
            tools["vehicle_backups_manage"].fn(
                vin=VIN_W1C,
                action="rollback_plan",
                backup_dir=str(fa_svt_only),
                target_ecus_hex=["0x40"],
            )
        )
        assert rb_explicit["ok"] is True, rb_explicit
        assert rb_explicit["backup_dir"] == str(fa_svt_only)
        assert rb_explicit["ready_for_execution"] is True
        assert rb_explicit["blocked_by_safety_policy"] is False
        assert rb_explicit["alternate_ncd_backups"]["0x40"]["backup_dir"] == str(full_bdir)
        vo_step = next(s for s in rb_explicit["rollback_steps"] if s["action"] == "restore_vo_coding_0x40")
        assert vo_step["ready"] is True
        assert vo_step["blocked_by_safety_policy"] is False
        assert vo_step["safety_ncd_backup_dir"] == str(full_bdir)
        assert vo_step["alternate_ncd_files"]
        assert vo_step["restore_scope"] == "factory_fa_defaults_only"
        assert "factory FA defaults" in vo_step["fdl_caveat"]
        assert "FDL" in vo_step["fdl_caveat"]
    finally:
        orch.close()


def test_a12_rollback_plan_blocks_vo_when_no_valid_ncd_backup_exists(
    cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg.safety.backup_max_age_hours = 24
    fixed_now = 1_760_300_000.0
    monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

    # Expired full backup (24h + 1s old) -> must NOT satisfy SafetyGate NCD coverage!
    _make_backup(
        cfg,
        VIN_W1C,
        "20261130_expired_full",
        created_ts=fixed_now - (24 * 3600.0 + 1.0),
        svt_ecus=["40"],
        ncd_ecus=["0x40"],
    )
    # Fresh backup with FA+SVT only (no NCD)
    fa_svt_only = _make_backup(
        cfg,
        VIN_W1C,
        "20261201_fresh_fasvt",
        created_ts=fixed_now - 60.0,
        svt_ecus=["40"],
        ncd_ecus=[],
    )

    orch = ExecutionOrchestrator(cfg)
    try:
        mcp = create_server(orchestrator=orch)
        tools = mcp._tool_manager._tools

        rb = json.loads(
            tools["vehicle_backups_manage"].fn(vin=VIN_W1C, action="rollback_plan", target_ecus_hex=["0x40"])
        )
        assert rb["ok"] is True, rb
        assert rb["backup_dir"] == str(fa_svt_only)
        assert rb["ready_for_execution"] is False
        assert rb["blocked_by_safety_policy"] is True
        assert rb["blocked_steps"] == ["restore_vo_coding_0x40"]
        assert rb["missing_ncd_ecus"] == ["0x40"]

        vo_step = next(s for s in rb["rollback_steps"] if s["action"] == "restore_vo_coding_0x40")
        assert vo_step["ready"] is False
        assert vo_step["blocked_by_safety_policy"] is True
        assert vo_step["missing_ncd_ecus"] == ["0x40"]
        assert "SafetyGate" in vo_step["blocker_reason"]
        assert vo_step["restore_scope"] == "factory_fa_defaults_only"
        assert "factory FA defaults" in vo_step["fdl_caveat"]
        assert "custom FDL" in vo_step["fdl_caveat"]
        assert any("BLOCKED" in w and "FDL" in w for w in rb["warnings"]), rb["warnings"]
    finally:
        orch.close()
