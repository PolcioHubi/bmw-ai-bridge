"""Regression tests for Audit 2 Wave 3 findings: #16, #17, #18, and #42.

- #16: Restore plan SVT source consistency (separate restored FA/NCD source A from current
       topology SVT_ist B; re-verify B; use identical SVT_ist for evaluation & params_preview;
       block ready_for_execution on newer differing SVT or unconfirmed vcm_fallback topology).
- #17: Distinguish CAFD parse error (e.g. duplicate diag address in SVT) from valid empty
       CAFD list and absent ECU; never mark corrupted topology as offline_complete/ready.
- #18: Unique NCD backup filenames & case-insensitive collision detection in manifest generator
       and verifier (duplicates, case-only collisions, two CAFDs on one ECU, identical content
       in distinct files; never modify historical backups in place).
- #42: Complete os.write loop + os.fsync + full-length verification for backup HMAC key
       initialization (short write, zero-byte write, OSError, full length, second reader
       refusal of incomplete key without auto-replacement).
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.safety.backups import BackupVerifier, collect_unique_ncd_manifest_entries
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.coding_validation import resolve_svt_ecu_required_cafds

VIN_TEST = "WBA5R1C07LFH12345"
IP_TEST = "169.254.1.25"


@pytest.fixture(autouse=True)
def _configure_wave3_cfg(cfg: BridgeConfig) -> None:
    cfg.safety.require_golden_backup = True
    cfg.safety.require_ncd_backup_for_coding = True
    cfg.safety.backup_max_age_hours = 24
    cfg.safety.block_writes_on_external_bus_holders = False


def _make_fa_xml(vin: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><fa><standardFA vinLong="{vin}" series="F048" typeKey="HT33">'
        "<salapaElement>544</salapaElement></standardFA></fa></faList>"
    )


def _make_svt_xml(
    vin: str,
    ecus_cafds: list[tuple[str, list[tuple[str, int, int, int]]]],
) -> str:
    """Builds SVT XML preserving exact ECU list (allows duplicate diag addresses for #17 tests)."""
    ecu_blocks: list[str] = []
    for ecu_hex, cafds in ecus_cafds:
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
        svk = f"<standardSVK>{''.join(parts)}</standardSVK>" if parts else "<standardSVK/>"
        ecu_blocks.append(
            f'<ecu><diagnosticAddress physicalOffset="{int(addr, 16)}" physicalOffsetAsHex="{addr}"/>'
            f"{svk}</ecu>"
        )
    return f'<?xml version="1.0" encoding="UTF-8"?><svt vin="{vin}"><ecuList>{"".join(ecu_blocks)}</ecuList></svt>'


def _create_signed_backup(
    cfg: BridgeConfig,
    vin: str,
    name: str,
    *,
    created_ts: float,
    svt_entries: list[tuple[str, list[tuple[str, int, int, int]]]],
    ncds: list[tuple[str, str]] | None = None,
    svt_ist_source: str | None = "ecu_direct",
    svt_direct_read_failed: bool = False,
) -> Path:
    bdir = cfg.paths.backups_dir / vin / name
    bdir.mkdir(parents=True, exist_ok=True)
    fa_p = bdir / "FA.xml"
    svt_p = bdir / "SVT_ist.xml"
    fa_p.write_text(_make_fa_xml(vin), encoding="utf-8")
    svt_p.write_text(_make_svt_xml(vin, svt_entries), encoding="utf-8")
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
        "ncd_count": ncd_count,
        "files": files,
        "sha256": shas,
    }
    if svt_ist_source is not None:
        manifest["svt_ist_source"] = svt_ist_source
    if svt_direct_read_failed:
        manifest["svt_direct_read_failed"] = True
        manifest["partial"] = True
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    os.utime(bdir, (created_ts, created_ts))
    return bdir


# =============================================================================
# #16: Restore plan SVT source consistency
# =============================================================================


class TestFinding16RestorePlanSvtConsistency:
    def test_stale_a_and_fresh_b_different_cafd_uses_b_svt_for_eval_and_params_preview(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_761_000_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        # Backup A: expired (48h old), CAFD v1 + NCD v1
        bdir_a = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261201_backup_A_stale",
            created_ts=fixed_now - 48 * 3600.0,
            svt_entries=[("0x40", [("000017be", 42, 10, 10)])],
            ncds=[("0x40", "000017be-042_010_010")],
            svt_ist_source="ecu_direct",
        )
        # Backup B: fresh (5m old), CAFD v2 (upgraded ECU), no NCD
        bdir_b = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_backup_B_fresh",
            created_ts=fixed_now - 300.0,
            svt_entries=[("0x40", [("000017be", 43, 1, 0)])],
            ncds=[],
            svt_ist_source="ecu_direct",
        )

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_TEST,
                    action="rollback_plan",
                    backup_dir=str(bdir_a),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["artifact_backup_dir"] == str(bdir_a)
            assert rb["current_svt_backup_dir"] == str(bdir_b)
            expected_b_svt = str(bdir_b / "SVT_ist.xml")
            assert rb["current_svt_path"] == expected_b_svt
            assert rb["svt_topology_diverged"] is True
            assert rb["current_svt_verified"] is False
            assert rb["verification_required"] is True
            assert rb["ready_for_execution"] is False
            # Evaluation used B's CAFD v2
            assert rb["required_cafds_by_ecu"]["0x40"] == ["000017BE.043_001_000"]
            # params_preview MUST point to the EXACT SAME SVT_ist path (B), NEVER A!
            vo_step = next(s for s in rb["rollback_steps"] if s["action"] == "restore_vo_coding_0x40")
            assert vo_step["params_preview"]["svt_xml_path"] == expected_b_svt
            assert vo_step["params_preview"]["fa_xml_path"] == str(bdir_a / "FA.xml")
        finally:
            orch.close()

    def test_fresh_a_and_newer_fresh_b_different_svt_requires_verification(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_761_000_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        # Backup A: still within 24h age limit (2h old), ECU 0x40 with CAFD v1
        bdir_a = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_0800_backup_A_fresh",
            created_ts=fixed_now - 7200.0,
            svt_entries=[("0x40", [("000017be", 42, 10, 10)])],
            ncds=[("0x40", "000017be-042_010_010")],
            svt_ist_source="ecu_direct",
        )
        # Backup B: newer (5m old), different ECU composition / CAFD version
        bdir_b = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_1000_backup_B_newer",
            created_ts=fixed_now - 300.0,
            svt_entries=[
                ("0x40", [("000017be", 42, 10, 10)]),
                ("0x60", [("000017bf", 10, 2, 1)]),
            ],
            ncds=[
                ("0x40", "000017be-042_010_010"),
                ("0x60", "000017bf-010_002_001"),
            ],
            svt_ist_source="ecu_direct",
        )

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_TEST,
                    action="rollback_plan",
                    backup_dir=str(bdir_a),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["current_svt_backup_dir"] == str(bdir_b)
            assert rb["current_svt_path"] == str(bdir_b / "SVT_ist.xml")
            assert rb["svt_topology_diverged"] is True
            assert rb["current_svt_verified"] is False
            assert rb["verification_required"] is True
            assert rb["ready_for_execution"] is False
        finally:
            orch.close()

    def test_vcm_fallback_topology_sets_unverified_and_blocks_ready(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_761_000_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        bdir_vcm = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_vcm_fallback",
            created_ts=fixed_now - 120.0,
            svt_entries=[("0x40", [("000017be", 42, 10, 10)])],
            ncds=[("0x40", "000017be-042_010_010")],
            svt_ist_source="vcm_fallback",
            svt_direct_read_failed=True,
        )

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_TEST,
                    action="rollback_plan",
                    backup_dir=str(bdir_vcm),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["current_svt_source"] == "vcm_fallback"
            assert rb["current_svt_verified"] is False
            assert rb["current_svt_available"] is False
            assert rb["verification_required"] is True
            assert rb["ready_for_execution"] is False
            assert any("VCM fallback" in w for w in rb["warnings"]), rb["warnings"]
        finally:
            orch.close()


# =============================================================================
# #17: Distinguish CAFD parse error from empty requirements & absent ECU
# =============================================================================


class TestFinding17CafdParseErrorVsEmpty:
    def test_resolve_svt_ecu_required_cafds_distinguishes_all_states(self, tmp_path: Path) -> None:
        # 1. Valid SVT with one normal ECU (with CAFD) and one ECU legally without CAFD
        svt_ok = tmp_path / "SVT_ok.xml"
        svt_ok.write_text(
            _make_svt_xml(
                VIN_TEST,
                [
                    ("0x40", [("000017be", 42, 10, 10)]),
                    ("0x60", []),  # legally without CAFD
                ],
            ),
            encoding="utf-8",
        )
        req_ok = resolve_svt_ecu_required_cafds(svt_ok, "40")
        assert req_ok.status == "ok"
        assert req_ok.ecu_found is True
        assert req_ok.parse_error is None
        assert req_ok.cafd_specs == (("000017be", "042_010_010"),)

        req_empty = resolve_svt_ecu_required_cafds(svt_ok, "60")
        assert req_empty.status == "empty"
        assert req_empty.ecu_found is True
        assert req_empty.parse_error is None
        assert req_empty.cafd_specs == ()

        req_absent = resolve_svt_ecu_required_cafds(svt_ok, "63")
        assert req_absent.status == "ecu_absent"
        assert req_absent.ecu_found is False
        assert req_absent.parse_error is None

        # 2. Ambiguous SVT with repeated diag address 0x40 carrying two different CAFDs
        svt_dup = tmp_path / "SVT_dup.xml"
        svt_dup.write_text(
            _make_svt_xml(
                VIN_TEST,
                [
                    ("0x40", [("000017be", 42, 10, 10)]),
                    ("0x40", [("000017bf", 10, 2, 1)]),
                ],
            ),
            encoding="utf-8",
        )
        req_err = resolve_svt_ecu_required_cafds(svt_dup, "40")
        assert req_err.status == "parse_error"
        assert req_err.ecu_found is False
        assert req_err.parse_error is not None
        assert "ERR_AMBIGUOUS_SVT_ECU" in req_err.parse_error

    def test_duplicate_svt_address_blocks_rollback_plan_and_never_marks_complete(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_761_000_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        bdir_dup = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_dup_svt",
            created_ts=fixed_now - 120.0,
            svt_entries=[
                ("0x40", [("000017be", 42, 10, 10)]),
                ("0x40", [("000017bf", 10, 2, 1)]),
            ],
            ncds=[("0x40", "000017be-042_010_010")],
            svt_ist_source="ecu_direct",
        )

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_TEST,
                    action="rollback_plan",
                    backup_dir=str(bdir_dup),
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["offline_complete"] is False, rb
            assert rb["ready_for_execution"] is False, rb
            assert rb["verification_required"] is True, rb
            assert rb["blocked_by_safety_policy"] is True, rb
            assert "verify_svt_ecu_0x40" in rb["blocked_steps"], rb
            assert "0x40" in rb["svt_parse_errors_by_ecu"], rb
            assert "ERR_AMBIGUOUS_SVT_ECU" in rb["svt_parse_errors_by_ecu"]["0x40"]
            assert rb["cafd_requirement_status_by_ecu"]["0x40"] == "parse_error"
            assert "0x40" not in rb["ncd_covered_ecus"]
        finally:
            orch.close()

    def test_single_valid_ecu_and_legally_cafdless_ecu_statuses(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fixed_now = 1_761_000_000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.backups.time.time", lambda: fixed_now)

        bdir = _create_signed_backup(
            cfg,
            VIN_TEST,
            "20261203_single_and_empty",
            created_ts=fixed_now - 120.0,
            svt_entries=[
                ("0x40", [("000017be", 42, 10, 10)]),
                ("0x60", []),
            ],
            ncds=[
                ("0x40", "000017be-042_010_010"),
                ("0x60", "00000000-000_000_000"),
            ],
            svt_ist_source="ecu_direct",
        )

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_TEST,
                    action="rollback_plan",
                    backup_dir=str(bdir),
                    target_ecus_hex=["0x40", "0x60"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["archival_valid"] is True, rb
            assert rb["offline_complete"] is False, rb
            assert rb["ready_for_execution"] is False, rb
            assert rb["verification_required"] is True
            assert "0x60" not in rb["ncd_covered_ecus"]
            assert "0x40" in rb["ncd_covered_ecus"]
            assert "0x60" in rb["svt_parse_errors_by_ecu"]
            assert rb["cafd_requirement_status_by_ecu"]["0x40"] == "ok"
            assert rb["cafd_requirement_status_by_ecu"]["0x60"] == "empty"
        finally:
            orch.close()


# =============================================================================
# #18: Unique NCD backup filenames & case-insensitive collision detection
# =============================================================================


class TestFinding18UniqueNcdPathsAndCollisions:
    def test_collect_unique_ncd_manifest_entries_regression_matrix(self, tmp_path: Path) -> None:
        f1 = tmp_path / "ECU_40_BDC_cafd_000017be-042_010_010.ncd"
        f2 = tmp_path / "ECU_40_BDC_cafd_000017bf-010_002_001.ncd"
        f3 = tmp_path / "ECU_60_KOMBI_cafd_00001800-001_000_000.ncd"
        same_bytes = b"IDENTICAL_NCD_CONTENT_BYTES\n"
        f1.write_bytes(same_bytes)
        f2.write_bytes(b"SECOND_CAFD_ON_SAME_ECU\n")
        f3.write_bytes(same_bytes)  # identical content to f1, distinct file!

        # 1. Exact duplicate identity + path
        res_dup = collect_unique_ncd_manifest_entries([
            {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(f1)},
            {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(f1)},
        ])
        assert res_dup["verified_count"] == 1
        assert len(res_dup["collision_errors"]) == 1

        # 2. Case-only path collision (Windows case-insensitive)
        f1_upper_variant = str(tmp_path / "ecu_40_bdc_cafd_000017be-042_010_010.ncd")
        res_ci = collect_unique_ncd_manifest_entries([
            {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(f1)},
            {"diag_addr": "40", "cafd": "cafd_000017be_alt", "path": f1_upper_variant},
        ])
        assert res_ci["verified_count"] == 1
        assert len(res_ci["collision_errors"]) == 1

        # 3. Two different CAFDs of the SAME ECU (0x40) -> BOTH preserved!
        res_two_cafds = collect_unique_ncd_manifest_entries([
            {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(f1)},
            {"diag_addr": "40", "cafd": "cafd_000017bf-010_002_001", "path": str(f2)},
        ])
        assert res_two_cafds["verified_count"] == 2
        assert res_two_cafds["collision_errors"] == []

        # 4. Two distinct files with identical byte content -> BOTH preserved!
        res_same_bytes = collect_unique_ncd_manifest_entries([
            {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(f1)},
            {"diag_addr": "60", "cafd": "cafd_00001800-001_000_000", "path": str(f3)},
        ])
        assert res_same_bytes["verified_count"] == 2
        assert res_same_bytes["collision_errors"] == []
        assert len(set(res_same_bytes["sha256"].values())) == 1  # same hash, 2 distinct files

    def test_verify_backup_dir_rejects_duplicate_ncd_paths_and_allows_identical_content_distinct_files(
        self, cfg: BridgeConfig
    ) -> None:
        gate = SafetyGate(cfg)
        now_iso = datetime.now(timezone.utc).isoformat()

        # Case A: Two manifest keys pointing to the SAME file (case-variant path) -> MUST FAIL without mutating backup
        bdir_dup = cfg.paths.backups_dir / VIN_TEST / "20261203_dup_ncd_manifest"
        (bdir_dup / "ncds").mkdir(parents=True, exist_ok=True)
        fa_p = bdir_dup / "FA.xml"
        svt_p = bdir_dup / "SVT_ist.xml"
        ncd_p = bdir_dup / "ncds" / "ECU_40_BDC_cafd_000017be-042_010_010.ncd"
        fa_p.write_text(_make_fa_xml(VIN_TEST), encoding="utf-8")
        svt_p.write_text(_make_svt_xml(VIN_TEST, [("0x40", [("000017be", 42, 10, 10)])]), encoding="utf-8")
        ncd_p.write_bytes(b"NCD_BYTES\n")
        ncd_sha = sha256_file(ncd_p)
        m_dup: dict[str, Any] = {
            "ok": True,
            "vin": VIN_TEST,
            "created_utc": now_iso,
            "ncd_count": 2,
            "files": {
                "fa_xml": str(fa_p),
                "svt_ist_xml": str(svt_p),
                "ncd_40_cafd_000017be": str(ncd_p),
                "ncd_40_cafd_000017be_2": str(bdir_dup / "ncds" / "ecu_40_bdc_cafd_000017be-042_010_010.ncd"),
            },
            "sha256": {
                "fa_xml": sha256_file(fa_p),
                "svt_ist_xml": sha256_file(svt_p),
                "ncd_40_cafd_000017be": ncd_sha,
                "ncd_40_cafd_000017be_2": ncd_sha,
            },
        }
        gate.sign_backup_manifest(m_dup)
        m_path = bdir_dup / "golden_manifest.json"
        m_bytes_before = json.dumps(m_dup).encode("utf-8")
        m_path.write_bytes(m_bytes_before)

        ver_dup = gate.verify_backup_dir(bdir_dup, expected_vin=VIN_TEST)
        assert ver_dup["ok"] is False
        assert any("Duplicate/colliding NCD file path" in e for e in ver_dup["hash_errors"]), ver_dup["hash_errors"]
        # Historical backup MUST NOT be modified in place!
        assert m_path.read_bytes() == m_bytes_before

        # Case B: Two distinct files with identical content -> MUST PASS with ncd_count == 2
        bdir_same = cfg.paths.backups_dir / VIN_TEST / "20261203_same_bytes_distinct"
        (bdir_same / "ncds").mkdir(parents=True, exist_ok=True)
        fa2 = bdir_same / "FA.xml"
        svt2 = bdir_same / "SVT_ist.xml"
        n1 = bdir_same / "ncds" / "ECU_40_cafd_000017be-042_010_010.ncd"
        n2 = bdir_same / "ncds" / "ECU_40_cafd_000017bf-010_002_001.ncd"
        fa2.write_text(_make_fa_xml(VIN_TEST), encoding="utf-8")
        svt2.write_text(
            _make_svt_xml(VIN_TEST, [("0x40", [("000017be", 42, 10, 10), ("000017bf", 10, 2, 1)])]),
            encoding="utf-8",
        )
        n1.write_bytes(b"IDENTICAL_BYTES\n")
        n2.write_bytes(b"IDENTICAL_BYTES\n")
        m_same: dict[str, Any] = {
            "ok": True,
            "vin": VIN_TEST,
            "created_utc": now_iso,
            "ncd_count": 2,
            "files": {
                "fa_xml": str(fa2),
                "svt_ist_xml": str(svt2),
                "ncd_40_cafd_000017be": str(n1),
                "ncd_40_cafd_000017bf": str(n2),
            },
            "sha256": {
                "fa_xml": sha256_file(fa2),
                "svt_ist_xml": sha256_file(svt2),
                "ncd_40_cafd_000017be": sha256_file(n1),
                "ncd_40_cafd_000017bf": sha256_file(n2),
            },
        }
        gate.sign_backup_manifest(m_same)
        (bdir_same / "golden_manifest.json").write_text(json.dumps(m_same), encoding="utf-8")

        ver_same = gate.verify_backup_dir(bdir_same, expected_vin=VIN_TEST)
        assert ver_same["ok"] is True, ver_same
        assert ver_same["ncd_count"] == 2

    def test_snapshot_backup_reports_partial_failure_on_worker_ncd_collision(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        svt_xml = _make_svt_xml(VIN_TEST, [("0x40", [("000017be", 42, 10, 10)])])
        fa_xml = _make_fa_xml(VIN_TEST)

        def _fake_esys(cmd: str, params: dict[str, Any] | None = None, **_kw: Any) -> dict[str, Any]:
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_TEST,
                    "fa_xml": fa_xml,
                    "ecu_svt_xml": svt_xml,
                    "vcm_svt_xml": svt_xml,
                }
            if cmd == "live_read_ncds":
                out_d = Path(str((params or {}).get("out_dir") or ""))
                out_d.mkdir(parents=True, exist_ok=True)
                ncd_f = out_d / "ECU_40_BDC_cafd_000017be-042_010_010.ncd"
                ncd_f.write_bytes(b"NCD_PAYLOAD\n")
                # Simulate worker returning two entries colliding case-insensitively on the same file
                return {
                    "ok": True,
                    "count": 2,
                    "saved_ncds": [
                        {"diag_addr": "40", "cafd": "cafd_000017be-042_010_010", "path": str(ncd_f)},
                        {
                            "diag_addr": "40",
                            "cafd": "cafd_000017be_alt",
                            "path": str(out_d / "ecu_40_bdc_cafd_000017be-042_010_010.ncd"),
                        },
                    ],
                    "errors": [],
                }
            return {"ok": True}

        orch = ExecutionOrchestrator(cfg)
        try:
            monkeypatch.setattr(orch.esys_java, "call", _fake_esys)
            tools = create_server(orchestrator=orch)._tool_manager._tools
            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_TEST,
                    interface="ENET",
                    enet_ip=IP_TEST,
                    project="F048",
                    vehicle_info="F048",
                    include_ncds=True,
                    include_dtc=False,
                    include_isteps=False,
                )
            )
            assert res["ok"] is False, res
            assert res["error_code"] == "ERR_NCD_BACKUP_PARTIAL", res
            assert res["ncd_backup"]["ok"] is False
            assert res["ncd_backup"]["count"] == 1
            assert any("collides" in str(e) for e in res["ncd_backup"]["errors"]), res["ncd_backup"]
            # Persisted backup on disk has partial=True, ncd_partial_failure=True, 1 unique NCD entry and verifies cleanly
            bdir_out = Path(str(res["backup_dir"]))
            ver_out = SafetyGate(cfg).verify_backup_dir(bdir_out, expected_vin=VIN_TEST)
            assert ver_out["ok"] is True, ver_out
            assert ver_out["partial"] is True
            assert ver_out["ncd_partial_failure"] is True
            assert ver_out["ncd_count"] == 1
        finally:
            orch.close()


# =============================================================================
# #42: Complete os.write loop + os.fsync + length verification for HMAC key
# =============================================================================


class TestFinding42BackupHmacKeyWriteLoop:
    def test_short_writes_loop_to_completion_and_fsync(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        verifier = BackupVerifier(cfg)
        real_write = os.write
        real_fsync = os.fsync
        write_chunks: list[int] = []
        fsync_calls: list[int] = []

        def _chunked_write(fd: int, data: Any) -> int:
            chunk = bytes(data)[:10]
            n = real_write(fd, chunk)
            write_chunks.append(n)
            return n

        def _spy_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        monkeypatch.setattr(os, "write", _chunked_write)
        monkeypatch.setattr(os, "fsync", _spy_fsync)

        key = verifier._load_or_create_backup_hmac_key()
        assert len(key) == 64
        assert len(write_chunks) >= 7
        assert sum(write_chunks) == 64
        assert len(fsync_calls) == 1
        assert verifier._backup_hmac_key_path().read_bytes().strip() == key

    def test_zero_byte_write_raises_and_cleans_up_partial_file(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        verifier = BackupVerifier(cfg)
        real_write = os.write
        calls = {"n": 0}

        def _zero_progress_write(fd: int, data: Any) -> int:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(fd, bytes(data)[:20])
            return 0

        monkeypatch.setattr(os, "write", _zero_progress_write)

        with pytest.raises(OSError, match="Zero-progress write"):
            verifier._load_or_create_backup_hmac_key()

        # Partial file must NOT remain for a second reader!
        assert not verifier._backup_hmac_key_path().exists()
        assert verifier._load_existing_backup_hmac_key() is None

    def test_oserror_mid_write_raises_and_cleans_up_partial_file(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        verifier = BackupVerifier(cfg)
        real_write = os.write
        calls = {"n": 0}

        def _failing_write(fd: int, data: Any) -> int:
            calls["n"] += 1
            if calls["n"] == 1:
                return real_write(fd, bytes(data)[:35])
            raise OSError("Simulated I/O failure mid-write")

        monkeypatch.setattr(os, "write", _failing_write)

        with pytest.raises(OSError, match="Simulated I/O failure"):
            verifier._load_or_create_backup_hmac_key()

        assert not verifier._backup_hmac_key_path().exists()
        assert verifier._load_existing_backup_hmac_key() is None

    def test_second_reader_rejects_incomplete_key_and_never_auto_replaces(
        self, cfg: BridgeConfig
    ) -> None:
        verifier = BackupVerifier(cfg)
        key_p = verifier._backup_hmac_key_path()
        key_p.parent.mkdir(parents=True, exist_ok=True)
        # 40 bytes (< 64 bytes full key; previously would have bypassed the old `< 32` check!)
        partial_bytes = b"a" * 40
        key_p.write_bytes(partial_bytes)

        with pytest.raises(RuntimeError, match="corrupt or truncated"):
            verifier._load_existing_backup_hmac_key()

        with pytest.raises(RuntimeError, match="corrupt or truncated"):
            verifier._load_or_create_backup_hmac_key()

        # Existing file MUST NOT be auto-replaced!
        assert key_p.read_bytes() == partial_bytes
