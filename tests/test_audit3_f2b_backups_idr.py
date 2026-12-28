"""Offline regression tests for Audit 3 Wave 2B (#22, #23, #24, #25, #26).

Covers:
- #22 [P0]: Separate per-artifact source & acquisition time; offline import NEVER confirms live topology;
            legacy manifests default to 'unknown_legacy' without in-place mutation.
- #23 [P1]: Full SVK tuple comparison (CAFD, BTLD, SWFL versions), order-independent,
            never equating missing/incomplete SVK data with equality, metadata separated.
- #24 [P1]: Deep-copied candidate manifest for DTC attachment; atomic base manifest preserved on
            DTC write, hash, validation, or os.replace failure.
- #25 [P1]: Single strict IDR directory iterator (os.walk onerror + stat errors), consistent 5000
            data-file limit (4999/5000 pass, 5001 rejected) excluding manifest, v2 full set match,
            and post-TAL local IDR error never suggesting TAL re-run.
- #26 [P2]: Unified durable publication + .unpublished removal for partial NCD backups, and
            pre-status unpublished filtering shared by list, bmw://backups/{vin}, and find_latest_backup.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig, load_config
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator
from bmw_ai_bridge.safety import SafetyGate, sha256_file
from bmw_ai_bridge.safety.backups import resolve_rollback_svt_context
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import svt_fa as svt_fa_mod
from bmw_ai_bridge.server_helpers.coding_validation import compare_svt_metadata_and_software
from bmw_ai_bridge.server_helpers.svt_fa import (
    _collect_idr_backup_files,
    _publish_idr_manifest_atomic,
    _validate_idr_backup_vin_shared,
)
from bmw_ai_bridge.tools import backup_safety_tools as bkp_tools_mod
from bmw_ai_bridge.tools.esys_coding_flash_tools import _finalize_tal_idr_backup

VIN_A = "WBA12345678901234"


def _make_cfg(tmp_path: Path) -> BridgeConfig:
    base = load_config(ensure_dirs=False)
    data = tmp_path / "data"
    cfg = replace(
        base,
        paths=replace(base.paths, data_dir=data),
        safety=replace(
            base.safety,
            require_golden_backup=True,
            backup_max_age_hours=24.0,
            block_writes_on_external_bus_holders=False,
        ),
    )
    cfg.ensure_data_dirs()
    return cfg


def _make_fa_xml(vin: str = VIN_A) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<faList><fa><header vinLong="{vin}"/><standardFA typeKey="HT71" series="F48">'
        '<eCodes/><saCodes><sa>0205</sa></saCodes></standardFA></fa></faList>'
    )


def _make_svt_xml(
    vin: str = VIN_A,
    *,
    ecu_hex: str = "40",
    base_variant: str = "BDC_BODY",
    ecu_variant: str = "BDC_BODY_V1",
    svk_version: str = "1",
    components: list[tuple[str, str, int | None, int | None, int | None]] | None = None,
) -> str:
    if components is None:
        components = [
            ("BTLD", "000017bb", 1, 2, 3),
            ("SWFL", "000017bc", 4, 5, 6),
            ("CAFD", "000017be", 42, 10, 10),
        ]
    parts_xml = []
    for pc, sid, ma, su, pa in components:
        ver_xml = ""
        if ma is not None:
            ver_xml += f"<mainVersion>{ma}</mainVersion>"
        if su is not None:
            ver_xml += f"<subVersion>{su}</subVersion>"
        if pa is not None:
            ver_xml += f"<patchVersion>{pa}</patchVersion>"
        parts_xml.append(
            f"<partIdentification><processClass>{pc}</processClass><id>{sid}</id>{ver_xml}</partIdentification>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<svt vin="{vin}"><ecu><diagAddress>{ecu_hex}</diagAddress>'
        f"<baseVariant>{base_variant}</baseVariant><ecuVariant>{ecu_variant}</ecuVariant>"
        f'<standardSVK svkVersion="{svk_version}">{"".join(parts_xml)}</standardSVK></ecu></svt>'
    )


def _create_signed_backup(
    cfg: BridgeConfig,
    name: str,
    *,
    created_ts: float,
    svt_xml: str,
    svt_ist_source: str | None = "ecu_direct",
    artifact_provenance: dict[str, Any] | None = None,
    svt_direct_read_failed: bool = False,
    ncds: list[tuple[str, str]] | None = None,
) -> Path:
    bdir = cfg.paths.backups_dir / VIN_A / name
    bdir.mkdir(parents=True, exist_ok=True)
    fa_p = bdir / "FA.xml"
    svt_p = bdir / "SVT_ist.xml"
    fa_p.write_text(_make_fa_xml(VIN_A), encoding="utf-8")
    svt_p.write_text(svt_xml, encoding="utf-8")
    files: dict[str, str] = {"fa_xml": str(fa_p), "svt_ist_xml": str(svt_p)}
    shas: dict[str, str] = {"fa_xml": sha256_file(fa_p), "svt_ist_xml": sha256_file(svt_p)}
    ncd_count = 0
    if ncds:
        ndir = bdir / "ncds"
        ndir.mkdir(parents=True, exist_ok=True)
        for ecu_hex, cafd_tok in ncds:
            en = ecu_hex.lower().removeprefix("0x").zfill(2)
            np = ndir / f"ECU_{en.upper()}_cafd_{cafd_tok}.ncd"
            np.write_bytes(f"NCD:{en}:{cafd_tok}\n".encode("ascii"))
            key = f"ncd_{en}_{cafd_tok.replace('-', '_')}"
            files[key] = str(np)
            shas[key] = sha256_file(np)
            ncd_count += 1
    manifest: dict[str, Any] = {
        "ok": True,
        "vin": VIN_A,
        "created_utc": datetime.fromtimestamp(created_ts, tz=timezone.utc).isoformat(),
        "ncd_count": ncd_count,
        "files": files,
        "sha256": shas,
    }
    if svt_ist_source is not None:
        manifest["svt_ist_source"] = svt_ist_source
    if artifact_provenance is not None:
        manifest["artifact_provenance"] = artifact_provenance
    if svt_direct_read_failed:
        manifest["svt_direct_read_failed"] = True
    SafetyGate(cfg).sign_backup_manifest(manifest)
    (bdir / "golden_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    os.utime(bdir, (created_ts, created_ts))
    return bdir


# =============================================================================
# #22 [P0]: Offline import provenance & live topology confirmation
# =============================================================================


class TestAudit3F22OfflineProvenance:
    def test_offline_import_today_never_confirms_live_topology(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        src_dir = tmp_path / "old_exports"
        src_dir.mkdir()
        old_fa = src_dir / "FA.xml"
        old_svt = src_dir / "SVT_ist.xml"
        old_fa.write_text(_make_fa_xml(VIN_A), encoding="utf-8")
        old_svt.write_text(_make_svt_xml(VIN_A), encoding="utf-8")

        orch = ExecutionOrchestrator(cfg)
        try:
            tools = create_server(orchestrator=orch)._tool_manager._tools
            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    offline_fa_xml=str(old_fa),
                    offline_svt_xml=str(old_svt),
                )
            )
            assert res["ok"] is True, res
            ver = res["verification"]
            assert ver["archival_valid"] is True
            assert ver["live_topology_confirmed"] is False
            assert ver["svt_topology_confirmed"] is False
            assert ver["svt_ist_source"] == "offline_import"
            assert ver["fa_source"] == "offline_import"
            assert ver["artifact_provenance"]["fa"]["source"] == "offline_import"
            assert ver["artifact_provenance"]["fa"]["acquired_utc"] is None
            assert ver["artifact_provenance"]["svt"]["source"] == "offline_import"
            assert ver["artifact_provenance"]["svt"]["acquired_utc"] is None

            rb = json.loads(
                tools["vehicle_backups_manage"].fn(
                    vin=VIN_A,
                    action="rollback_plan",
                    backup_dir=res["backup_dir"],
                    target_ecus_hex=["0x40"],
                )
            )
            assert rb["ok"] is True, rb
            assert rb["archival_valid"] is True
            assert rb["live_topology_confirmed"] is False
            assert rb["current_svt_source"] == "offline_import"
            assert rb["current_svt_available"] is False
            assert rb["verification_required"] is True
            assert rb["ready_for_execution"] is False

            # Tampering artifact_provenance from offline_import -> ecu_direct MUST break HMAC!
            man_p = Path(res["backup_dir"]) / "golden_manifest.json"
            tampered = json.loads(man_p.read_text(encoding="utf-8"))
            tampered["svt_ist_source"] = "ecu_direct"
            tampered["artifact_provenance"]["svt"]["source"] = "ecu_direct"
            tampered["artifact_provenance"]["svt"]["acquired_utc"] = datetime.now(timezone.utc).isoformat()
            man_p.write_text(json.dumps(tampered), encoding="utf-8")
            ver_tampered = orch.safety.verify_backup_dir(Path(res["backup_dir"]), expected_vin=VIN_A)
            assert ver_tampered["ok"] is False
            assert ver_tampered["provenance_ok"] is False
            assert ver_tampered["live_topology_confirmed"] is False
        finally:
            orch.close()

    def test_mixed_backup_offline_fa_and_live_ecu_direct_svt(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        old_fa = tmp_path / "FA_offline.xml"
        old_fa.write_text(_make_fa_xml(VIN_A), encoding="utf-8")

        orch = ExecutionOrchestrator(cfg)
        try:
            srv = create_server(orchestrator=orch)
            tools = srv._tool_manager._tools

            def _fake_esys_call(cmd: str, params: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
                assert cmd == "live_read_vcm"
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "ecu_svt_xml": _make_svt_xml(VIN_A),
                    "ecu_svt_ecus": ["0x40"],
                }

            orch.esys_java.call = _fake_esys_call  # type: ignore[method-assign]
            res = json.loads(
                tools["vehicle_snapshot_backup"].fn(
                    vin=VIN_A,
                    offline_fa_xml=str(old_fa),
                )
            )
            assert res["ok"] is True, res
            ver = res["verification"]
            assert ver["archival_valid"] is True
            assert ver["fa_source"] == "offline_import"
            assert ver["artifact_provenance"]["fa"]["acquired_utc"] is None
            assert ver["svt_ist_source"] == "ecu_direct"
            assert ver["artifact_provenance"]["svt"]["acquired_utc_valid"] is True
            assert ver["live_topology_confirmed"] is True
        finally:
            orch.close()

    def test_vcm_fallback_and_legacy_missing_source_vs_ecu_direct(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        now_ts = time.time()
        svt_xml = _make_svt_xml(VIN_A)
        ncds = [("0x40", "000017be-042_010_010")]
        gate = SafetyGate(cfg)

        # 1. VCM fallback
        b_vcm = _create_signed_backup(
            cfg, "20261227_100000_vcm", created_ts=now_ts - 60, svt_xml=svt_xml,
            svt_ist_source="vcm_fallback", svt_direct_read_failed=True, ncds=ncds,
        )
        ver_vcm = gate.verify_backup_dir(b_vcm, expected_vin=VIN_A)
        assert ver_vcm["archival_valid"] is True
        assert ver_vcm["live_topology_confirmed"] is False
        assert ver_vcm["svt_ist_source"] == "vcm_fallback"

        # 2. Legacy manifest missing svt_ist_source -> unknown_legacy, never mutated in place
        b_leg = _create_signed_backup(
            cfg, "20261227_100100_legacy", created_ts=now_ts - 30, svt_xml=svt_xml,
            svt_ist_source=None, ncds=ncds,
        )
        leg_man_p = b_leg / "golden_manifest.json"
        leg_bytes_before = leg_man_p.read_bytes()
        ver_leg = gate.verify_backup_dir(b_leg, expected_vin=VIN_A)
        assert ver_leg["ok"] is True
        assert ver_leg["archival_valid"] is True
        assert ver_leg["svt_ist_source"] == "unknown_legacy"
        assert ver_leg["live_topology_confirmed"] is False
        ctx_leg = resolve_rollback_svt_context(
            gate, VIN_A, b_leg, ver_leg, b_leg / "SVT_ist.xml", True, 24.0,
            compare_svts_fn=compare_svt_metadata_and_software,
        )
        assert ctx_leg["current_svt_source"] == "unknown_legacy"
        assert ctx_leg["current_svt_confirmed"] is False
        assert ctx_leg["current_svt_available"] is False
        assert leg_man_p.read_bytes() == leg_bytes_before

        # 3. Genuine ecu_direct with valid acquisition timestamp -> ONLY this confirms live topology
        acq_iso = datetime.fromtimestamp(now_ts - 10, tz=timezone.utc).isoformat()
        b_dir = _create_signed_backup(
            cfg,
            "20261227_100200_direct",
            created_ts=now_ts - 10,
            svt_xml=svt_xml,
            svt_ist_source="ecu_direct",
            artifact_provenance={
                "fa": {"source": "ecu_direct", "acquired_utc": acq_iso},
                "svt": {"source": "ecu_direct", "acquired_utc": acq_iso},
                "ncd": {"source": "ecu_direct", "acquired_utc": acq_iso},
            },
            ncds=ncds,
        )
        ver_dir = gate.verify_backup_dir(b_dir, expected_vin=VIN_A)
        assert ver_dir["archival_valid"] is True
        assert ver_dir["live_topology_confirmed"] is True
        assert ver_dir["svt_ist_source"] == "ecu_direct"
        ctx_dir = resolve_rollback_svt_context(
            gate, VIN_A, b_dir, ver_dir, b_dir / "SVT_ist.xml", True, 24.0,
            compare_svts_fn=compare_svt_metadata_and_software,
        )
        assert ctx_dir["current_svt_source"] == "ecu_direct"
        assert ctx_dir["current_svt_confirmed"] is True
        assert ctx_dir["current_svt_available"] is True
        assert ctx_dir["current_svt_verified"] is True


# =============================================================================
# #23 [P1]: Full SVK tuple comparison (CAFD, BTLD, SWFL versions)
# =============================================================================


class TestAudit3F23SvkTupleComparison:
    def test_btld_version_change_detected_with_same_cafd(self, tmp_path: Path) -> None:
        s1 = tmp_path / "svt1.xml"
        s2 = tmp_path / "svt2.xml"
        s1.write_text(_make_svt_xml(components=[
            ("BTLD", "000017bb", 1, 2, 3),
            ("SWFL", "000017bc", 4, 5, 6),
            ("CAFD", "000017be", 42, 10, 10),
        ]), encoding="utf-8")
        s2.write_text(_make_svt_xml(components=[
            ("BTLD", "000017bb", 1, 2, 4),  # patch_ver changed!
            ("SWFL", "000017bc", 4, 5, 6),
            ("CAFD", "000017be", 42, 10, 10),
        ]), encoding="utf-8")
        cmp_res = compare_svt_metadata_and_software(s1, s2)
        assert cmp_res["ok"] is True
        assert cmp_res["has_software_changes"] is True
        assert len(cmp_res["software_changes"]) == 1
        assert "BTLD-000017bb-001_002_004" in cmp_res["software_changes"][0]["added_svk"]

    def test_swfl_change_detected_with_same_cafd_and_btld(self, tmp_path: Path) -> None:
        s1 = tmp_path / "svt1.xml"
        s2 = tmp_path / "svt2.xml"
        s1.write_text(_make_svt_xml(components=[
            ("BTLD", "000017bb", 1, 2, 3),
            ("SWFL", "000017bc", 4, 5, 6),
            ("CAFD", "000017be", 42, 10, 10),
        ]), encoding="utf-8")
        s2.write_text(_make_svt_xml(components=[
            ("BTLD", "000017bb", 1, 2, 3),
            ("SWFL", "000017bc", 4, 6, 0),  # SWFL sub/patch changed!
            ("CAFD", "000017be", 42, 10, 10),
        ]), encoding="utf-8")
        cmp_res = compare_svt_metadata_and_software(s1, s2)
        assert cmp_res["ok"] is True
        assert cmp_res["has_software_changes"] is True

    def test_metadata_only_and_reordered_entries(self, tmp_path: Path) -> None:
        s1 = tmp_path / "svt1.xml"
        s2_meta = tmp_path / "svt2_meta.xml"
        s2_order = tmp_path / "svt2_order.xml"
        comps = [
            ("BTLD", "000017bb", 1, 2, 3),
            ("SWFL", "000017bc", 4, 5, 6),
            ("CAFD", "000017be", 42, 10, 10),
        ]
        s1.write_text(_make_svt_xml(base_variant="BDC_BODY", ecu_variant="V1", components=comps), encoding="utf-8")
        s2_meta.write_text(_make_svt_xml(base_variant="BDC_BODY", ecu_variant="V2_DESC", components=comps), encoding="utf-8")
        s2_order.write_text(_make_svt_xml(base_variant="BDC_BODY", ecu_variant="V1", components=list(reversed(comps))), encoding="utf-8")

        cmp_meta = compare_svt_metadata_and_software(s1, s2_meta)
        assert cmp_meta["ok"] is True
        assert cmp_meta["has_software_changes"] is False
        assert cmp_meta["has_metadata_only_changes"] is True

        cmp_ord = compare_svt_metadata_and_software(s1, s2_order)
        assert cmp_ord["ok"] is True
        assert cmp_ord["has_software_changes"] is False
        assert cmp_ord["has_metadata_only_changes"] is False

    def test_missing_or_incomplete_svk_never_equals_equal(self, tmp_path: Path) -> None:
        s_empty1 = tmp_path / "empty1.xml"
        s_empty2 = tmp_path / "empty2.xml"
        s_empty1.write_text(_make_svt_xml(components=[]), encoding="utf-8")
        s_empty2.write_text(_make_svt_xml(components=[]), encoding="utf-8")
        cmp_empty = compare_svt_metadata_and_software(s_empty1, s_empty2)
        assert cmp_empty["ok"] is True
        assert cmp_empty["has_software_changes"] is True
        assert cmp_empty["software_changes"][0]["incomplete_svk_data"] is True

        s_inc1 = tmp_path / "inc1.xml"
        s_inc2 = tmp_path / "inc2.xml"
        inc_comps = [("BTLD", "000017bb", None, None, None), ("CAFD", "000017be", 42, 10, 10)]
        s_inc1.write_text(_make_svt_xml(components=inc_comps), encoding="utf-8")
        s_inc2.write_text(_make_svt_xml(components=inc_comps), encoding="utf-8")
        cmp_inc = compare_svt_metadata_and_software(s_inc1, s_inc2)
        assert cmp_inc["ok"] is True
        assert cmp_inc["has_software_changes"] is True
        assert cmp_inc["software_changes"][0]["incomplete_svk_data"] is True


# =============================================================================
# #24 [P1]: Atomic deep-copied candidate manifest for DTC attachment
# =============================================================================


class TestAudit3F24AtomicDtcManifestCandidate:
    def _setup_live_backup_with_dtc(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[BridgeConfig, ExecutionOrchestrator, dict[str, Any]]:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        tools = create_server(orchestrator=orch)._tool_manager._tools

        def _fake_esys_call(cmd: str, params: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
            if cmd == "live_read_vcm":
                return {
                    "ok": True,
                    "vin": VIN_A,
                    "fa_xml": _make_fa_xml(VIN_A),
                    "ecu_svt_xml": _make_svt_xml(VIN_A),
                    "ecu_svt_ecus": ["0x40"],
                }
            raise AssertionError(f"Unexpected esys cmd: {cmd}")

        def _fake_ista_call(cmd: str, params: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
            if cmd == "ediabas_init":
                return {"ok": True}
            if cmd == "ediabas_job":
                return {"ok": True, "sets": [{"FAHRGESTELLNUMMER": VIN_A, "JOB_STATUS": "OKAY"}]}
            if cmd == "ediabas_close":
                return {"ok": True}
            return {"ok": True}

        class _FakeEcu:
            sgbd = "BDC_BODY"
            group = "g_cas"
            responding = True
            dtc_read_ok = True
            dtc_read_error = ""
            faults = [{"fault_hex": "0x123456", "ecu_text": "Test fault", "status": "active"}]

        class _FakeSummary:
            ok = True
            init_ok = True
            init_result: dict[str, Any] = {"ok": True}
            scan_status = "complete"
            coverage_ratio = 1.0
            probed_ecus = 1
            responding_ecus = 1
            dtc_reads_ok = 1
            dtc_reads_failed = 0
            dtc_failed_ecus: list[str] = []
            budget_exceeded = False
            warnings: list[str] = []
            ecus = [_FakeEcu()]

        class _FakeScanner:
            def scan_ecus(self, *args: Any, **kwargs: Any) -> Any:
                return _FakeSummary()

        orch.esys_java.call = _fake_esys_call  # type: ignore[method-assign]
        orch.ista_net.call = _fake_ista_call  # type: ignore[method-assign]
        monkeypatch.setattr(orch, "make_scanner", lambda **kw: _FakeScanner())
        return cfg, orch, tools

    def test_dtc_hash_failure_preserves_verified_base_manifest(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, orch, tools = self._setup_live_backup_with_dtc(tmp_path, monkeypatch)
        orig_sha = bkp_tools_mod.sha256_file

        def _failing_sha(p: Path | str) -> str:
            if Path(p).name == "DTC_snapshot.json":
                raise OSError("Simulated I/O read failure during DTC hashing")
            return orig_sha(p)

        monkeypatch.setattr(bkp_tools_mod, "sha256_file", _failing_sha)
        try:
            res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, include_dtc=True))
            assert res["ok"] is False, res
            assert res["base_backup_preserved"] is True
            assert "dtc_error" in res
            bdir = Path(res["backup_dir"])
            man_on_disk = json.loads((bdir / "golden_manifest.json").read_text(encoding="utf-8"))
            assert man_on_disk["manifest_version"] == 1
            assert "dtc_snapshot_json" not in man_on_disk["files"]
            assert "dtc_snapshot_json" not in man_on_disk["sha256"]
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert ver["has_both_fa_and_svt"] is True
        finally:
            orch.close()

    def test_dtc_write_failure_preserves_verified_base_manifest(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, orch, tools = self._setup_live_backup_with_dtc(tmp_path, monkeypatch)
        orig_atomic = bkp_tools_mod.atomic_write_text_durable

        def _failing_write(path: Path, content: str, encoding: str = "utf-8") -> None:
            if Path(path).name == "DTC_snapshot.json":
                raise OSError("Simulated disk full writing DTC_snapshot.json")
            orig_atomic(path, content, encoding=encoding)

        monkeypatch.setattr(bkp_tools_mod, "atomic_write_text_durable", _failing_write)
        try:
            res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, include_dtc=True))
            assert res["ok"] is False, res
            assert res["base_backup_preserved"] is True
            bdir = Path(res["backup_dir"])
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
            assert "dtc_snapshot_json" not in ver["verified_files"]
        finally:
            orch.close()

    def test_dtc_manifest_replace_failure_preserves_base_manifest(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg, orch, tools = self._setup_live_backup_with_dtc(tmp_path, monkeypatch)
        orig_atomic = bkp_tools_mod.atomic_write_text_durable

        def _fail_second_manifest_write(path: Path, content: str, encoding: str = "utf-8") -> None:
            if Path(path).name == "golden_manifest.json" and '"manifest_version": 2' in content:
                raise OSError("Simulated os.replace failure for v2 manifest")
            orig_atomic(path, content, encoding=encoding)

        monkeypatch.setattr(bkp_tools_mod, "atomic_write_text_durable", _fail_second_manifest_write)
        try:
            res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, include_dtc=True))
            assert res["ok"] is False, res
            assert res["base_backup_preserved"] is True
            bdir = Path(res["backup_dir"])
            man_on_disk = json.loads((bdir / "golden_manifest.json").read_text(encoding="utf-8"))
            assert man_on_disk["manifest_version"] == 1
            assert "dtc_snapshot_json" not in man_on_disk["files"]
            ver = orch.safety.verify_backup_dir(bdir, expected_vin=VIN_A)
            assert ver["ok"] is True, ver
        finally:
            orch.close()


# =============================================================================
# #25 [P1]: Strict IDR directory walker, 5000 data-file limit, full set match
# =============================================================================


class TestAudit3F25IdrStrictWalkerAndLimits:
    def test_unreadable_subdir_fails_collect_and_validate(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        bdir = tmp_path / "idr_unreadable"
        bdir.mkdir()
        (bdir / "ok_file.bin").write_bytes(b"valid-data")
        sub = bdir / "locked_sub"
        sub.mkdir()

        def _fake_walk(top: Any, followlinks: bool = False, onerror: Any = None) -> Any:
            yield (str(bdir), ["locked_sub"], ["ok_file.bin"])
            if onerror is not None:
                onerror(PermissionError(13, "Access denied", str(sub)))

        monkeypatch.setattr(svt_fa_mod.os, "walk", _fake_walk)
        shas, sizes, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
        assert err is not None
        assert err["error_code"] == "ERR_IDR_SCAN_FAILED"
        assert shas == {} and sizes == {}

        val_err = _validate_idr_backup_vin_shared(str(bdir), VIN_A)
        assert val_err is not None
        assert val_err["error_code"] == "ERR_IDR_SCAN_FAILED"

    def test_stat_error_fails_collect_and_validate(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        bdir = tmp_path / "idr_stat_err"
        bdir.mkdir()
        good = bdir / "good.bin"
        bad = bdir / "bad.bin"
        good.write_bytes(b"good")
        bad.write_bytes(b"bad")
        orig_stat = Path.stat

        def _failing_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "bad.bin":
                raise PermissionError("Simulated stat error")
            return orig_stat(self, *args, **kwargs)

        monkeypatch.setattr(Path, "stat", _failing_stat)
        _, _, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
        assert err is not None
        assert err["error_code"] == "ERR_IDR_SCAN_FAILED"

        val_err = _validate_idr_backup_vin_shared(str(bdir), VIN_A)
        assert val_err is not None
        assert val_err["error_code"] == "ERR_IDR_SCAN_FAILED"

    def test_extra_file_rejected_in_v2_manifest_while_legacy_distinguished(self, tmp_path: Path) -> None:
        # v2 manifest: extra file on disk MUST be rejected!
        bdir = tmp_path / "idr_v2"
        bdir.mkdir()
        f1 = bdir / "ecu_40.bin"
        f1.write_bytes(b"payload-1")
        shas, sizes, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
        assert err is None
        _publish_idr_manifest_atomic(
            bdir, vin=VIN_A, status="completed", source="test", mode="backup_live",
            files_sha256=shas, file_sizes=sizes,
        )
        assert _validate_idr_backup_vin_shared(str(bdir), VIN_A) is None

        # Drop an unrecorded extra file -> v2 validation MUST fail!
        (bdir / "extra_rogue.bin").write_bytes(b"rogue")
        v_err = _validate_idr_backup_vin_shared(str(bdir), VIN_A)
        assert v_err is not None
        assert v_err["error_code"] == "ERR_IDR_INTEGRITY_FAILED"
        assert "extra_rogue.bin" in v_err["error"]

        # Legacy manifest (no schema_version >= 2) is distinguished explicitly
        leg_dir = tmp_path / "idr_legacy"
        leg_dir.mkdir()
        lf = leg_dir / "ecu_40.bin"
        lf.write_bytes(b"legacy-payload")
        (leg_dir / "notes.txt").write_bytes(b"extra-legacy-note")
        (leg_dir / "idr_backup_manifest.json").write_text(
            json.dumps({
                "vin": VIN_A,
                "status": "completed",
                "files": ["ecu_40.bin"],
                "sha256": {"ecu_40.bin": sha256_file(lf)},
            }),
            encoding="utf-8",
        )
        assert _validate_idr_backup_vin_shared(str(leg_dir), VIN_A) is None

    @pytest.mark.parametrize("count,expect_ok", [(4999, True), (5000, True), (5001, False)])
    def test_limit_4999_5000_5001_data_files_consistent_create_and_verify(
        self, tmp_path: Path, count: int, expect_ok: bool
    ) -> None:
        bdir = tmp_path / f"idr_{count}"
        bdir.mkdir()
        for i in range(count):
            (bdir / f"f_{i:04d}.bin").write_bytes(b"x")
        shas, sizes, err = _collect_idr_backup_files(bdir, target_vin=VIN_A)
        if not expect_ok:
            assert err is not None
            assert err["error_code"] == "ERR_SAFETY_BLOCKED"
            # Write a dummy manifest so verification also tests the 5001 limit
            (bdir / "idr_manifest.json").write_text(json.dumps({"vin": VIN_A, "status": "completed"}), encoding="utf-8")
            v_err = _validate_idr_backup_vin_shared(str(bdir), VIN_A)
            assert v_err is not None
            assert v_err["error_code"] == "ERR_SAFETY_BLOCKED"
        else:
            assert err is None
            assert len(shas) == count
            _publish_idr_manifest_atomic(
                bdir, vin=VIN_A, status="completed", source="test", mode="backup_live",
                files_sha256=shas, file_sizes=sizes,
            )
            # With idr_manifest.json present (total entries = count + 1), verification MUST still pass for 4999 & 5000!
            assert _validate_idr_backup_vin_shared(str(bdir), VIN_A) is None

    def test_post_tal_local_idr_error_never_suggests_tal_rerun(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        bdir = tmp_path / "tal_idr"
        bdir.mkdir()
        (bdir / "d.bin").write_bytes(b"data")

        monkeypatch.setattr(
            "bmw_ai_bridge.tools.esys_coding_flash_tools._collect_idr_backup_files",
            lambda _p, target_vin="": ({}, {}, {"ok": False, "error_code": "ERR_IDR_SCAN_FAILED", "error": "unreadable subdir"}),
        )
        res, man_p, warn = _finalize_tal_idr_backup(
            exec_ok=True,
            tal_has_id_backup=True,
            id_backup_ecus=["0x40"],
            eff_idr_dir=str(bdir),
            target_vin=VIN_A,
            tal_xml_path="tal.xml",
        )
        assert res["idr_backup_created"] is False
        assert res["local_idr_error"] is True
        assert res["do_not_rerun_tal"] is True
        assert "re-running tal" in res["note"].lower()
        assert man_p is None and warn is None


# =============================================================================
# #26 [P2]: Unified durable publication & pre-status unpublished filtering
# =============================================================================


class TestAudit3F26PublicationAndUnpublishedFiltering:
    def test_partial_ncd_backup_publishes_durably_and_removes_unpublished(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        try:
            srv = create_server(orchestrator=orch)
            tools = srv._tool_manager._tools

            def _fake_esys_call(cmd: str, params: dict[str, Any], timeout_s: float = 60.0) -> dict[str, Any]:
                if cmd == "live_read_vcm":
                    return {
                        "ok": True,
                        "vin": VIN_A,
                        "fa_xml": _make_fa_xml(VIN_A),
                        "ecu_svt_xml": _make_svt_xml(VIN_A),
                        "ecu_svt_ecus": ["0x40"],
                    }
                if cmd == "live_read_ncds":
                    ndir = Path(params["out_dir"])
                    np = ndir / "ECU_40_cafd_000017be-042_010_010.ncd"
                    np.write_bytes(b"NCD_BYTES")
                    return {
                        "ok": False,
                        "count": 1,
                        "saved_ncds": [{"diag_addr": "40", "cafd": "000017be-042_010_010", "path": str(np)}],
                        "errors": ["ECU 0x63 timeout"],
                    }
                raise AssertionError(cmd)

            orch.esys_java.call = _fake_esys_call  # type: ignore[method-assign]
            res = json.loads(tools["vehicle_snapshot_backup"].fn(vin=VIN_A, include_ncds=True))
            assert res["ok"] is False
            assert res["error_code"] == "ERR_NCD_BACKUP_PARTIAL"
            bdir = Path(res["backup_dir"])
            assert (bdir / "golden_manifest.json").is_file()
            assert not (bdir / ".unpublished").exists(), "Preserved partial backup MUST remove .unpublished marker"

            list_res = json.loads(tools["vehicle_backups_manage"].fn(vin=VIN_A, action="list"))
            res_uri = json.loads(srv._resource_manager._templates["bmw://backups/{vin}"].fn(vin=VIN_A))
            latest = orch.safety.find_latest_backup(VIN_A)
            assert list_res["status"] == "ok" and list_res["count"] == 1
            assert res_uri["status"] == "ok" and res_uri["count"] == 1
            assert latest == bdir
        finally:
            orch.close()

    def test_unpublished_and_unknown_dirs_filtered_before_status_and_preserved_on_disk(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        vin_dir = cfg.paths.backups_dir / VIN_A
        vin_dir.mkdir(parents=True, exist_ok=True)
        # 1. In-progress unpublished directory without manifest
        inprog = vin_dir / "20261227_120000_inprog"
        inprog.mkdir()
        (inprog / ".unpublished").write_text(json.dumps({"status": "in_progress"}), encoding="utf-8")
        # 2. UNKNOWN-worker unpublished directory
        unk = vin_dir / "20261227_120100_unknown"
        unk.mkdir()
        (unk / ".unpublished").write_text(json.dumps({"status": "unpublished_unknown", "pid": 99999}), encoding="utf-8")

        orch = ExecutionOrchestrator(cfg)
        try:
            srv = create_server(orchestrator=orch)
            tools = srv._tool_manager._tools
            list_res = json.loads(tools["vehicle_backups_manage"].fn(vin=VIN_A, action="list"))
            res_uri = json.loads(srv._resource_manager._templates["bmw://backups/{vin}"].fn(vin=VIN_A))
            latest = orch.safety.find_latest_backup(VIN_A)

            # All three MUST agree 100%, with status='empty_dir' (NOT status='ok' with count=0!)
            assert list_res["status"] == "empty_dir", list_res
            assert list_res["count"] == 0 and list_res["backups"] == []
            assert res_uri["status"] == "empty_dir", res_uri
            assert res_uri["count"] == 0 and res_uri["backups"] == []
            assert latest is None
            # UNKNOWN-worker directory MUST NOT be deleted!
            assert unk.is_dir() and (unk / ".unpublished").is_file()
        finally:
            orch.close()
