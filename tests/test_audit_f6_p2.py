"""Offline regression tests for Audit Wave 6A (P2-01..P2-10)."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge.config import (
    BridgeConfig,
    SafetyConfig,
    effective_telemetry_max_age_seconds,
    telemetry_freshness_limits,
)
from bmw_ai_bridge.doctor import merge_ista_kb_health
from bmw_ai_bridge.file_io import (
    atomic_write_bytes,
    atomic_write_file_set,
    verify_data_swi_link,
)
from bmw_ai_bridge.mcp_helpers import json_bounded
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec
from bmw_ai_bridge.orchestrator import snapshots as snap_mod
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.safety.plans import PlanLedger, PlanRegistryFullError
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers.esys_properties import (
    _escape_java_prop_str,
    _iter_java_prop_kvs,
    _rewrite_snapshotted_properties_files,
    _unescape_java_prop,
)
from bmw_ai_bridge.clients.esys.properties import _prop_val
from bmw_ai_bridge.clients.ista_kb.svg import inspect_svg_xml


# =============================================================================
# P2-01: MCP read-only annotations vs local file exports
# =============================================================================


class TestP201AnnotationsAndLocalExports:
    def test_local_export_tools_are_not_marked_read_only(self, cfg: BridgeConfig) -> None:
        mcp = create_server(cfg)
        tools = mcp._tool_manager._tools
        assert len(tools) == 40
        assert len(mcp._resource_manager._resources) == 9
        assert len(mcp._resource_manager._templates) == 1
        assert len(mcp._prompt_manager._prompts) == 6

        local_write_tools = (
            "vehicle_health_report",
            "vehicle_pre_purchase_audit",
            "ediabas_live_telemetry",
            "ista_get_document",
            "ista_wiring_diagram",
            "ista_component_lookup",
        )
        for tname in local_write_tools:
            ann = tools[tname].annotations
            assert ann is not None, f"{tname} missing ToolAnnotations"
            assert ann.read_only_hint is False, f"{tname} writes local files so read_only_hint must be False"
            assert ann.idempotent_hint is False, f"{tname} writes local files so idempotent_hint must be False"

        # Strictly read-only search tools remain read_only_hint=True
        for ro_name in ("ista_search_documents", "ista_torques_and_specs", "ista_fault_lookup"):
            ann = tools[ro_name].annotations
            assert ann is not None
            assert ann.read_only_hint is True

    def test_readonly_tool_writes_zero_files_on_small_and_oversized_responses(
        self, cfg: BridgeConfig
    ) -> None:
        cfg.paths.exports_dir.mkdir(parents=True, exist_ok=True)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)

        # Small response
        orch.ista_kb.search_documents = MagicMock(
            return_value={"ok": True, "count": 1, "results": [{"doc_id": "D1", "title": "Small"}]}
        )
        search_fn = mcp._tool_manager._tools["ista_search_documents"].fn
        res_small = json.loads(search_fn(query="test"))
        assert res_small["ok"] is True
        assert list(cfg.paths.exports_dir.iterdir()) == []

        # Oversized (>80KB) response must NOT spill a file to exports_dir
        big_payload = {
            "ok": True,
            "count": 200,
            "results": [{"doc_id": f"D{i}", "title": "X" * 600} for i in range(200)],
        }
        orch.ista_kb.search_documents = MagicMock(return_value=big_payload)
        res_big = json.loads(search_fn(query="big"))
        assert res_big["truncated"] is True
        assert res_big["full_output_path"] == ""
        assert res_big["local_files_written"] == []
        assert res_big["export_scope"] == "none"
        assert list(cfg.paths.exports_dir.iterdir()) == []

    def test_json_bounded_surfaces_local_files_written_and_export_scope(self, tmp_path: Path) -> None:
        big = {"ok": True, "blob": "A" * 120_000}
        out_spill = json.loads(
            json_bounded(big, exports_dir=tmp_path, max_bytes=4096, spill_prefix="p201", write_overflow_file=True)
        )
        assert out_spill["truncated"] is True
        assert out_spill["export_scope"] == "overflow_response_json"
        assert len(out_spill["local_files_written"]) == 1
        assert Path(out_spill["local_files_written"][0]).is_file()

        out_no_spill = json.loads(
            json_bounded(big, exports_dir=tmp_path, max_bytes=4096, spill_prefix="p201_no", write_overflow_file=False)
        )
        assert out_no_spill["truncated"] is True
        assert out_no_spill["local_files_written"] == []
        assert out_no_spill["export_scope"] == "none"

    def test_svg_inspect_with_and_without_export(self, tmp_path: Path) -> None:
        svg_xml = '<svg xmlns="http://www.w3.org/2000/svg"><text x="10" y="20">A258</text></svg>'
        res_no = inspect_svg_xml(
            svg_xml,
            doc_id="DOC1",
            source_db="ENGB",
            exports_dir=tmp_path,
            highlight_ids=["A258"],
            export_highlighted=False,
        )
        assert res_no["ok"] is True
        assert res_no["local_files_written"] == []
        assert res_no["export_scope"] == "none"
        assert list(tmp_path.iterdir()) == []

        res_yes = inspect_svg_xml(
            svg_xml,
            doc_id="DOC1",
            source_db="ENGB",
            exports_dir=tmp_path,
            highlight_ids=["A258"],
            export_highlighted=True,
        )
        assert res_yes["ok"] is True
        assert res_yes["export_scope"] == "highlighted_svg"
        assert len(res_yes["local_files_written"]) == 1
        assert Path(res_yes["local_files_written"][0]).is_file()


# =============================================================================
# P2-02: Server instructions, freshness limits & default_dry_run
# =============================================================================


class TestP202FreshnessLimitsAndDefaultDryRun:
    @pytest.mark.parametrize(
        ("cfg_age", "exp_coding", "exp_flash", "exp_sec"),
        [
            (5.0, 5.0, 5.0, 5.0),
            (15.0, 15.0, 10.0, 10.0),
            (25.0, 25.0, 10.0, 10.0),
        ],
    )
    def test_resource_prompt_instructions_and_orchestrator_agree(
        self,
        cfg: BridgeConfig,
        cfg_age: float,
        exp_coding: float,
        exp_flash: float,
        exp_sec: float,
    ) -> None:
        cfg.safety = SafetyConfig(telemetry_max_age_seconds=cfg_age)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)

        # Shared helper & orchestrator
        limits = telemetry_freshness_limits(cfg.safety)
        assert limits["default_max_age_seconds"] == exp_coding
        assert limits["flash_max_age_seconds"] == exp_flash
        assert limits["security_lifecycle_max_age_seconds"] == exp_sec
        assert effective_telemetry_max_age_seconds(cfg.safety, "coding") == exp_coding
        assert orch._effective_telemetry_max_age("coding") == exp_coding
        assert orch._effective_telemetry_max_age("flash") == exp_flash
        assert orch._effective_telemetry_max_age("security_lifecycle") == exp_sec

        # Resource bmw://config/safety
        res_fn = mcp._resource_manager._resources["bmw://config/safety"].fn
        safety_doc = json.loads(res_fn())
        assert safety_doc["telemetry_max_age_seconds"] == cfg_age
        assert safety_doc["effective_telemetry_max_age_seconds"] == exp_coding
        assert safety_doc["effective_flash_telemetry_max_age_seconds"] == exp_flash
        assert safety_doc["effective_security_lifecycle_telemetry_max_age_seconds"] == exp_sec
        assert "local_writes_policy" in safety_doc

        # Prompts
        fdl_prompt = mcp._prompt_manager._prompts["safe_fdl_coding"].fn(
            vin="WBA00000000000001", ecu_diag_hex="0x40", goal="test"
        )
        vo_prompt = mcp._prompt_manager._prompts["retrofit_vo_coding"].fn(
            vin="WBA00000000000001", add_salapa="6NW", target_ecus="0x40"
        )
        assert f"{exp_coding:g}s" in fdl_prompt
        assert f"<= {exp_sec:g} s" in vo_prompt

        # Server instructions distinguish local vs vehicle writes and reflect effective limits
        instr = str(getattr(mcp, "instructions", "") or "")
        assert "Local-only" in instr
        assert f"{exp_coding:g}s" in instr
        assert f"{exp_flash:g}s" in instr

    def test_default_dry_run_false_rejected(self) -> None:
        with pytest.raises(ValueError, match="default_dry_run=false is not supported"):
            SafetyConfig(default_dry_run=False)


# =============================================================================
# P2-03: Unified KB health aggregator
# =============================================================================


class TestP203UnifiedKbHealthAggregator:
    @pytest.mark.parametrize("kb_payload", [{}, {"ok": False, "error": "SQLiteDB missing"}])
    def test_health_resource_and_bridge_doctor_match_identically(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch, kb_payload: dict[str, Any]
    ) -> None:
        def _fake_doctor(_cfg: BridgeConfig) -> dict[str, Any]:
            return {
                "healthy": True,
                "ready_full": True,
                "error_count": 0,
                "warning_count": 0,
                "checks": [
                    {"name": "esys", "ok": True, "severity": "error", "detail": {}},
                ],
            }

        monkeypatch.setattr("bmw_ai_bridge.mcp_resources_prompts.run_doctor", _fake_doctor)
        monkeypatch.setattr("bmw_ai_bridge.tools.setup_tools.run_doctor", _fake_doctor)

        orch = ExecutionOrchestrator(cfg)
        orch.ista_kb.health = MagicMock(return_value=dict(kb_payload))
        mcp = create_server(cfg, orchestrator=orch)

        res_health = json.loads(mcp._resource_manager._resources["bmw://status/health"].fn())
        doc_full = json.loads(mcp._tool_manager._tools["bridge_doctor"].fn(compact=False))
        doc_compact = json.loads(mcp._tool_manager._tools["bridge_doctor"].fn(compact=True))

        for out in (res_health, doc_full, doc_compact):
            assert out["ok"] is False
            assert out["healthy"] is False
            assert out["ready_full"] is False
            assert out["error_count"] == 1

        res_kb_checks = [c for c in res_health["checks"] if c["name"] == "ista_kb_health"]
        doc_kb_checks = [c for c in doc_full["checks"] if c["name"] == "ista_kb_health"]
        compact_kb_checks = [c for c in doc_compact["failing_checks"] if c["name"] == "ista_kb_health"]
        assert len(res_kb_checks) == 1
        assert len(doc_kb_checks) == 1
        assert len(compact_kb_checks) == 1

    def test_merge_ista_kb_health_is_idempotent(self) -> None:
        rep = {"healthy": True, "ready_full": True, "error_count": 0, "warning_count": 0, "checks": []}
        merge_ista_kb_health(rep, {"ok": False})
        merge_ista_kb_health(rep, {"ok": False})
        assert rep["error_count"] == 1
        assert len([c for c in rep["checks"] if c["name"] == "ista_kb_health"]) == 1


# =============================================================================
# P2-04: Backup directory PermissionError vs empty vs missing
# =============================================================================


class TestP204BackupDirectoryPermissionError:
    VIN = "WBA00000000000001"

    def test_missing_empty_and_permission_error_distinguished(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)
        res_fn = mcp._resource_manager._templates["bmw://backups/{vin}"].fn
        tool_fn = mcp._tool_manager._tools["vehicle_backups_manage"].fn

        # 1. Missing VIN directory
        r_miss = json.loads(res_fn(vin=self.VIN))
        t_miss = json.loads(tool_fn(vin=self.VIN, action="list"))
        assert r_miss["ok"] is True and r_miss["status"] == "missing_dir" and r_miss["count"] == 0 and r_miss["complete"] is True
        assert t_miss["ok"] is True and t_miss["status"] == "missing_dir" and t_miss["count"] == 0

        # 2. Empty VIN directory
        vin_dir = cfg.paths.backups_dir / self.VIN
        vin_dir.mkdir(parents=True, exist_ok=True)
        r_empty = json.loads(res_fn(vin=self.VIN))
        t_empty = json.loads(tool_fn(vin=self.VIN, action="list"))
        assert r_empty["ok"] is True and r_empty["status"] == "empty_dir" and r_empty["count"] == 0 and r_empty["complete"] is True
        assert t_empty["ok"] is True and t_empty["status"] == "empty_dir" and t_empty["count"] == 0

        # 3. PermissionError while listing VIN directory
        orig_iterdir = Path.iterdir

        def _deny_vin_dir(self_p: Path):
            if self_p == vin_dir:
                raise PermissionError("Access is denied")
            return orig_iterdir(self_p)

        monkeypatch.setattr(Path, "iterdir", _deny_vin_dir)

        r_perm = json.loads(res_fn(vin=self.VIN))
        assert r_perm["ok"] is False
        assert r_perm["status"] == "permission_denied"
        assert r_perm["error_code"] == "ERR_BACKUP_DIR_UNREADABLE"
        assert r_perm["complete"] is False

        for act in ("list", "verify", "rollback_plan"):
            t_perm = json.loads(tool_fn(vin=self.VIN, action=act))
            assert t_perm["ok"] is False, f"action={act} must fail on PermissionError"
            assert t_perm["error_code"] == "ERR_BACKUP_DIR_UNREADABLE"


# =============================================================================
# P2-05: Low-level data_swi link verifier
# =============================================================================


class TestP205DataSwiLinkVerifier:
    def test_verify_data_swi_link_states(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        psdz_home = tmp_path / "psdz_expected"
        psdz_home.mkdir()
        other_dir = tmp_path / "psdz_other"
        other_dir.mkdir()
        data_swi = tmp_path / "ista" / "PSdZ" / "data_swi"
        data_swi.parent.mkdir(parents=True)

        # 1. Missing
        st_miss = verify_data_swi_link(data_swi, psdz_home)
        assert st_miss["linked"] is False
        assert st_miss["status"] == "missing"

        # 2. Plain directory (not a link)
        data_swi.mkdir()
        st_plain = verify_data_swi_link(data_swi, psdz_home)
        assert st_plain["linked"] is False
        assert st_plain["status"] == "plain_directory"
        assert st_plain["exists"] is True

        # 3. Link to wrong target (simulated via monkeypatch so it runs without SeCreateSymbolicLinkPrivilege)
        monkeypatch.setattr("bmw_ai_bridge.file_io.is_windows_junction_or_link", lambda p: p == data_swi)
        orig_resolve = Path.resolve

        def _fake_resolve_wrong(self_p: Path, strict: bool = False) -> Path:
            if self_p == data_swi:
                return other_dir
            return orig_resolve(self_p, strict=strict)

        monkeypatch.setattr(Path, "resolve", _fake_resolve_wrong)
        st_wrong = verify_data_swi_link(data_swi, psdz_home)
        assert st_wrong["linked"] is False
        assert st_wrong["status"] == "wrong_target"

        # 4. Valid link to configured psdz_home
        def _fake_resolve_ok(self_p: Path, strict: bool = False) -> Path:
            if self_p == data_swi:
                return psdz_home
            return orig_resolve(self_p, strict=strict)

        monkeypatch.setattr(Path, "resolve", _fake_resolve_ok)
        st_ok = verify_data_swi_link(data_swi, psdz_home)
        assert st_ok["linked"] is True
        assert st_ok["status"] == "valid_link"
        assert st_ok["target_matches"] is True

        # 5. Broken/dangling link
        data_swi.rmdir()
        st_broken = verify_data_swi_link(data_swi, psdz_home)
        assert st_broken["linked"] is False
        assert st_broken["status"] == "broken_link"

    def test_ista_kb_tools_does_not_import_doctor(self) -> None:
        src_path = Path(__file__).resolve().parents[1] / "src" / "bmw_ai_bridge" / "tools" / "ista_kb_tools.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert "doctor" not in alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                assert mod != "doctor" and not mod.endswith(".doctor")


# =============================================================================
# P2-06: Atomic exports (single file & paired file sets)
# =============================================================================


class TestP206AtomicExports:
    def test_atomic_write_bytes_preserves_older_version_on_mid_write_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "FA_edited_abc123.xml"
        target.write_bytes(b"<fa>ORIGINAL</fa>")

        orig_write_bytes = Path.write_bytes

        def _fail_tmp_write(self_p: Path, data: bytes) -> int:
            if ".tmp." in self_p.name:
                # Simulate interrupted write
                orig_write_bytes(self_p, data[:4])
                raise OSError("Simulated disk full mid-write")
            return orig_write_bytes(self_p, data)

        monkeypatch.setattr(Path, "write_bytes", _fail_tmp_write)
        with pytest.raises(OSError, match="Simulated disk full"):
            atomic_write_bytes(target, b"<fa>NEW_CONTENT</fa>")

        # Original version preserved untouched, no temp files left behind
        assert target.read_bytes() == b"<fa>ORIGINAL</fa>"
        assert [p.name for p in tmp_path.iterdir()] == ["FA_edited_abc123.xml"]

    def test_atomic_write_file_set_rolls_back_on_second_element_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        p1 = tmp_path / "SVT_soll_1.xml"
        p2 = tmp_path / "TAL_1.xml"
        marker = tmp_path / "export_complete.json"
        p1.write_text("<svt>OLD</svt>", encoding="utf-8")

        orig_write_bytes = Path.write_bytes
        call_count = 0

        def _fail_second(self_p: Path, data: bytes) -> int:
            nonlocal call_count
            if ".tmp." in self_p.name:
                call_count += 1
                if call_count == 2:
                    raise OSError("Simulated error on second file")
            return orig_write_bytes(self_p, data)

        monkeypatch.setattr(Path, "write_bytes", _fail_second)
        with pytest.raises(OSError, match="second file"):
            atomic_write_file_set(
                [(p1, "<svt>NEW</svt>"), (p2, "<tal>NEW</tal>")],
                marker_path=marker,
                marker_payload='{"complete": true}\n',
            )

        # Older p1 preserved, p2 and marker NOT published, no leftover temp files
        assert p1.read_text(encoding="utf-8") == "<svt>OLD</svt>"
        assert not p2.exists()
        assert not marker.exists()
        assert [p.name for p in tmp_path.iterdir()] == ["SVT_soll_1.xml"]

        # Now succeed cleanly
        monkeypatch.setattr(Path, "write_bytes", orig_write_bytes)
        published = atomic_write_file_set(
            [(p1, "<svt>NEW</svt>"), (p2, "<tal>NEW</tal>")],
            marker_path=marker,
            marker_payload='{"complete": true}\n',
        )
        assert published == [p1, p2]
        assert p1.read_text(encoding="utf-8") == "<svt>NEW</svt>"
        assert p2.read_text(encoding="utf-8") == "<tal>NEW</tal>"
        assert marker.is_file()


# =============================================================================
# P2-07: Non-BMP UTF-16 surrogate pairs in .properties
# =============================================================================


class TestP207NonBmpPropertiesRoundTrip:
    def test_polish_and_non_bmp_round_trip_both_encoders(self) -> None:
        sample = r"C:\Katalog_zażółć_gęślą_jaźń\😀_🚗_test\FA.xml"
        esc_server = _escape_java_prop_str(sample, is_key=False)
        esc_client = _prop_val(sample, field_name="FA")
        assert esc_server == esc_client
        # Verify UTF-16 surrogate pair for U+1F600 (D83D DE00)
        assert r"\ud83d\ude00" in esc_server.lower()
        assert r"\ud83d\ude97" in esc_server.lower()
        # Only 4 hex digits per \u escape (valid Java ISO-8859-1 .properties)
        esc_server.encode("ascii")
        assert _unescape_java_prop(esc_server) == sample

    def test_rewrite_snapshotted_properties_preserves_polish_and_non_bmp_paths(self, tmp_path: Path) -> None:
        orig_dir = tmp_path / "orig_żółć_😀"
        snap_dir = tmp_path / "snap_źdźbło_🚗"
        orig_dir.mkdir()
        snap_dir.mkdir()

        orig_fa = orig_dir / "FA_Łódź_😀.xml"
        snap_fa = snap_dir / "FA_Łódź_😀.xml"
        orig_fa.write_text("<fa/>", encoding="utf-8")
        snap_fa.write_text("<fa/>", encoding="utf-8")

        orig_prop = orig_dir / "job.properties"
        snap_prop = snap_dir / "job.properties"
        prop_content = f"FA = {_prop_val(str(orig_fa), field_name='FA')}\n"
        orig_prop.write_bytes(prop_content.encode("latin-1"))
        snap_prop.write_bytes(prop_content.encode("latin-1"))

        path_map = {str(orig_prop): str(snap_prop), str(orig_fa): str(snap_fa)}
        verified = _rewrite_snapshotted_properties_files(
            [str(snap_prop)],
            path_map,
            inspect_all_text=True,
        )
        assert str(snap_prop) in verified
        kvs = dict(_iter_java_prop_kvs(snap_prop.read_bytes().decode("latin-1")))
        assert Path(kvs["FA"]).resolve() == snap_fa.resolve()


# =============================================================================
# P2-08: 256 MiB directory snapshot limit at preview time
# =============================================================================


class TestP208DirectorySnapshotLimitAtPreview:
    def test_preview_blocks_oversized_directory_without_registering_plan(
        self, cfg: BridgeConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(snap_mod, "_MAX_SNAPSHOT_DIR_BYTES", 1024)
        art_dir = tmp_path / "idr_dir"
        art_dir.mkdir()
        data_file = art_dir / "chunk.bin"

        # 1. Exact boundary (1024 bytes): safe_file_sha succeeds
        data_file.write_bytes(b"X" * 1024)
        h_ok = snap_mod.safe_file_sha(str(art_dir))
        assert h_ok.startswith("dir:")

        # 2. Boundary + 1 (1025 bytes): safe_file_sha fails at preview & orchestrator registers ZERO plans
        data_file.write_bytes(b"X" * 1025)
        with pytest.raises(OSError, match="snapshot limit"):
            snap_mod.safe_file_sha(str(art_dir))

        orch = ExecutionOrchestrator(cfg)
        spec = GuardedPlanSpec(
            audit_event="test_p208",
            op="test_dir_limit",
            risk="coding",
            bus_owner="esys",
            bus_operation="test_dir_limit",
            confirm_vehicle_stationary_pn_brake=True,
            vin="WBA00000000000001",
            artifact_paths={"idr_dir": str(art_dir)},
        )
        res = orch.execute_guarded(
            spec,
            dry_run=True,
            confirm_plan_hash="",
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _ctx, _pf: {"ok": True},
            live_fn=lambda _ctx, _pf, _grant: {"ok": True},
        )
        assert res["ok"] is False
        assert res["error_code"] == "ERR_ARTIFACT_UNREADABLE"
        assert res["plan_registered"] is False
        assert orch.safety.list_plans(include_finished=True) == []

        # 3. Growth after preview: 1024 at preview -> grows to 1025 before copy -> copy fails closed
        data_file.write_bytes(b"Y" * 1024)
        assert snap_mod.safe_file_sha(str(art_dir)).startswith("dir:")
        data_file.write_bytes(b"Y" * 1025)
        with pytest.raises(OSError, match="snapshot limit"):
            snap_mod.capture_artifact_snapshots({"idr_dir": str(art_dir)})


# =============================================================================
# P2-09: Plan registry eviction & expiry under lock
# =============================================================================


class TestP209PlanRegistryEvictionAndExpiry:
    def test_evicts_finished_before_oldest_pending_and_never_exceeds_cap(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = 1000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.plans.time.monotonic", lambda: now)
        ledger = PlanLedger(max_records=3)

        p_oldest_pending = ledger.register_plan({"op": "op0", "i": 0}, ttl_s=300.0)
        p_mid_consumed = ledger.register_plan({"op": "op1", "i": 1}, ttl_s=600.0)
        p_newest_pending = ledger.register_plan({"op": "op2", "i": 2}, ttl_s=900.0)
        assert len(ledger._plans) == 3

        # Consume p_mid_consumed (even though it has a LATER expiry than p_oldest_pending)
        ok, _, _ = ledger.verify_plan_hash({"op": "op1", "i": 1}, p_mid_consumed, consume=True)
        assert ok is True

        # Registering 4th plan MUST evict the finished (consumed) plan, keeping p_oldest_pending,
        # and len(_plans) must stay <= 3
        p4 = ledger.register_plan({"op": "op3", "i": 3}, ttl_s=900.0)
        assert len(ledger._plans) == 3
        assert p_oldest_pending in ledger._plans
        assert p_newest_pending in ledger._plans
        assert p4 in ledger._plans
        assert p_mid_consumed not in ledger._plans

        # Now all 3 slots are active pending -> registering another MUST raise PlanRegistryFullError
        with pytest.raises(PlanRegistryFullError, match="full"):
            ledger.register_plan({"op": "op4", "i": 4}, ttl_s=900.0)
        assert len(ledger._plans) == 3

    def test_revoke_after_expiry_never_counts_expired_as_revoked(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        now = 2000.0
        monkeypatch.setattr("bmw_ai_bridge.safety.plans.time.monotonic", lambda: now)

        # Case A: WITHOUT calling list_plans() first
        ledger_a = PlanLedger(max_records=8)
        ph_a1 = ledger_a.register_plan({"op": "a1"}, ttl_s=60.0)
        ph_a2 = ledger_a.register_plan({"op": "a2"}, ttl_s=60.0)
        now += 120.0
        assert ledger_a.revoke_plan(ph_a1) is False
        assert ledger_a._plans[ph_a1].status == "expired"
        assert ledger_a.revoke_all_plans() == 0
        assert ledger_a._plans[ph_a2].status == "expired"

        # Case B: WITH calling list_plans() first
        ledger_b = PlanLedger(max_records=8)
        ph_b1 = ledger_b.register_plan({"op": "b1"}, ttl_s=60.0)
        now += 120.0
        assert ledger_b.list_plans(include_finished=False) == []
        assert ledger_b.revoke_plan(ph_b1) is False
        assert ledger_b.revoke_all_plans() == 0
        assert ledger_b._plans[ph_b1].status == "expired"


# =============================================================================
# P2-10: Audit JSONL physical line splitting (U+2028 / U+2029)
# =============================================================================


class TestP210AuditJsonlPhysicalLineSplitting:
    def test_u2028_and_u2029_preserved_while_corrupt_line_counted(self, cfg: BridgeConfig) -> None:
        gate = SafetyGate(cfg)
        log_path = gate.write_audit("ev_ls", {"msg": "before\u2028after_ls"})
        # Inject one genuinely corrupt physical JSONL line between the two valid records
        with log_path.open("ab") as f:
            f.write(b"{corrupt json line\r\n")
        gate.write_audit("ev_ps", {"msg": "before\u2029after_ps"})

        meta = gate.read_recent_audit_with_metadata(limit=10)
        assert meta["count"] == 2
        assert meta["skipped_malformed_lines"] == 1
        assert meta["complete"] is False
        events = [e["event"] for e in meta["entries"]]
        assert events == ["ev_ls", "ev_ps"]
        assert meta["entries"][0]["payload"]["msg"] == "before\u2028after_ls"
        assert meta["entries"][1]["payload"]["msg"] == "before\u2029after_ps"

    def test_crlf_and_bounded_limit(self, cfg: BridgeConfig) -> None:
        gate = SafetyGate(cfg)
        cfg.paths.audit_dir.mkdir(parents=True, exist_ok=True)
        log_path = cfg.paths.audit_dir / "audit_2026-12-27.jsonl"
        lines = []
        for i in range(50):
            rec = {"ts": f"2026-12-27T00:00:{i:02d}+00:00", "event": f"ev_{i}", "payload": {"i": i, "sep": "\u2028\u2029"}}
            lines.append(json.dumps(rec, ensure_ascii=False))
        log_path.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))

        meta = gate.read_recent_audit_with_metadata(limit=5)
        assert meta["count"] == 5
        assert meta["complete"] is True
        assert meta["skipped_malformed_lines"] == 0
        assert [e["event"] for e in meta["entries"]] == ["ev_45", "ev_46", "ev_47", "ev_48", "ev_49"]
