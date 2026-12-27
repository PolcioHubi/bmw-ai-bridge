"""Wave 4C regression tests for audit findings D01, D03, and D05."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from bmw_ai_bridge.config import BridgeConfig
from bmw_ai_bridge.mcp_helpers.responses import (
    MIXED_LOCAL_VEHICLE_RO_ANN,
    RO_OFFLINE_ANN,
    SNAPSHOT_WRITE_LOCAL_ANN,
    WRITE_LOCAL_ANN,
    WRITE_LOCAL_DESTRUCTIVE_ANN,
)
from bmw_ai_bridge.orchestrator import ExecutionOrchestrator, GuardedPlanSpec, ResolvedExecutionContext
from bmw_ai_bridge.safety import SafetyGate
from bmw_ai_bridge.server import create_server


def _ann_field(ann: Any, snake: str, camel: str) -> Any:
    if hasattr(ann, snake):
        return getattr(ann, snake)
    return getattr(ann, camel)


class TestD01DryRunPreviewSanitization:
    """D01: Failed or rolled-back dry-runs MUST NEVER emit execute instructions or stale plan_hash values."""

    def test_preflight_denial_strips_stale_instructions_and_preserves_warnings(
        self, cfg: BridgeConfig
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        seen_temp_hashes: list[str] = []

        spec = GuardedPlanSpec(
            op="test_coding_op",
            risk="coding",
            bus_owner="esys",
            bus_operation="test_coding_op",
            audit_event="test_coding_op",
            vin="WBA00000000000001",
            target_ecus_hex=["40"],
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )

        def _dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            seen_temp_hashes.append(pf.plan_hash)
            return {
                "ok": True,
                "warning": "Keep stabilized PSU connected during coding.",
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}' to execute.",
                "next_step": f"Verify preview, then re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'.",
            }

        res = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=11.0,  # Below coding threshold -> preflight fails
            rpm=0.0,
            dry_run_fn=_dry,
            live_fn=lambda _c, _p, _g: {"ok": True},
        )

        assert res["ok"] is False
        assert res["plan_registered"] is False
        assert res["blocked_by_safety"] is True
        assert "plan_hash" not in res
        assert res["preflight"]["plan_hash"] == ""
        assert res["warning"] == "Keep stabilized PSU connected during coding."
        assert "note" not in res
        assert seen_temp_hashes and seen_temp_hashes[0]
        next_step = str(res.get("next_step") or "")
        assert seen_temp_hashes[0] not in next_step
        assert "dry_run=false" not in next_step.lower()
        assert "confirm_plan_hash" not in next_step.lower()
        assert "dry_run=true" in next_step.lower()
        assert orch.safety.list_plans(include_finished=False) == []

    def test_preflight_denial_preserves_non_execute_informational_note(
        self, cfg: BridgeConfig
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        spec = GuardedPlanSpec(
            op="test_coding_info_note",
            risk="coding",
            bus_owner="esys",
            bus_operation="test_coding_info_note",
            audit_event="test_coding_info_note",
            vin="WBA00000000000001",
            target_ecus_hex=["40"],
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )

        res = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=11.0,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {
                "ok": True,
                "note": "Preview inspected 3 FDL parameters.",
                "warning": "Battery charger recommended.",
            },
            live_fn=lambda _c, _p, _g: {"ok": True},
        )

        assert res["ok"] is False
        assert res["plan_registered"] is False
        assert res["note"] == "Preview inspected 3 FDL parameters."
        assert res["warning"] == "Battery charger recommended."
        assert "dry_run=false" not in str(res.get("next_step") or "").lower()

    def test_artifact_tamper_during_dry_run_strips_stale_hash_and_instructions(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        art = tmp_path / "payload.xml"
        art.write_text("<tal>v1</tal>", encoding="utf-8")
        orch = ExecutionOrchestrator(cfg)
        seen_temp_hashes: list[str] = []

        spec = GuardedPlanSpec(
            op="test_clear_with_artifact",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="test_clear_with_artifact",
            audit_event="test_clear_with_artifact",
            vin="WBA00000000000001",
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
            artifact_paths={"tal": str(art)},
        )

        def _tampering_dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            seen_temp_hashes.append(pf.plan_hash)
            art.write_text("<tal>tampered_v2</tal>", encoding="utf-8")
            return {
                "ok": True,
                "warning": "Check ECU state.",
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}'.",
                "next_step": f"Re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'.",
            }

        res = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=_tampering_dry,
            live_fn=lambda _c, _p, _g: {"ok": True},
        )

        assert res["ok"] is False
        assert res["error_code"] == "ERR_ARTIFACT_CHANGED_DURING_DRY_RUN"
        assert res["plan_registered"] is False
        assert "plan_hash" not in res
        assert res["preflight"]["plan_hash"] == ""
        assert res["warning"] == "Check ECU state."
        assert "note" not in res
        next_step = str(res.get("next_step") or "")
        assert seen_temp_hashes[0] not in next_step
        assert "dry_run=false" not in next_step.lower()
        assert "confirm_plan_hash" not in next_step.lower()
        assert "dry_run=true" in next_step.lower()

    def test_audit_write_failure_rollback_revokes_plan_and_strips_instructions(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        seen_temp_hashes: list[str] = []
        registered_hashes: list[str] = []

        orig_register = orch.safety.register_plan

        def _spy_register(*args: Any, **kwargs: Any) -> str:
            ph = orig_register(*args, **kwargs)
            registered_hashes.append(ph)
            return ph

        monkeypatch.setattr(orch.safety, "register_plan", _spy_register)
        monkeypatch.setattr(
            orch.safety,
            "write_audit",
            lambda _ev, _pl: (_ for _ in ()).throw(PermissionError("audit dir read-only")),
        )

        spec = GuardedPlanSpec(
            op="test_audit_fail",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="test_audit_fail",
            audit_event="test_audit_fail",
            vin="WBA00000000000001",
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )

        def _dry(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            seen_temp_hashes.append(pf.plan_hash)
            return {
                "ok": True,
                "warning": "Safety warning must survive audit rollback.",
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}' to clear.",
                "next_step": f"Re-call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'.",
            }

        res = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=_dry,
            live_fn=lambda _c, _p, _g: {"ok": True},
        )

        assert res["ok"] is False
        assert res["error_code"] == "ERR_AUDIT_WRITE_FAILED"
        assert res["plan_registered"] is False
        assert "plan_hash" not in res
        assert "plan_ttl_seconds" not in res
        assert res["preflight"]["plan_hash"] == ""
        assert res["warning"] == "Safety warning must survive audit rollback."
        assert "note" not in res

        assert len(registered_hashes) == 1
        assert orch.safety.list_plans(include_finished=False) == []
        finished = orch.safety.list_plans(include_finished=True)
        assert any(p["plan_hash"] == registered_hashes[0] and p["status"] == "revoked" for p in finished)

        serialized = json.dumps(res)
        assert seen_temp_hashes[0] not in serialized
        assert registered_hashes[0] not in serialized
        next_step = str(res.get("next_step") or "")
        assert "dry_run=false" not in next_step.lower()
        assert "confirm_plan_hash" not in next_step.lower()
        assert "dry_run=true" in next_step.lower()

    def test_successful_dry_run_emits_active_plan_hash_and_confirmation_next_step(
        self, cfg: BridgeConfig
    ) -> None:
        orch = ExecutionOrchestrator(cfg)
        seen_temp_hashes: list[str] = []

        spec = GuardedPlanSpec(
            op="test_clear_success",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="test_clear_success",
            audit_event="test_clear_success",
            vin="WBA00000000000001",
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )

        def _dry_with_templates(_ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            seen_temp_hashes.append(pf.plan_hash)
            return {
                "ok": True,
                "note": f"Pass dry_run=False with confirm_plan_hash='{pf.plan_hash}' to clear.",
                "next_step": f"Confirm preview, then call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'.",
            }

        res1 = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=_dry_with_templates,
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert res1["ok"] is True
        assert res1["plan_registered"] is True
        active_hash = str(res1["plan_hash"])
        assert active_hash and active_hash != seen_temp_hashes[0]
        assert res1["preflight"]["plan_hash"] == active_hash
        assert active_hash in res1["next_step"]
        assert active_hash in res1["note"]
        assert seen_temp_hashes[0] not in res1["next_step"]
        assert seen_temp_hashes[0] not in res1["note"]
        assert "dry_run=False" in res1["next_step"]

        # When dry_run_fn omits next_step, orchestrator emits an explicit confirmation next_step after registration + audit
        res2 = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert res2["ok"] is True
        assert res2["plan_registered"] is True
        active_hash_2 = str(res2["plan_hash"])
        assert active_hash_2 in res2["next_step"]
        assert "dry_run=False" in res2["next_step"]
        assert f"confirm_plan_hash='{active_hash_2}'" in res2["next_step"]


class TestD03McpToolAnnotations:
    """D03: Worst-case ToolAnnotations accurately reflect multi-mode local/live capabilities without weakening shared constants."""

    def test_helper_annotation_constants_preserve_shared_defaults(self) -> None:
        assert _ann_field(RO_OFFLINE_ANN, "read_only_hint", "readOnlyHint") is True
        assert _ann_field(RO_OFFLINE_ANN, "destructive_hint", "destructiveHint") is False
        assert _ann_field(RO_OFFLINE_ANN, "idempotent_hint", "idempotentHint") is True
        assert _ann_field(RO_OFFLINE_ANN, "open_world_hint", "openWorldHint") is False

        assert _ann_field(WRITE_LOCAL_ANN, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(WRITE_LOCAL_ANN, "destructive_hint", "destructiveHint") is False
        assert _ann_field(WRITE_LOCAL_ANN, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(WRITE_LOCAL_ANN, "open_world_hint", "openWorldHint") is False

        assert _ann_field(WRITE_LOCAL_DESTRUCTIVE_ANN, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(WRITE_LOCAL_DESTRUCTIVE_ANN, "destructive_hint", "destructiveHint") is True
        assert _ann_field(WRITE_LOCAL_DESTRUCTIVE_ANN, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(WRITE_LOCAL_DESTRUCTIVE_ANN, "open_world_hint", "openWorldHint") is False

        assert _ann_field(MIXED_LOCAL_VEHICLE_RO_ANN, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(MIXED_LOCAL_VEHICLE_RO_ANN, "destructive_hint", "destructiveHint") is True
        assert _ann_field(MIXED_LOCAL_VEHICLE_RO_ANN, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(MIXED_LOCAL_VEHICLE_RO_ANN, "open_world_hint", "openWorldHint") is True

        assert _ann_field(SNAPSHOT_WRITE_LOCAL_ANN, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(SNAPSHOT_WRITE_LOCAL_ANN, "destructive_hint", "destructiveHint") is False
        assert _ann_field(SNAPSHOT_WRITE_LOCAL_ANN, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(SNAPSHOT_WRITE_LOCAL_ANN, "open_world_hint", "openWorldHint") is True

    def test_list_tools_annotations_and_exact_40_10_6_contract(self, cfg: BridgeConfig) -> None:
        mcp = create_server(cfg)

        async def _collect() -> tuple[list[Any], list[Any], list[Any], list[Any]]:
            tools = await mcp.list_tools()
            resources = await mcp.list_resources()
            templates = await mcp.list_resource_templates()
            prompts = await mcp.list_prompts()
            return tools, resources, templates, prompts

        tools, resources, templates, prompts = asyncio.run(_collect())
        assert len(tools) == 40
        assert len(resources) + len(templates) == 10
        assert len(prompts) == 6

        by_name = {t.name: t for t in tools}

        # esys_cafd_inspect_search: can delete/save local OCM names AND read live vehicle (read_ncd_live)
        cafd_tool = by_name["esys_cafd_inspect_search"]
        assert cafd_tool.annotations is not None
        assert _ann_field(cafd_tool.annotations, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(cafd_tool.annotations, "destructive_hint", "destructiveHint") is True
        assert _ann_field(cafd_tool.annotations, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(cafd_tool.annotations, "open_world_hint", "openWorldHint") is True
        cafd_desc = (cafd_tool.description or "").lower()
        assert "never writes to vehicle" in cafd_desc
        assert "delete_name" in cafd_desc and "read_ncd_live" in cafd_desc

        # esys_fdl_patch_ncd: offline local disk only, can overwrite/delete XML cheatsheets & write NCDs
        patch_tool = by_name["esys_fdl_patch_ncd"]
        assert patch_tool.annotations is not None
        assert _ann_field(patch_tool.annotations, "read_only_hint", "readOnlyHint") is False
        assert _ann_field(patch_tool.annotations, "destructive_hint", "destructiveHint") is True
        assert _ann_field(patch_tool.annotations, "idempotent_hint", "idempotentHint") is False
        assert _ann_field(patch_tool.annotations, "open_world_hint", "openWorldHint") is False
        patch_desc = (patch_tool.description or "").lower()
        assert "never touches or writes to a live vehicle" in patch_desc
        assert "delete_cheat_id" in patch_desc

        # Pure offline read-only tool remains untouched
        diff_tool = by_name["esys_diff_compare"]
        assert diff_tool.annotations is not None
        assert _ann_field(diff_tool.annotations, "read_only_hint", "readOnlyHint") is True
        assert _ann_field(diff_tool.annotations, "destructive_hint", "destructiveHint") is False
        assert _ann_field(diff_tool.annotations, "open_world_hint", "openWorldHint") is False


class TestD05AuditResourceAndCompletenessMetadata:
    """D05: Accurate bmw://audit/recent description and completeness/error metadata."""

    def test_audit_resource_description_reflects_actual_behavior(self, cfg: BridgeConfig) -> None:
        mcp = create_server(cfg)
        resources = asyncio.run(mcp.list_resources())
        audit_res = next(r for r in resources if str(r.uri) == "bmw://audit/recent")
        desc = (audit_res.description or "").lower()
        assert "40" in desc
        assert "append-only" in desc
        assert "utc" in desc
        assert "today's" not in desc
        assert "immutable" not in desc

    def test_audit_entries_spanning_midnight_two_utc_days(self, cfg: BridgeConfig) -> None:
        gate = SafetyGate(cfg)
        day1 = cfg.paths.audit_dir / "audit_2026-12-24.jsonl"
        day2 = cfg.paths.audit_dir / "audit_2026-12-25.jsonl"
        day1.write_text(
            json.dumps({"ts": "2026-12-24T23:59:50+00:00", "event": "before_midnight", "payload": {"seq": 1}}) + "\n",
            encoding="utf-8",
        )
        day2.write_text(
            json.dumps({"ts": "2026-12-25T00:00:10+00:00", "event": "after_midnight", "payload": {"seq": 2}}) + "\n",
            encoding="utf-8",
        )

        meta = gate.read_recent_audit_with_metadata(limit=40)
        assert meta["count"] == 2
        assert [e["event"] for e in meta["entries"]] == ["before_midnight", "after_midnight"]
        assert meta["utc_dates_covered"] == ["2026-12-24", "2026-12-25"]
        assert meta["skipped_files_count"] == 0
        assert meta["skipped_malformed_lines"] == 0
        assert meta["read_errors"] == []
        assert meta["complete"] is True
        assert meta["files_scanned"] == 2

        # Backwards-compatible list API still works
        plain = gate.read_recent_audit(limit=40)
        assert [e["event"] for e in plain] == ["before_midnight", "after_midnight"]

        # Verify MCP resource payload exposes both compatible and new completeness fields
        mcp = create_server(cfg)
        res_obj: Any = mcp._resource_manager._resources["bmw://audit/recent"]
        payload = json.loads(res_obj.fn())
        assert payload["count"] == 2
        assert payload["utc_dates_covered"] == ["2026-12-24", "2026-12-25"]
        assert payload["skipped_files_count"] == 0
        assert payload["skipped_malformed_lines"] == 0
        assert payload["read_errors"] == []
        assert payload["complete"] is True

    def test_audit_unreadable_file_and_malformed_jsonl_lines(
        self, cfg: BridgeConfig, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gate = SafetyGate(cfg)
        day1 = cfg.paths.audit_dir / "audit_2026-12-24.jsonl"
        day2 = cfg.paths.audit_dir / "audit_2026-12-25.jsonl"
        day1.write_text(
            "\n".join(
                [
                    json.dumps({"ts": "2026-12-24T12:00:00+00:00", "event": "good_evt", "payload": {}}),
                    "{corrupt json line",
                    '["not", "a", "dict"]',
                    "   ",  # Blank whitespace line should not be counted as malformed
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        day2.write_text(
            json.dumps({"ts": "2026-12-25T01:00:00+00:00", "event": "locked_evt", "payload": {}}) + "\n",
            encoding="utf-8",
        )

        orig_read_text = Path.read_text
        orig_open = Path.open

        def _failing_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
            if self.name == "audit_2026-12-25.jsonl":
                raise PermissionError("access denied")
            return orig_read_text(self, *args, **kwargs)

        def _failing_open(self: Path, *args: Any, **kwargs: Any) -> Any:
            if self.name == "audit_2026-12-25.jsonl":
                raise PermissionError("access denied")
            return orig_open(self, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", _failing_read_text)
        monkeypatch.setattr(Path, "open", _failing_open)

        meta = gate.read_recent_audit_with_metadata(limit=40)
        assert meta["count"] == 1
        assert meta["entries"][0]["event"] == "good_evt"
        assert meta["utc_dates_covered"] == ["2026-12-24"]
        assert meta["skipped_files_count"] == 1
        assert meta["skipped_malformed_lines"] == 2
        assert len(meta["read_errors"]) == 1
        assert "audit_2026-12-25.jsonl" in meta["read_errors"][0]
        assert meta["complete"] is False

    def test_audit_valid_empty_dir_distinguished_from_unreadable_dir(
        self, cfg: BridgeConfig, tmp_path: Path
    ) -> None:
        gate = SafetyGate(cfg)
        # Valid empty audit directory -> count=0, complete=True, zero read_errors
        meta_empty = gate.read_recent_audit_with_metadata(limit=40)
        assert meta_empty["count"] == 0
        assert meta_empty["entries"] == []
        assert meta_empty["utc_dates_covered"] == []
        assert meta_empty["skipped_files_count"] == 0
        assert meta_empty["skipped_malformed_lines"] == 0
        assert meta_empty["read_errors"] == []
        assert meta_empty["audit_dir_exists"] is True
        assert meta_empty["complete"] is True

        # Corrupt audit_dir path (file instead of directory) -> count=0, complete=False, read_errors populated
        bad_data_dir = tmp_path / "corrupt_data"
        bad_data_dir.mkdir(parents=True, exist_ok=True)
        (bad_data_dir / "audit").write_text("not a directory", encoding="utf-8")
        cfg.paths.data_dir = bad_data_dir

        meta_corrupt = gate.read_recent_audit_with_metadata(limit=40)
        assert meta_corrupt["count"] == 0
        assert meta_corrupt["entries"] == []
        assert meta_corrupt["complete"] is False
        assert len(meta_corrupt["read_errors"]) == 1
        assert "not a directory" in meta_corrupt["read_errors"][0].lower()
