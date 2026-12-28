"""Wave 5 audit regression tests: #30, #31, #32, #33, #34, and #41 (MCP contract, prompts, SDK, SRP layers)."""

from __future__ import annotations

import ast
import asyncio
import json
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from bmw_ai_bridge import __version__
from bmw_ai_bridge.cafd_norm import normalize_dtc_code, normalize_ecu_addr
from bmw_ai_bridge.clients.ista_kb.service import IstaKnowledgeBase
from bmw_ai_bridge.config import (
    BridgeConfig,
    PathsConfig,
    SafetyConfig,
    WorkersConfig,
    effective_min_voltage_v,
    effective_voltage_limits,
)
from bmw_ai_bridge.diagnostics.scanner import EdiabasScanner
from bmw_ai_bridge.mcp_helpers import responses as resp_mod
from bmw_ai_bridge.opencafdmap import dtc_index as ocm_dtc_index
from bmw_ai_bridge.orchestrator.engine import ExecutionOrchestrator
from bmw_ai_bridge.orchestrator.models import GuardedPlanSpec
from bmw_ai_bridge.safety.plans import PlanRegistryFullError
from bmw_ai_bridge.server import create_server
from bmw_ai_bridge.server_helpers import vin_telemetry as vt_mod
from bmw_ai_bridge.telemetry_completeness import (
    TelemetryReadAssessment,
    assess_ediabas_telemetry_completeness,
    has_ediabas_read_loss,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src" / "bmw_ai_bridge"


def _make_cfg(tmp_path: Path, **safety_kw: Any) -> BridgeConfig:
    data = tmp_path / "data"
    cfg = BridgeConfig(
        paths=PathsConfig(
            esys_home=tmp_path / "esys",
            psdz_home=tmp_path / "psdz",
            ista_home=tmp_path / "ista",
            ediabas_bin=tmp_path / "ediabas_bin",
            ediabas_ecu=tmp_path / "ediabas_ecu",
            ista_sqlitedbs=tmp_path / "sqlitedbs",
            ista_testmodules=tmp_path / "testmodules",
            java_home=tmp_path / "java",
            data_dir=data,
        ),
        workers=WorkersConfig(
            ista_dotnet_exe=tmp_path / "BmwIstaBridge.exe",
            esys_java_classes=tmp_path / "classes",
        ),
        safety=SafetyConfig(
            bus_state_file=str(tmp_path / "bus_state.json"),
            require_measured_telemetry_for_live_writes=False,
            require_golden_backup=False,
            **safety_kw,
        ),
    )
    cfg.ensure_data_dirs()
    return cfg


def _run(coro: Any) -> Any:
    return asyncio.run(coro)


def _call_tool_json(mcp: Any, name: str, args: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    res = _run(mcp.call_tool(name, args))
    is_err = bool(getattr(res, "is_error", getattr(res, "isError", False)))
    content = getattr(res, "content", [])
    assert isinstance(content, list) and len(content) >= 1
    payload = json.loads(content[0].text)
    return payload, is_err


# =============================================================================
# #30: Six read-only tools never spill overflow files to disk
# =============================================================================


class TestAudit30NoReadOnlyDiskSpill:
    def test_six_ro_tools_never_create_export_files_below_and_above_limit(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)
        exports_dir = cfg.paths.exports_dir

        big_polish = ("Załącznik diagnostyczny żółć ąćęłńóśźż " * 3500)  # > 100 KB UTF-8
        small_polish = "Krótki wynik żółć"

        # 1 & 2: esys_diff_compare + esys_coding_plan_diff
        size_flag = {"big": False}

        def _fake_java_call(cmd: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            blob = big_polish if size_flag["big"] else small_polish
            if cmd == "diff_svt":
                return {"ok": True, "mode": "svt_vs_svt", "status_note": "ok", "diffs": [{"ecu": "BDC", "detail": blob}]}
            if cmd == "diff_fa_coding":
                return {
                    "ok": True,
                    "caf": "cafd_000017be",
                    "compared_config_blocks": 1,
                    "compared_functions": 1,
                    "diffs": [{"function": "F1", "detail": blob}],
                }
            if cmd == "kis_lookup":
                return {"ok": True, "action": "list_isteps", "isteps": [blob]}
            return {"ok": True, "detail": blob}

        orch.esys_java.call = _fake_java_call  # type: ignore[method-assign]

        # 3, 4, 5: ediabas_sgbd_catalog, ediabas_sgbd_inspect_deep, ista_vehicle_test
        def _fake_ista_call(cmd: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            blob = big_polish if size_flag["big"] else small_polish
            if cmd == "sgbd_catalog":
                return {"ok": True, "count": 1, "matches": [{"sgbd": "g_motor", "desc": blob}]}
            if cmd == "sgbd_inspect_job":
                return {"ok": True, "sgbd": "g_motor", "jobs": [{"name": "IDENT", "comment": blob}]}
            if cmd == "ediabas_job":
                if params.get("job") == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "ID_SG_ADR": "40", "VARIANTE": "BDC_BODY", "DESC": blob}]}
                if params.get("job") == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_HEX": "8041B6", "F_ORT_TEXT": blob}]}
                return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}]}
            return {"ok": True, "detail": blob}

        orch.ista_net.call = _fake_ista_call  # type: ignore[method-assign]
        orch.ista_net.ediabas_end = lambda: {"ok": True, "released": True}  # type: ignore[method-assign]

        svt_a = tmp_path / "svt_a.xml"
        svt_b = tmp_path / "svt_b.xml"
        fa_a = tmp_path / "fa_a.xml"
        svt_a.write_text("<svt/>", encoding="utf-8")
        svt_b.write_text("<svt/>", encoding="utf-8")
        fa_a.write_text("<fa/>", encoding="utf-8")

        tool_calls: list[tuple[str, dict[str, Any]]] = [
            ("esys_diff_compare", {"mode": "svt_vs_svt", "svt_file_a": str(svt_a), "svt_file_b": str(svt_b)}),
            ("esys_coding_plan_diff", {"fa_xml_a": str(fa_a), "caf_id": "000017BE"}),
            ("esys_kis_explorer", {"action": "list_isteps", "series": "F048"}),
            ("ediabas_sgbd_catalog", {"query": "motor"}),
            ("ediabas_sgbd_inspect_deep", {"sgbd": "g_motor", "mode": "jobs"}),
            ("ista_vehicle_test", {"scan_mode": "groups", "sgbd_list": ["g_cas"], "decode_faults": False, "compact": False, "enet_ip": "169.254.1.10"}),
        ]

        assert list(exports_dir.iterdir()) == []
        for tool_name, args in tool_calls:
            # Below threshold
            size_flag["big"] = False
            small_payload, small_err = _call_tool_json(mcp, tool_name, args)
            assert not small_err, f"{tool_name} small call failed: {small_payload}"
            assert small_payload.get("ok") is True
            assert not small_payload.get("truncated")
            assert list(exports_dir.iterdir()) == [], f"{tool_name} created file on small call"

            # Above threshold — call twice to verify repeated calls create ZERO spill files
            size_flag["big"] = True
            for _ in range(2):
                res = _run(mcp.call_tool(tool_name, args))
                raw_txt = res.content[0].text
                assert len(raw_txt.encode("utf-8")) <= 80_000, f"{tool_name} exceeded 80KB UTF-8"
                big_payload = json.loads(raw_txt)
                assert big_payload.get("ok") is True
                assert big_payload.get("truncated") is True
                assert big_payload.get("full_output_path") == ""
                assert big_payload.get("export_scope") == "none"
                assert big_payload.get("local_files_written") == []
                assert list(exports_dir.iterdir()) == [], f"{tool_name} spilled file to disk!"


# =============================================================================
# #31: MCP SDK version range & 1.x/2.x contract
# =============================================================================


class TestAudit31McpSdkContract:
    def test_pyproject_declares_verified_mcp_2x_range(self) -> None:
        raw = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        deps = raw["project"]["dependencies"]
        mcp_deps = [d for d in deps if d.startswith("mcp")]
        assert mcp_deps == ["mcp>=2.0.0,<3.0.0"]
        assert raw["project"]["version"] == __version__

    def test_tool_annotations_helper_adapts_to_both_1x_and_2x_schemas(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # 2.x (snake_case fields)
        ann_2x = resp_mod._ann(read_only=True, destructive=False, idempotent=True, open_world=False)
        assert ann_2x is not None
        dumped = ann_2x.model_dump(by_alias=True, exclude_none=True)
        assert dumped["readOnlyHint"] is True
        assert dumped["destructiveHint"] is False

        # Simulated 1.x ToolAnnotations (camelCase fields only)
        class _FakeAnn1x:
            model_fields = {
                "readOnlyHint": object(),
                "destructiveHint": object(),
                "idempotentHint": object(),
                "openWorldHint": object(),
            }

            def __init__(self, **kwargs: Any) -> None:
                self.kwargs = kwargs

        monkeypatch.setattr(resp_mod, "ToolAnnotations", _FakeAnn1x)
        ann_1x = resp_mod._ann(read_only=False, destructive=True, idempotent=False, open_world=True)
        assert ann_1x.kwargs == {
            "readOnlyHint": False,
            "destructiveHint": True,
            "idempotentHint": False,
            "openWorldHint": True,
        }

    def test_live_mcp_list_and_call_tool_preserve_40_10_6_and_is_error(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        mcp = create_server(cfg)

        tools = _run(mcp.list_tools())
        resources = _run(mcp.list_resources())
        templates = _run(mcp.list_resource_templates())
        prompts = _run(mcp.list_prompts())

        assert len(tools) == 40
        assert len(resources) + len(templates) == 10
        assert len(prompts) == 6

        # Verify serialized ToolAnnotations on tools/list use camelCase wire aliases
        by_name = {t.name: t for t in tools}
        ro_dumped = by_name["esys_diff_compare"].annotations.model_dump(by_alias=True, exclude_none=True)
        assert ro_dumped["readOnlyHint"] is True
        mut_dumped = by_name["esys_coding_execute"].annotations.model_dump(by_alias=True, exclude_none=True)
        assert mut_dumped["readOnlyHint"] is False
        assert mut_dumped["destructiveHint"] is True

        # ok=False sets is_error=True while preserving JSON body
        err_payload, is_err = _call_tool_json(mcp, "esys_diff_compare", {"mode": "invalid_mode"})
        assert err_payload["ok"] is False
        assert err_payload["error_code"] == "ERR_INVALID_INPUT"
        assert is_err is True

        # ok=True keeps is_error=False
        ok_payload, ok_err = _call_tool_json(mcp, "vehicle_safety_preflight", {"action": "list_plans"})
        assert ok_payload["ok"] is True
        assert ok_err is False


# =============================================================================
# #32: Consistent dry-run audit failure invalidation
# =============================================================================


class TestAudit32DryRunAuditInvalidation:
    def test_audit_write_oserror_clears_both_top_level_and_nested_preflight_flags(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)

        captured_hashes: list[str] = []
        orig_register = orch.safety.register_plan

        def _spy_register(*args: Any, **kwargs: Any) -> str:
            h = orig_register(*args, **kwargs)
            captured_hashes.append(h)
            return h

        def _fail_audit(*args: Any, **kwargs: Any) -> None:
            raise OSError("disk full")

        orch.safety.register_plan = _spy_register  # type: ignore[method-assign]
        orch.safety.write_audit = _fail_audit  # type: ignore[method-assign]

        spec = GuardedPlanSpec(
            op="clear_faults",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="clear_faults",
            audit_event="ediabas_clear_faults",
            vin="WBA00000000000001",
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )

        res = orch.execute_guarded(
            spec,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, pf: {
                "ok": True,
                "next_step": f"Call with dry_run=False, confirm_plan_hash='{pf.plan_hash}'",
            },
            live_fn=lambda _c, _p, _g: {"ok": True},
        )

        assert res["ok"] is False
        assert res["error_code"] == "ERR_AUDIT_WRITE_FAILED"
        assert res["plan_registered"] is False
        assert res["preflight"]["plan_registered"] is False
        assert res["preflight"]["plan_hash"] == ""
        assert "plan_hash" not in res
        assert "plan_ttl_seconds" not in res
        assert orch.safety.list_plans(include_finished=False) == []
        assert len(captured_hashes) == 1
        assert captured_hashes[0] not in json.dumps(res)
        assert "dry_run=false" not in str(res.get("next_step") or "").lower()
        assert "confirm_plan_hash" not in str(res.get("next_step") or "").lower()

        # Revoked token cannot execute live
        live_res = orch.execute_guarded(
            spec,
            dry_run=False,
            confirm_plan_hash=captured_hashes[0],
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert live_res["ok"] is False


# =============================================================================
# #33: Remediation messages use real public tool names & parameters
# =============================================================================


class TestAudit33PublicToolRemediation:
    def test_plan_registry_full_and_dry_run_next_step_and_abl_hint_match_tools_list(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)
        tools = {t.name: t for t in _run(mcp.list_tools())}

        # 1. Plan registry full remediation
        orig_register = orch.safety.register_plan

        def _full_register(*args: Any, **kwargs: Any) -> str:
            raise PlanRegistryFullError("Plan registry full (max 64).")

        orch.safety.register_plan = _full_register  # type: ignore[method-assign]
        spec_coding = GuardedPlanSpec(
            op="coding",
            risk="coding",
            bus_owner="esys",
            bus_operation="esys_coding_40",
            audit_event="esys_coding_execute",
            vin="WBA00000000000001",
            target_ecus_hex=["0x40"],
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )
        res_full = orch.execute_guarded(
            spec_coding,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert res_full["error_code"] == "ERR_PLAN_REGISTRY_FULL"
        nxt = str(res_full.get("next_step") or "")
        assert "vehicle_safety_status" not in nxt
        assert "revoke_all_plans" not in nxt
        assert "execute pending" not in nxt.lower()
        assert "vehicle_safety_preflight" in nxt
        assert "list_plans" in nxt
        assert "revoke_plan" in nxt
        assert "vehicle_safety_preflight" in tools
        preflight_props = tools["vehicle_safety_preflight"].input_schema["properties"]
        assert "action" in preflight_props and "plan_hash" in preflight_props

        # 2. Successful dry-run next_step uses public tool names (not internal 'coding' / 'ediabas_job')
        orch.safety.register_plan = orig_register  # type: ignore[method-assign]
        res_ok_coding = orch.execute_guarded(
            spec_coding,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert res_ok_coding["ok"] is True
        assert "'esys_coding_execute'" in res_ok_coding["next_step"]
        assert "'coding'" not in res_ok_coding["next_step"]
        assert "esys_coding_execute" in tools

        spec_ed = GuardedPlanSpec(
            op="ediabas_job",
            risk="clear_faults",
            bus_owner="ediabas",
            bus_operation="ediabas_g_cas_FS_LOESCHEN",
            audit_event="ediabas_run_job",
            vin="WBA00000000000001",
            vehicle_speed_kmh=0.0,
            gear_position="P",
            confirm_vehicle_stationary_pn_brake=True,
            require_measured_telemetry=False,
        )
        res_ok_ed = orch.execute_guarded(
            spec_ed,
            dry_run=True,
            voltage_v=13.5,
            rpm=0.0,
            dry_run_fn=lambda _c, _p: {"ok": True},
            live_fn=lambda _c, _p, _g: {"ok": True},
        )
        assert res_ok_ed["ok"] is True
        assert "'ediabas_run_job'" in res_ok_ed["next_step"]
        assert "'ediabas_job'" not in res_ok_ed["next_step"]
        assert "ediabas_run_job" in tools

        # 3. ABL search hint uses abl_name (real parameter of ista_abl_session), not query
        cfg.paths.ista_sqlitedbs.mkdir(parents=True, exist_ok=True)
        (cfg.paths.ista_sqlitedbs / "xmlvalueprimitive_ENGB.sqlite").write_bytes(b"")
        kb = IstaKnowledgeBase(cfg)
        abl_err = kb.search_documents("battery", info_type="ABL")
        assert abl_err["ok"] is False
        assert "ista_abl_session(action='search', abl_name=...)" in abl_err["error"]
        assert "query=" not in abl_err["error"]
        abl_props = tools["ista_abl_session"].input_schema["properties"]
        assert "abl_name" in abl_props and "query" not in abl_props


# =============================================================================
# #34: Prompts & policy resource match actual tool behavior & voltage thresholds
# =============================================================================


class TestAudit34PromptsAndPolicyResource:
    def test_stricter_voltage_profile_propagates_to_safety_resource_and_prompts(self, tmp_path: Path) -> None:
        cfg = _make_cfg(tmp_path, min_voltage_coding_v=12.8, min_voltage_flash_v=13.8)
        orch = ExecutionOrchestrator(cfg)
        mcp = create_server(cfg, orchestrator=orch)

        v_lim = effective_voltage_limits(cfg.safety)
        assert v_lim["coding_min_v"] == 12.8
        assert v_lim["flash_min_v"] == 13.8
        assert effective_min_voltage_v(cfg.safety, "coding") == 12.8
        assert effective_min_voltage_v(cfg.safety, "security_lifecycle") == 13.8

        # Resource bmw://config/safety
        res_contents = _run(mcp.read_resource("bmw://config/safety"))
        policy = json.loads(res_contents[0].content)
        assert policy["min_voltage_coding_v"] == 12.8
        assert policy["min_voltage_flash_v"] == 13.8
        assert policy["vehicle_writes_require_dry_run_plan"] is True
        assert policy["all_writes_require_dry_run_plan"] is False
        assert policy["plan_hash_required_for_all_vehicle_writes"] is True
        assert policy["plan_hash_required_for_all_writes"] is False

        # Prompts reflect dynamic voltage thresholds (no stale 12.2 / 13.2)
        fdl_prompt = _run(mcp.get_prompt("safe_fdl_coding", {"vin": "WBA00000000000001", "ecu_diag_hex": "0x40", "goal": "test"}))
        fdl_txt = fdl_prompt.messages[0].content.text
        assert ">= 12.8 V" in fdl_txt
        assert ">= 12.2 V" not in fdl_txt

        vo_prompt = _run(mcp.get_prompt("retrofit_vo_coding", {"vin": "WBA00000000000001", "add_salapa": "5AS", "target_ecus": "0x40"}))
        vo_txt = vo_prompt.messages[0].content.text
        assert ">= 13.8 V" in vo_txt
        assert ">= 13.2 V" not in vo_txt

        bat_prompt = _run(mcp.get_prompt("battery_replacement_f48", {"vin": "WBA00000000000001"}))
        bat_txt = bat_prompt.messages[0].content.text
        assert "universal_battery_ibs_status', dry_run=False" in bat_txt
        assert "universal_battery_register', dry_run=True" in bat_txt
        assert ">= 12.8 V" in bat_txt

        # Distinguish dry_run=True description vs dry_run=False live execution for universal_battery_ibs_status
        spy_call = MagicMock(return_value={"ok": True, "sets": [{"STAT_IBS_SOC_WERT": 85}]})
        orch.ista_net.call = spy_call  # type: ignore[method-assign]
        orch.ista_net.ediabas_end = lambda: {"ok": True, "released": True}  # type: ignore[method-assign]

        preview, prev_err = _call_tool_json(
            mcp,
            "ista_abl_session",
            {"action": "run_service_procedure", "procedure_name": "universal_battery_ibs_status", "dry_run": True},
        )
        assert not prev_err
        assert preview["dry_run"] is True
        assert preview["executed"] is False
        assert spy_call.call_count == 0

        live_ibs, live_err = _call_tool_json(
            mcp,
            "ista_abl_session",
            {
                "action": "run_service_procedure",
                "procedure_name": "universal_battery_ibs_status",
                "dry_run": False,
                "enet_ip": "169.254.1.10",
            },
        )
        assert not live_err
        assert live_ibs["ok"] is True
        assert spy_call.call_count == 1


# =============================================================================
# #41: Eliminate inverted layer imports (AST check including nested imports)
# =============================================================================


class TestAudit41LayerArchitecture:
    def test_layer1_modules_have_zero_upward_imports_even_inside_functions(self) -> None:
        layer1_dirs = ("safety", "arbiter", "diagnostics", "mcp_helpers")
        forbidden_roots = {
            "clients",
            "opencafdmap",
            "cheatsheets",
            "orchestrator",
            "server_helpers",
            "tools",
            "ui",
            "server",
            "cli",
            "doctor",
            "mcp_resources_prompts",
            "ui_server",
            "ui_events",
        }
        violations: list[str] = []

        for pkg_name in layer1_dirs:
            pkg_dir = SRC_ROOT / pkg_name
            for py_file in sorted(pkg_dir.rglob("*.py")):
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
                for node in ast.walk(tree):
                    if isinstance(node, ast.ImportFrom):
                        mod = node.module or ""
                        if node.level == 0:
                            if mod.startswith("bmw_ai_bridge."):
                                top = mod.split(".")[1]
                                if top in forbidden_roots:
                                    violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} imports {mod}")
                        elif node.level >= 2 and mod:
                            top = mod.split(".")[0]
                            if top in forbidden_roots:
                                violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} relative-imports ..{mod}")
                    elif isinstance(node, ast.Import):
                        for alias in node.names:
                            if alias.name.startswith("bmw_ai_bridge."):
                                top = alias.name.split(".")[1]
                                if top in forbidden_roots:
                                    violations.append(f"{py_file.relative_to(REPO_ROOT)}:{node.lineno} imports {alias.name}")

        assert violations == [], f"Inverted Layer-1 imports detected:\n" + "\n".join(violations)

    def test_reexports_and_scanner_with_and_without_ocm_injection(self) -> None:
        # Backward-compatible re-exports
        assert vt_mod.assess_ediabas_telemetry_completeness is assess_ediabas_telemetry_completeness
        assert vt_mod.has_ediabas_read_loss is has_ediabas_read_loss
        assert vt_mod.TelemetryReadAssessment is TelemetryReadAssessment
        assert ocm_dtc_index.normalize_dtc_code is normalize_dtc_code
        assert ocm_dtc_index.normalize_ecu_addr is normalize_ecu_addr
        assert normalize_ecu_addr("0x40") == "40"
        assert normalize_dtc_code("0x2aaf") == "002AAF"

        class _FakeNet:
            def call(self, cmd: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
                job = params.get("job")
                if job == "IDENT":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY", "VARIANTE": "BDC_BODY", "ID_SG_ADR": "0x40"}]}
                if job == "FS_LESEN":
                    return {"ok": True, "sets": [{"JOB_STATUS": "OKAY"}, {"F_ORT_HEX": "8041B6", "F_ORT_TEXT": ""}]}
                return {"ok": True, "sets": []}

        # Without OCM
        sc_no_ocm = EdiabasScanner(_FakeNet())
        s1 = sc_no_ocm.scan_ecus(["g_cas"], interface="ENET", remote_host="169.254.1.10", init_first=False, decode_prg_dtcs=False, decode_kb_dtcs=False)
        assert s1.ok is True

        # With injected OCM factory
        class _FakeOcm:
            available = True

            def lookup_dtc(self, code: str, ecu_addr: str = "") -> dict[str, Any]:
                return {"ok": True, "matches": [{"text_en": f"OCM {code}@{ecu_addr}"}]}

        factory_calls = {"n": 0}

        def _factory() -> Any:
            factory_calls["n"] += 1
            return _FakeOcm()

        sc_with_ocm = EdiabasScanner(_FakeNet(), ocm_store_factory=_factory)
        s2 = sc_with_ocm.scan_ecus(["g_cas"], interface="ENET", remote_host="169.254.1.10", init_first=False, decode_prg_dtcs=True, decode_kb_dtcs=False)
        assert s2.ok is True
        assert factory_calls["n"] == 1
