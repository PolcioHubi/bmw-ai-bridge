"""BMW AI Bridge MCP server entrypoint and backward-compatible helper re-exports."""

from __future__ import annotations

import json
import time  # Kept at module scope so monkeypatching bmw_ai_bridge.server.time.monotonic stays compatible
from typing import Any, Literal

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[attr-defined, no-redef]

from .config import BridgeConfig, load_config, telemetry_freshness_limits
from .mcp_helpers import (
    extract_first_value as _extract_first_value,
    extract_numeric_value as _extract_numeric_value,
    is_ediabas_job_mutating as _is_ediabas_job_mutating,
    json_dumps as _json,
)
from .mcp_resources_prompts import register_resources_and_prompts
from .orchestrator import ExecutionOrchestrator
from .server_helpers import (
    _BATCH_OUTPUT_FLAGS,
    _CONFIG_TEXT_SUFFIXES,
    _ENGINE_GROUP_KEYS,
    _RPM_EXCLUDE_TOKEN_RE,
    _RPM_GENERIC_EXACT_KEYS,
    _RPM_PRIMARY_HINTS,
    _VIN_EXTRACT_KEYS_ORDERED,
    _VOLTAGE_EXCLUDE_TOKEN_RE,
    _VOLTAGE_GENERIC_EXACT_KEYS,
    _VOLTAGE_KL30_PRIMARY_HINTS,
    _VOLTAGE_META_SUFFIXES,
    _VOLTAGE_SECONDARY_KL30_RE,
    _WIN_RESERVED_DEVICE_RE,
    _XML_NCD_CAFID_RE,
    _build_psdz_live_params,
    _collect_existing_artifact_paths,
    _count_trailing_backslashes,
    _decode_ncd_header_text,
    _default_psdz_port,
    _escape_java_prop_str,
    _extract_ecu_vin_from_result,
    _extract_ecus_from_svt,
    _extract_ecus_from_tal,
    _extract_engine_rpm,
    _extract_ncd_cafd_sgbmid_from_bytes,
    _extract_svt_cafds_for_ecu,
    _extract_svt_ecu_cafd_sgbmids,
    _extract_voltage_v,
    _fresh_vehicle_ctx,
    _has_windows_reserved_device_component,
    _interface_family_3way,
    _is_confirmed_non_hybrid_single_dme_ice,
    _is_esys_config_candidate,
    _is_esys_config_file,
    _is_hard_ediabas_init_error,
    _is_usable_svt_xml,
    _iter_java_prop_kvs,
    _looks_like_xml_ncd_head,
    _normalize_ecu_vin,
    _parse_host_and_port,
    _protected_dme_addrs,
    _read_ncd_bytes_for_id,
    _resolve_esys_target,
    _resolve_existing_path_candidates,
    _resolve_live_ctx,
    _resolve_safe_export_path,
    _resolve_transport_target,
    _rewrite_snapshotted_properties_files,
    _scale_voltage_candidate,
    _select_discovered_enet_vehicle,
    _split_java_prop_kv,
    _stage_ncd_files_for_esys,
    _stage_nhtsa_safe_fa_for_vcm_write,
    _strip_utf8_bom_bytes,
    _unescape_java_prop,
    _validate_batch_output_args,
    _validate_idr_backup_vin_shared,
    _validate_ncd_files_for_ecu,
    _validate_properties_target_binding,
)
from .tools import ServerContext, register_all_tools

def _build_mcp_instructions(cfg: BridgeConfig | None = None) -> str:
    limits = telemetry_freshness_limits(cfg.safety if cfg is not None else None)
    def_s = limits["default_max_age_seconds"]
    hi_s = limits["flash_max_age_seconds"]
    return (
        "100% Universal BMW Group E-Sys 25.10 + PSdZData 4.62.12 (all 23 Baureihenverbunde) + OpenCAFDMap untrimmer + 23 XML Cheat Sheets (2,970+ codes) + ISTA+ 4.62.11 + EDIABAS 7.7.3 + EdiabasLib USB K+DCAN MCP Bridge "
        "(40 tools, 10 resources `bmw://...`, 6 guided prompts). "
        "QUICK WORKFLOW MAP:\n"
        "- Startup: call `bridge_doctor(compact=True)` (low-token health check), then `vehicle_discover_enet` -> `vehicle_connect`.\n"
        "- Diagnostics & Pre-Purchase Audit: `vehicle_health_report` or `vehicle_pre_purchase_audit` -> `ista_calculate_test_plan`, `ista_fault_lookup`, `ista_component_lookup`, `ista_wiring_diagram`, `ista_torques_and_specs`.\n"
        "- FDL Coding & RE Knowledge Base (E/F/I/classic G CAFDs): `vehicle_snapshot_backup(vin=..., include_ncds=True)` -> search ready codes via `esys_fdl_patch_ncd(search_cheatsheets='...', caf_id=...)` OR search untrimmed BMW parameter names via `esys_cafd_inspect_search(caf_id='000017BE', query='...')` (OpenCAFDMap auto-untrims trimmed PSdZData 4.62.12 CAFDs & resolves symbolic function/option names; warn the user whenever `name_verified=False`) -> persist newly reverse-engineered trimmed '.' parameter names via `esys_cafd_inspect_search(mode='save_name', caf_id=..., name_entries=[...])` (upstream OpenCAFDMap `my_names.tsv` format with verified/unverified provenance) AND save PSdZ-validated XML cheat codes (+ `[UNDO]`) via `esys_fdl_patch_ncd(save_cheatsheet=True, also_save_ocm_names=True)` -> preview via `esys_fdl_patch_ncd(preview_only=True)` -> write patched `.ncd` & verify with `esys_diff_compare(mode='ncd_vs_ncd')` -> `esys_coding_execute(coding_type='ncd', dry_run=True)` -> refresh `vehicle_connect` if >"
        f"{def_s:g}s elapsed -> `esys_coding_execute(..., dry_run=False, confirm_plan_hash=...)`.\n"
        "- VO/FA Retrofit: `esys_fa_edit` (validates via PSdZ + offline SA/typekey dictionary) -> `esys_coding_plan_diff` -> `esys_fa_edit(write_to_vcm=True)` -> `esys_coding_execute(coding_type='fa')`.\n"
        "- Service / Adaptations / Clear DTCs: `ista_abl_session(action='service_procedures'|'run_service_procedure'|'inspect_abl'|'execute_abl')`, `ediabas_clear_faults`.\n"
        "- Safety & Limits (Vehicle vs Local): ALL vehicle-mutating tools default to `dry_run=True`, enforce fresh live EDIABAS telemetry "
        f"(configured effective max age {def_s:g}s; hard-capped at {hi_s:g}s for `flash` and `security_lifecycle` — re-run `vehicle_connect` right before live writes), "
        "require one-shot SHA-256 `confirm_plan_hash`, and protect DME/DDE `0x12` & `0x13` by default. "
        "Local-only file/config tools (exports, reports, OpenCAFDMap `my_names.tsv`, XML cheatsheets, `bridge_setup`) write to local disk without `confirm_plan_hash` and are annotated with `readOnlyHint=false`. "
        "Newest Secure Coding 2.0 (NCD 2.0 / CAFD2) ECUs require online BMW cryptographic signing."
    )


_MCP_INSTRUCTIONS = _build_mcp_instructions(None)


class _BmwMcpServer(MCPServer):
    """MCPServer subclass that sets MCP CallToolResult.is_error=True whenever a tool returns ok=False (#164)."""

    async def call_tool(self, name: str, arguments: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        result = await super().call_tool(name, arguments, *args, **kwargs)
        try:
            content = getattr(result, "content", None)
            if isinstance(content, list) and len(content) == 1:
                txt = getattr(content[0], "text", None)
                if isinstance(txt, str) and txt.lstrip().startswith("{"):
                    parsed = json.loads(txt)
                    if isinstance(parsed, dict) and parsed.get("ok") is False:
                        if hasattr(result, "is_error"):
                            result.is_error = True
                        elif hasattr(result, "isError"):
                            result.isError = True
        except Exception:
            pass
        return result


def create_server(
    cfg: BridgeConfig | None = None,
    orchestrator: ExecutionOrchestrator | None = None,
) -> MCPServer:
    cfg = orchestrator.cfg if orchestrator is not None else (cfg or load_config())
    orch = orchestrator or ExecutionOrchestrator(cfg)
    ctx = ServerContext(cfg=cfg, orch=orch)

    mcp = _BmwMcpServer("bmw-ai-bridge", instructions=_build_mcp_instructions(ctx.cfg))
    register_resources_and_prompts(
        mcp,
        cfg=ctx.cfg,
        arbiter=ctx.arbiter,
        safety=ctx.safety,
        ista_kb=ctx.ista_kb,
    )
    register_all_tools(mcp, ctx)
    return mcp


def run_server(
    cfg: BridgeConfig | None = None,
    *,
    transport: Literal["stdio", "sse", "streamable-http"] = "stdio",
) -> None:
    """Creates and runs the BMW AI Bridge MCP server on the requested transport."""
    mcp = create_server(cfg)
    mcp.run(transport=transport)


__all__ = [
    "BridgeConfig",
    "ExecutionOrchestrator",
    "MCPServer",
    "_BmwMcpServer",
    "create_server",
    "load_config",
    "run_server",
    "time",
    "_is_ediabas_job_mutating",
    "_extract_first_value",
    "_extract_numeric_value",
    "_json",
    "_BATCH_OUTPUT_FLAGS",
    "_CONFIG_TEXT_SUFFIXES",
    "_ENGINE_GROUP_KEYS",
    "_RPM_EXCLUDE_TOKEN_RE",
    "_RPM_GENERIC_EXACT_KEYS",
    "_RPM_PRIMARY_HINTS",
    "_VIN_EXTRACT_KEYS_ORDERED",
    "_VOLTAGE_EXCLUDE_TOKEN_RE",
    "_VOLTAGE_GENERIC_EXACT_KEYS",
    "_VOLTAGE_KL30_PRIMARY_HINTS",
    "_VOLTAGE_META_SUFFIXES",
    "_VOLTAGE_SECONDARY_KL30_RE",
    "_WIN_RESERVED_DEVICE_RE",
    "_XML_NCD_CAFID_RE",
    "_build_psdz_live_params",
    "_collect_existing_artifact_paths",
    "_count_trailing_backslashes",
    "_decode_ncd_header_text",
    "_default_psdz_port",
    "_escape_java_prop_str",
    "_extract_ecu_vin_from_result",
    "_extract_ecus_from_svt",
    "_extract_ecus_from_tal",
    "_extract_engine_rpm",
    "_extract_ncd_cafd_sgbmid_from_bytes",
    "_extract_svt_cafds_for_ecu",
    "_extract_svt_ecu_cafd_sgbmids",
    "_extract_voltage_v",
    "_fresh_vehicle_ctx",
    "_has_windows_reserved_device_component",
    "_interface_family_3way",
    "_is_confirmed_non_hybrid_single_dme_ice",
    "_is_esys_config_candidate",
    "_is_esys_config_file",
    "_is_hard_ediabas_init_error",
    "_is_usable_svt_xml",
    "_iter_java_prop_kvs",
    "_looks_like_xml_ncd_head",
    "_normalize_ecu_vin",
    "_parse_host_and_port",
    "_protected_dme_addrs",
    "_read_ncd_bytes_for_id",
    "_resolve_esys_target",
    "_resolve_existing_path_candidates",
    "_resolve_live_ctx",
    "_resolve_safe_export_path",
    "_resolve_transport_target",
    "_rewrite_snapshotted_properties_files",
    "_scale_voltage_candidate",
    "_select_discovered_enet_vehicle",
    "_split_java_prop_kv",
    "_stage_ncd_files_for_esys",
    "_stage_nhtsa_safe_fa_for_vcm_write",
    "_strip_utf8_bom_bytes",
    "_unescape_java_prop",
    "_validate_batch_output_args",
    "_validate_idr_backup_vin_shared",
    "_validate_ncd_files_for_ecu",
    "_validate_properties_target_binding",
]
