"""E-Sys CAFD inspection/OpenCAFDMap untrimming, FDL NCD patching, diff comparison, and coding plan diff tools."""

from __future__ import annotations

import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..cafd_norm import extract_cafd_version_str
from ..cheatsheets import (
    CheatsheetCatalog,
    merge_cheatsheet_entries,
    verify_cheatsheet_cafd_match,
)
from ..cheatsheets.patch_targets import patch_ncd_needs_fdl_backend
from ..cheatsheets.validator import (
    detect_and_merge_patch_conflicts,
    resolve_patches_against_caf_struct,
    save_cheatsheet_entries_atomic,
    validate_and_normalize_patch_inputs,
    verify_undo_patches_complete,
    verify_undo_restores_block,
)
from ..clients.esys_client import (
    ESYS_BATCH_CATALOG,
    format_esys_ncd_filename,
)
from ..file_io import atomic_write_text
from ..mcp_helpers import (
    RO_OFFLINE_ANN,
    err_response,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..mcp_helpers.responses import (
    MIXED_LOCAL_VEHICLE_RO_ANN,
    WRITE_LOCAL_DESTRUCTIVE_ANN,
)
from ..orchestrator import _assert_no_symlink_or_junction
from ..presets import F48_CODING_PRESETS, verify_preset_cafd_match
from ..safety import extract_fa_xml_vins, is_valid_vin
from ..safety.validators import normalize_ecu_hex
from ..server_helpers import (
    _resolve_esys_target,
    _resolve_live_ctx,
    _resolve_safe_export_path,
)
from ..server_helpers.cafd_tool_helpers import (
    _build_cheatsheet_patches_from_diff,
    _build_preview_review_rows,
    _canonicalize_generated_ncd_file,
    _check_psdz_caf_validation_resolved,
    _compact_generate_ncd_response,
    _derive_undo_patches_via_probe,
    _enrich_diff_with_ocm,
    _export_cheatsheet_names_to_ocm,
    _paginate_and_filter_caf_datagroups,
    _paginate_coding_plan_diff,
    _validate_cheatsheet_patches_with_psdz,
    _validate_ocm_save_entries_with_psdz,
    normalize_fa_e_ho_word_lists,
    annotate_missing_fa_codes,
    missing_fa_remove_codes,
    normalize_fa_sa_code_lists,
)
from .context import audit_completed
from .context import (
    ServerContext,
    _annotate_diff_equality_metadata,
    _annotate_ncd_vin_binding_status,
    _validate_explicit_vin_against_fa,
)
from .param_types import (
    BtldParam,
    CafIdParam,
    DryRunParam,
    EnetIpParam,
    FaXmlPathParam,
    InterfaceParam,
    LimitParam,
    NcdFilePathParam,
    ProjectParam,
    QueryParam,
    SvtXmlPathParam,
    UseServerParam,
    VehicleInfoParam,
    VinParam,
)


def _with_caf_version_basis(meta: dict[str, Any]) -> dict[str, Any]:
    """Adds how a short CAFD ID became the reported version, so a guessed version is visible in every response."""
    if meta.get("resolved_from_short_id") and meta.get("resolved_caf_id"):
        return {
            **meta,
            "caf_version_basis": "highest_installed_version" if meta.get("ambiguous_versions") else "only_installed_version",
        }
    return meta


def _caf_version_unresolved_error(caf_id: str, meta: dict[str, Any]) -> str | None:
    """Refuses to create an artefact when a short CAFD ID does not name exactly one installed version."""
    reason = meta.get("unresolved_reason")
    candidates = list(meta.get("available_versions") or [])
    if reason == "ambiguous_multiple_versions":
        code = "ERR_CAFD_VERSION_AMBIGUOUS"
        msg = f"Short CAFD ID '{caf_id}' matches {len(candidates)} installed versions; no file was created."
    elif reason == "not_found_in_psdzdata":
        code = "ERR_CAFD_NOT_FOUND"
        msg = f"Short CAFD ID '{caf_id}' matches no installed CAFD version; no file was created."
    else:
        return None  # Other forms (paths, malformed ids) are not a version choice; the worker checks them
    return err_response(
        code,
        msg,
        remediation="Pass the exact versioned caf_id (e.g. from the ECU's SVT), such as 'cafd_000017be.caf.085_010_028'.",
        extra={"caf_id": caf_id, "available_versions": candidates, "available_versions_count": len(candidates)},
    )


def register_esys_cafd_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _bounded_ro = ctx._bounded_ro

    def _resolve_short_caf_id(raw_caf: str, *, strict: bool = False) -> tuple[str, dict[str, Any]]:
        eff, meta = ctx._resolve_short_caf_id(raw_caf, strict=strict)
        return eff, _with_caf_version_basis(meta)

    _get_ocm_caf_struct = ctx._get_ocm_caf_struct

    @mcp.tool(annotations=MIXED_LOCAL_VEHICLE_RO_ANN)
    @wrap_tool_errors
    def esys_cafd_inspect_search(
        caf_id: CafIdParam = "",
        query: QueryParam = "",
        did_filter: Annotated[str, Field(description="Hex DID filter (e.g. '3000', '0x3221').")] = "",
        include_xml: Annotated[bool, Field(description="Include raw decrypted XML inline in response.")] = False,
        mode: Annotated[
            str,
            Field(description="Operation mode: inspect, decrypt, decode_blocks, generate_ncd, sign_ncd, save_name, etc."),
        ] = "inspect",
        fa_xml_path: FaXmlPathParam = "",
        svt_xml_path: SvtXmlPathParam = "",
        ncd_file_path: NcdFilePathParam = "",
        blocks_spec: Annotated[
            str, Field(description="Raw coding blocks specification string (alternative to ncd_file_path).")
        ] = "",
        fwl_paths: Annotated[list[str] | None, Field(description="List of .fwl file paths for fwl_to_ncd conversion.")] = None,
        swe_id: Annotated[str, Field(description="SWE SGBMID to detect compatible CAFD for.")] = "",
        ecu_addr: Annotated[str, Field(description="ECU diagnostic hex address for SWE lookup or BTLD selection.")] = "",
        istep: Annotated[str, Field(description="Target I-Step string hint for detect_caf_for_swe.")] = "",
        btld: BtldParam = "",
        raw_fa_hex: Annotated[str, Field(description="Raw hex-encoded FA byte stream for parse_fa_stream.")] = "",
        add_sa: Annotated[list[str] | None, Field(description="SALAPA codes to add when generating NCD.")] = None,
        remove_sa: Annotated[list[str] | None, Field(description="SALAPA codes to remove when generating NCD.")] = None,
        add_e_words: Annotated[list[str] | None, Field(description="E-words to add when generating NCD.")] = None,
        remove_e_words: Annotated[list[str] | None, Field(description="E-words to remove when generating NCD.")] = None,
        summary_only: Annotated[bool, Field(description="Return datagroup summaries without individual function details.")] = False,
        offset: Annotated[int, Field(description="Pagination start offset into matched results.")] = 0,
        limit: LimitParam = 80,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
        untrim: Annotated[bool, Field(description="Enrich trimmed PSdZData names via OpenCAFDMap.")] = True,
        include_blocks: Annotated[bool, Field(description="Include raw coding1_blocks hex payloads in generate_ncd output.")] = False,
        max_options_per_fn: Annotated[int, Field(description="Maximum options returned per function (0 = unlimited).")] = 12,
        include_series_rules: Annotated[bool, Field(description="Include per-option series_rules condition maps in output.")] = False,
        name_entries: Annotated[
            list[dict[str, Any]] | None,
            Field(description="OpenCAFDMap custom name entries for save_name or delete_name."),
        ] = None,
        force_override_verified: Annotated[
            bool, Field(description="Allow save_name to overwrite existing verified OpenCAFDMap names.")
        ] = False,
    ) -> str:
        """Complete E-Sys CAFD/NCD/FDL toolkit with automatic OpenCAFDMap untrimming (`untrim=True`), short 8-hex CAFD ID auto-resolution (`caf_id='000017BE'`), compact `generate_ncd` (`include_blocks=False`), compact `options` (`max_options_per_fn=12`, `include_series_rules=False`), and writable local OpenCAFDMap RE knowledge base (`save_name`, `list_custom_names`, `delete_name` -> `names/my_names.tsv` with PSdZ coordinate validation & verified/unverified provenance). Local file writes/deletes: `save_name`/`delete_name` mutate/delete local `names/my_names.tsv` entries and `decrypt`/`generate_ncd`/`sign_ncd`/`ncd_to_fdl`/`fwl_to_ncd` export local files; live vehicle access: `read_ncd_live` (and `use_server=True` queries) reads the vehicle/E-Sys read-only and NEVER writes to vehicle ECUs. Modes: `inspect`, `decrypt`, `decode_blocks`, `generate_ncd`, `sign_ncd`, `parse_fa_stream`, `info`, `list_targets`, `catalog`, `version`, `properties`, `read_ncd_live`, `ncd_to_fdl`, `fwl_to_ncd`, `verify_ncd`, `detect_caf_for_swe`, `save_name`, `list_custom_names`, `delete_name`."""
        m = mode.lower().strip()
        valid_modes = {
            "inspect", "decrypt", "decode_blocks", "generate_ncd", "sign_ncd", "parse_fa_stream",
            "info", "list_targets", "catalog", "version", "properties", "read_ncd_live",
            "ncd_to_fdl", "fwl_to_ncd", "verify_ncd", "detect_caf_for_swe",
            "save_name", "list_custom_names", "delete_name",
        }
        if m not in valid_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid modes: {sorted(valid_modes)}")

        if m == "list_custom_names":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            return _bounded(
                ocm_store.list_custom_names(caf_id=caf_id, did_hex=did_filter, query=query, offset=offset, limit=limit),
                prefix="ocm_custom_names",
            )
        if m == "delete_name":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            if not caf_id:
                return err_response("ERR_INVALID_INPUT", "caf_id is required for mode='delete_name'.")
            if not name_entries:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "name_entries list is required for mode='delete_name' (e.g. [{'did_hex':'0x3221','start':9,'end':9,'mask':'11111111b'}]).",
                )
            try:
                del_res = ocm_store.delete_custom_names(caf_id, name_entries)
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            audit_completed(safety, del_res,
                "esys_ocm_delete_name",
                {"caf_id": caf_id, "deleted_count": del_res.get("deleted_count", 0), "ok": True},
            )
            return _json(del_res)
        if m == "save_name":
            if not ocm_store.available:
                return err_response("ERR_NOT_FOUND", f"OpenCAFDMap directory not found at {cfg.paths.opencafdmap_dir}.")
            if not caf_id:
                return err_response("ERR_INVALID_INPUT", "caf_id (8-hex or full CAFD ID) is required for mode='save_name'.")
            if not name_entries or not isinstance(name_entries, list):
                return err_response(
                    "ERR_INVALID_INPUT",
                    "name_entries list is required for mode='save_name' "
                    "(each item: {did_hex, start?, end?, mask?, value_hex?, name?, comment, verified?, versions?}).",
                )
            eff_caf_target, resolved_short_meta = _resolve_short_caf_id(caf_id)
            validated_entries = [dict(e) if isinstance(e, dict) else e for e in name_entries]
            psdz_validated, caf_struct_for_save, ocm_val_err = _validate_ocm_save_entries_with_psdz(
                esys_java, eff_caf_target, validated_entries
            )
            if ocm_val_err is not None:
                return ocm_val_err
            try:
                save_res = ocm_store.save_custom_names(
                    eff_caf_target,
                    validated_entries,
                    caf_structure=caf_struct_for_save,
                    force_override_verified=force_override_verified,
                )
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            save_res["psdz_validated"] = psdz_validated
            caf_ver_saved = extract_cafd_version_str(eff_caf_target)
            if psdz_validated and caf_ver_saved:
                save_res["psdz_validated_versions"] = [caf_ver_saved]
            if resolved_short_meta:
                save_res.update(resolved_short_meta)
            if save_res.get("skipped_verified_conflicts") and not save_res.get("saved_count"):
                return err_response(
                    "ERR_VERIFIED_NAME_CONFLICT",
                    "Refused to overwrite existing verified official/community OpenCAFDMap name(s); pass force_override_verified=True to override.",
                    extra=save_res,
                )
            audit_completed(safety, save_res,
                "esys_ocm_save_name",
                {
                    "caf_id": eff_caf_target,
                    "saved_count": save_res.get("saved_count", 0),
                    "skipped_conflicts": len(save_res.get("skipped_verified_conflicts") or []),
                    "psdz_validated": psdz_validated,
                    "ok": True,
                },
            )
            return _json(save_res)

        if m == "catalog":
            return _json({"ok": True, "esys_batch_catalog": ESYS_BATCH_CATALOG})
        if m == "version":
            if use_server:
                return _json(
                    orch.execute_readonly(
                        owner="esys",
                        operation="esys_version",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-version"], use_server=True, dry_run=False, timeout_s=60),
                    )
                )
            return _json(esys_cli.run_batch(["-version"], use_server=False, dry_run=False, timeout_s=60))
        if m == "properties":
            if use_server:
                return _json(
                    orch.execute_readonly(
                        owner="esys",
                        operation="esys_properties",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-properties", "-list"], use_server=True, dry_run=False, timeout_s=60),
                    )
                )
            return _json(esys_cli.run_batch(["-properties", "-list"], use_server=False, dry_run=False, timeout_s=60))
        if m == "info":
            return _json(esys_java.call("info"))
        if m == "list_targets":
            return _json(esys_java.call("list_targets"))
        if m == "read_ncd_live":
            if not svt_xml_path or not str(svt_xml_path).strip():
                return err_response("ERR_INVALID_INPUT", "svt_xml_path is required for mode='read_ncd_live'")
            if str(svt_xml_path).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}")
            try:
                _assert_no_symlink_or_junction(Path(svt_xml_path), "svt_xml_path")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if not Path(svt_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
            resolved_svt_path = str(Path(svt_xml_path).resolve())
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            out_dir = cfg.paths.exports_dir / f"ncd_read_{unique_tag()}"
            out_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg: Path | None = None
            read_args = ["-readNcd", resolved_svt_path]
            if not use_server:
                conn_cfg = esys_cli.write_connection_config(
                    project=eff_proj, vehicle_info=eff_vinfo, interface=interface, enet_ip=eff_ip, vin=eff_vin,
                    out_path=out_dir / "connection.properties",
                )
                read_args += ["-connection", str(conn_cfg)]
            read_args += ["-out", str(out_dir)]
            if dry_run:
                res = esys_cli.run_batch(read_args, use_server=use_server, dry_run=True)
            else:
                res = orch.execute_readonly(
                    owner="esys",
                    operation="esys_read_ncd",
                    interface=interface,
                    target_ip=eff_ip,
                    vin=eff_vin,
                    use_esys_server=use_server,
                    fn=lambda: esys_cli.run_batch(read_args, use_server=use_server, dry_run=False),
                )
            res["out_dir"] = str(out_dir)
            if conn_cfg is not None:
                res["connection_config"] = str(conn_cfg)
            return _json(res)
        if m in ("decode_blocks", "generate_ncd", "ncd_to_fdl", "verify_ncd", "sign_ncd") and caf_id:
            # Modes that produce a file must not guess the version; decode/verify may, and report their choice
            caf_id, _short_caf_meta = _resolve_short_caf_id(caf_id, strict=m in ("generate_ncd", "ncd_to_fdl", "sign_ncd"))
            unresolved_err = _caf_version_unresolved_error(caf_id, _short_caf_meta)
            if unresolved_err is not None:
                return unresolved_err
        else:
            _short_caf_meta = {}
        if m == "decode_blocks":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='decode_blocks'")
            p: dict[str, Any] = {"target": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            dec_res = esys_java.call("decode_blocks", p)
            if untrim and ocm_store.available:
                ocm_store.enrich_caf_payload(caf_id, dec_res)
            if _short_caf_meta and isinstance(dec_res, dict):
                dec_res.update(_short_caf_meta)
            return _bounded(dec_res, prefix="decode_blocks")
        if m == "generate_ncd":
            if not fa_xml_path or not caf_id:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path and caf_id are required for mode='generate_ncd'")
            val_vin, vin_err_code, vin_err_msg, fa_had_vin = _validate_explicit_vin_against_fa(vin, fa_xml_path)
            if vin_err_code:
                return err_response(vin_err_code, vin_err_msg or "VIN validation failed.")
            gen_esys_name = format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
            out_ncd = cfg.paths.exports_dir / (gen_esys_name or f"gen_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            out_ncd.parent.mkdir(parents=True, exist_ok=True)
            p = {"fa_file": fa_xml_path, "caf": caf_id, "out_ncd_file": str(out_ncd)}
            if val_vin:
                p["vin"] = val_vin
            try:
                norm_gen_add_sa, norm_gen_rem_sa = normalize_fa_sa_code_lists(add_sa, remove_sa, label="SA/SALAPA")
                norm_gen_add_e, norm_gen_rem_e = normalize_fa_e_ho_word_lists(add_e_words, remove_e_words, label="E-word")
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if norm_gen_add_sa:
                p["add_sa"] = norm_gen_add_sa
            if norm_gen_rem_sa:
                p["remove_sa"] = norm_gen_rem_sa
            if norm_gen_add_e:
                p["add_e_words"] = norm_gen_add_e
            if norm_gen_rem_e:
                p["remove_e_words"] = norm_gen_rem_e
            gen_res = esys_java.call("generate_ncd", p)
            annotate_missing_fa_codes(gen_res, missing_fa_remove_codes(fa_xml_path, sa=norm_gen_rem_sa, e_words=norm_gen_rem_e))
            _canonicalize_generated_ncd_file(gen_res, out_ncd, caf_id_fallback=caf_id, btld=btld)
            _annotate_ncd_vin_binding_status(gen_res, requested_vin=val_vin, fa_had_vin=fa_had_vin)
            if not include_blocks:
                _compact_generate_ncd_response(gen_res)
            if _short_caf_meta and isinstance(gen_res, dict):
                gen_res.update(_short_caf_meta)
            return _bounded(gen_res, prefix="generate_ncd")
        if m == "ncd_to_fdl":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='ncd_to_fdl'")
            p = {"caf": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            res = esys_java.call("ncd_to_fdl", p)
            if res.get("fdl_xml") and not include_xml:
                fdl_p = cfg.paths.exports_dir / f"fdl_{safe_filename_slug(caf_id)}_{unique_tag()}.xml"
                atomic_write_text(fdl_p, str(res["fdl_xml"]), encoding="utf-8")
                res.pop("fdl_xml", None)
                res["saved_fdl_xml"] = str(fdl_p)
            res.update(_short_caf_meta)
            return _bounded(res, prefix="ncd_to_fdl")
        if m == "verify_ncd":
            if not fa_xml_path or not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "fa_xml_path, caf_id, and (blocks_spec or ncd_file_path) are required for mode='verify_ncd'")
            p = {"fa_file": fa_xml_path, "caf": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            ver_res = esys_java.call("verify_ncd", p)
            ver_res.update(_short_caf_meta)
            return _bounded(ver_res, prefix="verify_ncd")
        if m == "sign_ncd":
            if not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "caf_id and (blocks_spec or ncd_file_path) are required for mode='sign_ncd'")
            sign_esys_name = (
                format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
                or (format_esys_ncd_filename(Path(ncd_file_path).name, btld=btld, tag=unique_tag()) if ncd_file_path else None)
            )
            out_ncd = cfg.paths.exports_dir / (sign_esys_name or f"signed_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            out_ncd.parent.mkdir(parents=True, exist_ok=True)
            p = {"caf": caf_id, "out_ncd_file": str(out_ncd)}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            if btld:
                p["btld"] = btld
            if svt_xml_path:
                p["svt_file"] = svt_xml_path
            if ecu_addr:
                normalized_addr = normalize_ecu_hex(ecu_addr)
                if not normalized_addr:
                    return err_response("ERR_INVALID_INPUT", "ecu_addr must be a one-byte hexadecimal address.")
                p["ecu_addr"] = normalized_addr
            sign_res = esys_java.call("sign_ncd", p)
            _canonicalize_generated_ncd_file(sign_res, out_ncd, caf_id_fallback=caf_id, btld=btld, prefer_res_btld=True)
            sign_res.update(_short_caf_meta)
            return _json(sign_res)
        if m == "parse_fa_stream":
            if not raw_fa_hex:
                return err_response("ERR_INVALID_INPUT", "raw_fa_hex is required for mode='parse_fa_stream'")
            vin_hint_clean = (vin or "").strip().upper()
            if vin_hint_clean and not is_valid_vin(vin_hint_clean):
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"Invalid 17-character VIN hint '{vin}': must match ISO 3779 format (17 chars, A-H/J-N/P/R-Z/0-9).",
                )
            p = {"raw_hex": raw_fa_hex}
            if vin_hint_clean:
                p["vin"] = vin_hint_clean
            fa_res = esys_java.call("parse_fa_stream", p)
            if isinstance(fa_res, dict) and fa_res.get("ok"):
                # P1-34: separate vin_from_fa vs vin_hint, check final XML header, and report conflicts cleanly
                raw_xml = str(fa_res.get("fa_xml") or "")
                xml_vins: list[str] = []
                if raw_xml.strip():
                    try:
                        xml_vins = extract_fa_xml_vins(ET.fromstring(raw_xml))
                    except (ET.ParseError, ValueError):
                        xml_vins = []
                if len(xml_vins) > 1:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"Serialized FA XML header contains conflicting VINs: {xml_vins}.",
                        extra={"xml_vins": xml_vins},
                    )
                vin_in_xml = xml_vins[0] if len(xml_vins) == 1 else ""
                raw_vin_from_fa = str(fa_res.get("vin_from_fa") or "").strip().upper()
                worker_vin = str(fa_res.get("vin") or "").strip().upper()
                if not raw_vin_from_fa:
                    if not vin_hint_clean:
                        raw_vin_from_fa = worker_vin if is_valid_vin(worker_vin) else ""
                    elif worker_vin and is_valid_vin(worker_vin) and worker_vin != vin_hint_clean:
                        raw_vin_from_fa = worker_vin
                if raw_vin_from_fa and vin_hint_clean and raw_vin_from_fa != vin_hint_clean:
                    return err_response(
                        "ERR_VIN_MISMATCH",
                        f"FA stream VIN '{raw_vin_from_fa}' conflicts with provided vin hint '{vin_hint_clean}'.",
                        extra={
                            "vin_from_fa": raw_vin_from_fa,
                            "vin_hint": vin_hint_clean,
                            "vin_in_xml": vin_in_xml or None,
                        },
                    )
                fa_res["vin_from_fa"] = raw_vin_from_fa or None
                fa_res["vin_hint"] = vin_hint_clean or None
                fa_res["vin_in_xml"] = vin_in_xml or None
                if raw_vin_from_fa:
                    fa_res["vin_source"] = "fa_stream"
                    fa_res["vin"] = vin_in_xml or raw_vin_from_fa
                    fa_res["vin_confirmed_in_xml"] = bool(vin_in_xml and vin_in_xml == raw_vin_from_fa)
                    if raw_xml.strip() and not fa_res["vin_confirmed_in_xml"]:
                        fa_res.setdefault("warnings", []).append(
                            f"FA stream VIN '{raw_vin_from_fa}' was not confirmed in serialized fa_xml header."
                        )
                elif vin_hint_clean:
                    if vin_in_xml == vin_hint_clean:
                        fa_res["vin"] = vin_hint_clean
                        fa_res["vin_source"] = "vin_hint_xml_header"
                        fa_res["vin_confirmed_in_xml"] = True
                    else:
                        fa_res["vin"] = vin_in_xml or None
                        fa_res["vin_source"] = "unconfirmed_hint"
                        fa_res["vin_confirmed_in_xml"] = False
                        fa_res.setdefault("warnings", []).append(
                            f"Provided vin_hint '{vin_hint_clean}' was not persisted in serialized fa_xml header."
                        )
                else:
                    fa_res["vin"] = vin_in_xml or None
                    fa_res["vin_source"] = "fa_xml" if vin_in_xml else "none"
                    fa_res["vin_confirmed_in_xml"] = bool(vin_in_xml)
            return _json(fa_res)
        if m == "detect_caf_for_swe":
            swe = swe_id or caf_id
            if not swe:
                return err_response("ERR_INVALID_INPUT", "swe_id (or caf_id) is required for mode='detect_caf_for_swe'")
            p = {"swe": swe}
            if ecu_addr:
                p["ecu_addr"] = ecu_addr
            if istep:
                p["istep"] = istep
            if btld:
                p["btld"] = btld
            return _json(esys_java.call("detect_caf_for_swe", p))
        if m == "fwl_to_ncd":
            if not fwl_paths:
                return err_response("ERR_INVALID_INPUT", "fwl_paths is required for mode='fwl_to_ncd'")
            if not fa_xml_path and (vin or "").strip():
                return err_response(
                    "ERR_INVALID_INPUT",
                    "Explicit 'vin' in mode='fwl_to_ncd' requires fa_xml_path (PSdZ CPS stamping requires FA XML).",
                )
            if fa_xml_path and len(fwl_paths) > 1:
                val_vin, vin_err_code, vin_err_msg, fa_had_vin = _validate_explicit_vin_against_fa(vin, fa_xml_path)
                if vin_err_code:
                    return err_response(vin_err_code, vin_err_msg or "VIN validation failed.")
                if val_vin and not fa_had_vin:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "Batch E-Sys CLI -fwl2Ncd cannot apply a standalone vin when fa_xml_path has no VIN; include the VIN in FA XML or convert a single FWL file.",
                    )
                out_dir = cfg.paths.exports_dir / f"ncd_from_fwl_{unique_tag()}"
                out_dir.mkdir(parents=True, exist_ok=True)
                fcfg = esys_cli.write_fwl2ncd_config(fa_path=fa_xml_path, ncd_dir=out_dir, fwl_files=fwl_paths)
                if use_server and not dry_run:
                    res = orch.execute_readonly(
                        owner="esys",
                        operation="esys_fwl2ncd",
                        use_esys_server=True,
                        fn=lambda: esys_cli.run_batch(["-fwl2Ncd", str(fcfg)], use_server=True, dry_run=False),
                    )
                else:
                    res = esys_cli.run_batch(["-fwl2Ncd", str(fcfg)], use_server=use_server, dry_run=dry_run)
                res["fwl2ncd_config"] = str(fcfg)
                res["ncd_dir"] = str(out_dir)
                if val_vin:
                    res["validated_vin"] = val_vin
                return _json(res)
            if len(fwl_paths) > 1:
                batch_items: list[dict[str, Any]] = []
                all_ok = True
                for idx_f, fp in enumerate(fwl_paths):
                    fwl_out_i = cfg.paths.exports_dir / (
                        format_esys_ncd_filename(Path(fp).name, tag=unique_tag()) or f"fwl_{idx_f}_{unique_tag()}.ncd"
                    )
                    p_i: dict[str, Any] = {
                        "fwl_file": fp,
                        "out_ncd_file": str(fwl_out_i),
                    }
                    r_i = esys_java.call("fwl_to_ncd", p_i)
                    _canonicalize_generated_ncd_file(r_i, fwl_out_i, src_filename_hint=fp)
                    if not r_i.get("ok"):
                        all_ok = False
                    batch_items.append(r_i)
                return _bounded({"ok": all_ok, "count": len(batch_items), "results": batch_items}, prefix="fwl_to_ncd")
            fwl_out_0 = cfg.paths.exports_dir / (
                format_esys_ncd_filename(Path(fwl_paths[0]).name, tag=unique_tag()) or f"fwl_{unique_tag()}.ncd"
            )
            p = {"fwl_file": fwl_paths[0], "out_ncd_file": str(fwl_out_0)}
            if fa_xml_path:
                val_vin, vin_err_code, vin_err_msg, _ = _validate_explicit_vin_against_fa(vin, fa_xml_path)
                if vin_err_code:
                    return err_response(vin_err_code, vin_err_msg or "VIN validation failed.")
                p["fa_file"] = fa_xml_path
                if val_vin:
                    p["vin"] = val_vin
                p["require_cps_update"] = bool(val_vin)
            fwl_res = esys_java.call("fwl_to_ncd", p)
            if fwl_res.get("ok") and (fwl_res.get("cps_warning") or fwl_res.get("cps_verified") is not True
                                      or fwl_res.get("vin_bound") is not True):
                fwl_res.update(draft_only=True, vin_bound=False, approved_for_vehicle_write=False)
                if p.get("vin"):
                    return err_response("ERR_INVALID_INPUT", "Explicit VIN update could not be confirmed.")
            _canonicalize_generated_ncd_file(fwl_res, fwl_out_0, src_filename_hint=fwl_paths[0])
            return _bounded(fwl_res, prefix="fwl_to_ncd")

        # mode == 'inspect' or 'decrypt'
        if not caf_id:
            return err_response("ERR_INVALID_INPUT", "caf_id is required for mode='inspect'/'decrypt'")
        eff_caf_target, resolved_short_meta = _resolve_short_caf_id(caf_id)
        cmd_name = "decrypt_caf" if m == "decrypt" else "inspect_caf"
        params: dict[str, Any] = {"target": eff_caf_target, "include_xml": include_xml or (m == "decrypt")}
        if did_filter:
            params["did_filter"] = did_filter
        res = esys_java.call(cmd_name, params)
        if resolved_short_meta and isinstance(res, dict):
            res.update(resolved_short_meta)

        if m == "decrypt" and res.get("xml"):
            out_xml = cfg.paths.exports_dir / f"cafd_{safe_filename_slug(eff_caf_target)}_{unique_tag()}.xml"
            atomic_write_text(out_xml, str(res["xml"]), encoding="utf-8")
            res["saved_xml_path"] = str(out_xml)
            if not include_xml:
                res["xml_length"] = len(str(res.pop("xml")))
            return _bounded(res, prefix="caf_decrypt")

        # Enrich trimmed PSdZData CAFDs with OpenCAFDMap BEFORE summary/query filtering so search works by real BMW names!
        if untrim and ocm_store.available and res.get("ok") and isinstance(res.get("datagroups"), list):
            ocm_store.enrich_caf_payload(eff_caf_target, res)

        # Paginate & filter `datagroups` to avoid flooding MCP with multi-MB BDC_BODY payloads
        resp_prefix = _paginate_and_filter_caf_datagroups(
            res,
            query=query,
            summary_only=summary_only,
            offset=offset,
            limit=limit,
            max_options_per_fn=max_options_per_fn,
            include_series_rules=include_series_rules,
        )
        return _bounded(res, prefix=resp_prefix)

    @mcp.tool(annotations=WRITE_LOCAL_DESTRUCTIVE_ANN)
    @wrap_tool_errors
    def esys_fdl_patch_ncd(
        caf_id: CafIdParam = "",
        patches: Annotated[
            list[dict[str, Any]] | None,
            Field(description="FDL patch dicts (did_hex/function_name/function_id, start/end/mask, value_hex/option_name)."),
        ] = None,
        preset: Annotated[str, Field(description="Curated F48 coding preset key to apply.")] = "",
        list_presets: Annotated[bool, Field(description="Return available coding presets and cheatsheet summary.")] = False,
        cheat_id: Annotated[str, Field(description="Single XML cheatsheet entry ID to apply.")] = "",
        cheat_ids: Annotated[list[str] | None, Field(description="Multiple XML cheatsheet IDs to merge and apply.")] = None,
        list_cheatsheets: Annotated[bool, Field(description="List available XML cheatsheet entries and files.")] = False,
        search_cheatsheets: Annotated[str, Field(description="Keyword query to search XML cheatsheets.")] = "",
        cheatsheet_series: Annotated[str, Field(description="Series filter or target series for XML cheatsheets.")] = "",
        save_cheatsheet: Annotated[bool, Field(description="Save patches or NCD diff as XML cheatsheet entry.")] = False,
        delete_cheat_id: Annotated[str, Field(description="XML cheatsheet entry ID to delete.")] = "",
        cheatsheet_description: Annotated[str, Field(description="Human-readable title/description for saved cheatsheet entry.")] = "",
        cheatsheet_ecu: Annotated[str, Field(description="ECU name filter or target ECU for cheatsheet.")] = "",
        cheatsheet_author: Annotated[str, Field(description="Author filter or author name for saved cheatsheet.")] = "",
        cheatsheet_file: Annotated[str, Field(description="Target XML filename under cheatsheets directory.")] = "ai_custom.xml",
        cheatsheet_overwrite: Annotated[bool, Field(description="Overwrite existing cheatsheet entry with same description.")] = False,
        cheatsheet_mode: Annotated[
            str, Field(description="Cheatsheet write mode: 'append', 'overwrite_entry', or 'overwrite_file'.")
        ] = "append",
        source_before_ncd_path: Annotated[str, Field(description="Baseline .ncd path for auto-diff cheatsheet creation.")] = "",
        did_filter: Annotated[str, Field(description="Hex DID filter when diffing NCDs for cheatsheet.")] = "",
        validate_with_psdz: Annotated[bool, Field(description="Validate saved cheatsheet coordinates against PSdZ CAFD.")] = True,
        generate_undo_cheatsheet: Annotated[
            bool | None, Field(description="Also save matching [UNDO] cheatsheet entry (None = auto).")
        ] = None,
        also_save_ocm_names: Annotated[
            bool, Field(description="Export discovered parameter names to OpenCAFDMap my_names.tsv.")
        ] = False,
        ocm_name_verified: Annotated[bool, Field(description="Mark exported OpenCAFDMap names as verified.")] = False,
        ocm_name_comment: Annotated[str, Field(description="Optional provenance comment for exported OpenCAFDMap names.")] = "",
        preview_only: Annotated[bool, Field(description="Compute before/after patch preview without saving output NCD.")] = False,
        ncd_file_path: NcdFilePathParam = "",
        fa_xml_path: FaXmlPathParam = "",
        fa_xml_for_cps: Annotated[str, Field(description="Optional FA XML path used to refresh NCD CPS header.")] = "",
        btld: BtldParam = "",
        svt_xml_path: SvtXmlPathParam = "",
        out_ncd_file: Annotated[str, Field(description="Optional output .ncd path under exports directory.")] = "",
        mode: Annotated[str, Field(description="Patching backend: 'auto', 'coding1', or 'fdl_xml'.")] = "auto",
        require_signed: Annotated[
            bool | None, Field(description="Require valid NCD signature on output (None = backend default).")
        ] = None,
        ecu_addr: Annotated[str, Field(description="Optional diagnostic hex address for BTLD selection.")] = "",
    ) -> str:
        """Offline FDL editor, re-signer & AI E-Sys XML Cheatsheet Suite PRO (`mode='auto'|'coding1'|'fdl_xml'`). Strictly offline local disk tool (NEVER touches or writes to a live vehicle): can write/overwrite local `.ncd` exports and create, overwrite, or delete local XML cheatsheet entries (`save_cheatsheet=True` with `cheatsheet_mode='append'|'overwrite_entry'|'overwrite_file'`, `delete_cheat_id='...'`) and optional local `names/my_names.tsv` entries (`also_save_ocm_names=True`). Supports patching parameters (`{function_name?, did_hex?, function_index?, start?, end?, mask?, option_name? | value_hex?}`), previewing BEFORE->AFTER changes (`preview_only=True`), applying curated F48 presets (`list_presets=True`), searching/filtering/applying community XML cheat sheets (`list_cheatsheets=True`, `search_cheatsheets='...'`, `cheatsheet_series='...'`, `cheatsheet_author='...'`, `cheat_id='...'`, `cheat_ids=[...]`), and auto-reverse-engineering cheat codes from `source_before_ncd_path` vs `ncd_file_path` / `ncd_file_path` vs `fa_xml_path` with `[UNDO]` generation."""
        cs_catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
        if save_cheatsheet:
            try:
                cs_catalog._resolve_safe_xml_path(cheatsheet_file)
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            # Strict also for offline drafts: offsets decoded with a guessed version must not enter an unversioned entry
            eff_psdz_caf, save_caf_meta = _resolve_short_caf_id(caf_id, strict=True) if caf_id else ("", {})
            eff_save_patches = [dict(p) if isinstance(p, dict) else p for p in (patches or [])]
            undo_patches: list[dict[str, Any]] = []
            diff_skipped: list[str] = []
            created_from_diff = False
            save_ocm_resolutions: list[dict[str, Any]] = []
            caf_struct_for_ocm: dict[str, Any] | None = None

            # A15: Never silently skip requested PSdZ XML validation when caf_id is unresolved or ambiguous
            if validate_with_psdz:
                unres_err = _check_psdz_caf_validation_resolved(caf_id, eff_psdz_caf, save_caf_meta)
                if unres_err is not None:
                    return unres_err

            # Mode A: Auto-reverse-engineer cheat code directly from real PSdZ NCD-vs-NCD or NCD-vs-FA diff!
            if not eff_save_patches and (source_before_ncd_path or (ncd_file_path and fa_xml_path)):
                unresolved_err = _caf_version_unresolved_error(caf_id, save_caf_meta)
                if unresolved_err is not None:
                    return unresolved_err
                eff_save_patches, undo_patches, diff_skipped, caf_struct_for_ocm, diff_err = (
                    _build_cheatsheet_patches_from_diff(
                        esys_java,
                        ocm_store,
                        eff_psdz_caf=eff_psdz_caf,
                        source_before_ncd_path=source_before_ncd_path,
                        ncd_file_path=ncd_file_path,
                        fa_xml_path=fa_xml_path,
                        did_filter=did_filter,
                    )
                )
                if diff_err is not None:
                    return diff_err
                created_from_diff = True

            # P1-01/P1-04/P1-05/P1-06: strict MCP-boundary validation & normalization BEFORE OpenCAFDMap / PSdZ
            if eff_save_patches:
                eff_save_patches, save_in_errs = validate_and_normalize_patch_inputs(eff_save_patches)
                if save_in_errs:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        "; ".join(save_in_errs),
                        extra={"validation_errors": save_in_errs},
                    )

            # Preserve explicit option_names before symbolic OpenCAFDMap resolution (for optional OCM export)
            orig_opt_names: list[str] = [
                str(p.get("option_name") or "").strip() if isinstance(p, dict) else ""
                for p in eff_save_patches
            ]

            # Resolve symbolic OpenCAFDMap function_name / option_name BEFORE PSdZ validation on trimmed CAFDs
            if ocm_store.available and eff_save_patches and ".caf." in eff_psdz_caf.lower():
                needs_sym_save = any(
                    isinstance(rp, dict)
                    and (
                        (bool(rp.get("function_name")) and (rp.get("start") is None or not (rp.get("did_hex") or rp.get("group") or rp.get("did") or rp.get("group_id") or rp.get("storage_did"))))
                        or (bool(rp.get("option_name")) and not str(rp.get("value_hex") or "").strip())
                    )
                    for rp in eff_save_patches
                )
                if needs_sym_save:
                    ocm_struct_save = _get_ocm_caf_struct(eff_psdz_caf)
                    if ocm_struct_save is not None:
                        caf_struct_for_ocm = ocm_struct_save
                        eff_save_patches, save_ocm_resolutions, save_ocm_errs = ocm_store.resolve_symbolic_patches(
                            eff_psdz_caf,
                            eff_save_patches,
                            ocm_struct_save,
                            allow_unverified=True,
                            preserve_function_name=True,
                        )
                        if save_ocm_errs:
                            return err_response(
                                "ERR_AMBIGUOUS_PATCH",
                                "; ".join(save_ocm_errs),
                                extra={"opencafdmap_errors": save_ocm_errs, "caf_id": eff_psdz_caf},
                            )

            # Mode B: Validate & auto-enrich patches against real PSdZ CAFD + OpenCAFDMap untrimmed names
            psdz_validated = False
            if validate_with_psdz and eff_save_patches and ".caf." in eff_psdz_caf.lower():
                eff_save_patches, psdz_caf_struct, psdz_val_err = _validate_cheatsheet_patches_with_psdz(
                    esys_java,
                    ocm_store,
                    eff_psdz_caf=eff_psdz_caf,
                    eff_save_patches=eff_save_patches,
                    allow_trimmed_option_label=bool(also_save_ocm_names),
                )
                if psdz_caf_struct is not None:
                    caf_struct_for_ocm = psdz_caf_struct
                if psdz_val_err is not None:
                    return psdz_val_err
                if caf_struct_for_ocm is not None:
                    # #11: Enforce simultaneous selector constraints on cheatsheet save too
                    save_sel_errs: list[str] = []
                    eff_save_patches = resolve_patches_against_caf_struct(
                        eff_save_patches, caf_struct_for_ocm, errors=save_sel_errs
                    )
                    if save_sel_errs:
                        return err_response(
                            "ERR_INVALID_INPUT",
                            "; ".join(save_sel_errs),
                            extra={"validation_errors": save_sel_errs, "caf_id": eff_psdz_caf},
                        )
                psdz_validated = True

            # Optional: derive [UNDO] before-values for manual patches if a baseline NCD or FA was provided
            want_undo = (created_from_diff if generate_undo_cheatsheet is None else bool(generate_undo_cheatsheet))
            auto_undo_partial_reason = ""
            if want_undo and not undo_patches:
                if generate_undo_cheatsheet is True and not (ncd_file_path or fa_xml_path):
                    return err_response(
                        "ERR_UNDO_GENERATION_FAILED",
                        "Requested generate_undo_cheatsheet=True requires a baseline ncd_file_path or fa_xml_path (or source_before_ncd_path diff) to derive initial before_hex values.",
                    )
                if generate_undo_cheatsheet is True and ".caf." not in eff_psdz_caf.lower():
                    return err_response(
                        "ERR_UNDO_GENERATION_FAILED",
                        f"Requested generate_undo_cheatsheet=True requires a resolved versioned CAFD ID to derive initial before_hex values (got '{caf_id}').",
                    )
            if want_undo and not undo_patches and (ncd_file_path or fa_xml_path) and ".caf." in eff_psdz_caf.lower():
                undo_patches, auto_undo_partial_reason, undo_probe_err = _derive_undo_patches_via_probe(
                    esys_java,
                    cfg.paths.exports_dir,
                    eff_psdz_caf=eff_psdz_caf,
                    eff_save_patches=eff_save_patches,
                    ncd_file_path=ncd_file_path,
                    fa_xml_path=fa_xml_path,
                    generate_undo_cheatsheet=generate_undo_cheatsheet,
                )
                if undo_probe_err is not None:
                    return undo_probe_err

            # A16 + P1-09 + #16: Verify coordinate-complete initial values AND full block restoration without conflicts for UNDO
            undo_complete = False
            missing_undo_coords: list[str] = []
            undo_restore_errs: list[str] = []
            undo_restore_conflicts: list[dict[str, Any]] = []
            undo_verify_details: dict[str, Any] = {}
            if want_undo:
                undo_complete, missing_undo_coords = verify_undo_patches_complete(eff_save_patches, undo_patches)
                if not undo_complete:
                    if generate_undo_cheatsheet is True:
                        return err_response(
                            "ERR_UNDO_GENERATION_FAILED",
                            f"Requested generate_undo_cheatsheet=True has incomplete initial before_hex values; missing coordinates: {missing_undo_coords}.",
                            extra={"missing_undo_coordinates": missing_undo_coords},
                        )
                    auto_undo_partial_reason = auto_undo_partial_reason or "incomplete_missing_initial_values"
                else:
                    restore_ok, undo_restore_errs, undo_restore_conflicts = verify_undo_restores_block(
                        eff_save_patches,
                        undo_patches,
                        caf_struct=caf_struct_for_ocm,
                        details_out=undo_verify_details,
                    )
                    if not restore_ok:
                        undo_complete = False
                        if generate_undo_cheatsheet is True:
                            return err_response(
                                "ERR_UNDO_GENERATION_FAILED",
                                "Requested generate_undo_cheatsheet=True failed UNDO conflict/block-restoration check: "
                                + "; ".join(undo_restore_errs),
                                extra={
                                    "undo_errors": undo_restore_errs,
                                    "undo_conflicts": undo_restore_conflicts,
                                    "undo_verification": undo_verify_details,
                                },
                            )
                        auto_undo_partial_reason = "undo_conflict_or_restore_failed"

            eff_author = (cheatsheet_author or "").strip() or "AI-Bridge"
            cs_mode_norm = (cheatsheet_mode or "append").strip().lower()
            undo_desc = f"[UNDO] {cheatsheet_description.strip()}"
            undo_mode = "overwrite_entry" if (cheatsheet_overwrite or cs_mode_norm in ("overwrite_entry", "overwrite_file")) else "append"
            entries_to_write: list[dict[str, Any]] = [{
                "role": "primary",
                "description": cheatsheet_description,
                "patches": eff_save_patches,
                "mode": cs_mode_norm,
                "overwrite": cheatsheet_overwrite,
            }]
            if want_undo and undo_complete and undo_patches:
                entries_to_write.append({
                    "role": "undo",
                    "description": undo_desc,
                    "patches": undo_patches,
                    "mode": undo_mode,
                    "overwrite": (undo_mode == "overwrite_entry"),
                })

            # P1-08: After successful PSdZ validation, persist the FULL validated eff_psdz_caf (with version)
            # in primary XML, UNDO XML, and collision-retry XML writes; preserve explicit offline draft mode.
            xml_save_caf_id = eff_psdz_caf if (psdz_validated and ".caf." in eff_psdz_caf.lower()) else caf_id

            auto_undo_collision_err = ""
            try:
                saved_batch = save_cheatsheet_entries_atomic(
                    cs_catalog,
                    caf_id=xml_save_caf_id,
                    entries_spec=entries_to_write,
                    ecu_name=cheatsheet_ecu,
                    series=cheatsheet_series,
                    author=eff_author,
                    filename=cheatsheet_file,
                    file_mode=cs_mode_norm,
                )
            except FileExistsError as exc:
                if generate_undo_cheatsheet is None and len(entries_to_write) == 2 and undo_desc.lower() in str(exc).lower():
                    auto_undo_collision_err = str(exc)
                    auto_undo_partial_reason = "undo_collision"
                    try:
                        saved_batch = save_cheatsheet_entries_atomic(
                            cs_catalog,
                            caf_id=xml_save_caf_id,
                            entries_spec=[entries_to_write[0]],
                            ecu_name=cheatsheet_ecu,
                            series=cheatsheet_series,
                            author=eff_author,
                            filename=cheatsheet_file,
                            file_mode=cs_mode_norm,
                        )
                    except FileExistsError as exc2:
                        return err_response("ERR_ALREADY_EXISTS", str(exc2))
                    except ValueError as exc2:
                        return err_response("ERR_INVALID_INPUT", str(exc2))
                    except (OSError, RuntimeError) as exc2:
                        return err_response("ERR_WRITE_FAILED", f"Atomic cheatsheet XML save failed: {exc2}")
                else:
                    return err_response("ERR_ALREADY_EXISTS", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            except (OSError, RuntimeError) as exc:
                return err_response("ERR_WRITE_FAILED", f"Atomic cheatsheet XML save failed (existing XML unchanged): {exc}")

            saved = dict(saved_batch[0])
            saved.pop("role", None)
            saved["created_from_diff"] = created_from_diff
            saved["psdz_validated"] = psdz_validated
            saved["offline_draft"] = not psdz_validated
            saved["validation_status"] = "psdz_validated" if psdz_validated else "offline_unvalidated_draft"
            if save_caf_meta:
                for mk in (
                    "resolved_from_short_id",
                    "resolved_caf_id",
                    "caf_version_basis",
                    "unresolved_reason",
                    "available_versions_count",
                    "available_versions",
                ):
                    if mk in save_caf_meta:
                        saved[mk] = save_caf_meta[mk]
            if save_ocm_resolutions:
                saved["opencafdmap_resolutions"] = save_ocm_resolutions
            if diff_skipped:
                saved["diff_skipped"] = diff_skipped

            if len(saved_batch) == 2:
                undo_saved = saved_batch[1]
                saved["undo_cheat_id"] = undo_saved["cheat_id"]
                saved["undo_entry"] = undo_saved["entry"]
                saved["undo_generated"] = True
                saved["undo_status"] = undo_saved["action"]
                saved["undo_verified_against_baseline"] = bool(
                    undo_verify_details.get("undo_verified_against_baseline", False)
                )
                saved["undo_verification_status"] = str(
                    undo_verify_details.get("verification_status") or "structural_consistency_only"
                )
                saved["partial"] = False
            elif want_undo:
                saved["undo_generated"] = False
                saved["undo_verified_against_baseline"] = False
                if undo_verify_details.get("verification_status"):
                    saved["undo_verification_status"] = str(undo_verify_details["verification_status"])
                saved["partial"] = True
                saved["undo_status"] = auto_undo_partial_reason or "not_generated"
                if missing_undo_coords:
                    saved["undo_missing_coordinates"] = missing_undo_coords
                saved.setdefault("warnings", []).append(
                    auto_undo_collision_err
                    or f"Auto-UNDO cheat code '{undo_desc}' could not be generated ({saved['undo_status']}); primary cheatsheet was saved (partial result)."
                )

            if saved.get("stale_undo_cheat_ids"):
                saved.setdefault("warnings", []).append(
                    f"Existing '{undo_desc}' does not undo this entry version and is marked stale: {saved['stale_undo_cheat_ids']}. "
                    "Regenerate it (generate_undo_cheatsheet=True) or delete it by cheat_id."
                )

            # Optionally persist newly discovered parameter/option names into OpenCAFDMap `names/my_names.tsv`
            if also_save_ocm_names and ocm_store.available:
                _export_cheatsheet_names_to_ocm(
                    ocm_store,
                    eff_psdz_caf=eff_psdz_caf,
                    caf_id=caf_id,
                    eff_save_patches=eff_save_patches,
                    orig_opt_names=orig_opt_names,
                    caf_struct_for_ocm=caf_struct_for_ocm,
                    cheatsheet_file=cheatsheet_file,
                    cheatsheet_description=cheatsheet_description,
                    ocm_name_comment=ocm_name_comment,
                    ocm_name_verified=ocm_name_verified,
                    saved=saved,
                )

            # Refresh OpenCAFDMap cache so bidirectional XML cheat-sheet fallback & my_names.tsv are live immediately
            if ocm_store.available:
                try:
                    ocm_store.reload(eff_psdz_caf or caf_id)
                except (OSError, ValueError, RuntimeError) as reload_exc:
                    saved["ocm_reload_error"] = str(reload_exc)
                    saved["partial"] = True
                    saved.setdefault("warnings", []).append(
                        f"OpenCAFDMap cache reload failed (cheatsheet entry saved): {reload_exc}"
                    )

            try:
                safety.write_audit(
                    "esys_cheatsheet_save",
                    {
                        "cheat_id": saved.get("cheat_id"),
                        "undo_cheat_id": saved.get("undo_cheat_id"),
                        "file": saved.get("file"),
                        "caf_id": caf_id,
                        "created_from_diff": created_from_diff,
                        "psdz_validated": psdz_validated,
                        "ocm_names_saved_count": len(saved.get("ocm_names_saved") or []),
                        "ok": True,
                    },
                )
            except (OSError, RuntimeError, ValueError) as audit_exc:
                saved["audit_error"] = str(audit_exc)
                saved["audit_warning"] = f"Audit log write failed (cheatsheet entry saved): {audit_exc}"
                saved["partial"] = True
            return _json(saved)
        if delete_cheat_id and delete_cheat_id.strip():
            try:
                deleted = cs_catalog.delete_entry(delete_cheat_id.strip())
            except KeyError as exc:
                return err_response("ERR_NOT_FOUND", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if ocm_store.available:
                try:
                    ocm_store.reload()
                except (OSError, ValueError, RuntimeError) as reload_exc:
                    deleted["ocm_reload_error"] = str(reload_exc)
                    deleted["partial"] = True
                    deleted.setdefault("warnings", []).append(
                        f"OpenCAFDMap cache reload failed (cheatsheet entry deleted): {reload_exc}"
                    )
            try:
                safety.write_audit("esys_cheatsheet_delete", {"cheat_id": delete_cheat_id.strip(), "ok": True})
            except (OSError, RuntimeError, ValueError) as audit_exc:
                deleted["audit_error"] = str(audit_exc)
                deleted["audit_warning"] = f"Audit log write failed (cheatsheet entry deleted): {audit_exc}"
                deleted["partial"] = True
            return _json(deleted)
        has_apply_targets = bool((cheat_id and cheat_id.strip()) or (cheat_ids and any(str(c).strip() for c in cheat_ids)) or patches or preset)
        if (
            list_cheatsheets
            or (search_cheatsheets and search_cheatsheets.strip())
            or (
                (
                    (cheatsheet_series and cheatsheet_series.strip())
                    or (cheatsheet_author and cheatsheet_author.strip())
                    or (cheatsheet_ecu and cheatsheet_ecu.strip())
                )
                and not has_apply_targets
            )
        ):
            has_cs_filter = bool(search_cheatsheets or caf_id or cheatsheet_series or cheatsheet_ecu or cheatsheet_author)
            return _bounded(
                cs_catalog.search(
                    query=search_cheatsheets,
                    caf_id=caf_id,
                    series=cheatsheet_series,
                    ecu=cheatsheet_ecu,
                    author=cheatsheet_author,
                    limit=60,
                    include_files=not has_cs_filter,
                    include_patches=True,
                ),
                prefix="cheatsheets_search",
            )
        if list_presets:
            cs_summary = cs_catalog.search(limit=1)
            return _json({
                "ok": True,
                "count": len(F48_CODING_PRESETS),
                "presets": F48_CODING_PRESETS,
                "cheatsheets_dir": cs_summary["cheatsheets_dir"],
                "cheatsheets_files": cs_summary["files"],
                "cheatsheets_total_entries": cs_summary["total_entries"],
            })

        manual_patches = list(patches or [])
        eff_patches: list[dict[str, Any]] = []
        patch_sources: list[str] = []

        req_cheat_ids: list[str] = []
        if cheat_id and cheat_id.strip():
            req_cheat_ids.append(cheat_id.strip())
        for cid_item in (cheat_ids or []):
            s_cid = str(cid_item or "").strip()
            if s_cid and s_cid not in req_cheat_ids:
                req_cheat_ids.append(s_cid)

        cheat_entries = []
        if req_cheat_ids:
            for cid_item in req_cheat_ids:
                ce = cs_catalog.get(cid_item)
                if ce is None:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Unknown cheat_id '{cid_item}'. Call esys_fdl_patch_ncd(list_cheatsheets=True) or search_cheatsheets='...' to browse loaded XML cheat sheets in {cfg.paths.cheatsheets_dir}.",
                    )
                if not caf_id:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"caf_id is required when applying cheat_id '{ce.cheat_id}' (expected CAFD prefix {ce.cafd_id}, e.g. 'cafd_{ce.cafd_id.lower()}.caf.xxx_xxx_xxx').",
                    )
                if ce.incomplete:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Cheat code '{ce.cheat_id}' is marked incomplete ({ce.skipped_functions} skipped/invalid <function> element(s)) and cannot be applied automatically.",
                    )
                if ce.undo_state == "stale":
                    return err_response(
                        "ERR_STALE_UNDO",
                        f"Cheat code '{ce.cheat_id}' ('{ce.description}') does not undo any current entry: the entry it was "
                        "made for was replaced, deleted or never paired with it.",
                        remediation="Regenerate the UNDO, or pass the listed patches explicitly if you still want these exact values.",
                        extra={"cheat_id": ce.cheat_id, "undo_state": ce.undo_state, "patches": [p.to_worker_dict() for p in ce.patches]},
                    )
                caf_mismatch = verify_cheatsheet_cafd_match(ce, caf_id)
                if caf_mismatch:
                    return err_response("ERR_CAFD_MISMATCH", caf_mismatch)
                cheat_entries.append(ce)
            merged_cs_patches, cs_conflicts = merge_cheatsheet_entries(cheat_entries)
            if cs_conflicts:
                return err_response(
                    "ERR_CHEATSHEET_CONFLICT",
                    f"Selected cheat codes conflict on {len(cs_conflicts)} overlapping byte/bit target(s); resolve the conflicting selection before applying.",
                    extra={"conflicts": cs_conflicts, "selected_cheat_ids": [e.cheat_id for e in cheat_entries]},
                )
            cs_origin_by_sig: dict[str, str] = {}
            for ce in cheat_entries:
                for cp in ce.patches:
                    cs_origin_by_sig.setdefault(json.dumps(cp.to_worker_dict(), sort_keys=True), f"cheatsheet:{ce.cheat_id}")
            for mp in merged_cs_patches:
                eff_patches.append(dict(mp))
                patch_sources.append(cs_origin_by_sig.get(json.dumps(mp, sort_keys=True), f"cheatsheet:{cheat_entries[0].cheat_id}"))

        preset_info = None
        if preset:
            p_key = preset.strip().lower()
            preset_info = F48_CODING_PRESETS.get(p_key)
            if not preset_info:
                return err_response("ERR_INVALID_INPUT", f"Unknown coding preset '{preset}'. Available: {sorted(F48_CODING_PRESETS)}")
            # P1-07: Check canonical CAFD family against preset cafd_prefix BEFORE merging preset patches
            if not caf_id or not str(caf_id).strip():
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"caf_id is required when applying preset '{p_key}' (expected CAFD family {preset_info.get('cafd_prefix')}).",
                )
            preset_caf_mismatch = verify_preset_cafd_match(p_key, preset_info, caf_id)
            if preset_caf_mismatch:
                return err_response("ERR_CAFD_MISMATCH", preset_caf_mismatch)
            for idx_pr, pr_p in enumerate(preset_info["patches"]):
                eff_patches.append(dict(pr_p))
                patch_sources.append(f"preset:{p_key}[{idx_pr}]")

        for idx_mp, mp_item in enumerate(manual_patches):
            eff_patches.append(dict(mp_item) if isinstance(mp_item, dict) else mp_item)
            patch_sources.append(f"manual[{idx_mp}]")

        if not caf_id:
            return err_response("ERR_INVALID_INPUT", "caf_id is required (pass exact CAFD from SVT, e.g. 'cafd_000017be.caf.062_010_112').")
        resolved_patch_caf, patch_caf_meta = _resolve_short_caf_id(caf_id, strict=True)
        unresolved_err = _caf_version_unresolved_error(caf_id, patch_caf_meta)
        if unresolved_err is not None:
            return unresolved_err
        caf_id = resolved_patch_caf
        if not eff_patches:
            return err_response("ERR_INVALID_INPUT", "Provide `patches` list, `preset`, `cheat_id`, or `cheat_ids` (or pass list_presets=True / list_cheatsheets=True).")
        if not ncd_file_path and not fa_xml_path:
            return err_response("ERR_INVALID_INPUT", "Provide base `ncd_file_path` (from live backup) OR `fa_xml_path` (to generate factory base NCD).")

        # P1-01/P1-04/P1-05/P1-06: Strict MCP-boundary validation & alias/mask canonicalization BEFORE OpenCAFDMap / conflict merging
        eff_patches, input_val_errs = validate_and_normalize_patch_inputs(eff_patches)
        if input_val_errs:
            return err_response(
                "ERR_INVALID_INPUT",
                "; ".join(input_val_errs),
                extra={"validation_errors": input_val_errs, "caf_id": caf_id},
            )

        # Auto-resolve symbolic function_name / option_name on trimmed CAFDs via OpenCAFDMap (fail-closed on ambiguity)
        ocm_resolutions: list[dict[str, Any]] = []
        ocm_caf_struct: dict[str, Any] | None = None
        needs_symbolic_ocm = any(
            isinstance(rp, dict)
            and (
                (bool(rp.get("function_name")) and (rp.get("start") is None or not rp.get("did_hex")))
                or (bool(rp.get("option_name")) and not str(rp.get("value_hex") or "").strip())
            )
            for rp in eff_patches
        )
        if ocm_store.available:
            ocm_caf_struct = _get_ocm_caf_struct(caf_id)
            if needs_symbolic_ocm and ocm_caf_struct is not None:
                eff_patches, ocm_resolutions, ocm_errs = ocm_store.resolve_symbolic_patches(caf_id, eff_patches, ocm_caf_struct)
                if ocm_errs:
                    return err_response(
                        "ERR_AMBIGUOUS_PATCH",
                        "; ".join(ocm_errs),
                        extra={"opencafdmap_errors": ocm_errs, "caf_id": caf_id},
                    )

        # A05 + P1-02 + P1-03: Always resolve against exact PSdZ CAFD (even when full coordinates are supplied)
        # so coding_schema, ncd_data_type, memory_layout, group length, and option_name vs value_hex are verified.
        caf_struct_for_conflict = ocm_caf_struct
        if caf_struct_for_conflict is None:
            try:
                insp_c = esys_java.call("inspect_caf", {"target": caf_id}, timeout_s=60.0)
                if isinstance(insp_c, dict) and insp_c.get("ok"):
                    caf_struct_for_conflict = insp_c
            except Exception:
                caf_struct_for_conflict = None
        if caf_struct_for_conflict is not None:
            resolve_errs: list[str] = []
            eff_patches = resolve_patches_against_caf_struct(eff_patches, caf_struct_for_conflict, errors=resolve_errs)
            if resolve_errs:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "; ".join(resolve_errs),
                    extra={"validation_errors": resolve_errs, "caf_id": caf_id},
                )

        try:
            eff_patches, patch_conflicts = detect_and_merge_patch_conflicts(
                eff_patches,
                sources=patch_sources,
                caf_struct=caf_struct_for_conflict,
            )
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc), extra={"caf_id": caf_id})
        if patch_conflicts:
            return err_response(
                "ERR_PATCH_CONFLICT",
                f"Combined FDL patches conflict on {len(patch_conflicts)} overlapping bit target(s); resolve conflicting entries before previewing or writing NCD.",
                extra={"conflicts": patch_conflicts, "caf_id": caf_id, "preview_only": preview_only},
            )

        if preview_only:
            out_path = str(cfg.paths.exports_dir / f"_preview_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
        elif out_ncd_file:
            try:
                out_path = str(_resolve_safe_export_path(out_ncd_file, cfg.paths.exports_dir, allowed_exts={".ncd"}))
            except ValueError as ve:
                return err_response("ERR_INVALID_INPUT", str(ve))
        else:
            esys_out_name = (
                format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
                or (
                    format_esys_ncd_filename(Path(ncd_file_path).name, btld=btld, tag=unique_tag())
                    if ncd_file_path
                    else None
                )
            )
            out_path = str(
                cfg.paths.exports_dir
                / (esys_out_name or f"patched_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            )
        # #18: Reject out_ncd_file resolving to the same path as input ncd_file_path (case-insensitive on Windows)
        if not preview_only and ncd_file_path:
            try:
                in_norm_p = os.path.normcase(str(Path(ncd_file_path).resolve()))
                out_norm_p = os.path.normcase(str(Path(out_path).resolve()))
            except OSError:
                in_norm_p = os.path.normcase(str(Path(ncd_file_path)))
                out_norm_p = os.path.normcase(str(Path(out_path)))
            if in_norm_p == out_norm_p:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"out_ncd_file ('{out_path}') resolves to the same path as input ncd_file_path ('{ncd_file_path}'); "
                    "refusing in-place NCD overwrite.",
                    extra={"caf_id": caf_id},
                )
        Path(out_path).parent.mkdir(parents=True, exist_ok=True)
        req: dict[str, Any] = {
            "caf": caf_id,
            "patches": eff_patches,
            "out_ncd_file": out_path,
        }
        if ncd_file_path:
            req["ncd_file"] = ncd_file_path
        if fa_xml_path:
            req["fa_file"] = fa_xml_path
        if fa_xml_for_cps:
            req["fa_file_for_cps"] = fa_xml_for_cps
        elif fa_xml_path:
            req["fa_file_for_cps"] = fa_xml_path
            # Implicit FA-derived CPS refresh must not fail ~91% of ECE/RoW Coding 2/3 BMWs whose
            # non-NHTSA VIN check digit is rejected by PSdZ Header.setVIN (existing NCD keeps its authentic CPS).
            req["require_cps_update"] = False
        if btld:
            req["btld"] = btld
        if svt_xml_path:
            req["svt_file"] = svt_xml_path
        if ecu_addr:
            normalized_addr = normalize_ecu_hex(ecu_addr)
            if not normalized_addr:
                return err_response("ERR_INVALID_INPUT", "ecu_addr must be a one-byte hexadecimal address.")
            req["ecu_addr"] = normalized_addr
        if require_signed is not None:
            req["require_signed"] = bool(require_signed)
        elif preview_only:
            req["require_signed"] = False

        m = (mode or "auto").strip().lower()
        if m not in ("auto", "coding1", "fdl_xml"):
            return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: 'auto', 'coding1', 'fdl_xml'.")
        try:
            if m == "fdl_xml":
                res = esys_java.call("patch_fdl", req, timeout_s=120.0)
            else:
                res = esys_java.call("patch_ncd", req, timeout_s=120.0)
                if m == "auto" and patch_ncd_needs_fdl_backend(res):
                    res = esys_java.call("patch_fdl", req, timeout_s=120.0)
                    res["fallback_from"] = "patch_ncd"
        finally:
            if preview_only:
                Path(out_path).unlink(missing_ok=True)

        if not preview_only and not out_ncd_file:
            renamed_out = _canonicalize_generated_ncd_file(
                res, Path(out_path), caf_id_fallback=caf_id, btld=btld, prefer_res_btld=True
            )
            if renamed_out:
                out_path = renamed_out

        if patch_caf_meta.get("resolved_from_short_id"):
            res.update(patch_caf_meta)
        if ocm_resolutions:
            res["opencafdmap_resolutions"] = ocm_resolutions
        if ocm_store.available and res.get("ok") and isinstance(res.get("applied_patches"), list) and res["applied_patches"]:
            # Enrich applied_patches with OpenCAFDMap human-readable names & option labels
            ocm_store.enrich_diff_result(caf_id, {"ok": True, "diffs": res["applied_patches"]}, caf_structure=ocm_caf_struct)
            for ap in res["applied_patches"]:
                if isinstance(ap, dict) and ap.get("name") and (not ap.get("function") or str(ap.get("function")).strip() == "."):
                    ap["function"] = ap["name"]
        if preview_only:
            res["preview_only"] = True
            res["out_ncd_file"] = None
            res["review_changes"] = _build_preview_review_rows(res.get("applied_patches") or [])
        if preset_info:
            res["preset_used"] = preset.strip().lower()
            res["preset_meta"] = {"ecu": preset_info["ecu"], "diag_hex": preset_info["diag_hex"], "description": preset_info["description"]}
            if not res.get("ok") and preset_info.get("requires_untrimmed_cafd") and "not found" in str(res.get("error") or "").lower():
                res["trimmed_cafd_hint"] = (
                    "Preset uses symbolic FDL names which require an untrimmed CAFD. Installed PSdZData 4.62.12 CAFDs are trimmed "
                    "(dotted '.' placeholder names); inspect the CAFD via esys_cafd_inspect_search and pass explicit "
                    "did_hex + start + end + mask + value_hex patches (or an E-Sys XML cheatsheet with hex values) instead."
                )
        if cheat_entries:
            res["cheatsheets_used"] = [e.cheat_id for e in cheat_entries]
            res["cheatsheet_used"] = cheat_entries[0].cheat_id
            res["cheatsheet_meta"] = (
                cheat_entries[0].to_summary_dict(include_patches=False)
                if len(cheat_entries) == 1
                else [e.to_summary_dict(include_patches=False) for e in cheat_entries]
            )
            if not res.get("ok") and any(not e.trimmed_cafd_ready for e in cheat_entries) and "not found" in str(res.get("error") or "").lower():
                res["trimmed_cafd_hint"] = (
                    "One or more selected XML cheatsheet entries use symbolic option names (e.g. 'aktiv'/'nicht_aktiv') which require an untrimmed CAFD. "
                    "Replace the option name with raw hex (e.g. '01'/'00' or 'werte=01') in the XML or pass explicit value_hex patches."
                )
        try:
            safety.write_audit(
                "esys_fdl_patch_ncd",
                {
                    "caf_id": caf_id,
                    "mode": m,
                    "preset": preset,
                    "cheat_id": cheat_id,
                    "cheat_ids": req_cheat_ids,
                    "preview_only": preview_only,
                    "out_ncd_file": None if preview_only else out_path,
                    "ok": res.get("ok"),
                },
            )
        except (OSError, RuntimeError, ValueError) as audit_exc:
            res["audit_error"] = str(audit_exc)
            res["audit_warning"] = f"Audit log write failed (NCD patch result preserved): {audit_exc}"
            res["partial"] = True
        return _bounded(res, prefix="patch_ncd")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_diff_compare(
        mode: Annotated[
            str, Field(description="Comparison mode: ncd_vs_ncd, ncd_vs_fa, fa_vs_fa, svt_vs_svt, or inspect_tal.")
        ],
        caf_id: CafIdParam = "",
        ncd_file_a: Annotated[str, Field(description="Path to first (baseline) .ncd file.")] = "",
        ncd_file_b: Annotated[str, Field(description="Path to second (target) .ncd file.")] = "",
        fa_file_a: Annotated[str, Field(description="Path to first FA XML file.")] = "",
        fa_file_b: Annotated[str, Field(description="Path to second FA XML file.")] = "",
        svt_file_a: Annotated[str, Field(description="Path to first (baseline) SVT XML file.")] = "",
        svt_file_b: Annotated[str, Field(description="Path to second (target) SVT XML file.")] = "",
        tal_file: Annotated[str, Field(description="Path to TAL XML file for inspect_tal mode.")] = "",
        did_filter: Annotated[str, Field(description="Optional hex DID filter for NCD comparison.")] = "",
    ) -> str:
        """Unified offline PSdZ semantic comparison & inspection engine: `ncd_vs_ncd`, `ncd_vs_fa`, `fa_vs_fa` (with English/German SALAPA decode), `svt_vs_svt` (grouped by process class + removed ECUs), or `inspect_tal` (full per-ECU action & DME 0x12 safety breakdown)."""
        m = mode.strip().lower()
        if m in ("ncd_vs_ncd", "ncd_vs_fa"):
            if not caf_id or not ncd_file_a:
                return err_response("ERR_INVALID_INPUT", f"caf_id and ncd_file_a are required for mode='{m}'")
            eff_caf_d, caf_d_meta = _resolve_short_caf_id(caf_id)
            p: dict[str, Any] = {"caf": eff_caf_d, "ncd_file_a": ncd_file_a}
            if m == "ncd_vs_ncd":
                if not ncd_file_b:
                    return err_response("ERR_INVALID_INPUT", "ncd_file_b is required for mode='ncd_vs_ncd'")
                p["ncd_file_b"] = ncd_file_b
            else:
                fb = fa_file_b or fa_file_a
                if not fb:
                    return err_response("ERR_INVALID_INPUT", "fa_file_b (or fa_file_a) is required for mode='ncd_vs_fa'")
                p["fa_file_b"] = fb
            if did_filter:
                p["did_filter"] = did_filter
            diff_res = esys_java.call("diff_ncd", p)
            if caf_d_meta and isinstance(diff_res, dict):
                diff_res.update(caf_d_meta)
            if ocm_store.available and diff_res.get("ok") and diff_res.get("diffs"):
                _enrich_diff_with_ocm(esys_java, ocm_store, eff_caf_d, diff_res, did_filter=did_filter)
            _annotate_diff_equality_metadata(diff_res, did_filter=did_filter)
            return _bounded_ro(diff_res, prefix="diff_ncd")

        if m == "fa_vs_fa":
            if not (fa_file_a or "").strip() or not (fa_file_b or "").strip():
                return err_response("ERR_INVALID_INPUT", "Both fa_file_a and fa_file_b are required for mode='fa_vs_fa'")
            p = {"fa_file": fa_file_a, "fa_file_b": fa_file_b}
            fa_res = esys_java.call("decode_fa_fp", p)
            if fa_res.get("ok") and "fa_diff" not in fa_res:
                return err_response("ERR_DIFF_INCOMPLETE", "Worker returned without fa_diff for mode='fa_vs_fa'", extra=fa_res)
            if fa_res.get("ok") and (fa_res.get("fp_error") or fa_res.get("fp_error_b")):
                fa_res["ok"] = False
                fa_res["error_code"] = "ERR_INVALID_FA"
                fa_res["error"] = str(fa_res.get("fp_error_b") or fa_res.get("fp_error"))
            if ocm_store.available and isinstance(fa_res, dict):
                ocm_store.enrich_fa_decode(fa_res)
            return _bounded_ro(fa_res, prefix="diff_fa")

        if m == "svt_vs_svt":
            if not svt_file_a or not svt_file_b:
                return err_response("ERR_INVALID_INPUT", "svt_file_a and svt_file_b are required for mode='svt_vs_svt'")
            return _bounded_ro(esys_java.call("diff_svt", {"svt_file_a": svt_file_a, "svt_file_b": svt_file_b}), prefix="diff_svt")

        if m == "inspect_tal":
            if not tal_file:
                return err_response("ERR_INVALID_INPUT", "tal_file is required for mode='inspect_tal'")
            return _bounded_ro(esys_java.call("inspect_tal", {"tal_file": tal_file}), prefix="inspect_tal")

        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: ncd_vs_ncd, ncd_vs_fa, fa_vs_fa, svt_vs_svt, inspect_tal.")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_coding_plan_diff(
        fa_xml_a: Annotated[str, Field(description="Path to baseline Vehicle Order FA XML file.")],
        caf_id: CafIdParam,
        fa_xml_b: Annotated[str, Field(description="Optional target FA XML path to compare against fa_xml_a.")] = "",
        override_type_key: Annotated[str, Field(description="What-if BMW typeKey override (e.g. 'HT31').")] = "",
        override_series: Annotated[str, Field(description="What-if BMW series override (e.g. 'F048').")] = "",
        override_time_criteria: Annotated[str, Field(description="What-if timeCriteria override (e.g. '0719').")] = "",
        add_sa: Annotated[list[str] | None, Field(description="SALAPA codes to add in what-if FA.")] = None,
        remove_sa: Annotated[list[str] | None, Field(description="SALAPA codes to remove in what-if FA.")] = None,
        add_e_words: Annotated[list[str] | None, Field(description="E-words to add in what-if FA.")] = None,
        remove_e_words: Annotated[list[str] | None, Field(description="E-words to remove in what-if FA.")] = None,
        add_ho_words: Annotated[list[str] | None, Field(description="HO-words to add in what-if FA.")] = None,
        remove_ho_words: Annotated[list[str] | None, Field(description="HO-words to remove in what-if FA.")] = None,
        did_filter: Annotated[str, Field(description="Optional hex DID filter for coding diff.")] = "",
        offset: Annotated[int, Field(description="Pagination start offset into diff entries.")] = 0,
        limit: LimitParam = 100,
        untrim: Annotated[bool, Field(description="Enrich trimmed PSdZData names via OpenCAFDMap.")] = True,
    ) -> str:
        """Compute exact FDL/coding diff via native PSdZ `diff_fa_coding` (either FA A vs FA B, or FA A vs inline what-if overrides like `override_type_key='HT31'`), with automatic OpenCAFDMap untrimming."""
        eff_caf_id, caf_res_meta = _resolve_short_caf_id(caf_id)
        p: dict[str, Any] = {"fa_file_a": fa_xml_a, "caf": eff_caf_id}
        if fa_xml_b:
            p["fa_file_b"] = fa_xml_b
        if override_type_key:
            p["override_type_key"] = override_type_key
        if override_series:
            p["override_series"] = override_series
        if override_time_criteria:
            p["override_time_criteria"] = override_time_criteria
        try:
            norm_add_sa, norm_rem_sa = normalize_fa_sa_code_lists(add_sa, remove_sa, label="SA/SALAPA")
            norm_add_e, norm_rem_e = normalize_fa_e_ho_word_lists(add_e_words, remove_e_words, label="E-word")
            norm_add_ho, norm_rem_ho = normalize_fa_e_ho_word_lists(add_ho_words, remove_ho_words, label="HO-word")
        except ValueError as exc:
            return err_response("ERR_INVALID_INPUT", str(exc))
        if norm_add_sa:
            p["add_sa"] = norm_add_sa
        if norm_rem_sa:
            p["remove_sa"] = norm_rem_sa
        if norm_add_e:
            p["add_e_words"] = norm_add_e
        if norm_rem_e:
            p["remove_e_words"] = norm_rem_e
        if norm_add_ho:
            p["add_ho_words"] = norm_add_ho
        if norm_rem_ho:
            p["remove_ho_words"] = norm_rem_ho
        if did_filter:
            p["did_filter"] = did_filter
        res = esys_java.call("diff_fa_coding", p)
        annotate_missing_fa_codes(
            res, missing_fa_remove_codes(fa_xml_b or fa_xml_a, sa=norm_rem_sa, e_words=norm_rem_e, ho_words=norm_rem_ho)
        )
        if caf_res_meta and isinstance(res, dict):
            res.update(caf_res_meta)
        if untrim and ocm_store.available and res.get("ok") and (res.get("diff_groups") or res.get("diffs")):
            _enrich_diff_with_ocm(esys_java, ocm_store, eff_caf_id, res, did_filter=did_filter)
        if res.get("ok"):
            raw_only_blocks = _paginate_coding_plan_diff(res, offset=offset, limit=limit)
            if raw_only_blocks is not None:
                _annotate_diff_equality_metadata(res, did_filter=did_filter, raw_block_count_hint=raw_only_blocks)
            else:
                _annotate_diff_equality_metadata(res, did_filter=did_filter)
        elif isinstance(res, dict) and res.get("filter_matched") is False:
            _annotate_diff_equality_metadata(res, did_filter=did_filter)
        return _bounded_ro(res, prefix="coding_diff")
