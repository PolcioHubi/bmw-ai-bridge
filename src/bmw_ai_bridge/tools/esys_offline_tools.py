"""E-Sys FA editor, CAFD inspection/OpenCAFDMap untrimming, FDL NCD patching, diff comparison, and KIS explorer tools."""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..cheatsheets import (
    CheatsheetCatalog,
    merge_cheatsheet_entries,
    normalize_did_hex as _normalize_cs_did_hex,
    patches_from_diff_ncd,
    validate_and_enrich_patches_with_caf,
    verify_cheatsheet_cafd_match,
)
from ..clients.esys_client import (
    ESYS_BATCH_CATALOG,
    format_esys_ncd_filename,
    is_valid_esys_ncd_filename,
)
from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    RO_LIVE_ANN,
    RO_OFFLINE_ANN,
    WRITE_LOCAL_ANN,
    err_response,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
)
from ..opencafdmap import (
    _parse_strict_bool as _ocm_parse_strict_bool,
    is_trimmed_name as _ocm_is_trimmed_name,
    is_trimmed_option_name as _ocm_is_trimmed_opt,
    norm_did_addr as _ocm_norm_did,
    norm_mask_bin as _ocm_norm_mask_bin,
)
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    extract_series_from_fa as _extract_series_from_fa,
)
from ..presets import F48_CODING_PRESETS
from ..safety import (
    extract_fa_xml_vin,
    extract_fa_xml_vins,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
)
from ..server_helpers import (
    _build_psdz_live_params,
    _fresh_vehicle_ctx,
    _resolve_esys_target,
    _resolve_live_ctx,
    _resolve_safe_export_path,
    _stage_nhtsa_safe_fa_for_vcm_write,
)
from .context import ServerContext


def register_esys_offline_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _normalize_versioned_caf_id = ctx._normalize_versioned_caf_id
    _resolve_short_caf_id = ctx._resolve_short_caf_id
    _get_ocm_caf_struct = ctx._get_ocm_caf_struct

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_fa_edit(
        fa_xml_path: str,
        vin: str = "",
        set_type_key: str = "",
        set_series: str = "",
        set_time_criteria: str = "",
        set_colour_code: str = "",
        set_fabric_code: str = "",
        add_salapa: list[str] | None = None,
        remove_salapa: list[str] | None = None,
        add_e_codes: list[str] | None = None,
        remove_e_codes: list[str] | None = None,
        add_ho_codes: list[str] | None = None,
        remove_ho_codes: list[str] | None = None,
        validate_with_psdz: bool = True,
        include_fp_criteria: bool = False,
        allow_vin_change: bool = False,
        write_to_vcm: bool = False,
        write_backup_too: bool = False,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        voltage_v: float | None = None,
        rpm: float | None = None,
        confirm_vehicle_stationary_pn_brake: bool = False,
        confirm_plan_hash: str = "",
        use_server: bool = False,
        dry_run: bool = True,
    ) -> str:
        """XSD-compliant universal BMW FA/VO XML editor with mandatory PSdZ validation before live VCM writes, English/German SALAPA diff (`decode_fa_fp`), header `vinLong` sync, and safe VCM Master+Backup write."""
        if vin and vin.strip() and not is_valid_vin(vin):
            return err_response(
                "ERR_INVALID_INPUT",
                f"Invalid vin '{vin}': must be a valid 17-character BMW VIN (alphanumeric, no I/O/Q).",
            )
        src = Path(fa_xml_path)
        if not src.exists():
            return err_response("ERR_FILE_NOT_FOUND", f"FA XML not found: {src}")

        fa_ns = "http://bmw.com/2005/psdz.data.fa"
        ET.register_namespace("fa", fa_ns)
        # Preserve source XML namespace prefixes (including prefixes used only in xsi:type values, #565)
        fa_ns_map: dict[str, str] = {}
        fa_uri_to_prefix: dict[str, str] = {}
        fa_prefix_uris: dict[str, set[str]] = {}
        for _, elem_ns in ET.iterparse(src, events=("start-ns",)):
            pfx, uri = elem_ns
            if re.fullmatch(r"ns\d+", pfx or ""):
                continue
            fa_prefix_uris.setdefault(pfx, set()).add(uri)
            if pfx not in fa_ns_map:
                fa_ns_map[pfx] = uri
            if uri not in fa_uri_to_prefix:
                fa_uri_to_prefix[uri] = pfx
        for pfx, uris in fa_prefix_uris.items():
            if len(uris) == 1:
                ET.register_namespace(pfx, next(iter(uris)))
        tree = ET.parse(src)
        root = tree.getroot()
        root_local_fa = root.tag.split("}")[-1].lower()
        if root_local_fa not in ("falist", "fa", "standardfa"):
            return err_response("ERR_INVALID_XML", f"Invalid BMW FA XML: unexpected root element <{root_local_fa}>")
        fa_els = [e for e in root.iter() if e.tag.split("}")[-1].lower() == "fa"]
        if len(fa_els) > 1:
            return err_response("ERR_INVALID_XML", f"Ambiguous FAList XML contains {len(fa_els)} <fa> entries; provide a single-vehicle FA XML.")
        changes: list[str] = []

        std_fa_els = [e for e in root.iter() if e.tag.split("}")[-1] == "standardFA"]
        if not std_fa_els:
            return err_response("ERR_INVALID_XML", "Invalid BMW FA XML: missing <standardFA> element")
        if len(std_fa_els) > 1:
            return err_response("ERR_INVALID_XML", f"Ambiguous FA XML contains {len(std_fa_els)} <standardFA> blocks; provide a single <standardFA>.")
        std_fa = std_fa_els[0]

        # Update <header vinLong="..."> (creating <header> if missing, #412, and syncing all VIN elements consistently, #413)
        eff_vin, eff_v, eff_rpm, eff_ip = _resolve_live_ctx(arbiter, vin=vin, voltage_v=voltage_v, rpm=rpm, enet_ip=enet_ip)
        header_el = next((e for e in root.iter() if e.tag.split("}")[-1] == "header"), None)
        ns_prefix = std_fa.tag[: std_fa.tag.rfind("}") + 1] if "}" in std_fa.tag else ""
        if is_valid_vin(vin):
            new_vin = vin.strip().upper()
            existing_vins = extract_fa_xml_vins(root)
            foreign_vins = [ev for ev in existing_vins if ev != new_vin]
            if foreign_vins and not allow_vin_change:
                return err_response(
                    "ERR_VIN_MISMATCH",
                    f"Source FA '{src.name}' already belongs to VIN '{foreign_vins[0]}', which differs from requested vin='{new_vin}'. "
                    "Refusing to silently overwrite a foreign vehicle's FA header (pass allow_vin_change=True only if intentionally migrating an FA template).",
                    extra={"blocked_by_safety": True, "source_fa_vin": foreign_vins[0], "requested_vin": new_vin},
                )
            if header_el is None:
                header_el = ET.Element(f"{ns_prefix}header", {"vinLong": new_vin})
                if root_local_fa == "standardfa":
                    new_root = ET.Element(f"{ns_prefix}fa")
                    new_root.append(header_el)
                    new_root.append(root)
                    root = new_root
                    tree = ET.ElementTree(root)
                    root_local_fa = "fa"
                else:
                    fa_parent = fa_els[0] if fa_els else root
                    fa_parent.insert(0, header_el)
                changes.append(f"vinLong: (created header) -> {new_vin}")
            else:
                old_vin = (header_el.get("vinLong", "") or "").strip().upper()
                if old_vin != new_vin:
                    header_el.set("vinLong", new_vin)
                    changes.append(f"vinLong: {old_vin} -> {new_vin}")
            # Synchronize any additional <vin>/<vinLong> elements/attributes (including namespaced attributes, #561)
            for el_v in root.iter():
                loc_v = el_v.tag.split("}")[-1].lower()
                if loc_v in ("vin", "vinlong", "vin17") and el_v.text and el_v.text.strip().upper() != new_vin:
                    el_v.text = new_vin
                for ak in list(el_v.attrib.keys()):
                    al = ak.split("}")[-1].lower()
                    if al in ("vinlong", "vin", "vin17") and el_v.attrib[ak].strip().upper() != new_vin:
                        el_v.attrib[ak] = new_vin

        def _norm_sa(code: str) -> str:
            c = code.strip().upper().lstrip("$+-")
            if len(c) == 6 and c.startswith("S0") and c.endswith("A"):
                c = c[2:-1]
            elif len(c) == 6 and c.startswith("SA0"):
                c = c[3:]
            elif len(c) == 5 and c.startswith("S0"):
                c = c[2:]
            elif len(c) == 5 and c.startswith("SA"):
                c = c[2:]
            elif len(c) == 4 and c[0] in ("S", "0"):
                c = c[1:]
            return c

        for attr, val in (
            ("typeKey", set_type_key),
            ("series", set_series),
            ("timeCriteria", set_time_criteria),
            ("colourCode", set_colour_code),
            ("fabricCode", set_fabric_code),
        ):
            new_v = (val or "").strip().upper()
            if new_v:
                old = (std_fa.get(attr, "") or "").strip().upper()
                if new_v != old:
                    std_fa.set(attr, new_v)
                    changes.append(f"{attr}: {old} -> {new_v}")

        seq_order = ["eCodes", "saCodes", "hoCodes"]

        def _edit_code_list(container_local: str, item_local: str, add_list: list[str] | None, rem_list: list[str] | None, norm_fn=lambda x: x.strip().upper().lstrip("+-")) -> None:
            if not add_list and not rem_list:
                return
            containers = [c for c in std_fa if c.tag.split("}")[-1] == container_local]
            if not containers:
                if not add_list:
                    return
                container = ET.Element(f"{ns_prefix}{container_local}")
                my_idx = seq_order.index(container_local)
                insert_pos = len(list(std_fa))
                for idx, child in enumerate(list(std_fa)):
                    cloc = child.tag.split("}")[-1]
                    if cloc in seq_order and seq_order.index(cloc) > my_idx:
                        insert_pos = idx
                        break
                std_fa.insert(insert_pos, container)
                containers = [container]

            # Track codes across ALL matching containers so remove/add never miss a second container (#563)
            existing: dict[str, list[tuple[ET.Element, ET.Element]]] = {}
            for cont in containers:
                for el in list(cont):
                    if el.tag.split("}")[-1] == item_local and el.text:
                        norm_k = norm_fn(el.text)
                        if norm_k:
                            existing.setdefault(norm_k, []).append((cont, el))
            for raw in rem_list or []:
                c = norm_fn(raw)
                if c in existing:
                    for cont_rem, el_rem in existing.pop(c):
                        cont_rem.remove(el_rem)
                    changes.append(f"remove {item_local} {c}")
            primary_container = containers[0]
            for raw in add_list or []:
                c = norm_fn(raw)
                if c and c not in existing:
                    el = ET.SubElement(primary_container, f"{ns_prefix}{item_local}")
                    el.text = c
                    existing[c] = [(primary_container, el)]
                    changes.append(f"add {item_local} {c}")

        _edit_code_list("eCodes", "eCode", add_e_codes, remove_e_codes)
        _edit_code_list("saCodes", "saCode", add_salapa, remove_salapa, norm_fn=_norm_sa)
        _edit_code_list("hoCodes", "hoCode", add_ho_codes, remove_ho_codes)

        # Re-attach xmlns:<prefix> declarations needed by xsi:type QName values (#565)
        used_fa_uris: set[str] = set()
        xsi_fa_prefixes: set[str] = set()
        for el_ns in root.iter():
            if el_ns.tag.startswith("{") and "}" in el_ns.tag:
                used_fa_uris.add(el_ns.tag[1 : el_ns.tag.index("}")])
            for ak, av in el_ns.attrib.items():
                if ak.startswith("{") and "}" in ak:
                    used_fa_uris.add(ak[1 : ak.index("}")])
                if ak.endswith("}type") or ak.lower() == "xsi:type":
                    if isinstance(av, str) and ":" in av:
                        xsi_fa_prefixes.add(av.split(":", 1)[0].strip())
        for xp in sorted(xsi_fa_prefixes):
            if xp and xp in fa_ns_map and f"xmlns:{xp}" not in root.attrib:
                uri = fa_ns_map[xp]
                if uri not in used_fa_uris or fa_uri_to_prefix.get(uri) != xp:
                    root.set(f"xmlns:{xp}", uri)

        ET.indent(tree, space="  ")
        fa_xml_bytes = b'<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(tree.getroot(), encoding="utf-8")
        if write_to_vcm:
            # Deterministic content-addressed filename so dry_run=True and dry_run=False bind identical edited_fa path in plan_hash!
            fa_det_hash = hashlib.sha256(fa_xml_bytes).hexdigest()[:12]
            out_fa = cfg.paths.exports_dir / f"FA_edited_{fa_det_hash}.xml"
        else:
            out_fa = cfg.paths.exports_dir / f"FA_edited_{unique_tag()}.xml"
        out_fa.parent.mkdir(parents=True, exist_ok=True)
        out_fa.write_bytes(fa_xml_bytes)

        psdz_validation: dict[str, Any] | None = None
        must_validate = validate_with_psdz or write_to_vcm
        if must_validate:
            try:
                # Forward diff: fa_file=original src -> fa_file_b=edited out_fa (checks valid_b for edited FA!)
                psdz_validation = esys_java.call("decode_fa_fp", {"fa_file": str(src), "fa_file_b": str(out_fa)}, timeout_s=60.0)
                if isinstance(psdz_validation, dict):
                    if not include_fp_criteria and isinstance(psdz_validation.get("criteria_by_category"), dict):
                        psdz_validation["criteria_category_count"] = len(psdz_validation.pop("criteria_by_category"))
                    if "standard_fa" in psdz_validation:
                        psdz_validation["source_vs_edited_note"] = (
                            "standard_fa reflects source_fa (BEFORE edit); final post-edit FA is in edited_standard_fa (and psdz_validation.standard_fa_b)."
                        )
            except Exception as e:
                psdz_validation = {"ok": False, "warning": f"PSdZ FA validation failed: {e}"}

        def _extract_codes(container_local: str, item_local: str, norm_fn=lambda x: x.strip().upper()) -> list[str]:
            codes_out: list[str] = []
            for cont in std_fa:
                if cont.tag.split("}")[-1] != container_local:
                    continue
                for el in cont:
                    if el.tag.split("}")[-1] == item_local and el.text and el.text.strip():
                        codes_out.append(norm_fn(el.text))
            return codes_out

        hdr_vin = (header_el.get("vinLong", "") or "").strip().upper() if header_el is not None else ""
        edited_standard_fa: dict[str, Any] = {
            "vin": hdr_vin or extract_fa_xml_vin(root),
            "series": (std_fa.get("series", "") or "").strip().upper(),
            "type_key": (std_fa.get("typeKey", "") or "").strip().upper(),
            "time_criteria": (std_fa.get("timeCriteria", "") or "").strip().upper(),
            "colour_code": (std_fa.get("colourCode", "") or "").strip().upper(),
            "fabric_code": (std_fa.get("fabricCode", "") or "").strip().upper(),
            "sa_codes": _extract_codes("saCodes", "saCode", norm_fn=_norm_sa),
            "e_codes": _extract_codes("eCodes", "eCode"),
            "ho_codes": _extract_codes("hoCodes", "hoCode"),
        }

        res: dict[str, Any] = {
            "ok": True,
            "source_fa": str(src),
            "edited_fa": str(out_fa),
            "changes": changes,
            "edited_standard_fa": edited_standard_fa,
            "psdz_validation": psdz_validation,
            "write_to_vcm": write_to_vcm,
            "dry_run": dry_run,
        }
        if validate_with_psdz and psdz_validation is not None:
            v_ok_chk = bool(psdz_validation.get("ok"))
            # Require explicit valid_b (edited FA result); never treat source-only valid=True as edited validation (#418)
            edited_valid_chk = psdz_validation.get("valid_b") if "valid_b" in psdz_validation else False
            edited_fp_err_chk = psdz_validation.get("fp_error_b")
            if (not v_ok_chk) or (edited_valid_chk is not True) or bool(edited_fp_err_chk):
                res["ok"] = False
                res["validation_failed"] = True
                res["error_code"] = "ERR_INVALID_FA"
                res["error"] = (
                    str(edited_fp_err_chk or psdz_validation.get("error") or psdz_validation.get("warning") or "")
                    or "PSdZ FA validation failed or did not confirm edited FA validity (valid_b)."
                )
        if ocm_store.available:
            cur_sas = [
                _norm_sa(el.text)
                for el in std_fa.iter()
                if el.tag.split("}")[-1] == "saCode" and el.text and el.text.strip()
            ]
            # Only check compatibility for codes actually present in edited FA (not removed codes, #420)
            ocm_store.enrich_fa_decode(
                res,
                sa_codes_hint=list(dict.fromkeys(cur_sas)),
                typekey_hint=(std_fa.get("typeKey", "") or "").strip().upper(),
                series_hint=(std_fa.get("series", "") or "").strip().upper(),
            )
        if write_to_vcm:
            if not dry_run:
                v_ok = bool(psdz_validation and psdz_validation.get("ok"))
                edited_valid = (
                    psdz_validation.get("valid_b")
                    if (psdz_validation and "valid_b" in psdz_validation)
                    else False
                )
                edited_fp_err = psdz_validation.get("fp_error_b") if psdz_validation else None
                if (not v_ok) or (edited_valid is not True) or bool(edited_fp_err):
                    return err_response("ERR_INVALID_FA", "PSdZ FA validation failed or reported invalid edited FA — VCM write blocked.", extra=res)

            def _check_edited_fa_vin_against_ctx(ctx: ResolvedExecutionContext, fa_path_check: Path | None = None) -> dict[str, Any] | None:
                check_p = fa_path_check or out_fa
                cur_fa_vin = extract_fa_xml_vin(check_p)
                tgt_vin = (ctx.vin or "").strip().upper()
                if tgt_vin and is_valid_vin(tgt_vin):
                    if not cur_fa_vin:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_UNVERIFIED",
                            "error": f"Edited FA XML ({check_p.name}) has no valid vinLong; refusing VCM write to target vehicle '{tgt_vin}'.",
                            "target_vin": tgt_vin,
                        }
                    if cur_fa_vin != tgt_vin:
                        return {
                            "ok": False,
                            "blocked_by_safety": True,
                            "error_code": "ERR_VIN_MISMATCH",
                            "error": (
                                f"Edited FA XML vinLong '{cur_fa_vin}' does NOT match verified target vehicle VIN '{tgt_vin}'; "
                                f"refusing VCM write with foreign FA (pass vin='{tgt_vin}' explicitly only if intentionally updating FA VIN)."
                            ),
                            "fa_xml_vin": cur_fa_vin,
                            "target_vin": tgt_vin,
                        }
                return None

            def _fa_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                fa_vin_err = _check_edited_fa_vin_against_ctx(ctx)
                if fa_vin_err is not None:
                    return {**res, **fa_vin_err}
                conn_args: list[str] = []
                out_d = dict(res)
                if not use_server:
                    try:
                        c_cfg = esys_cli.write_connection_config(
                            project=ctx.project,
                            vehicle_info=ctx.vehicle_info,
                            interface=ctx.interface,
                            enet_ip=ctx.enet_ip,
                            vin=ctx.vin,
                            require_explicit_target=bool(getattr(_pf, "passed", False)),
                        )
                    except ValueError as ve:
                        return {**out_d, "ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                    out_d["connection_config"] = str(c_cfg)
                    conn_args = ["-connection", str(c_cfg)]
                vcm_fa_dry, vcm_ece_staged_dry = _stage_nhtsa_safe_fa_for_vcm_write(
                    out_fa, cfg.paths.exports_dir / f"vcm_fa_stage_{unique_tag()}"
                )
                if vcm_ece_staged_dry:
                    out_d["vcm_staged_ece_fa"] = vcm_fa_dry
                args_m = ["-writeVcmMaster", "FA", *conn_args, "-in", vcm_fa_dry]
                m_res = esys_cli.run_batch(args_m, use_server=use_server, dry_run=True, log_prefix="vcm_write")
                out_d["vcm_write_master"] = m_res
                b_ok = True
                if write_backup_too:
                    args_b = ["-writeVcmBackup", "FA", *conn_args, "-in", vcm_fa_dry]
                    b_res = esys_cli.run_batch(args_b, use_server=use_server, dry_run=True, log_prefix="vcm_write_bkp")
                    out_d["vcm_write_backup"] = b_res
                    b_ok = bool(b_res.get("ok"))
                val_ok = True
                if psdz_validation is not None:
                    edited_valid = psdz_validation.get("valid_b") if "valid_b" in psdz_validation else False
                    edited_fp_err = psdz_validation.get("fp_error_b")
                    val_ok = (
                        bool(psdz_validation.get("ok"))
                        and (edited_valid is True)
                        and not bool(edited_fp_err)
                    )
                out_d["ok"] = bool(m_res.get("ok")) and b_ok and val_ok
                return out_d

            def _fa_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                snap_fa = grant.verified_snapshots.get("edited_fa", str(out_fa))
                fa_vin_err = _check_edited_fa_vin_against_ctx(ctx, Path(snap_fa))
                if fa_vin_err is not None:
                    return {**res, **fa_vin_err}
                conn_args: list[str] = []
                out_l = dict(res)
                if not use_server:
                    try:
                        c_cfg = esys_cli.write_connection_config(
                            project=ctx.project, vehicle_info=ctx.vehicle_info, interface=ctx.interface,
                            enet_ip=ctx.enet_ip, vin=ctx.vin, require_explicit_target=True,
                        )
                    except ValueError as ve:
                        return {**out_l, "ok": False, "blocked_by_safety": True, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}
                    out_l["connection_config"] = str(c_cfg)
                    conn_args = ["-connection", str(c_cfg)]
                vcm_fa_live, vcm_ece_staged_live = _stage_nhtsa_safe_fa_for_vcm_write(
                    snap_fa, Path(snap_fa).parent
                )
                if vcm_ece_staged_live:
                    out_l["vcm_staged_ece_fa"] = vcm_fa_live
                args_m = ["-writeVcmMaster", "FA", *conn_args, "-in", vcm_fa_live]
                m_res = esys_cli.run_batch(args_m, use_server=use_server, dry_run=False, log_prefix="vcm_write")
                out_l["vcm_write_master"] = m_res
                if not m_res.get("ok"):
                    out_l["ok"] = False
                    if write_backup_too:
                        out_l["vcm_write_backup"] = {"ok": False, "skipped": True, "reason": "Aborted backup write because Master VCM write failed."}
                elif write_backup_too:
                    args_b = ["-writeVcmBackup", "FA", *conn_args, "-in", vcm_fa_live]
                    b_res = esys_cli.run_batch(args_b, use_server=use_server, dry_run=False, log_prefix="vcm_write_bkp")
                    out_l["vcm_write_backup"] = b_res
                    out_l["ok"] = bool(b_res.get("ok"))
                return out_l

            spec = GuardedPlanSpec(
                audit_event="esys_fa_edit",
                op="write_fa",
                risk="security_lifecycle",
                bus_owner="esys",
                bus_operation="esys_fa_write_vcm",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                project=project,
                vehicle_info=vehicle_info,
                fa_xml_for_target=str(out_fa),
                use_server=use_server,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"source_fa": str(src), "edited_fa": str(out_fa)},
                extra_plan_fields={
                    "edited_fa_sha256": sha256_file(out_fa),
                    "changes": changes,
                    "write_backup_too": write_backup_too,
                },
                blocked_message="SafetyGate blocked FA VCM write.",
            )
            g_res = orch.execute_guarded(
                spec,
                dry_run=dry_run,
                confirm_plan_hash=confirm_plan_hash,
                voltage_v=voltage_v,
                rpm=rpm,
                dry_run_fn=_fa_dry,
                live_fn=_fa_live,
                extra_block_details=lambda _ctx: res,
            )
            return _bounded(g_res, prefix="fa_edit")
        safety.write_audit("esys_fa_edit", {"edited_fa": str(out_fa), "changes": changes, "write_to_vcm": False, "ok": res["ok"]})
        return _bounded(res, prefix="fa_edit")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def esys_cafd_inspect_search(
        caf_id: str = "",
        query: str = "",
        did_filter: str = "",
        include_xml: bool = False,
        mode: str = "inspect",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        ncd_file_path: str = "",
        blocks_spec: str = "",
        fwl_paths: list[str] | None = None,
        swe_id: str = "",
        ecu_addr: str = "",
        istep: str = "",
        btld: str = "",
        raw_fa_hex: str = "",
        add_sa: list[str] | None = None,
        remove_sa: list[str] | None = None,
        add_e_words: list[str] | None = None,
        remove_e_words: list[str] | None = None,
        summary_only: bool = False,
        offset: int = 0,
        limit: int = 80,
        project: str = "",
        vehicle_info: str = "",
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
        use_server: bool = False,
        dry_run: bool = True,
        untrim: bool = True,
        include_blocks: bool = False,
        max_options_per_fn: int = 12,
        include_series_rules: bool = False,
        name_entries: list[dict[str, Any]] | None = None,
        force_override_verified: bool = False,
    ) -> str:
        """Complete E-Sys CAFD/NCD/FDL toolkit with automatic OpenCAFDMap untrimming (`untrim=True`), short 8-hex CAFD ID auto-resolution (`caf_id='000017BE'`), compact `generate_ncd` (`include_blocks=False`), compact `options` (`max_options_per_fn=12`, `include_series_rules=False`), and writable local OpenCAFDMap RE knowledge base (`save_name`, `list_custom_names`, `delete_name` -> `names/my_names.tsv` with PSdZ coordinate validation & verified/unverified provenance): `inspect`, `decrypt`, `decode_blocks`, `generate_ncd`, `sign_ncd`, `parse_fa_stream`, `info`, `list_targets`, `catalog`, `version`, `properties`, `read_ncd_live`, `ncd_to_fdl`, `fwl_to_ncd`, `verify_ncd`, `detect_caf_for_swe`, `save_name`, `list_custom_names`, `delete_name`."""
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
                ocm_store.list_custom_names(caf_id=caf_id, did_hex=did_filter, query=query, limit=limit),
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
            safety.write_audit(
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
            psdz_validated = False
            caf_struct_for_save: dict[str, Any] | None = None
            if ".caf." in eff_caf_target.lower():
                unique_dids: list[str] = []
                for idx_e, raw_e in enumerate(validated_entries):
                    if not isinstance(raw_e, dict):
                        return err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}] must be a dict.")
                    raw_dn_str = str(raw_e.get("did_hex") or raw_e.get("address") or raw_e.get("group") or raw_e.get("did") or "").strip()
                    dn = _normalize_cs_did_hex(raw_dn_str) or raw_dn_str
                    if not dn:
                        return err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}]: valid did_hex/address is required.")
                    if dn not in unique_dids:
                        unique_dids.append(dn)
                caf_by_did: dict[str, dict[str, Any]] = {}
                for dn in unique_dids:
                    insp = esys_java.call("inspect_caf", {"target": eff_caf_target, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
                    if not insp.get("ok"):
                        return err_response(
                            "ERR_CAFD_VALIDATION_FAILED",
                            f"PSdZ inspect_caf failed for '{eff_caf_target}' DID {dn}: {insp.get('error')}",
                        )
                    insp_ml = str(insp.get("memory_layout") or "").strip()
                    for dg in insp.get("datagroups") or []:
                        dg_rec = dict(dg)
                        if insp_ml and not dg_rec.get("memory_layout"):
                            dg_rec["memory_layout"] = insp_ml
                        raw_gd = str(dg_rec.get("did_hex") or "").strip()
                        gd = _normalize_cs_did_hex(raw_gd)
                        if gd:
                            caf_by_did[gd.upper()] = dg_rec
                        elif raw_gd and str(dg_rec.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                            caf_by_did[raw_gd.upper()] = dg_rec
                val_errs: list[str] = []
                for idx_e, ent in enumerate(validated_entries):
                    raw_dn_str = str(ent.get("did_hex") or ent.get("address") or ent.get("group") or ent.get("did") or "").strip()
                    dn = _normalize_cs_did_hex(raw_dn_str) or raw_dn_str
                    dg = caf_by_did.get(dn.upper())
                    if dg is None:
                        val_errs.append(f"Entry #{idx_e}: datagroup {dn} does not exist in {eff_caf_target}.")
                        continue
                    dg_class = str(dg.get("datagroup_class") or "").strip().upper()
                    dg_name = str(dg.get("name") or "")
                    if dg_class == "SYSTEM" or any(tok in dg_name.upper() for tok in ("SIGNATURE", "TL_ID", "CAF_ID")):
                        val_errs.append(f"Entry #{idx_e}: refusing to annotate protected SYSTEM/signature datagroup {dn} ({dg_name}).")
                        continue
                    if not _normalize_cs_did_hex(dn):
                        val_errs.append(
                            f"Entry #{idx_e}: OpenCAFDMap TSV custom names only support hex-DID Coding 1 datagroups (got Coding 2/3 non-hex group '{dn}')."
                        )
                        continue
                    if ent.get("start") is not None and str(ent.get("start")).strip() != "":
                        # Validate function coordinates + optional value_hex width/mask via shared validator
                        probe_patch: dict[str, Any] = {
                            "did_hex": dn,
                            "start": ent.get("start"),
                            **({"end": ent["end"]} if ent.get("end") is not None and str(ent.get("end")).strip() != "" else {}),
                            **({"value_hex": ent["value_hex"]} if str(ent.get("value_hex") or "").strip() else {}),
                        }
                        # Preserve mask=0 and mask_hex without falsy-dropping invalid zero masks
                        for _mk_k in ("mask", "mask_bin", "mask_hex"):
                            if _mk_k in ent and ent[_mk_k] is not None and str(ent[_mk_k]).strip() != "":
                                probe_patch[_mk_k] = ent[_mk_k]
                                break
                        enr, p_errs = validate_and_enrich_patches_with_caf([probe_patch], caf_by_did, require_value=False)
                        if p_errs:
                            val_errs.extend(f"Entry #{idx_e}: {pe}" for pe in p_errs)
                            continue
                        if enr:
                            ent["did_hex"] = enr[0]["did_hex"]
                            if "start" in enr[0]:
                                ent["start"] = enr[0]["start"]
                            if "end" in enr[0]:
                                ent["end"] = enr[0]["end"]
                            if enr[0].get("mask"):
                                ent["mask"] = enr[0]["mask"]
                    # Scope verified names to the inspected CAFD version when caller left versions empty (#320)
                    try:
                        ent_is_verified = _ocm_parse_strict_bool(ent.get("verified"), "verified", idx_e)
                    except ValueError:
                        ent_is_verified = False
                    if ent_is_verified and not str(ent.get("versions") or "").strip():
                        m_cver = re.search(r"\.caf\.(\d+_\d+_\d+)", eff_caf_target, re.IGNORECASE)
                        if m_cver:
                            ent["versions"] = m_cver.group(1)
                if val_errs:
                    return err_response(
                        "ERR_CAFD_VALIDATION_FAILED",
                        "OpenCAFDMap entry validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                        extra={"validation_errors": val_errs, "caf_id": eff_caf_target},
                    )
                psdz_validated = True
                caf_struct_for_save = {"caf_id": eff_caf_target, "datagroups": list(caf_by_did.values())}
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
            if resolved_short_meta:
                save_res.update(resolved_short_meta)
            if save_res.get("skipped_verified_conflicts") and not save_res.get("saved_count"):
                return err_response(
                    "ERR_VERIFIED_NAME_CONFLICT",
                    "Refused to overwrite existing verified official/community OpenCAFDMap name(s); pass force_override_verified=True to override.",
                    extra=save_res,
                )
            safety.write_audit(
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
            if not svt_xml_path:
                return err_response("ERR_INVALID_INPUT", "svt_xml_path is required for mode='read_ncd_live'")
            if str(svt_xml_path).strip().startswith("-"):
                return err_response("ERR_INVALID_INPUT", f"Invalid svt_xml_path (leading '-' rejected): {svt_xml_path!r}")
            if not Path(svt_xml_path).is_file():
                return err_response("ERR_FILE_NOT_FOUND", f"svt_xml_path not found: {svt_xml_path}")
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            out_dir = cfg.paths.exports_dir / f"ncd_read_{unique_tag()}"
            out_dir.mkdir(parents=True, exist_ok=True)
            conn_cfg: Path | None = None
            read_args = ["-readNcd", svt_xml_path]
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
            caf_id, _short_caf_meta = _resolve_short_caf_id(caf_id)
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
            gen_esys_name = format_esys_ncd_filename(caf_id, btld=btld, tag=unique_tag())
            out_ncd = cfg.paths.exports_dir / (gen_esys_name or f"gen_{safe_filename_slug(caf_id)}_{unique_tag()}.ncd")
            out_ncd.parent.mkdir(parents=True, exist_ok=True)
            p = {"fa_file": fa_xml_path, "caf": caf_id, "out_ncd_file": str(out_ncd)}
            if add_sa:
                p["add_sa"] = add_sa
            if remove_sa:
                p["remove_sa"] = remove_sa
            if add_e_words:
                p["add_e_words"] = add_e_words
            if remove_e_words:
                p["remove_e_words"] = remove_e_words
            gen_res = esys_java.call("generate_ncd", p)
            if isinstance(gen_res, dict) and gen_res.get("ok"):
                cur_gen = Path(str(gen_res.get("out_ncd_file") or out_ncd))
                if cur_gen.is_file() and not is_valid_esys_ncd_filename(cur_gen.name):
                    gen_ncds = gen_res.get("ncds")
                    first_ncd_caf = (
                        str(gen_ncds[0].get("caf") or "")
                        if isinstance(gen_ncds, list) and gen_ncds and isinstance(gen_ncds[0], dict)
                        else ""
                    )
                    gen_caf = str(gen_res.get("caf_id") or gen_res.get("caf") or gen_res.get("sgbmid") or first_ncd_caf or caf_id)
                    canon_gen = format_esys_ncd_filename(gen_caf, btld=btld, tag=unique_tag())
                    if canon_gen:
                        new_gen = cur_gen.parent / canon_gen
                        try:
                            cur_gen.replace(new_gen)
                            gen_res["out_ncd_file"] = str(new_gen)
                        except OSError:
                            pass
            if isinstance(gen_res, dict) and gen_res.get("ok") and not include_blocks and isinstance(gen_res.get("ncds"), list):
                compact_ncds = []
                for ncd_item in gen_res["ncds"]:
                    if not isinstance(ncd_item, dict):
                        continue
                    blocks = ncd_item.get("coding1_blocks") or []
                    c_item = {k: v for k, v in ncd_item.items() if k not in ("coding1_blocks", "advanced_coding_hex")}
                    c_item["block_count"] = len(blocks)
                    if ncd_item.get("advanced_coding_hex"):
                        c_item["advanced_coding_bytes"] = len(str(ncd_item["advanced_coding_hex"])) // 2
                    compact_ncds.append(c_item)
                gen_res["ncds"] = compact_ncds
                if compact_ncds:
                    gen_res.setdefault("block_count", compact_ncds[0].get("block_count"))
                    gen_res.setdefault("signed", compact_ncds[0].get("signed"))
                    gen_res.setdefault("valid", compact_ncds[0].get("valid"))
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
                fdl_p.parent.mkdir(parents=True, exist_ok=True)
                fdl_p.write_text(str(res.pop("fdl_xml")), encoding="utf-8")
                res["saved_fdl_xml"] = str(fdl_p)
            return _bounded(res, prefix="ncd_to_fdl")
        if m == "verify_ncd":
            if not fa_xml_path or not caf_id or (not blocks_spec and not ncd_file_path):
                return err_response("ERR_INVALID_INPUT", "fa_xml_path, caf_id, and (blocks_spec or ncd_file_path) are required for mode='verify_ncd'")
            p = {"fa_file": fa_xml_path, "caf": caf_id}
            if ncd_file_path:
                p["ncd_file"] = ncd_file_path
            else:
                p["blocks_spec"] = blocks_spec
            return _bounded(esys_java.call("verify_ncd", p), prefix="verify_ncd")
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
            sign_res = esys_java.call("sign_ncd", p)
            if isinstance(sign_res, dict) and sign_res.get("ok"):
                cur_sig = Path(str(sign_res.get("out_ncd_file") or out_ncd))
                if cur_sig.is_file() and not is_valid_esys_ncd_filename(cur_sig.name):
                    canon_sig = format_esys_ncd_filename(
                        str(sign_res.get("caf") or caf_id),
                        btld=str(sign_res.get("btld") or btld or ""),
                        tag=unique_tag(),
                    )
                    if canon_sig:
                        new_sig = cur_sig.parent / canon_sig
                        try:
                            cur_sig.replace(new_sig)
                            sign_res["out_ncd_file"] = str(new_sig)
                        except OSError:
                            pass
            return _json(sign_res)
        if m == "parse_fa_stream":
            if not raw_fa_hex:
                return err_response("ERR_INVALID_INPUT", "raw_fa_hex is required for mode='parse_fa_stream'")
            p = {"raw_hex": raw_fa_hex}
            if vin:
                p["vin"] = vin
            return _json(esys_java.call("parse_fa_stream", p))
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
            if fa_xml_path and len(fwl_paths) > 1:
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
                return _json(res)
            def _canonicalize_fwl_out(r_fwl: dict[str, Any], fallback_path: Path, src_fwl: str) -> None:
                if not isinstance(r_fwl, dict) or not r_fwl.get("ok"):
                    return
                cur_f = Path(str(r_fwl.get("out_ncd_file") or fallback_path))
                if not cur_f.is_file() or is_valid_esys_ncd_filename(cur_f.name):
                    return
                caf_hint = str(r_fwl.get("caf_id") or r_fwl.get("caf") or r_fwl.get("sgbmid") or "")
                if not caf_hint and isinstance(r_fwl.get("ncds"), list) and r_fwl["ncds"] and isinstance(r_fwl["ncds"][0], dict):
                    caf_hint = str(r_fwl["ncds"][0].get("caf_id") or r_fwl["ncds"][0].get("caf") or r_fwl["ncds"][0].get("sgbmid") or "")
                canon_fwl = (
                    format_esys_ncd_filename(caf_hint, tag=unique_tag())
                    or format_esys_ncd_filename(Path(src_fwl).name, tag=unique_tag())
                )
                if canon_fwl:
                    new_f = cur_f.parent / canon_fwl
                    try:
                        cur_f.replace(new_f)
                        r_fwl["out_ncd_file"] = str(new_f)
                    except OSError:
                        pass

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
                    _canonicalize_fwl_out(r_i, fwl_out_i, fp)
                    if not r_i.get("ok"):
                        all_ok = False
                    batch_items.append(r_i)
                return _bounded({"ok": all_ok, "count": len(batch_items), "results": batch_items}, prefix="fwl_to_ncd")
            fwl_out_0 = cfg.paths.exports_dir / (
                format_esys_ncd_filename(Path(fwl_paths[0]).name, tag=unique_tag()) or f"fwl_{unique_tag()}.ncd"
            )
            p = {"fwl_file": fwl_paths[0], "out_ncd_file": str(fwl_out_0)}
            if fa_xml_path:
                p["fa_file"] = fa_xml_path
                # Implicit FA CPS refresh must not fail ~91% of ECE Coding 2/3 BMWs on Header.setVIN
                p["require_cps_update"] = False
            fwl_res = esys_java.call("fwl_to_ncd", p)
            _canonicalize_fwl_out(fwl_res, fwl_out_0, fwl_paths[0])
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
            out_xml.parent.mkdir(parents=True, exist_ok=True)
            out_xml.write_text(str(res["xml"]), encoding="utf-8")
            res["saved_xml_path"] = str(out_xml)
            if not include_xml:
                res["xml_length"] = len(str(res.pop("xml")))
            return _bounded(res, prefix="caf_decrypt")

        # Enrich trimmed PSdZData CAFDs with OpenCAFDMap BEFORE summary/query filtering so search works by real BMW names!
        if untrim and ocm_store.available and res.get("ok") and isinstance(res.get("datagroups"), list):
            ocm_store.enrich_caf_payload(eff_caf_target, res)

        # Paginate & filter `datagroups` to avoid flooding MCP with multi-MB BDC_BODY payloads
        if res.get("ok") and isinstance(res.get("datagroups"), list):
            q = query.lower().strip()
            cap = max(1, min(int(limit), 200))
            off = max(0, int(offset))
            if summary_only:
                all_sum = [
                    {
                        "did_hex": dg.get("did_hex"),
                        "name": dg.get("name"),
                        **({"name_source": dg["name_source"], "name_verified": dg.get("name_verified")} if dg.get("name_source") else {}),
                        "function_count": len(dg.get("functions", [])),
                    }
                    for dg in res["datagroups"]
                    if not q or q in f"{dg.get('did_hex', '')} {dg.get('name', '')}".lower()
                ]
                total_sum = len(all_sum)
                paged_sum = all_sum[off : off + cap]
                res["datagroups"] = paged_sum
                res["datagroup_count"] = len(paged_sum)
                res["total_matches"] = total_sum
                res["offset"] = off
                res["limit"] = cap
                res["truncated"] = (off + len(paged_sum)) < total_sum
                if q:
                    res["filtered_by"] = query
                return _bounded(res, prefix="caf_summary")

            opt_cap = max(0, int(max_options_per_fn))
            filtered_groups = []
            total_matches = 0
            returned_fns = 0
            for dg in res["datagroups"]:
                dg_header = f"{dg.get('did_hex', '')} {dg.get('name', '')}".lower()
                dg_did_clean = str(dg.get("did_hex") or "").lower().removeprefix("0x")
                q_did_clean = q.removeprefix("0x")
                dg_exact_did = bool(q_did_clean) and (dg_did_clean == q_did_clean)
                dg_matches_header = bool(q) and (q in dg_header or dg_exact_did)
                dg_fns = dg.get("functions", [])
                matched_fns = []
                for fn in dg_fns:
                    if not q or dg_matches_header or q in json.dumps(fn, ensure_ascii=False).lower():
                        if off <= total_matches < off + cap:
                            fn_copy = dict(fn)
                            raw_opts = fn.get("options")
                            if isinstance(raw_opts, list):
                                if opt_cap > 0 and len(raw_opts) > opt_cap:
                                    fn_copy["options_total"] = len(raw_opts)
                                    opts_slice = list(raw_opts[:opt_cap])
                                    # Ensure query-matched options beyond opt_cap are included in preview (#372)
                                    if q:
                                        extra_hits = [
                                            o for o in raw_opts[opt_cap:]
                                            if q in json.dumps(o, ensure_ascii=False).lower()
                                        ]
                                        if extra_hits:
                                            keep_head = max(0, opt_cap - len(extra_hits))
                                            opts_slice = list(raw_opts[:keep_head]) + extra_hits[:opt_cap]
                                    fn_copy["options_truncated"] = True
                                else:
                                    opts_slice = raw_opts
                                if not include_series_rules:
                                    compact_opts = []
                                    for opt in opts_slice:
                                        if isinstance(opt, dict) and "series_rules" in opt:
                                            o_c = {k: v for k, v in opt.items() if k != "series_rules"}
                                            sr = opt.get("series_rules")
                                            if isinstance(sr, dict) and sr:
                                                o_c["series_rules_count"] = len(sr)
                                            compact_opts.append(o_c)
                                        else:
                                            compact_opts.append(opt)
                                    fn_copy["options"] = compact_opts
                                else:
                                    fn_copy["options"] = opts_slice
                            matched_fns.append(fn_copy)
                            returned_fns += 1
                        total_matches += 1
                if matched_fns or (dg_exact_did and not dg_fns):
                    empty_dg_counted = False
                    if not matched_fns:
                        if not (off <= total_matches < off + cap):
                            total_matches += 1
                            continue
                        total_matches += 1
                        empty_dg_counted = True
                    fg_item: dict[str, Any] = {
                        "did_hex": dg.get("did_hex"),
                        "name": dg.get("name"),
                        "function_count": len(matched_fns),
                        "functions": matched_fns,
                    }
                    if dg.get("datagroup_class"):
                        fg_item["datagroup_class"] = dg["datagroup_class"]
                    if dg.get("layout_hash"):
                        fg_item["layout_hash"] = dg["layout_hash"]
                    if dg.get("name_source"):
                        fg_item["name_source"] = dg["name_source"]
                        fg_item["name_verified"] = dg.get("name_verified")
                    filtered_groups.append(fg_item)
                    if empty_dg_counted:
                        returned_fns += 1
            res["datagroups"] = filtered_groups
            res["datagroup_count"] = len(filtered_groups)
            res["function_count"] = sum(len(g.get("functions") or []) for g in filtered_groups)
            res["total_matches"] = total_matches
            res["offset"] = off
            res["limit"] = cap
            res["truncated"] = (off + returned_fns) < total_matches
            if q:
                res["filtered_by"] = query
        return _bounded(res, prefix="caf_inspect")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_coding_plan_diff(
        fa_xml_a: str,
        caf_id: str,
        fa_xml_b: str = "",
        override_type_key: str = "",
        override_series: str = "",
        override_time_criteria: str = "",
        add_sa: list[str] | None = None,
        remove_sa: list[str] | None = None,
        add_e_words: list[str] | None = None,
        remove_e_words: list[str] | None = None,
        add_ho_words: list[str] | None = None,
        remove_ho_words: list[str] | None = None,
        did_filter: str = "",
        offset: int = 0,
        limit: int = 100,
        untrim: bool = True,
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
        if add_sa:
            p["add_sa"] = add_sa
        if remove_sa:
            p["remove_sa"] = remove_sa
        if add_e_words:
            p["add_e_words"] = add_e_words
        if remove_e_words:
            p["remove_e_words"] = remove_e_words
        if add_ho_words:
            p["add_ho_words"] = add_ho_words
        if remove_ho_words:
            p["remove_ho_words"] = remove_ho_words
        if did_filter:
            p["did_filter"] = did_filter
        res = esys_java.call("diff_fa_coding", p)
        if caf_res_meta and isinstance(res, dict):
            res.update(caf_res_meta)
        if untrim and ocm_store.available and res.get("ok") and (res.get("diff_groups") or res.get("diffs")):
            caf_struct = None
            try:
                insp = esys_java.call("inspect_caf", {"target": eff_caf_id, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                if insp.get("ok"):
                    caf_struct = insp
            except Exception:
                caf_struct = None
            ocm_store.enrich_diff_result(eff_caf_id, res, caf_structure=caf_struct)
        if res.get("ok") and isinstance(res.get("diff_groups"), list):
            off = max(0, int(offset))
            lim = max(1, min(int(limit), 300))
            paged_groups = []
            total_fns = 0
            returned_fns = 0
            for dg in res["diff_groups"]:
                fns = dg.get("diff_functions") or dg.get("functions") or []
                if fns:
                    kept = []
                    for fn in fns:
                        if off <= total_fns < off + lim:
                            kept.append(fn)
                            returned_fns += 1
                        total_fns += 1
                    if kept:
                        dg_clean = {k: v for k, v in dg.items() if k != "functions"}
                        paged_groups.append({**dg_clean, "diff_functions": kept, "diff_function_count": len(kept)})
                else:
                    # Preserve raw-only changed blocks that have no decoded function entries (#126)
                    if off <= total_fns < off + lim:
                        paged_groups.append({**dg, "diff_functions": [], "diff_function_count": 0, "raw_only": True})
                        returned_fns += 1
                    total_fns += 1
            res["diff_groups"] = paged_groups
            res["total_diffs"] = total_fns
            res["returned_diffs"] = returned_fns
            res["offset"] = off
            res["limit"] = lim
            res["truncated"] = (off + returned_fns) < total_fns
        elif res.get("ok") and isinstance(res.get("diffs"), list):
            off = max(0, int(offset))
            lim = max(1, min(int(limit), 300))
            all_diffs = res["diffs"]
            sliced = all_diffs[off : off + lim]
            res["diffs"] = sliced
            res["total_diffs"] = len(all_diffs)
            res["returned_diffs"] = len(sliced)
            res["offset"] = off
            res["limit"] = lim
            res["truncated"] = (off + len(sliced)) < len(all_diffs)
        return _bounded(res, prefix="coding_diff")

    @mcp.tool(annotations=WRITE_LOCAL_ANN)
    @wrap_tool_errors
    def esys_fdl_patch_ncd(
        caf_id: str = "",
        patches: list[dict[str, Any]] | None = None,
        preset: str = "",
        list_presets: bool = False,
        cheat_id: str = "",
        cheat_ids: list[str] | None = None,
        list_cheatsheets: bool = False,
        search_cheatsheets: str = "",
        cheatsheet_series: str = "",
        save_cheatsheet: bool = False,
        delete_cheat_id: str = "",
        cheatsheet_description: str = "",
        cheatsheet_ecu: str = "",
        cheatsheet_author: str = "",
        cheatsheet_file: str = "ai_custom.xml",
        cheatsheet_overwrite: bool = False,
        cheatsheet_mode: str = "append",
        source_before_ncd_path: str = "",
        did_filter: str = "",
        validate_with_psdz: bool = True,
        generate_undo_cheatsheet: bool | None = None,
        also_save_ocm_names: bool = False,
        ocm_name_verified: bool = False,
        ocm_name_comment: str = "",
        preview_only: bool = False,
        ncd_file_path: str = "",
        fa_xml_path: str = "",
        fa_xml_for_cps: str = "",
        btld: str = "",
        svt_xml_path: str = "",
        out_ncd_file: str = "",
        mode: str = "auto",
        require_signed: bool | None = None,
    ) -> str:
        """Offline FDL editor, re-signer & AI E-Sys XML Cheatsheet Suite PRO (`mode='auto'|'coding1'|'fdl_xml'`): patch parameters (`{function_name?, did_hex?, function_index?, start?, end?, mask?, option_name? | value_hex?}`), preview BEFORE->AFTER changes (`preview_only=True`), apply curated F48 presets (`list_presets=True`), search/filter community XML cheat sheets (`list_cheatsheets=True`, `search_cheatsheets='...'`, `cheatsheet_series='...'`, `cheatsheet_author='...'`), apply ONE or MANY cheat codes in a single NCD with automatic conflict detection (`cheat_id='...'` or `cheat_ids=[...]`), OR create/update/delete PSdZ-validated & OpenCAFDMap-enriched E-Sys XML cheat codes (`save_cheatsheet=True`: manually via `patches` with symbolic OpenCAFDMap resolution, OR auto-reverse-engineered from `source_before_ncd_path` vs `ncd_file_path` / `ncd_file_path` vs `fa_xml_path`, with automatic `[UNDO]` cheat sheet generation, optional `also_save_ocm_names=True` export to `names/my_names.tsv`, and `cheatsheet_mode='append'|'overwrite_entry'|'overwrite_file'`)!"""
        cs_catalog = CheatsheetCatalog(cfg.paths.cheatsheets_dir)
        if save_cheatsheet:
            try:
                cs_catalog._resolve_safe_xml_path(cheatsheet_file)
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            eff_psdz_caf, _ = _resolve_short_caf_id(caf_id) if caf_id else ("", {})
            eff_save_patches = [dict(p) if isinstance(p, dict) else p for p in (patches or [])]
            undo_patches: list[dict[str, Any]] = []
            diff_skipped: list[str] = []
            created_from_diff = False
            save_ocm_resolutions: list[dict[str, Any]] = []
            caf_struct_for_ocm: dict[str, Any] | None = None

            # Mode A: Auto-reverse-engineer cheat code directly from real PSdZ NCD-vs-NCD or NCD-vs-FA diff!
            if not eff_save_patches and (source_before_ncd_path or (ncd_file_path and fa_xml_path)):
                if not eff_psdz_caf:
                    return err_response("ERR_INVALID_INPUT", "caf_id (full CAFD name or 8-hex ID, e.g. 'cafd_000017be.caf.085_010_028') is required to build a cheatsheet from NCD diff.")
                if not ncd_file_path:
                    return err_response("ERR_INVALID_INPUT", "ncd_file_path (the target/modified .ncd) is required to build a cheatsheet from NCD diff.")
                diff_req: dict[str, Any] = {"caf": eff_psdz_caf}
                if did_filter:
                    diff_req["did_filter"] = did_filter
                if source_before_ncd_path:
                    diff_req["ncd_file_a"] = source_before_ncd_path
                    diff_req["ncd_file_b"] = ncd_file_path
                    direction = "b_is_target"
                else:
                    diff_req["ncd_file_a"] = ncd_file_path
                    diff_req["fa_file_b"] = fa_xml_path
                    direction = "a_is_target"
                diff_res = esys_java.call("diff_ncd", diff_req, timeout_s=120.0)
                if ocm_store.available and diff_res.get("ok") and diff_res.get("diffs"):
                    try:
                        insp_cs = esys_java.call("inspect_caf", {"target": eff_psdz_caf, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                        if insp_cs.get("ok"):
                            caf_struct_for_ocm = insp_cs
                        ocm_store.enrich_diff_result(eff_psdz_caf, diff_res, caf_structure=insp_cs if insp_cs.get("ok") else None)
                    except Exception:
                        ocm_store.enrich_diff_result(eff_psdz_caf, diff_res)
                try:
                    eff_save_patches, undo_patches, diff_skipped = patches_from_diff_ncd(diff_res, direction=direction)
                except ValueError as exc:
                    return err_response("ERR_INVALID_INPUT", str(exc))
                if not eff_save_patches:
                    return err_response(
                        "ERR_NO_DIFF",
                        "No writable FDL differences found between baseline and target NCD; nothing to save as a cheat code.",
                        extra={"skipped": diff_skipped},
                    )
                created_from_diff = True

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
                        (bool(rp.get("function_name")) and (rp.get("start") is None or not (rp.get("did_hex") or rp.get("group") or rp.get("did"))))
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
                unique_dids: list[str] = []
                for rp in eff_save_patches:
                    if isinstance(rp, dict):
                        raw_dn_s = str(rp.get("did_hex") or rp.get("group") or rp.get("did") or "").strip()
                        dn = _normalize_cs_did_hex(raw_dn_s) or raw_dn_s
                        if dn and dn not in unique_dids:
                            unique_dids.append(dn)
                caf_by_did: dict[str, dict[str, Any]] = {}
                for dn in unique_dids:
                    insp = esys_java.call("inspect_caf", {"target": eff_psdz_caf, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
                    if not insp.get("ok"):
                        return err_response(
                            "ERR_CAFD_VALIDATION_FAILED",
                            f"PSdZ inspect_caf failed for '{eff_psdz_caf}' DID {dn}: {insp.get('error')}",
                        )
                    if ocm_store.available:
                        ocm_store.enrich_caf_payload(eff_psdz_caf, insp)
                    insp_ml = str(insp.get("memory_layout") or "").strip()
                    for dg in insp.get("datagroups") or []:
                        dg_rec = dict(dg)
                        if insp_ml and not dg_rec.get("memory_layout"):
                            dg_rec["memory_layout"] = insp_ml
                        raw_gd = str(dg_rec.get("did_hex") or "").strip()
                        gd = _normalize_cs_did_hex(raw_gd)
                        if gd:
                            caf_by_did[gd.upper()] = dg_rec
                        elif raw_gd and str(dg_rec.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                            caf_by_did[raw_gd.upper()] = dg_rec
                if caf_by_did:
                    caf_struct_for_ocm = {"caf_id": eff_psdz_caf, "datagroups": list(caf_by_did.values())}
                enriched_patches, val_errs = validate_and_enrich_patches_with_caf(eff_save_patches, caf_by_did)
                if val_errs:
                    return err_response(
                        "ERR_CAFD_VALIDATION_FAILED",
                        "Cheatsheet validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                        extra={"validation_errors": val_errs},
                    )
                eff_save_patches = enriched_patches
                psdz_validated = True

            # Optional: derive [UNDO] before-values for manual patches if a baseline NCD or FA was provided
            want_undo = (created_from_diff if generate_undo_cheatsheet is None else bool(generate_undo_cheatsheet))
            if want_undo and not undo_patches and (ncd_file_path or fa_xml_path) and ".caf." in eff_psdz_caf.lower():
                fn_name_by_coord: dict[tuple[str, int, int, str], str] = {}
                for sp in eff_save_patches:
                    if isinstance(sp, dict) and sp.get("start") is not None and sp.get("did_hex"):
                        s_fn = str(sp.get("function_name") or "").strip()
                        if s_fn and not _ocm_is_trimmed_name(s_fn):
                            s_did = _ocm_norm_did(sp["did_hex"])
                            s_st = int(sp["start"])
                            raw_s_en = sp.get("end")
                            s_en = int(raw_s_en) if raw_s_en is not None else s_st
                            s_mk = _ocm_norm_mask_bin(sp.get("mask"), sp.get("mask_bin"))
                            fn_name_by_coord[(s_did, s_st, s_en, s_mk)] = s_fn
                tmp_probe_ncd = cfg.paths.exports_dir / f"_probe_undo_{unique_tag()}.ncd"
                tmp_probe_ncd.parent.mkdir(parents=True, exist_ok=True)
                try:
                    probe_req: dict[str, Any] = {
                        "caf": eff_psdz_caf,
                        "patches": [dict(p, allow_trimmed_coord_fallback=True) for p in eff_save_patches],
                        "out_ncd_file": str(tmp_probe_ncd),
                        "require_signed": False,
                    }
                    if ncd_file_path:
                        probe_req["ncd_file"] = ncd_file_path
                    if fa_xml_path:
                        probe_req["fa_file"] = fa_xml_path
                    probe_res = esys_java.call("patch_ncd", probe_req, timeout_s=120.0)
                    if not probe_res.get("ok") and (
                        probe_res.get("fallback_command") == "patch_fdl"
                        or any(
                            kw in str(probe_res.get("error") or "")
                            for kw in ("Coding 2/3", "ML_WORD", "Word-layout CAF", "use patch_fdl", "advanced-coding")
                        )
                    ):
                        probe_res = esys_java.call("patch_fdl", probe_req, timeout_s=120.0)
                    if not probe_res.get("ok"):
                        if generate_undo_cheatsheet is True:
                            return err_response(
                                "ERR_UNDO_GENERATION_FAILED",
                                f"Requested generate_undo_cheatsheet=True failed while deriving before-values: {probe_res.get('error') or 'patch_ncd probe failed'}",
                                extra={"probe_result": probe_res},
                            )
                    if probe_res.get("ok"):
                        for idx_ap, ap in enumerate(probe_res.get("applied_patches") or []):
                            b_hex = str(ap.get("before_hex") or "").strip().upper()
                            if b_hex:
                                src_p = (
                                    eff_save_patches[idx_ap]
                                    if idx_ap < len(eff_save_patches) and isinstance(eff_save_patches[idx_ap], dict)
                                    else {}
                                )
                                up: dict[str, Any] = {
                                    "did_hex": ap.get("did_hex") or src_p.get("did_hex"),
                                    "start": ap.get("start") if ap.get("start") is not None else src_p.get("start"),
                                    "end": ap.get("end") if ap.get("end") is not None else src_p.get("end"),
                                    "value_hex": b_hex,
                                }
                                eff_mask = ap.get("mask_bin") or ap.get("mask") or ap.get("mask_hex") or src_p.get("mask") or src_p.get("mask_bin")
                                if eff_mask:
                                    up["mask"] = eff_mask
                                if src_p.get("memory_layout"):
                                    up["memory_layout"] = src_p["memory_layout"]
                                fn_n = str(ap.get("function") or ap.get("function_name") or "").strip()
                                if _ocm_is_trimmed_name(fn_n) and src_p.get("function_name") and not _ocm_is_trimmed_name(src_p.get("function_name")):
                                    fn_n = str(src_p["function_name"]).strip()
                                if _ocm_is_trimmed_name(fn_n) and up.get("did_hex") and up.get("start") is not None:
                                    u_st = int(up["start"])
                                    raw_u_en = up.get("end")
                                    u_en = int(raw_u_en) if raw_u_en is not None else u_st
                                    k_u = (
                                        _ocm_norm_did(up["did_hex"]),
                                        u_st,
                                        u_en,
                                        _ocm_norm_mask_bin(eff_mask, None),
                                    )
                                    fn_n = fn_name_by_coord.get(k_u, "")
                                if fn_n and not _ocm_is_trimmed_name(fn_n):
                                    up["function_name"] = fn_n
                                undo_patches.append(up)
                finally:
                    tmp_probe_ncd.unlink(missing_ok=True)

            eff_author = (cheatsheet_author or "").strip() or "AI-Bridge"
            try:
                saved = cs_catalog.save_entry(
                    caf_id=caf_id,
                    description=cheatsheet_description,
                    patches=eff_save_patches,
                    ecu_name=cheatsheet_ecu,
                    series=cheatsheet_series,
                    author=eff_author,
                    filename=cheatsheet_file,
                    overwrite=cheatsheet_overwrite,
                    mode=cheatsheet_mode,
                )
            except FileExistsError as exc:
                return err_response("ERR_ALREADY_EXISTS", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))

            saved["created_from_diff"] = created_from_diff
            saved["psdz_validated"] = psdz_validated
            if save_ocm_resolutions:
                saved["opencafdmap_resolutions"] = save_ocm_resolutions
            if diff_skipped:
                saved["diff_skipped"] = diff_skipped

            if want_undo and undo_patches:
                undo_desc = f"[UNDO] {cheatsheet_description.strip()}"
                cs_mode_norm = (cheatsheet_mode or "").strip().lower()
                undo_mode = "overwrite_entry" if (cheatsheet_overwrite or cs_mode_norm in ("overwrite_entry", "overwrite_file")) else "append"
                try:
                    undo_saved = cs_catalog.save_entry(
                        caf_id=caf_id,
                        description=undo_desc,
                        patches=undo_patches,
                        ecu_name=cheatsheet_ecu,
                        series=cheatsheet_series,
                        author=eff_author,
                        filename=cheatsheet_file,
                        overwrite=(undo_mode == "overwrite_entry"),
                        mode=undo_mode,
                    )
                    saved["undo_cheat_id"] = undo_saved["cheat_id"]
                    saved["undo_entry"] = undo_saved["entry"]
                except (FileExistsError, ValueError) as undo_exc:
                    saved.setdefault("warnings", []).append(
                        f"Undo cheat code '{undo_desc}' could not be saved ({type(undo_exc).__name__}: {undo_exc}); primary cheatsheet was saved."
                    )

            # Optionally persist newly discovered parameter/option names into OpenCAFDMap `names/my_names.tsv`
            if also_save_ocm_names and ocm_store.available:
                ocm_export_rows: list[dict[str, Any]] = []
                base_comment = (ocm_name_comment or "").strip() or f"Cheatsheet ({cheatsheet_file}): {cheatsheet_description.strip()}"
                m_ver_exp = re.search(r"\.caf\.(\d+_\d+_\d+)", eff_psdz_caf or caf_id, re.IGNORECASE)
                ver_scope_exp = m_ver_exp.group(1) if (ocm_name_verified and m_ver_exp) else ""
                for idx_p, sp in enumerate(eff_save_patches):
                    if not isinstance(sp, dict) or sp.get("start") is None or not sp.get("did_hex"):
                        continue
                    s_fn = str(sp.get("function_name") or "").strip()
                    if s_fn and not _ocm_is_trimmed_name(s_fn):
                        ocm_export_rows.append({
                            "did_hex": sp["did_hex"],
                            "start": sp["start"],
                            "end": sp.get("end", sp["start"]),
                            "mask": sp.get("mask") or sp.get("mask_bin") or "11111111b",
                            "name": s_fn,
                            "comment": base_comment,
                            "verified": bool(ocm_name_verified),
                            **({"versions": ver_scope_exp} if ver_scope_exp else {}),
                        })
                    s_opt = str(sp.get("option_name") or "").strip() or (orig_opt_names[idx_p] if idx_p < len(orig_opt_names) else "")
                    s_vh = str(sp.get("value_hex") or "").strip()
                    if s_opt and s_vh and not _ocm_is_trimmed_opt(s_opt):
                        ocm_export_rows.append({
                            "did_hex": sp["did_hex"],
                            "start": sp["start"],
                            "end": sp.get("end", sp["start"]),
                            "mask": sp.get("mask") or sp.get("mask_bin") or "11111111b",
                            "value_hex": s_vh,
                            "name": s_opt,
                            "comment": base_comment,
                            "verified": bool(ocm_name_verified),
                            **({"versions": ver_scope_exp} if ver_scope_exp else {}),
                        })
                if ocm_export_rows:
                    try:
                        ocm_exp = ocm_store.save_custom_names(
                            eff_psdz_caf or caf_id,
                            ocm_export_rows,
                            caf_structure=caf_struct_for_ocm,
                            force_override_verified=False,
                        )
                        saved["ocm_names_saved"] = ocm_exp.get("saved", [])
                        if ocm_exp.get("skipped_verified_conflicts"):
                            saved["ocm_names_skipped_verified"] = ocm_exp["skipped_verified_conflicts"]
                    except ValueError as exc:
                        saved.setdefault("warnings", []).append(f"OpenCAFDMap name export skipped: {exc}")

            # Refresh OpenCAFDMap cache so bidirectional XML cheat-sheet fallback & my_names.tsv are live immediately
            if ocm_store.available:
                ocm_store.reload(eff_psdz_caf or caf_id)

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
            except OSError as audit_exc:
                saved["audit_warning"] = f"Audit log write failed (cheatsheet entry saved): {audit_exc}"
            return _json(saved)
        if delete_cheat_id and delete_cheat_id.strip():
            try:
                deleted = cs_catalog.delete_entry(delete_cheat_id.strip())
            except KeyError as exc:
                return err_response("ERR_NOT_FOUND", str(exc))
            except ValueError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if ocm_store.available:
                ocm_store.reload()
            try:
                safety.write_audit("esys_cheatsheet_delete", {"cheat_id": delete_cheat_id.strip(), "ok": True})
            except OSError as audit_exc:
                deleted["audit_warning"] = f"Audit log write failed (cheatsheet entry deleted): {audit_exc}"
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

        eff_patches = list(patches or [])
        preset_info = None
        if preset:
            p_key = preset.strip().lower()
            preset_info = F48_CODING_PRESETS.get(p_key)
            if not preset_info:
                return err_response("ERR_INVALID_INPUT", f"Unknown coding preset '{preset}'. Available: {sorted(F48_CODING_PRESETS)}")
            eff_patches = list(preset_info["patches"]) + eff_patches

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
            eff_patches = merged_cs_patches + eff_patches

        if not caf_id:
            return err_response("ERR_INVALID_INPUT", "caf_id is required (pass exact CAFD from SVT, e.g. 'cafd_000017be.caf.062_010_112').")
        caf_id = _normalize_versioned_caf_id(caf_id)
        if not eff_patches:
            return err_response("ERR_INVALID_INPUT", "Provide `patches` list, `preset`, `cheat_id`, or `cheat_ids` (or pass list_presets=True / list_cheatsheets=True).")
        if not ncd_file_path and not fa_xml_path:
            return err_response("ERR_INVALID_INPUT", "Provide base `ncd_file_path` (from live backup) OR `fa_xml_path` (to generate factory base NCD).")

        # Auto-resolve symbolic function_name / option_name on trimmed CAFDs via OpenCAFDMap (fail-closed on ambiguity)
        ocm_resolutions: list[dict[str, Any]] = []
        ocm_caf_struct: dict[str, Any] | None = None
        needs_symbolic_ocm = any(
            isinstance(rp, dict)
            and (
                (bool(rp.get("function_name")) and (rp.get("start") is None or not (rp.get("did_hex") or rp.get("group") or rp.get("did"))))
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
                if m == "auto" and not res.get("ok") and (
                    res.get("fallback_command") == "patch_fdl"
                    or any(
                        kw in str(res.get("error") or "")
                        for kw in ("Coding 2/3", "ML_WORD", "Word-layout CAF", "use patch_fdl", "advanced-coding")
                    )
                ):
                    res = esys_java.call("patch_fdl", req, timeout_s=120.0)
                    res["fallback_from"] = "patch_ncd"
        finally:
            if preview_only:
                Path(out_path).unlink(missing_ok=True)

        if not preview_only and not out_ncd_file and res.get("ok"):
            cur_out = Path(str(res.get("out_ncd_file") or out_path))
            if cur_out.is_file() and not is_valid_esys_ncd_filename(cur_out.name):
                resolved_esys_name = format_esys_ncd_filename(
                    str(res.get("caf") or caf_id),
                    btld=str(res.get("btld") or btld or ""),
                    tag=unique_tag(),
                )
                if resolved_esys_name:
                    new_out = cur_out.parent / resolved_esys_name
                    try:
                        cur_out.replace(new_out)
                        out_path = str(new_out)
                        res["out_ncd_file"] = out_path
                    except OSError:
                        pass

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
            review_rows = []
            for ap in res.get("applied_patches") or []:
                b_hex = str(ap.get("before_hex") or "").upper()
                a_hex = str(ap.get("after_hex") or "").upper()
                r_row: dict[str, Any] = {
                    "did_hex": ap.get("did_hex"),
                    "start": ap.get("start"),
                    "end": ap.get("end"),
                    "mask": ap.get("mask_bin") or ap.get("mask") or ap.get("mask_hex"),
                    "function": ap.get("function") or ap.get("function_name") or ap.get("name"),
                    "before_hex": b_hex,
                    "before_option": ap.get("before_option"),
                    "after_hex": a_hex,
                    "after_option": ap.get("after_option"),
                    "changed": b_hex != a_hex,
                }
                if ap.get("name_source"):
                    r_row["name_source"] = ap["name_source"]
                    r_row["name_verified"] = ap.get("name_verified")
                review_rows.append(r_row)
            res["review_changes"] = review_rows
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
        return _bounded(res, prefix="patch_ncd")

    @mcp.tool(annotations=RO_OFFLINE_ANN)
    @wrap_tool_errors
    def esys_diff_compare(
        mode: str,
        caf_id: str = "",
        ncd_file_a: str = "",
        ncd_file_b: str = "",
        fa_file_a: str = "",
        fa_file_b: str = "",
        svt_file_a: str = "",
        svt_file_b: str = "",
        tal_file: str = "",
        did_filter: str = "",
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
                caf_struct = None
                try:
                    insp_d = esys_java.call("inspect_caf", {"target": eff_caf_d, **({"did_filter": did_filter} if did_filter else {})}, timeout_s=60.0)
                    if insp_d.get("ok"):
                        caf_struct = insp_d
                except Exception:
                    caf_struct = None
                ocm_store.enrich_diff_result(eff_caf_d, diff_res, caf_structure=caf_struct)
            return _bounded(diff_res, prefix="diff_ncd")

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
            return _bounded(fa_res, prefix="diff_fa")

        if m == "svt_vs_svt":
            if not svt_file_a or not svt_file_b:
                return err_response("ERR_INVALID_INPUT", "svt_file_a and svt_file_b are required for mode='svt_vs_svt'")
            return _bounded(esys_java.call("diff_svt", {"svt_file_a": svt_file_a, "svt_file_b": svt_file_b}), prefix="diff_svt")

        if m == "inspect_tal":
            if not tal_file:
                return err_response("ERR_INVALID_INPUT", "tal_file is required for mode='inspect_tal'")
            return _bounded(esys_java.call("inspect_tal", {"tal_file": tal_file}), prefix="inspect_tal")

        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Valid: ncd_vs_ncd, ncd_vs_fa, fa_vs_fa, svt_vs_svt, inspect_tal.")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def esys_kis_explorer(
        action: str,
        series: str = "",
        project: str = "",
        vehicle_info: str = "",
        istep_shipment: str = "",
        istep: str = "",
        fa_xml_path: str = "",
        svt_xml_path: str = "",
        diag_addrs: list[str] | None = None,
        limit: int = 100,
        interface: str = "ENET",
        enet_ip: str = "",
        vin: str = "",
    ) -> str:
        """Universal BMW KIS & PSdZ Intelligence Explorer (all 23 installed Baureihenverbunde): offline `list_isteps`, `update_horizon`, `istep_swes`, `potential_cafds`, `potential_swes`, `check_missing_swes`, `decode_fa_fp`, `odx_inspect` (OdxDataAccess: VCM address, HV support ECUs, RSU/PSdZ/MGU protocol map), OR live read-only `live_ecu_health`."""
        act = action.strip().lower()
        if act == "odx_inspect":
            # Never inherit stale series from a different VIN or when explicit project/vehicle_info is provided (#608)
            ctx_series_odx = (
                ""
                if (project.strip() or vehicle_info.strip())
                else str(_fresh_vehicle_ctx(arbiter, vin=vin).get("series") or "")
            )
            eff_series = (
                series.strip()
                or _extract_series_from_fa(fa_xml_path)
                or ctx_series_odx
            )
            odx_p: dict[str, Any] = {}
            if project:
                odx_p["project"] = project
            if vehicle_info:
                odx_p["vehicle_info"] = vehicle_info
            if eff_series:
                odx_p["series"] = eff_series
            if istep or istep_shipment:
                odx_p["istep_hint"] = istep or istep_shipment
            if svt_xml_path:
                odx_p["svt_file"] = svt_xml_path
            return _bounded(esys_java.call("odx_inspect", odx_p, timeout_s=60.0), prefix="odx_inspect")

        if act == "decode_fa_fp":
            if not fa_xml_path:
                return err_response("ERR_INVALID_INPUT", "fa_xml_path is required for action='decode_fa_fp'")
            fa_fp_res = esys_java.call("decode_fa_fp", {"fa_file": fa_xml_path})
            if ocm_store.available and fa_fp_res.get("ok"):
                ocm_store.enrich_fa_decode(fa_fp_res)
            return _bounded(fa_fp_res, prefix="decode_fa_fp")

        if act == "live_ecu_health":
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            eff_proj, eff_vinfo = _resolve_esys_target(arbiter, project=project, vehicle_info=vehicle_info, fa_xml_path=fa_xml_path, vin=eff_vin, psdzdata_dir=cfg.paths.psdzdata_dir, backups_dir=cfg.paths.backups_dir, safety=safety)
            res = orch.execute_readonly(
                owner="esys",
                operation="esys_live_ecu_health",
                interface=interface,
                target_ip=eff_ip,
                vin=eff_vin,
                use_esys_server=False,
                fn=lambda: esys_java.call(
                    "live_ecu_health",
                    _build_psdz_live_params(
                        interface=interface,
                        enet_ip=eff_ip,
                        project=eff_proj,
                        vehicle_info=eff_vinfo,
                        vin=eff_vin,
                        omit_empty_vin=True,
                    ),
                    timeout_s=120.0,
                ),
            )
            return _bounded(res, prefix="live_ecu_health")

        valid_kis = {"list_isteps", "update_horizon", "istep_swes", "potential_cafds", "potential_swes", "check_missing_swes"}
        if act not in valid_kis:
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: {sorted(valid_kis | {'decode_fa_fp', 'odx_inspect', 'live_ecu_health'})}")

        if series.strip() and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{1,19}", series.strip()):
            return err_response("ERR_INVALID_INPUT", f"Invalid series '{series}': expected BMW series/project identifier (e.g. 'F048', 'G020', 'S15A').")
        norm_diag_addrs: list[str] | None = None
        if diag_addrs is not None:
            norm_diag_addrs = []
            for raw_addr in diag_addrs:
                n_addr = normalize_ecu_hex(str(raw_addr or ""))
                if not n_addr:
                    return err_response("ERR_INVALID_INPUT", f"Invalid ECU hex address in diag_addrs: {raw_addr!r}")
                norm_diag_addrs.append(f"0x{n_addr}")

        # Never inherit stale series from a different VIN or when explicit project/vehicle_info is provided (#608)
        ctx_series_kis = (
            ""
            if (project.strip() or vehicle_info.strip())
            else str(_fresh_vehicle_ctx(arbiter, vin=vin).get("series") or "")
        )
        eff_series = (
            series.strip()
            or _extract_series_from_fa(fa_xml_path)
            or ctx_series_kis
        )
        p: dict[str, Any] = {
            "action": act,
            "limit": max(1, min(int(limit), 500)),
        }
        if eff_series:
            p["series"] = eff_series
        if project:
            p["project"] = project
        if vehicle_info:
            p["vehicle_info"] = vehicle_info
        if istep_shipment:
            p["istep_shipment"] = istep_shipment
        if istep:
            p["istep"] = istep
        if fa_xml_path:
            p["fa_file"] = fa_xml_path
        if svt_xml_path:
            p["svt_file"] = svt_xml_path
        if norm_diag_addrs:
            p["diag_addrs"] = norm_diag_addrs
        return _bounded(esys_java.call("kis_lookup", p, timeout_s=120.0), prefix=f"kis_{act}")
