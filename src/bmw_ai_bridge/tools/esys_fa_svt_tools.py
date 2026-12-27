"""E-Sys offline FA/VO editor and KIS PSdZData explorer tools."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field

from ..file_io import atomic_write_bytes
from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    RO_LIVE_ANN,
    err_response,
    unique_tag,
)
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
    extract_series_from_fa as _extract_series_from_fa,
)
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
    _stage_nhtsa_safe_fa_for_vcm_write,
)
from .context import ServerContext
from .param_types import (
    ConfirmPlanHashParam,
    ConfirmStationaryParam,
    DiagAddrsParam,
    DryRunParam,
    EnetIpParam,
    FaXmlPathParam,
    InterfaceParam,
    LimitParam,
    ProjectParam,
    RpmParam,
    SeriesHintParam,
    SvtXmlPathParam,
    UseServerParam,
    VehicleInfoParam,
    VinParam,
    VoltageParam,
)


def _validate_input_file_path(raw: str, label: str) -> tuple[str, str] | None:
    """Validates a required input file path BEFORE any filesystem probe or XML parse."""
    s = str(raw or "")
    if not s or not s.strip():
        return ("ERR_INVALID_INPUT", f"{label} must not be empty or whitespace")
    if "\0" in s or "\r" in s or "\n" in s:
        return ("ERR_INVALID_INPUT", f"Invalid {label}: {raw!r}")
    norm_s = s.strip().replace("/", "\\")
    if norm_s.startswith("\\\\"):
        return ("ERR_INVALID_INPUT", f"Refusing UNC/device path {label}: {raw!r}")
    colon_tail = (
        norm_s[2:]
        if (len(norm_s) >= 3 and norm_s[0].isalpha() and norm_s[1] == ":" and norm_s[2] == "\\")
        else norm_s
    )
    if ":" in colon_tail:
        return ("ERR_INVALID_INPUT", f"Refusing NTFS ADS/colon path {label}: {raw!r}")
    try:
        _assert_no_symlink_or_junction(Path(s), label)
    except OSError as exc:
        return ("ERR_INVALID_INPUT", str(exc))
    if not Path(s).is_file():
        return ("ERR_FILE_NOT_FOUND", f"{label} not found: {raw}")
    return None


def register_esys_fa_svt_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    esys_cli = ctx.esys_cli
    esys_java = ctx.esys_java
    ocm_store = ctx.ocm_store
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def esys_fa_edit(
        fa_xml_path: FaXmlPathParam,
        vin: VinParam = "",
        set_type_key: Annotated[str, Field(description="New 4-char BMW typeKey (e.g. 'HT31').")] = "",
        set_series: Annotated[str, Field(description="New BMW series code (e.g. 'F048').")] = "",
        set_time_criteria: Annotated[str, Field(description="New 4-digit production timeCriteria (e.g. '0719').")] = "",
        set_colour_code: Annotated[str, Field(description="New exterior paint colourCode (e.g. '0475').")] = "",
        set_fabric_code: Annotated[str, Field(description="New interior upholstery fabricCode (e.g. 'KCSW').")] = "",
        add_salapa: Annotated[list[str] | None, Field(description="SALAPA option codes to add (e.g. ['6CP', '5AS']).")] = None,
        remove_salapa: Annotated[list[str] | None, Field(description="SALAPA option codes to remove.")] = None,
        add_e_codes: Annotated[list[str] | None, Field(description="E-words to add to FA.")] = None,
        remove_e_codes: Annotated[list[str] | None, Field(description="E-words to remove from FA.")] = None,
        add_ho_codes: Annotated[list[str] | None, Field(description="HO-words to add to FA.")] = None,
        remove_ho_codes: Annotated[list[str] | None, Field(description="HO-words to remove from FA.")] = None,
        validate_with_psdz: Annotated[bool, Field(description="Validate edited FA via PSdZ decode_fa_fp.")] = True,
        include_fp_criteria: Annotated[bool, Field(description="Include full FP criteria_by_category map in response.")] = False,
        allow_vin_change: Annotated[bool, Field(description="Allow overwriting a different existing VIN in FA header.")] = False,
        write_to_vcm: Annotated[bool, Field(description="Write validated FA to vehicle VCM Master.")] = False,
        write_backup_too: Annotated[bool, Field(description="Also write FA to vehicle VCM Backup.")] = False,
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        use_server: UseServerParam = False,
        dry_run: DryRunParam = True,
    ) -> str:
        """XSD-compliant universal BMW FA/VO XML editor with mandatory PSdZ validation before live VCM writes, English/German SALAPA diff (`decode_fa_fp`), header `vinLong` sync, and safe VCM Master+Backup write."""
        if vin and vin.strip() and not is_valid_vin(vin):
            return err_response(
                "ERR_INVALID_INPUT",
                f"Invalid vin '{vin}': must be a valid 17-character BMW VIN (alphanumeric, no I/O/Q).",
            )
        fa_path_err = _validate_input_file_path(fa_xml_path, "FA XML")
        if fa_path_err is not None:
            return err_response(fa_path_err[0], fa_path_err[1])
        src = Path(fa_xml_path)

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
        atomic_write_bytes(out_fa, fa_xml_bytes)

        psdz_validation: dict[str, Any] | None = None
        must_validate = validate_with_psdz or write_to_vcm
        if must_validate:
            try:
                # Forward diff: fa_file=original src -> fa_file_b=edited out_fa (checks valid_b for edited FA!)
                psdz_validation = esys_java.call("decode_fa_fp", {"fa_file": str(src), "fa_file_b": str(out_fa)}, timeout_s=60.0)
            except Exception as e:
                psdz_validation = {"ok": False, "warning": f"PSdZ FA validation failed: {e}"}
            if isinstance(psdz_validation, dict):
                if not include_fp_criteria:
                    if ocm_store.available:
                        try:
                            ocm_store.enrich_fp_payload(psdz_validation)
                        except Exception:  # noqa: BLE001
                            pass
                    if isinstance(psdz_validation.get("criteria_by_category"), dict):
                        psdz_validation["criteria_category_count"] = len(psdz_validation.pop("criteria_by_category"))
                    if isinstance(psdz_validation.get("criteria_by_category_b"), dict):
                        psdz_validation["criteria_category_b_count"] = len(psdz_validation.pop("criteria_by_category_b"))
                if "standard_fa" in psdz_validation:
                    psdz_validation["source_vs_edited_note"] = (
                        "standard_fa reflects source_fa (BEFORE edit); final post-edit FA is in edited_standard_fa (and psdz_validation.standard_fa_b)."
                    )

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
                time_criteria_hint=(std_fa.get("timeCriteria", "") or "").strip().upper(),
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
                # P0-03: Re-check original telemetry freshness right before -writeVcmMaster
                stale_before_master = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
                if stale_before_master is not None:
                    return {
                        **out_l,
                        **stale_before_master,
                        "ok": False,
                        "partial_ok": False,
                        "completed_steps": [],
                    }
                args_m = ["-writeVcmMaster", "FA", *conn_args, "-in", vcm_fa_live]
                m_res = esys_cli.run_batch(args_m, use_server=use_server, dry_run=False, log_prefix="vcm_write")
                out_l["vcm_write_master"] = m_res
                if not m_res.get("ok"):
                    out_l["ok"] = False
                    if write_backup_too:
                        out_l["vcm_write_backup"] = {"ok": False, "skipped": True, "reason": "Aborted backup write because Master VCM write failed."}
                elif write_backup_too:
                    # P0-03: Re-check original telemetry freshness after Master VCM write and right before Backup VCM write!
                    stale_before_backup = orch.assert_telemetry_fresh_before_mutation(spec, ctx)
                    if stale_before_backup is not None:
                        out_l["vcm_write_backup"] = {
                            **stale_before_backup,
                            "skipped": True,
                            "reason": "Aborted VCM Backup write because live telemetry expired after VCM Master write.",
                        }
                        out_l["ok"] = False
                        out_l["partial_ok"] = True
                        out_l["completed_steps"] = ["vcm_write_master"]
                        out_l["blocked_by_safety"] = True
                        out_l["error_code"] = stale_before_backup["error_code"]
                        out_l["error"] = (
                            f"VCM Master FA write succeeded, but live telemetry expired before VCM Backup write "
                            f"({stale_before_backup.get('telemetry_failure_reason', 'stale')}). "
                            "VCM Backup was NOT started; refresh telemetry via vehicle_connect before writing VCM Backup."
                        )
                        out_l["telemetry_failure_reason"] = stale_before_backup.get("telemetry_failure_reason", "")
                        return out_l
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
        try:
            safety.write_audit("esys_fa_edit", {"edited_fa": str(out_fa), "changes": changes, "write_to_vcm": False, "ok": res["ok"]})
        except Exception as audit_err:
            res = dict(res)
            res["audit_write_ok"] = False
            res["audit_write_error"] = f"{type(audit_err).__name__}: {audit_err}"
            res["post_publish_error"] = {"stage": "audit_log", "error": f"{type(audit_err).__name__}: {audit_err}"}
        return _bounded(res, prefix="fa_edit")

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def esys_kis_explorer(
        action: Annotated[
            str,
            Field(
                description="KIS/PSdZ action: list_isteps, update_horizon, istep_swes, potential_cafds, decode_fa_fp, odx_inspect, live_ecu_health, etc."
            ),
        ],
        series: SeriesHintParam = "",
        project: ProjectParam = "",
        vehicle_info: VehicleInfoParam = "",
        istep_shipment: Annotated[str, Field(description="Shipment/factory I-Step string (e.g. 'F056-18-07-530').")] = "",
        istep: Annotated[str, Field(description="Target or current I-Step string.")] = "",
        fa_xml_path: FaXmlPathParam = "",
        svt_xml_path: SvtXmlPathParam = "",
        diag_addrs: DiagAddrsParam = None,
        limit: LimitParam = 100,
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        vin: VinParam = "",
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
            if ocm_store.available and isinstance(fa_fp_res, dict) and fa_fp_res.get("ok"):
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
        eff_limit = max(1, min(int(limit), 500))
        p: dict[str, Any] = {
            "action": act,
            "limit": eff_limit,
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
        kis_res = esys_java.call("kis_lookup", p, timeout_s=120.0)
        kis_res = _normalize_kis_pagination(act, kis_res, page_limit=eff_limit)
        return _bounded(kis_res, prefix=f"kis_{act}")


def _normalize_kis_pagination(action: str, res: Any, *, page_limit: int) -> Any:
    """Ensures consistent page-aligned representations, total counts, page_size, and `truncated` across KIS actions (P2-13)."""
    if not isinstance(res, dict) or res.get("ok") is not True:
        return res

    out = dict(res)
    out["page_size"] = page_limit

    if action == "check_missing_swes":
        raw_missing = out.get("missing_sgbmids")
        raw_by_class = out.get("missing_by_class")
        missing_list = [str(x) for x in raw_missing] if isinstance(raw_missing, list) else []

        item_to_class: dict[str, str] = {}
        class_total_items = 0
        if isinstance(raw_by_class, dict):
            for cls_name, cls_items in raw_by_class.items():
                if isinstance(cls_items, list):
                    class_total_items += len(cls_items)
                    for it in cls_items:
                        s_it = str(it)
                        if s_it not in item_to_class:
                            item_to_class[s_it] = str(cls_name)

        reported_total = out.get("total_missing_count")
        if not isinstance(reported_total, int) or isinstance(reported_total, bool):
            reported_total = out.get("missing_count")
        if not isinstance(reported_total, int) or isinstance(reported_total, bool):
            reported_total = 0
        total_missing = max(reported_total, len(missing_list), class_total_items)

        page_items = missing_list[:page_limit]
        page_by_class: dict[str, list[str]] = {}
        for it in page_items:
            cls = item_to_class.get(it)
            if not cls:
                cls = it.split("_", 1)[0].upper() if "_" in it else "OTHER"
            page_by_class.setdefault(cls, []).append(it)

        truncated = bool(out.get("truncated")) or (total_missing > len(page_items))
        out["missing_sgbmids"] = page_items
        out["missing_by_class"] = page_by_class
        out["missing_count"] = total_missing
        out["total_missing_count"] = total_missing
        out["total_count"] = total_missing
        out["returned_count"] = len(page_items)
        out["truncated"] = truncated
        return out

    if action == "potential_cafds":
        raw_mappings = out.get("mappings")
        mappings_list = list(raw_mappings) if isinstance(raw_mappings, list) else []
        rep_total_raw = out.get("total_mapping_count")
        if not isinstance(rep_total_raw, int) or isinstance(rep_total_raw, bool):
            rep_total_raw = out.get("total_count")
        if not isinstance(rep_total_raw, int) or isinstance(rep_total_raw, bool):
            rep_total_raw = out.get("mapping_count")
        rep_total = rep_total_raw if (isinstance(rep_total_raw, int) and not isinstance(rep_total_raw, bool)) else 0
        total_mappings = max(rep_total, len(mappings_list))
        page_mappings = mappings_list[:page_limit]
        truncated = bool(out.get("truncated")) or (total_mappings > len(page_mappings))
        out["mappings"] = page_mappings
        out["mapping_count"] = len(page_mappings)
        out["returned_count"] = len(page_mappings)
        out["total_mapping_count"] = total_mappings
        out["total_count"] = total_mappings
        out["truncated"] = truncated
        return out

    if action == "potential_swes":
        raw_ecus = out.get("ecus")
        ecus_list = list(raw_ecus) if isinstance(raw_ecus, list) else []
        rep_total_raw = out.get("total_ecu_count")
        if not isinstance(rep_total_raw, int) or isinstance(rep_total_raw, bool):
            rep_total_raw = out.get("total_count")
        if not isinstance(rep_total_raw, int) or isinstance(rep_total_raw, bool):
            rep_total_raw = out.get("ecu_count")
        rep_total = rep_total_raw if (isinstance(rep_total_raw, int) and not isinstance(rep_total_raw, bool)) else 0
        total_ecus = max(rep_total, len(ecus_list))
        page_ecus = ecus_list[:page_limit]
        truncated = bool(out.get("truncated")) or (total_ecus > len(page_ecus))
        out["ecus"] = page_ecus
        out["ecu_count"] = len(page_ecus)
        out["returned_count"] = len(page_ecus)
        out["total_ecu_count"] = total_ecus
        out["total_count"] = total_ecus
        out["truncated"] = truncated
        return out

    if action in ("update_horizon", "list_isteps"):
        raw_isteps = out.get("isteps")
        if isinstance(raw_isteps, list):
            total_c = out.get("total_count")
            total_n = total_c if (isinstance(total_c, int) and not isinstance(total_c, bool)) else len(raw_isteps)
            out["truncated"] = bool(out.get("truncated")) or (total_n > len(raw_isteps))
            out["returned_count"] = len(raw_isteps)
    elif action == "istep_swes":
        raw_ecus = out.get("ecus")
        if isinstance(raw_ecus, list):
            total_c = out.get("total_ecu_count")
            total_n = total_c if (isinstance(total_c, int) and not isinstance(total_c, bool)) else len(raw_ecus)
            out["truncated"] = bool(out.get("truncated")) or (total_n > len(raw_ecus))
            out["returned_count"] = len(raw_ecus)
    return out
