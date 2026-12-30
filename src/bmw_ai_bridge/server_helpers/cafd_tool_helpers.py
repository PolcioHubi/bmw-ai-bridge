"""Pure stateless helpers extracted from tools/esys_cafd_tools.py (OpenCAFDMap/XML/diff/pagination)."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..cafd_norm import (
    extract_cafd_version,
    extract_cafd_version_str,
    extract_canonical_patch_mask,
    extract_logical_value_from_raw_buffer,
    normalize_did_aliases,
    normalize_hex_bytes as _norm_hex_bytes,
)
from ..cheatsheets import (
    normalize_did_hex as _normalize_cs_did_hex,
    patches_from_diff_ncd,
    validate_and_enrich_patches_with_caf,
)
from ..cheatsheets.models import _is_word_memory_layout
from ..cheatsheets.patch_targets import patch_ncd_needs_fdl_backend, protected_datagroup_reason
from ..file_io import xml_local_tag
from ..clients.esys.constants import (
    extract_esys_ncd_btld,
    replace_placeholder_btld_in_ncd_filename,
)
from ..clients.esys_client import (
    format_esys_ncd_filename,
    is_valid_esys_ncd_filename,
)
from ..mcp_helpers import err_response, unique_tag
from ..opencafdmap import (
    _parse_strict_bool as _ocm_parse_strict_bool,
    is_trimmed_name as _ocm_is_trimmed_name,
    is_trimmed_option_name as _ocm_is_trimmed_opt,
    norm_did_addr as _ocm_norm_did,
    norm_mask_bin as _ocm_norm_mask_bin,
    validate_versions_spec as _ocm_validate_versions_spec,
    version_matches_spec as _ocm_version_matches_spec,
)
from ..opencafdmap.versions import version_spec_is_exact_single as _ocm_version_spec_is_exact_single


def _validate_ocm_save_entries_with_psdz(
    esys_java: Any,
    eff_caf_target: str,
    validated_entries: list[Any],
) -> tuple[bool, dict[str, Any] | None, str | None]:
    """Validate OpenCAFDMap custom name entries against PSdZ inspect_caf and normalize coordinates."""
    if ".caf." not in eff_caf_target.lower():
        return False, None, None

    caf_ver = extract_cafd_version(eff_caf_target)
    caf_ver_str = extract_cafd_version_str(eff_caf_target)

    unique_dids: list[str] = []
    for idx_e, raw_e in enumerate(validated_entries):
        if not isinstance(raw_e, dict):
            return False, None, err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}] must be a dict.")
        try:
            dn = normalize_did_aliases(
                raw_e,
                with_prefix=True,
                allow_coding23=True,
                context=f"name_entries[{idx_e}]",
            )
        except ValueError as exc:
            return False, None, err_response("ERR_INVALID_INPUT", str(exc))
        if not dn:
            return False, None, err_response("ERR_INVALID_INPUT", f"name_entries[{idx_e}]: valid did_hex/address is required.")
        raw_e["did_hex"] = dn
        for _ak in ("address", "group", "did", "group_id", "storage_did"):
            raw_e.pop(_ak, None)
        if dn not in unique_dids:
            unique_dids.append(dn)

    caf_by_did: dict[str, dict[str, Any]] = {}
    for dn in unique_dids:
        insp = esys_java.call("inspect_caf", {"target": eff_caf_target, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
        if not insp.get("ok"):
            return (
                False,
                None,
                err_response(
                    "ERR_CAFD_VALIDATION_FAILED",
                    f"PSdZ inspect_caf failed for '{eff_caf_target}' DID {dn}: {insp.get('error')}",
                ),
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
        dn = str(ent.get("did_hex") or "").strip()
        dg = caf_by_did.get(dn.upper())
        if dg is None:
            val_errs.append(f"Entry #{idx_e}: datagroup {dn} does not exist in {eff_caf_target}.")
            continue
        protected = protected_datagroup_reason(dg)
        if protected:
            val_errs.append(f"Entry #{idx_e}: refusing to annotate protected SYSTEM/signature datagroup {dn} ({protected}).")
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
            # P1-37: preserve ALL present mask fields (mask, mask_bin, mask_hex) so conflicts are caught!
            for _mk_k in ("mask", "mask_bin", "mask_hex"):
                if _mk_k in ent and ent[_mk_k] is not None and (not isinstance(ent[_mk_k], str) or ent[_mk_k].strip() != ""):
                    probe_patch[_mk_k] = ent[_mk_k]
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
                    ent.pop("mask_bin", None)
                    ent.pop("mask_hex", None)
        # P1-35: Validate explicit versions against PSdZ-inspected version A; never auto-extend validation to unchecked versions
        try:
            ent_is_verified = _ocm_parse_strict_bool(ent.get("verified"), "verified", idx_e)
        except ValueError as exc:
            val_errs.append(str(exc))
            continue
        raw_vers = str(ent.get("versions") or "").strip()
        if raw_vers:
            try:
                norm_vers = _ocm_validate_versions_spec(raw_vers)
            except ValueError as exc:
                val_errs.append(f"Entry #{idx_e}: {exc}")
                continue
            if caf_ver is not None and not _ocm_version_matches_spec(caf_ver, norm_vers):
                val_errs.append(
                    f"Entry #{idx_e}: explicit versions '{norm_vers}' excludes PSdZ-validated CAFD version '{caf_ver_str}'."
                )
                continue
            ent["versions"] = norm_vers
            if ent_is_verified and caf_ver is not None and not _ocm_version_spec_is_exact_single(norm_vers, caf_ver):
                ent["validated_versions"] = caf_ver_str
        elif ent_is_verified and caf_ver_str:
            ent["versions"] = caf_ver_str

    if val_errs:
        return (
            False,
            None,
            err_response(
                "ERR_CAFD_VALIDATION_FAILED",
                "OpenCAFDMap entry validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                extra={"validation_errors": val_errs, "caf_id": eff_caf_target},
            ),
        )

    return True, {"caf_id": eff_caf_target, "datagroups": list(caf_by_did.values())}, None


def normalize_fa_e_ho_word_lists(
    add_list: list[str] | None,
    remove_list: list[str] | None,
    *,
    label: str = "E/HO-word",
) -> tuple[list[str], list[str]]:
    """Normalizes FA E-Wort / HO-Wort add/remove lists consistently across FA editor and FA simulation (#13)."""

    def _clean_one(raw: Any, side: str) -> str:
        if not isinstance(raw, str):
            raise ValueError(f"{label} {side} list contains non-string code: {raw!r}.")
        s = raw.strip().upper().lstrip("+-").strip()
        if not s or any(ch.isspace() for ch in s):
            raise ValueError(f"{label} {side} list contains empty or invalid code: {raw!r}.")
        return s

    norm_add: list[str] = []
    seen_add: set[str] = set()
    for item in add_list or []:
        c = _clean_one(item, "add")
        if c not in seen_add:
            seen_add.add(c)
            norm_add.append(c)

    norm_rem: list[str] = []
    seen_rem: set[str] = set()
    for item in remove_list or []:
        c = _clean_one(item, "remove")
        if c not in seen_rem:
            seen_rem.add(c)
            norm_rem.append(c)

    overlap = sorted(seen_add & seen_rem)
    if overlap:
        raise ValueError(
            f"Contradictory {label} request: code(s) {overlap} appear in both add and remove lists."
        )
    return norm_add, norm_rem


def normalize_fa_sa_code_lists(
    add_list: list[str] | None,
    remove_list: list[str] | None,
    *,
    label: str = "SA/SALAPA",
) -> tuple[list[str], list[str]]:
    """Normalizes FA SA/SALAPA add/remove lists (`6CP` == `S06CPA` == `06CP`) and rejects contradictory overlap (#21)."""
    from ..safety.standstill import normalize_sa_code

    def _clean_one(raw: Any, side: str) -> str:
        if not isinstance(raw, str):
            raise ValueError(f"{label} {side} list contains non-string code: {raw!r}.")
        s = normalize_sa_code(raw)
        if not s or any(ch.isspace() for ch in s):
            raise ValueError(f"{label} {side} list contains empty or invalid code: {raw!r}.")
        return s

    norm_add: list[str] = []
    seen_add: set[str] = set()
    for item in add_list or []:
        c = _clean_one(item, "add")
        if c not in seen_add:
            seen_add.add(c)
            norm_add.append(c)

    norm_rem: list[str] = []
    seen_rem: set[str] = set()
    for item in remove_list or []:
        c = _clean_one(item, "remove")
        if c not in seen_rem:
            seen_rem.add(c)
            norm_rem.append(c)

    overlap = sorted(seen_add & seen_rem)
    if overlap:
        raise ValueError(
            f"Contradictory {label} request: code(s) {overlap} appear in both add and remove lists after normalization."
        )
    return norm_add, norm_rem


def missing_fa_remove_codes(
    fa_xml_path: str | Path,
    *,
    sa: list[str] | None = None,
    e_words: list[str] | None = None,
    ho_words: list[str] | None = None,
) -> list[str]:
    """Returns the (normalized) codes requested for removal that the FA does not contain, so a no-op removal is visible."""
    from ..safety.standstill import normalize_sa_code

    wanted = {"sacode": sa or [], "ecode": e_words or [], "hocode": ho_words or []}
    if not any(wanted.values()):
        return []
    try:
        root = ET.parse(fa_xml_path).getroot()
    except (OSError, ET.ParseError):
        return []  # the caller's own FA parsing reports the real problem
    present: dict[str, set[str]] = {k: set() for k in wanted}
    for el in root.iter():
        kind = xml_local_tag(el.tag)
        if kind in present and el.text:
            present[kind].add(normalize_sa_code(el.text) if kind == "sacode" else el.text.strip().upper().lstrip("+-"))
    return [c for kind, codes in wanted.items() for c in codes if c.upper() not in present[kind]]


def annotate_missing_fa_codes(res: Any, missing: list[str]) -> None:
    """Adds `remove_codes_not_in_fa` and a warning to a tool response when a removal had nothing to remove."""
    if missing and isinstance(res, dict):
        res["remove_codes_not_in_fa"] = missing
        res.setdefault("warnings", []).append(
            f"Code(s) {missing} requested for removal are not in the FA, so removing them changed nothing."
        )


def _extract_nonzero_worker_btld(res: dict[str, Any]) -> str:
    for k in ("resolved_btld", "btld_id", "btld"):
        raw = str(res.get(k) or "").strip()
        if not raw:
            continue
        m = re.search(r"(?:btld[_-]?)?([0-9A-Fa-f]{8})", raw, re.IGNORECASE)
        if m and m.group(1) != "00000000":
            return m.group(1).lower()
    return ""


def _canonicalize_generated_ncd_file(
    res: Any,
    fallback_path: Path,
    *,
    caf_id_fallback: str = "",
    btld: str = "",
    src_filename_hint: str = "",
    prefer_res_btld: bool = False,
    is_auto_filename: bool = True,
) -> str | None:
    """Rename a generated/signed/patched .ncd output to canonical E-Sys naming, replacing placeholder 00000000 BTLD (#27)."""
    if not isinstance(res, dict) or not res.get("ok"):
        return None
    cur_f = Path(str(res.get("out_ncd_file") or fallback_path))
    if not cur_f.is_file():
        return None

    worker_btld = _extract_nonzero_worker_btld(res) if prefer_res_btld else ""
    explicit_btld_m = re.search(r"(?:btld[_-]?)?([0-9A-Fa-f]{8})", str(btld or "").strip(), re.IGNORECASE)
    explicit_nonzero_btld = (
        explicit_btld_m.group(1).lower()
        if (explicit_btld_m and explicit_btld_m.group(1) != "00000000")
        else ""
    )

    if is_valid_esys_ncd_filename(cur_f.name):
        if (
            is_auto_filename
            and prefer_res_btld
            and not explicit_nonzero_btld
            and worker_btld
            and extract_esys_ncd_btld(cur_f.name) == "00000000"
        ):
            updated_name = replace_placeholder_btld_in_ncd_filename(cur_f.name, worker_btld)
            if updated_name and updated_name != cur_f.name:
                new_f = cur_f.parent / updated_name
                if new_f.exists():
                    warn = (
                        f"Resolved BTLD '{worker_btld}' could not replace placeholder filename '{cur_f.name}' "
                        f"because target '{new_f.name}' already exists; keeping '{cur_f.name}'."
                    )
                    res.setdefault("warnings", []).append(warn)
                    res["filename_warning"] = warn
                    res["out_ncd_file"] = str(cur_f)
                    return str(cur_f)
                try:
                    cur_f.rename(new_f)
                    res["out_ncd_file"] = str(new_f)
                    return str(new_f)
                except OSError as exc:
                    warn = f"Failed to rename placeholder BTLD filename '{cur_f.name}' to '{new_f.name}': {exc}"
                    res.setdefault("warnings", []).append(warn)
                    res["filename_warning"] = warn
                    return str(cur_f)
        return None

    if not is_auto_filename:
        return None
    ncds = res.get("ncds")
    first_ncd_caf = ""
    if isinstance(ncds, list) and ncds and isinstance(ncds[0], dict):
        first_ncd_caf = str(ncds[0].get("caf_id") or ncds[0].get("caf") or ncds[0].get("sgbmid") or "")
    caf_hint = str(res.get("caf_id") or res.get("caf") or res.get("sgbmid") or first_ncd_caf or caf_id_fallback)
    eff_btld = explicit_nonzero_btld or worker_btld or btld
    canon = format_esys_ncd_filename(caf_hint, btld=eff_btld, tag=unique_tag())
    if not canon and src_filename_hint:
        canon = format_esys_ncd_filename(Path(src_filename_hint).name, btld=eff_btld, tag=unique_tag())
    if canon:
        new_f = cur_f.parent / canon
        if new_f.exists():
            warn = f"Canonical NCD target '{new_f.name}' already exists; keeping '{cur_f.name}'."
            res.setdefault("warnings", []).append(warn)
            res["filename_warning"] = warn
            res["out_ncd_file"] = str(cur_f)
            return str(cur_f)
        try:
            cur_f.rename(new_f)
            res["out_ncd_file"] = str(new_f)
            return str(new_f)
        except OSError:
            pass
    return None


def _compact_generate_ncd_response(gen_res: Any) -> None:
    """Strip bulky coding1_blocks/advanced_coding_hex payloads from generate_ncd output."""
    if not (isinstance(gen_res, dict) and gen_res.get("ok") and isinstance(gen_res.get("ncds"), list)):
        return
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


def _paginate_and_filter_caf_datagroups(
    res: dict[str, Any],
    *,
    query: str,
    summary_only: bool,
    offset: int,
    limit: int,
    max_options_per_fn: int,
    include_series_rules: bool,
) -> str:
    """Filter, compact, and paginate inspect_caf datagroups in-place; return response prefix."""
    if not (res.get("ok") and isinstance(res.get("datagroups"), list)):
        return "caf_inspect"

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
        return "caf_summary"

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
                            opts_slice = sorted(raw_opts, key=lambda o: q not in json.dumps(o, ensure_ascii=False).lower())[:opt_cap] if q else raw_opts[:opt_cap]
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
    return "caf_inspect"


def _check_psdz_caf_validation_resolved(
    caf_id: str,
    eff_psdz_caf: str,
    save_caf_meta: dict[str, Any],
) -> str | None:
    """Return error JSON if PSdZ validation was requested but caf_id did not resolve to a versioned .caf."""
    if not caf_id or ".caf." in eff_psdz_caf.lower():
        return None
    unres_reason = str(save_caf_meta.get("unresolved_reason") or "unresolved_caf_id")
    avail_vers = list(save_caf_meta.get("available_versions") or [])
    if unres_reason == "ambiguous_multiple_versions":
        msg = (
            f"Requested PSdZ validation for short CAFD ID '{caf_id}' is ambiguous: "
            f"{len(avail_vers)} installed versions found in PSdZData. Pass an exact versioned caf_id "
            "(e.g. from the target ECU's SVT) or validate_with_psdz=False to save an offline draft."
        )
    else:
        msg = (
            f"Requested PSdZ validation could not resolve CAFD ID '{caf_id}' to an installed versioned .caf. file "
            "(unknown or unversioned CAFD ID). Pass an exact versioned caf_id or validate_with_psdz=False to save an offline draft."
        )
    return err_response(
        "ERR_CAFD_VALIDATION_UNRESOLVED",
        msg,
        extra={
            "caf_id": caf_id,
            "reason": unres_reason,
            "available_versions": avail_vers,
            "available_versions_count": len(avail_vers),
        },
    )


def _enrich_diff_with_ocm(
    esys_java: Any,
    ocm_store: Any,
    eff_caf_id: str,
    diff_res: dict[str, Any],
    *,
    did_filter: str = "",
) -> dict[str, Any] | None:
    """Enrich a PSdZ diff response with OpenCAFDMap names using an optional inspect_caf structure."""
    caf_struct = None
    try:
        insp = esys_java.call(
            "inspect_caf",
            {"target": eff_caf_id, **({"did_filter": did_filter} if did_filter else {})},
            timeout_s=60.0,
        )
        if insp.get("ok"):
            caf_struct = insp
    except Exception:
        caf_struct = None
    ocm_store.enrich_diff_result(eff_caf_id, diff_res, caf_structure=caf_struct)
    return caf_struct


def _build_cheatsheet_patches_from_diff(
    esys_java: Any,
    ocm_store: Any,
    *,
    eff_psdz_caf: str,
    source_before_ncd_path: str,
    ncd_file_path: str,
    fa_xml_path: str,
    did_filter: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], dict[str, Any] | None, str | None]:
    """Derive forward and undo cheatsheet patches from a PSdZ NCD-vs-NCD or NCD-vs-FA diff."""
    if not eff_psdz_caf:
        return (
            [],
            [],
            [],
            None,
            err_response(
                "ERR_INVALID_INPUT",
                "caf_id (full CAFD name or 8-hex ID, e.g. 'cafd_000017be.caf.085_010_028') is required to build a cheatsheet from NCD diff.",
            ),
        )
    if not ncd_file_path:
        return (
            [],
            [],
            [],
            None,
            err_response(
                "ERR_INVALID_INPUT",
                "ncd_file_path (the target/modified .ncd) is required to build a cheatsheet from NCD diff.",
            ),
        )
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
    caf_struct_for_ocm = None
    if ocm_store.available and diff_res.get("ok") and diff_res.get("diffs"):
        caf_struct_for_ocm = _enrich_diff_with_ocm(
            esys_java, ocm_store, eff_psdz_caf, diff_res, did_filter=did_filter
        )
    try:
        eff_save_patches, undo_patches, diff_skipped = patches_from_diff_ncd(diff_res, direction=direction)
    except ValueError as exc:
        return [], [], [], caf_struct_for_ocm, err_response("ERR_INVALID_INPUT", str(exc))
    if not eff_save_patches:
        return (
            [],
            [],
            diff_skipped,
            caf_struct_for_ocm,
            err_response(
                "ERR_NO_DIFF",
                "No writable FDL differences found between baseline and target NCD; nothing to save as a cheat code.",
                extra={"skipped": diff_skipped},
            ),
        )
    return eff_save_patches, undo_patches, diff_skipped, caf_struct_for_ocm, None


def _validate_cheatsheet_patches_with_psdz(
    esys_java: Any,
    ocm_store: Any,
    *,
    eff_psdz_caf: str,
    eff_save_patches: list[Any],
    allow_trimmed_option_label: bool = False,
) -> tuple[list[Any], dict[str, Any] | None, str | None]:
    """Validate and enrich cheatsheet patches against PSdZ inspect_caf + OpenCAFDMap."""
    unique_dids: list[str] = []
    for rp in eff_save_patches:
        if isinstance(rp, dict):
            try:
                dn = normalize_did_aliases(rp, with_prefix=True, allow_coding23=True)
            except ValueError:
                dn = ""
            if dn and dn not in unique_dids:
                unique_dids.append(dn)

    caf_by_did: dict[str, dict[str, Any]] = {}
    for dn in unique_dids:
        insp = esys_java.call("inspect_caf", {"target": eff_psdz_caf, "did_filter": dn.removeprefix("0x")}, timeout_s=60.0)
        if not insp.get("ok"):
            return (
                eff_save_patches,
                None,
                err_response(
                    "ERR_CAFD_VALIDATION_FAILED",
                    f"PSdZ inspect_caf failed for '{eff_psdz_caf}' DID {dn}: {insp.get('error')}",
                ),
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

    caf_struct_for_ocm = {"caf_id": eff_psdz_caf, "datagroups": list(caf_by_did.values())} if caf_by_did else None
    enriched_patches, val_errs = validate_and_enrich_patches_with_caf(
        eff_save_patches, caf_by_did, allow_trimmed_option_label=allow_trimmed_option_label
    )
    if val_errs:
        return (
            eff_save_patches,
            caf_struct_for_ocm,
            err_response(
                "ERR_CAFD_VALIDATION_FAILED",
                "Cheatsheet validation against PSdZ CAFD failed: " + "; ".join(val_errs),
                extra={"validation_errors": val_errs},
            ),
        )
    return enriched_patches, caf_struct_for_ocm, None


def _derive_undo_patches_via_probe(
    esys_java: Any,
    exports_dir: Path,
    *,
    eff_psdz_caf: str,
    eff_save_patches: list[Any],
    ncd_file_path: str,
    fa_xml_path: str,
    generate_undo_cheatsheet: bool | None,
) -> tuple[list[dict[str, Any]], str, str | None]:
    """Run a temporary patch_ncd/patch_fdl probe to extract initial before_hex values for [UNDO]."""
    undo_patches: list[dict[str, Any]] = []
    auto_undo_partial_reason = ""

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

    tmp_probe_ncd = exports_dir / f"_probe_undo_{unique_tag()}.ncd"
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
        if patch_ncd_needs_fdl_backend(probe_res):
            probe_res = esys_java.call("patch_fdl", probe_req, timeout_s=120.0)
        if not probe_res.get("ok"):
            if generate_undo_cheatsheet is True:
                return (
                    [],
                    "",
                    err_response(
                        "ERR_UNDO_GENERATION_FAILED",
                        f"Requested generate_undo_cheatsheet=True failed while deriving before-values: {probe_res.get('error') or 'patch_ncd probe failed'}",
                        extra={"probe_result": probe_res},
                    ),
                )
            auto_undo_partial_reason = "probe_failed"
        if probe_res.get("ok"):
            for idx_ap, ap in enumerate(probe_res.get("applied_patches") or []):
                src_p = (
                    eff_save_patches[idx_ap]
                    if idx_ap < len(eff_save_patches) and isinstance(eff_save_patches[idx_ap], dict)
                    else {}
                )
                # P1-10: prefer logical shifted value over full raw buffer; reject short/missing baseline buffers
                b_logical = str(ap.get("before_logical_hex") or "").strip().upper()
                b_raw = str(ap.get("before_raw_hex") or "").strip().upper()
                b_hex = b_logical or str(ap.get("before_hex") or "").strip().upper()

                eff_did = ap.get("did_hex") or src_p.get("did_hex")
                eff_st = ap.get("start") if ap.get("start") is not None else src_p.get("start")
                eff_en = ap.get("end") if ap.get("end") is not None else src_p.get("end")
                eff_mask = ap.get("mask_bin") or ap.get("mask") or ap.get("mask_hex") or src_p.get("mask") or src_p.get("mask_bin")
                eff_ml = str(ap.get("memory_layout") or src_p.get("memory_layout") or "").strip().upper()
                eff_schema = str(ap.get("coding_schema") or src_p.get("coding_schema") or "").strip().lower()
                is_c23 = eff_schema == "coding23"

                mask_probe: dict[str, Any] = {}
                if eff_mask is not None and str(eff_mask).strip() != "":
                    if ap.get("mask_bin"):
                        mask_probe["mask_bin"] = ap["mask_bin"]
                    elif ap.get("mask_hex"):
                        mask_probe["mask_hex"] = ap["mask_hex"]
                    else:
                        mask_probe["mask"] = eff_mask
                try:
                    m_bits, m_int = extract_canonical_patch_mask(mask_probe)
                except ValueError:
                    m_bits, m_int = "", None

                # #17: Preserve full multi-unit mask width (e.g. 00FF / 0000FFFF) from source patch
                # if Java probe returned a narrower hex representation with the same bit value.
                try:
                    src_m_bits, src_m_int = extract_canonical_patch_mask(src_p) if isinstance(src_p, dict) else ("", None)
                except ValueError:
                    src_m_bits, src_m_int = "", None
                if src_m_bits and src_m_int is not None:
                    if m_int is None:
                        m_bits, m_int = src_m_bits, src_m_int
                    elif m_int == src_m_int and len(src_m_bits) > len(m_bits):
                        m_bits = src_m_bits
                raw_mbw = ap.get("mask_bit_width")
                if isinstance(raw_mbw, int) and not isinstance(raw_mbw, bool) and raw_mbw > len(m_bits) and m_int is not None:
                    m_bits = format(m_int, f"0{raw_mbw}b")

                if eff_st is not None:
                    st_i = int(eff_st)
                    en_i = int(eff_en) if eff_en is not None else st_i
                    u_b = 2 if (_is_word_memory_layout(eff_ml) or (en_i == st_i and len(m_bits) == 16)) else 1
                    span_bytes = (en_i - st_i + 1) * u_b
                    is_explicit_multi_mask = bool(m_int and m_int > 0 and (len(m_bits) > u_b * 8 or m_int > ((1 << (u_b * 8)) - 1)))

                    # If raw baseline buffer is explicitly provided, validate it is NOT short (never zero-pad)
                    if b_raw and span_bytes > 0:
                        raw_clean = _norm_hex_bytes(b_raw)
                        if not raw_clean or (len(raw_clean) // 2) < span_bytes:
                            if generate_undo_cheatsheet is True:
                                return (
                                    [],
                                    "",
                                    err_response(
                                        "ERR_UNDO_GENERATION_FAILED",
                                        f"Baseline buffer for {eff_did}@{st_i}..{en_i} is missing or shorter than {span_bytes} byte(s); refusing to zero-pad.",
                                    ),
                                )
                            auto_undo_partial_reason = "short_baseline_buffer"
                            continue

                    if not b_logical and b_hex and is_explicit_multi_mask and not is_c23 and m_int:
                        cleaned_b = _norm_hex_bytes(b_hex)
                        if cleaned_b:
                            shift = (m_int & -m_int).bit_length() - 1
                            iv = int(cleaned_b, 16)
                            if ((iv << shift) & ~m_int) != 0:
                                # Probe returned full raw buffer instead of logical shifted value -> extract logical value strictly
                                try:
                                    b_hex = extract_logical_value_from_raw_buffer(
                                        cleaned_b,
                                        m_int,
                                        span_bytes=span_bytes,
                                        is_coding23=False,
                                        context=f"UNDO {eff_did}@{st_i}..{en_i}",
                                    )
                                except ValueError as exc_b:
                                    if generate_undo_cheatsheet is True:
                                        return [], "", err_response("ERR_UNDO_GENERATION_FAILED", str(exc_b))
                                    auto_undo_partial_reason = "short_baseline_buffer"
                                    continue
                    elif not b_hex and b_raw and m_int:
                        try:
                            b_hex = extract_logical_value_from_raw_buffer(
                                b_raw,
                                m_int,
                                span_bytes=span_bytes,
                                is_coding23=is_c23,
                                context=f"UNDO {eff_did}@{st_i}..{en_i}",
                            )
                        except ValueError as exc_b:
                            if generate_undo_cheatsheet is True:
                                return [], "", err_response("ERR_UNDO_GENERATION_FAILED", str(exc_b))
                            auto_undo_partial_reason = "short_baseline_buffer"
                            continue

                if b_hex:
                    up: dict[str, Any] = {
                        "did_hex": eff_did,
                        "start": eff_st,
                        "end": eff_en,
                        "value_hex": b_hex,
                    }
                    if m_bits:
                        up["mask"] = f"{m_bits}b"
                    elif eff_mask:
                        up["mask"] = eff_mask
                    if eff_ml:
                        up["memory_layout"] = eff_ml
                    if eff_schema:
                        up["coding_schema"] = eff_schema
                    if src_p.get("ncd_data_type"):
                        up["ncd_data_type"] = src_p["ncd_data_type"]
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
                            _ocm_norm_mask_bin(up.get("mask"), None),
                        )
                        fn_n = fn_name_by_coord.get(k_u, "")
                    if fn_n and not _ocm_is_trimmed_name(fn_n):
                        up["function_name"] = fn_n
                    undo_patches.append(up)
    finally:
        tmp_probe_ncd.unlink(missing_ok=True)

    return undo_patches, auto_undo_partial_reason, None


def _export_cheatsheet_names_to_ocm(
    ocm_store: Any,
    *,
    eff_psdz_caf: str,
    caf_id: str,
    eff_save_patches: list[Any],
    orig_opt_names: list[str],
    caf_struct_for_ocm: dict[str, Any] | None,
    cheatsheet_file: str,
    cheatsheet_description: str,
    ocm_name_comment: str,
    ocm_name_verified: bool,
    saved: dict[str, Any],
) -> None:
    """Optionally export discovered cheatsheet parameter/option names to OpenCAFDMap my_names.tsv."""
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
        except (ValueError, OSError, RuntimeError) as exc:
            saved["export_error"] = str(exc)
            saved["ocm_export_error"] = str(exc)
            saved["partial"] = True
            saved.setdefault("warnings", []).append(f"OpenCAFDMap name export failed (cheatsheet entry saved): {exc}")


def _build_preview_review_rows(applied_patches: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Format applied_patches into compact before/after review rows for preview_only mode."""
    review_rows = []
    for ap in applied_patches:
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
    return review_rows


def _paginate_coding_plan_diff(
    res: dict[str, Any],
    *,
    offset: int,
    limit: int,
) -> int | None:
    """Paginate diff_groups or diffs in-place; return raw_only_blocks hint for diff_groups mode."""
    if not res.get("ok"):
        return None
    if isinstance(res.get("diff_groups"), list):
        off = max(0, int(offset))
        lim = max(1, min(int(limit), 300))
        paged_groups = []
        total_fns = 0
        returned_fns = 0
        raw_only_blocks = 0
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
                raw_only_blocks += 1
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
        return raw_only_blocks
    if isinstance(res.get("diffs"), list):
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
    return None
