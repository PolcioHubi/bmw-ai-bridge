from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from ..cafd_norm import extract_canonical_patch_mask, validate_mask_width_against_caf
from ..cheatsheets.patch_targets import caf_function_id, normalize_patch_function_id_aliases
from .fa_options import _norm_opt_code
from .versions import (
    _parse_int_pair,
    build_layout_hashes,
    compute_layout_hash,
    extract_cafd_id,
    extract_cafd_version,
    is_trimmed_name,
    is_trimmed_option_name,
    norm_did_addr,
    norm_mask_bin,
    norm_value_hex,
    parse_strict_int,
)

if TYPE_CHECKING:
    from .store import OpenCafdMapStore


def enrich_caf_payload(store: OpenCafdMapStore, caf_id: str, res: dict[str, Any]) -> dict[str, Any]:
    """Enriches `inspect_caf` (`datagroups`) or `decode_blocks` (`decoded_groups`) in-place before filtering."""
    if not isinstance(res, dict) or not res.get("ok"):
        return res
    eff_caf = caf_id or str(res.get("caf_id") or res.get("caf") or "")
    cid = extract_cafd_id(eff_caf)
    if not cid or not store.available:
        return res
    caf_ver = (
        extract_cafd_version(eff_caf)
        or extract_cafd_version(str(res.get("caf_id") or ""))
        or extract_cafd_version(str(res.get("caf") or ""))
    )

    tbl = store.get_table(cid)
    ecu_names = store.lookup_ecu_for_cafd(cid)

    groups_key = "datagroups" if isinstance(res.get("datagroups"), list) else (
        "decoded_groups" if isinstance(res.get("decoded_groups"), list) else ""
    )
    if not groups_key:
        return res

    mapped_groups = 0
    mapped_funcs = 0
    mapped_opts = 0
    annotated_rules = 0
    source_counts: dict[str, int] = {}

    for dg in res[groups_key]:
        if not isinstance(dg, dict):
            continue
        addr = norm_did_addr(dg.get("did_hex") or dg.get("address"))
        fn_key = "functions" if isinstance(dg.get("functions"), list) else (
            "decoded_functions" if isinstance(dg.get("decoded_functions"), list) else ""
        )
        fns = dg.get(fn_key) if fn_key else []
        lhash = compute_layout_hash(fns) if isinstance(fns, list) else ""
        if lhash:
            dg["layout_hash"] = lhash

        grp_name_key = "name" if "name" in dg else ("group_name" if "group_name" in dg else "name")
        if tbl is not None and is_trimmed_name(dg.get(grp_name_key)):
            ghit = tbl.resolve_group(addr, lhash, caf_version=caf_ver)
            if ghit and ghit.name:
                dg[grp_name_key] = ghit.name
                dg["name_source"] = ghit.source
                dg["name_verified"] = ghit.verified
                mapped_groups += 1
                source_counts[ghit.source] = source_counts.get(ghit.source, 0) + 1

        for fn in fns or []:
            if not isinstance(fn, dict):
                continue
            pair = _parse_int_pair(fn.get("start"), fn.get("end"))
            mk = norm_mask_bin(fn.get("mask"), fn.get("mask_bin"))
            if tbl is not None and pair is not None:
                st_i, en_i = pair
                fhit = tbl.resolve_function(addr, lhash, st_i, en_i, mk, caf_version=caf_ver)
                if fhit:
                    if fhit.name and is_trimmed_name(fn.get("name")):
                        fn["name"] = fhit.name
                        fn["name_source"] = fhit.source
                        fn["name_verified"] = fhit.verified
                        mapped_funcs += 1
                        source_counts[fhit.source] = source_counts.get(fhit.source, 0) + 1
                    if fhit.comment and not fn.get("comment"):
                        fn["comment"] = fhit.comment
                if is_trimmed_name(fn.get("name")):
                    fn_cands = tbl.get_cs_xml_candidates(addr, st_i, en_i, mk, caf_version=caf_ver)
                    if fn_cands:
                        fn["name_candidates"] = fn_cands

                # Enrich decode_blocks live_option
                live_hex = fn.get("live_hex")
                if live_hex and is_trimmed_option_name(fn.get("live_option")):
                    vhit = tbl.resolve_value(addr, lhash, st_i, en_i, mk, str(live_hex), caf_version=caf_ver)
                    if vhit and vhit.name:
                        fn["live_option"] = vhit.name
                        fn["live_option_source"] = vhit.source
                        fn["live_option_verified"] = vhit.verified

            # Enrich options[] names + SA titles from series_rules
            for opt in fn.get("options") or []:
                if not isinstance(opt, dict):
                    continue
                vh = opt.get("value_hex")
                if tbl is not None and pair is not None and vh and is_trimmed_option_name(opt.get("name")):
                    vhit = tbl.resolve_value(addr, lhash, pair[0], pair[1], mk, str(vh), caf_version=caf_ver)
                    if vhit and vhit.name:
                        opt["name"] = vhit.name
                        opt["name_source"] = vhit.source
                        opt["name_verified"] = vhit.verified
                        mapped_opts += 1
                    else:
                        opt_cands = tbl.get_cs_xml_value_candidates(addr, pair[0], pair[1], mk, str(vh), caf_version=caf_ver)
                        if opt_cands:
                            opt["name_candidates"] = opt_cands
                srules = opt.get("series_rules")
                if srules:
                    sa_titles = store.annotate_rule_sa_titles(srules)
                    if sa_titles:
                        opt["rule_sa_titles"] = sa_titles
                        annotated_rules += 1

    if mapped_groups or mapped_funcs or mapped_opts or annotated_rules or ecu_names:
        res["opencafdmap"] = {
            "enabled": True,
            "cafd_id": cid,
            "ecu_names": ecu_names,
            "mapped_groups": mapped_groups,
            "mapped_functions": mapped_funcs,
            "mapped_options": mapped_opts,
            "annotated_rule_options": annotated_rules,
            "sources": source_counts,
        }
    return res


def enrich_diff_result(
    store: OpenCafdMapStore,
    caf_id: str,
    res: dict[str, Any],
    caf_structure: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enriches `diff_ncd` (`diffs[]`) and `diff_fa_coding` (`diff_groups[]` / `diffs[]`) with OpenCAFDMap names."""
    if not isinstance(res, dict) or not res.get("ok"):
        return res
    eff_caf = caf_id or str(res.get("caf") or res.get("caf_id") or "")
    cid = extract_cafd_id(eff_caf)
    if not cid or not store.available:
        return res
    caf_ver = (
        extract_cafd_version(eff_caf)
        or extract_cafd_version(str(res.get("caf_id") or ""))
        or extract_cafd_version(str(res.get("caf") or ""))
        or (
            extract_cafd_version(str(caf_structure.get("caf_id") or ""))
            if isinstance(caf_structure, dict)
            else None
        )
    )
    tbl = store.get_table(cid)
    if tbl is None:
        return res

    # Precompute exact per-DID layout hashes from caf_structure if provided
    lhash_by_addr = build_layout_hashes(caf_structure)

    mapped_rows = 0

    def _enrich_row(row: dict[str, Any], addr: str) -> None:
        nonlocal mapped_rows
        lhash = lhash_by_addr.get(addr, "")
        if is_trimmed_name(row.get("datagroup")):
            ghit = tbl.resolve_group(addr, lhash, caf_version=caf_ver)
            if ghit and ghit.name:
                row["datagroup"] = ghit.name
                row["datagroup_source"] = ghit.source
        pair = _parse_int_pair(row.get("start"), row.get("end"))
        raw_mh = row.get("mask_hex")
        mh_pref = (
            f"0x{str(raw_mh).strip()}"
            if (raw_mh is not None and str(raw_mh).strip() and not str(raw_mh).strip().lower().startswith("0x"))
            else raw_mh
        )
        mk = norm_mask_bin(row.get("mask") or mh_pref, row.get("mask_bin"))
        if pair is None:
            return
        st_i, en_i = pair
        fname_key = "function_name" if "function_name" in row else "name"
        fhit = tbl.resolve_function(addr, lhash, st_i, en_i, mk, caf_version=caf_ver)
        if fhit:
            if fhit.name and is_trimmed_name(row.get(fname_key)):
                row[fname_key] = fhit.name
                row["name_source"] = fhit.source
                row["name_verified"] = fhit.verified
                mapped_rows += 1
            if fhit.comment and not row.get("comment"):
                row["comment"] = fhit.comment
        for v_key, o_key in (
            ("value_a_hex", "option_a"),
            ("value_b_hex", "option_b"),
            ("before_hex", "before_option"),
            ("after_hex", "after_option"),
        ):
            vh = row.get(v_key)
            if vh and is_trimmed_option_name(row.get(o_key)):
                vhit = tbl.resolve_value(addr, lhash, st_i, en_i, mk, str(vh), caf_version=caf_ver)
                if vhit and vhit.name:
                    row[o_key] = vhit.name
                    row[f"{o_key}_source"] = vhit.source
                    row[f"{o_key}_verified"] = vhit.verified

    if isinstance(res.get("diffs"), list):
        for row in res["diffs"]:
            if isinstance(row, dict) and row.get("did_hex"):
                _enrich_row(row, norm_did_addr(row["did_hex"]))

    if isinstance(res.get("diff_groups"), list):
        for dg in res["diff_groups"]:
            if not isinstance(dg, dict):
                continue
            addr = norm_did_addr(dg.get("did_hex") or dg.get("address"))
            lhash = lhash_by_addr.get(addr, "")
            grp_key = (
                "name"
                if "name" in dg
                else ("group_name" if "group_name" in dg else ("datagroup" if "datagroup" in dg else "name"))
            )
            if addr and is_trimmed_name(dg.get(grp_key)):
                ghit = tbl.resolve_group(addr, lhash, caf_version=caf_ver)
                if ghit and ghit.name:
                    dg[grp_key] = ghit.name
                    dg["name_source"] = ghit.source
                    dg["name_verified"] = ghit.verified
            for fn in (dg.get("diff_functions") or dg.get("functions") or []):
                if isinstance(fn, dict) and addr:
                    _enrich_row(fn, addr)

    if mapped_rows or lhash_by_addr:
        res["opencafdmap"] = {
            "enabled": True,
            "cafd_id": cid,
            "ecu_names": store.lookup_ecu_for_cafd(cid),
            "mapped_diff_rows": mapped_rows,
        }
    return res


def resolve_symbolic_patches(
    store: OpenCafdMapStore,
    caf_id: str,
    patches: list[dict[str, Any]],
    caf_structure: dict[str, Any],
    *,
    allow_unverified: bool = False,
    preserve_function_name: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Resolves symbolic `function_name` and/or `option_name` in patches on trimmed CAFDs via OpenCAFDMap.

    Fail-closed: if a symbolic `function_name` matches multiple distinct byte coordinates in the CAFD,
    returns an explicit ambiguity error rather than guessing.
    """
    if not isinstance(caf_structure, dict):
        return list(patches), [], []
    eff_caf = caf_id or str(caf_structure.get("caf_id") or "")
    cid = extract_cafd_id(eff_caf)
    caf_ver = (
        extract_cafd_version(eff_caf)
        or extract_cafd_version(str(caf_structure.get("caf_id") or ""))
        or extract_cafd_version(str(caf_structure.get("caf") or ""))
    )
    tbl = store.get_table(cid) if cid and store.available else None
    if tbl is None:
        return list(patches), [], []

    # Build index of all real functions in this exact CAFD version + their OpenCAFDMap names
    dgs = caf_structure.get("datagroups") or []
    by_name: dict[str, list[dict[str, Any]]] = {}
    by_coord: dict[tuple[str, int, int, str], dict[str, Any]] = {}
    lhash_by_addr: dict[str, str] = {}

    for dg in dgs:
        if not isinstance(dg, dict):
            continue
        addr = norm_did_addr(dg.get("did_hex") or dg.get("address"))
        fns = dg.get("functions") or []
        lhash = compute_layout_hash(fns) if isinstance(fns, list) else ""
        lhash_by_addr[addr] = lhash
        for fn in fns:
            if not isinstance(fn, dict):
                continue
            pair = _parse_int_pair(fn.get("start"), fn.get("end"))
            if pair is None:
                continue
            st_i, en_i = pair
            mk = norm_mask_bin(fn.get("mask"), fn.get("mask_bin"))
            fhit = tbl.resolve_function(addr, lhash, st_i, en_i, mk, caf_version=caf_ver)
            raw_name = str(fn.get("name") or "").strip()
            is_already_enriched = bool(fn.get("name_source")) or ("name_verified" in fn)
            if is_already_enriched:
                if fhit and fhit.name:
                    eff_name = fhit.name
                    eff_source = fhit.source
                    eff_verified = fhit.verified
                else:
                    eff_name = raw_name if not is_trimmed_name(raw_name) else ""
                    eff_source = str(fn.get("name_source") or "enriched")
                    eff_verified = bool(fn.get("name_verified"))
            elif not is_trimmed_name(raw_name):
                eff_name = raw_name
                eff_source = "psdz"
                eff_verified = True
            else:
                eff_name = fhit.name if fhit else ""
                eff_source = fhit.source if fhit else ""
                eff_verified = fhit.verified if fhit else False
            rec = {
                "addr": addr,
                "did_hex": f"0x{addr}",
                "lhash": lhash,
                "start": st_i,
                "end": en_i,
                "mask": fn.get("mask"),
                "mask_bin": mk,
                "index": fn.get("index"),
                "id": caf_function_id(fn),
                "name": eff_name,
                "source": eff_source,
                "verified": eff_verified,
                "options": fn.get("options") or [],
            }
            by_coord[(addr, st_i, en_i, mk)] = rec
            if eff_name:
                by_name.setdefault(eff_name.lower(), []).append(rec)

    resolved_out: list[dict[str, Any]] = []
    audit_notes: list[dict[str, Any]] = []
    errors: list[str] = []

    def _parse_int_coord(raw_val: Any) -> int | None:
        if raw_val is None or (isinstance(raw_val, str) and not raw_val.strip()):
            return None
        try:
            return parse_strict_int(raw_val, field_name="coord", allow_hex=True)
        except ValueError:
            return None

    for idx_p, raw_patch in enumerate(patches):
        if not isinstance(raw_patch, dict):
            resolved_out.append(raw_patch)
            continue
        p = dict(raw_patch)
        has_start_val = p.get("start") is not None and str(p.get("start")).strip() != ""
        has_end_val = p.get("end") is not None and str(p.get("end")).strip() != ""
        has_coords = has_start_val and bool(p.get("did_hex") or p.get("group") or p.get("did"))
        req_did = norm_did_addr(p.get("did_hex") or p.get("group") or p.get("did") or "")
        raw_p_mh = p.get("mask_hex")
        p_mh_pref = (
            f"0x{str(raw_p_mh).strip()}"
            if (raw_p_mh is not None and str(raw_p_mh).strip() and not str(raw_p_mh).strip().lower().startswith("0x"))
            else raw_p_mh
        )
        p_mask_arg = p.get("mask") if (p.get("mask") is not None and str(p.get("mask")).strip() != "") else p_mh_pref
        req_fname = str(p.get("function_name") or "").strip()
        req_opt = str(p.get("option_name") or "").strip()
        has_val_hex = bool(str(p.get("value_hex") or "").strip())

        matched_rec: dict[str, Any] | None = None

        # 1. Resolve symbolic function_name -> coordinates when coords are missing
        # #11: Treat ALL explicit selectors (function_name, function_index/index, start, end, mask/mask_bin/mask_hex)
        # as simultaneous constraints; ONLY fill missing fields and fail on any conflict.
        req_start_v = _parse_int_coord(p.get("start")) if has_start_val else None
        req_end_v = _parse_int_coord(p.get("end")) if has_end_val else None
        raw_req_idx = p.get("function_index") if p.get("function_index") is not None else p.get("index")
        req_idx_v = _parse_int_coord(raw_req_idx) if (raw_req_idx is not None and str(raw_req_idx).strip() != "") else None
        try:
            req_mask_bits, req_mask_int = extract_canonical_patch_mask(p, context=f"Patch #{idx_p}")
            req_fn_id = normalize_patch_function_id_aliases(p, context=f"Patch #{idx_p}")
        except ValueError as exc_mk:
            errors.append(str(exc_mk))
            resolved_out.append(p)
            continue

        def _rec_selector_conflict(rec: dict[str, Any]) -> str | None:
            if req_start_v is not None and rec["start"] != req_start_v:
                return f"start={req_start_v} conflicts with CAF function start={rec['start']}"
            if req_end_v is not None and rec["end"] != req_end_v:
                return f"end={req_end_v} conflicts with CAF function end={rec['end']}"
            if req_idx_v is not None and rec.get("index") is not None:
                try:
                    if int(rec["index"]) != req_idx_v:
                        return f"function_index={req_idx_v} conflicts with CAF function index={rec['index']}"
                except (TypeError, ValueError):
                    pass
            if req_fn_id and rec["id"] and rec["id"].lower() != req_fn_id.lower():
                return f"function_id={req_fn_id} conflicts with CAF function id={rec['id']}"
            if req_mask_int is not None:
                rec_mb = str(rec.get("mask_bin") or "").removesuffix("b").removesuffix("B")
                if rec_mb:
                    span_u = max(1, int(rec["end"]) - int(rec["start"]) + 1)
                    try:
                        validate_mask_width_against_caf(
                            req_mask_bits,
                            rec_mb,
                            span_units=span_u,
                            context=f"Patch #{idx_p}",
                        )
                    except ValueError as exc_w:
                        return str(exc_w)
            return None

        if not has_coords and req_fname:
            cands = list(by_name.get(req_fname.lower(), []))
            if req_did:
                cands = [c for c in cands if c["addr"] == req_did]
            # Deduplicate identical coordinates
            uniq: dict[tuple[str, int, int, str], dict[str, Any]] = {}
            for c in cands:
                uniq[(c["addr"], c["start"], c["end"], c["mask_bin"])] = c
            cands = list(uniq.values())
            if cands:
                compatible: list[dict[str, Any]] = []
                cand_conflicts: list[str] = []
                for c in cands:
                    c_err = _rec_selector_conflict(c)
                    if c_err is None:
                        compatible.append(c)
                    else:
                        cand_conflicts.append(c_err)
                if not compatible:
                    errors.append(
                        f"Patch #{idx_p} function_name '{req_fname}' conflicts with explicit selector(s): "
                        + "; ".join(cand_conflicts[:3])
                    )
                    resolved_out.append(p)
                    continue
                cands = compatible
            if len(cands) == 1:
                matched_rec = cands[0]
                if not matched_rec["verified"] and not allow_unverified:
                    errors.append(
                        f"Patch #{idx_p} function_name '{req_fname}' only matched unverified source "
                        f"'{matched_rec['source']}' ({matched_rec['did_hex']}[{matched_rec['start']}..{matched_rec['end']}:{matched_rec['mask_bin']}]); "
                        "refusing to write unverified offsets into NCD (pass explicit coordinates or allow_unverified=True)."
                    )
                    resolved_out.append(p)
                    continue
                # Fill ONLY missing fields (never overwrite explicit selectors)
                if not p.get("did_hex"):
                    p["did_hex"] = matched_rec["did_hex"]
                if req_start_v is None:
                    p["start"] = matched_rec["start"]
                if req_end_v is None:
                    p["end"] = matched_rec["end"]
                if req_mask_int is None:
                    p["mask"] = matched_rec["mask_bin"]
                if req_idx_v is None and matched_rec["index"] is not None:
                    p["function_index"] = matched_rec["index"]
                # Remove symbolic function_name so Java PSdZ patches by exact resolved coordinates/index on trimmed CAFDs
                # (unless caller explicitly wants to preserve symbolic names, e.g. save_cheatsheet=True).
                if not preserve_function_name:
                    p.pop("function_name", None)
                audit_notes.append({
                    "patch_index": idx_p,
                    "resolved_function": req_fname,
                    "to": {
                        "did_hex": matched_rec["did_hex"],
                        "start": matched_rec["start"],
                        "end": matched_rec["end"],
                        "mask": matched_rec["mask_bin"],
                    },
                    "source": matched_rec["source"],
                    "verified": matched_rec["verified"],
                })
            elif len(cands) > 1:
                cand_desc = ", ".join(
                    f"{c['did_hex']}[{c['start']}..{c['end']}:{c['mask_bin']}]" for c in cands[:6]
                )
                errors.append(
                    f"Patch #{idx_p} function_name '{req_fname}' is ambiguous in {cid} ({len(cands)} matches: {cand_desc}); "
                    "specify did_hex or explicit start/end/mask."
                )
                resolved_out.append(p)
                continue
        elif has_coords:
            st_v = req_start_v
            en_v = req_end_v if has_end_val else st_v
            if st_v is None or en_v is None or st_v < 0 or en_v < st_v:
                errors.append(
                    f"Patch #{idx_p} has invalid byte coordinates start={p.get('start')!r}, end={p.get('end')!r}."
                )
                resolved_out.append(p)
                continue
            has_mask_val = (
                (p_mask_arg is not None and str(p_mask_arg).strip() != "")
                or (p.get("mask_bin") is not None and str(p.get("mask_bin")).strip() != "")
                or (p.get("mask_hex") is not None and str(p.get("mask_hex")).strip() != "")
            )
            if has_mask_val:
                raw_mh_arg = p.get("mask_hex")
                eff_mask_arg = p_mask_arg
                if (eff_mask_arg is None or str(eff_mask_arg).strip() == "") and raw_mh_arg is not None and str(raw_mh_arg).strip() != "":
                    mh_s = str(raw_mh_arg).strip()
                    eff_mask_arg = mh_s if mh_s.lower().startswith("0x") else f"0x{mh_s}"
                mk_v = norm_mask_bin(eff_mask_arg, p.get("mask_bin"))
                matched_rec = by_coord.get((req_did, st_v, en_v, mk_v))
            else:
                coord_matches = [
                    rec for (cdid, cst, cen, _cmk), rec in by_coord.items()
                    if cdid == req_did and cst == st_v and cen == en_v
                ]
                if len(coord_matches) == 1:
                    matched_rec = coord_matches[0]
                else:
                    mk_v = norm_mask_bin(p_mask_arg, p.get("mask_bin"))
                    matched_rec = by_coord.get((req_did, st_v, en_v, mk_v))
            if matched_rec is not None:
                coord_conf = _rec_selector_conflict(matched_rec)
                if coord_conf is not None:
                    errors.append(f"Patch #{idx_p} coordinate match conflicts with explicit selector(s): {coord_conf}")
                    resolved_out.append(p)
                    continue
                if req_fname and matched_rec.get("name") and matched_rec.get("verified") and matched_rec["name"].lower() != req_fname.lower():
                    errors.append(
                        f"Patch #{idx_p} function_name '{req_fname}' conflicts with verified CAF function '{matched_rec['name']}' "
                        f"at {matched_rec['did_hex']}[{matched_rec['start']}..{matched_rec['end']}]."
                    )
                    resolved_out.append(p)
                    continue

        # 2. Resolve symbolic option_name -> value_hex when value_hex is missing
        if req_opt and not has_val_hex:
            addr_for_opt = matched_rec["addr"] if matched_rec else req_did
            st_for_opt = matched_rec["start"] if matched_rec else _parse_int_coord(p.get("start"))
            en_for_opt = matched_rec["end"] if matched_rec else (
                _parse_int_coord(p.get("end")) if has_end_val else st_for_opt
            )
            mk_for_opt = matched_rec["mask_bin"] if matched_rec else norm_mask_bin(p_mask_arg, p.get("mask_bin"))
            opt_norm = re.sub(r"[\s_-]+", "_", req_opt.strip().lower())

            # 2a. Check native PSdZ CAFD ground-truth options FIRST (never let stale OpenCAFDMap override untrimmed PSdZ options!)
            native_matched_val = ""
            native_ambiguous = False
            if matched_rec and isinstance(matched_rec.get("options"), list):
                native_hits: list[str] = []
                for opt_obj in matched_rec["options"]:
                    if not isinstance(opt_obj, dict):
                        continue
                    if opt_obj.get("name_source") or opt_obj.get("name_verified") is False:
                        continue
                    oname = str(opt_obj.get("name") or opt_obj.get("label") or "").strip()
                    if not oname or is_trimmed_option_name(oname):
                        continue
                    if oname.lower() == req_opt.lower() or re.sub(r"[\s_-]+", "_", oname.lower()) == opt_norm:
                        ovh = norm_value_hex(opt_obj.get("value_hex") or opt_obj.get("werte") or opt_obj.get("value") or "")
                        if ovh and ovh not in native_hits:
                            native_hits.append(ovh)
                if len(native_hits) == 1:
                    native_matched_val = native_hits[0]
                    p["value_hex"] = native_matched_val
                    p.pop("option_name", None)
                    audit_notes.append({
                        "patch_index": idx_p,
                        "resolved_option": req_opt,
                        "to_value_hex": native_matched_val,
                        "did_hex": f"0x{addr_for_opt}",
                        "start": st_for_opt,
                        "end": en_for_opt,
                        "mask": mk_for_opt,
                        "source": "psdz_native_option",
                        "verified": True,
                    })
                elif len(native_hits) > 1:
                    native_ambiguous = True
                    errors.append(
                        f"Patch #{idx_p} option_name '{req_opt}' matched multiple distinct native PSdZ values "
                        f"{native_hits} at 0x{addr_for_opt}[{st_for_opt}..{en_for_opt}:{mk_for_opt}]; pass explicit value_hex."
                    )

            if not native_matched_val and not native_ambiguous and addr_for_opt and st_for_opt is not None and en_for_opt is not None:
                lhash = lhash_by_addr.get(addr_for_opt, "")
                val_map = tbl.all_value_names_for_function(addr_for_opt, lhash, st_for_opt, en_for_opt, mk_for_opt, caf_version=caf_ver)
                opt_matches = [
                    (vh, hit)
                    for vh, hit in val_map.items()
                    if hit.name.strip().lower() == req_opt.lower()
                    or re.sub(r"[\s_-]+", "_", hit.name.strip().lower()) == opt_norm
                ]
                if len(opt_matches) == 1:
                    vh, vhit = opt_matches[0]
                    if not vhit.verified and not allow_unverified:
                        errors.append(
                            f"Patch #{idx_p} option_name '{req_opt}' only matched unverified source "
                            f"'{vhit.source}' (value_hex={vh}) at 0x{addr_for_opt}[{st_for_opt}..{en_for_opt}:{mk_for_opt}]; "
                            "pass explicit value_hex or allow_unverified=True."
                        )
                    else:
                        p["value_hex"] = vh
                        # Remove symbolic option_name so Java PSdZ applies resolved value_hex instead of failing on trimmed '.' option labels
                        p.pop("option_name", None)
                        audit_notes.append({
                            "patch_index": idx_p,
                            "resolved_option": req_opt,
                            "to_value_hex": vh,
                            "did_hex": f"0x{addr_for_opt}",
                            "start": st_for_opt,
                            "end": en_for_opt,
                            "mask": mk_for_opt,
                            "source": vhit.source,
                            "verified": vhit.verified,
                        })
                elif len(opt_matches) > 1:
                    vals_s = ", ".join(vh for vh, _ in opt_matches)
                    errors.append(
                        f"Patch #{idx_p} option_name '{req_opt}' maps to multiple hex values ({vals_s}) at "
                        f"0x{addr_for_opt}[{st_for_opt}..{en_for_opt}:{mk_for_opt}]; pass explicit value_hex."
                    )

        resolved_out.append(p)

    return resolved_out, audit_notes, errors


def enrich_fa_decode(
    store: OpenCafdMapStore,
    res: dict[str, Any],
    sa_codes_hint: list[str] | None = None,
    typekey_hint: str = "",
    series_hint: str = "",
    time_criteria_hint: str = "",
) -> dict[str, Any]:
    """Adds offline OpenCAFDMap SA option titles, typekey decode, option-window validation, and FP enrichment to FA payloads."""
    if not store.available or not isinstance(res, dict):
        return res
    sa_titles: dict[str, dict[str, str]] = {}
    raw_std_fa = res.get("standard_fa")
    std_fa_sub: dict[str, Any] = raw_std_fa if isinstance(raw_std_fa, dict) else {}
    raw_edited_std_fa = res.get("edited_standard_fa")
    edited_std_fa_sub: dict[str, Any] = raw_edited_std_fa if isinstance(raw_edited_std_fa, dict) else {}

    def _extract_codes(src_obj: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
        out: list[str] = []
        for k in keys:
            v = src_obj.get(k)
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, str):
                        out.append(item)
                    elif isinstance(item, dict) and item.get("code"):
                        out.append(str(item["code"]))
        return out

    codes_to_check: list[str] = list(sa_codes_hint or [])
    all_sa_keys = ("sa_codes", "salapa", "added_sa", "removed_sa", "sa_added", "sa_removed")
    for src_obj in (edited_std_fa_sub, res, std_fa_sub):
        codes_to_check.extend(_extract_codes(src_obj, all_sa_keys))
    for c in codes_to_check:
        info = store.lookup_sa(c)
        if info:
            sa_titles[info["code"]] = info

    tk_str = str(typekey_hint or "").strip()
    if not tk_str:
        for src_obj in (edited_std_fa_sub, res, std_fa_sub):
            for tk_key in ("type_key", "typeKey"):
                raw_tk = src_obj.get(tk_key)
                if raw_tk is not None and str(raw_tk).strip():
                    tk_str = str(raw_tk).strip()
                    break
            if tk_str:
                break
    tk_info = store.lookup_typekey(tk_str) if tk_str else None

    eff_time_criteria = str(time_criteria_hint or "").strip()
    if not eff_time_criteria:
        for src_obj in (edited_std_fa_sub, res, std_fa_sub):
            for tc_key in ("time_criteria", "timeCriteria", "zeitkriterium"):
                raw_tc = src_obj.get(tc_key)
                if raw_tc is not None and str(raw_tc).strip():
                    eff_time_criteria = str(raw_tc).strip()
                    break
            if eff_time_criteria:
                break

    ser_candidates = [
        str(series_hint or "").strip(),
        tk_info.get("main_series") if tk_info else "",
        tk_info.get("series") if tk_info else "",
        edited_std_fa_sub.get("main_series"),
        edited_std_fa_sub.get("series"),
        res.get("main_series"),
        res.get("series"),
        std_fa_sub.get("main_series"),
        std_fa_sub.get("series"),
    ]
    ser_str = ""
    with store._lock:
        store._ensure_meta()
        for cand in ser_candidates:
            resolved_ser = store._resolve_series_table_key_locked(str(cand or ""))
            if resolved_ser:
                ser_str = resolved_ser
                break
    if not ser_str:
        ser_str = next((str(c).strip().upper() for c in ser_candidates if str(c or "").strip()), "")

    if sa_codes_hint is not None:
        compat_codes = list(sa_codes_hint)
    elif isinstance(edited_std_fa_sub.get("sa_codes"), list) or isinstance(
        edited_std_fa_sub.get("salapa"), list
    ):
        compat_codes = _extract_codes(edited_std_fa_sub, ("sa_codes", "salapa"))
    else:
        compat_codes = []
        active_sa_keys = ("sa_codes", "salapa", "added_sa", "sa_added")
        for src_obj in (res, std_fa_sub):
            compat_codes.extend(_extract_codes(src_obj, active_sa_keys))

    unrecognized_for_series: list[str] = []
    seen_unrec: set[str] = set()
    if ser_str and compat_codes:
        for c in compat_codes:
            ok_ser = store.check_code_for_series(ser_str, c, kind="SA")
            if ok_ser is False:
                dedup_key = _norm_opt_code(c) or c.strip().upper()
                if dedup_key not in seen_unrec:
                    seen_unrec.add(dedup_key)
                    unrecognized_for_series.append(c)

    offline_meta: dict[str, Any] = {}
    if sa_titles:
        offline_meta["sa_titles"] = sa_titles
    if tk_info:
        offline_meta["typekey_info"] = tk_info
    if unrecognized_for_series:
        offline_meta["series_sa_warnings"] = [
            f"SA '{c}' is not listed for series '{ser_str}' in OpenCAFDMap offline FA tables (verify with PSdZ FP)."
            for c in unrecognized_for_series
        ]
    if tk_info and compat_codes:
        opt_val = store.validate_fa_options(tk_info, compat_codes, time_criteria=eff_time_criteria)
        if opt_val is not None:
            offline_meta["option_window_validation"] = opt_val
            if opt_val.get("warnings"):
                offline_meta["typekey_option_warnings"] = opt_val["warnings"]
    if offline_meta:
        res["opencafdmap_fa"] = offline_meta
    if store._fp_decoder.available:
        store.enrich_fp_payload(res)
    return res


__all__ = [
    "enrich_caf_payload",
    "enrich_diff_result",
    "enrich_fa_decode",
    "resolve_symbolic_patches",
]
