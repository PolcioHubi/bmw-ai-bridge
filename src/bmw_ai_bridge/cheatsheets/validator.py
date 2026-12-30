from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any

from .. import cafd_norm as _cafd_norm
from ..cafd_norm import (
    INT32_MAX,
    extract_canonical_patch_mask,
    extract_logical_value_from_raw_buffer,
    parse_bitmask,
    parse_strict_int,
    validate_mask_width_against_caf,
    validate_patch_span_limits,
)
from ..file_io import (
    atomic_write_bytes,
    atomic_write_text,
    cross_process_file_lock,
    parse_xml_keep_comments,
    xml_local_tag,
)
from .conflict_merger import (
    _compute_patch_byte_bits as _compute_patch_byte_bits,
    _dg_length_bytes,
    _extract_patch_mask as _extract_patch_mask,
    _fn_mask_from_caf_obj as _fn_mask_from_caf_obj,
    _patch_coord_key as _patch_coord_key,
    _resolve_option_name_in_caf_fn,
    detect_and_merge_patch_conflicts,
    normalize_patch_did_aliases,
    resolve_patches_against_caf_struct,
    verify_undo_patches_complete,
    verify_undo_restores_block,
)
from .models import (
    _MAX_CHEATSHEET_BYTES,
    CheatsheetEntry,
    CheatsheetPatch,
    UNDO_DESCRIPTION_PREFIX,
    UNDO_OF_ATTR,
    UNDO_UNPAIRED,
    _build_patch_signature,
    _extract_cafd_version,
    _is_word_memory_layout,
    _normalize_hex_bytes,
    _patch_coordinates,
    _split_series,
    cheatsheet_content_key,
    extract_cafd_prefix,
    normalize_did_hex,
    parse_function_value,
)
from .patch_targets import (
    caf_function_id,
    normalize_patch_function_id_aliases,
    protected_datagroup_reason,
)
from .parser import (
    _iter_cheatsheet_code_nodes,
    _iter_direct_codes_under_cafd,
    build_code_xml_element,
    normalize_patches_for_xml,
    parse_cheatsheet_xml,
)


def verify_cheatsheet_cafd_match(entry: CheatsheetEntry, caf_id: str) -> str | None:
    """Enforces that a cheat sheet entry's 8-char CAFD ID (and version triplet when specified) matches target `caf_id`."""
    target_prefix = extract_cafd_prefix(caf_id)
    if not target_prefix:
        return f"Cannot verify CAFD match: target caf_id '{caf_id}' does not contain an 8-character hex CAFD ID."
    if entry.cafd_id.upper() != target_prefix.upper():
        return (
            f"Cheatsheet '{entry.cheat_id}' targets CAFD {entry.cafd_id} ({entry.ecu_name or 'unknown ECU'}), "
            f"which does NOT match requested caf_id '{caf_id}' (prefix {target_prefix}). Refusing to apply cross-CAFD byte offsets."
        )
    target_ver = _extract_cafd_version(caf_id)
    if entry.cafd_version:
        if not target_ver:
            return (
                f"Cheatsheet '{entry.cheat_id}' is pinned to CAFD {entry.cafd_id} version {entry.cafd_version}, "
                f"but requested caf_id '{caf_id}' has no version triplet; pass full versioned caf_id."
            )
        if entry.cafd_version != target_ver:
            return (
                f"Cheatsheet '{entry.cheat_id}' targets CAFD {entry.cafd_id} version {entry.cafd_version}, "
                f"which does NOT match requested caf_id '{caf_id}' (version {target_ver})."
            )
    return None


def patches_from_diff_ncd(
    diff_res: dict[str, Any],
    *,
    direction: str = "a_is_target",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Converts Java PSdZ `diff_ncd` output into verified (apply_patches, undo_patches, skipped_notes).

    `direction`:
      - `'a_is_target'`: `ncd_file_a` is the modified/desired NCD, `ncd_file_b`/`fa_file_b` is the baseline (default for NCD-vs-FA!)
      - `'b_is_target'`: `ncd_file_b` is the modified/desired NCD, `ncd_file_a` is the baseline (e.g. before.ncd -> after.ncd)
    """
    if not isinstance(diff_res, dict) or not diff_res.get("ok"):
        raise ValueError(f"diff_ncd failed: {diff_res.get('error') if isinstance(diff_res, dict) else diff_res}")
    if diff_res.get("coding_mode") in ("advanced", "advanced_fdl"):
        raise ValueError(
            "Auto-generating byte-level E-Sys XML cheat sheets from Coding 2/3 or ML_WORD advanced_fdl diffs "
            "(which lack byte-offset function coordinates) is not supported."
        )

    apply_patches: list[dict[str, Any]] = []
    undo_patches: list[dict[str, Any]] = []
    skipped: list[str] = []
    for d in diff_res.get("diffs") or []:
        if not isinstance(d, dict):
            continue
        did_hex = normalize_did_hex(str(d.get("did_hex") or ""))
        # Never emit cheatsheet patches targeting SYSTEM / SIGNATURE / TL_ID / CAF_ID / CPS blocks
        protected = protected_datagroup_reason(d)
        if protected:
            skipped.append(f"Skipped protected block {did_hex} ({protected})")
            continue
        start = d.get("start")
        end = d.get("end")
        if not did_hex or start is None:
            skipped.append(f"Skipped diff without did_hex/start: {d}")
            continue
        raw_mb = str(d.get("mask_bin") or "").strip()
        raw_mh = str(d.get("mask_hex") or "").strip()
        if not raw_mb and raw_mh and not raw_mh.lower().startswith("0x"):
            raw_mh = f"0x{raw_mh}"
        mask_bin, mask_int = parse_bitmask(raw_mb or raw_mh)
        fn_name = "" if d.get("name_verified") is False else str(d.get("function_name") or "").strip()
        if fn_name and set(fn_name) == {"."}:
            fn_name = ""

        if direction == "b_is_target":
            target_hex = str(d.get("value_b_hex") or "").strip().upper()
            before_hex = str(d.get("value_a_hex") or "").strip().upper()
            before_raw_hex = str(d.get("value_a_raw_hex") or d.get("before_raw_hex") or "").strip().upper()
        else:
            target_hex = str(d.get("value_a_hex") or "").strip().upper()
            before_hex = str(d.get("value_b_hex") or "").strip().upper()
            before_raw_hex = str(d.get("value_b_raw_hex") or d.get("before_raw_hex") or "").strip().upper()

        if not target_hex:
            skipped.append(f"Skipped {did_hex}@{start}: missing target hex value")
            continue

        st_i = int(start)
        en_i = int(end) if end is not None else st_i
        ml_d = str(d.get("memory_layout") or "").strip().upper()
        unit_b_d = 2 if (_is_word_memory_layout(ml_d) or (en_i == st_i and len(mask_bin) == 16)) else 1
        span_bytes_d = (en_i - st_i + 1) * unit_b_d
        is_c23_d = str(d.get("coding_schema") or "").strip().lower() == "coding23"

        # P1-10: normalize raw multi-byte buffer values to logical shifted values when partial explicit mask is used
        if mask_int and mask_int > 0 and not is_c23_d and span_bytes_d > 1 and (len(mask_bin) > unit_b_d * 8 or mask_int > ((1 << (unit_b_d * 8)) - 1)):
            shift_d = (mask_int & -mask_int).bit_length() - 1
            for _lbl, _val in (("target", target_hex), ("before", before_hex)):
                _cl = _normalize_hex_bytes(_val)
                if _cl:
                    _iv = int(_cl, 16)
                    if ((_iv << shift_d) & ~mask_int) != 0 and (len(_cl) // 2) == span_bytes_d:
                        _log_v = extract_logical_value_from_raw_buffer(_cl, mask_int, span_bytes=span_bytes_d, is_coding23=False)
                        if _lbl == "target":
                            target_hex = _log_v
                        else:
                            before_hex = _log_v
            if before_raw_hex and not before_hex:
                try:
                    before_hex = extract_logical_value_from_raw_buffer(
                        before_raw_hex, mask_int, span_bytes=span_bytes_d, is_coding23=False
                    )
                except ValueError as exc_b:
                    skipped.append(f"Skipped UNDO at {did_hex}@{st_i}..{en_i}: {exc_b}")
                    before_hex = ""

        base_entry: dict[str, Any] = {
            "did_hex": did_hex,
            "start": st_i,
            "end": en_i,
        }
        if mask_bin:
            base_entry["mask"] = f"{mask_bin}b"
        if ml_d:
            base_entry["memory_layout"] = ml_d
        if is_c23_d:
            base_entry["coding_schema"] = "coding23"
        if fn_name:
            base_entry["function_name"] = fn_name

        apply_p = dict(base_entry)
        apply_p["value_hex"] = target_hex
        apply_patches.append(apply_p)

        if before_hex:
            undo_p = dict(base_entry)
            undo_p["value_hex"] = before_hex
            undo_patches.append(undo_p)
        else:
            skipped.append(f"Missing initial before_hex for UNDO at {did_hex}@{base_entry['start']}..{base_entry['end']}")

    for raw_key in ("raw_block_diffs", "raw_byte_diffs", "unmapped_byte_diffs"):
        for raw_b in diff_res.get(raw_key) or []:
            skipped.append(f"Skipped unmapped raw byte diff (no function coordinates): {raw_b}")
    if isinstance(diff_res.get("diff_groups"), list):
        for dg in diff_res["diff_groups"]:
            if isinstance(dg, dict) and not (dg.get("diff_functions") or dg.get("functions")):
                skipped.append(f"Skipped raw-only changed block {dg.get('did_hex') or dg.get('name') or 'unknown'} (no decoded functions)")

    return apply_patches, undo_patches, skipped


def validate_and_normalize_patch_inputs(
    patches: list[Any],
    *,
    max_span_bytes: int | None = None,
    max_total_bit_ops: int | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Strict MCP-boundary validation & canonicalization of patch dicts (P1-01, P1-04, P1-05, P1-06)."""
    eff_max_span = _cafd_norm.MAX_PATCH_SPAN_BYTES if max_span_bytes is None else int(max_span_bytes)
    eff_max_ops = _cafd_norm.MAX_PATCHSET_BIT_OPS if max_total_bit_ops is None else int(max_total_bit_ops)
    normalized: list[dict[str, Any]] = []
    errors: list[str] = []
    total_bit_ops = 0

    for idx, raw_p in enumerate(patches):
        ctx = f"Patch #{idx}"
        if not isinstance(raw_p, dict):
            errors.append(f"{ctx}: must be a JSON object.")
            continue
        p = dict(raw_p)
        # P1-04: normalize group/DID aliases and detect conflicts
        try:
            normalize_patch_did_aliases(p, context=ctx)
            normalize_patch_function_id_aliases(p, context=ctx)
        except ValueError as exc:
            errors.append(str(exc))
            continue

        # P1-05: strict integer validation for start, end, function_index, index
        req_start: int | None = None
        req_end: int | None = None
        try:
            if "start" in p and p["start"] is not None and str(p["start"]).strip() != "":
                req_start = parse_strict_int(p["start"], field_name="start", context=ctx, min_value=0, max_value=INT32_MAX)
                p["start"] = req_start
            if "end" in p and p["end"] is not None and str(p["end"]).strip() != "":
                req_end = parse_strict_int(p["end"], field_name="end", context=ctx, min_value=0, max_value=INT32_MAX)
                p["end"] = req_end
            if req_end is not None and req_start is None:
                raise ValueError(f"{ctx}: end ({req_end}) requires start to be specified.")
            if req_start is not None and req_end is not None and req_end < req_start:
                raise ValueError(f"{ctx}: end ({req_end}) cannot be less than start ({req_start}).")

            fn_idx_vals: list[tuple[str, int]] = []
            for ik in ("function_index", "index"):
                if ik in p and p[ik] is not None and str(p[ik]).strip() != "":
                    iv = parse_strict_int(p[ik], field_name=ik, context=ctx, min_value=0, max_value=INT32_MAX)
                    p[ik] = iv
                    fn_idx_vals.append((ik, iv))
            if len(fn_idx_vals) == 2 and fn_idx_vals[0][1] != fn_idx_vals[1][1]:
                raise ValueError(
                    f"{ctx}: conflicting index fields function_index={fn_idx_vals[0][1]} vs index={fn_idx_vals[1][1]}."
                )
        except ValueError as exc:
            errors.append(str(exc))
            continue

        # P1-01: strict per-field mask parsing + conflict check + canonicalization
        try:
            mask_bin, mask_int = extract_canonical_patch_mask(p, context=ctx, max_bits=eff_max_span * 8)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if mask_int is not None and mask_bin:
            p["mask"] = f"{mask_bin}b"
            p.pop("mask_bin", None)
            p.pop("mask_hex", None)

        # #07: Unambiguous value_hex normalization at MCP boundary (write canonical hex back into patch dict)
        if "value_hex" in p and p["value_hex"] is not None and str(p["value_hex"]).strip() != "":
            raw_vh = p["value_hex"]
            if isinstance(raw_vh, (bool, float)):
                errors.append(f"{ctx}: value_hex must be a hex byte string or non-negative int, not {type(raw_vh).__name__}.")
                continue
            cleaned_vh = _normalize_hex_bytes(raw_vh)
            if not cleaned_vh:
                errors.append(
                    f"{ctx}: invalid or ambiguous value_hex {raw_vh!r} "
                    "(use even-length hex bytes like '0102', '01 02', or '0x01,0x02')."
                )
                continue
            p["value_hex"] = cleaned_vh

        # P1-06: span width & total patch-set bit-operation cost cap BEFORE any bit shifts
        ml_raw = str(p.get("memory_layout") or "").strip().upper()
        is_word = _is_word_memory_layout(ml_raw) or (
            req_start is not None
            and (req_end is None or req_end == req_start)
            and bool(mask_bin)
            and len(mask_bin) == 16
        )
        unit_bytes = 2 if is_word else 1
        if req_start is not None:
            eff_end = req_end if req_end is not None else req_start
            try:
                span_bytes = validate_patch_span_limits(
                    req_start,
                    eff_end,
                    unit_bytes=unit_bytes,
                    max_span_bytes=eff_max_span,
                    context=ctx,
                )
            except ValueError as exc:
                errors.append(str(exc))
                continue
            total_bit_ops += span_bytes * 8
        else:
            total_bit_ops += 8
        if total_bit_ops > eff_max_ops:
            errors.append(
                f"{ctx}: cumulative patch-set bit-operation cost ({total_bit_ops}) exceeds limit ({eff_max_ops})."
            )
            continue

        normalized.append(p)

    return normalized, errors


def validate_and_enrich_patches_with_caf(
    patches: list[dict[str, Any]],
    caf_inspect_by_did: dict[str, dict[str, Any]],
    *,
    require_value: bool = True,
    allow_trimmed_option_label: bool = False,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validates patches against real PSdZ `inspect_caf` datagroups, blocks SYSTEM DIDs, and auto-fills start/end/mask.

    Returns `(enriched_patches, errors)`. Non-empty `errors` means validation failed.
    """
    enriched: list[dict[str, Any]] = []
    errors: list[str] = []
    total_bit_ops = 0

    for idx, raw_p in enumerate(patches):
        if not isinstance(raw_p, dict):
            errors.append(f"Patch #{idx} is not an object.")
            continue
        p = dict(raw_p)
        try:
            did_norm = normalize_patch_did_aliases(p, context=f"Patch #{idx}")
            req_fn_id = normalize_patch_function_id_aliases(p, context=f"Patch #{idx}")
        except ValueError as exc:
            errors.append(str(exc))
            continue
        dg = caf_inspect_by_did.get(did_norm.upper()) if did_norm else None
        if dg is None and did_norm:
            # Support non-hex Coding 2/3 <group id> keys (e.g. 'DATA', 'G_3000', 'FUNC_01')
            cand_dg = caf_inspect_by_did.get(did_norm.upper())
            if cand_dg is not None and str(cand_dg.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                dg = cand_dg
        if not did_norm:
            errors.append(f"Patch #{idx}: missing valid did_hex.")
            continue
        if dg is None:
            errors.append(f"Patch #{idx}: datagroup {did_norm} does not exist in target CAFD.")
            continue
        protected = protected_datagroup_reason(dg)
        if protected:
            errors.append(f"Patch #{idx}: refusing to target protected SYSTEM/signature datagroup {did_norm} ({protected}).")
            continue

        fns = dg.get("functions") or []
        req_fn = str(p.get("function_name") or p.get("comment") or p.get("name") or "").strip()
        if req_fn == ".":
            req_fn = ""
        req_start: int | None = None
        req_end: int | None = None
        try:
            if p.get("start") is not None and str(p.get("start")).strip() != "":
                req_start = parse_strict_int(p["start"], field_name="start", min_value=0, max_value=INT32_MAX)
            if p.get("end") is not None and str(p.get("end")).strip() != "":
                req_end = parse_strict_int(p["end"], field_name="end", min_value=0, max_value=INT32_MAX)
        except (TypeError, ValueError) as exc:
            errors.append(f"Patch #{idx}: invalid start/end coordinate ({exc}).")
            continue
        if req_end is not None and req_start is None:
            errors.append(f"Patch #{idx}: end coordinate ({req_end}) requires start coordinate.")
            continue
        if req_start is not None and req_end is not None and req_end < req_start:
            errors.append(f"Patch #{idx}: end ({req_end}) cannot be less than start ({req_start}).")
            continue
        try:
            req_mask_bin, req_mask_int = extract_canonical_patch_mask(
                p,
                context=f"Patch #{idx}",
                max_bits=_cafd_norm.MAX_PATCH_SPAN_BYTES * 8,
            )
        except ValueError as exc:
            errors.append(str(exc))
            continue

        def _fn_mask_int(fn_obj: dict[str, Any]) -> tuple[str, int]:
            raw_mb = str(fn_obj.get("mask_bin") or "").strip()
            if raw_mb:
                mb_str, mb_int = parse_bitmask(raw_mb)
                if mb_int is not None and mb_int > 0:
                    return mb_str, mb_int
            raw_mh = str(fn_obj.get("mask_hex") or "").strip()
            if raw_mh:
                mh_str, mh_int = parse_bitmask(raw_mh if raw_mh.lower().startswith("0x") else f"0x{raw_mh}")
                if mh_int is not None and mh_int > 0:
                    return mh_str, mh_int
            raw_m = fn_obj.get("mask", 0)
            try:
                mi = int(raw_m)
            except (TypeError, ValueError):
                mi = 0
            if mi < 0:
                mi = mi & 0xFFFFFFFF
            if mi > 0:
                w = max(8, ((mi.bit_length() + 7) // 8) * 8)
                return format(mi, f"0{w}b"), mi
            return "", 0

        matches: list[dict[str, Any]] = []
        for fn in fns:
            f_name = str(fn.get("name") or "").strip()
            f_trimmed = (not f_name) or (f_name == ".") or (fn.get("name_verified") is False)
            raw_f_st = fn.get("start")
            raw_f_en = fn.get("end")
            f_start: int | None = None
            f_end: int | None = None
            try:
                if raw_f_st is not None and str(raw_f_st).strip() != "":
                    f_start = int(raw_f_st)
                if raw_f_en is not None and str(raw_f_en).strip() != "":
                    f_end = int(raw_f_en)
            except (TypeError, ValueError):
                f_start = None
                f_end = None
            _, f_mask = _fn_mask_int(fn)

            ok_m = False
            if req_fn and not f_trimmed:
                # Reject conflicting explicit function_name when schema has a real non-trimmed name (#153)
                if f_name.lower() == req_fn.lower():
                    ok_m = True
            elif req_start is not None and f_start is not None and f_start == req_start:
                ok_m = True
            elif req_fn_id and not req_fn and req_start is None:
                ok_m = True  # function_id is the only selector; compared below
            if not ok_m:
                continue
            if req_fn_id and caf_function_id(fn).lower() != req_fn_id.lower():
                continue
            if req_start is not None and (f_start is None or f_start != req_start):
                continue
            if req_end is not None and (f_end is None or f_end != req_end):
                continue
            if req_mask_int is not None and f_mask != req_mask_int:
                continue
            matches.append(fn)

        if not matches:
            errors.append(
                f"Patch #{idx}: no matching function found in {did_norm} for function_name={req_fn!r}, "
                f"start={req_start}, end={req_end}, mask={req_mask_bin or None}, function_id={req_fn_id or None}."
            )
            continue
        if len(matches) > 1:
            errors.append(
                f"Patch #{idx}: matched {len(matches)} functions ambiguously in {did_norm} (start={req_start}); specify exact end and mask."
            )
            continue

        mfn = matches[0]
        has_storage_coords = mfn.get("start") is not None and mfn.get("end") is not None
        m_start: int | None = int(mfn["start"]) if has_storage_coords else None
        m_end: int | None = int(mfn["end"]) if has_storage_coords else None
        f_mask_bin, f_mask_int = _fn_mask_int(mfn)
        is_word_layout = (
            _is_word_memory_layout(dg.get("memory_layout"))
            or _is_word_memory_layout(mfn.get("memory_layout"))
            or _is_word_memory_layout(p.get("memory_layout"))
            or (m_start is not None and m_end is not None and m_end == m_start and len(f_mask_bin) == 16)
        )
        unit_bytes = 2 if is_word_layout else 1

        # #06: Reject conflicting mask width/meaning on multi-unit CAF functions
        if req_mask_int is not None and f_mask_bin and m_start is not None and m_end is not None:
            try:
                validate_mask_width_against_caf(
                    req_mask_bin,
                    f_mask_bin,
                    span_units=m_end - m_start + 1,
                    unit_bytes=unit_bytes,
                    context=f"Patch #{idx}",
                )
            except ValueError as exc:
                errors.append(str(exc))
                continue

        # Validate value_hex / option_name presence and compatibility with CAFD function schema (#641)
        val_hex_raw = str(p.get("value_hex") or "").strip()
        opt_name_raw = str(p.get("option_name") or "").strip()
        val_fallback_raw = str(p.get("value") or "").strip()
        if not val_hex_raw and not opt_name_raw and val_fallback_raw:
            span_hint = ((m_end - m_start + 1) * unit_bytes) if (m_start is not None and m_end is not None) else None
            pv_hex, pv_opt = parse_function_value(val_fallback_raw, byte_len=span_hint)
            if pv_hex:
                val_hex_raw = pv_hex
            elif pv_opt:
                opt_name_raw = pv_opt
            else:
                errors.append(f"Patch #{idx}: invalid value '{val_fallback_raw}'.")
                continue
        if require_value and not val_hex_raw and not opt_name_raw:
            errors.append(f"Patch #{idx}: missing target value (provide value_hex or option_name).")
            continue
        # P1-03: when option_name is provided (alone OR alongside value_hex), resolve against exact CAF and require agreement
        if opt_name_raw:
            raw_opts = mfn.get("options") or mfn.get("auspraegungen") or []
            if val_hex_raw:
                resolved_opt_hex, opt_err = _resolve_option_name_in_caf_fn(mfn, opt_name_raw)
                cleaned_user_hex = _normalize_hex_bytes(val_hex_raw)
                if not cleaned_user_hex:
                    errors.append(f"Patch #{idx}: invalid value_hex '{val_hex_raw}'.")
                    continue
                if opt_err:
                    # Allow newly coined human-readable option labels during OCM export ONLY when CAF options are trimmed placeholders
                    all_opts_trimmed = isinstance(raw_opts, list) and all(
                        (
                            not isinstance(o, dict)
                            or not str(o.get("name") or o.get("option_name") or "").strip()
                            or str(o.get("name") or o.get("option_name") or "").strip() == "."
                            or bool(re.fullmatch(r"wert[_-]?\d+", str(o.get("name") or o.get("option_name") or "").strip(), re.IGNORECASE))
                        )
                        for o in raw_opts
                    )
                    if allow_trimmed_option_label and all_opts_trimmed and "is not present in CAF function options" in opt_err:
                        p["value_hex"] = cleaned_user_hex
                        p["resolved_option_name"] = opt_name_raw
                        p.pop("option_name", None)
                    else:
                        errors.append(f"Patch #{idx}: {opt_err}")
                        continue
                else:
                    if resolved_opt_hex is not None and int(resolved_opt_hex, 16) != int(cleaned_user_hex, 16):
                        errors.append(
                            f"Patch #{idx}: option_name '{opt_name_raw}' resolves to 0x{resolved_opt_hex} in CAF, "
                            f"which conflicts with explicit value_hex '0x{cleaned_user_hex}'."
                        )
                        continue
                    # Keep canonical value_hex and preserve option_name descriptively only
                    p["value_hex"] = cleaned_user_hex
                    p["resolved_option_name"] = opt_name_raw
                    p.pop("option_name", None)
            elif isinstance(raw_opts, list) and raw_opts:
                resolved_opt_hex, opt_err = _resolve_option_name_in_caf_fn(mfn, opt_name_raw)
                if opt_err and "ambiguous" in opt_err:
                    errors.append(f"Patch #{idx}: {opt_err}")
                    continue
                known_opt_names: set[str] = set()
                for opt_item in raw_opts:
                    if isinstance(opt_item, dict):
                        if opt_item.get("name_verified") is False:
                            continue
                        on = str(opt_item.get("name") or opt_item.get("option_name") or "").strip().lower()
                        if on and on != ".":
                            known_opt_names.add(on)
                    elif isinstance(opt_item, str) and opt_item.strip() and opt_item.strip() != ".":
                        known_opt_names.add(opt_item.strip().lower())
                if known_opt_names and opt_name_raw.lower() not in known_opt_names:
                    loc_lbl = f"{m_start}..{m_end}" if (m_start is not None and m_end is not None) else (req_fn or str(mfn.get("name") or ""))
                    errors.append(
                        f"Patch #{idx}: option_name '{opt_name_raw}' is not present in CAFD options for {did_norm}@{loc_lbl} (available: {sorted(known_opt_names)[:10]})."
                    )
                    continue
        is_coding23_fn = (
            str(mfn.get("coding_schema") or "").strip().lower() == "coding23"
            or str(dg.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP"
        )
        ncd_data_type_fn = str(mfn.get("ncd_data_type") or "").strip().lower()
        # P1-06: validate span width against CAF group length and working cap BEFORE any bit shifts
        if m_start is not None and m_end is not None:
            try:
                span_bytes_v = validate_patch_span_limits(
                    m_start,
                    m_end,
                    unit_bytes=unit_bytes,
                    group_length_bytes=_dg_length_bytes(dg),
                    max_span_bytes=_cafd_norm.MAX_PATCH_SPAN_BYTES,
                    context=f"Patch #{idx}",
                )
            except ValueError as exc:
                errors.append(str(exc))
                continue
            total_bit_ops += span_bytes_v * 8
            if total_bit_ops > _cafd_norm.MAX_PATCHSET_BIT_OPS:
                errors.append(
                    f"Patch #{idx}: cumulative patch-set bit-operation cost ({total_bit_ops}) exceeds limit ({_cafd_norm.MAX_PATCHSET_BIT_OPS})."
                )
                continue
        if val_hex_raw:
            cleaned = _normalize_hex_bytes(val_hex_raw)
            if not cleaned:
                errors.append(f"Patch #{idx}: invalid value_hex '{val_hex_raw}'.")
                continue
            p["value_hex"] = cleaned
            if m_start is not None and m_end is not None:
                unit_count = m_end - m_start + 1
                expected_bytes = unit_count * unit_bytes
                actual_bytes = len(cleaned) // 2
                if actual_bytes > expected_bytes:
                    errors.append(
                        f"Patch #{idx}: value_hex '{val_hex_raw}' is {actual_bytes} byte(s) but function {did_norm}@{m_start}..{m_end} holds only {expected_bytes} byte(s)."
                    )
                    continue
                mask_full = int(f_mask_bin, 2) if (f_mask_bin and re.fullmatch(r"[01]+", f_mask_bin)) else f_mask_int
                is_coding23 = is_coding23_fn
                ncd_data_type = ncd_data_type_fn
                if mask_full > 0:
                    full_span_mask = (1 << (expected_bytes * 8)) - 1
                    unit_max_mask = (1 << (unit_bytes * 8)) - 1
                    is_per_unit_mask = unit_count > 1 and mask_full <= unit_max_mask and len(f_mask_bin) <= (unit_bytes * 8)
                    is_canonical_multibyte_full = unit_count > 1 and mask_full == full_span_mask
                    if is_canonical_multibyte_full:
                        if actual_bytes != expected_bytes:
                            errors.append(
                                f"Patch #{idx}: value_hex '{val_hex_raw}' is {actual_bytes} byte(s) but full-width multi-unit function {did_norm}@{m_start}..{m_end} requires {expected_bytes} byte(s)."
                            )
                            continue
                    elif is_per_unit_mask:
                        if actual_bytes != expected_bytes:
                            errors.append(
                                f"Patch #{idx}: value_hex '{val_hex_raw}' is {actual_bytes} byte(s) but multi-unit per-unit-masked function {did_norm}@{m_start}..{m_end} requires {expected_bytes} byte(s)."
                            )
                            continue
                        shift = (mask_full & -mask_full).bit_length() - 1
                        bad_byte_err = ""
                        step_chars = unit_bytes * 2
                        for u_i in range(0, len(cleaned), step_chars):
                            uv = int(cleaned[u_i : u_i + step_chars], 16)
                            if is_coding23:
                                if (uv & ~mask_full) != 0:
                                    bad_byte_err = f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) sets bit(s) outside Coding 2/3 mask {f_mask_bin}b (0x{mask_full:X})."
                                    break
                            elif ((uv << shift) & ~mask_full) != 0:
                                bad_byte_err = f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) sets bit(s) outside mask {f_mask_bin}b (0x{mask_full:X})."
                                break
                        if bad_byte_err:
                            errors.append(bad_byte_err)
                            continue
                    elif is_coding23:
                        if actual_bytes != expected_bytes:
                            errors.append(
                                f"Patch #{idx}: Coding 2/3 value_hex '{val_hex_raw}' ({actual_bytes} byte(s)) requires exact {expected_bytes} byte(s) for {did_norm}@{m_start}..{m_end}."
                            )
                            continue
                        iv = int(cleaned, 16)
                        # Coding 2/3 masks are unshifted except single-byte boolean where 0x01 expands to 0xFF
                        is_c23_bool_one = expected_bytes == 1 and ncd_data_type == "boolean" and iv in (0, 1)
                        if not is_c23_bool_one and (iv & ~mask_full) != 0:
                            errors.append(
                                f"Patch #{idx}: value_hex 0x{cleaned.upper()} ({iv}) sets bit(s) outside Coding 2/3 mask {f_mask_bin}b (0x{mask_full:X})."
                            )
                            continue
                    else:
                        shift = (mask_full & -mask_full).bit_length() - 1
                        iv = int(cleaned, 16)
                        if ((iv << shift) & ~mask_full) != 0:
                            errors.append(
                                f"Patch #{idx}: value_hex 0x{cleaned.upper()} ({iv}) sets bit(s) outside mask {f_mask_bin}b (0x{mask_full:X})."
                            )
                            continue

        # Auto-enrich with canonical verified coordinates from PSdZ CAFD
        p["did_hex"] = did_norm
        if m_start is not None and m_end is not None:
            p["start"] = m_start
            p["end"] = m_end
        if is_word_layout:
            orig_ml = next(
                (
                    str(cand).strip().upper()
                    for cand in (dg.get("memory_layout"), mfn.get("memory_layout"), p.get("memory_layout"))
                    if _is_word_memory_layout(cand)
                ),
                "ML_WORD",
            )
            p["memory_layout"] = orig_ml
        if f_mask_bin:
            p["mask"] = f"{f_mask_bin}b"
            p.pop("mask_bin", None)
            p.pop("mask_hex", None)
        if is_coding23_fn:
            p["coding_schema"] = "coding23"
        if ncd_data_type_fn:
            p["ncd_data_type"] = ncd_data_type_fn
        m_name = str(mfn.get("name") or "").strip()
        if m_name and m_name != "." and mfn.get("name_verified") is not False and not req_fn:
            p["function_name"] = m_name
        enriched.append(p)

    return enriched, errors


def merge_cheatsheet_entries(
    entries: list[CheatsheetEntry],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Merges multiple selected CheatsheetEntry objects into deduplicated worker patches and detects conflicting writes.

    Two patches conflict when they touch the same DID and overlapping byte+bit coordinates (or same symbolic function
    name) with different target values. Identical duplicate patches are cleanly deduplicated.
    Returns `(merged_worker_patches, conflicts)`.
    """
    merged: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    seen_records: list[tuple[CheatsheetEntry, CheatsheetPatch]] = []

    def _val_sig(p: CheatsheetPatch) -> str:
        if p.value_hex:
            return f"hex:{p.value_hex.upper()}"
        return f"opt:{p.option_name.strip().lower()}"

    def _ids_differ(a: CheatsheetPatch, b: CheatsheetPatch) -> bool:
        return bool(a.function_id and b.function_id) and a.function_id.lower() != b.function_id.lower()

    def _patches_overlap(a: CheatsheetPatch, b: CheatsheetPatch) -> bool:
        a_did = (a.did_hex or "").upper()
        b_did = (b.did_hex or "").upper()
        if a_did != b_did:
            if (not a_did or not b_did) and a.function_name and b.function_name:
                return a.function_name.strip().lower() == b.function_name.strip().lower()
            return False
        if a.start is not None and b.start is not None:
            a_end = a.end if a.end is not None else a.start
            b_end = b.end if b.end is not None else b.start
            if a.start > b_end or b.start > a_end:
                return False
            # Compare exact per-byte bit footprints so multi-byte explicit masks (e.g. 00FF on 0..1)
            # do not falsely conflict with disjoint byte-0 masks (FF on 0..0) (#06).
            try:
                a_bb = _compute_patch_byte_bits(a.to_worker_dict()).get("byte_bits") or {}
                b_bb = _compute_patch_byte_bits(b.to_worker_dict()).get("byte_bits") or {}
                if a_bb and b_bb:
                    return any((a_bb[off][0] & b_bb[off][0]) != 0 for off in a_bb.keys() & b_bb.keys())
            except ValueError:
                pass
            if a.start == a_end == b.start == b_end and a.mask_int is not None and b.mask_int is not None:
                return (a.mask_int & b.mask_int) != 0
            return True
        if _ids_differ(a, b):
            return False
        if a.function_name and b.function_name:
            return a.function_name.strip().lower() == b.function_name.strip().lower()
        return bool(a.function_id and b.function_id)

    def _eff_single_byte_mask(p: CheatsheetPatch) -> int | None:
        if p.mask_int is not None:
            return p.mask_int
        if p.start is not None and (p.end is None or p.end == p.start):
            return 0xFFFF if _is_word_memory_layout(p.memory_layout) else 0xFF
        return None

    def _masked_bits_agree(a: CheatsheetPatch, b: CheatsheetPatch) -> bool:
        """Returns True if two single-unit overlapping masked patches agree on all shared mask bits."""
        ma = _eff_single_byte_mask(a)
        mb = _eff_single_byte_mask(b)
        if (
            a.start is None
            or b.start is None
            or ma is None
            or mb is None
            or not a.value_hex
            or not b.value_hex
        ):
            return False
        a_end = a.end if a.end is not None else a.start
        b_end = b.end if b.end is not None else b.start
        if not (a.start == a_end == b.start == b_end):
            return False
        shared = ma & mb
        if shared == 0:
            return True
        try:
            va_raw = int(a.value_hex, 16)
            vb_raw = int(b.value_hex, 16)
        except ValueError:
            return False
        lsb_a = (ma & -ma).bit_length() - 1
        lsb_b = (mb & -mb).bit_length() - 1
        if ((va_raw << lsb_a) & ~ma) != 0 or ((vb_raw << lsb_b) & ~mb) != 0:
            return False
        bits_a = (va_raw << lsb_a) & ma
        bits_b = (vb_raw << lsb_b) & mb
        return (bits_a & shared) == (bits_b & shared)

    for entry in entries:
        for patch in entry.patches:
            exact_dup = False
            for prev_entry, prev_patch in seen_records:
                if not _patches_overlap(prev_patch, patch):
                    continue
                if (
                    prev_patch.start == patch.start
                    and prev_patch.end == patch.end
                    and _eff_single_byte_mask(prev_patch) == _eff_single_byte_mask(patch)
                    and (prev_patch.mask_bin or "") == (patch.mask_bin or "")
                    and _val_sig(prev_patch) == _val_sig(patch)
                ):
                    fn_a = (prev_patch.function_name or "").strip().lower()
                    fn_b = (patch.function_name or "").strip().lower()
                    names_differ = bool(fn_a and fn_b and fn_a != fn_b)
                    if names_differ or _ids_differ(prev_patch, patch):
                        # Conflicting function names or ids on identical coordinates/value must surface as a conflict (#642)
                        conflicts.append({
                            "did_hex": patch.did_hex,
                            "reason": "conflicting_function_name" if names_differ else "conflicting_function_id",
                            "cheat_a": prev_entry.cheat_id,
                            "description_a": prev_entry.description,
                            "target_a": {
                                "start": prev_patch.start,
                                "end": prev_patch.end,
                                "mask": prev_patch.mask_bin or None,
                                "function_name": prev_patch.function_name or None,
                                "value": prev_patch.value_hex or prev_patch.option_name,
                            },
                            "cheat_b": entry.cheat_id,
                            "description_b": entry.description,
                            "target_b": {
                                "start": patch.start,
                                "end": patch.end,
                                "mask": patch.mask_bin or None,
                                "function_name": patch.function_name or None,
                                "value": patch.value_hex or patch.option_name,
                            },
                        })
                        continue
                    exact_dup = True
                    break
                if _masked_bits_agree(prev_patch, patch):
                    continue
                conflicts.append({
                    "did_hex": patch.did_hex,
                    "cheat_a": prev_entry.cheat_id,
                    "description_a": prev_entry.description,
                    "target_a": {
                        "start": prev_patch.start,
                        "end": prev_patch.end,
                        "mask": prev_patch.mask_bin or None,
                        "function_name": prev_patch.function_name or None,
                        "value": prev_patch.value_hex or prev_patch.option_name,
                    },
                    "cheat_b": entry.cheat_id,
                    "description_b": entry.description,
                    "target_b": {
                        "start": patch.start,
                        "end": patch.end,
                        "mask": patch.mask_bin or None,
                        "function_name": patch.function_name or None,
                        "value": patch.value_hex or patch.option_name,
                    },
                })
            if not exact_dup:
                seen_records.append((entry, patch))
                merged.append(patch.to_worker_dict())

    return merged, conflicts


def _entry_description(code_el: ET.Element) -> str:
    attrs = {k.lower(): v for k, v in code_el.attrib.items()}
    return (attrs.get("description") or attrs.get("name") or attrs.get("title") or "").strip()


def mark_unpaired_undo_codes(
    code_els: list[ET.Element],
    *,
    description: str,
    old_key: str = "",
    old_patches: list[CheatsheetPatch] | None = None,
    patches_by_code: dict[ET.Element, tuple[str, list[CheatsheetPatch]]],
) -> None:
    """Stamps `[UNDO] <description>` codes that carry no pairing key, before their primary entry changes or goes away.

    The name alone does not prove who made the entry, so it is only marked, never removed. It gets the key of the old
    primary entry when it covers exactly the same coordinates, otherwise the 'unpaired' marker.
    """
    undo_desc = f"{UNDO_DESCRIPTION_PREFIX}{description}".lower()
    old_coords = _patch_coordinates(old_patches or [])
    for code_el in code_els:
        if _entry_description(code_el).lower() != undo_desc or (code_el.attrib.get(UNDO_OF_ATTR) or "").strip():
            continue
        own = _patch_coordinates(patches_by_code[code_el][1]) if code_el in patches_by_code else frozenset()
        code_el.set(UNDO_OF_ATTR, old_key if (old_key and own and own == old_coords) else UNDO_UNPAIRED)


def save_cheatsheet_entries_atomic(
    catalog: Any,
    *,
    caf_id: str,
    entries_spec: list[dict[str, Any]],
    ecu_name: str = "",
    series: str | list[str] = "",
    author: str = "AI-Bridge",
    filename: str = "ai_custom.xml",
    file_mode: str = "append",
) -> list[dict[str, Any]]:
    """Atomically validates, builds, publishes (ONE `atomic_write_text`), and round-trip verifies 1+ cheatsheet entries under a single lock.

    If ANY entry collides, fails validation, or fails atomic write/verification, existing XML bytes on disk remain 100% unchanged.

    An entry with role 'undo' is bound to the content version of the batch's primary entry. Replacing a primary entry
    without a new UNDO leaves the previous `[UNDO]` in the file, marked stale and reported in `stale_undo_cheat_ids`.
    """
    eff_file_mode = (file_mode or "append").strip().lower()
    if eff_file_mode not in ("append", "overwrite_entry", "overwrite_file"):
        raise ValueError(f"Invalid cheatsheet_mode '{file_mode}'. Valid: 'append', 'overwrite_entry', 'overwrite_file'.")
    cafd_hex = extract_cafd_prefix(caf_id)
    cafd_ver = _extract_cafd_version(caf_id)
    if not cafd_hex:
        raise ValueError(
            f"Invalid caf_id '{caf_id}': must contain an 8-character hex CAFD ID (e.g. '000017BE' or 'cafd_000017be.caf.085_010_028')."
        )
    cafd_xml_id = f"{cafd_hex}.{cafd_ver}" if cafd_ver else cafd_hex
    if not entries_spec:
        raise ValueError("entries_spec must contain at least one cheatsheet entry.")

    prepared: list[dict[str, Any]] = []
    batch_descs_lower: set[str] = set()
    for spec in entries_spec:
        desc_clean = str(spec.get("description") or "").strip()
        if not desc_clean:
            raise ValueError("cheatsheet_description is required and cannot be empty.")
        if desc_clean.lower() in batch_descs_lower:
            raise FileExistsError(f"Duplicate description '{desc_clean}' within the same atomic cheatsheet batch.")
        batch_descs_lower.add(desc_clean.lower())
        raw_patches = spec.get("patches")
        if not raw_patches or not isinstance(raw_patches, list):
            raise ValueError(f"patches for '{desc_clean}' must be a non-empty list of parameter patch objects.")
        e_mode = str(spec.get("mode") or eff_file_mode).strip().lower()
        if spec.get("overwrite") and e_mode == "append":
            e_mode = "overwrite_entry"
        if e_mode not in ("append", "overwrite_entry", "overwrite_file"):
            raise ValueError(f"Invalid cheatsheet_mode '{e_mode}'.")
        prepared.append({
            "role": str(spec.get("role") or "primary"),
            "desc_clean": desc_clean,
            "norm_patches": normalize_patches_for_xml(raw_patches),
            "eff_mode": e_mode,
        })

    target_path = catalog._resolve_safe_xml_path(filename)
    series_list = _split_series(",".join(series) if isinstance(series, list) else str(series or ""))
    ecu_clean = (ecu_name or "").strip()
    author_clean = (author or "AI-Bridge").strip() or "AI-Bridge"

    with catalog._lock, cross_process_file_lock(target_path.with_suffix(".xml.lock")):
        prev_file_bytes: bytes | None = None
        if target_path.exists():
            existing_size = target_path.stat().st_size
            if existing_size > _MAX_CHEATSHEET_BYTES:
                raise ValueError(
                    f"Existing cheatsheet XML '{target_path.name}' ({existing_size} bytes) exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit."
                )
            prev_file_bytes = target_path.read_bytes()

        if target_path.exists() and eff_file_mode != "overwrite_file":
            try:
                tree = parse_xml_keep_comments(target_path)
                root = tree.getroot()
            except (ET.ParseError, LookupError, UnicodeError) as exc:
                raise ValueError(f"Existing cheatsheet XML '{target_path.name}' is malformed and cannot be edited: {exc}") from exc
        else:
            root = ET.Element("FDL")
            tree = ET.ElementTree(root)

        matching_cafd_els: list[ET.Element] = []
        for el in root.iter():
            if xml_local_tag(el.tag) == "cafd":
                el_attrs_l = {k.lower(): v for k, v in el.attrib.items()}
                raw_existing_cid = el_attrs_l.get("id", "") or el_attrs_l.get("cafd", "")
                if extract_cafd_prefix(raw_existing_cid) == cafd_hex and _extract_cafd_version(raw_existing_cid) == cafd_ver:
                    matching_cafd_els.append(el)

        # Content of the entries being replaced, read before any element changes
        old_codes: dict[ET.Element, tuple[str, list[CheatsheetPatch]]] = {}
        for _cafd, c_el, c_id, c_ver, _ecu, c_desc, _auth, _ser, c_patches, _skip, _cid in _iter_cheatsheet_code_nodes(
            root, target_path.name, ""
        ):
            old_codes[c_el] = (cheatsheet_content_key(c_id, c_ver, c_desc, _build_patch_signature(c_patches)), c_patches)

        # Up-front collision check for ALL entries BEFORE modifying any XML element
        existing_hits: list[tuple[ET.Element | None, ET.Element | None, ET.Element | None]] = []
        for item in prepared:
            hit_cafd: ET.Element | None = None
            hit_parent: ET.Element | None = None
            hit_code: ET.Element | None = None
            for cand_cafd in matching_cafd_els:
                for par_el, child in _iter_direct_codes_under_cafd(cand_cafd):
                    if _entry_description(child).lower() == item["desc_clean"].lower():
                        hit_cafd, hit_parent, hit_code = cand_cafd, par_el, child
                        break
                if hit_code is not None:
                    break
            if hit_code is not None and item["eff_mode"] != "overwrite_entry":
                raise FileExistsError(
                    f"A cheat code with description '{item['desc_clean']}' already exists for CAFD {cafd_xml_id} in '{target_path.name}'. "
                    "Pass cheatsheet_overwrite=True (or cheatsheet_mode='overwrite_entry'|'overwrite_file') to replace it."
                )
            if hit_code is not None and item["role"] == "undo":
                # Replacing the primary entry does not entitle us to an entry that merely has the UNDO name
                primary_hit = next((h[2] for it, h in zip(prepared, existing_hits) if it["role"] == "primary"), None)
                pair_key = (hit_code.attrib.get(UNDO_OF_ATTR) or "").strip().lower()
                same_target = (
                    primary_hit is not None
                    and primary_hit in old_codes
                    and hit_code in old_codes
                    and _patch_coordinates(old_codes[primary_hit][1]) == _patch_coordinates(old_codes[hit_code][1])
                )
                if pair_key == UNDO_UNPAIRED or not (pair_key or same_target):
                    raise FileExistsError(
                        f"Existing entry '{item['desc_clean']}' for CAFD {cafd_xml_id} in '{target_path.name}' is not proven to be the "
                        "UNDO of the entry being replaced; it was left unchanged. Delete it by its cheat_id first, or use another description."
                    )
            existing_hits.append((hit_cafd, hit_parent, hit_code))

        # Ensure <cafd> container exists
        default_cafd_el: ET.Element | None = matching_cafd_els[0] if matching_cafd_els else None
        if default_cafd_el is None:
            if xml_local_tag(root.tag) == "cafd":
                new_root = ET.Element("FDL")
                new_root.append(root)
                root = new_root
                tree = ET.ElementTree(root)
            cafd_attrs: dict[str, str] = {"id": cafd_xml_id}
            if ecu_clean:
                cafd_attrs["name"] = ecu_clean
            cafd_attrs["author"] = author_clean
            if series_list:
                cafd_attrs["series"] = ",".join(series_list)
            default_cafd_el = ET.SubElement(root, "cafd", cafd_attrs)
        elif ecu_clean and not default_cafd_el.attrib.get("name"):
            default_cafd_el.set("name", ecu_clean)

        built_records: list[tuple[dict[str, Any], ET.Element, str, bool]] = []
        for item, (hit_cafd, hit_parent, hit_code) in zip(prepared, existing_hits):
            if hit_code is not None and hit_parent is not None:
                hit_parent.remove(hit_code)
            target_cafd_el = hit_cafd if hit_cafd is not None else default_cafd_el
            code_el, expected_sig = build_code_xml_element(
                target_cafd_el,
                desc_clean=item["desc_clean"],
                ecu_clean=ecu_clean,
                author_clean=author_clean,
                series_list=series_list,
                norm_patches=item["norm_patches"],
            )
            built_records.append((item, code_el, expected_sig, hit_code is not None))

        primary_key = ""
        new_code_els = {code_el for _item, code_el, _sig, _upd in built_records}
        kept_code_els = [
            c_el for cand_cafd in matching_cafd_els for _par, c_el in _iter_direct_codes_under_cafd(cand_cafd) if c_el not in new_code_els
        ]
        for (item, code_el, expected_sig, _upd), (_hc, _hp, hit_code) in zip(built_records, existing_hits):
            if item["role"] == "undo":
                if primary_key:
                    code_el.set(UNDO_OF_ATTR, primary_key)
                continue
            primary_key = cheatsheet_content_key(cafd_hex, cafd_ver, item["desc_clean"], expected_sig)
            old_key, old_patches = old_codes.get(hit_code, ("", [])) if hit_code is not None else ("", [])
            if old_key != primary_key:
                mark_unpaired_undo_codes(
                    kept_code_els,
                    description=item["desc_clean"],
                    old_key=old_key,
                    old_patches=old_patches,
                    patches_by_code=old_codes,
                )

        ET.indent(tree, space="  ")
        xml_text = ET.tostring(root, encoding="unicode", xml_declaration=True)
        # Validate XML well-formedness & size BEFORE publishing atomically
        ET.fromstring(xml_text)
        xml_bytes_len = len(xml_text.encode("utf-8"))
        if xml_bytes_len > _MAX_CHEATSHEET_BYTES:
            raise ValueError(
                f"Resulting file '{target_path.name}' ({xml_bytes_len} bytes) exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit; write aborted."
            )

        # Single atomic XML write!
        atomic_write_text(
            target_path,
            xml_text,
            encoding="utf-8",
            max_bytes=_MAX_CHEATSHEET_BYTES,
        )

        # Round-trip verify ALL entries in the published XML; roll back on any mismatch
        parsed_entries, parse_warns = parse_cheatsheet_xml(target_path)
        results: list[dict[str, Any]] = []
        for item, code_el, expected_sig, was_updated in built_records:
            found_entry: CheatsheetEntry | None = None
            for e in reversed(parsed_entries):
                if (
                    e.cafd_id == cafd_hex
                    and e.cafd_version == cafd_ver
                    and e.description.lower() == item["desc_clean"].lower()
                    and not e.incomplete
                    and _build_patch_signature(e.patches) == expected_sig
                ):
                    found_entry = e
                    break
            if found_entry is None:
                if prev_file_bytes is not None:
                    atomic_write_bytes(target_path, prev_file_bytes)
                else:
                    target_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Saved XML to '{target_path.name}', but round-trip verification failed for '{item['desc_clean']}' (reverted)."
                )
            ET.indent(code_el, space="  ")
            stale_undo_ids = [
                e.cheat_id
                for e in parsed_entries
                if e.undo_state == "stale"
                and e.cafd_id == cafd_hex
                and e.cafd_version == cafd_ver
                and e.description.lower() == f"{UNDO_DESCRIPTION_PREFIX}{item['desc_clean']}".lower()
            ]
            results.append({
                "ok": True,
                "role": item["role"],
                "action": "overwritten_file" if eff_file_mode == "overwrite_file" else ("updated" if was_updated else "created"),
                "mode": item["eff_mode"],
                "file": target_path.name,
                "path": str(target_path),
                "cheat_id": found_entry.cheat_id,
                "entry": found_entry.to_summary_dict(include_patches=True),
                "xml_snippet": ET.tostring(code_el, encoding="unicode"),
                "warnings": parse_warns,
                **({"stale_undo_cheat_ids": stale_undo_ids} if stale_undo_ids else {}),
            })

    return results


__all__ = [
    "detect_and_merge_patch_conflicts",
    "mark_unpaired_undo_codes",
    "merge_cheatsheet_entries",
    "normalize_patch_did_aliases",
    "patches_from_diff_ncd",
    "resolve_patches_against_caf_struct",
    "save_cheatsheet_entries_atomic",
    "validate_and_enrich_patches_with_caf",
    "validate_and_normalize_patch_inputs",
    "verify_cheatsheet_cafd_match",
    "verify_undo_patches_complete",
    "verify_undo_restores_block",
]
