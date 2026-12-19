from __future__ import annotations

import re
from typing import Any

from ..cafd_norm import parse_bitmask, parse_strict_int
from .models import (
    CheatsheetEntry,
    CheatsheetPatch,
    _extract_cafd_version,
    _is_word_memory_layout,
    _normalize_hex_bytes,
    extract_cafd_prefix,
    normalize_did_hex,
    parse_function_value,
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
        dg_name = str(d.get("datagroup") or "").upper()
        dg_cls = str(d.get("datagroup_class") or "").strip().upper()
        # Never emit cheatsheet patches targeting SYSTEM / SIGNATURE / TL_ID / CAF_ID / CPS blocks
        if dg_cls == "SYSTEM" or any(tok in dg_name for tok in ("SIGNATURE", "TL_ID", "CAF_ID", "SYSTEM", "CPS")):
            skipped.append(f"Skipped protected block {did_hex} ({dg_name or dg_cls})")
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
        mask_bin, _ = parse_bitmask(raw_mb or raw_mh)
        fn_name = "" if d.get("name_verified") is False else str(d.get("function_name") or "").strip()
        if fn_name and set(fn_name) == {"."}:
            fn_name = ""

        if direction == "b_is_target":
            target_hex = str(d.get("value_b_hex") or "").strip().upper()
            before_hex = str(d.get("value_a_hex") or "").strip().upper()
        else:
            target_hex = str(d.get("value_a_hex") or "").strip().upper()
            before_hex = str(d.get("value_b_hex") or "").strip().upper()

        if not target_hex:
            skipped.append(f"Skipped {did_hex}@{start}: missing target hex value")
            continue

        base_entry: dict[str, Any] = {
            "did_hex": did_hex,
            "start": int(start),
            "end": int(end) if end is not None else int(start),
        }
        if mask_bin:
            base_entry["mask"] = f"{mask_bin}b"
        if fn_name:
            base_entry["function_name"] = fn_name

        apply_p = dict(base_entry)
        apply_p["value_hex"] = target_hex
        apply_patches.append(apply_p)

        if before_hex:
            undo_p = dict(base_entry)
            undo_p["value_hex"] = before_hex
            undo_patches.append(undo_p)

    for raw_key in ("raw_block_diffs", "raw_byte_diffs", "unmapped_byte_diffs"):
        for raw_b in diff_res.get(raw_key) or []:
            skipped.append(f"Skipped unmapped raw byte diff (no function coordinates): {raw_b}")
    if isinstance(diff_res.get("diff_groups"), list):
        for dg in diff_res["diff_groups"]:
            if isinstance(dg, dict) and not (dg.get("diff_functions") or dg.get("functions")):
                skipped.append(f"Skipped raw-only changed block {dg.get('did_hex') or dg.get('name') or 'unknown'} (no decoded functions)")

    return apply_patches, undo_patches, skipped


def validate_and_enrich_patches_with_caf(
    patches: list[dict[str, Any]],
    caf_inspect_by_did: dict[str, dict[str, Any]],
    *,
    require_value: bool = True,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Validates patches against real PSdZ `inspect_caf` datagroups, blocks SYSTEM DIDs, and auto-fills start/end/mask.

    Returns `(enriched_patches, errors)`. Non-empty `errors` means validation failed.
    """
    enriched: list[dict[str, Any]] = []
    errors: list[str] = []

    for idx, raw_p in enumerate(patches):
        if not isinstance(raw_p, dict):
            errors.append(f"Patch #{idx} is not an object.")
            continue
        p = dict(raw_p)
        raw_did_str = str(p.get("did_hex") or p.get("group") or p.get("did") or "").strip()
        did_norm = normalize_did_hex(raw_did_str)
        dg = caf_inspect_by_did.get(did_norm.upper()) if did_norm else None
        if dg is None and raw_did_str:
            # Support non-hex Coding 2/3 <group id> keys (e.g. 'DATA', 'G_3000', 'FUNC_01')
            cand_dg = caf_inspect_by_did.get(raw_did_str.upper())
            if cand_dg is not None and str(cand_dg.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP":
                dg = cand_dg
                did_norm = raw_did_str
        if not did_norm:
            errors.append(f"Patch #{idx}: missing valid did_hex.")
            continue
        if dg is None:
            errors.append(f"Patch #{idx}: datagroup {did_norm} does not exist in target CAFD.")
            continue
        dg_class = str(dg.get("datagroup_class") or "").strip().upper()
        dg_name = str(dg.get("name") or "")
        if dg_class == "SYSTEM" or any(tok in dg_name.upper() for tok in ("SIGNATURE", "TL_ID", "CAF_ID")):
            errors.append(f"Patch #{idx}: refusing to target protected SYSTEM/signature datagroup {did_norm} ({dg_name}).")
            continue

        fns = dg.get("functions") or []
        req_fn = str(p.get("function_name") or p.get("comment") or p.get("name") or "").strip()
        if req_fn == ".":
            req_fn = ""
        req_start: int | None = None
        req_end: int | None = None
        try:
            if p.get("start") is not None and str(p.get("start")).strip() != "":
                req_start = parse_strict_int(p["start"], field_name="start", min_value=0)
            if p.get("end") is not None and str(p.get("end")).strip() != "":
                req_end = parse_strict_int(p["end"], field_name="end", min_value=0)
        except (TypeError, ValueError) as exc:
            errors.append(f"Patch #{idx}: invalid start/end coordinate ({exc}).")
            continue
        if req_end is not None and req_start is None:
            errors.append(f"Patch #{idx}: end coordinate ({req_end}) requires start coordinate.")
            continue
        if req_start is not None and req_end is not None and req_end < req_start:
            errors.append(f"Patch #{idx}: end ({req_end}) cannot be less than start ({req_start}).")
            continue
        raw_mask_obj: Any = None
        raw_mask_key = ""
        for mk_k in ("mask", "mask_bin", "mask_hex"):
            if mk_k in p and p[mk_k] is not None and str(p[mk_k]).strip() != "":
                raw_mask_obj = p[mk_k]
                raw_mask_key = mk_k
                break
        if isinstance(raw_mask_obj, bool):
            errors.append(f"Patch #{idx}: invalid boolean bitmask {raw_mask_obj!r}.")
            continue
        req_mask_raw = str(raw_mask_obj).strip() if raw_mask_obj is not None else ""
        if raw_mask_key == "mask_hex" and req_mask_raw and not req_mask_raw.lower().startswith("0x"):
            req_mask_raw = f"0x{req_mask_raw}"
        req_mask_bin, req_mask_int = parse_bitmask(req_mask_raw)
        if req_mask_raw and (req_mask_int is None or req_mask_int <= 0):
            errors.append(f"Patch #{idx}: invalid or zero bitmask '{req_mask_raw}'.")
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
            if not ok_m:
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
                f"start={req_start}, end={req_end}, mask={req_mask_bin or None}."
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
        if opt_name_raw and not val_hex_raw:
            raw_opts = mfn.get("options") or mfn.get("auspraegungen") or []
            if isinstance(raw_opts, list) and raw_opts:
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
        if val_hex_raw:
            cleaned = _normalize_hex_bytes(val_hex_raw)
            if not cleaned:
                errors.append(f"Patch #{idx}: invalid value_hex '{val_hex_raw}'.")
                continue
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
            # Same single unit with disjoint bitmasks -> no conflict!
            if a.start == a_end == b.start == b_end and a.mask_int is not None and b.mask_int is not None:
                return (a.mask_int & b.mask_int) != 0
            return True
        if a.function_name and b.function_name:
            return a.function_name.strip().lower() == b.function_name.strip().lower()
        return False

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
                    and _val_sig(prev_patch) == _val_sig(patch)
                ):
                    fn_a = (prev_patch.function_name or "").strip().lower()
                    fn_b = (patch.function_name or "").strip().lower()
                    if fn_a and fn_b and fn_a != fn_b:
                        # Conflicting function names on identical coordinates/value must surface as a conflict (#642)
                        conflicts.append({
                            "did_hex": patch.did_hex,
                            "reason": "conflicting_function_name",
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


__all__ = [
    "merge_cheatsheet_entries",
    "patches_from_diff_ncd",
    "validate_and_enrich_patches_with_caf",
    "verify_cheatsheet_cafd_match",
]
