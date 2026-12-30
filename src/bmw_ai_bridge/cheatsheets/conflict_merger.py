"""FDL patch resolution, bit-overlap conflict merging, and UNDO round-trip verification."""

from __future__ import annotations

from collections import Counter
from typing import Any

from .. import cafd_norm as _cafd_norm
from ..cafd_norm import (
    INT32_MAX,
    extract_canonical_patch_mask,
    parse_bitmask,
    parse_strict_int,
    validate_mask_width_against_caf,
    validate_patch_span_limits,
)
from .models import (
    _is_coding23_group_id,
    _is_word_memory_layout,
    _normalize_hex_bytes,
    normalize_did_hex,
    parse_function_value,
)
from .patch_targets import caf_function_id, normalize_patch_function_id_aliases


def normalize_patch_did_aliases(patch: dict[str, Any], *, context: str = "") -> str:
    """Normalizes `did_hex` / `group` / `did` / `group_id` / `storage_did` aliases and rejects conflicting values (P1-04)."""
    prefix = f"{context}: " if context else ""
    found: list[tuple[str, str]] = []
    for ak in ("did_hex", "group", "did", "group_id", "storage_did"):
        if ak not in patch:
            continue
        raw_v = patch[ak]
        if raw_v is None or (isinstance(raw_v, str) and not raw_v.strip()):
            continue
        if isinstance(raw_v, bool) or isinstance(raw_v, float):
            raise ValueError(f"{prefix}{ak} must be a hex DID or group ID, not {type(raw_v).__name__}.")
        norm = normalize_did_hex(raw_v)
        if not norm:
            s_v = str(raw_v).strip()
            if _is_coding23_group_id(s_v):
                norm = s_v
            else:
                raise ValueError(f"{prefix}invalid {ak} value {raw_v!r}.")
        found.append((ak, norm))
    if not found:
        return ""
    first_k, first_v = found[0]
    for cur_k, cur_v in found[1:]:
        if cur_v.upper() != first_v.upper():
            raise ValueError(
                f"{prefix}conflicting group/DID aliases: {first_k}='{first_v}' vs {cur_k}='{cur_v}'."
            )
    patch["did_hex"] = first_v
    for ak in ("group", "did", "group_id", "storage_did"):
        patch.pop(ak, None)
    return first_v


_KNOWN_BYTE_LAYOUTS: frozenset[str] = frozenset({"BYTE", "ML_BYTE", "BYTELSB", "BYTEMSB"})
_KNOWN_WORD_LAYOUTS: frozenset[str] = frozenset({"WORD", "ML_WORD", "WORDLSB", "WORDMSB"})


def _dg_length_bytes(dg: dict[str, Any] | None) -> int | None:
    if not isinstance(dg, dict):
        return None
    for k in ("byte_length", "length", "size_bytes", "data_length"):
        v = dg.get(k)
        if v is not None and not isinstance(v, bool) and str(v).strip() != "":
            try:
                iv = int(v)
                if iv > 0:
                    return iv
            except (TypeError, ValueError):
                pass
    # Fallback from units + explicitly known BYTE/WORD memory_layout (never guess unknown layout)
    raw_units = dg.get("units")
    if raw_units is not None and not isinstance(raw_units, bool) and str(raw_units).strip() != "":
        ml = str(dg.get("memory_layout") or "").strip().upper()
        try:
            u_iv = int(raw_units)
        except (TypeError, ValueError):
            u_iv = 0
        if u_iv > 0:
            if ml in _KNOWN_BYTE_LAYOUTS:
                return u_iv
            if ml in _KNOWN_WORD_LAYOUTS:
                return u_iv * 2
    return None


def _resolve_option_name_in_caf_fn(mfn: dict[str, Any], opt_name: str) -> tuple[str | None, str | None]:
    """Resolves `option_name` against a CAF function's options. Returns `(canonical_hex, error_msg)` (P1-03)."""
    target = (opt_name or "").strip().lower()
    if not target:
        return None, None
    raw_opts = mfn.get("options") or mfn.get("auspraegungen") or []
    if not isinstance(raw_opts, list) or not raw_opts:
        return None, f"option_name '{opt_name}' cannot be resolved (no options listed in CAF function)."
    matched_hexes: set[str] = set()
    matched_name_only = False
    for opt_item in raw_opts:
        if isinstance(opt_item, dict):
            if opt_item.get("name_verified") is False:
                continue
            on = str(opt_item.get("name") or opt_item.get("option_name") or "").strip()
            if on and on != "." and on.lower() == target:
                oh = _normalize_hex_bytes(str(opt_item.get("value_hex") or opt_item.get("hex") or opt_item.get("value") or ""))
                if oh:
                    matched_hexes.add(oh.upper())
                else:
                    matched_name_only = True
        elif isinstance(opt_item, str) and opt_item.strip() and opt_item.strip() != ".":
            if opt_item.strip().lower() == target:
                matched_name_only = True
    if len(matched_hexes) == 1:
        return next(iter(matched_hexes)), None
    if len(matched_hexes) > 1:
        return None, f"option_name '{opt_name}' is ambiguous in CAF function (maps to multiple values: {sorted(matched_hexes)})."
    if matched_name_only:
        return None, f"option_name '{opt_name}' matched an option without a hex value in CAF function."
    return None, f"option_name '{opt_name}' is not present in CAF function options."


def _fn_mask_from_caf_obj(fn_obj: dict[str, Any]) -> tuple[str, int]:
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
    if isinstance(raw_m, str):
        rm_s = raw_m.strip()
        if rm_s:
            m_str, m_int = parse_bitmask(rm_s)
            if m_int is not None and m_int > 0:
                return m_str, m_int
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


def _extract_patch_mask(p: dict[str, Any]) -> tuple[str, int | None]:
    try:
        return extract_canonical_patch_mask(p, max_bits=_cafd_norm.MAX_PATCH_SPAN_BYTES * 8)
    except ValueError:
        return "", None


def resolve_patches_against_caf_struct(
    patches: list[dict[str, Any]],
    caf_struct: dict[str, Any] | None,
    *,
    errors: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Resolves symbolic function_name / function_index / option_name patches against PSdZ `inspect_caf` datagroups
    into concrete `(did_hex, start, end, mask, value_hex)` coordinates while propagating `coding_schema`, `ncd_data_type`,
    `memory_layout`, and validating `option_name` vs `value_hex` agreement (P1-02, P1-03, P1-04, P1-06)."""
    if not caf_struct or not isinstance(caf_struct.get("datagroups"), list):
        return [dict(p) if isinstance(p, dict) else p for p in patches]

    caf_ml = str(caf_struct.get("memory_layout") or "").strip()
    caf_schema = str(caf_struct.get("coding_schema") or "").strip().lower()
    dgs = [dg for dg in caf_struct["datagroups"] if isinstance(dg, dict)]
    out: list[dict[str, Any]] = []

    for idx_p, raw_p in enumerate(patches):
        if not isinstance(raw_p, dict):
            out.append(raw_p)
            continue
        p = dict(raw_p)
        try:
            did_norm = normalize_patch_did_aliases(p, context=f"Patch #{idx_p}")
            want_fn_id = normalize_patch_function_id_aliases(p, context=f"Patch #{idx_p}")
        except ValueError as exc:
            if errors is not None:
                errors.append(str(exc))
            out.append(p)
            continue
        did_match_key = did_norm.upper()
        fn_name = str(p.get("function_name") or p.get("name") or "").strip()
        if fn_name == ".":
            fn_name = ""
        fn_idx_raw = p.get("function_index") if p.get("function_index") is not None else p.get("index")
        fn_idx: int | None = None
        if fn_idx_raw is not None and str(fn_idx_raw).strip() != "":
            try:
                fn_idx = parse_strict_int(fn_idx_raw, field_name="function_index", min_value=0, max_value=INT32_MAX)
            except (TypeError, ValueError) as exc:
                if errors is not None:
                    errors.append(f"Patch #{idx_p}: {exc}")
                out.append(p)
                continue
        req_start: int | None = None
        req_end: int | None = None
        try:
            if p.get("start") is not None and str(p.get("start")).strip() != "":
                req_start = parse_strict_int(p["start"], field_name="start", min_value=0, max_value=INT32_MAX)
            if p.get("end") is not None and str(p.get("end")).strip() != "":
                req_end = parse_strict_int(p["end"], field_name="end", min_value=0, max_value=INT32_MAX)
        except (TypeError, ValueError) as exc:
            if errors is not None:
                errors.append(f"Patch #{idx_p}: {exc}")
            out.append(p)
            continue
        req_mask_bin, req_mask_int = _extract_patch_mask(p)
        raw_val_hex = p.get("value_hex")
        val_hex_str = ""
        if raw_val_hex is not None and str(raw_val_hex).strip() != "":
            if isinstance(raw_val_hex, (bool, float)):
                if errors is not None:
                    errors.append(f"Patch #{idx_p}: invalid value_hex type {type(raw_val_hex).__name__}.")
                out.append(p)
                continue
            val_hex_str = _normalize_hex_bytes(raw_val_hex)
            if not val_hex_str:
                if errors is not None:
                    errors.append(f"Patch #{idx_p}: invalid or ambiguous value_hex {raw_val_hex!r}.")
                out.append(p)
                continue
            p["value_hex"] = val_hex_str
        has_val_hex = bool(val_hex_str)
        opt_name = str(p.get("option_name") or "").strip()

        # P1-02 & P1-03 & #11: ALWAYS look up matching CAF function even when full coordinates are supplied,
        # treating ALL explicit selectors (function_name, function_index/index, function_id, start, end, mask) as
        # simultaneous constraints; NEVER silently overwrite a conflicting explicit mask/range.
        matches: list[tuple[dict[str, Any], dict[str, Any]]] = []
        selector_conflicts: list[str] = []
        for dg in dgs:
            dg_raw_did = str(dg.get("did_hex") or "").strip()
            dg_did = normalize_did_hex(dg_raw_did) or dg_raw_did
            if did_match_key and dg_did.upper() != did_match_key:
                continue
            dg_ml = str(dg.get("memory_layout") or caf_ml).strip()
            for fn in dg.get("functions") or []:
                if not isinstance(fn, dict):
                    continue
                f_name = str(fn.get("name") or "").strip()
                f_trimmed = (not f_name) or (f_name == ".") or (fn.get("name_verified") is False)
                f_st: int | None = None
                f_en: int | None = None
                try:
                    if fn.get("start") is not None and str(fn.get("start")).strip() != "":
                        f_st = int(fn["start"])
                    if fn.get("end") is not None and str(fn.get("end")).strip() != "":
                        f_en = int(fn["end"])
                except (TypeError, ValueError):
                    f_st = f_en = None
                f_mb_cand, f_mask_int = _fn_mask_from_caf_obj(fn)
                f_idx_raw = fn.get("index")
                f_idx_int: int | None = None
                if f_idx_raw is not None:
                    try:
                        f_idx_int = int(f_idx_raw)
                    except (TypeError, ValueError):
                        f_idx_int = None

                f_id = caf_function_id(fn)

                # Primary identity hit (index, name, function id, or start coordinate)
                by_start = req_start is not None and f_st is not None and f_st == req_start
                by_idx = fn_idx is not None and f_idx_int is not None and f_idx_int == fn_idx
                by_name = bool(fn_name) and not f_trimmed and f_name.lower() == fn_name.lower()
                by_id = bool(want_fn_id) and f_id.lower() == want_fn_id.lower()
                # A CAF without ids cannot disprove function_id here; it stays in the patch and the worker decides.
                id_differs = bool(want_fn_id) and bool(f_id) and not by_id
                if not (by_start or by_idx or by_name or by_id):
                    continue

                # Verify ALL explicit selectors simultaneously against this candidate
                c_errs: list[str] = []
                if req_start is not None and f_st is not None and f_st != req_start:
                    c_errs.append(f"start={req_start} != CAF start={f_st}")
                if req_end is not None and f_en is not None and f_en != req_end:
                    c_errs.append(f"end={req_end} != CAF end={f_en}")
                if fn_idx is not None and f_idx_int is not None and f_idx_int != fn_idx:
                    c_errs.append(f"function_index={fn_idx} != CAF index={f_idx_int}")
                if fn_name and not f_trimmed and f_name.lower() != fn_name.lower():
                    c_errs.append(f"function_name='{fn_name}' != CAF name='{f_name}'")
                if id_differs:
                    c_errs.append(f"function_id='{want_fn_id}' != CAF id='{f_id}'")
                if req_mask_int is not None and f_mb_cand and f_mask_int > 0:
                    eff_ml_c = str(fn.get("memory_layout") or dg_ml).strip()
                    u_b_c = 2 if _is_word_memory_layout(p.get("memory_layout") or eff_ml_c) else 1
                    span_u_c = (f_en - f_st + 1) if (f_st is not None and f_en is not None and f_en >= f_st) else 1
                    try:
                        validate_mask_width_against_caf(
                            req_mask_bin,
                            f_mb_cand,
                            span_units=span_u_c,
                            unit_bytes=u_b_c,
                            context=f"Patch #{idx_p}",
                        )
                    except ValueError as exc_m:
                        c_errs.append(str(exc_m))

                if not c_errs:
                    matches.append((dg, fn))
                elif by_idx or by_name or by_id or id_differs:
                    # Explicit index, name or id pointed directly at this CAF function, but another explicit selector conflicted!
                    fn_lbl = f_name if (f_name and f_name != ".") else f"index={f_idx_int}"
                    selector_conflicts.append(
                        f"Patch #{idx_p}: CAF function '{fn_lbl}' ({dg_did}@{f_st}..{f_en} mask={f_mb_cand}b) "
                        f"conflicts with explicit selector(s): {'; '.join(c_errs)}."
                    )
                elif by_start and (req_end is None or f_en == req_end) and req_mask_int is not None and f_mask_int == req_mask_int:
                    # Same coordinate range & bit value, but conflicting mask width (e.g. 8-bit FF vs 16-bit 00FF)
                    selector_conflicts.append(c_errs[0])

        if len(matches) == 0 and selector_conflicts:
            if errors is not None:
                errors.append(selector_conflicts[0])
            out.append(p)
            continue

        if len(matches) == 1:
            mdg, mfn = matches[0]
            mdg_raw_did = str(mdg.get("did_hex") or "").strip()
            mdg_did = normalize_did_hex(mdg_raw_did) or mdg_raw_did
            if mdg_did and not p.get("did_hex"):
                p["did_hex"] = mdg_did
            if req_start is None and mfn.get("start") is not None:
                p["start"] = int(mfn["start"])
                if req_end is None:
                    p["end"] = int(mfn["end"]) if mfn.get("end") is not None else int(mfn["start"])
            elif req_start is not None and req_end is None and mfn.get("end") is not None:
                p["end"] = int(mfn["end"])
            f_mb, f_mi = _fn_mask_from_caf_obj(mfn)
            eff_ml = str(mdg.get("memory_layout") or mfn.get("memory_layout") or caf_ml).strip()
            if _is_word_memory_layout(eff_ml) and not p.get("memory_layout"):
                p["memory_layout"] = eff_ml.upper()
            u_b = 2 if _is_word_memory_layout(p.get("memory_layout") or eff_ml) else 1
            if req_mask_int is not None and f_mb and f_mi > 0 and p.get("start") is not None:
                st_m = int(p["start"])
                en_m = int(p["end"]) if p.get("end") is not None else st_m
                try:
                    validate_mask_width_against_caf(
                        req_mask_bin,
                        f_mb,
                        span_units=en_m - st_m + 1,
                        unit_bytes=u_b,
                        context=f"Patch #{idx_p}",
                    )
                except ValueError as exc:
                    if errors is not None:
                        errors.append(str(exc))
                    out.append(p)
                    continue
            if req_mask_int is None and f_mb and f_mi > 0:
                p["mask"] = f"{f_mb}b"
                p.pop("mask_bin", None)
                p.pop("mask_hex", None)
            elif req_mask_int is not None and f_mb and f_mi > 0:
                # Explicit mask already verified equal in value and width; canonicalize representation
                p["mask"] = f"{f_mb}b"
                p.pop("mask_bin", None)
                p.pop("mask_hex", None)
            # P1-02: propagate exact coding_schema and ncd_data_type from matched CAF function/group
            fn_schema = str(mfn.get("coding_schema") or "").strip().lower()
            dg_class = str(mdg.get("datagroup_class") or "").strip().upper()
            if fn_schema in ("coding1", "coding23"):
                p["coding_schema"] = fn_schema
            elif dg_class == "CODING23_GROUP" or caf_schema == "coding23":
                p["coding_schema"] = "coding23"
            elif caf_schema == "coding1":
                p["coding_schema"] = "coding1"
            else:
                p.setdefault("coding_schema", "coding1")
            fn_dt = str(mfn.get("ncd_data_type") or "").strip().lower()
            if fn_dt:
                p["ncd_data_type"] = fn_dt
            # P1-06: check against CAF datagroup length if known
            dg_len = _dg_length_bytes(mdg)
            if dg_len is not None and p.get("start") is not None:
                st_chk = int(p["start"])
                en_chk = int(p["end"]) if p.get("end") is not None else st_chk
                try:
                    validate_patch_span_limits(st_chk, en_chk, unit_bytes=u_b, group_length_bytes=dg_len, context=f"Patch #{idx_p}")
                except ValueError as exc:
                    if errors is not None:
                        errors.append(str(exc))
            if has_val_hex and p.get("start") is not None:
                st_v = int(p["start"])
                en_v = int(p["end"]) if p.get("end") is not None else st_v
                exp_bytes = (en_v - st_v + 1) * u_b
                act_bytes = len(val_hex_str) // 2
                if act_bytes > exp_bytes and errors is not None:
                    errors.append(
                        f"Patch #{idx_p}: value_hex '{val_hex_str}' is {act_bytes} byte(s) but function "
                        f"{p.get('did_hex') or mdg_did}@{st_v}..{en_v} holds only {exp_bytes} byte(s)."
                    )
            # P1-03: resolve option_name against exact CAF function (both alone and alongside value_hex)
            if opt_name:
                resolved_hex, opt_err = _resolve_option_name_in_caf_fn(mfn, opt_name)
                if has_val_hex:
                    if opt_err:
                        if errors is not None:
                            errors.append(f"Patch #{idx_p}: {opt_err}")
                    elif resolved_hex is not None and int(resolved_hex, 16) != int(val_hex_str, 16):
                        if errors is not None:
                            errors.append(
                                f"Patch #{idx_p}: option_name '{opt_name}' resolves to 0x{resolved_hex} in CAF, "
                                f"conflicting with value_hex '0x{val_hex_str}'."
                            )
                    else:
                        # Single canonical value_hex passed to worker; preserve option_name descriptively only
                        p["value_hex"] = val_hex_str
                        p["resolved_option_name"] = opt_name
                        p.pop("option_name", None)
                else:
                    if opt_err:
                        if errors is not None and ("ambiguous" in opt_err or "not present" in opt_err):
                            errors.append(f"Patch #{idx_p}: {opt_err}")
                    elif resolved_hex is not None:
                        p["value_hex"] = resolved_hex
                        p["resolved_option_name"] = opt_name
                        p.pop("option_name", None)
        else:
            if _is_word_memory_layout(caf_ml) and not p.get("memory_layout"):
                p["memory_layout"] = caf_ml.upper()
            if caf_schema in ("coding1", "coding23") and not p.get("coding_schema"):
                p["coding_schema"] = caf_schema
            if opt_name and has_val_hex and errors is not None:
                if len(matches) == 0:
                    errors.append(
                        f"Patch #{idx_p}: cannot verify option_name '{opt_name}' against value_hex '0x{val_hex_str}' "
                        "(no matching function found in CAF)."
                    )
                else:
                    errors.append(
                        f"Patch #{idx_p}: cannot verify option_name '{opt_name}' against value_hex '0x{val_hex_str}' "
                        f"(ambiguous match: {len(matches)} functions in CAF)."
                    )

        out.append(p)
    return out


def _compute_patch_byte_bits(
    patch: dict[str, Any],
    *,
    default_memory_layout: str = "",
    default_coding_schema: str = "",
) -> dict[str, Any]:
    """Computes exact byte-offset bitmask & bit-value footprint for a patch (supports byte & multi-byte/word spans)."""
    p_copy = dict(patch)
    try:
        did_norm = normalize_patch_did_aliases(p_copy)
        fn_id = normalize_patch_function_id_aliases(p_copy)
    except ValueError:
        fn_id = str(patch.get("function_id") or patch.get("functionId") or patch.get("id") or "").strip()
        did_norm = str(patch.get("did_hex") or patch.get("group") or patch.get("did") or patch.get("group_id") or patch.get("storage_did") or "").strip()
    did_key = did_norm.upper()
    fn_name = str(patch.get("function_name") or patch.get("name") or "").strip()
    if fn_name == ".":
        fn_name = ""
    fn_idx = patch.get("function_index") if patch.get("function_index") is not None else patch.get("index")

    start: int | None = None
    end: int | None = None
    try:
        if patch.get("start") is not None and str(patch.get("start")).strip() != "":
            start = parse_strict_int(patch["start"], field_name="start", min_value=0, max_value=INT32_MAX)
        if patch.get("end") is not None and str(patch.get("end")).strip() != "":
            end = parse_strict_int(patch["end"], field_name="end", min_value=0, max_value=INT32_MAX)
    except (TypeError, ValueError):
        start = end = None
    if start is not None and end is None:
        end = start

    mask_bin, mask_int = _extract_patch_mask(patch)
    ml_raw = str(patch.get("memory_layout") or default_memory_layout or "").strip().upper()
    is_word = _is_word_memory_layout(ml_raw) or (
        start is not None and end == start and bool(mask_bin) and len(mask_bin) == 16
    )
    unit_bytes = 2 if is_word else 1
    raw_schema = str(patch.get("coding_schema") or default_coding_schema or "").strip().lower()
    schema_confirmed = raw_schema in ("coding1", "coding23")
    is_coding23 = raw_schema == "coding23"
    ncd_data_type = str(patch.get("ncd_data_type") or "").strip().lower()

    val_hex = _normalize_hex_bytes(str(patch.get("value_hex") or "").strip())
    opt_name = str(patch.get("option_name") or "").strip()
    if not val_hex and not opt_name and str(patch.get("value") or "").strip():
        span_hint = ((end - start + 1) * unit_bytes) if (start is not None and end is not None and end >= start) else None
        pv_hex, pv_opt = parse_function_value(str(patch["value"]).strip(), byte_len=span_hint)
        val_hex = pv_hex
        opt_name = pv_opt

    byte_bits: dict[int, tuple[int, int | None]] = {}
    if did_key and start is not None and end is not None and end >= start:
        # P1-06: validate span width BEFORE any bit shift or range loop
        span_bytes = validate_patch_span_limits(
            start,
            end,
            unit_bytes=unit_bytes,
            max_span_bytes=_cafd_norm.MAX_PATCH_SPAN_BYTES,
        )
        span_units = end - start + 1
        span_bits = span_bytes * 8
        unit_bits = unit_bytes * 8
        unit_max_mask = (1 << unit_bits) - 1
        full_span_mask = (1 << span_bits) - 1
        base_byte = start * unit_bytes
        if is_coding23 and val_hex and mask_int and mask_int > 0:
            if len(val_hex) != span_bytes * 2:
                raise ValueError(f"Coding 2/3 field requires exactly {span_bytes} byte(s).")
            repeat = span_units > 1 and mask_int <= unit_max_mask and len(mask_bin or "") <= unit_bits
            width = unit_bytes * 2 if repeat else span_bytes * 2
            for pos in range(0, len(val_hex), width):
                value = int(val_hex[pos:pos + width], 16)
                scalar_bool = span_bytes == 1 and ncd_data_type == "boolean" and value in (0, 1)
                if not scalar_bool and value & ~mask_int:
                    raise ValueError(f"Value sets bits outside Coding 2/3 mask 0x{mask_int:X}.")

        if span_units == 1:
            m = mask_int if (mask_int is not None and mask_int > 0) else unit_max_mask
            val_bits_unit: int | None = None
            if val_hex and schema_confirmed:
                try:
                    iv = int(val_hex, 16)
                    if is_coding23:
                        if unit_bytes == 1 and ncd_data_type == "boolean" and iv == 1:
                            val_bits_unit = m
                        else:
                            val_bits_unit = iv & m
                    else:
                        shift = (m & -m).bit_length() - 1
                        # P1-02: never silently truncate overflowing Coding-1 value to 0
                        if ((iv << shift) & ~m) == 0:
                            val_bits_unit = (iv << shift) & m
                except ValueError:
                    val_bits_unit = None
            elif val_hex and not schema_confirmed:
                # Without confirmed schema, only compute bits when mask is full-unit (shift=0, identical in Coding 1 & 2/3)
                if m == unit_max_mask:
                    try:
                        val_bits_unit = int(val_hex, 16) & m
                    except ValueError:
                        val_bits_unit = None
            for i in range(unit_bytes):
                sh_b = (unit_bytes - 1 - i) * 8
                mb = (m >> sh_b) & 0xFF
                if mb:
                    vb = ((val_bits_unit >> sh_b) & 0xFF) if val_bits_unit is not None else None
                    byte_bits[base_byte + i] = (mb, vb)
        else:
            explicit_multi = (
                mask_int is not None
                and mask_int > 0
                and (len(mask_bin) > unit_bits or mask_int > unit_max_mask)
            )
            if mask_int is None or mask_int == 0 or (not explicit_multi and mask_int == unit_max_mask) or mask_int == full_span_mask:
                raw_bytes = bytes.fromhex(val_hex) if (val_hex and len(val_hex) == span_bytes * 2) else None
                for i in range(span_bytes):
                    vb = raw_bytes[i] if raw_bytes is not None else None
                    byte_bits[base_byte + i] = (0xFF, vb)
            elif explicit_multi:
                val_bits_span: int | None = None
                if val_hex and schema_confirmed:
                    try:
                        iv = int(val_hex, 16)
                        if is_coding23:
                            val_bits_span = iv & mask_int
                        else:
                            shift = (mask_int & -mask_int).bit_length() - 1
                            if ((iv << shift) & ~mask_int) == 0:
                                val_bits_span = (iv << shift) & mask_int
                    except ValueError:
                        val_bits_span = None
                for i in range(span_bytes):
                    sh_b = (span_bytes - 1 - i) * 8
                    mb = (mask_int >> sh_b) & 0xFF
                    if mb:
                        vb = ((val_bits_span >> sh_b) & 0xFF) if val_bits_span is not None else None
                        byte_bits[base_byte + i] = (mb, vb)
            else:
                # Per-unit mask across multiple units
                shift = (mask_int & -mask_int).bit_length() - 1
                step_chars = unit_bytes * 2
                has_exact_hex = bool(val_hex) and len(val_hex) == span_bytes * 2
                for u_i in range(span_units):
                    u_val_bits: int | None = None
                    if has_exact_hex and schema_confirmed:
                        uv = int(val_hex[u_i * step_chars : (u_i + 1) * step_chars], 16)
                        if is_coding23:
                            u_val_bits = uv & mask_int
                        elif ((uv << shift) & ~mask_int) == 0:
                            u_val_bits = (uv << shift) & mask_int
                    for b_sub in range(unit_bytes):
                        sh_b = (unit_bytes - 1 - b_sub) * 8
                        mb = (mask_int >> sh_b) & 0xFF
                        if mb:
                            vb = ((u_val_bits >> sh_b) & 0xFF) if u_val_bits is not None else None
                            byte_bits[base_byte + u_i * unit_bytes + b_sub] = (mb, vb)

    return {
        "did_hex": did_norm,
        "did_key": did_key,
        "start": start,
        "end": end,
        "unit_bytes": unit_bytes,
        "mask_bin": mask_bin,
        "mask_int": mask_int,
        "function_name": fn_name,
        "function_index": fn_idx,
        "function_id": fn_id,
        "value_hex": val_hex,
        "option_name": opt_name,
        "schema_confirmed": schema_confirmed,
        "byte_bits": byte_bits,
    }


def detect_and_merge_patch_conflicts(
    patches: list[dict[str, Any]],
    *,
    sources: list[str] | None = None,
    caf_struct: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Unified cross-source FDL bit-overlap & conflict detector (XML cheatsheets + preset + manual patches).

    - Identical duplicate bit assignments merge cleanly.
    - Disjoint bits in the same byte/word coexist cleanly.
    - Conflicting bit values on any overlapping bit (or conflicting symbolic targets) are returned in `conflicts`
      with both entries and sources clearly identified.
    """
    default_ml = str(caf_struct.get("memory_layout") or "").strip() if isinstance(caf_struct, dict) else ""
    default_schema = str(caf_struct.get("coding_schema") or "").strip().lower() if isinstance(caf_struct, dict) else ""
    if not default_schema and isinstance(caf_struct, dict) and isinstance(caf_struct.get("datagroups"), list):
        # Infer coding23 only if datagroups explicitly advertise CODING23_GROUP, otherwise leave unconfirmed unless function-matched
        if any(isinstance(dg, dict) and str(dg.get("datagroup_class") or "").strip().upper() == "CODING23_GROUP" for dg in caf_struct["datagroups"]):
            default_schema = "coding23"
    eff_sources = list(sources) if (sources and len(sources) == len(patches)) else [f"patch[{i}]" for i in range(len(patches))]

    footprints: list[dict[str, Any]] = []
    total_bit_ops = 0
    for p in patches:
        if isinstance(p, dict):
            fp = _compute_patch_byte_bits(p, default_memory_layout=default_ml, default_coding_schema=default_schema)
            total_bit_ops += max(1, len(fp.get("byte_bits") or {})) * 8
            if total_bit_ops > _cafd_norm.MAX_PATCHSET_BIT_OPS:
                raise ValueError(
                    f"Cumulative patch-set bit-operation cost ({total_bit_ops}) exceeds limit ({_cafd_norm.MAX_PATCHSET_BIT_OPS})."
                )
            footprints.append(fp)
        else:
            footprints.append({})

    def _entry_summary(idx: int) -> dict[str, Any]:
        fp = footprints[idx]
        return {
            "index": idx,
            "source": eff_sources[idx],
            "did_hex": fp.get("did_hex") or None,
            "start": fp.get("start"),
            "end": fp.get("end"),
            "mask": f"{fp['mask_bin']}b" if fp.get("mask_bin") else (fp.get("mask_int") if fp.get("mask_int") is not None else None),
            "function_name": fp.get("function_name") or None,
            "function_id": fp.get("function_id") or None,
            "value_hex": fp.get("value_hex") or None,
            "option_name": fp.get("option_name") or None,
        }

    kept_indices: list[int] = []
    conflicts: list[dict[str, Any]] = []

    for cur_idx, cur_p in enumerate(patches):
        if not isinstance(cur_p, dict):
            kept_indices.append(cur_idx)
            continue
        cur_fp = footprints[cur_idx]
        cur_bb: dict[int, tuple[int, int | None]] = cur_fp.get("byte_bits") or {}
        is_redundant_dup = False

        for prev_idx in kept_indices:
            prev_fp = footprints[prev_idx]
            prev_bb: dict[int, tuple[int, int | None]] = prev_fp.get("byte_bits") or {}

            if cur_bb and prev_bb:
                if cur_fp["did_key"] != prev_fp["did_key"]:
                    continue
                shared_bytes: dict[int, int] = {}
                for b_off, (cur_m, _) in cur_bb.items():
                    prev_entry = prev_bb.get(b_off)
                    if prev_entry is not None:
                        ov = prev_entry[0] & cur_m
                        if ov:
                            shared_bytes[b_off] = ov
                if not shared_bytes:
                    continue

                # Check if identical coordinates/mask/value -> clean merge
                same_exact_shape = (
                    cur_bb.keys() == prev_bb.keys()
                    and all(cur_bb[b][0] == prev_bb[b][0] for b in cur_bb)
                )
                both_schema_confirmed = bool(cur_fp.get("schema_confirmed")) and bool(prev_fp.get("schema_confirmed"))
                if same_exact_shape:
                    both_hex_equal = (
                        both_schema_confirmed
                        and all(
                            cur_bb[b][1] is not None and prev_bb[b][1] is not None and cur_bb[b][1] == prev_bb[b][1]
                            for b in cur_bb
                        )
                    )
                    exact_raw_hex_equal = (
                        bool(cur_fp["value_hex"])
                        and bool(prev_fp["value_hex"])
                        and cur_fp["value_hex"].upper() == prev_fp["value_hex"].upper()
                        and cur_fp.get("mask_int") == prev_fp.get("mask_int")
                        and cur_fp.get("mask_bin") == prev_fp.get("mask_bin")
                    )
                    both_opt_equal = (
                        not cur_fp["value_hex"]
                        and not prev_fp["value_hex"]
                        and bool(cur_fp["option_name"])
                        and cur_fp["option_name"].lower() == prev_fp["option_name"].lower()
                    )
                    if both_hex_equal or exact_raw_hex_equal or both_opt_equal:
                        is_redundant_dup = True
                        break

                # Check every overlapping byte's bits
                bad_overlaps: list[dict[str, Any]] = []
                for b_off, ov_mask in sorted(shared_bytes.items()):
                    prev_v = prev_bb[b_off][1]
                    cur_v = cur_bb[b_off][1]
                    if prev_v is None or cur_v is None:
                        bad_overlaps.append({
                            "byte_offset": b_off,
                            "overlap_mask": f"0x{ov_mask:02X}",
                            "bits_a": f"0x{prev_v & ov_mask:02X}" if prev_v is not None else "unresolved_or_unconfirmed_schema",
                            "bits_b": f"0x{cur_v & ov_mask:02X}" if cur_v is not None else "unresolved_or_unconfirmed_schema",
                        })
                    elif (prev_v & ov_mask) != (cur_v & ov_mask):
                        bad_overlaps.append({
                            "byte_offset": b_off,
                            "overlap_mask": f"0x{ov_mask:02X}",
                            "bits_a": f"0x{prev_v & ov_mask:02X}",
                            "bits_b": f"0x{cur_v & ov_mask:02X}",
                        })

                if bad_overlaps:
                    conflicts.append({
                        "did_hex": cur_fp["did_hex"],
                        "reason": "conflicting_bit_values",
                        "source_a": eff_sources[prev_idx],
                        "source_b": eff_sources[cur_idx],
                        "entry_a": _entry_summary(prev_idx),
                        "entry_b": _entry_summary(cur_idx),
                        "overlapping_bytes": bad_overlaps,
                    })
                elif both_schema_confirmed:
                    # All overlapping bits agree under confirmed schema; if cur is a complete subset of prev's masked bits, merge cleanly
                    cur_is_subset = all(
                        b in prev_bb
                        and (prev_bb[b][0] & m_c) == m_c
                        and v_c is not None
                        and prev_bb[b][1] is not None
                        for b, (m_c, v_c) in cur_bb.items()
                    )
                    if cur_is_subset:
                        is_redundant_dup = True
                        break
            else:
                # Fallback when concrete coordinates are unavailable (pure symbolic patches)
                # P1-04: missing group is NEVER proof of identity with another group
                did_a = prev_fp.get("did_key") or ""
                did_b = cur_fp.get("did_key") or ""
                if did_a and did_b and did_a != did_b:
                    continue
                both_have_same_did = bool(did_a) and (did_a == did_b)
                selectors = [
                    tuple("" if fp.get(k) is None else str(fp.get(k)).strip().lower() for fp in (prev_fp, cur_fp))
                    for k in ("function_name", "function_index", "function_id")
                ]
                # Two given selectors that differ prove different functions; one that is missing on either side proves nothing.
                if any(sel_a and sel_b and sel_a != sel_b for sel_a, sel_b in selectors):
                    continue
                if not both_have_same_did or not any(sel_a and sel_a == sel_b for sel_a, sel_b in selectors):
                    continue
                val_a = f"hex:{prev_fp['value_hex']}" if prev_fp.get("value_hex") else f"opt:{(prev_fp.get('option_name') or '').lower()}"
                val_b = f"hex:{cur_fp['value_hex']}" if cur_fp.get("value_hex") else f"opt:{(cur_fp.get('option_name') or '').lower()}"
                if val_a == val_b and val_a not in ("hex:", "opt:"):
                    if any(sel_a != sel_b for sel_a, sel_b in selectors):
                        continue  # Same value, but keep both so the worker checks every given selector
                    is_redundant_dup = True
                    break
                conflicts.append({
                    "did_hex": cur_fp.get("did_hex") or prev_fp.get("did_hex") or None,
                    "reason": "conflicting_symbolic_target",
                    "source_a": eff_sources[prev_idx],
                    "source_b": eff_sources[cur_idx],
                    "entry_a": _entry_summary(prev_idx),
                    "entry_b": _entry_summary(cur_idx),
                })

        if not is_redundant_dup:
            kept_indices.append(cur_idx)

    merged = [patches[i] for i in kept_indices]
    return merged, conflicts


def _patch_coord_key(p: dict[str, Any]) -> tuple[Any, ...]:
    raw_did = str(p.get("did_hex") or p.get("group") or p.get("did") or p.get("group_id") or p.get("storage_did") or "").strip()
    did_norm = (normalize_did_hex(raw_did) or raw_did).upper()
    if p.get("start") is not None and str(p.get("start")).strip() != "":
        st = int(p["start"])
        en = int(p["end"]) if (p.get("end") is not None and str(p.get("end")).strip() != "") else st
        mb, _ = _extract_patch_mask(p)
        return (did_norm, st, en, mb)
    fn_n = str(p.get("function_name") or p.get("name") or "").strip().lower()
    return (did_norm, f"fn:{fn_n}")


def verify_undo_restores_block(
    primary_patches: list[dict[str, Any]],
    undo_patches: list[dict[str, Any]],
    *,
    caf_struct: dict[str, Any] | None = None,
    baseline_blocks: dict[str, bytes | str] | None = None,
    details_out: dict[str, Any] | None = None,
) -> tuple[bool, list[str], list[dict[str, Any]]]:
    """Validates UNDO patch sets for bit conflicts AND verifies full block byte restoration on independent baseline bytes when available (#16, P1-09).

    When `baseline_blocks` (mapping DID -> raw baseline bytes or hex string) covers all affected DIDs,
    verifies actual restoration against those independent baseline bytes (`undo_verified_against_baseline=True`).
    When baseline bytes are absent, checks structural consistency only (`undo_verified_against_baseline=False`)
    and downgrades confirmation if any primary or UNDO entry was skipped/uncomputable.
    """
    default_ml = str(caf_struct.get("memory_layout") or "").strip() if isinstance(caf_struct, dict) else ""

    def _set_details(
        *,
        verified_against_baseline: bool,
        status: str,
        skipped_primary: list[int],
        skipped_undo: list[int],
    ) -> None:
        if details_out is not None:
            details_out["undo_verified_against_baseline"] = verified_against_baseline
            details_out["verification_status"] = status
            details_out["skipped_primary_entries"] = list(skipped_primary)
            details_out["skipped_undo_entries"] = list(skipped_undo)

    # Ensure schema is confirmed (defaulting to coding1 if not explicitly coding23) for in-memory bit simulation
    def _with_schema(p: dict[str, Any]) -> dict[str, Any]:
        d = dict(p)
        if not d.get("coding_schema"):
            d["coding_schema"] = "coding1"
        return d

    undo_checked = [_with_schema(p) for p in undo_patches if isinstance(p, dict)]
    primary_checked = [_with_schema(p) for p in primary_patches if isinstance(p, dict)]

    # 1. Detect any internal bit conflicts inside undo_patches (e.g. overlapping Coding-1 before_hex corruption)
    _, undo_conflicts = detect_and_merge_patch_conflicts(
        undo_checked,
        sources=[f"undo[{i}]" for i in range(len(undo_checked))],
        caf_struct=caf_struct,
    )
    if undo_conflicts:
        _set_details(
            verified_against_baseline=False,
            status="undo_bit_conflict",
            skipped_primary=[],
            skipped_undo=[],
        )
        return (
            False,
            [f"UNDO patch set has {len(undo_conflicts)} conflicting bit assignment(s) (would restore an intermediate state)."],
            undo_conflicts,
        )

    # 2. Compute exact byte-offset bit footprints and detect ANY uncomputable/skipped entries (#16)
    prim_fps = [_compute_patch_byte_bits(p, default_memory_layout=default_ml) for p in primary_checked]
    undo_fps = [_compute_patch_byte_bits(p, default_memory_layout=default_ml) for p in undo_checked]

    skipped_primary: list[int] = []
    for idx_fp, fp in enumerate(prim_fps):
        bb = fp.get("byte_bits") or {}
        if not fp.get("did_key") or not bb or any(v_b is None for (_m_b, v_b) in bb.values()):
            skipped_primary.append(idx_fp)
    skipped_undo: list[int] = []
    for idx_fp, fp in enumerate(undo_fps):
        bb = fp.get("byte_bits") or {}
        if not fp.get("did_key") or not bb or any(v_b is None for (_m_b, v_b) in bb.values()):
            skipped_undo.append(idx_fp)

    if skipped_primary or skipped_undo:
        errs_skip: list[str] = []
        if skipped_primary:
            errs_skip.append(
                f"Primary patch entry/entries {skipped_primary} have uncomputable bit effect (cannot prove UNDO restoration)."
            )
        if skipped_undo:
            errs_skip.append(
                f"UNDO patch entry/entries {skipped_undo} have uncomputable/overflowing bit effect."
            )
        _set_details(
            verified_against_baseline=False,
            status="unverified_skipped_entries",
            skipped_primary=skipped_primary,
            skipped_undo=skipped_undo,
        )
        return False, errs_skip, []

    # Normalize optional independent baseline blocks (DID -> bytes)
    norm_baselines: dict[str, bytes] = {}
    for raw_k, raw_v in (baseline_blocks or {}).items():
        dk = (normalize_did_hex(str(raw_k or "").strip()) or str(raw_k or "").strip()).upper()
        if not dk:
            continue
        if isinstance(raw_v, (bytes, bytearray)):
            norm_baselines[dk] = bytes(raw_v)
        elif isinstance(raw_v, str):
            hx = _normalize_hex_bytes(raw_v)
            if hx:
                norm_baselines[dk] = bytes.fromhex(hx)

    # Group concrete byte offsets by DID
    dids: set[str] = set()
    for fp in prim_fps + undo_fps:
        if fp.get("did_key") and fp.get("byte_bits"):
            dids.add(fp["did_key"])

    errors: list[str] = []
    verified_dids_with_baseline: set[str] = set()
    for did_key in sorted(dids):
        offsets: set[int] = set()
        for fp in prim_fps + undo_fps:
            if fp.get("did_key") == did_key:
                offsets.update((fp.get("byte_bits") or {}).keys())
        if not offsets:
            continue

        base_raw = norm_baselines.get(did_key)
        max_off = max(offsets)
        if base_raw is not None and len(base_raw) > max_off:
            # Independent baseline byte verification (#16): do NOT initialize baseline from undo_patches!
            baseline = {off: base_raw[off] for off in offsets}
            work = dict(baseline)
            for fp in prim_fps:
                if fp.get("did_key") != did_key:
                    continue
                for off, (m_b, v_b) in (fp.get("byte_bits") or {}).items():
                    assert v_b is not None
                    work[off] = (work[off] & (~m_b & 0xFF)) | (v_b & m_b)
            for fp in undo_fps:
                if fp.get("did_key") != did_key:
                    continue
                for off, (m_b, v_b) in (fp.get("byte_bits") or {}).items():
                    assert v_b is not None
                    work[off] = (work[off] & (~m_b & 0xFF)) | (v_b & m_b)
            for off in sorted(offsets):
                if work[off] != baseline[off]:
                    errors.append(
                        f"UNDO did not restore independent baseline for {did_key} byte {off}: "
                        f"expected 0x{baseline[off]:02X}, got 0x{work[off]:02X}."
                    )
                    _set_details(
                        verified_against_baseline=False,
                        status="baseline_mismatch",
                        skipped_primary=skipped_primary,
                        skipped_undo=skipped_undo,
                    )
                    return False, errors, []
            verified_dids_with_baseline.add(did_key)
        else:
            # Structural consistency check only (independent baseline bytes not provided)
            for sentinel in (0x00, 0xFF, 0xA5):
                baseline = {off: sentinel for off in offsets}
                for fp in undo_fps:
                    if fp.get("did_key") != did_key:
                        continue
                    for off, (m_b, v_b) in (fp.get("byte_bits") or {}).items():
                        assert v_b is not None
                        baseline[off] = (baseline[off] & (~m_b & 0xFF)) | (v_b & m_b)
                work = dict(baseline)
                for fp in prim_fps:
                    if fp.get("did_key") != did_key:
                        continue
                    for off, (m_b, v_b) in (fp.get("byte_bits") or {}).items():
                        assert v_b is not None
                        work[off] = (work[off] & (~m_b & 0xFF)) | (v_b & m_b)
                for fp in undo_fps:
                    if fp.get("did_key") != did_key:
                        continue
                    for off, (m_b, v_b) in (fp.get("byte_bits") or {}).items():
                        assert v_b is not None
                        work[off] = (work[off] & (~m_b & 0xFF)) | (v_b & m_b)
                for off in sorted(offsets):
                    if work[off] != baseline[off]:
                        errors.append(
                            f"UNDO round-trip failed for {did_key} byte {off}: baseline=0x{baseline[off]:02X}, "
                            f"after_undo=0x{work[off]:02X} (sentinel=0x{sentinel:02X})."
                        )
                        _set_details(
                            verified_against_baseline=False,
                            status="structural_mismatch",
                            skipped_primary=skipped_primary,
                            skipped_undo=skipped_undo,
                        )
                        return False, errors, []

    all_baseline = bool(dids) and verified_dids_with_baseline == dids
    _set_details(
        verified_against_baseline=all_baseline,
        status="verified_against_baseline" if all_baseline else "structural_consistency_only",
        skipped_primary=skipped_primary,
        skipped_undo=skipped_undo,
    )
    return True, [], []


def verify_undo_patches_complete(
    primary_patches: list[dict[str, Any]],
    undo_patches: list[dict[str, Any]],
) -> tuple[bool, list[str]]:
    """Checks that EVERY primary patched coordinate has a non-empty initial value in `undo_patches`."""
    need: Counter[tuple[Any, ...]] = Counter()
    for sp in primary_patches:
        if isinstance(sp, dict):
            need[_patch_coord_key(sp)] += 1
    have: Counter[tuple[Any, ...]] = Counter()
    for up in undo_patches:
        if not isinstance(up, dict):
            continue
        vh = _normalize_hex_bytes(str(up.get("value_hex") or "").strip())
        on = str(up.get("option_name") or "").strip()
        if vh or on:
            have[_patch_coord_key(up)] += 1
    missing: list[str] = []
    for key, req_cnt in need.items():
        if have[key] < req_cnt:
            if len(key) == 4:
                did_k, st_k, en_k, mb_k = key
                missing.append(f"{did_k}@{st_k}..{en_k}" + (f"({mb_k}b)" if mb_k else ""))
            else:
                missing.append(f"{key[0]}:{key[1]}")
    return (len(missing) == 0), missing


__all__ = [
    "_compute_patch_byte_bits",
    "_dg_length_bytes",
    "_extract_patch_mask",
    "_fn_mask_from_caf_obj",
    "_patch_coord_key",
    "_resolve_option_name_in_caf_fn",
    "detect_and_merge_patch_conflicts",
    "normalize_patch_did_aliases",
    "resolve_patches_against_caf_struct",
    "verify_undo_patches_complete",
    "verify_undo_restores_block",
]
