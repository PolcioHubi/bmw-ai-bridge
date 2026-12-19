from __future__ import annotations

import hashlib
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ..cafd_norm import parse_bitmask, parse_strict_int
from ..file_io import xml_local_tag as _local_tag
from ..mcp_helpers import safe_filename_slug
from .models import (
    _MAX_CHEATSHEET_BYTES,
    CheatsheetEntry,
    CheatsheetPatch,
    _build_patch_signature,
    _extract_cafd_version,
    _is_coding23_group_id,
    _is_word_memory_layout,
    _normalize_hex_bytes,
    _parse_int_attr,
    _split_series,
    extract_cafd_prefix,
    normalize_did_hex,
    parse_function_value,
)


def _iter_direct_codes_under_cafd(cafd_el: ET.Element) -> Iterator[tuple[ET.Element, ET.Element]]:
    """Yields `(parent_el, code_el)` owned by `cafd_el` in document order without crossing into nested `<cafd>` blocks (#635, #637)."""
    for ch in list(cafd_el):
        ct = _local_tag(ch.tag)
        if ct == "cafd":
            continue  # Nested <cafd> owns its own <code> entries
        if ct == "code":
            yield (cafd_el, ch)
        else:
            yield from _iter_direct_codes_under_cafd(ch)


def _iter_cheatsheet_code_nodes(
    root: ET.Element,
    xml_name: str,
    file_slug: str,
    warnings: list[str] | None = None,
) -> Iterator[
    tuple[
        ET.Element,
        ET.Element,
        str,
        str,
        str,
        str,
        str,
        list[str],
        list[CheatsheetPatch],
        int,
        str,
    ]
]:
    """Single Source of Truth traversal over `<cafd> -> <code>` XML nodes with canonical `cheat_id` generation."""
    seen_ids: set[str] = set()
    cafd_nodes = [el for el in root.iter() if _local_tag(el.tag) == "cafd"]
    for cafd_el in cafd_nodes:
        attrs = {k.lower(): v for k, v in cafd_el.attrib.items()}
        raw_cafd_attr = attrs.get("id", "") or attrs.get("cafd", "")
        cafd_id = extract_cafd_prefix(raw_cafd_attr)
        cafd_version = _extract_cafd_version(raw_cafd_attr)
        if not cafd_id:
            if warnings is not None:
                warnings.append(f"{xml_name}: skipped <cafd> element without valid 8-char hex id.")
            continue
        cafd_ecu_name = (attrs.get("name", "") or attrs.get("ecu", "")).strip()
        cafd_author = (attrs.get("author", "") or "").strip()
        cafd_series = _split_series(attrs.get("series", "") or attrs.get("chassis", ""))

        for _code_parent, code_el in _iter_direct_codes_under_cafd(cafd_el):
            c_attrs = {k.lower(): v for k, v in code_el.attrib.items()}
            desc = (c_attrs.get("description", "") or c_attrs.get("name", "") or c_attrs.get("title", "")).strip()
            if not desc:
                continue
            ecu_name = (c_attrs.get("ecu", "") or c_attrs.get("ecu_name", "") or cafd_ecu_name).strip()
            author = (c_attrs.get("author", "") or cafd_author).strip()
            series = _split_series(c_attrs.get("series", "")) or list(cafd_series)

            patches: list[CheatsheetPatch] = []
            skipped_fn_count = 0
            for child in list(code_el):
                ctag = _local_tag(child.tag)
                if ctag == "group":
                    g_attrs = {k.lower(): v for k, v in child.attrib.items()}
                    raw_gid = (g_attrs.get("id", "") or g_attrs.get("did", "")).strip()
                    g_kind = (g_attrs.get("kind", "") or "").strip().lower()
                    if g_kind == "coding23" and _is_coding23_group_id(raw_gid):
                        did_hex = raw_gid
                    else:
                        did_hex = normalize_did_hex(raw_gid)
                    group_did_invalid = bool(raw_gid) and not did_hex
                    for fn_el in child.iter():
                        if _local_tag(fn_el.tag) != "function":
                            continue
                        p = _parse_function_el(fn_el, default_did_hex=did_hex, reject_missing_did=group_did_invalid)
                        if p is not None:
                            patches.append(p)
                        else:
                            skipped_fn_count += 1
                elif ctag == "function":
                    p = _parse_function_el(child, default_did_hex="")
                    if p is not None:
                        patches.append(p)
                    else:
                        skipped_fn_count += 1
                else:
                    # Count any <function> elements hidden inside unsupported container tags so incomplete=True is set (#634)
                    nested_fns = sum(1 for el in child.iter() if _local_tag(el.tag) == "function")
                    if nested_fns > 0:
                        skipped_fn_count += nested_fns

            if skipped_fn_count > 0 and warnings is not None:
                warnings.append(
                    f"{xml_name}: code '{desc}' ({cafd_id}) skipped {skipped_fn_count} incomplete/invalid <function> element(s); marked incomplete=True."
                )
            if not patches:
                continue

            desc_slug = safe_filename_slug(desc, max_len=40).lower()
            patch_sigs = _build_patch_signature(patches)
            # Include cafd_version in cheat_id hash so reordering versioned <cafd> blocks never swaps IDs (#630)
            sig_src = f"{xml_name}|{cafd_id}|{cafd_version}|{desc}|{len(patches)}|{patch_sigs}"
            h6 = hashlib.sha256(sig_src.encode("utf-8")).hexdigest()[:6]
            base_id = f"{file_slug}:{cafd_id.lower()}:{desc_slug}_{h6}"
            cheat_id = base_id
            dup_n = 2
            while cheat_id in seen_ids:
                cheat_id = f"{base_id}_{dup_n}"
                dup_n += 1
            seen_ids.add(cheat_id)

            yield (
                cafd_el,
                code_el,
                cafd_id,
                cafd_version,
                ecu_name,
                desc,
                author,
                series,
                patches,
                skipped_fn_count,
                cheat_id,
            )


def parse_cheatsheet_xml(xml_path: Path) -> tuple[list[CheatsheetEntry], list[str]]:
    """Parses standard BMW E-Sys Launcher / BimmerUtility / Almaretto XML cheat sheet files.

    Expected hierarchy (case-insensitive, namespace-tolerant):
      <FDL>
        <cafd id="000017BE" name="BDC_01" author="Almaretto" series="F015,F056">
          <code description="...">
            <group id="3020">
              <function start="9" end="9" comment="TCM_LOGIC_R_OFF_DOOR" mask="00000001b">01</function>
            </group>
          </code>
        </cafd>
      </FDL>
    """
    warnings: list[str] = []
    if not xml_path.is_file():
        return [], [f"Cheatsheet file not found: {xml_path}"]
    try:
        size = xml_path.stat().st_size
        if size > _MAX_CHEATSHEET_BYTES:
            return [], [f"Cheatsheet '{xml_path.name}' exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit ({size} bytes)."]
        root = ET.parse(xml_path).getroot()
    except (OSError, ET.ParseError, LookupError, UnicodeError) as exc:
        return [], [f"Failed to parse cheatsheet '{xml_path.name}': {exc}"]

    file_slug = safe_filename_slug(xml_path.stem, max_len=32).lower()
    entries: list[CheatsheetEntry] = []

    for (
        _cafd_el,
        _code_el,
        cafd_id,
        cafd_version,
        ecu_name,
        desc,
        author,
        series,
        patches,
        skipped_fn_count,
        cheat_id,
    ) in _iter_cheatsheet_code_nodes(root, xml_path.name, file_slug, warnings=warnings):
        entries.append(
            CheatsheetEntry(
                cheat_id=cheat_id,
                source_file=xml_path.name,
                cafd_id=cafd_id,
                ecu_name=ecu_name,
                description=desc,
                author=author,
                series=series,
                patches=patches,
                incomplete=skipped_fn_count > 0,
                skipped_functions=skipped_fn_count,
                cafd_version=cafd_version,
            )
        )

    return entries, warnings


def _parse_function_el(fn_el: ET.Element, *, default_did_hex: str, reject_missing_did: bool = False) -> CheatsheetPatch | None:
    f_attrs = {k.lower(): v for k, v in fn_el.attrib.items()}
    raw_did_attr = (f_attrs.get("did", "") or f_attrs.get("group", "")).strip()
    if raw_did_attr:
        did_hex = normalize_did_hex(raw_did_attr)
        if not did_hex:
            return None  # Reject malformed explicit DID instead of inheriting group DID (#312)
    else:
        if reject_missing_did:
            return None  # Parent <group> had an invalid DID and function has no valid override (#633)
        did_hex = default_did_hex
    raw_start_s = (f_attrs.get("start") or "").strip()
    raw_end_s = (f_attrs.get("end") or "").strip()
    start = _parse_int_attr(raw_start_s) if raw_start_s else None
    if raw_start_s and start is None:
        return None
    end = _parse_int_attr(raw_end_s) if raw_end_s else None
    if raw_end_s and end is None:
        return None  # Reject malformed end instead of silently replacing with start (#310)
    if start is not None and end is None:
        end = start
    if start is not None and (start < 0 or (end is not None and end < start)):
        return None  # Reject inverted/negative byte range (#310)
    if start is None and end is not None:
        return None
    raw_mask_s = (f_attrs.get("mask") or "").strip()
    mask_bin, mask_int = parse_bitmask(raw_mask_s)
    if raw_mask_s and (mask_int is None or mask_int <= 0 or not mask_bin):
        return None  # Reject malformed/zero mask instead of dropping it (#311)
    fn_name = (f_attrs.get("comment", "") or f_attrs.get("name", "") or f_attrs.get("function", "")).strip()
    if fn_name == ".":
        fn_name = ""
    raw_val = (fn_el.text or "").strip() or (f_attrs.get("value", "") or f_attrs.get("werte", "")).strip()
    if not raw_val:
        return None
    if start is None and not fn_name:
        return None

    unit_span = (end - start + 1) if (start is not None and end is not None and end >= start) else None
    mem_layout_attr = (f_attrs.get("memory_layout") or f_attrs.get("memorylayout") or "").strip().upper()
    # Support ML_WORD / WORDLSB / WORDMSB (16-bit word-addressed) CAFDs where each unit is 2 bytes
    is_word_fn = _is_word_memory_layout(mem_layout_attr) or (
        not mem_layout_attr and unit_span is not None and bool(mask_bin) and len(mask_bin) == 16 and unit_span == 1
    )
    byte_len = (unit_span * 2) if (unit_span is not None and is_word_fn) else unit_span
    # Reject bitmasks wider than the declared byte/word span (#632)
    if byte_len is not None and mask_int is not None and mask_int >= (1 << (byte_len * 8)):
        return None
    val_kind = (f_attrs.get("value_kind") or "").strip().lower()
    if val_kind == "option":
        val_hex, opt_name = "", raw_val
    elif val_kind == "hex":
        # Explicit value_kind="HEX" must parse as hex bytes and never fall back to option_name (#636)
        cleaned_h = _normalize_hex_bytes(raw_val)
        if not cleaned_h:
            return None
        val_hex, opt_name = cleaned_h, ""
    else:
        val_hex, opt_name = parse_function_value(raw_val, byte_len=byte_len)
    if not val_hex and not opt_name:
        return None
    # Reject hex values wider than the declared byte span (#632)
    if byte_len is not None and val_hex and (len(val_hex) // 2) > byte_len:
        return None

    return CheatsheetPatch(
        did_hex=did_hex,
        start=start,
        end=end,
        mask_bin=mask_bin,
        mask_int=mask_int,
        function_name=fn_name,
        value_hex=val_hex,
        option_name=opt_name,
        raw_value=raw_val,
        memory_layout=(mem_layout_attr or ("ML_WORD" if is_word_fn else "")),
    )


def normalize_patches_for_xml(patches: list[dict[str, Any]]) -> list[tuple[str, bool, dict[str, str], str]]:
    """Validates and normalizes patch dicts into `(group_id, is_c23_non_hex, fn_attrs, text_value)` tuples for XML serialization."""
    norm_patches: list[tuple[str, bool, dict[str, str], str]] = []
    for idx, raw_p in enumerate(patches):
        if not isinstance(raw_p, dict):
            raise ValueError(f"Patch #{idx} must be a JSON object.")
        did_raw = str(raw_p.get("did_hex") or raw_p.get("group") or raw_p.get("did") or "").strip()
        start_val = raw_p.get("start")
        end_val = raw_p.get("end")
        has_start = start_val is not None and str(start_val).strip() != ""
        is_c23_patch = str(raw_p.get("coding_schema") or "").strip().lower() == "coding23"
        did_norm = normalize_did_hex(did_raw)
        is_c23_non_hex = False
        if (
            is_c23_patch
            and not has_start
            and _is_coding23_group_id(did_raw)
            and not did_raw.lower().startswith("0x")
        ):
            group_id = did_raw
            is_c23_non_hex = True
        elif did_norm:
            group_id = did_norm.removeprefix("0x").upper()
        elif _is_coding23_group_id(did_raw):
            group_id = did_raw
            is_c23_non_hex = True
        else:
            raise ValueError(f"Patch #{idx} requires a valid hex did_hex/group (e.g. '3020' or '0x3020').")

        start_int: int | None = None
        end_int: int | None = None
        if has_start:
            if is_c23_non_hex:
                raise ValueError(
                    f"Patch #{idx}: non-hex group id '{did_raw}' is only valid for Coding 2/3 symbolic patches (without byte start/end offsets)."
                )
            start_int = parse_strict_int(start_val, field_name="start", context=f"Patch #{idx}", min_value=0)
            if end_val is not None and str(end_val).strip() != "":
                end_int = parse_strict_int(end_val, field_name="end", context=f"Patch #{idx}", min_value=0)
            else:
                end_int = start_int
            if end_int < start_int:
                raise ValueError(f"Patch #{idx}: end ({end_int}) cannot be less than start ({start_int}).")
        elif end_val is not None and str(end_val).strip() != "":
            raise ValueError(f"Patch #{idx}: end requires start to be specified.")

        fn_name = str(raw_p.get("function_name") or raw_p.get("comment") or raw_p.get("name") or "").strip()
        if fn_name == ".":
            fn_name = ""
        if start_int is None and not fn_name:
            raise ValueError(f"Patch #{idx} requires at least `start` (byte offset) or `function_name`.")

        mask_val_obj: Any = None
        mask_src_key = ""
        for mk_k in ("mask", "mask_bin", "mask_hex"):
            if mk_k in raw_p and raw_p[mk_k] is not None and str(raw_p[mk_k]).strip() != "":
                mask_val_obj = raw_p[mk_k]
                mask_src_key = mk_k
                break
        mask_raw = str(mask_val_obj).strip() if mask_val_obj is not None else ""
        if mask_src_key == "mask_hex" and mask_raw and not mask_raw.lower().startswith("0x"):
            mask_raw = f"0x{mask_raw}"
        mask_bin = ""
        mask_int: int | None = None
        raw_ml_str = str(raw_p.get("memory_layout") or "").strip()
        is_word_patch = _is_word_memory_layout(raw_ml_str)
        if mask_val_obj is not None:
            if isinstance(mask_val_obj, bool):
                raise ValueError(f"Patch #{idx}: mask cannot be a bool.")
            mask_bin, mask_int = parse_bitmask(mask_raw)
            if mask_int is None or mask_int <= 0 or not mask_bin:
                raise ValueError(
                    f"Patch #{idx}: invalid or zero bitmask '{mask_raw}' (expected non-zero mask e.g. '00000001b', '11111111b', or '0x01')."
                )
            if (
                not is_word_patch
                and not raw_ml_str
                and start_int is not None
                and end_int is not None
                and end_int == start_int
                and len(mask_bin) == 16
            ):
                is_word_patch = True
            unit_bytes_s = 2 if is_word_patch else 1
            if start_int is not None and end_int is not None and mask_int >= (1 << ((end_int - start_int + 1) * unit_bytes_s * 8)):
                raise ValueError(
                    f"Patch #{idx}: bitmask '{mask_raw}' exceeds span {start_int}..{end_int} ({(end_int - start_int + 1) * unit_bytes_s} byte(s))."
                )

        val_hex_raw = str(raw_p.get("value_hex") or "").strip()
        opt_name_raw = str(raw_p.get("option_name") or "").strip()
        raw_val_fallback = str(raw_p.get("value") or "").strip()
        unit_bytes_s = 2 if is_word_patch else 1
        c23_data_type = str(raw_p.get("ncd_data_type") or "").strip().lower()
        if not val_hex_raw and not opt_name_raw and raw_val_fallback:
            span_b = ((end_int - start_int + 1) * unit_bytes_s) if (start_int is not None and end_int is not None) else None
            pv_hex, pv_opt = parse_function_value(raw_val_fallback, byte_len=span_b)
            if pv_hex:
                val_hex_raw = pv_hex
            elif pv_opt:
                opt_name_raw = pv_opt
            else:
                raise ValueError(f"Patch #{idx}: invalid fallback value '{raw_val_fallback}'.")
        is_explicit_opt = False
        if val_hex_raw:
            cleaned_hex = _normalize_hex_bytes(val_hex_raw)
            if not cleaned_hex:
                raise ValueError(
                    f"Patch #{idx}: invalid value_hex '{val_hex_raw}' (expected even-length hex bytes like '01', '00, 01', or '0x00, 0x01')."
                )
            if start_int is not None and end_int is not None:
                exp_bytes = (end_int - start_int + 1) * unit_bytes_s
                act_bytes = len(cleaned_hex) // 2
                if act_bytes > exp_bytes:
                    raise ValueError(
                        f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) exceeds coordinate span {start_int}..{end_int} ({exp_bytes} byte(s))."
                    )
                if mask_int is not None and mask_int > 0:
                    full_span = (1 << (exp_bytes * 8)) - 1
                    unit_max_mask = (1 << (unit_bytes_s * 8)) - 1
                    is_per_unit_mask = (end_int - start_int + 1) > 1 and mask_int <= unit_max_mask and len(mask_bin) <= (unit_bytes_s * 8)
                    is_multi_full = (end_int - start_int + 1) > 1 and mask_int == full_span
                    if is_multi_full:
                        if act_bytes != exp_bytes:
                            raise ValueError(
                                f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) must match full multi-unit span {exp_bytes} byte(s)."
                            )
                    elif is_per_unit_mask:
                        if act_bytes != exp_bytes:
                            raise ValueError(
                                f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) must match full multi-unit span {exp_bytes} byte(s) for per-unit mask {mask_bin}b."
                            )
                        shift = (mask_int & -mask_int).bit_length() - 1
                        step_chars = unit_bytes_s * 2
                        for u_i in range(0, len(cleaned_hex), step_chars):
                            uv = int(cleaned_hex[u_i : u_i + step_chars], 16)
                            if is_c23_patch:
                                if (uv & ~mask_int) != 0:
                                    raise ValueError(
                                        f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) in value_hex '{val_hex_raw}' sets bit(s) outside Coding 2/3 mask {mask_bin}b."
                                    )
                            elif ((uv << shift) & ~mask_int) != 0:
                                raise ValueError(
                                    f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) in value_hex '{val_hex_raw}' sets bit(s) outside mask {mask_bin}b."
                                )
                    elif is_c23_patch:
                        if act_bytes != exp_bytes:
                            raise ValueError(
                                f"Patch #{idx}: Coding 2/3 value_hex '{val_hex_raw}' ({act_bytes} byte(s)) requires exact {exp_bytes} byte(s) for span {start_int}..{end_int}."
                            )
                        iv = int(cleaned_hex, 16)
                        is_c23_bool_one = exp_bytes == 1 and c23_data_type == "boolean" and iv in (0, 1)
                        if not is_c23_bool_one and (iv & ~mask_int) != 0:
                            raise ValueError(
                                f"Patch #{idx}: value_hex 0x{cleaned_hex.upper()} sets bit(s) outside Coding 2/3 mask {mask_bin}b."
                            )
                    else:
                        shift = (mask_int & -mask_int).bit_length() - 1
                        iv = int(cleaned_hex, 16)
                        if ((iv << shift) & ~mask_int) != 0:
                            raise ValueError(f"Patch #{idx}: value_hex 0x{cleaned_hex.upper()} sets bit(s) outside mask {mask_bin}b.")
            # Format multi-byte hex as comma-separated byte pairs ("00, 01") per E-Sys XML convention
            byte_pairs = [cleaned_hex[i : i + 2].upper() for i in range(0, len(cleaned_hex), 2)]
            text_val = ", ".join(byte_pairs)
        elif opt_name_raw:
            text_val = opt_name_raw
            is_explicit_opt = True
        elif raw_val_fallback:
            text_val = raw_val_fallback
        else:
            raise ValueError(f"Patch #{idx} requires `value_hex` (preferred for trimmed CAFDs) or `option_name`.")

        fn_attrs: dict[str, str] = {}
        if start_int is not None:
            fn_attrs["start"] = str(start_int)
            fn_attrs["end"] = str(end_int if end_int is not None else start_int)
        if fn_name:
            fn_attrs["comment"] = fn_name
        if mask_bin:
            fn_attrs["mask"] = f"{mask_bin}b"
        if is_word_patch:
            raw_ml = str(raw_p.get("memory_layout") or "").strip().upper()
            fn_attrs["memory_layout"] = raw_ml if _is_word_memory_layout(raw_ml) else "ML_WORD"
        if is_explicit_opt:
            fn_attrs["value_kind"] = "option"
        norm_patches.append((group_id, is_c23_non_hex, fn_attrs, text_val))
    return norm_patches


def build_code_xml_element(
    cafd_el: ET.Element,
    *,
    desc_clean: str,
    ecu_clean: str,
    author_clean: str,
    series_list: list[str],
    norm_patches: list[tuple[str, bool, dict[str, str], str]],
) -> tuple[ET.Element, str]:
    """Appends a `<code description="...">` block grouped by `<group id="...">` under `cafd_el`.

    Returns `(code_el, expected_patch_sig)` in the grouped DID XML write order (#151).
    """
    code_attrs: dict[str, str] = {"description": desc_clean}
    if ecu_clean and ecu_clean != (cafd_el.attrib.get("name") or "").strip():
        # Preserve caller's explicit ecu_name when appending to a <cafd> with a different name (#639)
        code_attrs["ecu"] = ecu_clean
    if author_clean and author_clean != cafd_el.attrib.get("author", ""):
        code_attrs["author"] = author_clean
    if series_list:
        code_attrs["series"] = ",".join(series_list)
    code_el = ET.SubElement(cafd_el, "code", code_attrs)
    groups_by_key: dict[tuple[str, bool], ET.Element] = {}
    grouped_patches_by_key: dict[tuple[str, bool], list[tuple[str, bool, dict[str, str], str]]] = {}
    for group_id, is_c23_non_hex, fn_attrs, text_val in norm_patches:
        gkey = (group_id, is_c23_non_hex)
        grp_el = groups_by_key.get(gkey)
        if grp_el is None:
            grp_attrs = {"id": group_id}
            if is_c23_non_hex:
                grp_attrs["kind"] = "coding23"
            grp_el = ET.SubElement(code_el, "group", grp_attrs)
            groups_by_key[gkey] = grp_el
            grouped_patches_by_key[gkey] = []
        fn_el = ET.SubElement(grp_el, "function", fn_attrs)
        fn_el.text = text_val
        grouped_patches_by_key[gkey].append((group_id, is_c23_non_hex, fn_attrs, text_val))

    # Build exact expected patch signature in the grouped DID XML write order (#151)
    expected_sig_parts: list[str] = []
    for grp_patches in grouped_patches_by_key.values():
        for grp_id_s, is_c23_s, f_attrs_s, txt_v_s in grp_patches:
            d_h = grp_id_s if is_c23_s else normalize_did_hex(grp_id_s)
            st_s = f_attrs_s.get("start")
            en_s = f_attrs_s.get("end")
            mk_s = parse_bitmask(f_attrs_s.get("mask", ""))[0]
            fn_s = f_attrs_s.get("comment", "")
            expected_sig_parts.append(f"{d_h}:{st_s}:{en_s}:{mk_s}:{fn_s}:{txt_v_s}")
    expected_patch_sig = "|".join(expected_sig_parts)
    return code_el, expected_patch_sig


__all__ = [
    "_iter_cheatsheet_code_nodes",
    "_iter_direct_codes_under_cafd",
    "_parse_function_el",
    "build_code_xml_element",
    "normalize_patches_for_xml",
    "parse_cheatsheet_xml",
]
