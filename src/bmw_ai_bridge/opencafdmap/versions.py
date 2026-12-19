from __future__ import annotations

import hashlib
import re
from typing import Any

from ..cafd_norm import (
    extract_cafd_id,
    extract_cafd_version,
    norm_mask_bin,
    normalize_did,
    normalize_hex_bytes,
    parse_strict_int,
)
from .models import (
    _EXACT_TRIPLET_RE,
    _GENERIC_WERT_RE,
    _TRIMMED_DOT_RE,
    _UNVERIFIED_RE,
    _VER_TOKEN_RE,
)


def _parse_strict_int(raw: Any, field_name: str, entry_idx: int) -> int:
    """Strictly parses an integer coordinate (rejecting bools, floats, and fractional strings like '1.5')."""
    return parse_strict_int(raw, field_name=field_name, context=f"Entry #{entry_idx}")


def _parse_strict_bool(raw: Any, field_name: str, entry_idx: int) -> bool:
    """Strictly parses a boolean flag (accepting bool, 0/1, or true/false/yes/no strings; never treating 'false' as True)."""
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return False
    if isinstance(raw, int) and raw in (0, 1):
        return bool(raw)
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no", ""):
            return False
    raise ValueError(f"Entry #{entry_idx}: {field_name} must be a boolean (got {raw!r}).")


def validate_versions_spec(spec: str) -> str:
    """Validates and normalizes OpenCAFDMap 9th-column `versions` spec (e.g. '062-', '-052', '052-061', '062_010_106')."""
    raw = (spec or "").strip()
    if not raw:
        return ""
    raw_parts = raw.split(",")
    tokens = [t.strip() for t in raw_parts if t.strip()]
    if not tokens or any(not p.strip() for p in raw_parts):
        raise ValueError(
            f"Invalid OpenCAFDMap versions spec '{spec}': empty or separator-only version token."
        )
    for tok in tokens:
        if not _VER_TOKEN_RE.fullmatch(tok):
            raise ValueError(
                f"Invalid OpenCAFDMap versions token '{tok}'. Expected e.g. '062-', '-052', '052-061', or '062_010_106'."
            )
        if "-" in tok and not tok.startswith("-") and not tok.endswith("-"):
            lo_s, hi_s = tok.split("-", 1)
            if lo_s.isdigit() and hi_s.isdigit() and int(lo_s) > int(hi_s):
                raise ValueError(
                    f"Invalid OpenCAFDMap versions range '{tok}': lower bound {lo_s} > upper bound {hi_s}."
                )
    return ",".join(tokens)


def _is_ascii_digits(s: str) -> bool:
    return bool(s) and s.isascii() and s.isdigit()


def _parse_int_pair(st: Any, en: Any) -> tuple[int, int] | None:
    if st is None or en is None or isinstance(st, bool) or isinstance(en, bool):
        return None
    try:
        return int(st), int(en)
    except (TypeError, ValueError):
        return None


def version_matches_spec(caf_version: tuple[int, int, int] | None, spec: str) -> bool:
    """Checks whether `caf_version` matches an OpenCAFDMap 9th-column `versions` specification."""
    raw = (spec or "").strip()
    if not raw:
        return True
    if caf_version is None:
        return False
    main_v = caf_version[0]
    for tok in (t.strip() for t in raw.split(",") if t.strip()):
        if "_" in tok:
            parts = tok.split("_")
            if len(parts) == 3 and all(_is_ascii_digits(p) for p in parts):
                if caf_version == (int(parts[0]), int(parts[1]), int(parts[2])):
                    return True
        elif tok.startswith("-") and _is_ascii_digits(tok[1:]):
            if main_v <= int(tok[1:]):
                return True
        elif tok.endswith("-") and _is_ascii_digits(tok[:-1]):
            if main_v >= int(tok[:-1]):
                return True
        elif "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            if _is_ascii_digits(lo_s) and _is_ascii_digits(hi_s) and int(lo_s) <= main_v <= int(hi_s):
                return True
        elif _is_ascii_digits(tok):
            if main_v == int(tok):
                return True
    return False


def _parse_version_ranges(spec: str) -> list[tuple[int, int]]:
    """Parses OpenCAFDMap version spec tokens into inclusive (lo, hi) integer main-version intervals."""
    ranges: list[tuple[int, int]] = []
    for tok in (spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        m_tri = _EXACT_TRIPLET_RE.fullmatch(tok)
        if m_tri:
            maj = int(m_tri.group(1))
            ranges.append((maj, maj))
        elif tok.startswith("-") and _is_ascii_digits(tok[1:]):
            ranges.append((0, int(tok[1:])))
        elif tok.endswith("-") and _is_ascii_digits(tok[:-1]):
            ranges.append((int(tok[:-1]), 999999))
        elif "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            if _is_ascii_digits(lo_s) and _is_ascii_digits(hi_s):
                ranges.append((int(lo_s), int(hi_s)))
        elif _is_ascii_digits(tok):
            v = int(tok)
            ranges.append((v, v))
    return ranges


def _parse_version_spec_items(spec: str) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    for tok in (spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        m_tri = _EXACT_TRIPLET_RE.fullmatch(tok)
        if m_tri:
            items.append(("exact", (int(m_tri.group(1)), int(m_tri.group(2)), int(m_tri.group(3)))))
        elif tok.startswith("-") and _is_ascii_digits(tok[1:]):
            items.append(("range", (0, int(tok[1:]))))
        elif tok.endswith("-") and _is_ascii_digits(tok[:-1]):
            items.append(("range", (int(tok[:-1]), 999999)))
        elif "-" in tok:
            lo_s, hi_s = tok.split("-", 1)
            if _is_ascii_digits(lo_s) and _is_ascii_digits(hi_s):
                items.append(("range", (int(lo_s), int(hi_s))))
        elif _is_ascii_digits(tok):
            v = int(tok)
            items.append(("range", (v, v)))
    return items


def version_specs_overlap(spec_a: str, spec_b: str) -> bool:
    """Returns True if two OpenCAFDMap version specs overlap (empty spec means all versions)."""
    if not (spec_a or "").strip() or not (spec_b or "").strip():
        return True
    ia = _parse_version_spec_items(spec_a)
    ib = _parse_version_spec_items(spec_b)
    if not ia or not ib:
        return False
    for ka, va in ia:
        for kb, vb in ib:
            if ka == "exact" and kb == "exact":
                if va == vb:
                    return True
            elif ka == "exact" and kb == "range":
                if vb[0] <= va[0] <= vb[1]:
                    return True
            elif ka == "range" and kb == "exact":
                if va[0] <= vb[0] <= va[1]:
                    return True
            else:
                if va[0] <= vb[1] and vb[0] <= va[1]:
                    return True
    return False


def _sanitize_tsv_cell(val: Any) -> str:
    return re.sub(r"[\x00-\x1f\x7f\x85\u2028\u2029]+", " ", str(val or "")).strip()


def _is_unverified_comment(comment: str) -> bool:
    return bool(_UNVERIFIED_RE.search(comment or ""))


def norm_did_addr(did_hex: Any) -> str:
    """Normalizes a CAFD datagroup address (e.g. '0x3000', '3000', '3221') to uppercase 4-hex without '0x'."""
    return normalize_did(did_hex, with_prefix=False, strict=False)


def norm_value_hex(val_hex: Any) -> str:
    """Normalizes a hex value string (e.g. '0x01', '0x0A, 0x0B', '01, 02', '0A', or int 0 -> '00') to compact uppercase hex (#322)."""
    return normalize_hex_bytes(val_hex, strict_even=False)


def build_layout_hashes(caf_structure: dict[str, Any] | None) -> dict[str, str]:
    """Builds `{did_addr: layout_hash}` map from a PSdZ `caf_structure` dictionary."""
    lhash_by_addr: dict[str, str] = {}
    if isinstance(caf_structure, dict):
        for dg in caf_structure.get("datagroups") or []:
            if isinstance(dg, dict):
                a = norm_did_addr(dg.get("did_hex") or dg.get("address"))
                fns = dg.get("functions") or []
                if a and isinstance(fns, list):
                    lhash_by_addr[a] = compute_layout_hash(fns)
    return lhash_by_addr


def compute_layout_hash(functions: list[dict[str, Any]]) -> str:
    """Computes OpenCAFDMap's 16-char MD5 layout hash over ordered (start, end, mask) tuples."""
    parts: list[str] = []
    for fn in functions:
        if not isinstance(fn, dict):
            continue
        st = fn.get("start")
        en = fn.get("end")
        if st is None or en is None or isinstance(st, bool) or isinstance(en, bool):
            continue
        try:
            st_i = int(st)
            en_i = int(en)
        except (TypeError, ValueError):
            continue
        mk = norm_mask_bin(fn.get("mask"), fn.get("mask_bin"))
        parts.append(f"{st_i}:{en_i}:{mk}")
    if not parts:
        return ""
    return hashlib.md5(";".join(parts).encode("utf-8")).hexdigest()[:16]


def is_trimmed_name(name: Any) -> bool:
    """Returns True if a CAFD group/function name is missing or trimmed to dots ('.')."""
    s = str(name or "").strip()
    return (not s) or bool(_TRIMMED_DOT_RE.fullmatch(s))


def is_trimmed_option_name(name: Any) -> bool:
    """Returns True if an option/value name is missing, trimmed ('.'), or generic placeholder ('wert_01')."""
    s = str(name or "").strip()
    return (not s) or bool(_TRIMMED_DOT_RE.fullmatch(s)) or bool(_GENERIC_WERT_RE.fullmatch(s))


__all__ = [
    "_is_ascii_digits",
    "_is_unverified_comment",
    "_parse_int_pair",
    "_parse_strict_bool",
    "_parse_strict_int",
    "_parse_version_ranges",
    "_parse_version_spec_items",
    "_sanitize_tsv_cell",
    "build_layout_hashes",
    "compute_layout_hash",
    "extract_cafd_id",
    "extract_cafd_version",
    "is_trimmed_name",
    "is_trimmed_option_name",
    "norm_did_addr",
    "norm_mask_bin",
    "norm_value_hex",
    "normalize_did",
    "normalize_hex_bytes",
    "parse_strict_int",
    "validate_versions_spec",
    "version_matches_spec",
    "version_specs_overlap",
]
