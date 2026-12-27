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
    _EXACT_PAIR_RE,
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


_MIN_VERSION_TRIPLET: tuple[int, int, int] = (0, 0, 0)
_MAX_VERSION_TRIPLET: tuple[int, int, int] = (999, 999, 999)


def _is_ascii_digits(s: str) -> bool:
    return bool(s) and s.isascii() and s.isdigit()


def _parse_version_endpoint(raw: str, *, is_upper: bool) -> tuple[int, int, int] | None:
    m_tri = _EXACT_TRIPLET_RE.fullmatch(raw)
    if m_tri:
        return (int(m_tri.group(1)), int(m_tri.group(2)), int(m_tri.group(3)))
    m_pair = _EXACT_PAIR_RE.fullmatch(raw)
    if m_pair:
        return (int(m_pair.group(1)), int(m_pair.group(2)), 999 if is_upper else 0)
    if _is_ascii_digits(raw) and len(raw) <= 3:
        maj = int(raw)
        return (maj, 999, 999) if is_upper else (maj, 0, 0)
    return None


def _parse_version_token_interval(tok: str) -> tuple[tuple[int, int, int], tuple[int, int, int]] | None:
    if not _VER_TOKEN_RE.fullmatch(tok):
        return None
    if "-" in tok:
        lo_s, hi_s = tok.split("-", 1)
        lo = _parse_version_endpoint(lo_s, is_upper=False) if lo_s else _MIN_VERSION_TRIPLET
        hi = _parse_version_endpoint(hi_s, is_upper=True) if hi_s else _MAX_VERSION_TRIPLET
    else:
        lo = _parse_version_endpoint(tok, is_upper=False)
        hi = _parse_version_endpoint(tok, is_upper=True)
    if lo is None or hi is None:
        return None
    return lo, hi


def validate_versions_spec(spec: str) -> str:
    """Validates and normalizes OpenCAFDMap 9th-column `versions` spec (e.g. '062-', '-052', '052-061', '062_010_106', '006_037_003-006_064_014')."""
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
        interval = _parse_version_token_interval(tok)
        if interval is None:
            raise ValueError(
                f"Invalid OpenCAFDMap versions token '{tok}'. "
                "Expected e.g. '062-', '-052', '052-061', '062_010_106', or '006_037_003-006_064_014'."
            )
        lo, hi = interval
        if lo > hi:
            lo_s, hi_s = tok.split("-", 1)
            raise ValueError(
                f"Invalid OpenCAFDMap versions range '{tok}': lower bound {lo_s} > upper bound {hi_s}."
            )
    return ",".join(tokens)


def _parse_int_pair(st: Any, en: Any) -> tuple[int, int] | None:
    if st is None or en is None or isinstance(st, bool) or isinstance(en, bool):
        return None
    try:
        return int(st), int(en)
    except (TypeError, ValueError):
        return None


def _parse_version_spec_items(spec: str) -> list[tuple[tuple[int, int, int], tuple[int, int, int]]]:
    """Parses OpenCAFDMap version spec tokens into inclusive ((lo_maj, lo_sub, lo_pat), (hi_maj, hi_sub, hi_pat)) intervals."""
    intervals: list[tuple[tuple[int, int, int], tuple[int, int, int]]] = []
    for tok in (spec or "").split(","):
        tok = tok.strip()
        if not tok:
            continue
        interval = _parse_version_token_interval(tok)
        if interval is not None and interval[0] <= interval[1]:
            intervals.append(interval)
    return intervals


def _parse_version_ranges(spec: str) -> list[tuple[int, int]]:
    """Parses OpenCAFDMap version spec tokens into inclusive (lo_maj, hi_maj) main-version intervals."""
    return [(lo[0], hi[0]) for lo, hi in _parse_version_spec_items(spec)]


def version_matches_spec(caf_version: tuple[int, int, int] | None, spec: str) -> bool:
    """Checks whether `caf_version` matches an OpenCAFDMap 9th-column `versions` specification."""
    raw = (spec or "").strip()
    if not raw:
        return True
    if caf_version is None:
        return False
    for lo, hi in _parse_version_spec_items(raw):
        if lo <= caf_version <= hi:
            return True
    return False


def version_specs_overlap(spec_a: str, spec_b: str) -> bool:
    """Returns True if two OpenCAFDMap version specs overlap (empty spec means all versions)."""
    if not (spec_a or "").strip() or not (spec_b or "").strip():
        return True
    ia = _parse_version_spec_items(spec_a)
    ib = _parse_version_spec_items(spec_b)
    if not ia or not ib:
        return False
    for a_lo, a_hi in ia:
        for b_lo, b_hi in ib:
            if a_lo <= b_hi and b_lo <= a_hi:
                return True
    return False


def _triplet_ordinal(t: tuple[int, int, int]) -> int:
    return t[0] * 1_000_000 + t[1] * 1_000 + t[2]


def _merged_ordinal_intervals(spec: str) -> list[tuple[int, int]]:
    raw = (spec or "").strip()
    if not raw:
        return [(_triplet_ordinal(_MIN_VERSION_TRIPLET), _triplet_ordinal(_MAX_VERSION_TRIPLET))]
    items = _parse_version_spec_items(raw)
    if not items:
        return []
    ords = sorted((_triplet_ordinal(lo), _triplet_ordinal(hi)) for lo, hi in items)
    merged: list[tuple[int, int]] = [ords[0]]
    for lo, hi in ords[1:]:
        p_lo, p_hi = merged[-1]
        if lo <= p_hi + 1:
            merged[-1] = (p_lo, max(p_hi, hi))
        else:
            merged.append((lo, hi))
    return merged


def version_spec_span_size(spec: str) -> int:
    """Returns the total number of (maj, sub, pat) triplets covered by `spec` (smaller = more specific)."""
    intervals = _merged_ordinal_intervals(spec)
    return sum((hi - lo + 1) for lo, hi in intervals)


def version_spec_is_exact_single(spec: str, caf_version: tuple[int, int, int] | None) -> bool:
    """Returns True iff `spec` matches ONLY the single exact version `caf_version`."""
    if caf_version is None:
        return False
    raw = (spec or "").strip()
    if not raw:
        return False
    intervals = _merged_ordinal_intervals(raw)
    target = _triplet_ordinal(caf_version)
    return len(intervals) == 1 and intervals[0] == (target, target)


def version_spec_is_subset(narrow_spec: str, wide_spec: str) -> bool:
    """Returns True iff every version covered by `narrow_spec` is also covered by `wide_spec`."""
    if not (wide_spec or "").strip():
        return True
    narrow_iv = _merged_ordinal_intervals(narrow_spec)
    wide_iv = _merged_ordinal_intervals(wide_spec)
    if not narrow_iv or not wide_iv:
        return False
    for n_lo, n_hi in narrow_iv:
        covered = any(w_lo <= n_lo and n_hi <= w_hi for w_lo, w_hi in wide_iv)
        if not covered:
            return False
    return True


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
    "version_spec_is_exact_single",
    "version_spec_is_subset",
    "version_spec_span_size",
    "version_specs_overlap",
]
