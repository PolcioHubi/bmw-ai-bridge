from __future__ import annotations

import gzip
import hashlib
import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cafd_norm import (
    extract_cafd_id,
    extract_cafd_version,
    norm_mask_bin,
    normalize_did,
    normalize_hex_bytes,
    parse_strict_int,
)
from .file_io import (
    atomic_write_text,
    cross_process_file_lock as _cross_process_file_lock,
)

# Regexes matching OpenCAFDMap / PSdZ identifiers
_TRIMMED_DOT_RE = re.compile(r"^\.+$")
_GENERIC_WERT_RE = re.compile(r"^wert[_\s-]*\d+$", re.I)
_RULE_SA_RE = re.compile(r"(?:\bSA|SALAPA\s*\(\s*)([0-9A-Z]{3})\b", re.I)
_UNVERIFIED_RE = re.compile(r"(?:\[\s*unverified\s*\]|\bunverified\b)", re.I)
_VER_TOKEN_RE = re.compile(r"^(?:\d{1,3}_\d{1,3}_\d{1,3}|\d{1,3}-\d{1,3}|\d{1,3}-|-\d{1,3}|\d{1,3})$")

_MY_NAMES_HEADER = (
    "# Open CAFD Map local / AI-discovered names (compatible with upstream OpenCAFDMap TSV).\n"
    "# cafd_id\taddress\tstart\tend\tmask\tvalue_hex\tname\tcomment[\tversions]\n"
    "#  - group name:    start/end/mask/value_hex empty\n"
    "#  - function name: value_hex empty      - value name: all columns\n"
    "#  - comment-only function row: name empty, comment set\n"
    "#  - rows tagged '[unverified]' in comment are treated as RE hypotheses (verified=False).\n"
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


_EXACT_TRIPLET_RE = re.compile(r"^([0-9]{1,3})_([0-9]{1,3})_([0-9]{1,3})$")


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
    return re.sub(r"[\t\r\n]+", " ", str(val or "")).strip()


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


@dataclass(frozen=True)
class NameHit:
    name: str
    source: str
    verified: bool
    comment: str = ""


@dataclass
class _CafdTable:
    """Per-CAFD indexed name tables from OpenCAFDMap (lazy-loaded)."""

    cafd_id: str
    # Local / AI-discovered overlay (`names/my_names.tsv`) — verified vs RE hypothesis + optional version ranges
    my_ver_v_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    my_ver_v_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    my_ver_v_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    my_v_groups: dict[str, NameHit] = field(default_factory=dict)
    my_v_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    my_v_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    my_ver_u_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    my_ver_u_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    my_ver_u_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    my_u_groups: dict[str, NameHit] = field(default_factory=dict)
    my_u_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    my_u_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)
    my_comments: dict[tuple[str, int, int, str], tuple[str, bool]] = field(default_factory=dict)
    my_ver_comments: list[tuple[tuple[str, int, int, str], str, str, bool]] = field(default_factory=list)

    # Community versioned TSV (`names/versioned/*.tsv`): verified vs unverified split so unverified never shadows official BMW
    ver_comm_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    ver_comm_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    ver_comm_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    ver_comm_u_groups: list[tuple[str, str, NameHit]] = field(default_factory=list)
    ver_comm_u_funcs: list[tuple[tuple[str, int, int, str], str, NameHit]] = field(default_factory=list)
    ver_comm_u_vals: list[tuple[tuple[str, int, int, str, str], str, NameHit]] = field(default_factory=list)
    ver_comm_comments: list[tuple[tuple[str, int, int, str], str, str]] = field(default_factory=list)

    # Community TSV (`names/*.tsv`, version-independent): verified vs unverified split
    comm_groups: dict[str, NameHit] = field(default_factory=dict)  # addr -> hit (verified)
    comm_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)  # (addr, st, en, mk) -> hit (verified)
    comm_comments: dict[tuple[str, int, int, str], str] = field(default_factory=dict)
    comm_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)  # verified
    comm_u_groups: dict[str, NameHit] = field(default_factory=dict)  # unverified
    comm_u_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)  # unverified
    comm_u_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)  # unverified

    # BMW official untrimmed (exact layout_hash + '*' fallback for groups, verified=True)
    bmw_groups: dict[tuple[str, str], str] = field(default_factory=dict)  # (addr, hash_or_star) -> name
    bmw_funcs: dict[tuple[str, str, int, int, str], str] = field(default_factory=dict)
    bmw_vals: dict[tuple[str, str, int, int, str, str], str] = field(default_factory=dict)
    # Field-only fallback from BMW official untrimmed (only when unambiguous across layouts; verified=False)
    bmw_field_funcs: dict[tuple[str, int, int, str], str] = field(default_factory=dict)
    bmw_field_vals: dict[tuple[str, int, int, str, str], str] = field(default_factory=dict)

    # Contributed CafdDefinition XML (verified=True)
    xml_groups: dict[str, NameHit] = field(default_factory=dict)
    xml_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    xml_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    # Realigned E-Sys Plus transferred names (exact layout_hash ONLY, ALWAYS verified=False)
    tr_groups: dict[tuple[str, str], str] = field(default_factory=dict)
    tr_funcs: dict[tuple[str, str, int, int, str], str] = field(default_factory=dict)
    tr_vals: dict[tuple[str, str, int, int, str, str], str] = field(default_factory=dict)

    # Cheatsheet FDL names TSV (verified=True for known coordinates), live XML cheatsheets (verified=False) & legacy TSV
    cs_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    cs_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)
    cs_xml_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    cs_xml_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)
    cs_xml_comments: dict[tuple[str, int, int, str], str] = field(default_factory=dict)
    legacy_groups: dict[str, NameHit] = field(default_factory=dict)
    legacy_funcs: dict[tuple[str, int, int, str], NameHit] = field(default_factory=dict)
    legacy_vals: dict[tuple[str, int, int, str, str], NameHit] = field(default_factory=dict)

    def has_any(self) -> bool:
        return bool(
            self.my_ver_v_groups
            or self.my_ver_v_funcs
            or self.my_ver_v_vals
            or self.my_v_groups
            or self.my_v_funcs
            or self.my_v_vals
            or self.my_ver_u_groups
            or self.my_ver_u_funcs
            or self.my_ver_u_vals
            or self.my_u_groups
            or self.my_u_funcs
            or self.my_u_vals
            or self.my_comments
            or self.my_ver_comments
            or self.ver_comm_groups
            or self.ver_comm_funcs
            or self.ver_comm_vals
            or self.ver_comm_u_groups
            or self.ver_comm_u_funcs
            or self.ver_comm_u_vals
            or self.ver_comm_comments
            or self.comm_groups
            or self.comm_funcs
            or self.comm_comments
            or self.comm_vals
            or self.comm_u_groups
            or self.comm_u_funcs
            or self.comm_u_vals
            or self.bmw_groups
            or self.bmw_funcs
            or self.bmw_vals
            or self.bmw_field_funcs
            or self.bmw_field_vals
            or self.xml_groups
            or self.xml_funcs
            or self.xml_vals
            or self.tr_groups
            or self.tr_funcs
            or self.tr_vals
            or self.cs_funcs
            or self.cs_vals
            or self.cs_xml_funcs
            or self.cs_xml_vals
            or self.cs_xml_comments
            or self.legacy_groups
            or self.legacy_funcs
            or self.legacy_vals
        )

    @staticmethod
    def _match_ver(items: list[tuple[Any, str, NameHit]], key: Any, caf_version: tuple[int, int, int] | None) -> NameHit | None:
        if caf_version is None:
            return None
        for k, spec, hit in items:
            if k == key and version_matches_spec(caf_version, spec):
                return hit
        return None

    def _lookup_comment(self, fkey: tuple[str, int, int, str], caf_version: tuple[int, int, int] | None) -> tuple[str, str, bool]:
        if caf_version is not None:
            for k, spec, comm, ver_flag in self.my_ver_comments:
                if k == fkey and version_matches_spec(caf_version, spec):
                    return comm, ("local_verified" if ver_flag else "local_re_hypothesis"), ver_flag
        if fkey in self.my_comments:
            comm, ver_flag = self.my_comments[fkey]
            return comm, ("local_verified" if ver_flag else "local_re_hypothesis"), ver_flag
        if caf_version is not None:
            for k, spec, comm in self.ver_comm_comments:
                if k == fkey and version_matches_spec(caf_version, spec):
                    return comm, "community_versioned", not _is_unverified_comment(comm)
        if fkey in self.comm_comments:
            comm_c = self.comm_comments[fkey]
            return comm_c, "community_comment", not _is_unverified_comment(comm_c)
        if fkey in self.cs_xml_comments:
            return self.cs_xml_comments[fkey], "cheatsheet_xml", False
        return "", "", False

    def _resolve_official_tier(
        self,
        key: Any,
        lhash_key: Any | None,
        *,
        ver_comm: list[tuple[Any, str, NameHit]],
        comm: dict[Any, NameHit],
        bmw: dict[Any, str],
        xml: dict[Any, NameHit],
        caf_version: tuple[int, int, int] | None,
        bmw_fallback_key: Any | None = None,
    ) -> NameHit | None:
        vh = self._match_ver(ver_comm, key, caf_version)
        if vh and vh.verified:
            return vh
        if key in comm and comm[key].verified:
            return comm[key]
        if lhash_key is not None and lhash_key in bmw:
            return NameHit(bmw[lhash_key], "bmw_untrimmed", True)
        if bmw_fallback_key is not None and bmw_fallback_key in bmw:
            return NameHit(bmw[bmw_fallback_key], "bmw_untrimmed", True)
        if key in xml and xml[key].verified:
            return xml[key]
        return None

    def _resolve_tiered(
        self,
        key: Any,
        lhash_key: Any | None,
        *,
        my_ver_v: list[tuple[Any, str, NameHit]],
        my_v: dict[Any, NameHit],
        ver_comm: list[tuple[Any, str, NameHit]],
        comm: dict[Any, NameHit],
        bmw: dict[Any, str],
        xml: dict[Any, NameHit],
        my_ver_u: list[tuple[Any, str, NameHit]],
        my_u: dict[Any, NameHit],
        ver_comm_u: list[tuple[Any, str, NameHit]],
        comm_u: dict[Any, NameHit],
        tr: dict[Any, str],
        legacy: dict[Any, NameHit],
        caf_version: tuple[int, int, int] | None,
        cs: dict[Any, NameHit] | None = None,
        cs_xml: dict[Any, NameHit] | None = None,
        bmw_field: dict[Any, str] | None = None,
        bmw_fallback_key: Any | None = None,
        tr_fallback_key: Any | None = None,
    ) -> NameHit | None:
        """Single Source of Truth priority ladder: all verified=True sources strictly precede unverified=False sources."""
        hit = self._match_ver(my_ver_v, key, caf_version)
        if hit:
            return hit
        if key in my_v:
            return my_v[key]
        hit = self._match_ver(ver_comm, key, caf_version)
        if hit:
            return hit
        if key in comm:
            return comm[key]
        if lhash_key is not None and lhash_key in bmw:
            return NameHit(bmw[lhash_key], "bmw_untrimmed", True)
        if bmw_fallback_key is not None and bmw_fallback_key in bmw:
            return NameHit(bmw[bmw_fallback_key], "bmw_untrimmed", True)
        if key in xml:
            return xml[key]
        if cs is not None and key in cs and cs[key].verified:
            return cs[key]
        # All verified=True sources checked strictly above; below are unverified=False sources
        hit = self._match_ver(my_ver_u, key, caf_version)
        if hit:
            return hit
        if key in my_u:
            return my_u[key]
        hit = self._match_ver(ver_comm_u, key, caf_version)
        if hit:
            return hit
        if key in comm_u:
            return comm_u[key]
        if lhash_key is not None and lhash_key in tr:
            return NameHit(tr[lhash_key], "transferred", False)
        if tr_fallback_key is not None and tr_fallback_key in tr:
            return NameHit(tr[tr_fallback_key], "transferred", False)
        if cs is not None and key in cs:
            return cs[key]
        if cs_xml is not None and key in cs_xml:
            return cs_xml[key]
        if bmw_field is not None and key in bmw_field:
            return NameHit(bmw_field[key], "bmw_field_match", False)
        if key in legacy:
            return legacy[key]
        return None

    def resolve_official_verified(
        self,
        addr: str,
        lhash: str,
        start: int | None,
        end: int | None,
        mask_bin: str,
        value_hex: str,
        caf_version: tuple[int, int, int] | None = None,
        versions_spec: str = "",
    ) -> NameHit | None:
        """Checks whether an official/verified non-local source already names this exact group/function/value."""
        a = norm_did_addr(addr)
        # When versions_spec is explicitly given, version overlap is checked strictly via version_specs_overlap below;
        # do NOT also match ver_comm_* against an unrelated caf_version from caf_id!
        eff_caf_ver = None if (versions_spec or "").strip() else caf_version
        if start is None:
            hit = self._resolve_official_tier(
                a,
                (a, lhash) if lhash else None,
                ver_comm=self.ver_comm_groups,
                comm=self.comm_groups,
                bmw=self.bmw_groups,
                xml=self.xml_groups,
                caf_version=eff_caf_ver,
                bmw_fallback_key=(a, "*"),
            )
            if hit is not None:
                return hit
            for vk, vspec, vhit in self.ver_comm_groups:
                if vk == a and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                    return vhit
            if not lhash:
                for bgk, bname in self.bmw_groups.items():
                    if bgk[0] == a:
                        return NameHit(bname, "bmw_untrimmed", True)
            return None

        st = int(start)
        en = int(end if end is not None else start)
        mk = norm_mask_bin(mask_bin)
        vh_norm = norm_value_hex(value_hex)
        if not vh_norm:
            fkey = (a, st, en, mk)
            hit = self._resolve_official_tier(
                fkey,
                (a, lhash, st, en, mk) if lhash else None,
                ver_comm=self.ver_comm_funcs,
                comm=self.comm_funcs,
                bmw=self.bmw_funcs,
                xml=self.xml_funcs,
                caf_version=eff_caf_ver,
            )
            if hit is not None:
                return hit
            for vfk, vspec, vhit in self.ver_comm_funcs:
                if vfk == fkey and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                    return vhit
            if not lhash:
                for bfk, bname in self.bmw_funcs.items():
                    if bfk[0] == a and bfk[2] == st and bfk[3] == en and bfk[4] == mk:
                        return NameHit(bname, "bmw_untrimmed", True)
            return None

        vkey = (a, st, en, mk, vh_norm)
        hit = self._resolve_official_tier(
            vkey,
            (a, lhash, st, en, mk, vh_norm) if lhash else None,
            ver_comm=self.ver_comm_vals,
            comm=self.comm_vals,
            bmw=self.bmw_vals,
            xml=self.xml_vals,
            caf_version=eff_caf_ver,
        )
        if hit is not None:
            return hit
        for vvk, vspec, vhit in self.ver_comm_vals:
            if vvk == vkey and (not versions_spec or version_specs_overlap(versions_spec, vspec)):
                return vhit
        if not lhash:
            for bvk, bname in self.bmw_vals.items():
                if bvk[0] == a and bvk[2] == st and bvk[3] == en and bvk[4] == mk and bvk[5] == vh_norm:
                    return NameHit(bname, "bmw_untrimmed", True)
        return None

    def resolve_group(self, addr: str, lhash: str, caf_version: tuple[int, int, int] | None = None) -> NameHit | None:
        a = norm_did_addr(addr)
        return self._resolve_tiered(
            a,
            (a, lhash) if lhash else None,
            my_ver_v=self.my_ver_v_groups,
            my_v=self.my_v_groups,
            ver_comm=self.ver_comm_groups,
            comm=self.comm_groups,
            bmw=self.bmw_groups,
            xml=self.xml_groups,
            my_ver_u=self.my_ver_u_groups,
            my_u=self.my_u_groups,
            ver_comm_u=self.ver_comm_u_groups,
            comm_u=self.comm_u_groups,
            tr=self.tr_groups,
            legacy=self.legacy_groups,
            caf_version=caf_version,
            bmw_fallback_key=(a, "*"),
            tr_fallback_key=(a, "*"),
        )

    def resolve_function(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> NameHit | None:
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        st, en = int(start), int(end)
        fkey = (a, st, en, mk)
        comment, comm_src, comm_ver = self._lookup_comment(fkey, caf_version)
        hit = self._resolve_tiered(
            fkey,
            (a, lhash, st, en, mk) if lhash else None,
            my_ver_v=self.my_ver_v_funcs,
            my_v=self.my_v_funcs,
            ver_comm=self.ver_comm_funcs,
            comm=self.comm_funcs,
            bmw=self.bmw_funcs,
            xml=self.xml_funcs,
            my_ver_u=self.my_ver_u_funcs,
            my_u=self.my_u_funcs,
            ver_comm_u=self.ver_comm_u_funcs,
            comm_u=self.comm_u_funcs,
            tr=self.tr_funcs,
            legacy=self.legacy_funcs,
            caf_version=caf_version,
            cs=self.cs_funcs,
            cs_xml=self.cs_xml_funcs,
            bmw_field=self.bmw_field_funcs,
        )
        if hit is not None:
            return NameHit(hit.name, hit.source, hit.verified, hit.comment or comment)
        if comment:
            return NameHit("", comm_src or "community_comment", comm_ver, comment)
        return None

    def resolve_value(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        value_hex: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> NameHit | None:
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        vh = norm_value_hex(value_hex)
        if not vh:
            return None
        st, en = int(start), int(end)
        return self._resolve_tiered(
            (a, st, en, mk, vh),
            (a, lhash, st, en, mk, vh) if lhash else None,
            my_ver_v=self.my_ver_v_vals,
            my_v=self.my_v_vals,
            ver_comm=self.ver_comm_vals,
            comm=self.comm_vals,
            bmw=self.bmw_vals,
            xml=self.xml_vals,
            my_ver_u=self.my_ver_u_vals,
            my_u=self.my_u_vals,
            ver_comm_u=self.ver_comm_u_vals,
            comm_u=self.comm_u_vals,
            tr=self.tr_vals,
            legacy=self.legacy_vals,
            caf_version=caf_version,
            cs=self.cs_vals,
            cs_xml=self.cs_xml_vals,
            bmw_field=self.bmw_field_vals,
        )

    def all_value_names_for_function(
        self,
        addr: str,
        lhash: str,
        start: int,
        end: int,
        mask_bin: str,
        caf_version: tuple[int, int, int] | None = None,
    ) -> dict[str, NameHit]:
        """Returns `{value_hex: NameHit}` for every known option value of a function (highest priority wins)."""
        a = norm_did_addr(addr)
        mk = norm_mask_bin(mask_bin)
        st, en = int(start), int(end)
        out: dict[str, NameHit] = {}

        def _put(vh: str, hit: NameHit) -> None:
            if vh and vh not in out:
                out[vh] = hit

        if caf_version is not None:
            for (ma, mst, men, mmk, vh), spec, hit in self.my_ver_v_vals:
                if ma == a and mst == st and men == en and mmk == mk and version_matches_spec(caf_version, spec):
                    _put(vh, hit)
        for (ma, mst, men, mmk, vh), hit in self.my_v_vals.items():
            if ma == a and mst == st and men == en and mmk == mk:
                _put(vh, hit)
        if caf_version is not None:
            for (va, vst, ven, vmk, vh), spec, hit in self.ver_comm_vals:
                if va == a and vst == st and ven == en and vmk == mk and version_matches_spec(caf_version, spec):
                    _put(vh, hit)
        for (ca, cst, cen, cmk, vh), hit in self.comm_vals.items():
            if ca == a and cst == st and cen == en and cmk == mk:
                _put(vh, hit)
        if lhash:
            for (ba, bh, bst, ben, bmk, vh), nm in self.bmw_vals.items():
                if ba == a and bh == lhash and bst == st and ben == en and bmk == mk:
                    _put(vh, NameHit(nm, "bmw_untrimmed", True))
        for (xa, xst, xen, xmk, vh), hit in self.xml_vals.items():
            if xa == a and xst == st and xen == en and xmk == mk:
                _put(vh, hit)
        for (sa, sst, sen, smk, vh), hit in self.cs_vals.items():
            if sa == a and sst == st and sen == en and smk == mk and hit.verified:
                _put(vh, hit)
        if caf_version is not None:
            for (ma, mst, men, mmk, vh), spec, hit in self.my_ver_u_vals:
                if ma == a and mst == st and men == en and mmk == mk and version_matches_spec(caf_version, spec):
                    _put(vh, hit)
        for (ma, mst, men, mmk, vh), hit in self.my_u_vals.items():
            if ma == a and mst == st and men == en and mmk == mk:
                _put(vh, hit)
        if caf_version is not None:
            for (va, vst, ven, vmk, vh), spec, hit in self.ver_comm_u_vals:
                if va == a and vst == st and ven == en and vmk == mk and version_matches_spec(caf_version, spec):
                    _put(vh, hit)
        for (ca, cst, cen, cmk, vh), hit in self.comm_u_vals.items():
            if ca == a and cst == st and cen == en and cmk == mk:
                _put(vh, hit)
        if lhash:
            for (ta, th, tst, ten, tmk, vh), nm in self.tr_vals.items():
                if ta == a and th == lhash and tst == st and ten == en and tmk == mk:
                    _put(vh, NameHit(nm, "transferred", False))
        for (sa, sst, sen, smk, vh), hit in self.cs_vals.items():
            if sa == a and sst == st and sen == en and smk == mk:
                _put(vh, hit)
        for (za, zst, zen, zmk, vh), hit in self.cs_xml_vals.items():
            if za == a and zst == st and zen == en and zmk == mk:
                _put(vh, hit)
        for (fa, fst, fen, fmk, vh), nm in self.bmw_field_vals.items():
            if fa == a and fst == st and fen == en and fmk == mk:
                _put(vh, NameHit(nm, "bmw_field_match", False))
        for (la, lst, len_, lmk, vh), hit in self.legacy_vals.items():
            if la == a and lst == st and len_ == en and lmk == mk:
                _put(vh, hit)
        return out


class OpenCafdMapStore:
    """Thread-safe, lazy-loading read/write store for OpenCAFDMap untrimmed CAFD name maps and offline SA/FA tables.

    Data layout under `root_dir` (default: `data/opencafdmap`):
      - `names/my_names.tsv`                     (local / AI-discovered overlay, upstream TSV format)
      - `names/versioned/*.tsv`                  (version-scoped community TSVs with 9th `versions` column)
      - `names/*.tsv`                            (manually verified community TSVs, verified=True)
      - `untrimmed/bmw/<CAFD_ID>.tsv.gz`         (BMW official untrimmed names, verified=True)
      - `definitions/**/*.xml`                   (contributed <CafdDefinition> XMLs)
      - `untrimmed/transferred/<CAFD_ID>.tsv.gz` (realigned E-Sys Plus names, verified=False)
      - `names/cheatsheet/fdl_names.tsv`         (curated cheat-sheet FDL names)
      - `<cheatsheets_dir>/*.xml`                (optional live E-Sys XML cheat-sheet fallback, verified=False)
      - `data/sa_titles.tsv`                     (SA code -> English title)
      - `data/ecu_cafd.tsv`, `data/ecu_extra.tsv` (CAFD ID -> ECU names)
      - `data/fa/codes.tsv.gz`, `series.tsv.gz`, `typekeys.tsv.gz` (FA/VO offline lookup tables)
    """

    def __init__(self, root_dir: Path, cheatsheets_dir: Path | None = None) -> None:
        self.root_dir = Path(root_dir)
        self.cheatsheets_dir = Path(cheatsheets_dir) if cheatsheets_dir is not None else None
        self._lock = threading.RLock()
        self._reload_gen = 0
        self._my_names_sig: tuple[int, int] | None = self._stat_my_names()
        self._cafd_cache: dict[str, _CafdTable] = {}
        self._community_indexed = False
        self._comm_by_cafd: dict[str, list[tuple[str, bool, list[str], str]]] = {}
        self._xml_indexed = False
        self._xml_by_cafd: dict[str, list[Path]] = {}
        self._cs_xml_indexed = False
        self._cs_xml_by_cafd: dict[str, list[tuple[str, int, int, str, str, str, str, str]]] = {}
        self._meta_loaded = False
        self._sa_codes: dict[str, dict[str, str]] = {}
        self._ecu_by_cafd: dict[str, list[str]] = {}
        self._series_codes: dict[str, dict[str, set[str]]] = {}
        self._typekeys: dict[str, dict[str, str]] = {}

    @property
    def available(self) -> bool:
        return self.root_dir.exists() and self.root_dir.is_dir()

    @property
    def my_names_path(self) -> Path:
        return self.root_dir / "names" / "my_names.tsv"

    def _stat_my_names(self) -> tuple[int, int] | None:
        try:
            st = self.my_names_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def reload(self, caf_id: str = "") -> None:
        """Invalidates cached name tables, XML definitions, and SA/FA metadata so disk edits take effect immediately (#326)."""
        cid = extract_cafd_id(caf_id) if caf_id else ""
        with self._lock:
            self._reload_gen += 1
            new_sig = self._stat_my_names()
            sig_changed = new_sig != self._my_names_sig
            self._my_names_sig = new_sig
            self._community_indexed = False
            self._comm_by_cafd.clear()
            self._cs_xml_indexed = False
            self._cs_xml_by_cafd.clear()
            if hasattr(self, "_xml_indexed"):
                self._xml_indexed = False
            if hasattr(self, "_xml_by_cafd"):
                self._xml_by_cafd.clear()
            self._meta_loaded = False
            self._sa_codes.clear()
            self._ecu_by_cafd.clear()
            self._series_codes.clear()
            self._typekeys.clear()
            if cid and not sig_changed:
                self._cafd_cache.pop(cid, None)
            else:
                self._cafd_cache.clear()

    # ------------------------------------------------------------------
    # Offline SA / FA / ECU metadata
    # ------------------------------------------------------------------
    def _ensure_meta(self) -> None:
        if self._meta_loaded:
            return
        with self._lock:
            if self._meta_loaded:
                return
            data_dir = self.root_dir / "data"
            if data_dir.is_dir():
                # 1. data/sa_titles.tsv
                sa_tsv = data_dir / "sa_titles.tsv"
                if sa_tsv.is_file():
                    try:
                        for line in sa_tsv.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line or line.startswith("#"):
                                continue
                            parts = line.split("\t")
                            if len(parts) >= 2 and parts[0].strip().lower() != "code":
                                code = parts[0].strip().upper()
                                title = parts[1].strip()
                                if code and title:
                                    self._sa_codes[code] = {"code": code, "kind": "SA", "title": title}
                    except OSError:
                        pass

                # 2. data/fa/codes.tsv.gz (richer kind/classes metadata; fills missing & enriches kind/classes)
                codes_gz = data_dir / "fa" / "codes.tsv.gz"
                if codes_gz.is_file():
                    try:
                        with gzip.open(codes_gz, "rt", encoding="utf-8", errors="replace") as f:
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if len(parts) >= 3 and parts[0].strip().lower() != "code":
                                    code = parts[0].strip().upper()
                                    kind = parts[1].strip().upper() or "SA"
                                    title = parts[2].strip()
                                    classes = parts[3].strip() if len(parts) >= 4 else ""
                                    if code and title:
                                        existing = self._sa_codes.get(code)
                                        if existing is None:
                                            entry = {"code": code, "kind": kind, "title": title}
                                            if classes:
                                                entry["classes"] = classes
                                            self._sa_codes[code] = entry
                                        else:
                                            if kind and existing.get("kind") != kind:
                                                existing["kind"] = kind
                                            if classes and "classes" not in existing:
                                                existing["classes"] = classes
                    except (OSError, EOFError, gzip.BadGzipFile):
                        pass

                # 3. data/ecu_cafd.tsv & data/ecu_extra.tsv
                for ecu_file in (data_dir / "ecu_cafd.tsv", data_dir / "ecu_extra.tsv"):
                    if not ecu_file.is_file():
                        continue
                    try:
                        for line in ecu_file.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line or line.startswith("#"):
                                continue
                            parts = line.split("\t")
                            if len(parts) >= 2:
                                ecu_nm = parts[0].strip()
                                cid = extract_cafd_id(parts[1].strip())
                                if ecu_nm and cid:
                                    lst = self._ecu_by_cafd.setdefault(cid, [])
                                    if ecu_nm not in lst:
                                        lst.append(ecu_nm)
                    except OSError:
                        pass

                # 4. data/fa/series.tsv.gz
                series_gz = data_dir / "fa" / "series.tsv.gz"
                if series_gz.is_file():
                    try:
                        with gzip.open(series_gz, "rt", encoding="utf-8", errors="replace") as f:
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if len(parts) >= 3 and parts[0].strip().lower() != "series":
                                    ser = parts[0].strip().upper()
                                    kind = parts[1].strip().upper()
                                    codes = {c.strip().upper() for c in parts[2].split() if c.strip()}
                                    if ser and kind and codes:
                                        self._series_codes.setdefault(ser, {}).setdefault(kind, set()).update(codes)
                    except (OSError, EOFError, gzip.BadGzipFile):
                        pass

                # 5. data/fa/typekeys.tsv.gz
                tk_gz = data_dir / "fa" / "typekeys.tsv.gz"
                if tk_gz.is_file():
                    try:
                        with gzip.open(tk_gz, "rt", encoding="utf-8", errors="replace") as f:
                            header: list[str] = []
                            for line in f:
                                line = line.rstrip("\r\n")
                                if not line or line.startswith("#"):
                                    continue
                                parts = line.split("\t")
                                if not header and parts[0].strip().lower() == "typekey":
                                    header = [p.strip() for p in parts]
                                    continue
                                if header and parts and parts[0].strip():
                                    tk = parts[0].strip().upper()
                                    row: dict[str, str] = {}
                                    for idx, col in enumerate(header):
                                        if idx < len(parts) and parts[idx].strip():
                                            row[col] = parts[idx].strip()
                                    if row:
                                        self._typekeys[tk] = row
                    except (OSError, EOFError, gzip.BadGzipFile):
                        pass

            self._meta_loaded = True

    def lookup_sa(self, code: str) -> dict[str, str] | None:
        self._ensure_meta()
        c = (code or "").strip().upper().lstrip("$+-")
        if not c:
            return None
        with self._lock:
            if c in self._sa_codes:
                return dict(self._sa_codes[c])
            if len(c) == 4 and c[0] in ("S", "0") and c[1:] in self._sa_codes:
                return dict(self._sa_codes[c[1:]])
            if len(c) == 5 and c.startswith("SA") and c[2:] in self._sa_codes:
                return dict(self._sa_codes[c[2:]])
            return None

    def lookup_typekey(self, typekey: str) -> dict[str, str] | None:
        self._ensure_meta()
        tk = (typekey or "").strip().upper()
        with self._lock:
            row = self._typekeys.get(tk)
            return dict(row) if row else None

    def lookup_ecu_for_cafd(self, caf_id: str) -> list[str]:
        self._ensure_meta()
        cid = extract_cafd_id(caf_id)
        with self._lock:
            return list(self._ecu_by_cafd.get(cid, []))

    def _resolve_series_table_key_locked(self, series: str) -> str:
        """Resolves a BMW chassis or main_series code (e.g. 'F48', 'F048', 'G20') to its key in `_series_codes`."""
        ser = (series or "").strip().upper()
        if not ser:
            return ""
        if ser in self._series_codes:
            return ser
        # Try zero-padded 4-char chassis/main_series form (e.g. G20 -> G020, F30 -> F030)
        if len(ser) == 3 and ser[0].isalpha() and ser[1:].isdigit():
            padded = f"{ser[0]}0{ser[1:]}"
            if padded in self._series_codes:
                return padded
        try:
            from .presets import resolve_bmw_platform

            plat = resolve_bmw_platform(ser, prefer_chassis=True)
            ms = str(plat.get("mainseries") or "").strip().upper()
            if ms and ms in self._series_codes:
                return ms
            ch = str(plat.get("series") or plat.get("chassis") or "").strip().upper()
            if ch and ch in self._series_codes:
                return ch
        except Exception:
            pass
        return ""

    def check_code_for_series(self, series: str, code: str, kind: str = "SA") -> bool | None:
        """Checks whether `code` is listed for `series` (`SA`, `E`, `HO`, `TK`). Returns None if series unknown."""
        self._ensure_meta()
        with self._lock:
            ser = self._resolve_series_table_key_locked(series)
            if not ser:
                return None
            k = (kind or "SA").strip().upper()
            bucket = self._series_codes[ser].get(k)
            if not bucket:
                return None
            c = (code or "").strip().upper().lstrip("$+-")
            if k == "SA" and len(c) == 5 and c.startswith("SA"):
                c = c[2:]
            elif k == "SA" and len(c) == 4 and c[0] in ("S", "0"):
                c = c[1:]
            return c in bucket

    def annotate_rule_sa_titles(self, series_rules: dict[str, Any] | str) -> dict[str, str]:
        """Extracts referenced SA codes from CAFD `series_rules` and maps them to offline English titles."""
        self._ensure_meta()
        text = " ".join(str(v) for v in series_rules.values()) if isinstance(series_rules, dict) else str(series_rules or "")
        if not text:
            return {}
        found: dict[str, str] = {}
        with self._lock:
            for m in _RULE_SA_RE.finditer(text):
                code = m.group(1).upper()
                if code not in found:
                    info = self._sa_codes.get(code)
                    if info and info.get("title"):
                        found[f"SA{code}"] = info["title"]
        return found

    # ------------------------------------------------------------------
    # Per-CAFD table indexing & loading
    # ------------------------------------------------------------------
    def _ensure_community_index(self) -> None:
        if self._community_indexed:
            return
        with self._lock:
            if self._community_indexed:
                return
            names_dir = self.root_dir / "names"
            if names_dir.is_dir():
                for tsv_path in sorted(names_dir.rglob("*.tsv")):
                    rel_parts = tsv_path.relative_to(names_dir).parts
                    fname_low = tsv_path.name.lower()
                    if len(rel_parts) == 1 and fname_low == "my_names.tsv":
                        bucket_kind = "my_names"
                        default_verified = True
                    elif len(rel_parts) >= 2 and rel_parts[0].lower() == "versioned":
                        bucket_kind = "community_versioned"
                        default_verified = True
                    elif len(rel_parts) >= 2 and rel_parts[0].lower() == "cheatsheet":
                        bucket_kind = "cheatsheet_tsv"
                        default_verified = True
                    elif fname_low.startswith("legacy_"):
                        bucket_kind = "legacy_tsv"
                        default_verified = False
                    else:
                        bucket_kind = "community_tsv"
                        default_verified = True
                    try:
                        for line in tsv_path.read_text(encoding="utf-8", errors="replace").splitlines():
                            if not line or line.startswith("#"):
                                continue
                            cols = line.split("\t")
                            if len(cols) < 7:
                                continue
                            cid = extract_cafd_id(cols[0])
                            if not cid:
                                continue
                            comment = cols[7].strip() if len(cols) >= 8 else ""
                            versions = cols[8].strip() if len(cols) >= 9 else ""
                            row_verified = default_verified and (not _is_unverified_comment(comment))
                            self._comm_by_cafd.setdefault(cid, []).append((bucket_kind, row_verified, cols, versions))
                    except OSError:
                        pass
            self._community_indexed = True

    def _ensure_cheatsheet_xml_index(self) -> None:
        if self._cs_xml_indexed:
            return
        with self._lock:
            if self._cs_xml_indexed:
                return
            cs_dir = self.cheatsheets_dir
            if cs_dir is not None and cs_dir.is_dir():
                try:
                    from .cheatsheets import parse_cheatsheet_xml
                except Exception:
                    parse_cheatsheet_xml = None  # type: ignore[assignment]
                if parse_cheatsheet_xml is not None:
                    for xml_p in sorted(cs_dir.glob("*.xml")):
                        try:
                            entries, _ = parse_cheatsheet_xml(xml_p)
                        except Exception:
                            continue
                        for entry in entries:
                            cid = extract_cafd_id(entry.cafd_id)
                            if not cid:
                                continue
                            desc = (entry.description or "").strip()
                            note = f"Cheatsheet ({entry.source_file}): {desc}" if desc else f"Cheatsheet ({entry.source_file})"
                            for p in entry.patches:
                                if not p.did_hex or p.start is None:
                                    continue
                                addr = norm_did_addr(p.did_hex)
                                st = int(p.start)
                                en = int(p.end if p.end is not None else p.start)
                                mk = norm_mask_bin(f"{p.mask_bin}b" if p.mask_bin else p.mask_int)
                                fn_nm = "" if is_trimmed_name(p.function_name) else p.function_name.strip()
                                vh = norm_value_hex(p.value_hex)
                                opt_nm = "" if is_trimmed_option_name(p.option_name) else p.option_name.strip()
                                if fn_nm or opt_nm or note:
                                    self._cs_xml_by_cafd.setdefault(cid, []).append((addr, st, en, mk, fn_nm, vh, opt_nm, note))
            self._cs_xml_indexed = True

    def _ensure_xml_index(self) -> None:
        if self._xml_indexed:
            return
        with self._lock:
            if self._xml_indexed:
                return
            defs_dir = self.root_dir / "definitions"
            if defs_dir.is_dir():
                for xml_p in sorted(defs_dir.rglob("*.xml")):
                    try:
                        root = ET.parse(xml_p).getroot()
                        if root.tag.split("}")[-1].lower() != "cafddefinition":
                            continue
                        cid = extract_cafd_id(root.get("cafdId", "") or xml_p.stem)
                        if cid:
                            self._xml_by_cafd.setdefault(cid, []).append(xml_p)
                    except (ET.ParseError, OSError, UnicodeError):
                        continue
            self._xml_indexed = True

    def _load_tsv_gz_pack(self, gz_path: Path, target_groups: dict, target_funcs: dict, target_vals: dict, collect_field_index: bool = False) -> tuple[dict, dict]:
        field_fn_sets: dict[tuple[str, int, int, str], set[str]] = {}
        field_val_sets: dict[tuple[str, int, int, str, str], set[str]] = {}
        if not gz_path.is_file():
            return {}, {}
        try:
            with gzip.open(gz_path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.rstrip("\r\n")
                    if not line or line.startswith("#"):
                        continue
                    cols = line.split("\t")
                    if len(cols) < 8:
                        continue
                    kind = cols[0].strip().upper()
                    addr = norm_did_addr(cols[1])
                    lhash = cols[2].strip().lower()
                    name = cols[7].strip()
                    if not addr or not name:
                        continue
                    if kind == "G":
                        target_groups.setdefault((addr, lhash or "*"), name)
                    elif kind == "F":
                        try:
                            st, en = int(cols[3]), int(cols[4])
                        except ValueError:
                            continue
                        mk = norm_mask_bin(cols[5])
                        if lhash:
                            target_funcs.setdefault((addr, lhash, st, en, mk), name)
                        if collect_field_index:
                            field_fn_sets.setdefault((addr, st, en, mk), set()).add(name)
                    elif kind == "V":
                        try:
                            st, en = int(cols[3]), int(cols[4])
                        except ValueError:
                            continue
                        mk = norm_mask_bin(cols[5])
                        vh = norm_value_hex(cols[6])
                        if not vh:
                            continue
                        if lhash:
                            target_vals.setdefault((addr, lhash, st, en, mk, vh), name)
                        if collect_field_index:
                            field_val_sets.setdefault((addr, st, en, mk, vh), set()).add(name)
        except (OSError, EOFError, gzip.BadGzipFile):
            pass

        unamb_fns = {k: next(iter(v)) for k, v in field_fn_sets.items() if len(v) == 1}
        unamb_vals = {k: next(iter(v)) for k, v in field_val_sets.items() if len(v) == 1}
        return unamb_fns, unamb_vals

    def get_table(self, caf_id: str) -> _CafdTable | None:
        cid = extract_cafd_id(caf_id)
        if not cid or not self.available:
            return None
        with self._lock:
            cur_sig = self._stat_my_names()
            if cur_sig != self._my_names_sig:
                # External process/instance modified or deleted my_names.tsv (#154)
                self._my_names_sig = cur_sig
                self._reload_gen += 1
                self._community_indexed = False
                self._comm_by_cafd.clear()
                self._cafd_cache.clear()
            cached = self._cafd_cache.get(cid)
            if cached is not None:
                return cached if cached.has_any() else None
            # Hold self._lock across index ensuring AND snapshot capture so concurrent reload() cannot empty rows under the new gen_snap
            self._ensure_community_index()
            self._ensure_xml_index()
            self._ensure_cheatsheet_xml_index()
            gen_snap = self._reload_gen
            comm_rows = list(self._comm_by_cafd.get(cid, []))
            xml_paths = list(self._xml_by_cafd.get(cid, []))
            cs_xml_rows = list(self._cs_xml_by_cafd.get(cid, []))

        tbl = _CafdTable(cafd_id=cid)

        def _store_tsv_hit(
            bucket_kind: str,
            verified: bool,
            versions: str,
            key: Any,
            hit: NameHit,
            *,
            my_ver_v: list[tuple[Any, str, NameHit]],
            my_ver_u: list[tuple[Any, str, NameHit]],
            my_v: dict[Any, NameHit],
            my_u: dict[Any, NameHit],
            ver_comm: list[tuple[Any, str, NameHit]],
            ver_comm_u: list[tuple[Any, str, NameHit]],
            comm: dict[Any, NameHit],
            comm_u: dict[Any, NameHit],
            legacy: dict[Any, NameHit],
            cs: dict[Any, NameHit] | None = None,
            strict_legacy: bool = False,
        ) -> None:
            if bucket_kind == "my_names":
                if versions:
                    (my_ver_v if verified else my_ver_u).append((key, versions, hit))
                else:
                    (my_v if verified else my_u).setdefault(key, hit)
            elif bucket_kind == "community_versioned" and versions:
                (ver_comm if verified else ver_comm_u).append((key, versions, hit))
            elif bucket_kind in ("community_tsv", "community_versioned"):
                (comm if verified else comm_u).setdefault(key, hit)
            elif cs is not None and bucket_kind == "cheatsheet_tsv":
                cs.setdefault(key, hit)
            elif not strict_legacy or bucket_kind == "legacy_tsv":
                legacy.setdefault(key, hit)

        # 1. Local my_names.tsv / versioned / community / cheatsheet / legacy TSV rows
        # Pre-pass: collect unverified parent function coordinates per logical bucket so child value rows
        # with overlapping version specs or split across names/*.tsv and names/versioned/*.tsv inherit verified=False.
        def _logical_bucket(bk: str) -> str:
            return "community" if bk in ("community_tsv", "community_versioned") else bk

        unverified_fn_vers: dict[tuple[str, str, int, int, str], list[str]] = {}
        for bucket_kind, verified, cols, versions in comm_rows:
            if verified:
                continue
            addr = norm_did_addr(cols[1])
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            if not addr or vh_s or not st_s:
                continue
            try:
                st = int(st_s)
                en = int(en_s) if en_s else st
            except ValueError:
                continue
            mk = norm_mask_bin(mk_s)
            unverified_fn_vers.setdefault((_logical_bucket(bucket_kind), addr, st, en, mk), []).append(versions)

        for bucket_kind, verified, cols, versions in comm_rows:
            addr = norm_did_addr(cols[1])
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            name = cols[6].strip()
            comment = cols[7].strip() if len(cols) >= 8 else ""
            if not addr:
                continue
            eff_verified = verified
            if not st_s and not en_s and not mk_s and not vh_s:
                src_label = (
                    ("local_verified" if eff_verified else "local_re_hypothesis")
                    if bucket_kind == "my_names"
                    else bucket_kind
                )
                if name:
                    _store_tsv_hit(
                        bucket_kind, eff_verified, versions, addr, NameHit(name, src_label, eff_verified, comment),
                        my_ver_v=tbl.my_ver_v_groups, my_ver_u=tbl.my_ver_u_groups,
                        my_v=tbl.my_v_groups, my_u=tbl.my_u_groups,
                        ver_comm=tbl.ver_comm_groups, ver_comm_u=tbl.ver_comm_u_groups,
                        comm=tbl.comm_groups, comm_u=tbl.comm_u_groups,
                        legacy=tbl.legacy_groups, strict_legacy=True,
                    )
                continue
            try:
                st = int(st_s)
                en = int(en_s) if en_s else st
            except ValueError:
                continue
            mk = norm_mask_bin(mk_s)
            if vh_s and eff_verified:
                parent_vers = unverified_fn_vers.get((_logical_bucket(bucket_kind), addr, st, en, mk))
                if parent_vers and any(version_specs_overlap(pv, versions) for pv in parent_vers):
                    eff_verified = False
            src_label = (
                ("local_verified" if eff_verified else "local_re_hypothesis")
                if bucket_kind == "my_names"
                else bucket_kind
            )
            if not vh_s:
                fkey = (addr, st, en, mk)
                if comment:
                    if bucket_kind == "my_names":
                        if versions:
                            tbl.my_ver_comments.append((fkey, versions, comment, eff_verified))
                        else:
                            tbl.my_comments.setdefault(fkey, (comment, eff_verified))
                    elif bucket_kind == "community_versioned" and versions:
                        tbl.ver_comm_comments.append((fkey, versions, comment))
                    elif bucket_kind in ("community_tsv", "community_versioned"):
                        tbl.comm_comments.setdefault(fkey, comment)
                if name:
                    _store_tsv_hit(
                        bucket_kind, eff_verified, versions, fkey, NameHit(name, src_label, eff_verified, comment),
                        my_ver_v=tbl.my_ver_v_funcs, my_ver_u=tbl.my_ver_u_funcs,
                        my_v=tbl.my_v_funcs, my_u=tbl.my_u_funcs,
                        ver_comm=tbl.ver_comm_funcs, ver_comm_u=tbl.ver_comm_u_funcs,
                        comm=tbl.comm_funcs, comm_u=tbl.comm_u_funcs,
                        legacy=tbl.legacy_funcs, cs=tbl.cs_funcs,
                    )
            elif name:
                vkey = (addr, st, en, mk, vh_s)
                _store_tsv_hit(
                    bucket_kind, eff_verified, versions, vkey, NameHit(name, src_label, eff_verified, comment),
                    my_ver_v=tbl.my_ver_v_vals, my_ver_u=tbl.my_ver_u_vals,
                    my_v=tbl.my_v_vals, my_u=tbl.my_u_vals,
                    ver_comm=tbl.ver_comm_vals, ver_comm_u=tbl.ver_comm_u_vals,
                    comm=tbl.comm_vals, comm_u=tbl.comm_u_vals,
                    legacy=tbl.legacy_vals, cs=tbl.cs_vals,
                )

        # 2. BMW official untrimmed TSV.GZ
        bmw_gz = self.root_dir / "untrimmed" / "bmw" / f"{cid}.tsv.gz"
        unamb_fns, unamb_vals = self._load_tsv_gz_pack(
            bmw_gz, tbl.bmw_groups, tbl.bmw_funcs, tbl.bmw_vals, collect_field_index=True
        )
        tbl.bmw_field_funcs = unamb_fns
        tbl.bmw_field_vals = unamb_vals

        # 3. Contributed <CafdDefinition> XMLs
        for xml_p in xml_paths:
            try:
                root = ET.parse(xml_p).getroot()
                for grp in root.iter():
                    if grp.tag.split("}")[-1].lower() != "group":
                        continue
                    addr = norm_did_addr(grp.get("id", ""))
                    gname = (grp.get("name", "") or "").strip()
                    if addr and gname and not is_trimmed_name(gname):
                        tbl.xml_groups.setdefault(addr, NameHit(gname, "contributed_xml", True))
                    for fn_el in grp:
                        if fn_el.tag.split("}")[-1].lower() != "function":
                            continue
                        try:
                            st = int(fn_el.get("start", ""))
                            en = int(fn_el.get("end", str(st)))
                        except ValueError:
                            continue
                        mk = norm_mask_bin(fn_el.get("mask", "11111111b"))
                        fname = (fn_el.get("name", "") or "").strip()
                        fcomm = (fn_el.get("comment", "") or "").strip()
                        if addr and fname and not is_trimmed_name(fname):
                            tbl.xml_funcs.setdefault((addr, st, en, mk), NameHit(fname, "contributed_xml", True, fcomm))
                        for val_el in fn_el:
                            if val_el.tag.split("}")[-1].lower() != "value":
                                continue
                            vh = norm_value_hex(val_el.get("code", ""))
                            lbl = (val_el.get("label", "") or "").strip()
                            if addr and vh and lbl and not is_trimmed_option_name(lbl):
                                tbl.xml_vals.setdefault((addr, st, en, mk, vh), NameHit(lbl, "contributed_xml", True))
            except (ET.ParseError, OSError, UnicodeError):
                continue

        # 4. Transferred (realigned E-Sys Plus) TSV.GZ — strictly exact layout_hash, NEVER field-match!
        tr_gz = self.root_dir / "untrimmed" / "transferred" / f"{cid}.tsv.gz"
        self._load_tsv_gz_pack(tr_gz, tbl.tr_groups, tbl.tr_funcs, tbl.tr_vals, collect_field_index=False)

        # 5. Live E-Sys XML cheat-sheet fallback (`data/cheatsheets/*.xml`, verified=False)
        for addr, st, en, mk, fn_nm, vh, opt_nm, note in cs_xml_rows:
            fkey = (addr, st, en, mk)
            if note:
                tbl.cs_xml_comments.setdefault(fkey, note)
            if fn_nm:
                tbl.cs_xml_funcs.setdefault(fkey, NameHit(fn_nm, "cheatsheet_xml", False, note))
            if vh and opt_nm:
                tbl.cs_xml_vals.setdefault((addr, st, en, mk, vh), NameHit(opt_nm, "cheatsheet_xml", False, note))

        with self._lock:
            if self._reload_gen == gen_snap:
                self._cafd_cache[cid] = tbl
        return tbl if tbl.has_any() else None

    # ------------------------------------------------------------------
    # Writable local/AI-discovered OpenCAFDMap overlay (`names/my_names.tsv`)
    # ------------------------------------------------------------------
    def _read_my_names_rows(self, *, raise_on_error: bool = False) -> list[dict[str, Any]]:
        path = self.my_names_path
        if not path.is_file():
            return []
        raw_text = ""
        last_err: OSError | None = None
        for attempt in range(5):
            try:
                raw_text = path.read_text(encoding="utf-8", errors="replace")
                last_err = None
                break
            except PermissionError as exc:
                last_err = exc
                if attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
            except OSError as exc:
                last_err = exc
                break
        if last_err is not None:
            if raise_on_error:
                raise last_err
            return []
        rows: list[dict[str, Any]] = []
        for line in raw_text.splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if len(cols) < 7:
                continue
            cid = extract_cafd_id(cols[0])
            addr = norm_did_addr(cols[1])
            if not cid or not addr:
                continue
            st_s = cols[2].strip()
            en_s = cols[3].strip()
            mk_s = cols[4].strip()
            vh_s = norm_value_hex(cols[5])
            name = cols[6].strip()
            comment = cols[7].strip() if len(cols) >= 8 else ""
            versions = cols[8].strip() if len(cols) >= 9 else ""
            if not st_s and not en_s and not mk_s and not vh_s:
                st_v, en_v, mk_v = None, None, ""
                kind = "group"
            else:
                try:
                    st_v = int(st_s)
                    en_v = int(en_s) if en_s else st_v
                except ValueError:
                    continue
                mk_v = norm_mask_bin(mk_s)
                if vh_s:
                    kind = "value"
                elif name:
                    kind = "function"
                else:
                    kind = "comment"
            rows.append({
                "cafd_id": cid,
                "address": addr,
                "did_hex": f"0x{addr}",
                "kind": kind,
                "start": st_v,
                "end": en_v,
                "mask": mk_v,
                "value_hex": vh_s,
                "name": name,
                "comment": comment,
                "verified": not _is_unverified_comment(comment),
                "versions": versions,
            })
        return rows

    @staticmethod
    def _row_key(row: dict[str, Any]) -> tuple[str, str, int | None, int | None, str, str, str]:
        return (
            row["cafd_id"],
            row["address"],
            row["start"],
            row["end"],
            row["mask"],
            row["value_hex"],
            row.get("versions", ""),
        )

    def _write_my_names_rows(self, rows: list[dict[str, Any]]) -> bool:
        """Atomically writes `names/my_names.tsv`. Removes file if `rows` is empty. Returns True if file exists after."""
        path = self.my_names_path
        if not rows:
            path.unlink(missing_ok=True)
            return path.exists()
        path.parent.mkdir(parents=True, exist_ok=True)
        lines: list[str] = [_MY_NAMES_HEADER.rstrip("\n")]
        for r in rows:
            st_s = "" if r["start"] is None else str(int(r["start"]))
            en_s = "" if r["end"] is None else str(int(r["end"]))
            mk_s = "" if r["start"] is None else norm_mask_bin(r["mask"])
            vh_s = r.get("value_hex") or ""
            cols = [
                r["cafd_id"],
                r["address"],
                st_s,
                en_s,
                mk_s,
                vh_s,
                _sanitize_tsv_cell(r.get("name", "")),
                _sanitize_tsv_cell(r.get("comment", "")),
            ]
            ver = _sanitize_tsv_cell(r.get("versions", ""))
            if ver:
                cols.append(ver)
            lines.append("\t".join(cols))
        content = "\n".join(lines) + "\n"
        atomic_write_text(path, content, encoding="utf-8")
        return True

    def save_custom_names(
        self,
        caf_id: str,
        entries: list[dict[str, Any]],
        *,
        caf_structure: dict[str, Any] | None = None,
        force_override_verified: bool = False,
    ) -> dict[str, Any]:
        """Saves or updates discovered CAFD group/function/value/comment rows in `names/my_names.tsv`.

        Protects existing verified official names (`bmw_untrimmed`, `community_tsv`, `community_versioned`,
        `contributed_xml`) unless `force_override_verified=True`. Reloads cache immediately.
        """
        cid = extract_cafd_id(caf_id)
        if not cid:
            raise ValueError(f"Invalid caf_id '{caf_id}'; expected 8-hex CAFD ID or full cafd_XXXXXXXX.caf.YYY_ZZZ_WWW.")
        if not entries or not isinstance(entries, list):
            raise ValueError("entries must be a non-empty list of OpenCAFDMap name definitions.")

        caf_ver = extract_cafd_version(caf_id)
        lhash_by_addr = build_layout_hashes(caf_structure)

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            existing_tbl = self.get_table(cid)
            current_rows = self._read_my_names_rows(raise_on_error=True)
            row_by_key = {self._row_key(r): idx for idx, r in enumerate(current_rows)}

            saved_items: list[dict[str, Any]] = []
            skipped_conflicts: list[dict[str, Any]] = []

            for idx_e, raw in enumerate(entries):
                if not isinstance(raw, dict):
                    raise ValueError(f"Entry #{idx_e} must be a dict.")
                addr = norm_did_addr(raw.get("did_hex") or raw.get("address") or raw.get("group") or raw.get("did"))
                if not addr or not re.fullmatch(r"[0-9A-F]{4,8}", addr):
                    raise ValueError(f"Entry #{idx_e}: valid did_hex/address (e.g. '0x3221' or '3221') is required.")

                raw_start = raw.get("start")
                raw_end = raw.get("end")
                raw_mask = raw.get("mask")
                raw_mask_bin = raw.get("mask_bin")
                has_raw_end = raw_end is not None and str(raw_end).strip() != ""
                has_raw_mask = (raw_mask is not None and str(raw_mask).strip() != "") or (
                    raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                )
                if raw_start is None or str(raw_start).strip() == "":
                    if has_raw_end or has_raw_mask:
                        raise ValueError(f"Entry #{idx_e}: end/mask cannot be specified without start coordinate.")
                    st_v: int | None = None
                    en_v: int | None = None
                    mk_v = ""
                else:
                    st_v = _parse_strict_int(raw_start, "start", idx_e)
                    if not has_raw_end:
                        en_v = st_v
                    else:
                        en_v = _parse_strict_int(raw_end, "end", idx_e)
                    if st_v < 0 or en_v < st_v:
                        raise ValueError(f"Entry #{idx_e}: invalid byte range start={st_v}, end={en_v}.")
                    if isinstance(raw_mask, bool) or isinstance(raw_mask_bin, bool):
                        raise ValueError(
                            f"Entry #{idx_e}: invalid boolean mask ({raw_mask!r}/{raw_mask_bin!r})."
                        )
                    has_m_only = raw_mask is not None and str(raw_mask).strip() != ""
                    has_mb_only = raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                    if has_m_only and has_mb_only:
                        mk_from_m = norm_mask_bin(raw_mask, default="")
                        mk_from_mb = norm_mask_bin(raw_mask_bin, default="")
                        if not mk_from_m or not mk_from_mb or mk_from_m != mk_from_mb:
                            raise ValueError(
                                f"Entry #{idx_e}: invalid or conflicting mask ({raw_mask!r}) and mask_bin ({raw_mask_bin!r})."
                            )
                        mk_v = mk_from_mb
                    elif has_raw_mask:
                        mk_v = norm_mask_bin(raw_mask, raw_mask_bin, default="")
                    else:
                        mk_v = "11111111b"
                    if has_raw_mask and (not re.fullmatch(r"[01]+b", mk_v) or "1" not in mk_v):
                        raise ValueError(
                            f"Entry #{idx_e}: invalid or zero mask ({raw_mask!r}/{raw_mask_bin!r}); expected non-zero binary or hex bitmask."
                        )

                raw_vh = raw.get("value_hex")
                has_raw_vh = raw_vh is not None and str(raw_vh).strip() != ""
                vh_s = norm_value_hex(raw_vh)
                if has_raw_vh and not vh_s:
                    raise ValueError(f"Entry #{idx_e}: invalid value_hex ({raw_vh!r}); expected valid hex bytes.")
                if vh_s and st_v is None:
                    raise ValueError(f"Entry #{idx_e}: value_hex requires start/end/mask coordinates.")

                name = _sanitize_tsv_cell(raw.get("name") or raw.get("function_name") or raw.get("group_name") or raw.get("option_name") or "")
                if name and is_trimmed_name(name):
                    raise ValueError(f"Entry #{idx_e}: refusing to save trimmed dot placeholder '{name}' as a discovered name.")

                comment_raw = _sanitize_tsv_cell(raw.get("comment") or raw.get("evidence") or "")
                if not comment_raw:
                    raise ValueError(
                        f"Entry #{idx_e}: non-empty 'comment' explaining provenance/evidence is required "
                        "(e.g. 'BimmerCode diff', 'FA SA5AS comparison', 'tested live on F48', 'IDA firmware RE')."
                    )
                if not name and st_v is None:
                    raise ValueError(f"Entry #{idx_e}: group entry requires a non-empty 'name'.")
                if not name and vh_s:
                    raise ValueError(f"Entry #{idx_e}: value entry (value_hex={vh_s!r}) requires a non-empty 'name'.")

                verified = _parse_strict_bool(raw.get("verified", False), "verified", idx_e)
                if not verified and not _is_unverified_comment(comment_raw):
                    comment = f"{comment_raw} [unverified]"
                elif verified and _is_unverified_comment(comment_raw):
                    comment = re.sub(r"\s*\[\s*unverified\s*\]", "", comment_raw, flags=re.I).strip() or comment_raw
                    if _is_unverified_comment(comment):
                        raise ValueError(
                            f"Entry #{idx_e}: comment contains 'unverified' while verified=True; remove 'unverified' or set verified=False."
                        )
                else:
                    comment = comment_raw

                versions = validate_versions_spec(str(raw.get("versions") or ""))

                # Protect verified official OpenCAFDMap names from accidental overwrite
                if existing_tbl is not None and name and not force_override_verified:
                    off_hit = existing_tbl.resolve_official_verified(
                        addr,
                        lhash_by_addr.get(addr, ""),
                        st_v,
                        en_v,
                        mk_v,
                        vh_s,
                        caf_version=(None if not versions else caf_ver),
                        versions_spec=versions,
                    )
                    if off_hit is not None:
                        skipped_conflicts.append({
                            "entry_index": idx_e,
                            "did_hex": f"0x{addr}",
                            "start": st_v,
                            "end": en_v,
                            "mask": mk_v or None,
                            "value_hex": vh_s or None,
                            "requested_name": name,
                            "existing_official_name": off_hit.name,
                            "existing_source": off_hit.source,
                            "reason": "Verified official/community name already exists (pass force_override_verified=True to override).",
                        })
                        continue

                kind = "group" if st_v is None else ("value" if vh_s else ("function" if name else "comment"))
                new_row: dict[str, Any] = {
                    "cafd_id": cid,
                    "address": addr,
                    "did_hex": f"0x{addr}",
                    "kind": kind,
                    "start": st_v,
                    "end": en_v,
                    "mask": mk_v,
                    "value_hex": vh_s,
                    "name": name,
                    "comment": comment,
                    "verified": verified,
                    "versions": versions,
                }
                rk = self._row_key(new_row)
                if rk in row_by_key:
                    current_rows[row_by_key[rk]] = new_row
                    action = "updated"
                else:
                    row_by_key[rk] = len(current_rows)
                    current_rows.append(new_row)
                    action = "added"
                saved_items.append({**new_row, "action": action})

            if saved_items:
                self._write_my_names_rows(current_rows)
                self.reload()

        return {
            "ok": bool(saved_items) or not skipped_conflicts,
            "cafd_id": cid,
            "file": str(self.my_names_path),
            "saved_count": len(saved_items),
            "saved": saved_items,
            "skipped_verified_conflicts": skipped_conflicts,
            "total_custom_entries": len(current_rows),
        }

    def list_custom_names(
        self,
        *,
        caf_id: str = "",
        did_hex: str = "",
        query: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Lists entries stored in `names/my_names.tsv` with optional CAFD/DID/text filtering."""
        cid_f = ""
        if caf_id and str(caf_id).strip():
            cid_f = extract_cafd_id(caf_id)
            if not cid_f:
                return {"ok": False, "error": f"Invalid caf_id filter '{caf_id}': expected 8-hex CAFD identifier."}
        addr_f = ""
        if did_hex and str(did_hex).strip():
            addr_f = normalize_did(did_hex, with_prefix=False, strict=True)
            if not addr_f:
                return {"ok": False, "error": f"Invalid did_hex filter '{did_hex}': expected hex DID/group address."}
        q = (query or "").strip().lower()
        cap = max(1, min(int(limit), 500))
        with self._lock:
            rows = self._read_my_names_rows()
        matched: list[dict[str, Any]] = []
        for r in rows:
            if cid_f and r["cafd_id"] != cid_f:
                continue
            if addr_f and r["address"] != addr_f:
                continue
            if q:
                hay = f"{r['cafd_id']} {r['did_hex']} {r['name']} {r['comment']} {r['value_hex']} {r['versions']}".lower()
                if q not in hay:
                    continue
            matched.append(r)
        return {
            "ok": True,
            "file": str(self.my_names_path),
            "file_exists": self.my_names_path.is_file(),
            "total_custom_entries": len(rows),
            "matched_count": len(matched),
            "returned_count": min(len(matched), cap),
            "truncated": len(matched) > cap,
            "entries": matched[:cap],
        }

    def delete_custom_names(self, caf_id: str, entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Deletes matching entries from `names/my_names.tsv` and removes the file if 0 rows remain."""
        cid = extract_cafd_id(caf_id)
        if not cid:
            raise ValueError(f"Invalid caf_id '{caf_id}'.")
        if not entries or not isinstance(entries, list):
            raise ValueError("entries must be a non-empty list of entry keys to delete.")

        target_keys: set[tuple[str, str, int | None, int | None, str, str, str]] = set()
        for idx_e, raw in enumerate(entries):
            if not isinstance(raw, dict):
                raise ValueError(f"Entry #{idx_e} must be a dict.")
            addr = normalize_did(raw.get("did_hex") or raw.get("address") or raw.get("group") or raw.get("did"), with_prefix=False, strict=True)
            if not addr:
                raise ValueError(f"Entry #{idx_e}: valid hex did_hex/address is required.")
            raw_start = raw.get("start")
            raw_end = raw.get("end")
            raw_mask = raw.get("mask")
            raw_mask_bin = raw.get("mask_bin")
            raw_vh = raw.get("value_hex")
            if raw_start is None or str(raw_start).strip() == "":
                if (
                    (raw_end is not None and str(raw_end).strip() != "")
                    or (raw_mask is not None and str(raw_mask).strip() != "")
                    or (raw_mask_bin is not None and str(raw_mask_bin).strip() != "")
                    or (raw_vh is not None and str(raw_vh).strip() != "")
                ):
                    raise ValueError(
                        f"Entry #{idx_e}: end/mask/value_hex cannot be provided when start is omitted (would match group row)."
                    )
                st_v, en_v, mk_v = None, None, ""
            else:
                st_v = _parse_strict_int(raw_start, "start", idx_e)
                en_v = st_v if (raw_end is None or str(raw_end).strip() == "") else _parse_strict_int(raw_end, "end", idx_e)
                if st_v < 0 or en_v < st_v:
                    raise ValueError(f"Entry #{idx_e}: invalid byte range start={st_v}, end={en_v}.")
                if isinstance(raw_mask, bool) or isinstance(raw_mask_bin, bool):
                    raise ValueError(f"Entry #{idx_e}: mask/mask_bin cannot be a boolean.")
                has_explicit_mask = (raw_mask is not None and str(raw_mask).strip() != "") or (
                    raw_mask_bin is not None and str(raw_mask_bin).strip() != ""
                )
                mk_v = norm_mask_bin(raw_mask, raw_mask_bin, default="" if has_explicit_mask else "11111111b")
                if not mk_v:
                    raise ValueError(f"Entry #{idx_e}: invalid mask={raw_mask!r} / mask_bin={raw_mask_bin!r}.")
            vh_s = norm_value_hex(raw_vh)
            if raw_vh is not None and str(raw_vh).strip() != "" and not vh_s:
                raise ValueError(f"Entry #{idx_e}: invalid non-hex value_hex={raw_vh!r} (refusing silent function-row delete).")
            ver = validate_versions_spec(str(raw.get("versions") or ""))
            target_keys.add((cid, addr, st_v, en_v, mk_v, vh_s, ver))

        with self._lock, _cross_process_file_lock(self.my_names_path.with_suffix(".tsv.lock")):
            current_rows = self._read_my_names_rows(raise_on_error=True)
            kept: list[dict[str, Any]] = []
            removed: list[dict[str, Any]] = []
            for r in current_rows:
                if self._row_key(r) in target_keys:
                    removed.append(r)
                else:
                    kept.append(r)
            file_exists = self.my_names_path.is_file()
            if removed:
                file_exists = self._write_my_names_rows(kept)
                self.reload()
        return {
            "ok": True,
            "cafd_id": cid,
            "file": str(self.my_names_path),
            "deleted_count": len(removed),
            "deleted": removed,
            "remaining_custom_entries": len(kept),
            "file_removed": (not file_exists) and bool(removed),
        }

    # ------------------------------------------------------------------
    # High-level enrichment for MCP tools
    # ------------------------------------------------------------------
    def enrich_caf_payload(self, caf_id: str, res: dict[str, Any]) -> dict[str, Any]:
        """Enriches `inspect_caf` (`datagroups`) or `decode_blocks` (`decoded_groups`) in-place before filtering."""
        if not isinstance(res, dict) or not res.get("ok"):
            return res
        eff_caf = caf_id or str(res.get("caf_id") or "")
        cid = extract_cafd_id(eff_caf)
        if not cid or not self.available:
            return res
        caf_ver = extract_cafd_version(eff_caf)

        tbl = self.get_table(cid)
        ecu_names = self.lookup_ecu_for_cafd(cid)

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
                    srules = opt.get("series_rules")
                    if srules:
                        sa_titles = self.annotate_rule_sa_titles(srules)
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
        self,
        caf_id: str,
        res: dict[str, Any],
        caf_structure: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Enriches `diff_ncd` (`diffs[]`) and `diff_fa_coding` (`diff_groups[]` / `diffs[]`) with OpenCAFDMap names."""
        if not isinstance(res, dict) or not res.get("ok"):
            return res
        eff_caf = caf_id or str(res.get("caf") or "")
        cid = extract_cafd_id(eff_caf)
        if not cid or not self.available:
            return res
        caf_ver = extract_cafd_version(eff_caf)
        tbl = self.get_table(cid)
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
            mh_pref = (f"0x{str(raw_mh).strip()}" if (raw_mh is not None and str(raw_mh).strip() and not str(raw_mh).strip().lower().startswith("0x")) else raw_mh)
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
            for v_key, o_key in (("value_a_hex", "option_a"), ("value_b_hex", "option_b"), ("before_hex", "before_option"), ("after_hex", "after_option")):
                vh = row.get(v_key)
                if vh and is_trimmed_option_name(row.get(o_key)):
                    vhit = tbl.resolve_value(addr, lhash, st_i, en_i, mk, str(vh), caf_version=caf_ver)
                    if vhit and vhit.name:
                        row[o_key] = vhit.name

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
                "ecu_names": self.lookup_ecu_for_cafd(cid),
                "mapped_diff_rows": mapped_rows,
            }
        return res

    def resolve_symbolic_patches(
        self,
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
        caf_ver = extract_cafd_version(eff_caf)
        tbl = self.get_table(cid) if cid and self.available else None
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
            p_mh_pref = (f"0x{str(raw_p_mh).strip()}" if (raw_p_mh is not None and str(raw_p_mh).strip() and not str(raw_p_mh).strip().lower().startswith("0x")) else raw_p_mh)
            p_mask_arg = p.get("mask") if (p.get("mask") is not None and str(p.get("mask")).strip() != "") else p_mh_pref
            req_fname = str(p.get("function_name") or "").strip()
            req_opt = str(p.get("option_name") or "").strip()
            has_val_hex = bool(str(p.get("value_hex") or "").strip())

            matched_rec: dict[str, Any] | None = None

            # 1. Resolve symbolic function_name -> coordinates when coords are missing
            if not has_coords and req_fname:
                cands = list(by_name.get(req_fname.lower(), []))
                if req_did:
                    cands = [c for c in cands if c["addr"] == req_did]
                # Deduplicate identical coordinates
                uniq: dict[tuple[str, int, int, str], dict[str, Any]] = {}
                for c in cands:
                    uniq[(c["addr"], c["start"], c["end"], c["mask_bin"])] = c
                cands = list(uniq.values())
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
                    p["did_hex"] = matched_rec["did_hex"]
                    p["start"] = matched_rec["start"]
                    p["end"] = matched_rec["end"]
                    p["mask"] = matched_rec["mask_bin"]
                    if matched_rec["index"] is not None:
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
                st_v = _parse_int_coord(p.get("start"))
                en_v = _parse_int_coord(p.get("end")) if has_end_val else st_v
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

    def enrich_fa_decode(self, res: dict[str, Any], sa_codes_hint: list[str] | None = None, typekey_hint: str = "", series_hint: str = "") -> dict[str, Any]:
        """Adds offline OpenCAFDMap SA option titles, typekey decode, and series-compatibility info to FA payloads."""
        if not self.available or not isinstance(res, dict):
            return res
        self._ensure_meta()
        sa_titles: dict[str, dict[str, str]] = {}
        codes_to_check: list[str] = list(sa_codes_hint or [])
        raw_std_fa = res.get("standard_fa")
        std_fa_sub: dict[str, Any] = raw_std_fa if isinstance(raw_std_fa, dict) else {}
        for src_obj in (res, std_fa_sub):
            for k in ("sa_codes", "salapa", "added_sa", "removed_sa", "sa_added", "sa_removed"):
                v = src_obj.get(k)
                if isinstance(v, list):
                    for item in v:
                        if isinstance(item, str):
                            codes_to_check.append(item)
                        elif isinstance(item, dict) and item.get("code"):
                            codes_to_check.append(str(item["code"]))
        for c in codes_to_check:
            info = self.lookup_sa(c)
            if info:
                sa_titles[info["code"]] = info

        tk_str = typekey_hint or str(res.get("type_key") or res.get("typeKey") or std_fa_sub.get("type_key") or std_fa_sub.get("typeKey") or "")
        tk_info = self.lookup_typekey(tk_str) if tk_str else None
        self._ensure_meta()
        ser_candidates = [
            series_hint,
            tk_info.get("main_series") if tk_info else "",
            res.get("main_series"),
            res.get("series"),
            std_fa_sub.get("series"),
        ]
        ser_str = ""
        with self._lock:
            for cand in ser_candidates:
                resolved_ser = self._resolve_series_table_key_locked(str(cand or ""))
                if resolved_ser:
                    ser_str = resolved_ser
                    break
        if not ser_str:
            ser_str = next((str(c).strip().upper() for c in ser_candidates if str(c or "").strip()), "")
        unrecognized_for_series: list[str] = []
        compat_codes = list(sa_codes_hint) if sa_codes_hint else list(codes_to_check)
        if ser_str and compat_codes:
            for c in compat_codes:
                ok_ser = self.check_code_for_series(ser_str, c, kind="SA")
                if ok_ser is False:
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
        if offline_meta:
            res["opencafdmap_fa"] = offline_meta
        return res

    def summary(self) -> dict[str, Any]:
        """Returns lightweight health/inventory statistics for `bridge_doctor` and MCP resources."""
        if not self.available:
            return {"available": False, "root_dir": str(self.root_dir)}
        self._ensure_meta()
        bmw_dir = self.root_dir / "untrimmed" / "bmw"
        tr_dir = self.root_dir / "untrimmed" / "transferred"
        names_dir = self.root_dir / "names"
        ver_dir = names_dir / "versioned"
        bmw_cnt = len(list(bmw_dir.glob("*.tsv.gz"))) if bmw_dir.is_dir() else 0
        tr_cnt = len(list(tr_dir.glob("*.tsv.gz"))) if tr_dir.is_dir() else 0
        names_cnt = len(list(names_dir.rglob("*.tsv"))) if names_dir.is_dir() else 0
        ver_cnt = len(list(ver_dir.glob("*.tsv"))) if ver_dir.is_dir() else 0
        custom_cnt = len(self._read_my_names_rows())
        cs_xml_cnt = len(list(self.cheatsheets_dir.glob("*.xml"))) if (self.cheatsheets_dir and self.cheatsheets_dir.is_dir()) else 0
        return {
            "available": True,
            "root_dir": str(self.root_dir),
            "bmw_untrimmed_cafds": bmw_cnt,
            "transferred_cafds": tr_cnt,
            "community_tsv_files": names_cnt,
            "versioned_tsv_files": ver_cnt,
            "custom_names_count": custom_cnt,
            "cheatsheet_xml_files": cs_xml_cnt,
            "sa_titles_count": len(self._sa_codes),
            "typekeys_count": len(self._typekeys),
            "ecu_cafd_mappings": len(self._ecu_by_cafd),
            "series_fa_tables": len(self._series_codes),
        }
