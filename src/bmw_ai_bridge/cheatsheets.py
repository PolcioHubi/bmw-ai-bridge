from __future__ import annotations

import hashlib
import re
import threading
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .cafd_norm import (
    extract_cafd_id as extract_cafd_prefix,
    normalize_did,
    normalize_hex_bytes,
    parse_bitmask,
    parse_strict_int,
)
from .file_io import (
    atomic_write_xml,
    cross_process_file_lock as _cheatsheet_file_lock,
    resolve_safe_child_path,
    xml_local_tag as _local_tag,
)
from .mcp_helpers import safe_filename_slug
from .presets import normalize_chassis_code

_MAX_CHEATSHEET_BYTES = 15 * 1024 * 1024  # 15 MB safety ceiling per XML file
_HEX_BYTE_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{2})$")
_CODING23_GROUP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


def _is_word_memory_layout(raw: Any) -> bool:
    return "WORD" in str(raw or "").strip().upper()


def _is_coding23_group_id(raw: str) -> bool:
    return bool(raw and _CODING23_GROUP_ID_RE.fullmatch(raw.strip()))


def normalize_did_hex(raw: str) -> str:
    """Normalizes E-Sys XML group/DID id (e.g. '3020', '0x3020') to canonical '0x3020'."""
    return normalize_did(raw, with_prefix=True, strict=True)


def _normalize_hex_bytes(raw: str) -> str:
    """Normalizes hex byte strings ('01', '0x00, 0x01', '00, 01', '0xAABB') to uppercase even-length hex, or '' if invalid."""
    return normalize_hex_bytes(raw, strict_even=True)


def parse_function_value(raw_val: str, *, byte_len: int | None = None) -> tuple[str, str]:
    """Classifies a cheat-sheet <function> value into (value_hex, option_name).

    Supports:
      - `werte=01`, `werte=00, 01`, `0x32`, `0x00, 0x01` -> value_hex
      - `00, 01`, `01 02` (comma/space-separated 2-digit hex bytes) -> value_hex
      - single 2-digit hex byte (`01`, `32`, `FF`) or exact byte_len*2 hex string -> value_hex
      - symbolic option names (`aktiv`, `nicht_aktiv`, `kein_ld`, etc.) -> option_name
    """
    s = (raw_val or "").strip()
    if not s:
        return "", ""

    # Explicit werte=... / hex=... prefix (common in E-Sys / Launcher cheat sheets)
    m_werte = re.match(r"^(?:werte|wert|hex)\s*[:=]\s*(.+)$", s, flags=re.IGNORECASE)
    if m_werte:
        inner = m_werte.group(1).strip()
        toks = [t for t in re.split(r"[\s,;]+", inner) if t]
        if toks and all(_HEX_BYTE_RE.fullmatch(t) for t in toks):
            return "".join(_HEX_BYTE_RE.fullmatch(t).group(1).upper() for t in toks), ""  # type: ignore[union-attr]
        cleaned = inner.lower().removeprefix("0x").replace(" ", "")
        if cleaned and len(cleaned) % 2 == 0 and re.fullmatch(r"[0-9a-f]+", cleaned):
            return cleaned.upper(), ""
        # Invalid explicit hex=/werte= syntax must NOT silently fall back to symbolic option_name (#636)
        return "", ""

    # Explicit 0x... hex literal(s)
    if re.search(r"(?:^|[\s,;])0[xX][0-9a-fA-F]+", s):
        toks = [t for t in re.split(r"[\s,;]+", s) if t]
        if toks and all(re.fullmatch(r"0[xX][0-9a-fA-F]+", t) for t in toks):
            parts: list[str] = []
            for t in toks:
                hx = t[2:].upper()
                if len(hx) % 2 == 1:
                    hx = "0" + hx
                parts.append(hx)
            return "".join(parts), ""

    # Multi-byte comma/space-separated hex bytes (e.g. "00, 01", "01 02 FF")
    if re.search(r"[\s,;]", s):
        toks = [t for t in re.split(r"[\s,;]+", s) if t]
        if len(toks) >= 2 and all(_HEX_BYTE_RE.fullmatch(t) for t in toks):
            return "".join(_HEX_BYTE_RE.fullmatch(t).group(1).upper() for t in toks), ""  # type: ignore[union-attr]
        return "", s

    # Single token: 2-digit hex byte (e.g. "00", "01", "32", "FF")
    if re.fullmatch(r"[0-9a-fA-F]{2}", s):
        return s.upper(), ""

    # Single multi-byte hex token ONLY if it matches the known byte_len from start..end
    if byte_len is not None and byte_len > 1 and len(s) == byte_len * 2 and re.fullmatch(r"[0-9a-fA-F]+", s):
        return s.upper(), ""

    # Otherwise treat as symbolic FDL option name (e.g. "aktiv", "nicht_aktiv", "kein_ld")
    return "", s


@dataclass
class CheatsheetPatch:
    did_hex: str
    start: int | None = None
    end: int | None = None
    mask_bin: str = ""
    mask_int: int | None = None
    function_name: str = ""
    value_hex: str = ""
    option_name: str = ""
    raw_value: str = ""
    memory_layout: str = ""

    def to_worker_dict(self) -> dict[str, Any]:
        """Produces a patch payload compatible with EsysPsdzWorker `patch_ncd` (trimmed & untrimmed CAFD)."""
        d: dict[str, Any] = {}
        if self.did_hex:
            d["did_hex"] = self.did_hex
        if self.function_name:
            d["function_name"] = self.function_name
        if self.start is not None:
            d["start"] = self.start
            if self.end is not None:
                d["end"] = self.end
            if self.mask_bin:
                d["mask"] = f"{self.mask_bin}b"
            elif self.mask_int is not None:
                d["mask"] = self.mask_int
            # Allow bit-coordinate matching when installed PSdZData CAFD is trimmed (dotted '.' names)
            if self.function_name:
                d["allow_trimmed_coord_fallback"] = True
        if self.memory_layout:
            d["memory_layout"] = self.memory_layout
        if self.value_hex:
            d["value_hex"] = self.value_hex
        elif self.option_name:
            d["option_name"] = self.option_name
        return d

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "did_hex": self.did_hex,
            "start": self.start,
            "end": self.end,
            "mask": f"{self.mask_bin}b" if self.mask_bin else None,
            "function_name": self.function_name or None,
            "value_hex": self.value_hex or None,
            "option_name": self.option_name or None,
            "trimmed_cafd_ready": bool(self.did_hex and self.start is not None and self.value_hex),
        }


@dataclass
class CheatsheetEntry:
    cheat_id: str
    source_file: str
    cafd_id: str
    ecu_name: str
    description: str
    author: str = ""
    series: list[str] = field(default_factory=list)
    patches: list[CheatsheetPatch] = field(default_factory=list)
    incomplete: bool = False
    skipped_functions: int = 0
    cafd_version: str = ""

    @property
    def trimmed_cafd_ready(self) -> bool:
        return (not self.incomplete) and bool(self.patches) and all(
            bool(p.did_hex and p.start is not None and p.value_hex) for p in self.patches
        )

    def to_summary_dict(self, *, include_patches: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "cheat_id": self.cheat_id,
            "source_file": self.source_file,
            "cafd_id": self.cafd_id,
            **({"cafd_version": self.cafd_version} if self.cafd_version else {}),
            "ecu_name": self.ecu_name,
            "description": self.description,
            "author": self.author,
            "series": self.series,
            "patch_count": len(self.patches),
            "trimmed_cafd_ready": self.trimmed_cafd_ready,
            "incomplete": self.incomplete,
            "skipped_functions": self.skipped_functions,
        }
        if include_patches:
            out["patches"] = [p.to_summary_dict() for p in self.patches]
        return out


def _extract_cafd_version(raw: str | None) -> str:
    """Extracts normalized 3x3-digit CAFD version triplet (e.g. '9_9_9' -> '009_009_009', '062_010_112') (#317, #629)."""
    from .cafd_norm import extract_cafd_version_str

    s = str(raw or "").strip()
    if not s:
        return ""
    anchored = extract_cafd_version_str(s)
    if anchored:
        return anchored
    # Only accept a standalone version triplet (never an I-Step/date prefix embedded in a larger path)
    m = re.fullmatch(r"(\d{1,3})[_.-](\d{1,3})[_.-](\d{1,3})", s)
    if m:
        ma, su, pa = int(m.group(1)), int(m.group(2)), int(m.group(3))
        if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
            return f"{ma:03d}_{su:03d}_{pa:03d}"
    return ""


def _build_patch_signature(patches: list[CheatsheetPatch]) -> str:
    """Canonical patch list signature shared by XML parsing, save round-trip verification, and delete lookup."""
    return "|".join(
        f"{p.did_hex}:{p.start}:{p.end}:{p.mask_bin}:{p.function_name}:{p.raw_value}"
        for p in patches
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
                    did_hex = normalize_did_hex(raw_gid)
                    if not did_hex and g_kind == "coding23" and _is_coding23_group_id(raw_gid):
                        did_hex = raw_gid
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


def _parse_int_attr(raw: str | None) -> int | None:
    if raw is None:
        return None
    s = raw.strip()
    if not s:
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s, 10)
    except ValueError:
        return None


def _split_series(raw: str) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    for tok in re.split(r"[\s,;/|]+", raw.strip().upper()):
        if tok and tok not in out:
            out.append(tok)
    return out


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
        unit_span is not None and mask_bin and len(mask_bin) == 16 and unit_span == 1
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


class CheatsheetCatalog:
    """Loads and searches BMW E-Sys XML cheat sheets from `cheatsheets_dir` (e.g. `data/cheatsheets/*.xml`)."""

    def __init__(self, cheatsheets_dir: Path) -> None:
        self.cheatsheets_dir = cheatsheets_dir
        self._lock = threading.RLock()

    def load_all(self) -> tuple[list[CheatsheetEntry], list[dict[str, Any]], list[str]]:
        if not self.cheatsheets_dir.exists() or not self.cheatsheets_dir.is_dir():
            return [], [], []
        all_entries: list[CheatsheetEntry] = []
        file_stats: list[dict[str, Any]] = []
        all_warnings: list[str] = []
        for xml_p in sorted(self.cheatsheets_dir.glob("*.xml"), key=lambda p: p.name.lower()):
            entries, warns = parse_cheatsheet_xml(xml_p)
            all_entries.extend(entries)
            all_warnings.extend(warns)
            file_stats.append({
                "file": xml_p.name,
                "path": str(xml_p),
                "entries": len(entries),
                "warnings": len(warns),
            })
        return all_entries, file_stats, all_warnings

    def search(
        self,
        *,
        query: str = "",
        caf_id: str = "",
        series: str = "",
        ecu: str = "",
        author: str = "",
        limit: int = 50,
        include_files: bool = True,
        include_patches: bool = True,
    ) -> dict[str, Any]:
        entries, files, warnings = self.load_all()
        caf_prefix = ""
        caf_ver_filter = ""
        if caf_id and str(caf_id).strip():
            caf_prefix = extract_cafd_prefix(caf_id)
            caf_ver_filter = _extract_cafd_version(caf_id)
            if not caf_prefix:
                return {
                    "ok": False,
                    "error": f"Invalid caf_id filter '{caf_id}': expected 8-hex CAFD identifier.",
                    "total_entries": len(entries),
                    "matched_count": 0,
                    "returned_count": 0,
                    "entries": [],
                }
        ser_u = (series or "").strip().upper()
        ecu_u = (ecu or "").strip().upper()
        auth_l = (author or "").strip().lower()
        q_tokens = [t for t in re.split(r"\s+", (query or "").strip().lower()) if t]
        available_authors = sorted({e.author for e in entries if e.author}, key=str.lower)

        matched: list[CheatsheetEntry] = []
        for e in entries:
            if caf_prefix and e.cafd_id.upper() != caf_prefix:
                continue
            # Honor CAFD version filter when both query and cheatsheet specify a version triplet (#317)
            if caf_ver_filter and e.cafd_version and e.cafd_version != caf_ver_filter:
                continue
            if ser_u:
                # Match exact or normalized series prefix (e.g. "F48" matches "F048" or "F48", "F056" matches "F56")
                ser_norm = normalize_chassis_code(ser_u)
                e_norms = {normalize_chassis_code(s) for s in e.series}
                if ser_u not in e.series and ser_norm not in e_norms:
                    continue
            if ecu_u and ecu_u not in (e.ecu_name or "").upper():
                continue
            if auth_l and auth_l not in (e.author or "").lower():
                continue
            if q_tokens:
                hay = " ".join([
                    e.cheat_id,
                    e.description,
                    e.ecu_name,
                    e.cafd_id,
                    e.author,
                    " ".join(e.series),
                    " ".join(p.function_name for p in e.patches if p.function_name),
                    " ".join(p.did_hex for p in e.patches if p.did_hex),
                ]).lower()
                if not all(tok in hay for tok in q_tokens):
                    continue
            matched.append(e)

        cap = max(1, min(int(limit or 50), 200))
        out: dict[str, Any] = {
            "ok": True,
            "cheatsheets_dir": str(self.cheatsheets_dir),
            "files_count": len(files),
            "available_authors": available_authors,
            "total_entries": len(entries),
            "matched_count": len(matched),
            "entries": [e.to_summary_dict(include_patches=include_patches) for e in matched[:cap]],
            "truncated": len(matched) > cap,
            "warnings": warnings,
        }
        if include_files:
            out["files"] = files
        return out

    def get(self, cheat_id: str) -> CheatsheetEntry | None:
        cid = (cheat_id or "").strip().lower()
        if not cid:
            return None
        entries, _, _ = self.load_all()
        for e in entries:
            if e.cheat_id.lower() == cid:
                return e
        return None

    def _resolve_safe_xml_path(self, filename: str) -> Path:
        raw = (filename or "ai_custom.xml").strip() or "ai_custom.xml"
        # Reject path traversal, subdirectories, drive letters, and NTFS ADS before slugging
        resolve_safe_child_path(self.cheatsheets_dir, raw, ensure_dir=True, label="cheatsheet")
        stem = safe_filename_slug(Path(raw).stem, max_len=64)
        if not stem or re.fullmatch(r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9\u00b9\u00b2\u00b3])", stem, re.IGNORECASE):
            raise ValueError(f"Invalid or reserved Windows device cheatsheet filename '{filename}'.")
        return resolve_safe_child_path(self.cheatsheets_dir, f"{stem}.xml", ensure_dir=True, label="cheatsheet")

    def save_entry(
        self,
        *,
        caf_id: str,
        description: str,
        patches: list[dict[str, Any]],
        ecu_name: str = "",
        series: str | list[str] = "",
        author: str = "AI-Bridge",
        filename: str = "ai_custom.xml",
        overwrite: bool = False,
        mode: str = "append",
    ) -> dict[str, Any]:
        """Creates or updates a standard E-Sys Launcher / BimmerUtility XML cheat code entry in `cheatsheets_dir`.

        `mode`:
          - `'append'` (default): appends new `<code>` to existing XML file (errors on duplicate description unless `overwrite=True`)
          - `'overwrite_entry'`: replaces an existing `<code>` with the same description in that `<cafd>`
          - `'overwrite_file'`: creates a brand-new XML file replacing any previous contents
        """
        eff_mode = (mode or "append").strip().lower()
        if eff_mode not in ("append", "overwrite_entry", "overwrite_file"):
            raise ValueError(f"Invalid cheatsheet_mode '{mode}'. Valid: 'append', 'overwrite_entry', 'overwrite_file'.")
        if overwrite and eff_mode == "append":
            eff_mode = "overwrite_entry"

        cafd_hex = extract_cafd_prefix(caf_id)
        cafd_ver = _extract_cafd_version(caf_id)
        if not cafd_hex:
            raise ValueError(
                f"Invalid caf_id '{caf_id}': must contain an 8-character hex CAFD ID (e.g. '000017BE' or 'cafd_000017be.caf.085_010_028')."
            )
        # Preserve explicit CAFD version triplet in XML <cafd id="..."> when provided (#627)
        cafd_xml_id = f"{cafd_hex}.{cafd_ver}" if cafd_ver else cafd_hex
        desc_clean = (description or "").strip()
        if not desc_clean:
            raise ValueError("cheatsheet_description is required and cannot be empty.")
        if not patches or not isinstance(patches, list):
            raise ValueError("patches must be a non-empty list of parameter patch objects.")

        # Validate & normalize every patch before touching disk
        norm_patches: list[tuple[str, bool, dict[str, str], str]] = []  # (group_id, is_c23_non_hex, fn_attrs, text_value)
        for idx, raw_p in enumerate(patches):
            if not isinstance(raw_p, dict):
                raise ValueError(f"Patch #{idx} must be a JSON object.")
            did_raw = str(raw_p.get("did_hex") or raw_p.get("group") or raw_p.get("did") or "").strip()
            did_norm = normalize_did_hex(did_raw)
            is_c23_non_hex = False
            if did_norm:
                group_id = did_norm.removeprefix("0x").upper()
            elif _is_coding23_group_id(did_raw):
                group_id = did_raw
                is_c23_non_hex = True
            else:
                raise ValueError(f"Patch #{idx} requires a valid hex did_hex/group (e.g. '3020' or '0x3020').")

            start_val = raw_p.get("start")
            end_val = raw_p.get("end")
            start_int: int | None = None
            end_int: int | None = None
            if start_val is not None and str(start_val).strip() != "":
                if is_c23_non_hex:
                    raise ValueError(f"Patch #{idx}: non-hex group id '{did_raw}' is only valid for Coding 2/3 symbolic patches (without byte start/end offsets).")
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
            is_word_patch = _is_word_memory_layout(raw_p.get("memory_layout"))
            if mask_val_obj is not None:
                if isinstance(mask_val_obj, bool):
                    raise ValueError(f"Patch #{idx}: mask cannot be a bool.")
                mask_bin, mask_int = parse_bitmask(mask_raw)
                if mask_int is None or mask_int <= 0 or not mask_bin:
                    raise ValueError(f"Patch #{idx}: invalid or zero bitmask '{mask_raw}' (expected non-zero mask e.g. '00000001b', '11111111b', or '0x01').")
                if not is_word_patch and start_int is not None and end_int is not None and end_int == start_int and len(mask_bin) == 16:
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
            is_c23_patch = str(raw_p.get("coding_schema") or "").strip().lower() == "coding23"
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
                    raise ValueError(f"Patch #{idx}: invalid value_hex '{val_hex_raw}' (expected even-length hex bytes like '01', '00, 01', or '0x00, 0x01').")
                if start_int is not None and end_int is not None:
                    exp_bytes = (end_int - start_int + 1) * unit_bytes_s
                    act_bytes = len(cleaned_hex) // 2
                    if act_bytes > exp_bytes:
                        raise ValueError(f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) exceeds coordinate span {start_int}..{end_int} ({exp_bytes} byte(s)).")
                    if mask_int is not None and mask_int > 0:
                        full_span = (1 << (exp_bytes * 8)) - 1
                        unit_max_mask = (1 << (unit_bytes_s * 8)) - 1
                        is_per_unit_mask = (end_int - start_int + 1) > 1 and mask_int <= unit_max_mask and len(mask_bin) <= (unit_bytes_s * 8)
                        is_multi_full = (end_int - start_int + 1) > 1 and mask_int == full_span
                        if is_multi_full:
                            if act_bytes != exp_bytes:
                                raise ValueError(f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) must match full multi-unit span {exp_bytes} byte(s).")
                        elif is_per_unit_mask:
                            if act_bytes != exp_bytes:
                                raise ValueError(f"Patch #{idx}: value_hex '{val_hex_raw}' ({act_bytes} byte(s)) must match full multi-unit span {exp_bytes} byte(s) for per-unit mask {mask_bin}b.")
                            shift = (mask_int & -mask_int).bit_length() - 1
                            step_chars = unit_bytes_s * 2
                            for u_i in range(0, len(cleaned_hex), step_chars):
                                uv = int(cleaned_hex[u_i : u_i + step_chars], 16)
                                if is_c23_patch:
                                    if (uv & ~mask_int) != 0:
                                        raise ValueError(f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) in value_hex '{val_hex_raw}' sets bit(s) outside Coding 2/3 mask {mask_bin}b.")
                                elif ((uv << shift) & ~mask_int) != 0:
                                    raise ValueError(f"Patch #{idx}: unit #{u_i // step_chars} (0x{uv:X}) in value_hex '{val_hex_raw}' sets bit(s) outside mask {mask_bin}b.")
                        elif is_c23_patch:
                            if act_bytes != exp_bytes:
                                raise ValueError(f"Patch #{idx}: Coding 2/3 value_hex '{val_hex_raw}' ({act_bytes} byte(s)) requires exact {exp_bytes} byte(s) for span {start_int}..{end_int}.")
                            iv = int(cleaned_hex, 16)
                            is_c23_bool_one = exp_bytes == 1 and c23_data_type == "boolean" and iv in (0, 1)
                            if not is_c23_bool_one and (iv & ~mask_int) != 0:
                                raise ValueError(f"Patch #{idx}: value_hex 0x{cleaned_hex.upper()} sets bit(s) outside Coding 2/3 mask {mask_bin}b.")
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

        target_path = self._resolve_safe_xml_path(filename)
        series_list = _split_series(",".join(series) if isinstance(series, list) else str(series or ""))
        ecu_clean = (ecu_name or "").strip()
        author_clean = (author or "AI-Bridge").strip() or "AI-Bridge"

        # Serialize full read-modify-write-verify cycle under thread + cross-process lock (#149)
        with self._lock, _cheatsheet_file_lock(target_path.with_suffix(".xml.lock")):
            prev_file_bytes: bytes | None = target_path.read_bytes() if target_path.exists() else None
            # Load existing XML tree or create a fresh <FDL> document
            if target_path.exists() and eff_mode != "overwrite_file":
                try:
                    tree = ET.parse(target_path)
                    root = tree.getroot()
                except ET.ParseError as exc:
                    raise ValueError(f"Existing cheatsheet XML '{target_path.name}' is malformed and cannot be edited: {exc}") from exc
            else:
                root = ET.Element("FDL")
                tree = ET.ElementTree(root)

            # Collect ALL <cafd id="..."> nodes matching BOTH cafd_id AND cafd_version (#314, #628)
            matching_cafd_els: list[ET.Element] = []
            for el in root.iter():
                if _local_tag(el.tag) == "cafd":
                    el_attrs_l = {k.lower(): v for k, v in el.attrib.items()}
                    raw_existing_cid = el_attrs_l.get("id", "") or el_attrs_l.get("cafd", "")
                    cid_existing = extract_cafd_prefix(raw_existing_cid)
                    ver_existing = _extract_cafd_version(raw_existing_cid)
                    if cid_existing == cafd_hex and ver_existing == cafd_ver:
                        matching_cafd_els.append(el)

            # Check for duplicate description across ALL matching <cafd> blocks (including containers like <codes>, #314, #637)
            cafd_el: ET.Element | None = None
            existing_code_parent: ET.Element | None = None
            existing_code_el: ET.Element | None = None
            for cand_cafd in matching_cafd_els:
                for par_el, child in _iter_direct_codes_under_cafd(cand_cafd):
                    ch_attrs_l = {k.lower(): v for k, v in child.attrib.items()}
                    c_desc = (ch_attrs_l.get("description") or ch_attrs_l.get("name") or ch_attrs_l.get("title") or "").strip()
                    if c_desc.lower() == desc_clean.lower():
                        cafd_el = cand_cafd
                        existing_code_parent = par_el
                        existing_code_el = child
                        break
                if existing_code_el is not None:
                    break
            if cafd_el is None and matching_cafd_els:
                cafd_el = matching_cafd_els[0]

            if cafd_el is None:
                # If existing root is itself a <cafd> for another ID/version, wrap it in <FDL> instead of nesting <cafd> inside <cafd> (#638)
                if _local_tag(root.tag) == "cafd":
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
                cafd_el = ET.SubElement(root, "cafd", cafd_attrs)
            else:
                if ecu_clean and not cafd_el.attrib.get("name"):
                    cafd_el.set("name", ecu_clean)
                # Do NOT widen parent <cafd series="..."> when appending a new <code> (prevents widening older siblings, #313)

            if existing_code_el is not None:
                if eff_mode != "overwrite_entry":
                    raise FileExistsError(
                        f"A cheat code with description '{desc_clean}' already exists for CAFD {cafd_xml_id} in '{target_path.name}'. "
                        "Pass cheatsheet_overwrite=True (or cheatsheet_mode='overwrite_entry'|'overwrite_file') to replace it."
                    )
                if existing_code_parent is not None:
                    existing_code_parent.remove(existing_code_el)

            # Build <code description="..."> grouped by DID <group id="...">
            code_attrs: dict[str, str] = {"description": desc_clean}
            if ecu_clean and ecu_clean != (cafd_el.attrib.get("name") or "").strip():
                # Preserve caller's explicit ecu_name when appending to a <cafd> with a different name (#639)
                code_attrs["ecu"] = ecu_clean
            if author_clean and author_clean != cafd_el.attrib.get("author", ""):
                code_attrs["author"] = author_clean
            if series_list:
                code_attrs["series"] = ",".join(series_list)
            code_el = ET.SubElement(cafd_el, "code", code_attrs)
            groups_by_id: dict[str, ET.Element] = {}
            grouped_patches_by_id: dict[str, list[tuple[str, bool, dict[str, str], str]]] = {}
            for group_id, is_c23_non_hex, fn_attrs, text_val in norm_patches:
                grp_el = groups_by_id.get(group_id)
                if grp_el is None:
                    grp_attrs = {"id": group_id}
                    if is_c23_non_hex:
                        grp_attrs["kind"] = "coding23"
                    grp_el = ET.SubElement(code_el, "group", grp_attrs)
                    groups_by_id[group_id] = grp_el
                    grouped_patches_by_id[group_id] = []
                fn_el = ET.SubElement(grp_el, "function", fn_attrs)
                fn_el.text = text_val
                grouped_patches_by_id[group_id].append((group_id, is_c23_non_hex, fn_attrs, text_val))

            # Atomic write with pre-replace size + XML parse validation (#150) and rollback on round-trip failure (#638)
            atomic_write_xml(
                target_path,
                tree,
                max_bytes=_MAX_CHEATSHEET_BYTES,
                verify_parse=True,
                indent_space="  ",
            )

            # Build exact expected patch signature in the grouped DID XML write order (#151)
            expected_sig_parts: list[str] = []
            for grp_patches in grouped_patches_by_id.values():
                for grp_id_s, is_c23_s, f_attrs_s, txt_v_s in grp_patches:
                    d_h = grp_id_s if is_c23_s else normalize_did_hex(grp_id_s)
                    st_s = f_attrs_s.get("start")
                    en_s = f_attrs_s.get("end")
                    mk_s = parse_bitmask(f_attrs_s.get("mask", ""))[0]
                    fn_s = f_attrs_s.get("comment", "")
                    expected_sig_parts.append(f"{d_h}:{st_s}:{en_s}:{mk_s}:{fn_s}:{txt_v_s}")
            expected_patch_sig = "|".join(expected_sig_parts)

            # Round-trip re-parse so we return the exact canonical cheat_id and verified metadata
            parsed_entries, parse_warns = parse_cheatsheet_xml(target_path)
            created_entry: CheatsheetEntry | None = None
            for e in reversed(parsed_entries):
                if (
                    e.cafd_id == cafd_hex
                    and e.cafd_version == cafd_ver
                    and e.description.lower() == desc_clean.lower()
                    and not e.incomplete
                    and _build_patch_signature(e.patches) == expected_patch_sig
                ):
                    created_entry = e
                    break
            if created_entry is None:
                # Roll back file on disk if round-trip verification failed (#638)
                if prev_file_bytes is not None:
                    target_path.write_bytes(prev_file_bytes)
                else:
                    target_path.unlink(missing_ok=True)
                raise RuntimeError(f"Saved XML to '{target_path.name}', but round-trip verification failed (missing, incomplete, or mismatched patch signature; reverted).")

            ET.indent(code_el, space="  ")
            xml_snippet = ET.tostring(code_el, encoding="unicode")
        return {
            "ok": True,
            "action": "overwritten_file" if eff_mode == "overwrite_file" else ("updated" if existing_code_el is not None else "created"),
            "mode": eff_mode,
            "file": target_path.name,
            "path": str(target_path),
            "cheat_id": created_entry.cheat_id,
            "entry": created_entry.to_summary_dict(include_patches=True),
            "xml_snippet": xml_snippet,
            "warnings": parse_warns,
        }

    def delete_entry(self, cheat_id: str) -> dict[str, Any]:
        """Removes the exact cheat code XML element matching `cheat_id` from its file in `cheatsheets_dir` (atomically)."""
        with self._lock:
            target_entry = self.get(cheat_id)
            if target_entry is None:
                raise KeyError(f"Unknown cheat_id '{cheat_id}'.")
            xml_path = resolve_safe_child_path(
                self.cheatsheets_dir,
                target_entry.source_file or "",
                label="cheatsheet",
            )
            if not xml_path.exists():
                raise FileNotFoundError(f"Cheatsheet file '{xml_path.name}' not found.")

            with _cheatsheet_file_lock(xml_path.with_suffix(".xml.lock")):
                return self._delete_entry_locked(xml_path, target_entry, cheat_id)

    def _delete_entry_locked(self, xml_path: Path, target_entry: CheatsheetEntry, cheat_id: str) -> dict[str, Any]:

        tree = ET.parse(xml_path)
        root = tree.getroot()
        parent_map = {child: parent for parent in root.iter() for child in parent}
        file_slug = safe_filename_slug(xml_path.stem, max_len=32).lower()
        removed = False

        for (
            cafd_el,
            code_el,
            _cafd_id,
            _cafd_version,
            _ecu_name,
            _desc,
            _author,
            _series,
            _patches,
            _skipped,
            cur_id,
        ) in _iter_cheatsheet_code_nodes(root, xml_path.name, file_slug):
            if cur_id.lower() == target_entry.cheat_id.lower():
                code_parent = parent_map.get(code_el)
                if code_parent is not None:
                    code_parent.remove(code_el)
                    removed = True
                    # Prune empty <cafd> container if no <code> elements remain inside it
                    if not any(_local_tag(c.tag) == "code" for c in cafd_el.iter()):
                        cafd_parent = parent_map.get(cafd_el)
                        if cafd_parent is not None:
                            cafd_parent.remove(cafd_el)
                break
        if not removed:
            raise KeyError(f"Could not locate XML element for cheat_id '{cheat_id}' in '{xml_path.name}'.")

        remaining = sum(1 for el in root.iter() if _local_tag(el.tag) == "code")
        if remaining == 0:
            xml_path.unlink(missing_ok=True)
            return {
                "ok": True,
                "action": "deleted",
                "deleted_cheat_id": target_entry.cheat_id,
                "file": xml_path.name,
                "path": str(xml_path),
                "remaining_entries_in_file": 0,
                "file_removed": not xml_path.exists(),
            }

        atomic_write_xml(
            xml_path,
            tree,
            max_bytes=_MAX_CHEATSHEET_BYTES,
            verify_parse=True,
            indent_space="  ",
        )
        return {
            "ok": True,
            "action": "deleted",
            "deleted_cheat_id": target_entry.cheat_id,
            "file": xml_path.name,
            "path": str(xml_path),
            "remaining_entries_in_file": remaining,
            "file_removed": False,
        }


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
        fn_name = str(d.get("function_name") or "").strip()
        if fn_name == ".":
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
            f_trimmed = (not f_name) or (f_name == ".")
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
        if m_name and m_name != "." and not req_fn:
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
