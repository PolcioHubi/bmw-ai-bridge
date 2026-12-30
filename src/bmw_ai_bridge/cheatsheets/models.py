from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

from ..cafd_norm import (
    extract_cafd_id as extract_cafd_prefix,
    extract_cafd_version_str,
    normalize_did,
    normalize_hex_bytes,
    parse_bitmask,
)

_MAX_CHEATSHEET_BYTES = 15 * 1024 * 1024  # 15 MB safety ceiling per XML file
_HEX_BYTE_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]{2})$")
_CODING23_GROUP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")


def _is_word_memory_layout(raw: Any) -> bool:
    return "WORD" in str(raw or "").strip().upper()


def _is_coding23_group_id(raw: str) -> bool:
    return bool(raw and _CODING23_GROUP_ID_RE.fullmatch(raw.strip()))


def normalize_did_hex(raw: Any) -> str:
    """Normalizes E-Sys XML group/DID id (e.g. '3020', '0x3020', 4096 -> '0x1000') to canonical '0x3020'."""
    return normalize_did(raw, with_prefix=True, strict=True)


def _normalize_hex_bytes(raw: Any) -> str:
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
    function_id: str = ""

    def to_worker_dict(self) -> dict[str, Any]:
        """Produces a patch payload compatible with EsysPsdzWorker `patch_ncd` (trimmed & untrimmed CAFD)."""
        d: dict[str, Any] = {}
        if self.did_hex:
            d["did_hex"] = self.did_hex
        if self.function_name:
            d["function_name"] = self.function_name
        if self.function_id:
            d["function_id"] = self.function_id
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
            **({"function_id": self.function_id} if self.function_id else {}),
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
    undo_of: str = ""  # content key of the primary entry this UNDO was generated for
    undo_state: str = ""  # "" (not an UNDO of a listed entry) | "current" | "unverified" | "stale"

    @property
    def content_key(self) -> str:
        return cheatsheet_content_key(self.cafd_id, self.cafd_version, self.description, _build_patch_signature(self.patches))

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
        if self.undo_state:
            out["undo_state"] = self.undo_state
            if self.undo_state != "current":
                out["undo_note"] = _UNDO_STATE_NOTES[self.undo_state]
        if include_patches:
            out["patches"] = [p.to_summary_dict() for p in self.patches]
        return out


def _extract_cafd_version(raw: str | None) -> str:
    """Extracts normalized 3x3-digit CAFD version triplet (e.g. '9_9_9' -> '009_009_009', '062_010_112') (#317, #629)."""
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
        f"{p.did_hex}:{p.start}:{p.end}:{p.mask_bin}:{p.function_name}:{p.raw_value}" + (f":id={p.function_id}" if p.function_id else "")
        for p in patches
    )


UNDO_DESCRIPTION_PREFIX = "[UNDO] "
UNDO_OF_ATTR = "undo_of"
UNDO_UNPAIRED = "unpaired"
_UNDO_STATE_NOTES: dict[str, str] = {
    "stale": "Not the UNDO of the current entry: the entry it was made for was replaced, deleted or never paired.",
    "unverified": "Older entry without a pairing key; only its name and coordinates match the current entry.",
}


def cheatsheet_content_key(cafd_id: str, cafd_version: str, description: str, patch_signature: str) -> str:
    """Identifies one exact content version of an entry, so an UNDO stops matching once its primary entry changes."""
    src = "|".join((cafd_id.upper(), cafd_version, description.strip().lower(), patch_signature))
    return hashlib.sha256(src.encode("utf-8")).hexdigest()[:16]


def _patch_coordinates(patches: list[CheatsheetPatch]) -> frozenset[tuple[Any, ...]]:
    """Coordinates touched by an entry, without values and names (an UNDO may carry other labels than its primary)."""
    return frozenset(
        (p.did_hex.upper(), p.start, p.end, p.mask_bin if "0" in p.mask_bin else "")
        if p.start is not None
        else (p.did_hex.upper(), p.function_name.lower(), p.function_id.lower())
        for p in patches
    )


def assign_undo_states(entries: list[CheatsheetEntry]) -> None:
    """Marks each UNDO entry of one file as current / unverified / stale against the entries that file holds now."""
    keys = {e.content_key for e in entries}
    by_name: dict[tuple[str, str, str], list[CheatsheetEntry]] = {}
    for e in entries:
        by_name.setdefault((e.cafd_id, e.cafd_version, e.description.lower()), []).append(e)
    prefix = UNDO_DESCRIPTION_PREFIX.lower()
    for e in entries:
        if e.undo_of:
            e.undo_state = "current" if e.undo_of in keys else "stale"
        elif e.description.lower().startswith(prefix):
            primaries = by_name.get((e.cafd_id, e.cafd_version, e.description[len(prefix):].strip().lower()), [])
            if primaries:
                own = _patch_coordinates(e.patches)
                same = any(_patch_coordinates(pr.patches) == own for pr in primaries)
                e.undo_state = "unverified" if same else "stale"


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


__all__ = [
    "_CODING23_GROUP_ID_RE",
    "_HEX_BYTE_RE",
    "_MAX_CHEATSHEET_BYTES",
    "CheatsheetEntry",
    "CheatsheetPatch",
    "UNDO_DESCRIPTION_PREFIX",
    "UNDO_OF_ATTR",
    "UNDO_UNPAIRED",
    "_build_patch_signature",
    "_extract_cafd_version",
    "_is_coding23_group_id",
    "_is_word_memory_layout",
    "_normalize_hex_bytes",
    "_parse_int_attr",
    "_patch_coordinates",
    "_split_series",
    "assign_undo_states",
    "cheatsheet_content_key",
    "extract_cafd_prefix",
    "normalize_did_hex",
    "parse_bitmask",
    "parse_function_value",
]
