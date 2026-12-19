"""Canonical BMW CAFD / DID / bitmask / hex-byte / strict-int normalization primitives (Single Source of Truth)."""

from __future__ import annotations

import re
from typing import Any

_HEX8_OPT_0X_RE = re.compile(r"^(?:0x)?([0-9A-Fa-f]{8})$", re.IGNORECASE)
_CAFD_DOT_CAF_RE = re.compile(r"(?:^|[^0-9A-Fa-f])([0-9A-Fa-f]{8})\.caf\.", re.IGNORECASE)
_CAFD_EXPLICIT_RE = re.compile(r"(?:^|[^0-9A-Fa-f])cafd[_-]?(?:0x)?([0-9A-Fa-f]{8})(?:$|[^0-9A-Fa-f])", re.IGNORECASE)
_CAFD_FALLBACK_RE = re.compile(r"(?:^|[^0-9A-Fa-f])(?:cafd[_-]?)?(?:0x)?([0-9A-Fa-f]{8})(?:\.caf\.|[_.\-]|[^0-9A-Fa-f]|$)", re.IGNORECASE)
_CAFD_VER_DOT_CAF_RE = re.compile(
    r"\.caf\.(\d{1,3})[_.\-](\d{1,3})[_.\-](\d{1,3})(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CAFD_VER_EXPLICIT_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])cafd[_-]?[0-9A-Fa-f]{8}[_.\-](\d{1,3})[_.\-](\d{1,3})[_.\-](\d{1,3})(?![0-9A-Za-z])",
    re.IGNORECASE,
)
_CAFD_VER_FALLBACK_RE = re.compile(
    r"(?:^|[^0-9A-Fa-f])[0-9A-Fa-f]{8}[_.\-](\d{1,3})[_.\-](\d{1,3})[_.\-](\d{1,3})(?![0-9A-Za-z])",
    re.IGNORECASE,
)

_BIN_MASK_RE = re.compile(r"^[01]+b$")
_EXPLICIT_BIN_MASK_RE = re.compile(r"^0b[01]+$", re.IGNORECASE)
_BARE_BIN_MASK_RE = re.compile(r"^[01]{4,}$")
_EXPLICIT_HEX_MASK_RE = re.compile(r"^0x[0-9A-Fa-f]+$", re.IGNORECASE)
_DECIMAL_MASK_RE = re.compile(r"^[0-9]+$")
_HEX_LETTERS_MASK_RE = re.compile(r"^[0-9A-Fa-f]+$")


def extract_cafd_id(raw: str) -> str:
    """Extracts the canonical 8-character uppercase CAFD ID (e.g. 'cafd_000017be.caf.062_010_112' -> '000017BE')."""
    s = (raw or "").strip()
    if not s:
        return ""
    m = _HEX8_OPT_0X_RE.fullmatch(s)
    if m:
        return m.group(1).upper()
    parts = [seg for seg in re.split(r"[/\\]+", s) if seg]
    base = parts[-1] if parts else s
    m = _HEX8_OPT_0X_RE.fullmatch(base)
    if m:
        return m.group(1).upper()
    for pat in (_CAFD_DOT_CAF_RE, _CAFD_EXPLICIT_RE, _CAFD_FALLBACK_RE):
        m = pat.search(base)
        if m:
            return m.group(1).upper()
    return ""


def extract_cafd_version(raw: str) -> tuple[int, int, int] | None:
    """Extracts `(main, sub, patch)` integer version tuple (0..255 each) from e.g. 'cafd_00007083.caf.031_020_010'."""
    s = (raw or "").strip()
    if not s:
        return None
    parts = [seg for seg in re.split(r"[/\\]+", s) if seg]
    base = parts[-1] if parts else s
    has_explicit_cafd = bool(_CAFD_DOT_CAF_RE.search(base) or _CAFD_EXPLICIT_RE.search(base))
    pats = (_CAFD_VER_DOT_CAF_RE, _CAFD_VER_EXPLICIT_RE) if has_explicit_cafd else (
        _CAFD_VER_DOT_CAF_RE,
        _CAFD_VER_EXPLICIT_RE,
        _CAFD_VER_FALLBACK_RE,
    )
    for pat in pats:
        for m in pat.finditer(base):
            ma, su, pa = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
                return (ma, su, pa)
    return None


def extract_cafd_version_str(raw: str) -> str:
    """Extracts `'031_020_010'` version string from e.g. 'cafd_00007083.caf.031_020_010', or ''."""
    ver = extract_cafd_version(raw)
    return f"{ver[0]:03d}_{ver[1]:03d}_{ver[2]:03d}" if ver is not None else ""


def normalize_did(raw: Any, *, with_prefix: bool = False, strict: bool = True) -> str:
    """Normalizes a CAFD datagroup/DID address (e.g. '3020', '0x3020', 0x3020) to `'3020'` or `'0x3020'`."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        if raw < 0 or raw > 0xFFFFFFFF:
            return ""
        formatted = f"{raw:04X}" if raw <= 0xFFFF else f"{raw:X}"
        return f"0x{formatted}" if with_prefix else formatted
    s = str(raw).strip()
    if not s:
        return ""
    hx = s.lower().removeprefix("0x")
    if not hx or not re.fullmatch(r"[0-9a-f]{1,8}", hx):
        return "" if strict else s.upper()
    val = int(hx, 16)
    formatted = f"{val:04X}" if val <= 0xFFFF else f"{val:X}"
    return f"0x{formatted}" if with_prefix else formatted


def parse_bitmask(raw: Any) -> tuple[str, int | None]:
    """Parses E-Sys/OpenCAFDMap bitmask ('00000001b', '0b01', '11111111', '0x04', int) into `(bits_str, int_value)`."""
    if raw is None or isinstance(raw, bool):
        return "", None
    if isinstance(raw, int):
        iv = raw & 0xFFFFFFFF if raw < 0 else raw
        width = max(8, ((iv.bit_length() + 7) // 8) * 8) if iv > 0 else 8
        return format(iv, f"0{width}b"), iv
    s = str(raw).strip()
    if not s or s.lower() == "0b":
        return "", None
    low = s.lower()
    if _EXPLICIT_HEX_MASK_RE.fullmatch(low):
        clean = low[2:]
        iv = int(clean, 16)
        width = max(8, ((max(len(clean) * 4, iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    if _EXPLICIT_BIN_MASK_RE.fullmatch(low):
        bits = low[2:]
        return bits, int(bits, 2)
    if _BIN_MASK_RE.fullmatch(s):
        bits = s[:-1]
        return bits, int(bits, 2)
    if _BARE_BIN_MASK_RE.fullmatch(low):
        return low, int(low, 2)
    if _DECIMAL_MASK_RE.fullmatch(low):
        iv = int(low, 10)
        width = max(8, ((iv.bit_length() + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    return "", None


def norm_mask_bin(mask: Any, mask_bin: Any = None, *, default: str = "11111111b") -> str:
    """Normalizes a CAFD function bitmask to byte-aligned OpenCAFDMap canonical binary string (e.g. '00000001b')."""
    for raw in (mask_bin, mask):
        if raw is None or raw == "" or isinstance(raw, bool):
            continue
        if isinstance(raw, int):
            iv = raw & 0xFFFFFFFF if raw < 0 else raw
            width = max(8, ((iv.bit_length() + 7) // 8) * 8) if iv > 0 else 8
            return format(iv, f"0{width}b") + "b"
        s = str(raw).strip()
        if not s or s.lower() == "0b":
            continue
        if _EXPLICIT_BIN_MASK_RE.fullmatch(s):
            bits = s[2:]
            val = int(bits, 2)
            width = max(8, ((max(len(bits), val.bit_length()) + 7) // 8) * 8)
            return format(val, f"0{width}b") + "b"
        if _BIN_MASK_RE.fullmatch(s):
            bits = s[:-1]
            val = int(bits, 2)
            width = max(8, ((max(len(bits), val.bit_length()) + 7) // 8) * 8)
            return format(val, f"0{width}b") + "b"
        if _EXPLICIT_HEX_MASK_RE.fullmatch(s):
            clean = s[2:]
            val = int(clean, 16)
            width = max(8, ((max(len(clean) * 4, val.bit_length()) + 7) // 8) * 8)
            return format(val, f"0{width}b") + "b"
        if _BARE_BIN_MASK_RE.fullmatch(s):
            val = int(s, 2)
            width = max(8, ((max(len(s), val.bit_length()) + 7) // 8) * 8)
            return format(val, f"0{width}b") + "b"
        if _DECIMAL_MASK_RE.fullmatch(s):
            val = int(s, 10)
            width = max(8, ((val.bit_length() + 7) // 8) * 8) if val > 0 else 8
            return format(val, f"0{width}b") + "b"
        if _HEX_LETTERS_MASK_RE.fullmatch(s):
            val = int(s, 16)
            width = max(8, ((max(len(s) * 4, val.bit_length()) + 7) // 8) * 8)
            return format(val, f"0{width}b") + "b"
        continue
    return default


def normalize_hex_bytes(raw: Any, *, strict_even: bool = True) -> str:
    """Normalizes hex byte values ('01', '0x00, 0x01', '00, 01', '0xAABB', or non-negative int) to uppercase hex."""
    if raw is None or isinstance(raw, bool):
        return ""
    if isinstance(raw, int):
        if raw < 0:
            return ""
        hx = f"{raw:X}"
        return ("0" + hx) if (len(hx) % 2 == 1) else hx
    s = str(raw).strip()
    if not s or s.startswith("-"):
        return ""
    sep_pat = r"[\s,;]+" if strict_even else r"[\s,;_-]+"
    toks = [t for t in re.split(sep_pat, s) if t]
    if not toks:
        return ""
    parts: list[str] = []
    for t in toks:
        hx = t.lower().removeprefix("0x")
        if not hx or not re.fullmatch(r"[0-9a-f]+", hx):
            return ""
        if len(hx) % 2 == 1:
            if not strict_even or len(toks) > 1 or t.lower().startswith("0x"):
                hx = "0" + hx
            else:
                return ""
        parts.append(hx.upper())
    joined = "".join(parts)
    if strict_even and len(joined) % 2 != 0:
        return ""
    return joined


def parse_strict_int(
    raw: Any,
    *,
    field_name: str,
    context: str = "",
    min_value: int | None = None,
    max_value: int | None = None,
    allow_hex: bool = False,
) -> int:
    """Strictly parses an integer (rejecting `bool`, `float`, and fractional strings like `'1.5'`)."""
    prefix = f"{context}: " if context else ""
    if isinstance(raw, bool):
        raise ValueError(f"{prefix}{field_name} must be an integer, not bool.")
    if isinstance(raw, float):
        raise ValueError(f"{prefix}{field_name} must be an integer, not float ({raw!r}).")
    if isinstance(raw, int):
        val = raw
    else:
        s = str(raw).strip()
        if allow_hex and re.fullmatch(r"[+-]?0[xX][0-9a-fA-F]+", s):
            val = int(s, 16)
        elif re.fullmatch(r"[+-]?\d+", s):
            val = int(s, 10)
        else:
            raise ValueError(f"{prefix}{field_name} must be an integer (got {raw!r}).")
    if min_value is not None and val < min_value:
        raise ValueError(f"{prefix}{field_name} must be >= {min_value} (got {val}).")
    if max_value is not None and val > max_value:
        raise ValueError(f"{prefix}{field_name} must be <= {max_value} (got {val}).")
    return val
