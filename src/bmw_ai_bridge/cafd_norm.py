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
_BIN_MASK_CI_RE = re.compile(r"^[01]+[bB]$")
_EXPLICIT_BIN_MASK_RE = re.compile(r"^0b[01]+$", re.IGNORECASE)
_BARE_BIN_MASK_RE = re.compile(r"^[01]{4,}$")
_STRICT_BIN_DIGITS_RE = re.compile(r"^[01]+$")
_EXPLICIT_HEX_MASK_RE = re.compile(r"^0x[0-9A-Fa-f]+$", re.IGNORECASE)
_TRAILING_H_HEX_MASK_RE = re.compile(r"^[0-9A-Fa-f]+[hH]$")
_DECIMAL_MASK_RE = re.compile(r"^[0-9]+$")
_HEX_LETTERS_MASK_RE = re.compile(r"^[0-9A-Fa-f]+$")
_CODING23_GROUP_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_DTC_HEX_RE = re.compile(r"^[0-9A-Fa-f]{1,8}$")
_ECU_ADDR_RE = re.compile(r"^[0-9A-Fa-f]{1,2}$")


def normalize_dtc_code(raw: str) -> str:
    """Normalize a BMW hex DTC code to an uppercase 6-char (or 7-8 char >24-bit) lookup key."""
    cleaned = raw.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned or not _DTC_HEX_RE.fullmatch(cleaned):
        return ""
    upper = cleaned.upper()
    if len(upper) <= 6:
        return upper.zfill(6)
    stripped = upper.lstrip("0")
    if len(stripped) <= 6:
        return stripped.zfill(6)
    return upper


def normalize_ecu_addr(raw: str) -> str:
    """Normalize a BMW ECU diagnostic address to a 2-char uppercase hex string."""
    cleaned = raw.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned or not _ECU_ADDR_RE.fullmatch(cleaned):
        return ""
    return cleaned.upper().zfill(2)

# P1-05 / P1-06 safety limits (configurable constants; monkeypatchable in tests)
INT32_MAX: int = 2_147_483_647
MAX_PATCH_SPAN_BYTES: int = 4096
MAX_PATCHSET_BIT_OPS: int = 65536


_ATTEMPTED_DOT_CAF_VER_RE = re.compile(r"\.caf\.\d+", re.IGNORECASE)


def extract_cafd_id(raw: str) -> str:
    """Extracts the canonical 8-character uppercase CAFD ID (e.g. 'cafd_000017be.caf.062_010_112' -> '000017BE').

    Never rescues a malformed/out-of-range full version (e.g. '.caf.001_002_256' or '1234') by falling back to bare ID (#19).
    """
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
    if _ATTEMPTED_DOT_CAF_VER_RE.search(base) and extract_cafd_version(base) is None:
        return ""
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
    if raw is None or isinstance(raw, (bool, float)):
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


def normalize_did_aliases(
    entry: dict[str, Any],
    *,
    keys: tuple[str, ...] = ("did_hex", "address", "group", "did", "group_id", "storage_did"),
    with_prefix: bool = True,
    allow_coding23: bool = False,
    context: str = "",
) -> str:
    """Preserves raw JSON types until `normalize_did`, reconciles all present DID/group aliases, and rejects conflicts (P1-36)."""
    prefix = f"{context}: " if context else ""
    found: list[tuple[str, str]] = []
    for ak in keys:
        if ak not in entry:
            continue
        raw_v = entry[ak]
        if raw_v is None or (isinstance(raw_v, str) and not raw_v.strip()):
            continue
        if isinstance(raw_v, (bool, float)):
            raise ValueError(f"{prefix}{ak} must be a hex DID or integer address, not {type(raw_v).__name__}.")
        norm = normalize_did(raw_v, with_prefix=with_prefix, strict=True)
        if not norm:
            if allow_coding23 and isinstance(raw_v, str) and _CODING23_GROUP_ID_RE.fullmatch(raw_v.strip()):
                norm = raw_v.strip()
            else:
                raise ValueError(f"{prefix}invalid {ak} value {raw_v!r}.")
        found.append((ak, norm))
    if not found:
        return ""
    first_k, first_v = found[0]
    for cur_k, cur_v in found[1:]:
        if cur_v.upper() != first_v.upper():
            raise ValueError(
                f"{prefix}conflicting DID/group aliases: {first_k}='{first_v}' vs {cur_k}='{cur_v}'."
            )
    return first_v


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
            if not strict_even or t.lower().startswith("0x"):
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


def parse_mask_field(
    raw: Any,
    *,
    field_name: str = "mask",
    context: str = "",
    max_bits: int | None = None,
) -> tuple[str, int | None]:
    """Unambiguous per-field bitmask parser (P1-01):
    - JSON int -> exact integer value (byte-aligned binary width)
    - `mask_bin` -> strictly binary (`00000010`, `00000010b`, `0b10` -> 2, NEVER hex)
    - `mask_hex` -> strictly hex (`30`, `0x30`, `30h` -> 48, preserving leading-zero width)
    - `mask` -> JSON int, `0x...`/`...h` hex, `0b...`/`[01]+b` binary (rejects ambiguous plain digits like `'30'`)
    """
    prefix = f"{context}: " if context else ""
    eff_max_bits = (MAX_PATCH_SPAN_BYTES * 8) if max_bits is None else int(max_bits)
    if raw is None:
        return "", None
    if isinstance(raw, bool):
        raise ValueError(f"{prefix}{field_name} cannot be a bool ({raw!r}).")
    if isinstance(raw, float):
        raise ValueError(f"{prefix}{field_name} cannot be a float ({raw!r}).")
    if isinstance(raw, int):
        if raw <= 0:
            raise ValueError(f"{prefix}{field_name} must be a positive integer (got {raw}).")
        if raw.bit_length() > eff_max_bits:
            raise ValueError(f"{prefix}{field_name} bit width ({raw.bit_length()}) exceeds limit ({eff_max_bits} bits).")
        width = max(8, ((raw.bit_length() + 7) // 8) * 8)
        return format(raw, f"0{width}b"), raw

    s = str(raw).strip()
    if not s:
        return "", None

    fk = (field_name or "mask").strip().lower()
    if fk == "mask_bin":
        if _EXPLICIT_BIN_MASK_RE.fullmatch(s):
            bits = s[2:]
        elif _BIN_MASK_CI_RE.fullmatch(s):
            bits = s[:-1]
        elif _STRICT_BIN_DIGITS_RE.fullmatch(s):
            bits = s
        else:
            raise ValueError(
                f"{prefix}mask_bin must be strictly binary (e.g. '00000010', '00000010b', '0b10'; got {raw!r})."
            )
        if len(bits) > eff_max_bits:
            raise ValueError(f"{prefix}mask_bin bit width ({len(bits)}) exceeds limit ({eff_max_bits} bits).")
        iv = int(bits, 2)
        if iv <= 0:
            raise ValueError(f"{prefix}mask_bin cannot be zero (got {raw!r}).")
        width = max(8, ((max(len(bits), iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv

    if fk == "mask_hex":
        if _EXPLICIT_HEX_MASK_RE.fullmatch(s):
            clean = s[2:]
        elif _TRAILING_H_HEX_MASK_RE.fullmatch(s):
            clean = s[:-1]
        elif _HEX_LETTERS_MASK_RE.fullmatch(s):
            clean = s
        else:
            raise ValueError(
                f"{prefix}mask_hex must be hexadecimal (e.g. '0x30', '30', '0FF0'; got {raw!r})."
            )
        bit_w = len(clean) * 4
        if bit_w > eff_max_bits:
            raise ValueError(f"{prefix}mask_hex bit width ({bit_w}) exceeds limit ({eff_max_bits} bits).")
        iv = int(clean, 16)
        if iv <= 0:
            raise ValueError(f"{prefix}mask_hex cannot be zero (got {raw!r}).")
        width = max(8, ((max(bit_w, iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv

    # Generic `mask` string field: explicit radix syntax required (no ambiguous plain digits like "30")
    if _EXPLICIT_HEX_MASK_RE.fullmatch(s):
        clean = s[2:]
        bit_w = len(clean) * 4
        if bit_w > eff_max_bits:
            raise ValueError(f"{prefix}mask bit width ({bit_w}) exceeds limit ({eff_max_bits} bits).")
        iv = int(clean, 16)
        if iv <= 0:
            raise ValueError(f"{prefix}mask cannot be zero (got {raw!r}).")
        width = max(8, ((max(bit_w, iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    if _TRAILING_H_HEX_MASK_RE.fullmatch(s):
        clean = s[:-1]
        bit_w = len(clean) * 4
        if bit_w > eff_max_bits:
            raise ValueError(f"{prefix}mask bit width ({bit_w}) exceeds limit ({eff_max_bits} bits).")
        iv = int(clean, 16)
        if iv <= 0:
            raise ValueError(f"{prefix}mask cannot be zero (got {raw!r}).")
        width = max(8, ((max(bit_w, iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    if _EXPLICIT_BIN_MASK_RE.fullmatch(s):
        bits = s[2:]
        if len(bits) > eff_max_bits:
            raise ValueError(f"{prefix}mask bit width ({len(bits)}) exceeds limit ({eff_max_bits} bits).")
        iv = int(bits, 2)
        if iv <= 0:
            raise ValueError(f"{prefix}mask cannot be zero (got {raw!r}).")
        width = max(8, ((max(len(bits), iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    if _BIN_MASK_RE.fullmatch(s):
        bits = s[:-1]
        if len(bits) > eff_max_bits:
            raise ValueError(f"{prefix}mask bit width ({len(bits)}) exceeds limit ({eff_max_bits} bits).")
        iv = int(bits, 2)
        if iv <= 0:
            raise ValueError(f"{prefix}mask cannot be zero (got {raw!r}).")
        width = max(8, ((max(len(bits), iv.bit_length()) + 7) // 8) * 8)
        return format(iv, f"0{width}b"), iv
    raise ValueError(
        f"{prefix}ambiguous or invalid mask '{s}': use JSON int, '0x...' / mask_hex for hex, "
        "or '0b...' / '...b' / mask_bin for binary."
    )


def extract_canonical_patch_mask(
    patch: dict[str, Any],
    *,
    context: str = "",
    max_bits: int | None = None,
) -> tuple[str, int | None]:
    """Parses ALL present mask fields (`mask`, `mask_bin`, `mask_hex`), rejects conflicts, and returns `(bits, int_val)`."""
    prefix = f"{context}: " if context else ""
    parsed: list[tuple[str, str, int, bool]] = []
    for mk_k in ("mask", "mask_bin", "mask_hex"):
        if mk_k not in patch:
            continue
        raw_v = patch[mk_k]
        if raw_v is None or (isinstance(raw_v, str) and not raw_v.strip()):
            continue
        bits, iv = parse_mask_field(raw_v, field_name=mk_k, context=context, max_bits=max_bits)
        if iv is None:
            continue
        parsed.append((mk_k, bits, iv, not isinstance(raw_v, int)))
    if not parsed:
        return "", None
    first_k, first_bits, first_iv, first_explicit_w = parsed[0]
    best_bits = first_bits
    best_explicit_w = first_explicit_w
    best_k = first_k
    for cur_k, cur_bits, cur_iv, cur_explicit_w in parsed[1:]:
        if cur_iv != first_iv:
            raise ValueError(
                f"{prefix}conflicting bitmask fields: {first_k}=0x{first_iv:X} vs {cur_k}=0x{cur_iv:X}."
            )
        if best_explicit_w and cur_explicit_w and len(cur_bits) != len(best_bits):
            raise ValueError(
                f"{prefix}conflicting bitmask widths: {best_k} ({len(best_bits)}-bit) vs {cur_k} ({len(cur_bits)}-bit)."
            )
        if (not best_explicit_w and cur_explicit_w) or (len(cur_bits) > len(best_bits)):
            best_bits = cur_bits
            best_explicit_w = cur_explicit_w
            best_k = cur_k
    return best_bits, first_iv


def validate_mask_width_against_caf(
    req_mask_bin: str,
    caf_mask_bin: str,
    *,
    span_units: int,
    unit_bytes: int = 1,
    context: str = "",
) -> None:
    """Rejects conflicting mask bit values OR widths against CAF function mask (e.g. 01 vs 02, or 8-bit FF vs 16-bit 00FF on bytes 0..1) (#11)."""
    if not req_mask_bin or not caf_mask_bin:
        return
    prefix = f"{context}: " if context else ""
    req_iv = int(req_mask_bin, 2)
    caf_iv = int(caf_mask_bin, 2)
    if req_iv != caf_iv:
        raise ValueError(
            f"{prefix}requested mask '{req_mask_bin}b' (0x{req_iv:X}) conflicts with CAF function mask "
            f"'{caf_mask_bin}b' (0x{caf_iv:X})."
        )
    req_w = len(req_mask_bin)
    caf_w = len(caf_mask_bin)
    if span_units > 1 and req_w != caf_w:
        unit_lbl = "word" if unit_bytes == 2 else "byte"
        raise ValueError(
            f"{prefix}requested mask '{req_mask_bin}b' ({req_w}-bit) conflicts with CAF function mask "
            f"'{caf_mask_bin}b' ({caf_w}-bit) on multi-{unit_lbl} span ({span_units} {unit_lbl}s); "
            "pass exact CAF mask width or omit mask."
        )
    max_allowed_bits = max(caf_w, span_units * unit_bytes * 8)
    if req_w > max_allowed_bits:
        raise ValueError(
            f"{prefix}requested mask '{req_mask_bin}b' ({req_w}-bit) exceeds CAF function span/mask width ({max_allowed_bits}-bit)."
        )


def validate_patch_span_limits(
    start: int,
    end: int,
    *,
    unit_bytes: int = 1,
    group_length_bytes: int | None = None,
    max_span_bytes: int | None = None,
    context: str = "",
) -> int:
    """Validates byte/word span width against working cap and optional CAF group length BEFORE any bit shifts (P1-06)."""
    prefix = f"{context}: " if context else ""
    if start < 0 or end < start:
        raise ValueError(f"{prefix}invalid coordinate range start={start}, end={end}.")
    if unit_bytes not in (1, 2):
        raise ValueError(f"{prefix}invalid unit_bytes={unit_bytes}.")
    span_units = end - start + 1
    span_bytes = span_units * unit_bytes
    eff_cap = MAX_PATCH_SPAN_BYTES if max_span_bytes is None else int(max_span_bytes)
    if span_bytes > eff_cap:
        unit_lbl = "word(s)" if unit_bytes == 2 else "byte(s)"
        raise ValueError(
            f"{prefix}coordinate span {start}..{end} ({span_units} {unit_lbl} = {span_bytes} bytes) "
            f"exceeds maximum allowed span limit ({eff_cap} bytes)."
        )
    if group_length_bytes is not None and group_length_bytes > 0:
        end_byte_excl = (end + 1) * unit_bytes
        if end_byte_excl > group_length_bytes:
            raise ValueError(
                f"{prefix}coordinate span {start}..{end} (end byte {end_byte_excl}) exceeds "
                f"CAF datagroup length ({group_length_bytes} bytes)."
            )
    return span_bytes


def extract_logical_value_from_raw_buffer(
    raw_hex: str,
    mask_int: int,
    *,
    span_bytes: int,
    is_coding23: bool = False,
    context: str = "",
) -> str:
    """Extracts canonical logical shifted value (Coding 1) or masked value (Coding 2/3) from a full baseline buffer (P1-10).

    Rejects missing or short baseline buffers instead of silently zero-padding.
    """
    prefix = f"{context}: " if context else ""
    cleaned = normalize_hex_bytes(raw_hex)
    if not cleaned:
        raise ValueError(f"{prefix}missing baseline buffer hex for masked field (refusing to zero-pad).")
    actual_bytes = len(cleaned) // 2
    if actual_bytes < span_bytes:
        raise ValueError(
            f"{prefix}baseline buffer ({actual_bytes} byte(s)) is shorter than required span ({span_bytes} byte(s)); "
            "refusing to zero-pad."
        )
    if actual_bytes > span_bytes:
        raise ValueError(
            f"{prefix}baseline buffer ({actual_bytes} byte(s)) exceeds required span ({span_bytes} byte(s))."
        )
    if mask_int <= 0:
        raise ValueError(f"{prefix}invalid non-positive bitmask {mask_int}.")
    raw_val = int(cleaned, 16)
    if is_coding23:
        masked = raw_val & mask_int
        return f"{masked:0{span_bytes * 2}X}"
    shift = (mask_int & -mask_int).bit_length() - 1
    logical_val = (raw_val & mask_int) >> shift
    shifted_mask = mask_int >> shift
    val_bytes = max(1, (shifted_mask.bit_length() + 7) // 8)
    return f"{logical_val:0{val_bytes * 2}X}"
