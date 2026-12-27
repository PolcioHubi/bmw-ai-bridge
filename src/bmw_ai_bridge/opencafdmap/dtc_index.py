"""Thread-safe, lazy-loading offline DTC fault and ECU module index for OpenCAFDMap.

Reads upstream gzip-compressed TSV tables under ``<data_dir>/dtc/``:
  - ``modules.tsv.gz``: ``addr<TAB>title (English|German)``
  - ``faults.tsv.gz``:  ``addr<TAB>code<TAB>texts (English|German, most common first)``
"""

from __future__ import annotations

import gzip
import re
import sys
import threading
import zlib
from pathlib import Path
from typing import Any

_DTC_HEX_RE = re.compile(r"^[0-9A-Fa-f]{1,8}$")
_ECU_ADDR_RE = re.compile(r"^[0-9A-Fa-f]{1,2}$")
_MIN_LIMIT = 1
_MAX_LIMIT = 100

__all__ = [
    "OfflineDtcIndex",
    "normalize_dtc_code",
    "normalize_ecu_addr",
]


def normalize_dtc_code(raw: str) -> str:
    """Normalize a BMW hex DTC code to an uppercase lookup key.

    Strips surrounding whitespace and an optional ``0x``/``0X`` prefix, validates
    1 to 8 hexadecimal digits, and zero-pads to 6 hex characters (collapsing
    leading zeros on 7-8 digit 32-bit formatted representations when the value
    fits in 24 bits). Returns ``""`` if invalid.
    """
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
    """Normalize a BMW ECU diagnostic address to a 2-char uppercase hex string.

    Strips surrounding whitespace and an optional ``0x``/``0X`` prefix, validates
    1 to 2 hexadecimal digits, and zero-pads to 2 hex characters. Returns ``""``
    if invalid.
    """
    cleaned = raw.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned or not _ECU_ADDR_RE.fullmatch(cleaned):
        return ""
    return cleaned.upper().zfill(2)


def _split_bilingual(raw_text: str) -> tuple[str, str]:
    """Split a ``English|German`` TSV cell into ``(en, de)``."""
    left, sep, right = raw_text.partition("|")
    if sep:
        return left.strip(), right.strip()
    return raw_text.strip(), ""


class OfflineDtcIndex:
    """Thread-safe, lazy-loading offline DTC fault and ECU module dictionary.

    Decompression of ``dtc/faults.tsv.gz`` and ``dtc/modules.tsv.gz`` is
    deferred until the first ``lookup_dtc()`` or ``lookup_module()`` call.
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir = Path(data_dir)
        self._lock = threading.RLock()
        self._loaded = False
        self._modules: dict[str, tuple[str, str]] = {}
        self._faults_by_code: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        self._fault_entries_count = 0

    @property
    def faults_path(self) -> Path:
        return self.data_dir / "dtc" / "faults.tsv.gz"

    @property
    def modules_path(self) -> Path:
        return self.data_dir / "dtc" / "modules.tsv.gz"

    @property
    def available(self) -> bool:
        """Fast stat check for ``<data_dir>/dtc/faults.tsv.gz`` without loading."""
        return self.faults_path.is_file()

    @staticmethod
    def normalize_dtc_code(raw: str) -> str:
        return normalize_dtc_code(raw)

    @staticmethod
    def normalize_ecu_addr(raw: str) -> str:
        return normalize_ecu_addr(raw)

    def reload(self) -> None:
        """Clear cached tables and reset lazy-load state under lock."""
        with self._lock:
            self._loaded = False
            self._modules.clear()
            self._faults_by_code.clear()
            self._fault_entries_count = 0

    def stats(self) -> dict[str, Any]:
        """Return lightweight index statistics without forcing decompression."""
        with self._lock:
            loaded = self._loaded
            fault_codes_count: int | None = len(self._faults_by_code) if loaded else None
            fault_entries_count: int | None = self._fault_entries_count if loaded else None
            modules_count: int | None = len(self._modules) if loaded else None
        return {
            "available": self.available,
            "loaded": loaded,
            "fault_codes_count": fault_codes_count,
            "fault_entries_count": fault_entries_count,
            "modules_count": modules_count,
        }

    def _ensure_loaded_locked(self) -> bool:
        if self._loaded:
            return True
        if not self.faults_path.is_file():
            return False
        loaded = self._load_faults_file(self.faults_path)
        if loaded is None:
            return False
        faults_by_code, entries_count = loaded
        modules = self._load_modules_file(self.modules_path)
        self._modules = modules
        self._faults_by_code = faults_by_code
        self._fault_entries_count = entries_count
        self._loaded = True
        return True

    @staticmethod
    def _load_modules_file(path: Path) -> dict[str, tuple[str, str]]:
        modules: dict[str, tuple[str, str]] = {}
        if not path.is_file():
            return modules
        try:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.rstrip("\r\n")
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if len(parts) < 2:
                        continue
                    addr_raw = parts[0].strip()
                    if addr_raw.lower() == "addr":
                        continue
                    addr = normalize_ecu_addr(addr_raw)
                    if not addr:
                        continue
                    en, de = _split_bilingual(parts[1])
                    if en or de:
                        modules[sys.intern(addr)] = (en, de)
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            return {}
        return modules

    @staticmethod
    def _load_faults_file(
        path: Path,
    ) -> tuple[dict[str, list[tuple[str, tuple[str, ...]]]], int] | None:
        if not path.is_file():
            return None
        faults_by_code: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
        entries_count = 0
        try:
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.rstrip("\r\n")
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if len(parts) < 3:
                        continue
                    addr_raw = parts[0].strip()
                    if addr_raw.lower() == "addr":
                        continue
                    addr = normalize_ecu_addr(addr_raw)
                    if not addr:
                        continue
                    code = normalize_dtc_code(parts[1])
                    if not code:
                        continue
                    texts = tuple(cell.strip() for cell in parts[2:] if cell.strip())
                    if not texts:
                        continue
                    bucket = faults_by_code.get(code)
                    entry = (sys.intern(addr), texts)
                    if bucket is None:
                        faults_by_code[code] = [entry]
                    else:
                        bucket.append(entry)
                    entries_count += 1
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            return None
        return faults_by_code, entries_count

    def lookup_module(self, ecu_addr: str) -> dict[str, str] | None:
        """Look up an ECU module title by 1-2 hex digit diagnostic address."""
        addr = normalize_ecu_addr(ecu_addr)
        if not addr:
            return None
        with self._lock:
            if not self._ensure_loaded_locked():
                modules = self._load_modules_file(self.modules_path)
                entry = modules.get(addr)
            else:
                entry = self._modules.get(addr)
        if entry is None:
            return None
        title_en, title_de = entry
        return {
            "addr_hex": f"0x{addr}",
            "addr": addr,
            "title_en": title_en,
            "title_de": title_de,
        }

    def lookup_dtc(
        self,
        fault_hex: str,
        *,
        ecu_addr: str = "",
        limit: int = 15,
    ) -> dict[str, Any]:
        """Look up a BMW hex DTC code with optional ECU address filter."""
        code = normalize_dtc_code(fault_hex)
        if not code:
            return {
                "ok": False,
                "error": (
                    f"Invalid hex DTC code: {fault_hex!r}. "
                    "Expected 1-8 hex digits (e.g. '8041B6', '2AAF', '0x140010')."
                ),
                "hits": [],
                "count": 0,
            }

        addr_filter = ""
        if ecu_addr.strip():
            addr_filter = normalize_ecu_addr(ecu_addr)
            if not addr_filter:
                return {
                    "ok": False,
                    "error": (
                        f"Invalid hex ECU address: {ecu_addr!r}. "
                        "Expected 1-2 hex digits (e.g. '12', '0x12')."
                    ),
                    "hits": [],
                    "count": 0,
                }

        cap = max(_MIN_LIMIT, min(limit, _MAX_LIMIT))

        with self._lock:
            if not self.available or not self._ensure_loaded_locked():
                return {
                    "ok": False,
                    "error": (
                        "OpenCAFDMap offline DTC index (data/dtc/faults.tsv.gz) "
                        "is unavailable or unreadable."
                    ),
                    "hits": [],
                    "count": 0,
                }
            rows = self._faults_by_code.get(code)
            if not rows:
                matched_rows: list[tuple[str, tuple[str, ...]]] = []
            elif addr_filter:
                matched_rows = [row for row in rows if row[0] == addr_filter]
            else:
                matched_rows = list(rows)
            total = len(matched_rows)
            selected = [
                (addr, raw_texts, self._modules.get(addr, ("", "")))
                for addr, raw_texts in matched_rows[:cap]
            ]

        hits: list[dict[str, Any]] = []
        for addr, raw_texts, (module_en, module_de) in selected:
            descriptions = [
                {"en": en, "de": de}
                for en, de in (_split_bilingual(raw_txt) for raw_txt in raw_texts)
            ]
            primary_en = descriptions[0]["en"] if descriptions else ""
            primary_de = descriptions[0]["de"] if descriptions else ""
            hits.append(
                {
                    "ecu_addr": f"0x{addr}",
                    "module_en": module_en,
                    "module_de": module_de,
                    "code": code,
                    "primary_en": primary_en,
                    "primary_de": primary_de,
                    "descriptions": descriptions,
                }
            )

        return {
            "ok": True,
            "source": "opencafdmap_dtc",
            "fault_hex": code,
            "fault_decimal": int(code, 16),
            "ecu_addr_filter": f"0x{addr_filter}" if addr_filter else "",
            "count": len(hits),
            "total_matches": total,
            "truncated": total > cap,
            "hits": hits,
        }
