from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
import gzip
from pathlib import Path
import threading
from typing import Any
import zlib

FLAG_LABELS: dict[str, str] = {
    "O": "optional",
    "S": "standard",
    "C": "country_package",
    "T": "technical_or_package",
    "V": "variant",
}


def flag_label(flag: str) -> str:
    """Returns a human-readable label for an OpenCAFDMap FA option flag (fallback to raw flag)."""
    normalized = (flag or "").strip().upper()
    return FLAG_LABELS.get(normalized, normalized)


def _norm_opt_code(code: str) -> str:
    """Normalizes BMW SA/option codes to canonical 3-char form (matching `esys_fa_svt_tools._norm_sa`)."""
    c = (code or "").strip().upper().lstrip("$+-")
    if len(c) == 6 and c.startswith("S0") and c.endswith("A"):
        c = c[2:-1]
    elif len(c) == 6 and c.startswith("SA0"):
        c = c[3:]
    elif len(c) == 5 and c.startswith("S0"):
        c = c[2:]
    elif len(c) == 5 and c.startswith("SA"):
        c = c[2:]
    elif len(c) == 4 and c[0] in ("S", "0"):
        c = c[1:]
    return c


def parse_zeitkriterium_yyyymm(raw: str) -> int | None:
    """Parses BMW Zeitkriterium (`MMYY`) or `YYYYMM` into integer `YYYYMM`, or `None` if invalid.

    - 4-digit `MMYY`: month `01..12`; century pivot `yy >= 80 -> 1900 + yy`, else `2000 + yy`.
      Examples: `"0316"` -> `201603`, `"1122"` -> `202211`, `"0795"` -> `199507`.
    - 6-digit `YYYYMM`: `1980 <= year <= 2099` and `1 <= month <= 12`.
      Example: `"201603"` -> `201603`.
    - Returns `None` on empty or malformed input without guessing.
    """
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if not s or not (s.isascii() and s.isdigit()):
        return None
    if len(s) == 4:
        month = int(s[:2])
        yy = int(s[2:])
        if not (1 <= month <= 12):
            return None
        year = (1900 + yy) if yy >= 80 else (2000 + yy)
        return year * 100 + month
    if len(s) == 6:
        year = int(s[:4])
        month = int(s[4:])
        if not (1980 <= year <= 2099 and 1 <= month <= 12):
            return None
        return year * 100 + month
    return None


@dataclass(frozen=True, slots=True)
class FaOptionRule:
    """Single factory option & production-window rule from OpenCAFDMap `data/fa/options.tsv.gz`."""

    code: str
    flag: str
    from_ym: int | None
    to_ym: int | None

    @property
    def flag_label(self) -> str:
        return FLAG_LABELS.get(self.flag, self.flag)

    def covers(self, yyyymm: int) -> bool:
        """Returns True if `yyyymm` falls within `[from_ym, to_ym]` (None bounds are open-ended)."""
        if self.from_ym is not None and yyyymm < self.from_ym:
            return False
        if self.to_ym is not None and yyyymm > self.to_ym:
            return False
        return True

    def window_label(self) -> str:
        if self.from_ym is None and self.to_ym is None:
            return "unbounded"
        start = str(self.from_ym) if self.from_ym is not None else "*"
        end = str(self.to_ym) if self.to_ym is not None else "*"
        return f"{start}..{end}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "flag": self.flag,
            "flag_label": self.flag_label,
            "from_ym": self.from_ym,
            "to_ym": self.to_ym,
        }


class FaOptionsValidator:
    """Streaming, LRU-cached offline FA/VO production-window & typekey option validator.

    Reads `data/fa/options.tsv.gz` (`list\tcode\tflag\tfrom\tto`) on demand per `options` list ID
    without loading the full ~1.15M-row table into memory. Upstream rows are contiguous per `list`
    ID, allowing streaming early-exit as soon as the matching block ends.
    """

    def __init__(self, data_dir: Path, max_cached_lists: int = 64) -> None:
        self.data_dir = Path(data_dir)
        self._max_cached_lists = max(1, int(max_cached_lists))
        self._lock = threading.RLock()
        self._reload_gen = 0
        self._file_sig: tuple[int, int] | None = self._stat_options_file()
        self._cache: OrderedDict[str, dict[str, list[FaOptionRule]]] = OrderedDict()

    @property
    def options_path(self) -> Path:
        return self.data_dir / "fa" / "options.tsv.gz"

    @property
    def available(self) -> bool:
        return self.options_path.is_file()

    def _stat_options_file(self) -> tuple[int, int] | None:
        try:
            st = self.options_path.stat()
            return (int(st.st_mtime_ns), int(st.st_size))
        except OSError:
            return None

    def reload(self) -> None:
        """Clears the LRU cache under lock so on-disk updates take effect immediately."""
        with self._lock:
            self._reload_gen += 1
            self._file_sig = self._stat_options_file()
            self._cache.clear()

    def _stream_list_from_disk(self, list_id: str) -> dict[str, list[FaOptionRule]] | None:
        """Streams `options.tsv.gz` extracting only rows matching `list_id` with contiguous early-break."""
        gz_path = self.options_path
        if not gz_path.is_file():
            return None
        lid = list_id.strip()
        if not lid or lid.lower() == "list":
            return {}

        prefix = f"{lid}\t"
        seen_target = False
        rules_by_code: dict[str, list[FaOptionRule]] = {}
        try:
            with gzip.open(gz_path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith(prefix):
                        seen_target = True
                        parts = line.rstrip("\r\n").split("\t")
                        if len(parts) < 3 or parts[0] != lid:
                            continue
                        code = parts[1].strip().upper()
                        flag = parts[2].strip().upper()
                        if not code:
                            continue
                        from_raw = parts[3].strip() if len(parts) >= 4 else ""
                        to_raw = parts[4].strip() if len(parts) >= 5 else ""
                        from_ym = parse_zeitkriterium_yyyymm(from_raw) if from_raw else None
                        to_ym = parse_zeitkriterium_yyyymm(to_raw) if to_raw else None
                        rules_by_code.setdefault(code, []).append(
                            FaOptionRule(code=code, flag=flag, from_ym=from_ym, to_ym=to_ym)
                        )
                    elif seen_target:
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        break
        except (OSError, EOFError, gzip.BadGzipFile, zlib.error):
            return None
        return rules_by_code

    def _get_rules_for_list(self, list_id: str) -> dict[str, list[FaOptionRule]]:
        lid = (list_id or "").strip()
        if not lid:
            return {}

        with self._lock:
            cur_sig = self._stat_options_file()
            if cur_sig != self._file_sig:
                self._file_sig = cur_sig
                self._reload_gen += 1
                self._cache.clear()
            cached = self._cache.get(lid)
            if cached is not None:
                self._cache.move_to_end(lid)
                return cached
            gen_snap = self._reload_gen

        loaded = self._stream_list_from_disk(lid)
        if loaded is None:
            return {}

        with self._lock:
            if self._reload_gen == gen_snap:
                self._cache[lid] = loaded
                self._cache.move_to_end(lid)
                while len(self._cache) > self._max_cached_lists:
                    self._cache.popitem(last=False)
        return loaded

    def get_options_for_list(self, list_id: str) -> dict[str, list[dict[str, Any]]]:
        """Returns `{code: [{"code", "flag", "flag_label", "from_ym", "to_ym"}, ...]}` for `list_id`."""
        if not self.available:
            return {}
        rules_by_code = self._get_rules_for_list(list_id)
        return {code: [rule.to_dict() for rule in rules] for code, rules in rules_by_code.items()}

    def validate_fa_options(
        self,
        typekey_info: dict[str, Any] | None,
        sa_codes: list[str],
        *,
        time_criteria: str = "",
    ) -> dict[str, Any] | None:
        """Validates SA codes against a typekey's factory options list and optional Zeitkriterium.

        Returns `None` when `options.tsv.gz` is unavailable, `typekey_info` is missing, or
        `typekey_info["options"]` is empty (or absent from `options.tsv.gz`).
        Unlisted options produce advisory warnings rather than hard failures so retrofits remain visible.
        """
        if not self.available or not isinstance(typekey_info, dict):
            return None
        list_id = str(typekey_info.get("options") or "").strip()
        if not list_id:
            return None

        rules_by_code = self._get_rules_for_list(list_id)
        if not rules_by_code:
            return None

        tk = str(typekey_info.get("typekey") or "").strip().upper()
        series = str(typekey_info.get("series") or "").strip().upper()
        main_series = str(typekey_info.get("main_series") or "").strip().upper()
        tk_label = tk or f"list#{list_id}"

        tc_raw = (time_criteria or "").strip()
        tc_ym = parse_zeitkriterium_yyyymm(tc_raw) if tc_raw else None
        tc_valid = tc_ym is not None

        warnings: list[str] = []
        if tc_raw and not tc_valid:
            warnings.append(
                f"Invalid time_criteria '{tc_raw}' (expected BMW 4-digit MMYY or 6-digit YYYYMM); "
                "production-window date checks skipped."
            )

        unique_codes: list[str] = []
        seen_codes: set[str] = set()
        for raw_code in sa_codes or []:
            norm = _norm_opt_code(str(raw_code))
            if norm and norm not in seen_codes:
                seen_codes.add(norm)
                unique_codes.append(norm)

        valid_codes: list[str] = []
        valid_details: list[dict[str, Any]] = []
        out_of_window: list[dict[str, Any]] = []
        not_listed_for_typekey: list[str] = []

        for code in unique_codes:
            rules = rules_by_code.get(code)
            if not rules:
                not_listed_for_typekey.append(code)
                warnings.append(
                    f"SA '{code}' is not listed in factory options list #{list_id} for typekey '{tk_label}' "
                    "(advisory: retrofit, special/regional code, or outside offline KIS/ISTA option table)."
                )
                continue

            if tc_ym is None:
                valid_codes.append(code)
                valid_details.append(
                    {
                        "code": code,
                        "rules": [r.to_dict() for r in rules],
                        "windows": [r.window_label() for r in rules],
                    }
                )
                continue

            matched = [r for r in rules if r.covers(tc_ym)]
            if matched:
                valid_codes.append(code)
                valid_details.append(
                    {
                        "code": code,
                        "rules": [r.to_dict() for r in matched],
                        "windows": [r.window_label() for r in matched],
                    }
                )
            else:
                avail_windows = [r.window_label() for r in rules]
                out_of_window.append(
                    {
                        "code": code,
                        "time_criteria_yyyymm": tc_ym,
                        "available_windows": [r.to_dict() for r in rules],
                        "windows": avail_windows,
                    }
                )
                windows_desc = ", ".join(avail_windows)
                warnings.append(
                    f"SA '{code}' is outside factory production window for typekey '{tk_label}' "
                    f"at time_criteria '{tc_raw}' ({tc_ym}); available windows: {windows_desc}."
                )

        return {
            "typekey": tk,
            "series": series,
            "main_series": main_series,
            "options_list_id": list_id,
            "total_list_options": len(rules_by_code),
            "checked_count": len(unique_codes),
            "time_criteria": tc_raw,
            "time_criteria_yyyymm": tc_ym,
            "time_criteria_valid": tc_valid,
            "valid_codes": valid_codes,
            "valid_details": valid_details,
            "out_of_window": out_of_window,
            "not_listed_for_typekey": not_listed_for_typekey,
            "warnings": warnings,
        }

    def lookup_typekey_options(
        self,
        typekey_info: dict[str, Any] | None,
        *,
        code_filter: str = "",
        time_criteria: str = "",
        limit: int = 100,
    ) -> dict[str, Any]:
        """Returns matching factory options & production windows for a typekey."""
        if not self.available:
            return {
                "available": False,
                "error": "OpenCAFDMap data/fa/options.tsv.gz is not available.",
                "options": [],
                "total_matched": 0,
                "returned_count": 0,
                "truncated": False,
                "warnings": [],
            }
        if not isinstance(typekey_info, dict):
            return {
                "available": True,
                "error": "typekey_info is missing.",
                "options": [],
                "total_matched": 0,
                "returned_count": 0,
                "truncated": False,
                "warnings": [],
            }

        tk = str(typekey_info.get("typekey") or "").strip().upper()
        series = str(typekey_info.get("series") or "").strip().upper()
        main_series = str(typekey_info.get("main_series") or "").strip().upper()
        list_id = str(typekey_info.get("options") or "").strip()
        if not list_id:
            return {
                "available": True,
                "typekey": tk,
                "series": series,
                "main_series": main_series,
                "options_list_id": "",
                "error": f"Typekey '{tk or '(unknown)'}' has no factory options list ID in OpenCAFDMap.",
                "options": [],
                "total_matched": 0,
                "returned_count": 0,
                "truncated": False,
                "warnings": [],
            }

        rules_by_code = self._get_rules_for_list(list_id)
        tc_raw = (time_criteria or "").strip()
        tc_ym = parse_zeitkriterium_yyyymm(tc_raw) if tc_raw else None
        tc_valid = tc_ym is not None

        warnings: list[str] = []
        if tc_raw and not tc_valid:
            warnings.append(
                f"Invalid time_criteria '{tc_raw}' (expected BMW 4-digit MMYY or 6-digit YYYYMM); "
                "returning options without date filtering."
            )
        if not rules_by_code:
            warnings.append(f"Options list #{list_id} was not found in data/fa/options.tsv.gz.")

        raw_filter = (code_filter or "").strip().upper()
        norm_filter = _norm_opt_code(raw_filter) if raw_filter else ""
        eff_limit = max(0, int(limit))

        matched_items: list[dict[str, Any]] = []
        for code in sorted(rules_by_code):
            if raw_filter and ((not norm_filter or norm_filter not in code) and raw_filter not in code):
                continue
            rules = rules_by_code[code]
            if tc_ym is not None:
                active_rules = [r for r in rules if r.covers(tc_ym)]
                if not active_rules:
                    continue
            else:
                active_rules = rules
            matched_items.append(
                {
                    "code": code,
                    "flags": sorted({r.flag for r in active_rules}),
                    "windows": [r.window_label() for r in active_rules],
                    "rules": [r.to_dict() for r in active_rules],
                }
            )

        total_matched = len(matched_items)
        sliced = matched_items[:eff_limit]
        return {
            "available": True,
            "typekey": tk,
            "series": series,
            "main_series": main_series,
            "options_list_id": list_id,
            "total_list_options": len(rules_by_code),
            "code_filter": raw_filter,
            "time_criteria": tc_raw,
            "time_criteria_yyyymm": tc_ym,
            "time_criteria_valid": tc_valid,
            "total_matched": total_matched,
            "returned_count": len(sliced),
            "truncated": total_matched > len(sliced),
            "options": sliced,
            "warnings": warnings,
        }


__all__ = [
    "FLAG_LABELS",
    "FaOptionRule",
    "FaOptionsValidator",
    "_norm_opt_code",
    "flag_label",
    "parse_zeitkriterium_yyyymm",
]
