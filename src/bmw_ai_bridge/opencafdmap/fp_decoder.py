"""Offline Vehicle Profile (FP) categories and criteria decoder backed by OpenCAFDMap TSVs."""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SOURCE_VERIFIED = "fp_verified"
SOURCE_TYPEKEY = "fp_typekey"
SOURCE_CURATED = "fp_curated"

_CATEGORIES_FILE = "fp_categories.tsv"
_VERIFIED_FILE = "fp_crits_verified.tsv"
_TYPEKEY_FILE = "fp_crits_typekey.tsv"
_CURATED_FILE = "fp_crits_curated.tsv"

_CATEGORY_KEY_RE = re.compile(r"^CATEGORY_([0-9]+)$", re.IGNORECASE)

# Canonical highlight ordering: drive type, dev series, body style, steering, fuel, region, then secondary attributes.
_HIGHLIGHT_CAT_PRIORITY: dict[int, int] = {
    cat_id: idx
    for idx, cat_id in enumerate((0, 1, 4, 7, 11, 17, 19, 13, 12, 23, 38, 39, 28, 35, 34, 25))
}


@dataclass(frozen=True)
class _CriterionEntry:
    crit: int
    cat: int
    label: str
    source: str
    verified: bool
    evidence: str = ""
    short: str = ""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _coerce_int(value: Any) -> int | None:
    if _is_strict_int(value):
        return int(value)
    if isinstance(value, str):
        raw = value.strip()
        if raw and raw.isascii() and (raw.isdigit() or (raw[0] == "-" and raw[1:].isdigit())):
            try:
                return int(raw)
            except ValueError:
                return None
    return None


def _parse_category_key_id(cat_key: str) -> int | None:
    match = _CATEGORY_KEY_RE.match(cat_key.strip())
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _iter_tsv_rows(path: Path) -> list[list[str]]:
    if not path.is_file():
        return []
    rows: list[list[str]] = []
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        rows.append(raw_line.split("\t"))
    return rows


class FpCriteriaDecoder:
    """Thread-safe, lazy-loaded decoder for OpenCAFDMap Vehicle Profile (FP) categories and criteria.

    Reads the four TSV tables under ``data_dir``:
      - ``fp_categories.tsv``     (``cat\\tname``)
      - ``fp_crits_verified.tsv`` (``crit\\tcat\\tlabel\\tevidence``, priority 1, verified=True)
      - ``fp_crits_typekey.tsv``  (``crit\\tcat\\tlabel\\tevidence``, priority 2, verified=True)
      - ``fp_crits_curated.tsv``  (``crit\\tcat\\tlabel\\tshort``, priority 3, verified=False)
    """

    def __init__(self, data_dir: Path) -> None:
        self.data_dir: Path = Path(data_dir)
        self._lock = threading.RLock()
        self._loaded = False
        self._categories: dict[int, str] = {}
        self._verified: dict[tuple[int, int], _CriterionEntry] = {}
        self._typekey: dict[tuple[int, int], _CriterionEntry] = {}
        self._curated: dict[tuple[int, int], _CriterionEntry] = {}
        self._merged_by_pair: dict[tuple[int, int], _CriterionEntry] = {}
        self._cats_by_crit: dict[int, tuple[int, ...]] = {}

    def _tsv_paths(self) -> tuple[Path, Path, Path, Path]:
        return (
            self.data_dir / _CATEGORIES_FILE,
            self.data_dir / _VERIFIED_FILE,
            self.data_dir / _TYPEKEY_FILE,
            self.data_dir / _CURATED_FILE,
        )

    @property
    def available(self) -> bool:
        """Return True if at least one of the four FP TSV tables exists on disk."""
        return any(path.is_file() for path in self._tsv_paths())

    def reload(self) -> None:
        """Clear all in-memory caches and force lazy reload on the next lookup."""
        with self._lock:
            self._loaded = False
            self._categories.clear()
            self._verified.clear()
            self._typekey.clear()
            self._curated.clear()
            self._merged_by_pair.clear()
            self._cats_by_crit.clear()

    def _ensure_loaded_locked(self) -> None:
        if self._loaded:
            return
        if not self.available:
            return

        cat_path, verified_path, typekey_path, curated_path = self._tsv_paths()

        categories: dict[int, str] = {}
        for cols in _iter_tsv_rows(cat_path):
            if len(cols) < 2:
                continue
            cat_id = _coerce_int(cols[0])
            name = cols[1].strip()
            if cat_id is not None and name:
                categories[cat_id] = name

        verified = self._parse_criteria_file(
            verified_path,
            source=SOURCE_VERIFIED,
            verified=True,
            fourth_col_is_short=False,
        )
        typekey = self._parse_criteria_file(
            typekey_path,
            source=SOURCE_TYPEKEY,
            verified=True,
            fourth_col_is_short=False,
        )
        curated = self._parse_criteria_file(
            curated_path,
            source=SOURCE_CURATED,
            verified=False,
            fourth_col_is_short=True,
        )

        # Merge in reverse priority order so fp_verified > fp_typekey > fp_curated.
        merged: dict[tuple[int, int], _CriterionEntry] = {}
        merged.update(curated)
        merged.update(typekey)
        merged.update(verified)

        cats_map: dict[int, set[int]] = {}
        for crit_id, cat_id in merged:
            cats_map.setdefault(crit_id, set()).add(cat_id)

        self._categories = categories
        self._verified = verified
        self._typekey = typekey
        self._curated = curated
        self._merged_by_pair = merged
        self._cats_by_crit = {crit_id: tuple(sorted(cat_ids)) for crit_id, cat_ids in cats_map.items()}
        self._loaded = True

    @staticmethod
    def _parse_criteria_file(
        path: Path,
        *,
        source: str,
        verified: bool,
        fourth_col_is_short: bool,
    ) -> dict[tuple[int, int], _CriterionEntry]:
        entries: dict[tuple[int, int], _CriterionEntry] = {}
        for cols in _iter_tsv_rows(path):
            if len(cols) < 3:
                continue
            crit_id = _coerce_int(cols[0])
            cat_id = _coerce_int(cols[1])
            label = cols[2].strip()
            if crit_id is None or cat_id is None or not label:
                continue
            fourth = cols[3].strip() if len(cols) >= 4 else ""
            entry = _CriterionEntry(
                crit=crit_id,
                cat=cat_id,
                label=label,
                source=source,
                verified=verified,
                evidence="" if fourth_col_is_short else fourth,
                short=fourth if fourth_col_is_short else "",
            )
            entries[(crit_id, cat_id)] = entry
        return entries

    def _resolve_entry_locked(self, crit_id: int, cat_id: int | None = None) -> _CriterionEntry | None:
        if cat_id is not None:
            return self._merged_by_pair.get((crit_id, cat_id))

        candidate_cats = self._cats_by_crit.get(crit_id)
        if not candidate_cats or len(candidate_cats) != 1:
            return None
        return self._merged_by_pair.get((crit_id, candidate_cats[0]))

    def _format_entry_locked(self, entry: _CriterionEntry) -> dict[str, Any]:
        result: dict[str, Any] = {
            "crit": entry.crit,
            "cat": entry.cat,
            "category_name": self._categories.get(entry.cat),
            "label": entry.label,
            "source": entry.source,
            "verified": entry.verified,
            "evidence": entry.evidence,
        }
        if entry.short:
            result["short"] = entry.short
        return result

    def lookup_category(self, cat_id: int) -> str | None:
        """Return the human-readable FP category name for ``cat_id``, or None if unknown."""
        if not _is_strict_int(cat_id):
            return None
        with self._lock:
            self._ensure_loaded_locked()
            return self._categories.get(cat_id)

    def lookup_criterion(self, crit_id: int, cat_id: int | None = None) -> dict[str, Any] | None:
        """Look up an FP criterion using priority fp_verified > fp_typekey > fp_curated.

        When ``cat_id`` is provided, matches the exact ``(crit_id, cat_id)`` pair.
        When ``cat_id`` is None, returns a match only if ``crit_id`` maps unambiguously
        to a single category across the loaded tables.
        """
        if not _is_strict_int(crit_id):
            return None
        if cat_id is not None and not _is_strict_int(cat_id):
            return None
        with self._lock:
            self._ensure_loaded_locked()
            entry = self._resolve_entry_locked(crit_id, cat_id)
            if entry is None:
                return None
            return self._format_entry_locked(entry)

    def _enrich_criteria_map_locked(self, criteria_by_category: dict[str, Any]) -> dict[str, Any] | None:
        decoded_count = 0
        verified_count = 0
        summary_categories: dict[str, list[dict[str, Any]]] = {}
        seen_summary_pairs: set[tuple[int, int]] = set()
        highlight_candidates: list[tuple[int, int, str]] = []

        for cat_key, items in criteria_by_category.items():
            if not isinstance(items, list):
                continue
            fallback_cat_id = _parse_category_key_id(str(cat_key))
            for item in items:
                if not isinstance(item, dict):
                    continue
                crit_id = _coerce_int(item.get("value"))
                if crit_id is None:
                    continue
                raw_cat = item.get("category_id")
                cat_id = _coerce_int(raw_cat)
                if cat_id is None:
                    if fallback_cat_id is not None:
                        cat_id = fallback_cat_id
                    elif raw_cat is not None and not (isinstance(raw_cat, str) and not raw_cat.strip()):
                        continue

                entry = self._resolve_entry_locked(crit_id, cat_id)
                resolved_cat_id = entry.cat if entry is not None else cat_id
                resolved_cat_name = (
                    self._categories.get(resolved_cat_id)
                    if resolved_cat_id is not None
                    else None
                )

                if entry is None:
                    if resolved_cat_name:
                        item["opencafdmap_category"] = resolved_cat_name
                    continue

                # Strictly additive metadata; never overwrite PSdZ name_en / name_de.
                item["opencafdmap_label"] = entry.label
                item["opencafdmap_source"] = entry.source
                item["opencafdmap_verified"] = entry.verified
                if resolved_cat_name:
                    item["opencafdmap_category"] = resolved_cat_name
                if entry.short:
                    item["opencafdmap_short"] = entry.short

                decoded_count += 1
                if entry.verified:
                    verified_count += 1

                pair = (entry.crit, entry.cat)
                if pair not in seen_summary_pairs:
                    seen_summary_pairs.add(pair)
                    display_cat = resolved_cat_name or str(item.get("category") or cat_key)
                    summary_entry: dict[str, Any] = {
                        "crit": entry.crit,
                        "label": entry.label,
                        "verified": entry.verified,
                        "source": entry.source,
                    }
                    if entry.short:
                        summary_entry["short"] = entry.short
                    summary_categories.setdefault(display_cat, []).append(summary_entry)

                    rank = _HIGHLIGHT_CAT_PRIORITY.get(entry.cat, len(_HIGHLIGHT_CAT_PRIORITY) + entry.cat)
                    highlight_text = entry.short or entry.label
                    highlight_candidates.append((rank, len(highlight_candidates), highlight_text))

        if decoded_count == 0:
            return None

        highlight_candidates.sort(key=lambda row: (row[0], row[1]))
        highlights: list[str] = []
        seen_highlights: set[str] = set()
        for _, _, text in highlight_candidates:
            if text not in seen_highlights:
                seen_highlights.add(text)
                highlights.append(text)

        return {
            "decoded_count": decoded_count,
            "verified_count": verified_count,
            "categories": summary_categories,
            "highlights": highlights,
        }

    def _enrich_single_payload_locked(self, target: dict[str, Any]) -> None:
        criteria_a = target.get("criteria_by_category")
        if isinstance(criteria_a, dict):
            summary_a = self._enrich_criteria_map_locked(criteria_a)
            if summary_a is not None:
                target["opencafdmap_fp_summary"] = summary_a

        criteria_b = target.get("criteria_by_category_b")
        if isinstance(criteria_b, dict) and not target.get("fp_error_b"):
            summary_b = self._enrich_criteria_map_locked(criteria_b)
            if summary_b is not None:
                target["opencafdmap_fp_summary_b"] = summary_b

    def enrich_fp_payload(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Non-destructively enrich a ``decode_fa_fp`` payload (and nested ``psdz_validation``) in place."""
        if not isinstance(payload, dict):
            return payload
        with self._lock:
            if not self.available:
                return payload
            self._ensure_loaded_locked()
            self._enrich_single_payload_locked(payload)
            psdz_validation = payload.get("psdz_validation")
            if isinstance(psdz_validation, dict):
                self._enrich_single_payload_locked(psdz_validation)
        return payload

    def stats(self) -> dict[str, Any]:
        """Return availability and row counts for each loaded FP table."""
        with self._lock:
            avail = self.available
            if avail:
                self._ensure_loaded_locked()
            return {
                "available": avail,
                "categories_count": len(self._categories),
                "verified_criteria_count": len(self._verified),
                "typekey_criteria_count": len(self._typekey),
                "curated_criteria_count": len(self._curated),
            }


__all__ = [
    "FpCriteriaDecoder",
    "SOURCE_CURATED",
    "SOURCE_TYPEKEY",
    "SOURCE_VERIFIED",
]
