from __future__ import annotations

import re
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..file_io import (
    atomic_write_xml,
    cross_process_file_lock as _cheatsheet_file_lock,
    parse_xml_keep_comments,
    resolve_safe_child_path,
    xml_local_tag as _local_tag,
)
from ..mcp_helpers import safe_filename_slug
from ..presets import BMW_SERIES_TO_VERBUND, KNOWN_MAINSERIES, normalize_chassis_code
from .models import (
    _MAX_CHEATSHEET_BYTES,
    CheatsheetEntry,
    CheatsheetPatch,
    UNDO_DESCRIPTION_PREFIX,
    _extract_cafd_version,
    extract_cafd_prefix,
)
from .parser import _iter_cheatsheet_code_nodes, parse_cheatsheet_xml
from .validator import mark_unpaired_undo_codes, save_cheatsheet_entries_atomic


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

        # "F48" also covers entries tagged with its family ("F056"), and "F056" covers every chassis of that family.
        ser_chassis = normalize_chassis_code(ser_u)
        ser_family = ser_u if ser_u in KNOWN_MAINSERIES else BMW_SERIES_TO_VERBUND.get(ser_chassis, "")
        untagged_count = 0

        matched: list[CheatsheetEntry] = []
        for e in entries:
            if caf_prefix and e.cafd_id.upper() != caf_prefix:
                continue
            # Honor CAFD version filter when both query and cheatsheet specify a version triplet (#317)
            if caf_ver_filter and e.cafd_version and e.cafd_version != caf_ver_filter:
                continue
            if ser_u and e.series:
                e_tags = {s.upper() for s in e.series}
                e_chassis = {normalize_chassis_code(s) for s in e_tags}
                same_family = bool(ser_family) and (
                    ser_family in e_tags
                    or (ser_u in KNOWN_MAINSERIES and any(BMW_SERIES_TO_VERBUND.get(s) == ser_family for s in e_chassis))
                )
                if ser_u not in e_tags and ser_chassis not in e_chassis and not same_family:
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
            if ser_u and not e.series:
                untagged_count += 1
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
        if untagged_count:
            out["untagged_series_count"] = untagged_count
            out["untagged_series_note"] = (
                f"{untagged_count} more entries match but have no series tag, so it is unknown whether they fit {ser_u}. "
                "Search without `series` (or by caf_id) to see them."
            )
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
        # One write path for single entries and primary+UNDO batches, so both keep the UNDO pairing consistent
        saved = save_cheatsheet_entries_atomic(
            self,
            caf_id=caf_id,
            entries_spec=[{"role": "primary", "description": description, "patches": patches, "mode": mode, "overwrite": overwrite}],
            ecu_name=ecu_name,
            series=series,
            author=author,
            filename=filename,
            file_mode=mode,
        )[0]
        saved.pop("role", None)
        return saved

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
        existing_size = xml_path.stat().st_size
        if existing_size > _MAX_CHEATSHEET_BYTES:
            raise ValueError(
                f"Existing cheatsheet XML '{xml_path.name}' ({existing_size} bytes) exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit."
            )
        try:
            tree = parse_xml_keep_comments(xml_path)
            root = tree.getroot()
        except (ET.ParseError, LookupError, UnicodeError) as exc:
            raise ValueError(f"Existing cheatsheet XML '{xml_path.name}' is malformed and cannot be edited: {exc}") from exc
        parent_map = {child: parent for parent in root.iter() for child in parent}
        file_slug = safe_filename_slug(xml_path.stem, max_len=32).lower()
        removed = False
        same_cafd_codes: dict[ET.Element, tuple[str, list[CheatsheetPatch]]] = {}

        for (
            cafd_el,
            code_el,
            cur_cafd_id,
            cur_cafd_version,
            _ecu_name,
            _desc,
            _author,
            _series,
            cur_patches,
            _skipped,
            cur_id,
        ) in list(_iter_cheatsheet_code_nodes(root, xml_path.name, file_slug)):
            if (cur_cafd_id, cur_cafd_version) == (target_entry.cafd_id, target_entry.cafd_version):
                same_cafd_codes[code_el] = ("", cur_patches)
            if cur_id.lower() == target_entry.cheat_id.lower():
                code_parent = parent_map.get(code_el)
                if code_parent is not None:
                    code_parent.remove(code_el)
                    removed = True
                    # Prune empty <cafd> container if no <code> elements (or comments, e.g. disabled codes) remain inside it
                    if not any(_local_tag(c.tag) == "code" or c.tag is ET.Comment for c in cafd_el.iter()):
                        cafd_parent = parent_map.get(cafd_el)
                        if cafd_parent is not None:
                            cafd_parent.remove(cafd_el)
        if not removed:
            raise KeyError(f"Could not locate XML element for cheat_id '{cheat_id}' in '{xml_path.name}'.")

        # An UNDO of the deleted entry stays (it may still be wanted), but stops being offered as a valid pair
        mark_unpaired_undo_codes(
            list(same_cafd_codes),
            description=target_entry.description,
            old_key=target_entry.content_key,
            old_patches=target_entry.patches,
            patches_by_code=same_cafd_codes,
        )

        remaining = sum(1 for el in root.iter() if _local_tag(el.tag) == "code")
        if remaining == 0 and not any(el.tag is ET.Comment for el in root.iter()):  # comments may hold disabled codes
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
        undo_desc = f"{UNDO_DESCRIPTION_PREFIX}{target_entry.description}".lower()
        stale_undo_ids = [
            e.cheat_id
            for e in parse_cheatsheet_xml(xml_path)[0]
            if e.undo_state == "stale"
            and (e.cafd_id, e.cafd_version) == (target_entry.cafd_id, target_entry.cafd_version)
            and e.description.lower() == undo_desc
        ]
        return {
            "ok": True,
            "action": "deleted",
            "deleted_cheat_id": target_entry.cheat_id,
            "file": xml_path.name,
            "path": str(xml_path),
            "remaining_entries_in_file": remaining,
            "file_removed": False,
            **({"stale_undo_cheat_ids": stale_undo_ids} if stale_undo_ids else {}),
        }


__all__ = ["CheatsheetCatalog"]
