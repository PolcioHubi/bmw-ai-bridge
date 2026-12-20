from __future__ import annotations

import re
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..file_io import (
    atomic_write_bytes,
    atomic_write_xml,
    cross_process_file_lock as _cheatsheet_file_lock,
    resolve_safe_child_path,
    xml_local_tag as _local_tag,
)
from ..mcp_helpers import safe_filename_slug
from ..presets import normalize_chassis_code
from .models import (
    _MAX_CHEATSHEET_BYTES,
    CheatsheetEntry,
    _build_patch_signature,
    _extract_cafd_version,
    _split_series,
    extract_cafd_prefix,
)
from .parser import (
    _iter_cheatsheet_code_nodes,
    _iter_direct_codes_under_cafd,
    build_code_xml_element,
    normalize_patches_for_xml,
    parse_cheatsheet_xml,
)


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
        norm_patches = normalize_patches_for_xml(patches)

        target_path = self._resolve_safe_xml_path(filename)
        series_list = _split_series(",".join(series) if isinstance(series, list) else str(series or ""))
        ecu_clean = (ecu_name or "").strip()
        author_clean = (author or "AI-Bridge").strip() or "AI-Bridge"

        # Serialize full read-modify-write-verify cycle under thread + cross-process lock (#149)
        with self._lock, _cheatsheet_file_lock(target_path.with_suffix(".xml.lock")):
            prev_file_bytes: bytes | None = None
            if target_path.exists():
                existing_size = target_path.stat().st_size
                if existing_size > _MAX_CHEATSHEET_BYTES:
                    raise ValueError(
                        f"Existing cheatsheet XML '{target_path.name}' ({existing_size} bytes) exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit."
                    )
                prev_file_bytes = target_path.read_bytes()
            # Load existing XML tree or create a fresh <FDL> document
            if target_path.exists() and eff_mode != "overwrite_file":
                try:
                    tree = ET.parse(target_path)
                    root = tree.getroot()
                except (ET.ParseError, LookupError, UnicodeError) as exc:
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
            code_el, expected_patch_sig = build_code_xml_element(
                cafd_el,
                desc_clean=desc_clean,
                ecu_clean=ecu_clean,
                author_clean=author_clean,
                series_list=series_list,
                norm_patches=norm_patches,
            )

            # Atomic write with pre-replace size + XML parse validation (#150) and rollback on round-trip failure (#638)
            atomic_write_xml(
                target_path,
                tree,
                max_bytes=_MAX_CHEATSHEET_BYTES,
                verify_parse=True,
                indent_space="  ",
            )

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
                    atomic_write_bytes(target_path, prev_file_bytes)
                else:
                    target_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"Saved XML to '{target_path.name}', but round-trip verification failed (missing, incomplete, or mismatched patch signature; reverted)."
                )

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
        existing_size = xml_path.stat().st_size
        if existing_size > _MAX_CHEATSHEET_BYTES:
            raise ValueError(
                f"Existing cheatsheet XML '{xml_path.name}' ({existing_size} bytes) exceeds {_MAX_CHEATSHEET_BYTES} byte safety limit."
            )
        try:
            tree = ET.parse(xml_path)
            root = tree.getroot()
        except (ET.ParseError, LookupError, UnicodeError) as exc:
            raise ValueError(f"Existing cheatsheet XML '{xml_path.name}' is malformed and cannot be edited: {exc}") from exc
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


__all__ = ["CheatsheetCatalog"]
