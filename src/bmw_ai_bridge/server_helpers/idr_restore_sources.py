"""Ties every individual-data restore step of a TAL to the verified IDR backup it may read from."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Sequence
from xml.sax.saxutils import escape, unescape

from ..file_io import atomic_write_text
from ..safety.validators import master_ecu_hex, normalize_tal_diag_address
from ..vin_policy import document_vin_matches
from .tal_lines import _INACTIVE_TAL_STATUSES, tal_line_address

IDR_BACKUP_FILENAME = "IDBackup.bak"
# Only excuses steps without any data source; a step that names one is always checked.
_INACTIVE = _INACTIVE_TAL_STATUSES | {"inactive"}


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1].lower() if isinstance(tag, str) else ""


def _attr(el: ET.Element, name: str) -> str:
    return next(((v or "").strip() for k, v in el.attrib.items() if _local(k) == name), "")


def _hex(text: str | None) -> str:
    return re.sub(r"[^0-9A-F]", "", re.sub(r"0X", "", (text or "").upper()))


def _record(el: ET.Element) -> tuple[int, str]:
    try:
        ident = int(_attr(el, "dataidentifier"), 16)
    except ValueError:
        ident = -1
    return ident, _hex(el.text)


def read_idr_backup_vin(path: Path) -> str:
    """VIN that E-Sys stored inside `IDBackup.bak`, or "" when the file is not readable as such."""
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, OSError, ValueError):
        return ""
    return _attr(root, "vin").upper() if _local(root.tag) == "applicationbackupdata" else ""


def _refuse(code: str, text: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "blocked_by_safety": True, "error_code": code, "error": text, **extra}


def _inside(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root)
    except (OSError, ValueError):
        return False


class _Backup:
    """The parts of one `IDBackup.bak` that decide what E-Sys would write into an ECU."""

    def __init__(self, path: Path) -> None:
        root = ET.parse(path).getroot()
        if _local(root.tag) != "applicationbackupdata":
            raise ValueError(f"root element is <{_local(root.tag)}>, not <ApplicationBackupData>")
        self.vin = _attr(root, "vin").upper()
        self.files: dict[int, list[str]] = {}
        self.records: dict[int, set[tuple[int, str]]] = {}
        for app in (e for e in root.iter() if _local(e.tag) == "applicationdata"):
            addr = -1
            for el in app.iter():
                if _local(el.tag) == "ecuid":
                    # E-Sys writes this address in decimal, unlike the hexadecimal one in the TAL.
                    raw = _attr(el, "diagnosticaddress")
                    addr = int(raw) if raw.isdigit() else -1
                    break
            self.files.setdefault(addr, []).extend(
                f for f in (_attr(e, "savedtofile") for e in app.iter()) if f
            )
            self.records.setdefault(addr, set()).update(
                _record(e) for e in app.iter() if _local(e.tag) == "datarecord"
            )


_LOAD_FROM_RE = re.compile(r"""(\bloadFromFile\s*=\s*)("[^"]*"|'[^']*')""")
_ATTR_ENTITIES = {'"': "&quot;", "'": "&apos;"}


def point_restore_sources_at(tal_path: Path, snapshot_dir: Path | str, backup_dir: Path | str) -> dict[str, Any] | None:
    """Rewrites restore sources of a generated TAL from the temporary snapshot to the backup it was copied from.

    PSdZ writes the folder it read into the TAL. The snapshot is deleted when the plan ends, so a TAL naming it could
    never be executed. A source outside the snapshot is refused, not moved.
    """
    snap = Path(snapshot_dir).resolve()
    target = Path(backup_dir).resolve()
    outside: list[str] = []

    def move(m: re.Match[str]) -> str:
        raw = unescape(m.group(2)[1:-1], {v: k for k, v in _ATTR_ENTITIES.items()})
        if not raw.strip():
            return m.group(0)
        if not Path(raw).is_absolute() or not _inside(Path(raw), snap):
            outside.append(raw)
            return m.group(0)
        return f'{m.group(1)}"{escape(str(target / Path(raw).resolve().relative_to(snap)), _ATTR_ENTITIES)}"'

    try:
        text = _LOAD_FROM_RE.sub(move, tal_path.read_text(encoding="utf-8"))
        ET.fromstring(text.encode("utf-8"))
    except (OSError, ValueError, ET.ParseError) as exc:
        return _refuse("ERR_INVALID_TAL", f"Cannot rewrite restore sources in '{tal_path.name}': {exc}")
    if outside:
        return _refuse(
            "ERR_IDR_SOURCE_UNVERIFIED",
            f"The generated restore TAL reads {outside}, which is outside the verified backup copy.",
            restore_source=outside[0],
        )
    atomic_write_text(tal_path, text, encoding="utf-8")
    return None


def check_tal_restore_sources(
    tal_path: Path | str,
    backup_dir: Path | str,
    target_vin: str,
    *,
    include_ecus_hex: Sequence[str] | None = None,
    exclude_ecus_hex: Sequence[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Lists the restore sources of a TAL, or refuses when one is not covered by the verified backup.

    E-Sys restores from `loadFromFile` in the TAL (and from records embedded in light steps), not from the backup
    directory given to the tool. `backup_dir` must already have passed the manifest and VIN check.
    """
    root_dir = Path(backup_dir).resolve()
    try:
        tal = ET.parse(tal_path).getroot()
    except (ET.ParseError, OSError) as exc:
        return [], _refuse("ERR_INVALID_TAL", f"Cannot read restore sources from TAL '{Path(tal_path).name}': {exc}")
    vin = (target_vin or "").strip().upper()
    inc = {normalize_tal_diag_address(a) for a in (include_ecus_hex or [])} - {""}
    exc_set = {normalize_tal_diag_address(a) for a in (exclude_ecus_hex or [])} - {""}
    cache: dict[Path, _Backup] = {}
    sources: list[dict[str, Any]] = []

    def load(path: Path, ecu: str) -> tuple[_Backup | None, dict[str, Any] | None]:
        if path in cache:
            return cache[path], None
        try:
            bak = _Backup(path)
        except (ET.ParseError, OSError, ValueError) as err:
            return None, _refuse("ERR_IDR_SOURCE_UNVERIFIED", f"Restore source '{path}' for ECU {ecu} is not a readable E-Sys backup: {err}")
        if bak.vin and vin and not document_vin_matches(bak.vin, vin):
            return None, _refuse(
                "ERR_VIN_MISMATCH",
                f"Restore source '{path}' was saved from VIN '{bak.vin}', not from target VIN '{vin}'.",
                source_vin=bak.vin,
                target_vin=vin,
            )
        cache[path] = bak
        return bak, None

    for line in (e for e in tal.iter() if _local(e.tag) == "talline"):
        raw_addr = _attr(line, "diagaddress") or _attr(line, "diagaddr")
        full_addr = tal_line_address(line)
        norm = master_ecu_hex(full_addr)
        if (inc and norm and norm not in inc) or (norm and norm in exc_set):
            continue
        ecu = f"0x{norm.upper()}" if norm else (raw_addr or "<no address>")
        addr = int(full_addr, 16) if full_addr else -2
        line_off = _attr(line, "status").lower() in _INACTIVE
        for cat in (e for e in line.iter() if _local(e.tag) == "idrestore"):
            cat_off = line_off or _attr(cat, "status").lower() in _INACTIVE
            for ta in cat:
                kind = _local(ta.tag)
                if kind not in ("idrestoreta", "idrestorelightta"):
                    continue
                off = cat_off or _attr(ta, "status").lower() in _INACTIVE
                src = _attr(ta, "loadfromfile")
                records = {_record(e) for e in ta.iter() if _local(e.tag) == "datarecord"}
                if not src and not records:
                    if off:
                        continue
                    return [], _refuse(
                        "ERR_IDR_SOURCE_MISSING",
                        f"The restore step for ECU {ecu} names no data source, so E-Sys would fail in the middle of the run. "
                        "Generate the restore TAL from the backup first (esys_idr, restore_live).",
                    )
                if src:
                    path = Path(src)
                    if not path.is_absolute() or not _inside(path, root_dir) or not path.is_file():
                        return [], _refuse(
                            "ERR_IDR_SOURCE_UNVERIFIED",
                            f"The restore step for ECU {ecu} reads '{src}', which is not a file inside the verified backup "
                            f"'{root_dir}'. E-Sys would write data that was never checked against this vehicle.",
                            restore_source=src,
                            verified_backup_dir=str(root_dir),
                        )
                    path = path.resolve()
                    bak, err = load(path, ecu)
                    if bak is None:
                        return [], err
                    if addr not in bak.files:
                        return [], _refuse("ERR_IDR_SOURCE_UNVERIFIED", f"Restore source '{path}' holds no data for ECU {ecu}.")
                    for name in bak.files[addr]:
                        part = path.parent / name
                        if Path(name).is_absolute() or not _inside(part, root_dir) or not part.is_file():
                            return [], _refuse(
                                "ERR_IDR_SOURCE_UNVERIFIED",
                                f"Backup '{path}' refers to '{name}' for ECU {ecu}, which is missing or outside the verified backup.",
                                restore_source=name,
                            )
                    sources.append({"ecu_hex": ecu, "kind": "file", "source": str(path)})
                if records:
                    match = ""
                    for path in sorted(root_dir.rglob(IDR_BACKUP_FILENAME)):
                        bak, err = load(path.resolve(), ecu)
                        if bak is None:
                            return [], err
                        if records <= bak.records.get(addr, set()):
                            match = str(path)
                            break
                    if not match:
                        return [], _refuse(
                            "ERR_IDR_SOURCE_UNVERIFIED",
                            f"The restore step for ECU {ecu} carries embedded data that does not match the verified backup "
                            f"'{root_dir}'. Generate the restore TAL from that backup.",
                            verified_backup_dir=str(root_dir),
                        )
                    sources.append({"ecu_hex": ecu, "kind": "embedded", "source": match, "records": len(records)})
    return sources, None
