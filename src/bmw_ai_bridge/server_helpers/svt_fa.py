"""SVT/FA/TAL XML parsing, ECU/CAFD extraction, IDR backup VIN validation, and E-Sys target resolution."""

from __future__ import annotations

import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..arbiter import VehicleBusArbiter
from ..bmw_dictionaries import _extract_ecu_diag_from_element
from ..clients.esys_client import is_nhtsa_valid_vin, resolve_installed_esys_project
from ..config import BridgeConfig, load_config
from ..file_io import atomic_write_text
from ..orchestrator import (
    _assert_no_symlink_or_junction,
    extract_series_from_fa as _extract_series_from_fa,
)
from ..presets import resolve_bmw_platform
from ..safety import (
    extract_fa_xml_vin,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    fa_vins_match_target,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
)
from .idr_restore_sources import IDR_BACKUP_FILENAME, read_idr_backup_vin
from .transport import _fresh_vehicle_ctx


def _load_config_dynamic(*args: Any, **kwargs: Any) -> BridgeConfig:
    """Resolves `bmw_ai_bridge.server.load_config` dynamically so monkeypatches on server.load_config apply."""
    srv_mod = sys.modules.get("bmw_ai_bridge.server")
    fn = getattr(srv_mod, "load_config", None) if srv_mod is not None else None
    if callable(fn):
        return fn(*args, **kwargs)
    return load_config(*args, **kwargs)


def _is_usable_svt_xml(xml_raw: Any, ecus_list: Any = None) -> bool:
    if not isinstance(xml_raw, str) or not xml_raw.strip():
        return False
    if ecus_list is not None:
        return isinstance(ecus_list, list) and len(ecus_list) > 0
    return "<ecu" in xml_raw.lower()


def _extract_ecus_from_svt(svt_xml_path: Path) -> list[str]:
    """Reads diagnostic hex addresses from an SVT_ist.xml file (supports modern <diagnosticAddress physicalOffset=.../> & legacy <diagAddress>)."""
    if not svt_xml_path.exists():
        return []
    found: list[str] = []
    seen: set[str] = set()

    def _add_addr(raw: str, *, default_base: int = 10) -> None:
        s = (raw or "").strip()
        if not s:
            return
        try:
            if s.lower().startswith("0x"):
                val = int(s, 16)
            elif default_base == 16:
                val = int(s, 16)
            else:
                val = int(s, 10)
            if 0 <= val <= 0xFF:
                hx = f"0x{val:02X}"
                if hx not in seen:
                    seen.add(hx)
                    found.append(hx)
        except ValueError:
            pass

    try:
        root = ET.parse(svt_xml_path).getroot()
        saw_ecu = False
        for el in root.iter():
            if el.tag.split("}")[-1].lower() == "ecu":
                saw_ecu = True
                norm = _extract_ecu_diag_from_element(el)
                if not norm:
                    return []
                if norm:
                    _add_addr(norm, default_base=16)
        if not saw_ecu:
            for el in root.iter():
                local = el.tag.split("}")[-1].lower()
                if local == "diagnosticaddress":
                    hx_attr = el.attrib.get("physicalOffsetAsHex") or el.attrib.get("offsetAsHex")
                    dec_attr = el.attrib.get("physicalOffset") or el.attrib.get("offset")
                    if hx_attr:
                        _add_addr(hx_attr, default_base=16)
                    elif dec_attr:
                        _add_addr(dec_attr, default_base=10)
                    elif el.text and el.text.strip():
                        _add_addr(el.text, default_base=10)
                elif local == "diagaddress" and el.text:
                    _add_addr(el.text, default_base=16)
    except Exception:
        pass
    return found


def _extract_ecus_from_tal(tal_xml_path: Path) -> list[str]:
    """Reads ECU diagnostic hex addresses from a PSdZ TAL XML file (<talLine diagAddress="...">).

    NOTE: Per official BMW PSdZ `psdz-api.jar!/xsd/psdz/tal.xsd` (`[a-fA-F0-9]{2}` / `{6}`) and
    `TalLineConverter` (`Integer.parseInt(diagAddress, 16)` / `NumberFormats.formatAsTwoDigitHex`),
    `<talLine diagAddress>` is HEX (e.g. `"12"` = DME 0x12, `"40"` = BDC 0x40), unlike `talfilter.xsd`
    `<diagAdr>` which is `xsd:unsignedByte` decimal (`"18"`, `"64"`).
    """
    if not tal_xml_path.exists():
        return []
    from .coding_validation import parse_tal_lines
    try:
        lines = parse_tal_lines(ET.parse(tal_xml_path).getroot())
    except (ET.ParseError, OSError):
        return []
    return list(dict.fromkeys(f"0x{line.ecu_hex.upper()}" for line in lines if line.ecu_hex
                              and line.is_active and (not line.has_explicit_categories or line.active_categories)))


def _extract_svt_cafds_for_ecu(svt_xml_path: Path, ecu_norm_hex: str) -> set[str]:
    """Extracts 8-hex-char uppercase CAFD IDs assigned to a given ECU diagnostic address in an SVT XML file."""
    out: set[str] = set()
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return out
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            ecu_addr_norm = _extract_ecu_diag_from_element(el)
            if ecu_addr_norm != target:
                continue
            # Collect CAFD 8-char hex IDs under this <ecu> (official svt.xsd uses <partIdentification>, legacy/mock uses <sgbmId>/<cafd>)
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc in ("partidentification", "sgbmid", "id"):
                    pc = ""
                    sid = ""
                    for c in list(sub):
                        cl = c.tag.split("}")[-1].lower()
                        if cl == "processclass" and c.text:
                            pc = c.text.strip().upper()
                        elif cl == "id" and c.text:
                            sid = c.text.strip().upper()
                    if pc == "CAFD" and re.fullmatch(r"[0-9A-F]{8}", sid):
                        out.add(sid)
                elif loc == "cafd":
                    cid = (sub.attrib.get("id") or sub.text or "").strip().upper()
                    m = re.search(r"([0-9A-F]{8})", cid)
                    if m:
                        out.add(m.group(1))
    except Exception:
        pass
    return out


def _extract_svt_ecu_cafd_sgbmids(
    svt_xml_path: Path, ecu_norm_hex: str
) -> tuple[list[tuple[str, int, int, int]], str]:
    """Extracts full (cafd8_lower, main, sub, patch) tuples and optional 8-hex BTLD ID for an ECU from SVT XML."""
    cafds: list[tuple[str, int, int, int]] = []
    seen_cafds: set[tuple[str, int, int, int]] = set()
    btld8 = ""
    if not svt_xml_path.exists() or not ecu_norm_hex:
        return cafds, btld8
    target = normalize_ecu_hex(ecu_norm_hex)
    try:
        root = ET.parse(svt_xml_path).getroot()
        for el in root.iter():
            if el.tag.split("}")[-1].lower() != "ecu":
                continue
            if _extract_ecu_diag_from_element(el) != target:
                continue
            for sub in el.iter():
                loc = sub.tag.split("}")[-1].lower()
                if loc not in ("partidentification", "sgbmid", "id"):
                    continue
                pc = ""
                sid = ""
                ma = su = pa = ""
                for c in list(sub):
                    cl = c.tag.split("}")[-1].lower()
                    txt = (c.text or "").strip()
                    if cl == "processclass":
                        pc = txt.upper()
                    elif cl == "id":
                        sid = txt.lower()
                    elif cl == "mainversion":
                        ma = txt
                    elif cl == "subversion":
                        su = txt
                    elif cl == "patchversion":
                        pa = txt
                if pc == "BTLD" and not btld8 and re.fullmatch(r"[0-9a-f]{8}", sid):
                    btld8 = sid
                elif pc == "CAFD" and re.fullmatch(r"[0-9a-f]{8}", sid) and ma.isdigit() and su.isdigit() and pa.isdigit():
                    mi, si, pi = int(ma), int(su), int(pa)
                    if 0 <= mi <= 255 and 0 <= si <= 255 and 0 <= pi <= 255:
                        tup = (sid, mi, si, pi)
                        if tup not in seen_cafds:
                            seen_cafds.add(tup)
                            cafds.append(tup)
    except Exception:
        pass
    return cafds, btld8


_IDR_MANIFEST_PRIMARY = "idr_manifest.json"
_IDR_MANIFEST_NAMES: tuple[str, ...] = (
    "idr_manifest.json",
    "idr_backup_manifest.json",
    "golden_manifest.json",
)
_IDR_MANIFEST_NAMES_LOWER: frozenset[str] = frozenset(n.lower() for n in _IDR_MANIFEST_NAMES)
_IDR_MAX_MANIFEST_BYTES = 1024 * 1024
_IDR_MAX_SCAN_FILES = 5000
_IDR_MAX_XML_SCAN = 2000
# Creation, readiness check and restore all count through `_walk_idr_backup_dir`; the Java worker follows the same rule.
IDR_COUNT_RULE = (
    "Every file below the backup folder is one data file, also when it is empty or lies in a subfolder. Only "
    "idr_manifest.json, idr_backup_manifest.json and golden_manifest.json directly in the backup folder are not counted. "
    "XML files are the data files whose name ends with .xml in any case."
)
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def is_idr_xml_file(name: str) -> bool:
    return name.lower().endswith(".xml")


def _extract_path_foreign_vins(resolved_dir: Path, target_vin: str) -> set[str]:
    """Inspects directory name & exact 17-char parent dir names ONLY to detect foreign VINs."""
    foreign: set[str] = set()
    uuid_stripped_name = re.sub(
        r"[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}",
        " ",
        resolved_dir.name.upper(),
    )
    for tok in re.findall(r"(?<![A-Z0-9])[A-HJ-NPR-Z0-9]{17}(?![A-Z0-9])", uuid_stripped_name):
        if is_valid_vin(tok) and tok != target_vin:
            foreign.add(tok)
    for part in resolved_dir.parts[:-1]:
        p_up = part.strip().upper()
        if len(p_up) == 17 and is_valid_vin(p_up) and p_up != target_vin:
            foreign.add(p_up)
    return foreign


def _tal_has_id_backup_step(
    tal_xml_path: Path,
    *,
    include_ecus_hex: list[str] | None = None,
    exclude_ecus_hex: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """Checks whether a PSdZ TAL XML contains at least one scoped executable `idBackup` step (P1-17)."""
    if not tal_xml_path.is_file():
        return False, []
    try:
        root = ET.parse(tal_xml_path).getroot()
    except Exception:
        return False, []

    from .coding_validation import filter_tal_lines, parse_tal_lines

    all_lines = parse_tal_lines(root)
    kept = filter_tal_lines(
        all_lines,
        include_ecus_hex=include_ecus_hex,
        exclude_ecus_hex=exclude_ecus_hex,
        allowed_categories=frozenset({"idBackup"}),
        active_only=True,
        require_explicit_categories=True,
    )
    matched_ecus: list[str] = []
    seen_ecus: set[str] = set()
    for ln, _cats in kept:
        # Display formatting applied strictly after lowercase hex normalization & filtering.
        label = f"0x{ln.ecu_hex.upper()}" if ln.ecu_hex else "UNKNOWN"
        if label not in seen_ecus:
            seen_ecus.add(label)
            matched_ecus.append(label)
    return bool(matched_ecus), matched_ecus


def _check_idr_backup_target_dir_empty(
    backup_dir_str: str,
    *,
    target_vin: str = "",
    op_label: str = "idBackup",
) -> dict[str, Any] | None:
    """Fail-closed pre-execution check ensuring an IDR backup output directory is fresh/empty."""
    raw = str(backup_dir_str or "")
    if not raw.strip() or "\0" in raw or "\r" in raw or "\n" in raw:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_INPUT",
            "error": f"Invalid IDR backup target directory for {op_label}: {backup_dir_str!r}",
        }
    norm_s = raw.strip().replace("/", "\\")
    if norm_s.startswith("\\\\"):
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_INPUT",
            "error": f"Refusing UNC/device path for IDR backup target directory: {backup_dir_str!r}",
        }
    bdir = Path(raw)
    try:
        _assert_no_symlink_or_junction(bdir, "idr_backup_path")
    except OSError as exc:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_INVALID_INPUT",
            "error": str(exc),
        }
    resolved_bdir = bdir.resolve()
    tgt_v = (target_vin or "").strip().upper()
    if is_valid_vin(tgt_v):
        path_foreign = sorted(_extract_path_foreign_vins(resolved_bdir, tgt_v))
        if path_foreign:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_VIN_MISMATCH",
                "error": (
                    f"Target IDR backup directory '{backup_dir_str}' references foreign VIN(s) {path_foreign} "
                    f"!= target VIN '{tgt_v}'; refusing {op_label}."
                ),
                "foreign_vins": path_foreign,
                "target_vin": tgt_v,
            }
    if os.path.lexists(bdir):
        if bdir.is_symlink() or getattr(bdir, "is_junction", lambda: False)() or not bdir.is_dir():
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_INVALID_INPUT",
                "error": f"Target IDR backup path exists and is not a regular directory: {backup_dir_str}",
            }
        try:
            entries = sorted((p.name for p in bdir.iterdir()), key=str.lower)
        except OSError as exc:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_SAFETY_BLOCKED",
                "error": f"Cannot inspect target IDR backup directory '{backup_dir_str}': {exc}",
            }
        if entries:
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_IDR_DIR_NOT_EMPTY",
                "error": (
                    f"Target IDR backup directory '{backup_dir_str}' is NOT empty "
                    f"(found {len(entries)} existing item(s): {entries[:5]}); "
                    f"refusing {op_label} to prevent overwriting or re-attributing an existing IDR backup. "
                    f"Use a fresh/empty directory reserved for this plan."
                ),
                "idr_backup_path": backup_dir_str,
                "existing_entries": entries[:20],
            }
    return None


def _walk_idr_backup_dir(
    backup_dir: Path,
    *,
    resolved_bdir: Path | None = None,
) -> tuple[list[tuple[Path, str, int]], set[str], dict[str, Any] | None]:
    """Single shared strict IDR directory iterator (#25).

    - Reports `os.walk` `onerror` and `stat()` errors (never silently skipping unreadable subdirs/files).
    - Rejects symlinks and directory junctions.
    - Applies the exact `_IDR_MAX_SCAN_FILES` (5000) data-file limit EXCLUDING top-level manifest files
      identically on both creation and verification (`4999` and `5000` pass; `5001` rejected).
    - Collects all valid 17-char VINs found in XML files (up to `_IDR_MAX_XML_SCAN`).

    Returns `(data_files, xml_vins, error_dict_or_none)` where each item in `data_files`
    is `(abs_path, rel_posix_path, size_bytes)`.
    """
    try:
        _assert_no_symlink_or_junction(backup_dir, "idr_backup_path")
    except OSError as exc:
        return [], set(), {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_SAFETY_BLOCKED",
            "error": str(exc),
        }
    root_res = resolved_bdir if resolved_bdir is not None else backup_dir.resolve()
    data_files: list[tuple[Path, str, int]] = []
    xml_vins: set[str] = set()
    walk_errors: list[OSError] = []
    data_file_count = 0
    xml_count = 0

    for dirpath, dirnames, filenames in os.walk(root_res, followlinks=False, onerror=walk_errors.append):
        if walk_errors:
            return [], set(), {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_IDR_SCAN_FAILED",
                "error": f"Failed to traverse IDR backup directory '{backup_dir}' (unreadable subdirectory): {walk_errors[0]}",
            }
        dp = Path(dirpath)
        for dn in sorted(dirnames, key=str.lower):
            sub = dp / dn
            try:
                is_link = sub.is_symlink() or getattr(sub, "is_junction", lambda: False)()
            except OSError as exc:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_IDR_SCAN_FAILED",
                    "error": f"Failed to stat IDR backup directory '{sub}': {exc}",
                }
            if is_link:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink/junction inside IDR backup directory: {sub}",
                }
        for fn in sorted(filenames, key=str.lower):
            fp = dp / fn
            try:
                is_link = fp.is_symlink()
            except OSError as exc:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_IDR_SCAN_FAILED",
                    "error": f"Failed to stat IDR backup file '{fp}': {exc}",
                }
            if is_link:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"Refusing symlink file inside IDR backup directory: {fp}",
                }
            is_top_manifest = dp == root_res and fn.lower() in _IDR_MANIFEST_NAMES_LOWER
            if is_top_manifest:
                continue
            data_file_count += 1
            if data_file_count > _IDR_MAX_SCAN_FILES:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "error": f"IDR backup directory '{backup_dir}' contains >{_IDR_MAX_SCAN_FILES} data files; refusing unverified inventory fail-closed.",
                }
            try:
                st = fp.stat()
            except OSError as exc:
                return [], set(), {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_IDR_SCAN_FAILED",
                    "error": f"Failed to stat IDR backup file '{fp}': {exc}",
                }
            if is_idr_xml_file(fn):
                xml_count += 1
                if xml_count > _IDR_MAX_XML_SCAN:
                    return [], set(), {
                        "ok": False,
                        "blocked_by_safety": True,
                        "error_code": "ERR_SAFETY_BLOCKED",
                        "error": f"IDR backup directory '{backup_dir}' contains >{_IDR_MAX_XML_SCAN} XML files; refusing unverified directory fail-closed.",
                    }
                fv = extract_fa_xml_vin(fp)
                if fv and is_valid_vin(fv):
                    xml_vins.add(fv)
                for sv in extract_svt_xml_vins(fp):
                    if is_valid_vin(sv):
                        xml_vins.add(sv)
            elif fn.lower() == IDR_BACKUP_FILENAME.lower():
                bv = read_idr_backup_vin(fp)
                if bv and is_valid_vin(bv):
                    xml_vins.add(bv)
            rel = fp.relative_to(root_res).as_posix()
            data_files.append((fp, rel, int(st.st_size)))

    if walk_errors:
        return [], set(), {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_IDR_SCAN_FAILED",
            "error": f"Failed to traverse IDR backup directory '{backup_dir}' (unreadable subdirectory): {walk_errors[0]}",
        }
    return data_files, xml_vins, None


def _collect_idr_backup_files(
    backup_dir: Path,
    *,
    target_vin: str,
) -> tuple[dict[str, str], dict[str, int], dict[str, Any] | None]:
    """Inventories & SHA-256 hashes all non-empty non-manifest IDR backup files using the shared strict walker (#25)."""
    tgt_v = (target_vin or "").strip().upper()
    if not backup_dir.exists() or not backup_dir.is_dir():
        return {}, {}, None
    data_files, xml_vins, walk_err = _walk_idr_backup_dir(backup_dir)
    if walk_err is not None:
        return {}, {}, walk_err
    foreign_xml_vins = sorted(v for v in xml_vins if is_valid_vin(tgt_v) and v != tgt_v)
    if foreign_xml_vins:
        return {}, {}, {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir}' contains XML bound to foreign VIN(s) "
                f"{foreign_xml_vins} != target VIN '{tgt_v}'; refusing manifest publication."
            ),
            "foreign_vins": foreign_xml_vins,
            "target_vin": tgt_v,
        }
    files_sha256: dict[str, str] = {}
    file_sizes: dict[str, int] = {}
    for fp, rel, size in data_files:
        if size > 0:
            try:
                files_sha256[rel] = sha256_file(fp)
            except OSError as exc:
                return {}, {}, {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_IDR_SCAN_FAILED",
                    "error": f"Failed to hash IDR backup file '{fp}': {exc}",
                }
            file_sizes[rel] = size
    return files_sha256, file_sizes, None


def _publish_idr_manifest_atomic(
    backup_dir: Path,
    *,
    vin: str,
    status: str,
    source: str,
    mode: str,
    tal_xml: str = "",
    files_sha256: dict[str, str] | None = None,
    file_sizes: dict[str, int] | None = None,
    id_backup_ecus: list[str] | None = None,
    note: str = "",
) -> Path:
    """Single atomic manifest writer for IDR backups (`status='completed'` or `'tal_planned'`)."""
    vin_u = (vin or "").strip().upper()
    if not is_valid_vin(vin_u):
        raise ValueError(f"Refusing to publish IDR manifest with invalid VIN: {vin!r}")
    st_clean = (status or "").strip().lower()
    if st_clean not in ("completed", "tal_planned"):
        raise ValueError(f"Unsupported IDR manifest status: {status!r}")
    _assert_no_symlink_or_junction(backup_dir, "idr_backup_path")
    backup_dir.mkdir(parents=True, exist_ok=True)
    shas = dict(sorted((files_sha256 or {}).items()))
    sizes = dict(sorted((file_sizes or {}).items()))
    if st_clean == "completed" and not shas:
        raise ValueError("Cannot publish status='completed' IDR manifest without non-empty hashed backup files.")
    payload: dict[str, Any] = {
        "schema_version": 2,
        "vin": vin_u,
        "status": st_clean,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "mode": mode,
        "files": sorted(shas.keys()),
        "sha256": shas,
        "file_sizes": sizes,
    }
    if tal_xml:
        payload["tal_xml"] = str(tal_xml)
    if id_backup_ecus:
        payload["id_backup_ecus"] = list(id_backup_ecus)
    if note:
        payload["note"] = note
    manifest_path = backup_dir / _IDR_MANIFEST_PRIMARY
    atomic_write_text(manifest_path, json.dumps(payload, indent=2), encoding="utf-8")
    return manifest_path


def _resolve_manifest_file_in_dir(
    resolved_bdir: Path,
    raw_entry: str,
    *,
    allow_snapshot_basename_fallback: bool = False,
) -> Path | None:
    """Resolves a manifest-referenced file strictly inside `resolved_bdir`, rejecting symlinks and traversal."""
    s = str(raw_entry or "").strip()
    if not s or "\0" in s or "\r" in s or "\n" in s:
        return None
    p = Path(s)
    candidates: list[Path] = []
    if p.is_absolute():
        candidates.append(p)
        if allow_snapshot_basename_fallback:
            if p.parent.name.lower() == "ncds":
                candidates.append(resolved_bdir / "ncds" / p.name)
            candidates.append(resolved_bdir / p.name)
    else:
        candidates.append(resolved_bdir / p)
    for cand in candidates:
        if os.path.lexists(cand) and (cand.is_symlink() or getattr(cand, "is_junction", lambda: False)()):
            return None
        try:
            cand_res = cand.resolve()
        except OSError:
            continue
        if not cand_res.is_relative_to(resolved_bdir):
            continue
        # Ensure no intermediate directory between resolved_bdir and cand_res is a symlink/junction
        cur = resolved_bdir
        unsafe = False
        for part in cand_res.relative_to(resolved_bdir).parts:
            cur = cur / part
            if cur.is_symlink() or getattr(cur, "is_junction", lambda: False)():
                unsafe = True
                break
        if unsafe:
            return None
        if cand_res.is_file():
            return cand_res
    return None


def _validate_idr_backup_vin_shared(backup_dir_str: str, target_vin: str, *, op_label: str = "restore_live") -> dict[str, Any] | None:
    """Shared fail-closed VIN provenance & readiness check for IDR restore_live and TAL allow_id_restore."""
    tgt_v = (target_vin or "").strip().upper()
    if not is_valid_vin(tgt_v):
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": f"{op_label} requires a verified 17-char target VIN (got '{target_vin}').",
        }
    bdir = Path(backup_dir_str)
    try:
        _assert_no_symlink_or_junction(bdir, "idr_backup_path")
    except OSError as exc:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_SAFETY_BLOCKED",
            "error": str(exc),
        }
    if not bdir.exists() or not bdir.is_dir():
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_FILE_NOT_FOUND",
            "error": f"IDR backup directory does not exist: {backup_dir_str}",
        }
    resolved_bdir = bdir.resolve()
    # 1. Inspect backup directory name (and exact VIN-named parent dirs) ONLY to reject foreign 17-char VINs —
    # NEVER match substrings of UUIDs or arbitrary parent temp paths (#69, #165)!
    path_foreign_vins = _extract_path_foreign_vins(resolved_bdir, tgt_v)

    # 1b. Walk backup_dir using the single shared strict IDR iterator (#25) BEFORE manifest checks:
    # catches unreadable subdirs (`os.walk` onerror), `stat()` failures, symlinks, and the exact 5000 data-file limit
    # (excluding top-level manifest files identically to `_collect_idr_backup_files`).
    data_files, xml_vins, walk_err = _walk_idr_backup_dir(bdir, resolved_bdir=resolved_bdir)
    if walk_err is not None:
        return walk_err
    disk_all_rel = {rel for _, rel, _ in data_files}
    disk_non_empty_rel = {rel for _, rel, sz in data_files if sz > 0}
    non_manifest_data_files = len(disk_non_empty_rel)

    # 2. Inspect explicit manifests inside backup_dir (REQUIRED positive provenance + readiness!)
    manifest_vins: set[str] = set()
    manifest_found_any = False
    valid_matching_manifests = 0
    manifest_errors: list[str] = []
    manifest_not_ready_errors: list[str] = []
    manifest_integrity_errors: list[str] = []

    for man_name in _IDR_MANIFEST_NAMES:
        cand_manifest = resolved_bdir / man_name
        if not os.path.lexists(cand_manifest):
            continue
        manifest_found_any = True
        if cand_manifest.is_symlink() or getattr(cand_manifest, "is_junction", lambda: False)() or not cand_manifest.is_file():
            return {
                "ok": False,
                "blocked_by_safety": True,
                "error_code": "ERR_SAFETY_BLOCKED",
                "error": f"Refusing symlink/non-regular IDR manifest file: {cand_manifest}",
            }
        try:
            msize = cand_manifest.stat().st_size
            if msize > _IDR_MAX_MANIFEST_BYTES:
                manifest_errors.append(f"IDR manifest '{man_name}' exceeds 1 MiB safety limit.")
                continue
            mdata = json.loads(cand_manifest.read_text(encoding="utf-8"))
        except Exception as exc:
            manifest_errors.append(f"IDR manifest '{man_name}' is unreadable or invalid JSON: {exc}")
            continue
        if not isinstance(mdata, dict):
            manifest_errors.append(f"IDR manifest '{man_name}' must be a JSON object.")
            continue
        raw_mvin = mdata.get("vin")
        if not isinstance(raw_mvin, str) or not is_valid_vin(raw_mvin.strip().upper()):
            manifest_errors.append(f"IDR manifest '{man_name}' has missing or invalid 17-char 'vin' field.")
            continue
        mvin = raw_mvin.strip().upper()
        manifest_vins.add(mvin)

        is_golden = man_name.lower() == "golden_manifest.json"
        raw_sv = mdata.get("schema_version")
        is_v2_idr = (
            man_name.lower() == _IDR_MANIFEST_PRIMARY
            and isinstance(raw_sv, int)
            and not isinstance(raw_sv, bool)
            and raw_sv >= 2
        )
        man_ok = True
        if "ok" in mdata and mdata.get("ok") is False:
            manifest_not_ready_errors.append(f"IDR manifest '{man_name}' is marked ok=False.")
            man_ok = False
        if "status" in mdata and mdata.get("status") is not None:
            raw_status = mdata.get("status")
            st_norm = raw_status.strip().lower() if isinstance(raw_status, str) else ""
            if st_norm != "completed":
                manifest_not_ready_errors.append(
                    f"IDR manifest '{man_name}' has status={raw_status!r} (requires 'completed' with actual backup data files; "
                    f"TAL-planned or incomplete backups cannot be restored)."
                )
                man_ok = False

        # Validate recorded files list/dict when present (and require both files + sha256 in v2 format)
        files_field = mdata.get("files")
        files_dict_map: dict[str, str] = {}
        manifest_listed_rel: set[str] = set()
        if is_v2_idr and ("files" not in mdata or "sha256" not in mdata):
            manifest_errors.append(f"IDR manifest '{man_name}' (schema_version={raw_sv}) must include both 'files' and 'sha256'.")
            man_ok = False
        if "files" in mdata:
            if isinstance(files_field, list):
                if not files_field:
                    manifest_not_ready_errors.append(f"IDR manifest '{man_name}' records 0 backup files.")
                    man_ok = False
                else:
                    for item in files_field:
                        if not isinstance(item, str) or not item.strip():
                            manifest_integrity_errors.append(f"IDR manifest '{man_name}' contains invalid file entry {item!r}.")
                            man_ok = False
                            continue
                        fp = _resolve_manifest_file_in_dir(resolved_bdir, item, allow_snapshot_basename_fallback=False)
                        if fp is None:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' references missing or unsafe backup file '{item}'."
                            )
                            man_ok = False
                            continue
                        try:
                            f_sz = fp.stat().st_size
                        except OSError as exc:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' cannot stat backup file '{item}': {exc}"
                            )
                            man_ok = False
                            continue
                        if f_sz <= 0:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' references empty backup file '{item}'."
                            )
                            man_ok = False
                            continue
                        manifest_listed_rel.add(fp.relative_to(resolved_bdir).as_posix())
            elif isinstance(files_field, dict):
                if not files_field:
                    manifest_not_ready_errors.append(f"IDR manifest '{man_name}' records 0 backup files.")
                    man_ok = False
                else:
                    for fk, fv in files_field.items():
                        if not isinstance(fv, str) or not fv.strip():
                            continue
                        files_dict_map[str(fk)] = fv
                        fp = _resolve_manifest_file_in_dir(resolved_bdir, fv, allow_snapshot_basename_fallback=is_golden)
                        if fp is None:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' references missing or unsafe backup file '{fk}' -> '{fv}'."
                            )
                            man_ok = False
                            continue
                        try:
                            f_sz = fp.stat().st_size
                        except OSError as exc:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' cannot stat backup file '{fk}' -> '{fv}': {exc}"
                            )
                            man_ok = False
                            continue
                        if f_sz <= 0:
                            manifest_integrity_errors.append(
                                f"IDR manifest '{man_name}' references empty backup file '{fk}' -> '{fv}'."
                            )
                            man_ok = False
                            continue
                        manifest_listed_rel.add(fp.relative_to(resolved_bdir).as_posix())
            else:
                manifest_errors.append(f"IDR manifest '{man_name}' has malformed 'files' field.")
                man_ok = False

        # Validate SHA-256 digests when present
        sha_field = mdata.get("sha256")
        manifest_sha_rel: set[str] = set()
        if "sha256" in mdata:
            if not isinstance(sha_field, dict) or not sha_field:
                manifest_not_ready_errors.append(f"IDR manifest '{man_name}' has empty or malformed 'sha256' map.")
                man_ok = False
            else:
                for sk, exp_sha in sha_field.items():
                    if not isinstance(exp_sha, str) or not _SHA256_HEX_RE.fullmatch(exp_sha.strip()):
                        manifest_integrity_errors.append(
                            f"IDR manifest '{man_name}' has invalid SHA-256 digest for '{sk}'."
                        )
                        man_ok = False
                        continue
                    target_ref = files_dict_map.get(str(sk), str(sk))
                    fp = _resolve_manifest_file_in_dir(
                        resolved_bdir,
                        target_ref,
                        allow_snapshot_basename_fallback=is_golden,
                    )
                    if fp is None:
                        manifest_integrity_errors.append(
                            f"IDR manifest '{man_name}' SHA-256 target '{sk}' is missing or unsafe."
                        )
                        man_ok = False
                        continue
                    try:
                        f_sz = fp.stat().st_size
                        actual_sha = sha256_file(fp) if f_sz > 0 else ""
                    except OSError as exc:
                        manifest_integrity_errors.append(
                            f"IDR manifest '{man_name}' cannot read/hash '{sk}': {exc}"
                        )
                        man_ok = False
                        continue
                    if f_sz <= 0:
                        manifest_integrity_errors.append(
                            f"IDR manifest '{man_name}' SHA-256 target '{sk}' is empty."
                        )
                        man_ok = False
                        continue
                    if actual_sha.lower() != exp_sha.strip().lower():
                        manifest_integrity_errors.append(
                            f"IDR manifest '{man_name}' SHA-256 mismatch for '{sk}' "
                            f"(expected {exp_sha.strip()[:12]}..., got {actual_sha[:12]}...)."
                        )
                        man_ok = False
                        continue
                    manifest_sha_rel.add(fp.relative_to(resolved_bdir).as_posix())

        # #25: In schema_version >= 2 IDR manifests, require EXACT full set match between
        # directory data files, manifest 'files', and manifest 'sha256' (legacy formats distinguished explicitly).
        if is_v2_idr and man_ok:
            if manifest_listed_rel != manifest_sha_rel:
                missing_shas = sorted(manifest_listed_rel - manifest_sha_rel)
                extra_shas = sorted(manifest_sha_rel - manifest_listed_rel)
                manifest_integrity_errors.append(
                    f"IDR manifest '{man_name}' (v2) 'files' and 'sha256' key sets disagree "
                    f"(missing_sha={missing_shas[:5]}, extra_sha={extra_shas[:5]})."
                )
                man_ok = False
            if disk_all_rel != manifest_listed_rel:
                extra_on_disk = sorted(disk_all_rel - manifest_listed_rel)
                missing_on_disk = sorted(manifest_listed_rel - disk_all_rel)
                manifest_integrity_errors.append(
                    f"IDR manifest '{man_name}' (v2) directory file set does not match manifest "
                    f"(extra_on_disk={extra_on_disk[:5]}, missing_on_disk={missing_on_disk[:5]})."
                )
                man_ok = False

        if man_ok and mvin == tgt_v:
            valid_matching_manifests += 1

    # Priority 1: Reject ANY foreign VIN found in path, manifest, OR XML files!
    foreign_vins = sorted(v for v in (path_foreign_vins | manifest_vins | xml_vins) if v != tgt_v)
    if foreign_vins:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' is bound to foreign VIN(s) {foreign_vins}, "
                f"NOT target vehicle VIN '{tgt_v}'; refusing {op_label}."
            ),
            "foreign_vins": foreign_vins,
            "target_vin": tgt_v,
        }

    # Priority 2: Require an explicit manifest file matching target VIN (XML files alone are NEVER accepted!)
    if not manifest_found_any:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' is missing a valid IDR manifest "
                f"(idr_manifest.json / idr_backup_manifest.json / golden_manifest.json) matching '{tgt_v}'; "
                f"XML files and directory names alone are not sufficient; refusing {op_label} fail-closed."
            ),
            "target_vin": tgt_v,
        }

    if manifest_errors:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_IDR_MANIFEST_INVALID",
            "error": f"Invalid IDR manifest in '{backup_dir_str}': {'; '.join(manifest_errors)}",
            "target_vin": tgt_v,
        }

    if manifest_not_ready_errors:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_IDR_BACKUP_INCOMPLETE",
            "error": f"IDR backup in '{backup_dir_str}' is not ready for {op_label}: {'; '.join(manifest_not_ready_errors)}",
            "target_vin": tgt_v,
        }

    if manifest_integrity_errors:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_IDR_INTEGRITY_FAILED",
            "error": f"IDR backup integrity verification failed in '{backup_dir_str}': {'; '.join(manifest_integrity_errors)}",
            "target_vin": tgt_v,
        }

    if tgt_v not in manifest_vins or valid_matching_manifests == 0:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_VIN_MISMATCH",
            "error": (
                f"IDR backup directory '{backup_dir_str}' lacks a verified manifest matching '{tgt_v}'; "
                f"refusing {op_label} fail-closed."
            ),
            "target_vin": tgt_v,
        }

    if non_manifest_data_files == 0:
        return {
            "ok": False,
            "blocked_by_safety": True,
            "error_code": "ERR_IDR_BACKUP_INCOMPLETE",
            "error": (
                f"IDR backup directory '{backup_dir_str}' contains no non-empty backup data files; "
                f"refusing {op_label} fail-closed."
            ),
            "target_vin": tgt_v,
        }
    return None


def _protected_dme_addrs(cfg: BridgeConfig) -> list[str]:
    if not getattr(cfg.safety, "protect_dme", True):
        return []
    raw = getattr(cfg.safety, "protect_dme_addresses_hex", None) or [cfg.safety.protect_dme_address_hex, "13"]
    out: list[str] = []
    for a in raw:
        n = normalize_ecu_hex(a)
        if n and n not in out:
            out.append(n)
    return out or ["12", "13"]


def _stage_nhtsa_safe_fa_for_vcm_write(fa_path: str | Path, stage_dir: Path) -> tuple[str, bool]:
    """Stages an ephemeral FA.xml copy without non-NHTSA `vinLong` for E-Sys 25.10 VCM writes (-writeVcmMaster/Backup FA).

    E-Sys 25.10 VcmBatchLogic -> FalLogic.getModelAsPsdz() -> FA.parseXML() -> Header.setVIN() enforces US NHTSA
    mod-11 check digit on `<header vinLong>` and throws PsdzException("C080") on ~91% of real European (ECE/RoW) BMWs,
    even though VCM writeFA(StandardFA) never writes the header VIN. Called ONLY AFTER Python SafetyGate & VIN-binding
    have already verified the authentic 17-char ECE VIN in the original FA.xml!
    """
    src = Path(fa_path)
    fa_vin = extract_fa_xml_vin(src)
    if not fa_vin or is_nhtsa_valid_vin(fa_vin):
        return str(src), False
    try:
        raw_bytes = src.read_bytes()
        # Honor XML encoding declaration (e.g. ISO-8859-1 European BMW FA.xml) with UTF-8 / Latin-1 fallback
        decl_enc = "utf-8"
        m_enc = re.search(rb'<\?xml[^>]*encoding\s*=\s*["\']([A-Za-z0-9._-]+)["\']', raw_bytes[:256], re.IGNORECASE)
        if m_enc:
            decl_enc = m_enc.group(1).decode("ascii", errors="ignore").strip() or "utf-8"
        try:
            if raw_bytes.startswith(b"\xef\xbb\xbf") and decl_enc.lower() in ("utf-8", "utf8"):
                raw_xml = raw_bytes.decode("utf-8-sig")
            else:
                raw_xml = raw_bytes.decode(decl_enc)
        except (LookupError, UnicodeDecodeError):
            try:
                raw_xml = raw_bytes.decode("utf-8-sig")
                decl_enc = "utf-8"
            except UnicodeDecodeError:
                raw_xml = raw_bytes.decode("iso-8859-1")
                decl_enc = "iso-8859-1"
        # Preserve original XML namespaces/prefixes verbatim (ElementTree rewrites default xmlns to ns0:,
        # which breaks BMW PSdZ FA.parseXML's non-namespace getElementsByTagName("header") lookup!).
        def _strip_vin_long(m: re.Match[str]) -> str:
            return re.sub(r"""\s+vinLong\s*=\s*(?:"[^"]*"|'[^']*')""", "", m.group(0))

        patched_xml = re.sub(r"<(?:[A-Za-z0-9_.-]+:)?header\b[^>]*>", _strip_vin_long, raw_xml)
        if patched_xml == raw_xml:
            return str(src), False
        stage_dir.mkdir(parents=True, exist_ok=True)
        dst = stage_dir / f"vcm_ece_safe_{src.name}"
        try:
            dst.write_bytes(patched_xml.encode(decl_enc))
        except (LookupError, UnicodeEncodeError):
            dst.write_text(patched_xml, encoding="utf-8")
        return str(dst), True
    except Exception:
        return str(src), False


def _resolve_esys_target(
    arbiter: VehicleBusArbiter,
    *,
    project: str = "",
    vehicle_info: str = "",
    fa_xml_path: str = "",
    vin: str = "",
    psdzdata_dir: Path | None = None,
    backups_dir: Path | None = None,
    safety: Any | None = None,
) -> tuple[str, str]:
    """Universally resolves E-Sys (project, vehicle_info) expanded to installed versioned MCD project under psdzdata."""
    eff_psdz = psdzdata_dir if psdzdata_dir is not None else _load_config_dynamic(ensure_dirs=False).paths.psdzdata_dir
    p = (project or "").strip()
    v = (vehicle_info or "").strip()
    if p or v:
        return resolve_installed_esys_project(eff_psdz, project=p, vehicle_info=v)
    fa_series = _extract_series_from_fa(fa_xml_path)
    if fa_series:
        plat_fa = resolve_bmw_platform(fa_series, prefer_chassis=True)
        if not plat_fa.get("supports_esys") and plat_fa.get("architecture") != "UNKNOWN":
            raise ValueError(
                f"FA series '{fa_series}' (architecture={plat_fa.get('architecture')}) is not supported by E-Sys/PSdZ."
            )
        ms = plat_fa.get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    ctx = _fresh_vehicle_ctx(arbiter, vin)
    ctx_ms = str(ctx.get("mainseries") or "").strip()
    if ctx_ms:
        return resolve_installed_esys_project(eff_psdz, project=ctx_ms, vehicle_info=ctx_ms)
    ctx_ser = str(ctx.get("series") or "").strip()
    if ctx_ser:
        ms = resolve_bmw_platform(ctx_ser, prefer_chassis=True).get("mainseries", "")
        if ms:
            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
    vin_u = (vin or "").strip().upper()
    if backups_dir is not None and is_valid_vin(vin_u):
        vin_bdir = backups_dir / vin_u
        if vin_bdir.is_dir():
            try:
                sub_dirs = sorted(
                    (d for d in vin_bdir.iterdir() if d.is_dir()),
                    key=lambda d: d.stat().st_mtime,
                    reverse=True,
                )
            except OSError:
                sub_dirs = []
            for bd in sub_dirs:
                # Require a valid, matching Golden Backup manifest & FA SHA-256 + VIN binding + HMAC verification (#554)
                man_p = bd / "golden_manifest.json"
                if not man_p.is_file():
                    continue
                if safety is not None and hasattr(safety, "verify_backup_dir"):
                    v_res = safety.verify_backup_dir(bd, expected_vin=vin_u)
                    if not isinstance(v_res, dict) or not v_res.get("ok"):
                        continue
                    v_fa = str((v_res.get("verified_file_paths") or {}).get("fa_xml") or "").strip()
                    if not v_fa or not Path(v_fa).is_file():
                        continue
                    b_fa = Path(v_fa)
                    fa_vins_v = extract_fa_xml_vins(b_fa)
                    if not fa_vins_v or fa_vins_match_target(fa_vins_v, vin_u) is not None:
                        continue
                    bkp_ser = _extract_series_from_fa(str(b_fa))
                    if bkp_ser:
                        ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                        if ms:
                            return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                    continue
                try:
                    man = json.loads(man_p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                if not isinstance(man, dict) or man.get("ok") is not True:
                    continue
                if str(man.get("vin") or "").strip().upper() != vin_u:
                    continue
                if str(man.get("provenance_source") or "").strip() != "vehicle_snapshot_backup" or not str(man.get("manifest_hmac") or "").strip():
                    continue
                raw_mf = man.get("files")
                man_files: dict[str, Any] = raw_mf if isinstance(raw_mf, dict) else {}
                raw_ms = man.get("sha256")
                man_shas: dict[str, Any] = raw_ms if isinstance(raw_ms, dict) else {}
                raw_fa = str(man_files.get("fa_xml") or "").strip()
                expected_fa_sha = str(man_shas.get("fa_xml") or "").strip()
                if not raw_fa or not expected_fa_sha:
                    continue
                b_fa = Path(raw_fa) if Path(raw_fa).is_absolute() else (bd / raw_fa)
                if not b_fa.is_file():
                    b_fa = bd / Path(raw_fa).name
                if not b_fa.is_file():
                    continue
                try:
                    b_fa.resolve().relative_to(bd.resolve())
                except (ValueError, OSError):
                    continue
                if sha256_file(b_fa) != expected_fa_sha:
                    continue
                fa_vins_b = extract_fa_xml_vins(b_fa)
                if not fa_vins_b or fa_vins_match_target(fa_vins_b, vin_u) is not None:
                    continue
                bkp_ser = _extract_series_from_fa(str(b_fa))
                if bkp_ser:
                    ms = resolve_bmw_platform(bkp_ser, prefer_chassis=True).get("mainseries", "")
                    if ms:
                        return resolve_installed_esys_project(eff_psdz, project=ms, vehicle_info=ms)
                # Continue checking older verified backups if this FA series was unrecognized (#555)
    return "", ""
