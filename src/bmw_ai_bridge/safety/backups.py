from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import BridgeConfig
from .validators import (
    extract_cafd_id_and_version,
    extract_fa_xml_vins,
    extract_svt_xml_vins,
    fa_vins_match_target,
    is_valid_vin,
    normalize_ecu_hex,
    sha256_file,
    svt_vins_match_target,
    validate_fa_xml_restore_content,
    validate_svt_xml_restore_content,
)


def _safe_dir_mtime(p: Path) -> float:
    try:
        return float(p.stat().st_mtime)
    except OSError:
        return 0.0


def _backup_sort_key(info: dict[str, Any], backup_dir: Path) -> tuple[int, float, float, str]:
    """Deterministic sort key: valid manifest `created_utc` first (newest -> oldest), then dir mtime, then name."""
    created_ts = -1.0
    has_valid_created = 0
    raw_c = str(info.get("created_utc") or "").strip()
    if raw_c and info.get("created_utc_valid"):
        try:
            c_dt = datetime.fromisoformat(raw_c.replace("Z", "+00:00"))
            if c_dt.tzinfo is None:
                c_dt = c_dt.replace(tzinfo=timezone.utc)
            created_ts = c_dt.timestamp()
            has_valid_created = 1
        except ValueError:
            pass
    return (has_valid_created, created_ts, _safe_dir_mtime(backup_dir), backup_dir.name)


def _evaluate_backup_ncd_coverage(
    binfo: dict[str, Any],
    req_ecus: set[str],
    req_cafd_specs: list[tuple[str, str]],
) -> tuple[bool, list[str], list[str]]:
    """Single Source of Truth for checking verified NCD ECU and CAFD/version coverage in a Golden Backup.

    Returns `(has_any_ncd, missing_ecu_hex_list, missing_cafd_list)`.
    """
    have_ncd = {normalize_ecu_hex(x) for x in (binfo.get("verified_ncd_ecus") or []) if normalize_ecu_hex(x)}
    if not have_ncd:
        return False, [f"0x{a.upper()}" for a in sorted(req_ecus) if a], []
    missing_ecus = [f"0x{a.upper()}" for a in sorted(req_ecus) if a and a not in have_ncd]
    missing_cafds: list[str] = []
    if req_cafd_specs and not missing_ecus:
        cafds_map = binfo.get("verified_ncd_cafds_by_ecu") or {}
        vers_map = binfo.get("verified_ncd_cafd_versions_by_ecu") or {}
        pool_ecus = req_ecus if req_ecus else (set(cafds_map.keys()) | set(vers_map.keys()))
        covered_ids: set[str] = set()
        covered_vers: set[str] = set()
        for ea in pool_ecus:
            for c_item in (cafds_map.get(ea) or []):
                covered_ids.add(str(c_item).lower())
            for v_item in (vers_map.get(ea) or []):
                covered_vers.add(str(v_item).lower())
        for req_cid, req_ver in req_cafd_specs:
            if req_ver:
                if f"{req_cid}.{req_ver}" not in covered_vers:
                    missing_cafds.append(
                        f"{req_cid.upper()}.{req_ver}" if req_cid in covered_ids else req_cid.upper()
                    )
            elif req_cid not in covered_ids:
                missing_cafds.append(req_cid.upper())
    return True, missing_ecus, missing_cafds


class BackupVerifier:
    """Golden Backup HMAC manifest signer, SHA-256/XML integrity verifier, and VIN backup locator."""

    def __init__(self, cfg: BridgeConfig, *, lock: threading.Lock | None = None) -> None:
        self.cfg = cfg
        self._lock = lock if lock is not None else threading.Lock()

    def _backup_hmac_key_path(self) -> Path:
        return self.cfg.paths.data_dir / ".backup_manifest_hmac.key"

    def _load_or_create_backup_hmac_key(self) -> bytes:
        key_p = self._backup_hmac_key_path()
        key_p.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            key_bytes = secrets.token_hex(32).encode("ascii")
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= getattr(os, "O_BINARY")
            try:
                fd = os.open(str(key_p), flags, 0o600)
                try:
                    os.write(fd, key_bytes)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                return key_bytes
            except FileExistsError:
                raw = b""
                for _attempt in range(5):
                    try:
                        raw = key_p.read_bytes().strip()
                    except OSError:
                        raw = b""
                    if len(raw) >= 32:
                        break
                    time.sleep(0.02)
                if len(raw) < 32:
                    raise RuntimeError(
                        f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < 32); refusing silent key rotation."
                    )
                return raw

    def _load_existing_backup_hmac_key(self) -> bytes | None:
        """Read-only lookup of the host-local backup HMAC key (NEVER creates a new key during verification)."""
        key_p = self._backup_hmac_key_path()
        if not key_p.exists():
            return None
        try:
            raw = key_p.read_bytes().strip()
        except OSError as exc:
            raise RuntimeError(f"Backup HMAC key file '{key_p}' could not be read: {exc}") from exc
        if len(raw) < 32:
            raise RuntimeError(
                f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < 32); refusing silent key rotation."
            )
        return raw

    def _compute_manifest_hmac(self, data: dict[str, Any], *, key_override: bytes | None = None) -> str:
        key = key_override if key_override is not None else self._load_or_create_backup_hmac_key()
        canonical = json.dumps(
            {
                "ok": bool(data.get("ok")),
                "vin": str(data.get("vin") or "").strip().upper(),
                "created_utc": str(data.get("created_utc") or "").strip(),
                "provenance_source": str(data.get("provenance_source") or "").strip(),
                "ncd_count": data.get("ncd_count", 0),
                "files": data.get("files") or {},
                "sha256": data.get("sha256") or {},
            },
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
        return hmac.new(key, canonical, hashlib.sha256).hexdigest()

    def sign_backup_manifest(self, manifest: dict[str, Any]) -> str:
        """Certifies a Golden Backup manifest with a host-local HMAC-SHA256 provenance seal."""
        manifest["provenance_source"] = str(manifest.get("provenance_source") or "vehicle_snapshot_backup")
        sig = self._compute_manifest_hmac(manifest)
        manifest["manifest_hmac"] = sig
        return sig

    def verify_backup_dir(self, backup_dir: Path, *, expected_vin: str = "") -> dict[str, Any]:
        """Thoroughly verifies a Golden Backup directory (manifest, files, SHA-256 hashes, XML validity)."""
        manifest_path = backup_dir / "golden_manifest.json"
        if not manifest_path.exists():
            return {"ok": False, "path": str(backup_dir), "error": "Missing golden_manifest.json"}
        try:
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as e:
            return {"ok": False, "path": str(backup_dir), "error": f"Corrupt manifest JSON: {e}"}
        if not isinstance(data, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest JSON root must be an object, got {type(data).__name__}"}

        if data.get("ok") is not True:
            return {"ok": False, "path": str(backup_dir), "error": "Manifest marked ok != true"}

        m_vin = str(data.get("vin") or "").strip().upper()
        if expected_vin:
            exp_clean = expected_vin.strip().upper()
            if not m_vin or m_vin != exp_clean:
                return {"ok": False, "path": str(backup_dir), "error": f"Backup VIN '{m_vin}' != expected '{exp_clean}'"}

        files = data.get("files")
        sha_map = data.get("sha256")
        if files is None:
            files = {}
        if sha_map is None:
            sha_map = {}
        if not isinstance(files, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest 'files' must be an object, got {type(files).__name__}"}
        if not isinstance(sha_map, dict):
            return {"ok": False, "path": str(backup_dir), "error": f"Manifest 'sha256' must be an object, got {type(sha_map).__name__}"}
        verified_files: list[str] = []
        verified_file_paths: dict[str, str] = {}
        hash_errors: list[str] = []
        xml_errors: list[str] = []

        # Cryptographic provenance verification (#68) BEFORE touching any external path in data["files"]:
        # reject locally fabricated/unsealed golden_manifest.json files before resolving/statting external paths.
        claimed_hmac = str(data.get("manifest_hmac") or "").strip().lower()
        prov_src = str(data.get("provenance_source") or "").strip()
        provenance_ok = False
        if not claimed_hmac or prov_src != "vehicle_snapshot_backup":
            hash_errors.append(
                "Golden Backup manifest lacks valid provenance HMAC seal (manifest was not certified by vehicle_snapshot_backup)."
            )
        else:
            try:
                existing_key = self._load_existing_backup_hmac_key()
            except Exception as hmac_err:
                hash_errors.append(f"Golden Backup manifest HMAC verification failed: {hmac_err}")
            else:
                if existing_key is None:
                    hash_errors.append(
                        "Local backup HMAC key is missing in data_dir (cannot verify signature of a relocated/external backup without its original host key)."
                    )
                else:
                    try:
                        expected_hmac = self._compute_manifest_hmac(data, key_override=existing_key)
                        hmac_matches = hmac.compare_digest(
                            claimed_hmac.encode("utf-8"), expected_hmac.encode("utf-8")
                        )
                    except (UnicodeEncodeError, ValueError, TypeError) as hmac_err:
                        hash_errors.append(f"Golden Backup manifest HMAC verification failed: {hmac_err}")
                    else:
                        if hmac_matches:
                            provenance_ok = True
                        else:
                            hash_errors.append(
                                "Golden Backup manifest provenance HMAC mismatch (manifest was tampered with or fabricated outside vehicle_snapshot_backup)."
                            )

        backup_root_resolved = backup_dir.resolve()
        root_res_nc = os.path.normcase(str(backup_root_resolved))
        root_abs_nc = os.path.normcase(os.path.abspath(str(backup_dir)))
        root_res_prefix = root_res_nc.rstrip("\\/") + os.sep
        root_abs_prefix = root_abs_nc.rstrip("\\/") + os.sep
        for key, raw_p in files.items():
            if not isinstance(raw_p, str) or not raw_p.strip():
                hash_errors.append(f"Invalid/empty path entry for '{key}' in manifest")
                continue
            raw_clean = raw_p.strip()
            if "\x00" in raw_clean or "\r" in raw_clean or "\n" in raw_clean:
                hash_errors.append(f"Unsafe control/NUL character in path for '{key}': {raw_p!r}")
                continue
            norm_clean = raw_clean.replace("/", "\\")
            # Reject UNC / SMB / Windows device / extended paths BEFORE touching Path.resolve()/exists()
            if norm_clean.startswith("\\\\"):
                hash_errors.append(f"Unsafe UNC/device path syntax for '{key}': {raw_p}")
                continue
            # Reject drive-rooted paths without a drive letter (e.g. `\Windows\win.ini` or `/foo/FA.xml`)
            if norm_clean.startswith("\\"):
                hash_errors.append(f"Unsafe drive-rooted path syntax for '{key}': {raw_p}")
                continue
            # Reject NTFS Alternate Data Streams and bare/drive-relative paths (`C:`, `C:foo`)
            colon_idx = norm_clean.find(":")
            if colon_idx >= 0 and not (
                colon_idx == 1
                and norm_clean[0].isalpha()
                and len(norm_clean) >= 3
                and norm_clean[2] == "\\"
                and ":" not in norm_clean[2:]
            ):
                hash_errors.append(f"Unsafe NTFS ADS/drive-relative/colon path syntax for '{key}': {raw_p}")
                continue
            p_raw = Path(raw_clean)
            if ".." in p_raw.parts:
                hash_errors.append(f"Path escape outside backup_dir for '{key}': {raw_p}")
                continue
            if not p_raw.is_absolute():
                # Resolve relative paths strictly against backup_dir first (never CWD!)
                cand_rel = backup_dir / p_raw
                cand_ncd = backup_dir / "ncds" / p_raw.name
                p = cand_rel if cand_rel.exists() else (cand_ncd if cand_ncd.exists() else cand_rel)
            else:
                # Lexical containment check BEFORE touching external absolute paths on the filesystem
                cand_nc = os.path.normcase(os.path.normpath(norm_clean))
                lex_in_root = (
                    cand_nc == root_res_nc
                    or cand_nc.startswith(root_res_prefix)
                    or cand_nc == root_abs_nc
                    or cand_nc.startswith(root_abs_prefix)
                )
                if lex_in_root:
                    in_root = False
                    try:
                        p_raw.resolve().relative_to(backup_root_resolved)
                        in_root = True
                    except (ValueError, OSError):
                        in_root = False
                    p = p_raw if (in_root and p_raw.exists()) else (backup_dir / p_raw.name)
                elif not provenance_ok:
                    hash_errors.append(
                        f"Refusing unauthenticated external absolute path for '{key}' (manifest HMAC not verified): {raw_p}"
                    )
                    continue
                else:
                    # For authenticated relocated/copied backups whose manifest still lists the original absolute path,
                    # look ONLY inside backup_dir (never touch or resolve external absolute paths!).
                    alt = backup_dir / p_raw.name
                    alt_ncd = backup_dir / "ncds" / p_raw.name
                    nested_hit: Path | None = None
                    # Support relocated backups with nested subdirectories such as inputs/FA.xml (#553)
                    raw_parts = [pt for pt in p_raw.parts if pt not in (p_raw.anchor, "", ".", "..")]
                    for depth in range(min(len(raw_parts), 5), 1, -1):
                        cand_nested = backup_dir.joinpath(*raw_parts[-depth:])
                        if cand_nested.exists():
                            nested_hit = cand_nested
                            break
                    if nested_hit is not None:
                        p = nested_hit
                    elif alt.exists():
                        p = alt
                    elif alt_ncd.exists():
                        p = alt_ncd
                    else:
                        hash_errors.append(f"Path escape outside backup_dir for '{key}': {raw_p}")
                        continue
            try:
                if not p.exists():
                    hash_errors.append(f"Missing file for '{key}': {raw_p}")
                    continue
                if not p.is_file():
                    hash_errors.append(f"Not a regular file for '{key}': {raw_p}")
                    continue
                p.resolve().relative_to(backup_root_resolved)
            except ValueError:
                hash_errors.append(f"Path escape outside backup_dir for '{key}': {raw_p}")
                continue
            except OSError as e:
                hash_errors.append(f"Unreadable/inaccessible file path for '{key}' ({raw_p}): {e}")
                continue
            try:
                if p.stat().st_size == 0:
                    hash_errors.append(f"Empty file for '{key}': {p.name}")
                    continue
                if key not in sha_map or not str(sha_map.get(key) or "").strip():
                    hash_errors.append(f"Missing SHA-256 hash entry for '{key}' ({p.name})")
                    continue
                actual_sha = sha256_file(p)
            except OSError as e:
                hash_errors.append(f"Unreadable file for '{key}' ({p.name}): {e}")
                continue
            if actual_sha != sha_map[key]:
                hash_errors.append(f"SHA-256 mismatch for '{key}' ({p.name})")
                continue
            if key in ("fa_xml", "svt_ist_xml", "svt_vcm_xml") or p.suffix.lower() == ".xml":
                try:
                    root_xml = ET.parse(p).getroot()
                    root_local = root_xml.tag.split("}")[-1].lower()
                    if key == "fa_xml":
                        if root_local not in ("falist", "fa", "standardfa"):
                            xml_errors.append(f"Unexpected FA root tag '{root_local}' in {p.name}")
                            continue
                        target_vin = expected_vin.strip().upper() if expected_vin else m_vin
                        fa_vins = extract_fa_xml_vins(root_xml)
                        fa_vin_err = fa_vins_match_target(fa_vins, target_vin)
                        if fa_vin_err:
                            xml_errors.append(f"{fa_vin_err} in {p.name}")
                            continue
                        fa_content_err = validate_fa_xml_restore_content(root_xml)
                        if fa_content_err:
                            xml_errors.append(f"{fa_content_err} in {p.name}")
                            continue
                    if key in ("svt_ist_xml", "svt_vcm_xml"):
                        if root_local not in ("svt", "standardsvt"):
                            xml_errors.append(f"Unexpected SVT root tag '{root_local}' in {p.name}")
                            continue
                        target_vin = expected_vin.strip().upper() if expected_vin else m_vin
                        svt_vins = extract_svt_xml_vins(root_xml)
                        svt_mismatch = svt_vins_match_target(svt_vins, target_vin)
                        if svt_mismatch:
                            xml_errors.append(f"{svt_mismatch} in {p.name}")
                            continue
                        svt_content_err = validate_svt_xml_restore_content(root_xml)
                        if svt_content_err:
                            xml_errors.append(f"{svt_content_err} in {p.name}")
                            continue
                except (ET.ParseError, OSError, UnicodeError) as e:
                    xml_errors.append(f"Invalid XML in {p.name}: {e}")
                    continue
            verified_files.append(key)
            verified_file_paths[key] = str(p)

        # Require FA/SVT presence strictly via manifest-verified files (no unverified filesystem fallback!)
        has_fa = "fa_xml" in verified_files
        has_svt = "svt_ist_xml" in verified_files or "svt_vcm_xml" in verified_files
        # Only manifest-listed, SHA-256-verified NCDs count (keys: ncd_<diag_addr>_<cafd>)
        verified_ncd_keys = [k for k in verified_files if k.startswith("ncd_")]
        verified_ncds: list[dict[str, str]] = []
        ecu_set: set[str] = set()
        cafds_by_ecu: dict[str, set[str]] = {}
        cafd_versions_by_ecu: dict[str, set[str]] = {}
        for k in verified_ncd_keys:
            parts = k.split("_")
            ecu_norm = normalize_ecu_hex(parts[1]) if len(parts) > 2 else ""
            raw_cafd_tok = "_".join(parts[2:]) if len(parts) > 2 else ""
            file_name_tok = Path(verified_file_paths[k]).name
            cafd_id, cafd_ver = extract_cafd_id_and_version(file_name_tok)
            if not cafd_id:
                cafd_id, cafd_ver = extract_cafd_id_and_version(raw_cafd_tok)
            elif not cafd_ver:
                _, key_ver = extract_cafd_id_and_version(raw_cafd_tok)
                if key_ver:
                    cafd_ver = key_ver
            if ecu_norm:
                ecu_set.add(ecu_norm)
                if cafd_id:
                    cafds_by_ecu.setdefault(ecu_norm, set()).add(cafd_id)
                    ver_tok = f"{cafd_id}.{cafd_ver}" if cafd_ver else cafd_id
                    cafd_versions_by_ecu.setdefault(ecu_norm, set()).add(ver_tok)
            verified_ncds.append({
                "key": k,
                "ecu_norm": ecu_norm,
                "ecu_hex": f"0x{ecu_norm.upper()}" if ecu_norm else "",
                "cafd_id": cafd_id,
                "cafd_version": cafd_ver,
                "path": verified_file_paths[k],
            })
        verified_ncd_ecus = sorted(ecu_set)
        verified_ncd_cafds_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafds_by_ecu.items())}
        verified_ncd_cafd_versions_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafd_versions_by_ecu.items())}
        ncd_count = len(verified_ncd_keys)
        # Cross-check manifest-declared ncd_count against actually verified ncd_* manifest entries (#30)
        raw_claimed_ncds = data.get("ncd_count")
        if isinstance(raw_claimed_ncds, int) and not isinstance(raw_claimed_ncds, bool) and raw_claimed_ncds != ncd_count:
            hash_errors.append(
                f"Manifest ncd_count mismatch: manifest declares {raw_claimed_ncds}, but {ncd_count} verified ncd_* file(s) exist in manifest."
            )
        # Golden Backup integrity requires BOTH FA.xml and SVT XML (#25)
        if not (has_fa and has_svt):
            missing_core = [name for name, present in (("fa_xml", has_fa), ("svt_xml", has_svt)) if not present]
            xml_errors.append(f"Golden Backup is missing required restore artifact(s): {', '.join(missing_core)}.")

        # Backup age: the OLDER of manifest created_utc and directory mtime (copy/unzip cannot make an old backup look fresh)
        now_ts = time.time()
        try:
            dir_mtime = backup_dir.stat().st_mtime
        except OSError as stat_err:
            hash_errors.append(f"Golden Backup directory vanished or became unreadable during verification: {stat_err}")
            dir_mtime = None
        mtime_age_h = max(0.0, (now_ts - dir_mtime) / 3600.0) if dir_mtime is not None else 0.0
        created_raw = str(data.get("created_utc") or "").strip()
        created_valid = False
        created_age_h: float | None = None
        if created_raw:
            try:
                c_dt = datetime.fromisoformat(created_raw.replace("Z", "+00:00"))
                if c_dt.tzinfo is None:
                    c_dt = c_dt.replace(tzinfo=timezone.utc)
                delta_h = (now_ts - c_dt.timestamp()) / 3600.0
                if delta_h >= -(5.0 / 60.0):  # reject future timestamps beyond 5 min clock skew
                    created_valid = True
                    created_age_h = max(0.0, delta_h)
            except ValueError:
                created_valid = False
        age_hours_exact = max(mtime_age_h, created_age_h if created_age_h is not None else 0.0)
        age_hours = round(age_hours_exact, 2)

        ok = bool(verified_files) and provenance_ok and not hash_errors and not xml_errors
        is_partial = bool(
            data.get("partial")
            or data.get("ncd_partial_failure")
            or data.get("extras_partial_failure")
            or data.get("dtc_partial_failure")
            or data.get("isteps_partial")
            or data.get("svt_direct_read_failed")
        )
        raw_bw = data.get("backup_warnings")
        if isinstance(raw_bw, list):
            norm_bw = [str(w) for w in raw_bw if w not in (None, "")]
        elif isinstance(raw_bw, str) and raw_bw.strip():
            norm_bw = [raw_bw.strip()]
        elif raw_bw not in (None, ""):
            norm_bw = [f"Invalid backup_warnings field type ({type(raw_bw).__name__}): {raw_bw!r}"]
        else:
            norm_bw = []
        return {
            "ok": ok,
            "partial": is_partial,
            "ncd_partial_failure": bool(data.get("ncd_partial_failure")),
            "backup_warnings": norm_bw,
            **({"svt_ist_source": data["svt_ist_source"]} if data.get("svt_ist_source") else {}),
            "path": str(backup_dir),
            "name": backup_dir.name,
            "vin": m_vin,
            "created_utc": data.get("created_utc", ""),
            "created_utc_valid": created_valid,
            "provenance_ok": provenance_ok,
            "age_hours": age_hours,
            "age_hours_exact": age_hours_exact,
            "has_fa": has_fa,
            "has_svt": has_svt,
            "has_both_fa_and_svt": has_fa and has_svt,
            "ncd_count": ncd_count,
            "verified_ncd_ecus": [f"0x{a.upper()}" for a in verified_ncd_ecus],
            "verified_ncd_cafds_by_ecu": verified_ncd_cafds_by_ecu,
            "verified_ncd_cafd_versions_by_ecu": verified_ncd_cafd_versions_by_ecu,
            "verified_ncds": verified_ncds,
            "verified_files": verified_files,
            "verified_file_paths": verified_file_paths,
            "hash_errors": hash_errors,
            "xml_errors": xml_errors,
        }

    def _list_verified_backup_pairs(
        self,
        vin_clean: str,
        *,
        raise_on_dir_error: bool = False,
        verify_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> list[tuple[Path, dict[str, Any]]]:
        """Enumerates, verifies, and deterministically sorts all backup directories for a validated VIN."""
        if not is_valid_vin(vin_clean):
            return []
        vin_dir = self.cfg.paths.backups_dir / vin_clean
        try:
            exists = vin_dir.exists()
        except OSError:
            if raise_on_dir_error:
                raise
            return []
        if not exists:
            return []
        raw_dirs: list[Path] = []
        try:
            entries = list(vin_dir.iterdir())
        except OSError:
            if raise_on_dir_error:
                raise
            return []
        for p in entries:
            try:
                if not p.is_dir():
                    continue
                # Exclude non-Golden-Backup IDR (Instant Data Restore) archive directories from Golden Backup lists (#560)
                if not (p / "golden_manifest.json").is_file():
                    if (p / "idr_manifest.json").is_file() or p.name.lower().startswith("idr_"):
                        continue
                    alt_m = p / "manifest.json"
                    if alt_m.is_file():
                        try:
                            am_data = json.loads(alt_m.read_text(encoding="utf-8"))
                            if isinstance(am_data, dict) and (
                                str(am_data.get("kind") or am_data.get("type") or "").strip().lower() == "idr"
                                or "idr_files" in am_data
                            ):
                                continue
                        except Exception:
                            pass
                raw_dirs.append(p)
            except OSError:
                continue
        do_verify = verify_fn if verify_fn is not None else self.verify_backup_dir
        verified_pairs: list[tuple[Path, dict[str, Any]]] = []
        for c in raw_dirs:
            try:
                verified_pairs.append((c, do_verify(c, expected_vin=vin_clean)))
            except (OSError, RuntimeError, UnicodeError) as exc:
                verified_pairs.append((
                    c,
                    {
                        "ok": False,
                        "partial": False,
                        "ncd_partial_failure": False,
                        "backup_warnings": [f"Backup directory unreadable: {exc}"],
                        "path": str(c),
                        "name": c.name,
                        "vin": vin_clean,
                        "created_utc": "",
                        "created_utc_valid": False,
                        "provenance_ok": False,
                        "age_hours": 0.0,
                        "age_hours_exact": 0.0,
                        "has_fa": False,
                        "has_svt": False,
                        "has_both_fa_and_svt": False,
                        "ncd_count": 0,
                        "hash_errors": [],
                        "xml_errors": [f"Backup directory unreadable: {exc}"],
                    },
                ))
        verified_pairs.sort(key=lambda pair: _backup_sort_key(pair[1], pair[0]), reverse=True)
        return verified_pairs

    def list_backups(
        self,
        vin: str,
        *,
        raise_on_dir_error: bool = False,
        list_pairs_fn: Callable[..., list[tuple[Path, dict[str, Any]]]] | None = None,
    ) -> list[dict[str, Any]]:
        vin_clean = (vin or "").strip().upper()
        do_list = list_pairs_fn if list_pairs_fn is not None else self._list_verified_backup_pairs
        verified_pairs = do_list(vin_clean, raise_on_dir_error=raise_on_dir_error)
        return [info for _c, info in verified_pairs]

    def list_backups_with_status(
        self,
        vin: str,
        *,
        list_pairs_fn: Callable[..., list[tuple[Path, dict[str, Any]]]] | None = None,
    ) -> dict[str, Any]:
        """Lists backups for a VIN while distinguishing missing directory, empty directory, and PermissionError/OSError (P2-04)."""
        vin_clean = (vin or "").strip().upper()
        if not is_valid_vin(vin_clean):
            return {
                "ok": False,
                "status": "invalid_vin",
                "vin": vin_clean,
                "error_code": "ERR_INVALID_INPUT",
                "error": f"Invalid VIN '{vin}' (expected 17 alphanumeric characters)",
                "count": 0,
                "backups": [],
                "complete": False,
            }
        vin_dir = self.cfg.paths.backups_dir / vin_clean
        try:
            dir_exists = vin_dir.exists()
        except PermissionError as exc:
            return {
                "ok": False,
                "status": "permission_denied",
                "vin": vin_clean,
                "backup_root_exists": None,
                "error_code": "ERR_BACKUP_DIR_UNREADABLE",
                "error": f"Permission denied accessing backup directory for VIN {vin_clean}: {exc}",
                "count": 0,
                "backups": [],
                "complete": False,
            }
        except OSError as exc:
            return {
                "ok": False,
                "status": "dir_unreadable",
                "vin": vin_clean,
                "backup_root_exists": None,
                "error_code": "ERR_BACKUP_DIR_UNREADABLE",
                "error": f"Cannot access backup directory for VIN {vin_clean}: {exc}",
                "count": 0,
                "backups": [],
                "complete": False,
            }
        if not dir_exists:
            return {
                "ok": True,
                "status": "missing_dir",
                "vin": vin_clean,
                "backup_root_exists": False,
                "count": 0,
                "backups": [],
                "complete": True,
            }
        do_list = list_pairs_fn if list_pairs_fn is not None else self._list_verified_backup_pairs
        try:
            verified_pairs = do_list(vin_clean, raise_on_dir_error=True)
        except PermissionError as exc:
            return {
                "ok": False,
                "status": "permission_denied",
                "vin": vin_clean,
                "backup_root_exists": True,
                "error_code": "ERR_BACKUP_DIR_UNREADABLE",
                "error": f"Permission denied reading backup directory for VIN {vin_clean}: {exc}",
                "count": 0,
                "backups": [],
                "complete": False,
            }
        except OSError as exc:
            return {
                "ok": False,
                "status": "dir_unreadable",
                "vin": vin_clean,
                "backup_root_exists": True,
                "error_code": "ERR_BACKUP_DIR_UNREADABLE",
                "error": f"Cannot read backup directory for VIN {vin_clean}: {exc}",
                "count": 0,
                "backups": [],
                "complete": False,
            }
        items = [info for _c, info in verified_pairs]
        unreadable_items = [
            info.get("name") or info.get("path")
            for info in items
            if any(str(w).startswith("Backup directory unreadable:") for w in (info.get("backup_warnings") or []))
        ]
        status = "empty_dir" if not items else ("partial_read" if unreadable_items else "ok")
        return {
            "ok": True,
            "status": status,
            "vin": vin_clean,
            "backup_root_exists": True,
            "count": len(items),
            "backups": items,
            "complete": len(unreadable_items) == 0,
            **({"unreadable_backups": unreadable_items} if unreadable_items else {}),
        }

    def find_latest_backup(
        self,
        vin: str,
        *,
        require_both_fa_svt: bool = False,
        max_age_hours: float | None = None,
        require_valid_created_utc: bool = False,
        require_any_ncd: bool = False,
        required_ncd_ecus: set[str] | None = None,
        required_ncd_cafds: set[str] | None = None,
        raise_on_dir_error: bool = False,
        list_pairs_fn: Callable[..., list[tuple[Path, dict[str, Any]]]] | None = None,
    ) -> Path | None:
        vin_clean = (vin or "").strip().upper()
        do_list = list_pairs_fn if list_pairs_fn is not None else self._list_verified_backup_pairs
        verified_pairs = do_list(vin_clean, raise_on_dir_error=raise_on_dir_error)
        if not verified_pairs:
            return None
        req_ecus = {normalize_ecu_hex(a) for a in (required_ncd_ecus or set()) if normalize_ecu_hex(a)}
        req_cafd_specs: list[tuple[str, str]] = []
        for c in (required_ncd_cafds or set()):
            cid, cver = extract_cafd_id_and_version(str(c))
            if cid:
                req_cafd_specs.append((cid, cver))
        for cand, info in verified_pairs:
            if not info.get("ok"):
                continue
            if require_both_fa_svt and not info.get("has_both_fa_and_svt"):
                continue
            if require_valid_created_utc and not info.get("created_utc_valid"):
                continue
            age_exact = float(info.get("age_hours_exact", info.get("age_hours", 0.0)))
            if max_age_hours is not None and age_exact > float(max_age_hours):
                continue
            if require_any_ncd or req_ecus or req_cafd_specs:
                has_any, missing_ecus, missing_cafds = _evaluate_backup_ncd_coverage(info, req_ecus, req_cafd_specs)
                if not has_any or missing_ecus or missing_cafds:
                    continue
            return cand
        return None
