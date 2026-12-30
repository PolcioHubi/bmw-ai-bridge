from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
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


# Kinds of `error_kind`: "access" means the file system refused, so nothing is known about the content.
_ACCESS = "access"


def _is_access_error(exc: BaseException) -> bool:
    return isinstance(exc, OSError) or isinstance(exc.__cause__, OSError)


def _stat_or_none(p: Path) -> os.stat_result | None:
    """`stat` that returns None only for a missing path. `Path.exists` and `is_dir` answer False on denied access too."""
    try:
        return p.stat()
    except (FileNotFoundError, NotADirectoryError):
        return None


def _is_file_strict(p: Path) -> bool:
    st = _stat_or_none(p)
    return st is not None and stat.S_ISREG(st.st_mode)


def _unread_backup_record(path: Path, vin: str, exc: BaseException, *, stage: str) -> dict[str, Any]:
    """Placeholder for a folder that could not be verified, so that the listing shows it instead of dropping it."""
    text = f"Backup directory unreadable: {exc}"
    return {
        "ok": False,
        "error": text,
        "error_kind": _ACCESS if _is_access_error(exc) else "verification_aborted",
        "error_stage": stage,
        "partial": False,
        "ncd_partial_failure": False,
        "backup_warnings": [text],
        "path": str(path),
        "name": path.name,
        "vin": vin,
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
        "xml_errors": [text],
    }


def _backup_read_errors(info: dict[str, Any]) -> list[dict[str, str]]:
    """Read failures of one listed backup, from its data fields only; a damaged manifest that was read is not one."""
    out = [
        {"name": str(info.get("name") or Path(str(info.get("path") or "")).name), **{k: str(v) for k, v in e.items()}}
        for e in (info.get("access_errors") or [])
    ]
    if not out and info.get("error_kind") in (_ACCESS, "verification_aborted"):
        out.append({
            "name": str(info.get("name") or Path(str(info.get("path") or "")).name),
            "error_kind": str(info["error_kind"]),
            "stage": str(info.get("error_stage") or ""),
            "error": str(info.get("error") or ""),
        })
    return out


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


_BACKUP_HMAC_KEY_HEX_LEN = 64
_VALID_ARTIFACT_SOURCES: frozenset[str] = frozenset(
    {"ecu_direct", "vcm_fallback", "offline_import", "unknown_legacy"}
)


def _normalize_artifact_source(raw: Any) -> str:
    """Normalize per-artifact provenance source; missing/unrecognized values default to 'unknown_legacy' (#22)."""
    s = str(raw or "").strip().lower()
    return s if s in _VALID_ARTIFACT_SOURCES else "unknown_legacy"


def _parse_utc_timestamp_age(raw: Any, now_ts: float) -> tuple[bool, float | None]:
    """Parse ISO-8601 UTC timestamp and compute age in hours (rejecting >5 min future timestamps)."""
    s = str(raw or "").strip()
    if not s:
        return False, None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta_h = (now_ts - dt.timestamp()) / 3600.0
        if delta_h >= -(5.0 / 60.0):
            return True, max(0.0, delta_h)
        return False, None
    except ValueError:
        return False, None


def is_unpublished_backup_dir(backup_dir: Path) -> bool:
    """Return True when a backup directory still carries an '.unpublished' marker (#26); raises OSError when that is unknown."""
    return _is_file_strict(backup_dir / ".unpublished")


def _norm_path_ci(p: Path | str) -> str:
    """Case-insensitive normalized path key for cross-platform Windows collision detection (#18)."""
    return os.path.normpath(str(p)).replace("\\", "/").lower()


def collect_unique_ncd_manifest_entries(
    saved_ncds: list[dict[str, Any]],
) -> dict[str, Any]:
    """Validates worker-reported NCD files for uniqueness (case-insensitive path & identity) before manifest signing (#18)."""
    files_out: dict[str, str] = {}
    sha_out: dict[str, str] = {}
    missing_paths: list[str] = []
    collision_errors: list[str] = []
    seen_paths_ci: dict[str, str] = {}
    seen_identities: dict[tuple[str, str], str] = {}

    for item in saved_ncds:
        if not isinstance(item, dict):
            missing_paths.append(str(item))
            continue
        p_str = str(item.get("path") or "").strip()
        if not p_str:
            missing_paths.append("<empty>")
            continue
        p = Path(p_str)
        if not p.is_file():
            missing_paths.append(p_str)
            continue

        lex_ci = _norm_path_ci(p)
        try:
            res_ci = _norm_path_ci(p.resolve())
        except OSError:
            res_ci = lex_ci

        diag_norm = normalize_ecu_hex(str(item.get("diag_addr") or ""))
        cafd_norm = str(item.get("cafd") or "").strip().lower()
        file_id, file_ver = extract_cafd_id_and_version(p.name)
        reported_id, reported_ver = extract_cafd_id_and_version(cafd_norm)
        if (file_id and reported_id and file_id != reported_id) or (file_ver and reported_ver and file_ver != reported_ver):
            collision_errors.append(f"Conflicting NCD file and reported CAFD identity for {p.name}.")
            continue
        if diag_norm and cafd_norm and (diag_norm, cafd_norm) in seen_identities:
            first_k = seen_identities[(diag_norm, cafd_norm)]
            collision_errors.append(
                f"Duplicate NCD identity (0x{diag_norm.upper()}, {cafd_norm}) collides with '{first_k}' ({p.name}); refusing to double-count or overwrite."
            )
            continue

        if lex_ci in seen_paths_ci or res_ci in seen_paths_ci:
            first_k = seen_paths_ci.get(res_ci) or seen_paths_ci[lex_ci]
            collision_errors.append(
                f"Duplicate/case-colliding NCD file path '{p}' collides with '{first_k}'; refusing to hash the same file twice."
            )
            continue

        base_key = f"ncd_{item.get('diag_addr', 'xx')}_{item.get('cafd', 'caf')}"
        key = base_key
        dup_i = 2
        while key in files_out:
            key = f"{base_key}_{dup_i}"
            dup_i += 1
        files_out[key] = str(p)
        sha_out[key] = sha256_file(p)
        seen_paths_ci[lex_ci] = key
        seen_paths_ci[res_ci] = key
        if diag_norm and cafd_norm:
            seen_identities[(diag_norm, cafd_norm)] = key

    return {
        "files": files_out,
        "sha256": sha_out,
        "verified_count": len(files_out),
        "missing_paths": missing_paths,
        "collision_errors": collision_errors,
    }


def backup_covers_ecus_per_ecu(
    binfo: dict[str, Any],
    ecus_norm_set: set[str],
    cafds_by_ecu: dict[str, list[tuple[str, str]]],
) -> bool:
    """Checks per-ECU verified NCD and exact CAFD-version coverage without pooling across ECUs."""
    if not ecus_norm_set:
        has_any_b, _, _ = _evaluate_backup_ncd_coverage(binfo, set(), [])
        return has_any_b
    for ea in sorted(ecus_norm_set):
        has_any_e, miss_e, miss_c = _evaluate_backup_ncd_coverage(
            binfo, {ea}, cafds_by_ecu.get(ea, [])
        )
        if not has_any_e or miss_e or miss_c:
            return False
    return True


def find_fresh_backup_for_single_ecu(
    verifier: Any,
    vin_clean: str,
    max_age_hours: float,
    ecu_norm_h: str,
    req_strs: list[str],
    req_specs: list[tuple[str, str]],
) -> tuple[Path | None, list[str]]:
    """Finds the newest non-expired verified backup covering a single ECU and its exact CAFD specs."""
    if not ecu_norm_h:
        return None, []
    cand = verifier.find_latest_backup(
        vin_clean,
        require_both_fa_svt=True,
        max_age_hours=max_age_hours,
        require_valid_created_utc=True,
        require_any_ncd=True,
        required_ncd_ecus={ecu_norm_h},
        required_ncd_cafds=set(req_strs) if req_strs else None,
    )
    if cand is None:
        return None, []
    c_ver = verifier.verify_backup_dir(cand, expected_vin=vin_clean)
    c_age = float(c_ver.get("age_hours_exact", c_ver.get("age_hours", 0.0)))
    has_c, miss_ce, miss_cc = _evaluate_backup_ncd_coverage(c_ver, {ecu_norm_h}, req_specs)
    if not (
        c_ver.get("ok")
        and c_ver.get("has_both_fa_and_svt")
        and c_ver.get("created_utc_valid")
        and c_age <= float(max_age_hours)
        and has_c
        and not miss_ce
        and not miss_cc
    ):
        return None, []
    ncd_paths_e: list[str] = []
    for a_entry in c_ver.get("verified_ncds") or []:
        if not isinstance(a_entry, dict):
            continue
        if normalize_ecu_hex(str(a_entry.get("ecu_norm") or a_entry.get("ecu_hex") or "")) == ecu_norm_h:
            ap = str(a_entry.get("path") or "")
            if ap:
                ncd_paths_e.append(ap)
    return cand, sorted(dict.fromkeys(ncd_paths_e))


def resolve_rollback_svt_context(
    verifier: Any,
    vin_clean: str,
    selected_bdir: Path,
    selected_ver: dict[str, Any],
    selected_svt_p: Path | None,
    selected_backup_fresh: bool,
    max_age_hours: float,
    *,
    compare_svts_fn: Callable[[Path, Path], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Separates restored artifact source (backup A) from current topology source (SVT_ist, e.g. newer backup B) (#16)."""
    warnings: list[str] = []
    latest_fresh_bdir = verifier.find_latest_backup(
        vin_clean,
        require_both_fa_svt=True,
        max_age_hours=max_age_hours,
        require_valid_created_utc=True,
    )
    lf_ver: dict[str, Any] | None = None
    lf_valid = False
    if latest_fresh_bdir is not None:
        lf_ver = (
            selected_ver
            if latest_fresh_bdir == selected_bdir
            else verifier.verify_backup_dir(latest_fresh_bdir, expected_vin=vin_clean)
        )
        lf_age_exact = float(lf_ver.get("age_hours_exact", lf_ver.get("age_hours", 0.0)))
        lf_valid = bool(
            lf_ver.get("ok")
            and lf_ver.get("provenance_ok")
            and str(lf_ver.get("vin") or "").strip().upper() == vin_clean
            and lf_ver.get("has_both_fa_and_svt")
            and lf_ver.get("created_utc_valid")
            and lf_age_exact <= float(max_age_hours)
        )
        if not lf_valid:
            latest_fresh_bdir = None
            lf_ver = None

    sel_age_exact = float(selected_ver.get("age_hours_exact", selected_ver.get("age_hours", float("inf"))))
    topo_bdir: Path | None = None
    topo_ver: dict[str, Any] | None = None
    if latest_fresh_bdir is not None and lf_ver is not None:
        lf_age_exact = float(lf_ver.get("age_hours_exact", lf_ver.get("age_hours", float("inf"))))
        if (
            selected_backup_fresh
            and selected_svt_p is not None
            and selected_svt_p.exists()
            and sel_age_exact <= lf_age_exact
        ):
            topo_bdir = selected_bdir
            topo_ver = selected_ver
        else:
            topo_bdir = latest_fresh_bdir
            topo_ver = lf_ver
    elif selected_backup_fresh and selected_svt_p is not None and selected_svt_p.exists():
        topo_bdir = selected_bdir
        topo_ver = selected_ver

    current_svt_p: Path | None = None
    current_svt_source = "none"
    current_svt_confirmed = False
    if topo_ver is not None:
        t_paths = topo_ver.get("verified_file_paths") or {}
        t_svt_ist = str(t_paths.get("svt_ist_xml") or "")
        t_svt_vcm = str(t_paths.get("svt_vcm_xml") or "")
        t_raw = t_svt_ist or t_svt_vcm
        if t_raw and Path(t_raw).exists():
            current_svt_p = Path(t_raw)
            raw_src = _normalize_artifact_source(topo_ver.get("svt_ist_source"))
            svt_acq_valid = bool(topo_ver.get("svt_acquired_utc_valid", False))
            svt_age_raw = topo_ver.get("svt_age_hours")
            svt_acq_fresh = (
                svt_acq_valid
                and (svt_age_raw is None or float(svt_age_raw) <= float(max_age_hours))
            )
            if raw_src == "vcm_fallback" or bool(topo_ver.get("svt_direct_read_failed")) or not t_svt_ist:
                current_svt_source = "vcm_fallback"
                current_svt_confirmed = False
                warnings.append(
                    f"Current SVT_ist in '{topo_bdir.name if topo_bdir else 'backup'}' originates from VCM fallback "
                    "(live ECU topology unconfirmed); live SVT verification is required before execution."
                )
            elif raw_src == "offline_import":
                current_svt_source = "offline_import"
                current_svt_confirmed = False
                warnings.append(
                    f"Current SVT_ist in '{topo_bdir.name if topo_bdir else 'backup'}' originates from offline import "
                    "(not a live vehicle read); live SVT verification is required before execution."
                )
            elif raw_src == "ecu_direct" and svt_acq_fresh and bool(topo_ver.get("live_topology_confirmed", True)):
                current_svt_source = "ecu_direct"
                current_svt_confirmed = True
            elif raw_src == "ecu_direct":
                current_svt_source = "ecu_direct"
                current_svt_confirmed = False
                warnings.append(
                    f"Current SVT_ist in '{topo_bdir.name if topo_bdir else 'backup'}' lacks a fresh, valid acquisition timestamp "
                    "(live ECU topology unconfirmed); live SVT verification is required before execution."
                )
            else:
                current_svt_source = "unknown_legacy"
                current_svt_confirmed = False
                warnings.append(
                    f"Current SVT_ist in '{topo_bdir.name if topo_bdir else 'backup'}' originates from a legacy/unattributed backup "
                    "(source='unknown_legacy', live ECU topology unconfirmed); live SVT verification is required before execution."
                )

    eff_svt_p = current_svt_p if current_svt_p is not None else selected_svt_p
    svt_topology_diverged = False
    if (
        topo_bdir is not None
        and topo_bdir != selected_bdir
        and selected_svt_p is not None
        and selected_svt_p.exists()
        and current_svt_p is not None
        and current_svt_p.exists()
    ):
        if compare_svts_fn is not None:
            cmp_res = compare_svts_fn(selected_svt_p, current_svt_p)
            if (not cmp_res.get("ok")) or bool(cmp_res.get("has_software_changes")):
                svt_topology_diverged = True
        elif sha256_file(selected_svt_p) != sha256_file(current_svt_p):
            svt_topology_diverged = True
        if svt_topology_diverged:
            warnings.append(
                f"Selected restore backup ({selected_bdir.name}) SVT differs from newer verified current topology "
                f"backup ({topo_bdir.name}); using newer SVT_ist for evaluation and params_preview, and requiring live verification before execution."
            )

    current_svt_available = bool(current_svt_p is not None and current_svt_confirmed)
    current_svt_verified = bool(current_svt_p is not None and current_svt_confirmed and not svt_topology_diverged)
    return {
        "latest_fresh_bdir": latest_fresh_bdir,
        "current_svt_backup_dir": topo_bdir,
        "current_svt_p": current_svt_p,
        "eff_svt_p": eff_svt_p,
        "current_svt_source": current_svt_source,
        "current_svt_available": current_svt_available,
        "current_svt_confirmed": current_svt_confirmed,
        "current_svt_verified": current_svt_verified,
        "svt_topology_diverged": svt_topology_diverged,
        "warnings": warnings,
    }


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
                write_ok = False
                try:
                    written = 0
                    view = memoryview(key_bytes)
                    while written < len(key_bytes):
                        n = os.write(fd, view[written:])
                        if n <= 0:
                            raise OSError(
                                f"Zero-progress write ({n}) while initializing backup HMAC key '{key_p}' "
                                f"({written}/{len(key_bytes)} bytes written)."
                            )
                        written += n
                    if written != len(key_bytes):
                        raise OSError(
                            f"Incomplete write while initializing backup HMAC key '{key_p}' "
                            f"({written}/{len(key_bytes)} bytes written)."
                        )
                    os.fsync(fd)
                    write_ok = True
                finally:
                    os.close(fd)
                    if not write_ok:
                        try:
                            key_p.unlink(missing_ok=True)
                        except OSError:
                            pass
                persisted = key_p.read_bytes().strip()
                if len(persisted) != len(key_bytes) or persisted != key_bytes:
                    try:
                        key_p.unlink(missing_ok=True)
                    except OSError:
                        pass
                    raise RuntimeError(
                        f"Backup HMAC key file '{key_p}' failed post-write length/content verification "
                        f"({len(persisted)}/{len(key_bytes)} bytes persisted)."
                    )
                return key_bytes
            except FileExistsError:
                raw = b""
                for _attempt in range(5):
                    try:
                        raw = key_p.read_bytes().strip()
                    except OSError:
                        raw = b""
                    if len(raw) >= _BACKUP_HMAC_KEY_HEX_LEN:
                        break
                    time.sleep(0.02)
                if len(raw) < _BACKUP_HMAC_KEY_HEX_LEN:
                    raise RuntimeError(
                        f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < {_BACKUP_HMAC_KEY_HEX_LEN}); refusing silent key rotation."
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
        if len(raw) < _BACKUP_HMAC_KEY_HEX_LEN:
            raise RuntimeError(
                f"Backup HMAC key file '{key_p}' is corrupt or truncated ({len(raw)} bytes < {_BACKUP_HMAC_KEY_HEX_LEN}); refusing silent key rotation."
            )
        return raw

    def _compute_manifest_hmac(self, data: dict[str, Any], *, key_override: bytes | None = None) -> str:
        key = key_override if key_override is not None else self._load_or_create_backup_hmac_key()
        payload: dict[str, Any] = {
            "ok": bool(data.get("ok")),
            "vin": str(data.get("vin") or "").strip().upper(),
            "created_utc": str(data.get("created_utc") or "").strip(),
            "provenance_source": str(data.get("provenance_source") or "").strip(),
            "ncd_count": data.get("ncd_count", 0),
            "files": data.get("files") or {},
            "sha256": data.get("sha256") or {},
        }
        # Seal per-artifact provenance when present on new manifests without breaking historical manifests (#22)
        if "artifact_provenance" in data:
            payload["artifact_provenance"] = data.get("artifact_provenance")
        canonical = json.dumps(
            payload,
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

        def _refused(text: str, kind: str, stage: str) -> dict[str, Any]:
            return {"ok": False, "path": str(backup_dir), "error": text, "error_kind": kind, "error_stage": stage}

        try:
            if _stat_or_none(manifest_path) is None:
                return _refused("Missing golden_manifest.json", "missing_manifest", "manifest_stat")
        except OSError as e:
            return _refused(f"Cannot access golden_manifest.json: {e}", _ACCESS, "manifest_stat")
        try:
            manifest_raw = manifest_path.read_bytes()
        except OSError as e:
            return _refused(f"Cannot read golden_manifest.json: {e}", _ACCESS, "manifest_read")
        try:
            data = json.loads(manifest_raw.decode("utf-8"))
        except (ValueError, RecursionError) as e:
            return _refused(f"Corrupt manifest JSON: {e}", "corrupt_manifest", "manifest_parse")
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
        access_errors: list[dict[str, str]] = []

        def _note_access(stage: str, exc: BaseException) -> None:
            access_errors.append({"error_kind": _ACCESS, "stage": stage, "error": str(exc)})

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
                if _is_access_error(hmac_err):
                    _note_access("hmac_key_read", hmac_err)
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
                _note_access(f"artifact_stat:{key}", e)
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
                _note_access(f"artifact_read:{key}", e)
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
                    if isinstance(e, OSError):
                        _note_access(f"artifact_read:{key}", e)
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
        seen_ncd_paths_ci: dict[str, str] = {}
        unique_ncd_resolved: set[str] = set()
        for k in verified_ncd_keys:
            ncd_path_str = verified_file_paths[k]
            ncd_p = Path(ncd_path_str)
            lex_ci = _norm_path_ci(ncd_p)
            try:
                res_ci = _norm_path_ci(ncd_p.resolve())
            except OSError:
                res_ci = lex_ci
            if lex_ci in seen_ncd_paths_ci or res_ci in seen_ncd_paths_ci:
                first_k = seen_ncd_paths_ci.get(res_ci) or seen_ncd_paths_ci[lex_ci]
                hash_errors.append(
                    f"Duplicate/colliding NCD file path in manifest: '{k}' resolves to the same file as '{first_k}' ({ncd_path_str})."
                )
            else:
                seen_ncd_paths_ci[lex_ci] = k
                seen_ncd_paths_ci[res_ci] = k
                unique_ncd_resolved.add(res_ci)
            parts = k.split("_")
            ecu_norm = normalize_ecu_hex(parts[1]) if len(parts) > 2 else ""
            raw_cafd_tok = "_".join(parts[2:]) if len(parts) > 2 else ""
            file_name_tok = ncd_p.name
            cafd_id, cafd_ver = extract_cafd_id_and_version(file_name_tok)
            key_id, key_ver = extract_cafd_id_and_version(raw_cafd_tok)
            if (key_id and cafd_id and key_id != cafd_id) or (key_ver and cafd_ver and key_ver != cafd_ver):
                hash_errors.append(f"NCD CAFD identity mismatch between manifest and file '{ncd_p.name}'.")
                continue
            cafd_id = cafd_id or key_id
            cafd_ver = cafd_ver or key_ver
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
                "path": ncd_path_str,
            })
        verified_ncd_ecus = sorted(ecu_set)
        verified_ncd_cafds_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafds_by_ecu.items())}
        verified_ncd_cafd_versions_by_ecu = {k_ecu: sorted(v_set) for k_ecu, v_set in sorted(cafd_versions_by_ecu.items())}
        ncd_count = len(unique_ncd_resolved)
        # Cross-check manifest-declared ncd_count against actually verified UNIQUE ncd_* files (#30, #18)
        raw_claimed_ncds = data.get("ncd_count")
        if (
            isinstance(raw_claimed_ncds, int)
            and not isinstance(raw_claimed_ncds, bool)
            and (raw_claimed_ncds != len(verified_ncd_keys) or raw_claimed_ncds != ncd_count)
        ):
            hash_errors.append(
                f"Manifest ncd_count mismatch: manifest declares {raw_claimed_ncds}, "
                f"but {len(verified_ncd_keys)} verified ncd_* key(s) and {ncd_count} unique NCD file(s) exist in manifest."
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
            _note_access("directory_stat", stat_err)
            hash_errors.append(f"Golden Backup directory vanished or became unreadable during verification: {stat_err}")
            dir_mtime = None
        mtime_age_h = max(0.0, (now_ts - dir_mtime) / 3600.0) if dir_mtime is not None else 0.0
        created_raw = str(data.get("created_utc") or "").strip()
        created_valid, created_age_h = _parse_utc_timestamp_age(created_raw, now_ts)
        age_hours_exact = max(mtime_age_h, created_age_h if created_age_h is not None else 0.0)
        age_hours = round(age_hours_exact, 2)

        # #22: Per-artifact provenance (FA, SVT, NCD) — NEVER default missing source to 'ecu_direct'!
        raw_art_prov = data.get("artifact_provenance")
        art_prov: dict[str, Any] = raw_art_prov if isinstance(raw_art_prov, dict) else {}

        def _extract_artifact_prov(
            art_key: str,
            top_src_key: str,
            top_acq_key: str,
            *,
            present: bool,
        ) -> tuple[str, str, bool, float | None]:
            if not present:
                return "none", "", False, None
            entry = art_prov.get(art_key)
            entry_d: dict[str, Any] = entry if isinstance(entry, dict) else {}
            raw_s = entry_d.get("source") if "source" in entry_d else data.get(top_src_key)
            norm_s = _normalize_artifact_source(raw_s)
            if "acquired_utc" in entry_d:
                acq_raw = str(entry_d.get("acquired_utc") or "").strip()
            elif top_acq_key in data:
                acq_raw = str(data.get(top_acq_key) or "").strip()
            elif norm_s == "ecu_direct":
                # Pre-artifact_provenance manifest with explicit ecu_direct: fall back to manifest created_utc
                acq_raw = created_raw
            else:
                acq_raw = ""
            acq_valid, acq_age = _parse_utc_timestamp_age(acq_raw, now_ts)
            return norm_s, acq_raw, acq_valid, acq_age

        fa_source, fa_acq_utc, fa_acq_valid, fa_age_h = _extract_artifact_prov(
            "fa", "fa_source", "fa_acquired_utc", present=has_fa
        )
        svt_source, svt_acq_utc, svt_acq_valid, svt_age_h = _extract_artifact_prov(
            "svt", "svt_ist_source", "svt_acquired_utc", present=has_svt
        )
        ncd_source, ncd_acq_utc, ncd_acq_valid, ncd_age_h = _extract_artifact_prov(
            "ncd", "ncd_source", "ncd_acquired_utc", present=(ncd_count > 0)
        )

        ok = bool(verified_files) and provenance_ok and not hash_errors and not xml_errors
        archival_valid = ok
        live_topology_confirmed = bool(
            ok
            and has_svt
            and ("svt_ist_xml" in verified_files)
            and svt_source == "ecu_direct"
            and svt_acq_valid
            and not bool(data.get("svt_direct_read_failed"))
        )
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
            "archival_valid": archival_valid,
            "live_topology_confirmed": live_topology_confirmed,
            "partial": is_partial,
            "ncd_partial_failure": bool(data.get("ncd_partial_failure")),
            "svt_direct_read_failed": bool(data.get("svt_direct_read_failed")),
            "svt_topology_confirmed": live_topology_confirmed,
            "backup_warnings": norm_bw,
            "svt_ist_source": svt_source if has_svt else "none",
            "fa_source": fa_source,
            "ncd_source": ncd_source,
            "svt_acquired_utc": svt_acq_utc,
            "svt_acquired_utc_valid": svt_acq_valid,
            **({"svt_age_hours": round(svt_age_h, 4)} if svt_age_h is not None else {}),
            "artifact_provenance": {
                "fa": {
                    "source": fa_source,
                    "acquired_utc": fa_acq_utc or None,
                    "acquired_utc_valid": fa_acq_valid,
                    **({"age_hours": round(fa_age_h, 4)} if fa_age_h is not None else {}),
                },
                "svt": {
                    "source": svt_source,
                    "acquired_utc": svt_acq_utc or None,
                    "acquired_utc_valid": svt_acq_valid,
                    **({"age_hours": round(svt_age_h, 4)} if svt_age_h is not None else {}),
                },
                "ncd": {
                    "source": ncd_source,
                    "acquired_utc": ncd_acq_utc or None,
                    "acquired_utc_valid": ncd_acq_valid,
                    **({"age_hours": round(ncd_age_h, 4)} if ncd_age_h is not None else {}),
                },
            },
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
            **({"access_errors": access_errors} if access_errors else {}),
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
            exists = vin_dir.exists() or _stat_or_none(vin_dir) is not None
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
        verified_pairs: list[tuple[Path, dict[str, Any]]] = []
        for p in entries:
            try:
                st_p = _stat_or_none(p)
                if st_p is None or not stat.S_ISDIR(st_p.st_mode):
                    continue
                # #26: Filter unpublished / in-progress / UNKNOWN-worker directories BEFORE status calculation
                # (without deleting UNKNOWN-worker directories!).
                if is_unpublished_backup_dir(p):
                    continue
                # Exclude non-Golden-Backup IDR (Instant Data Restore) archive directories from Golden Backup lists (#560)
                if not _is_file_strict(p / "golden_manifest.json"):
                    if _is_file_strict(p / "idr_manifest.json") or p.name.lower().startswith("idr_"):
                        continue
                    alt_m = p / "manifest.json"
                    if _is_file_strict(alt_m):
                        alt_raw = alt_m.read_bytes()
                        try:
                            am_data = json.loads(alt_raw.decode("utf-8"))
                        except (ValueError, RecursionError):
                            am_data = None
                        if isinstance(am_data, dict) and (
                            str(am_data.get("kind") or am_data.get("type") or "").strip().lower() == "idr"
                            or "idr_files" in am_data
                        ):
                            continue
                raw_dirs.append(p)
            except OSError as exc:
                verified_pairs.append((p, _unread_backup_record(p, vin_clean, exc, stage="directory_entry")))
        do_verify = verify_fn if verify_fn is not None else self.verify_backup_dir
        for c in raw_dirs:
            try:
                verified_pairs.append((c, do_verify(c, expected_vin=vin_clean)))
            except (OSError, RuntimeError, UnicodeError) as exc:
                verified_pairs.append((c, _unread_backup_record(c, vin_clean, exc, stage="verification")))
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
            dir_exists = vin_dir.exists() or _stat_or_none(vin_dir) is not None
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
        errors_by_item = [_backup_read_errors(info) for info in items]
        read_errors = [e for errs in errors_by_item for e in errs]
        unreadable_items = [info.get("name") or info.get("path") for info, errs in zip(items, errors_by_item) if errs]
        status = "empty_dir" if not items else ("partial_read" if unreadable_items else "ok")
        return {
            "ok": True,
            "status": status,
            "vin": vin_clean,
            "backup_root_exists": True,
            "count": len(items),
            "backups": items,
            "complete": len(unreadable_items) == 0,
            "skipped_count": len(unreadable_items),
            **({"unreadable_backups": unreadable_items, "read_errors": read_errors} if unreadable_items else {}),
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
