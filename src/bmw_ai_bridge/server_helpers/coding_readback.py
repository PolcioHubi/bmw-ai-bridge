"""Post-write coding read-back verification helpers (A06, A07, A08, A09)."""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..arbiter import UnresolvedExecutionError
from ..clients.esys_client import parse_cafd_sgbmid
from ..mcp_helpers import safe_filename_slug, unique_tag
from ..orchestrator import ResolvedExecutionContext
from ..safety import extract_cafd_id_and_version, normalize_ecu_hex, sha256_file
from .coding_readback_compare import (
    DiffNcdEvaluation as DiffNcdEvaluation,
    _check_vo_ncd_integrity as _check_vo_ncd_integrity,
    _count_diff_ncd_changes as _count_diff_ncd_changes,
    evaluate_diff_ncd_result as evaluate_diff_ncd_result,
    UNVERIFIED_MATCH_ADVICE,
    diff_integrity_flags,
    generated_reference_issues,
    matched_pair_integrity,
)
from .coding_validation import parse_svt_ecu_cafds
from .ncd_staging import (
    _extract_ncd_cafd_sgbmid_from_bytes,
    _read_ncd_bytes_for_id,
    _strip_utf8_bom_bytes,
)
from .transport import _build_psdz_live_params


@dataclass(frozen=True)
class _VerifiedReadbackNcd:
    """Validated post-write read-back NCD bound strictly to target ECU and full SGBMID (A07)."""

    diag_addr: str
    cafd_id: str
    full_sgbmid: str
    path: Path
    raw_item: dict[str, Any]
    size_bytes: int


@dataclass(frozen=True)
class _WrittenNcdMeta:
    """Snapshot/staged path paired with persistent source path, SHA-256, and verified staging identity (A09, P1-14)."""

    snap_path: Path
    source_path: str
    precomputed_sha256: str
    ecu_hex: str = ""
    cafd_id: str = ""
    full_sgbmid: str = ""
    staged_path: Path | None = None
    btld8: str = ""


def _format_full_sgbmid(tup: tuple[str, int, int, int]) -> str:
    return f"cafd_{tup[0].lower()}.caf.{tup[1]:03d}_{tup[2]:03d}_{tup[3]:03d}"


def _parse_full_sgbmid(raw: str) -> tuple[str, int, int, int] | None:
    s = str(raw or "").strip()
    if not s:
        return None
    parsed = parse_cafd_sgbmid(s)
    if parsed is not None:
        return parsed
    cid, ver = extract_cafd_id_and_version(s)
    if cid and ver:
        parts = ver.split("_")
        if len(parts) == 3 and all(p.isdigit() for p in parts):
            ma, su, pa = int(parts[0]), int(parts[1]), int(parts[2])
            if 0 <= ma <= 255 and 0 <= su <= 255 and 0 <= pa <= 255:
                return (cid.lower(), ma, su, pa)
    return None


def _extract_cafd_id_hex(raw: str) -> str:
    """Extracts 8-hex lowercase CAFD ID from filename or SGBMID string."""
    parsed = _parse_full_sgbmid(raw)
    if parsed is not None:
        return parsed[0]
    cid, _ = extract_cafd_id_and_version(raw)
    if cid:
        return cid.lower()
    m = re.search(r"cafd[_-]?([0-9a-fA-F]{8})", raw or "", re.IGNORECASE)
    if m:
        return m.group(1).lower()
    m2 = re.search(r"([0-9a-fA-F]{8})\.caf\.", raw or "", re.IGNORECASE)
    return m2.group(1).lower() if m2 else ""


def _extract_header_cafd_info(path: Path) -> tuple[tuple[str, int, int, int] | None, set[str], int]:
    """Reads NCD file size and header CAFD SGBMID/IDs; caller catches OSError."""
    size_bytes = path.stat().st_size
    if size_bytes <= 0:
        return None, set(), 0
    data = _read_ncd_bytes_for_id(path)
    if not data:
        return None, set(), 0
    hdr_sgbmid = _extract_ncd_cafd_sgbmid_from_bytes(data)
    hdr_cafds: set[str] = set()
    if hdr_sgbmid is not None:
        hdr_cafds.add(hdr_sgbmid[0].lower())
    head_txt = (
        data[:4096].decode("utf-16", errors="ignore")
        if data.startswith((b"\xff\xfe", b"\xfe\xff"))
        else _strip_utf8_bom_bytes(data)[:4096].decode("latin-1", errors="ignore")
    )
    for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", head_txt, re.IGNORECASE):
        hdr_cafds.add(m.group(1).lower())
    for line in head_txt.splitlines()[:4]:
        ls = line.strip()
        if ls.startswith("S0") and len(ls) >= 12 and re.fullmatch(r"S0[0-9A-Fa-f]+", ls):
            try:
                s0_bytes = bytes.fromhex(ls[8:-2])
                if len(s0_bytes) == 7:
                    hdr_cafds.add(s0_bytes[:4].hex().lower())
                s0_ascii = s0_bytes.decode("latin-1", errors="ignore")
                for m in re.finditer(r"cafd[_-]?([0-9a-fA-F]{8})", s0_ascii, re.IGNORECASE):
                    hdr_cafds.add(m.group(1).lower())
            except ValueError:
                pass
    return hdr_sgbmid, hdr_cafds, size_bytes


def _resolve_written_ncd_identity(
    w_path: Path,
    source_path: str,
    *,
    verified_sgbmid: str = "",
    verified_ecu: str = "",
    target_ecu: str = "",
) -> tuple[str, str, str | None]:
    """Verifies non-empty written NCD content and resolves strict `(cafd_id, full_sgbmid, error)` (A07, P1-14)."""
    if verified_ecu and target_ecu and normalize_ecu_hex(verified_ecu) != normalize_ecu_hex(target_ecu):
        return (
            "",
            "",
            f"Verified staging ECU binding 0x{normalize_ecu_hex(verified_ecu).upper()} disagrees with "
            f"target ECU 0x{normalize_ecu_hex(target_ecu).upper()} for '{Path(source_path).name}'.",
        )
    try:
        if not w_path.is_file():
            return "", "", f"Written NCD snapshot not found: '{source_path}'."
        hdr_sgbmid, hdr_cafds, size_bytes = _extract_header_cafd_info(w_path)
    except OSError as exc:
        return "", "", f"Failed to read written NCD '{source_path}': {exc}"

    if size_bytes <= 0:
        return "", "", f"Written NCD '{source_path}' is empty (0 bytes)."

    fn_sgbmid = _parse_full_sgbmid(w_path.name) or _parse_full_sgbmid(Path(source_path).name)
    fn_cid = (fn_sgbmid[0] if fn_sgbmid else "") or _extract_cafd_id_hex(w_path.name) or _extract_cafd_id_hex(source_path)

    if hdr_sgbmid is not None and fn_sgbmid is not None and hdr_sgbmid != fn_sgbmid:
        return (
            hdr_sgbmid[0],
            "",
            f"Written NCD '{Path(source_path).name}' filename SGBMID '{_format_full_sgbmid(fn_sgbmid)}' "
            f"disagrees with binary header SGBMID '{_format_full_sgbmid(hdr_sgbmid)}'.",
        )
    if hdr_cafds and fn_cid and hdr_cafds != {fn_cid}:
        return (
            fn_cid,
            "",
            f"Written NCD '{Path(source_path).name}' filename CAFD '{fn_cid}' disagrees with binary header CAFD {sorted(hdr_cafds)}.",
        )

    handoff_sgbmid = _parse_full_sgbmid(verified_sgbmid) if verified_sgbmid else None
    if handoff_sgbmid is not None:
        if hdr_sgbmid is not None and hdr_sgbmid != handoff_sgbmid:
            return (
                hdr_sgbmid[0],
                "",
                f"Written NCD '{Path(source_path).name}' binary header SGBMID '{_format_full_sgbmid(hdr_sgbmid)}' "
                f"disagrees with verified staging SGBMID '{_format_full_sgbmid(handoff_sgbmid)}'.",
            )
        if fn_sgbmid is not None and fn_sgbmid != handoff_sgbmid:
            return (
                fn_sgbmid[0],
                "",
                f"Written NCD '{Path(source_path).name}' filename SGBMID '{_format_full_sgbmid(fn_sgbmid)}' "
                f"disagrees with verified staging SGBMID '{_format_full_sgbmid(handoff_sgbmid)}'.",
            )
        if hdr_cafds and hdr_cafds != {handoff_sgbmid[0]}:
            return (
                handoff_sgbmid[0],
                "",
                f"Written NCD '{Path(source_path).name}' binary header CAFD {sorted(hdr_cafds)} "
                f"disagrees with verified staging CAFD '{handoff_sgbmid[0]}'.",
            )
        if fn_cid and fn_cid != handoff_sgbmid[0]:
            return (
                handoff_sgbmid[0],
                "",
                f"Written NCD '{Path(source_path).name}' filename CAFD '{fn_cid}' "
                f"disagrees with verified staging CAFD '{handoff_sgbmid[0]}'.",
            )
        return handoff_sgbmid[0], _format_full_sgbmid(handoff_sgbmid), None

    eff_sgbmid = hdr_sgbmid or fn_sgbmid
    if eff_sgbmid is None:
        return (
            fn_cid,
            "",
            f"Could not resolve full versioned CAFD SGBMID for written NCD '{Path(source_path).name}'.",
        )
    return eff_sgbmid[0], _format_full_sgbmid(eff_sgbmid), None


def _validate_and_index_readback_ncds(
    raw_saved_ncds: Any,
    ecu_norm: str,
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    dict[str, list[_VerifiedReadbackNcd]],
    dict[str, list[_VerifiedReadbackNcd]],
    list[str],
]:
    """Filters `saved_ncds` strictly by `diag_addr == ecu_norm` and validates metadata vs NCD header (A07)."""
    ecu_saved_ncds: list[dict[str, Any]] = []
    ignored_foreign: list[dict[str, Any]] = []
    rb_by_sgbmid: dict[str, list[_VerifiedReadbackNcd]] = {}
    rb_by_cafd_id: dict[str, list[_VerifiedReadbackNcd]] = {}
    identity_errors: list[str] = []

    if not isinstance(raw_saved_ncds, list):
        return ecu_saved_ncds, ignored_foreign, rb_by_sgbmid, rb_by_cafd_id, identity_errors

    for item in raw_saved_ncds:
        if not isinstance(item, dict):
            continue
        item_ecu = normalize_ecu_hex(item.get("diag_addr"))
        if item_ecu != ecu_norm:
            ignored_foreign.append(
                {
                    "diag_addr": item.get("diag_addr"),
                    "cafd": item.get("cafd"),
                    "path": item.get("path"),
                    "reason": "missing_diag_addr" if not item_ecu else f"foreign_diag_addr:0x{item_ecu.upper()}",
                }
            )
            continue

        raw_path = str(item.get("path") or "").strip()
        if not raw_path:
            identity_errors.append(f"Read-back NCD entry on ECU 0x{ecu_norm.upper()} has empty path.")
            continue
        rb_path = Path(raw_path)
        try:
            if rb_path.is_symlink():
                identity_errors.append(f"Refusing symlink read-back NCD '{rb_path.name}'.")
                continue
            if not rb_path.is_file():
                identity_errors.append(f"Read-back NCD file not found on disk: '{rb_path}'.")
                continue
            hdr_sgbmid, hdr_cafds, size_bytes = _extract_header_cafd_info(rb_path)
        except OSError as exc:
            identity_errors.append(f"Failed to read read-back NCD '{rb_path.name}': {exc}")
            continue

        if size_bytes <= 0:
            identity_errors.append(f"Read-back NCD '{rb_path.name}' on ECU 0x{ecu_norm.upper()} is empty (0 bytes).")
            continue

        meta_raw = str(item.get("cafd") or "").strip()
        meta_sgbmid = _parse_full_sgbmid(meta_raw)
        meta_cid = (meta_sgbmid[0] if meta_sgbmid else "") or _extract_cafd_id_hex(meta_raw)
        fn_sgbmid = _parse_full_sgbmid(rb_path.name)
        fn_cid = (fn_sgbmid[0] if fn_sgbmid else "") or _extract_cafd_id_hex(rb_path.name)

        if meta_sgbmid is None:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' metadata cafd='{meta_raw}' lacks a full versioned CAFD SGBMID."
            )
            continue
        if fn_sgbmid is not None and fn_sgbmid != meta_sgbmid:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' filename SGBMID '{_format_full_sgbmid(fn_sgbmid)}' "
                f"disagrees with metadata SGBMID '{_format_full_sgbmid(meta_sgbmid)}'."
            )
            continue
        if fn_cid and fn_cid != meta_sgbmid[0]:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' filename CAFD '{fn_cid}' disagrees with metadata CAFD '{meta_sgbmid[0]}'."
            )
            continue
        if hdr_sgbmid is not None and hdr_sgbmid != meta_sgbmid:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' binary header SGBMID '{_format_full_sgbmid(hdr_sgbmid)}' "
                f"disagrees with metadata SGBMID '{_format_full_sgbmid(meta_sgbmid)}'."
            )
            continue
        if hdr_cafds and hdr_cafds != {meta_sgbmid[0]}:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' binary header CAFD {sorted(hdr_cafds)} "
                f"disagrees with metadata CAFD '{meta_sgbmid[0]}'."
            )
            continue
        if meta_cid and meta_cid != meta_sgbmid[0]:
            identity_errors.append(
                f"Read-back NCD '{rb_path.name}' metadata CAFD ID '{meta_cid}' is inconsistent with '{_format_full_sgbmid(meta_sgbmid)}'."
            )
            continue

        full_sgbmid = _format_full_sgbmid(hdr_sgbmid or meta_sgbmid)
        verified_item = _VerifiedReadbackNcd(
            diag_addr=item_ecu,
            cafd_id=meta_sgbmid[0],
            full_sgbmid=full_sgbmid,
            path=rb_path,
            raw_item=item,
            size_bytes=size_bytes,
        )
        ecu_saved_ncds.append(item)
        rb_by_sgbmid.setdefault(full_sgbmid, []).append(verified_item)
        rb_by_cafd_id.setdefault(verified_item.cafd_id, []).append(verified_item)

    return ecu_saved_ncds, ignored_foreign, rb_by_sgbmid, rb_by_cafd_id, identity_errors


def _build_written_ncd_metas(
    *,
    snap_ncds_live: list[str],
    source_ncd_paths: list[str] | None,
    artifact_hashes: dict[str, Any] | None,
    verified_path_map: dict[str, str] | None,
    verified_ncd_handoff: Sequence[Any] | None = None,
) -> tuple[list[_WrittenNcdMeta], list[dict[str, Any]]]:
    """Maps temporary snapshot/staged paths back to persistent source paths, SHA-256 digests, and verified staging identity (A09, P1-14)."""
    snap_to_src = {str(snap): str(src) for src, snap in (verified_path_map or {}).items()}
    art_ncds_raw = (artifact_hashes or {}).get("ncds")
    art_ncds: list[dict[str, Any]] = (
        [e for e in art_ncds_raw if isinstance(e, dict)] if isinstance(art_ncds_raw, list) else []
    )
    src_list = list(source_ncd_paths or [])
    handoff_list = list(verified_ncd_handoff or [])
    if handoff_list:
        snap_ncds_live = [str((h.get("snapshot_path") or h.get("staged_path")) if isinstance(h, dict)
                              else (getattr(h, "snapshot_path", "") or h.staged_path)) for h in handoff_list]

    metas: list[_WrittenNcdMeta] = []
    records: list[dict[str, Any]] = []
    for idx, raw_snap in enumerate(snap_ncds_live):
        snap_str = str(raw_snap)
        art_entry = art_ncds[idx] if idx < len(art_ncds) else {}
        ho = handoff_list[idx] if idx < len(handoff_list) else None
        ho_src = (ho.get("source_path") if isinstance(ho, dict) else getattr(ho, "source_path", "")) if ho is not None else ""
        ho_staged = (ho.get("staged_path") if isinstance(ho, dict) else getattr(ho, "staged_path", "")) if ho is not None else ""
        ho_sha = (ho.get("sha256") if isinstance(ho, dict) else getattr(ho, "sha256", "")) if ho is not None else ""
        ho_ecu = (ho.get("ecu_hex") if isinstance(ho, dict) else getattr(ho, "ecu_hex", "")) if ho is not None else ""
        ho_cid = (ho.get("cafd_id") if isinstance(ho, dict) else getattr(ho, "cafd_id", "")) if ho is not None else ""
        ho_sgbmid = (ho.get("full_sgbmid") if isinstance(ho, dict) else getattr(ho, "full_sgbmid", "")) if ho is not None else ""
        ho_btld = (ho.get("btld8") if isinstance(ho, dict) else getattr(ho, "btld8", "")) if ho is not None else ""

        src_path = (
            str(ho_src or "")
            or snap_to_src.get(snap_str)
            or (str(art_entry.get("path") or "") if art_entry else "")
            or (str(src_list[idx]) if idx < len(src_list) else "")
            or snap_str
        )
        pre_sha = str(ho_sha or "") or (str(art_entry.get("sha256") or "") if art_entry else "")
        staged_p = Path(str(ho_staged)) if ho_staged else None
        metas.append(
            _WrittenNcdMeta(
                snap_path=Path(snap_str),
                source_path=src_path,
                precomputed_sha256=pre_sha,
                ecu_hex=str(ho_ecu or ""),
                cafd_id=str(ho_cid or ""),
                full_sgbmid=str(ho_sgbmid or ""),
                staged_path=staged_p,
                btld8=str(ho_btld or ""),
            )
        )
        rec: dict[str, Any] = {
            "written_ncd_source": src_path,
            "written_ncd_sha256": pre_sha or None,
        }
        if ho_staged:
            rec["staged_ncd"] = str(ho_staged)
        if ho_ecu:
            rec["ecu_hex"] = f"0x{normalize_ecu_hex(ho_ecu).upper()}" if normalize_ecu_hex(ho_ecu) else ho_ecu
        if ho_cid:
            rec["cafd_id"] = ho_cid
        if ho_sgbmid:
            rec["cafd_sgbmid"] = ho_sgbmid
        records.append(rec)
    return metas, records


_COMPARISON_DETAIL_KEYS = (
    "diff_functions_count", "diff_bytes_count", "diff_blocks_count", "raw_block_diff_count", "comparison_mode",
    "bytes_match", "expected_valid_flag", "readback_valid_flag",
)


def _settings_match(cmp_res: dict[str, Any]) -> bool | None:
    """None when the comparison itself failed, so an error never reads as a detected difference."""
    return None if cmp_res["status"] == "error" else cmp_res["status"] == "match"


def _compare_ncd_pair(
    *,
    esys_java: Any,
    ocm: Any,
    cafd_id: str,
    full_sgbmid: str,
    expected_path: Path,
    readback_path: Path,
    expected_sha_hint: str = "",
    separate_metadata_diffs: bool = False,
) -> dict[str, Any]:
    """Compares an already identity-verified non-empty expected NCD against read-back NCD (A07, A08, A09, P1-15)."""
    try:
        exp_sha = sha256_file(expected_path)
        if expected_sha_hint and exp_sha != expected_sha_hint:
            raise OSError("Local reference differs from approved SHA-256. ECU compliance is unknown.")
        rb_sha = sha256_file(readback_path)
    except OSError as exc:
        return {
            "status": "error",
            "method": "sha256_exact",
            "diff_count": 0,
            "diffs": [],
            "metadata_diff_count": 0,
            "metadata_diffs": [],
            "expected_sha256": expected_sha_hint or None,
            "readback_sha256": None,
            "error": f"Local file read/SHA-256 error during read-back comparison: {exc}",
        }

    if exp_sha == rb_sha:
        return {
            "status": "match",
            "method": "sha256_exact",
            "diff_count": 0,
            "diffs": [],
            "metadata_diff_count": 0,
            "metadata_diffs": [],
            "bytes_match": True,
            "expected_sha256": exp_sha,
            "readback_sha256": rb_sha,
        }

    try:
        diff_res = esys_java.call(
            "diff_ncd",
            {"caf": full_sgbmid, "ncd_file_a": str(expected_path), "ncd_file_b": str(readback_path)},
            timeout_s=120.0,
        )
    except UnresolvedExecutionError:
        raise
    except Exception as exc:
        return {
            "status": "error",
            "method": "diff_ncd",
            "diff_count": 0,
            "diffs": [],
            "metadata_diff_count": 0,
            "metadata_diffs": [],
            "expected_sha256": exp_sha,
            "readback_sha256": rb_sha,
            "error": f"diff_ncd raised {type(exc).__name__}: {exc}",
        }

    if ocm.available and isinstance(diff_res, dict) and diff_res.get("ok"):
        try:
            ocm.enrich_diff_result(cafd_id or "", diff_res)
        except Exception:
            pass

    ev = evaluate_diff_ncd_result(diff_res, separate_metadata_diffs=separate_metadata_diffs)
    meta_list = list(ev.metadata_diffs)
    counter_fields: dict[str, Any] = {
        "diff_functions_count": ev.diff_functions_count,
        "diff_bytes_count": ev.diff_bytes_count,
        "diff_blocks_count": ev.diff_blocks_count,
        "raw_block_diff_count": ev.raw_block_diff_count,
        "comparison_mode": ev.comparison_mode,
        "bytes_match": False,
        **diff_integrity_flags(diff_res),
    }
    if ev.status == "match":
        return {
            "status": "match",
            "method": "diff_ncd",
            "diff_count": 0,
            "diffs": [],
            **counter_fields,
            "metadata_diff_count": ev.metadata_diff_count,
            "metadata_diffs": meta_list,
            "reason": ev.reason,
            "expected_sha256": exp_sha,
            "readback_sha256": rb_sha,
        }
    if ev.status == "mismatch":
        return {
            "status": "mismatch",
            "method": "diff_ncd",
            "diff_count": ev.diff_count,
            "diffs": ev.diffs,
            **counter_fields,
            "metadata_diff_count": ev.metadata_diff_count,
            "metadata_diffs": meta_list,
            "expected_sha256": exp_sha,
            "readback_sha256": rb_sha,
        }
    return {
        "status": "error",
        "method": "diff_ncd",
        "diff_count": 0,
        "diffs": [],
        **counter_fields,
        "metadata_diff_count": ev.metadata_diff_count,
        "metadata_diffs": meta_list,
        "expected_sha256": exp_sha,
        "readback_sha256": rb_sha,
        "reason": "comparison_evidence_missing" if ev.status == "evidence_missing" else "diff_ncd_error",
        "error": ev.reason,
    }


def _fail_readback(
    *,
    out_live: dict[str, Any],
    ecu_diag_hex: str,
    eff_type: str,
    readback_dir: Path,
    rollback_hint: str,
    error_msg: str,
    readable: bool = False,
    compliance_status: str = "readback_failed",
    saved_ncds: list[dict[str, Any]] | None = None,
    ignored_foreign_ncds: list[dict[str, Any]] | None = None,
    identity_errors: list[str] | None = None,
    written_records: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    out_live["ok"] = False
    out_live["error_code"] = "ERR_READBACK_FAILED"
    out_live["error"] = f"Coding write finished, but post-write ECU read-back failed: {error_msg}"
    out_live["rollback_hint"] = rollback_hint
    out_live["readback_readable"] = readable
    out_live["readback_verified"] = False
    out_live["compliance_status"] = compliance_status
    rb_block: dict[str, Any] = {
        "enabled": True,
        "readable": readable,
        "verified": False,
        "compliance_status": compliance_status,
        "mode": eff_type,
        "ecu_diag_hex": ecu_diag_hex,
        "readback_dir": str(readback_dir),
        "error": error_msg,
        "rollback_hint": rollback_hint,
    }
    if saved_ncds is not None:
        rb_block["saved_ncds"] = saved_ncds
    if ignored_foreign_ncds:
        rb_block["ignored_foreign_ncds"] = ignored_foreign_ncds
    if identity_errors:
        rb_block["identity_errors"] = identity_errors
    if written_records:
        rb_block["written_ncds"] = written_records
    out_live["readback_verification"] = rb_block
    return out_live


def capture_vo_targets(svt_path: str, ecu_norm: str) -> tuple[str, ...]:
    """Freeze the independently versioned target set before dispatch."""
    if not svt_path:
        return ()
    parsed = parse_svt_ecu_cafds(Path(svt_path), ecu_norm)
    if parsed.parse_error or {s[0].upper() for s in parsed.cafd_sgbmids} != set(parsed.cafd_ids):
        return ()
    return tuple(sorted({_format_full_sgbmid(s) for s in parsed.cafd_sgbmids}))


def _verify_fa_coding_readback(
    *,
    esys_java: Any,
    ocm: Any,
    ctx: ResolvedExecutionContext,
    ecu_diag_hex: str,
    ecu_norm: str,
    eff_fa_path: str,
    svt_for_rb: str,
    expected_targets: tuple[str, ...] | None = None,
    rb_dir: Path,
    ecu_saved_ncds: list[dict[str, Any]],
    ignored_foreign: list[dict[str, Any]],
    rb_by_sgbmid: dict[str, list[_VerifiedReadbackNcd]],
    rb_by_cafd_id: dict[str, list[_VerifiedReadbackNcd]],
    out_live: dict[str, Any],
    rollback_hint: str,
) -> dict[str, Any]:
    """Verifies VO (`fa`) coding read-back against `generate_ncd` when available, else `unverified_read_only` (A06)."""
    target_sgbmids = expected_targets if expected_targets is not None else capture_vo_targets(svt_for_rb, ecu_norm)
    expected_id_counts: Counter[str] = Counter(_extract_cafd_id_hex(s) for s in target_sgbmids if _extract_cafd_id_hex(s))

    targets_resolved: list[_VerifiedReadbackNcd] = []
    match_errors: list[str] = []
    for full_sgbmid in target_sgbmids:
        cid = _extract_cafd_id_hex(full_sgbmid)
        exact = rb_by_sgbmid.get(full_sgbmid, [])
        same_id = rb_by_cafd_id.get(cid, [])
        if len(exact) == 0:
            match_errors.append(f"No read-back NCD on ECU 0x{ecu_norm.upper()} matched expected CAFD '{full_sgbmid}'.")
        elif len(exact) > 1:
            match_errors.append(f"Ambiguous read-back: {len(exact)} duplicate NCDs for '{full_sgbmid}'.")
        elif len(same_id) > expected_id_counts[cid]:
            vers = sorted({x.full_sgbmid for x in same_id})
            match_errors.append(
                f"Ambiguous read-back: ECU 0x{ecu_norm.upper()} returned multiple versions for CAFD '{cid}': {vers}."
            )
        else:
            targets_resolved.append(exact[0])

    if match_errors:
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type="fa",
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg="; ".join(match_errors),
            readable=True,
            compliance_status="verification_failed",
            saved_ncds=ecu_saved_ncds,
            ignored_foreign_ncds=ignored_foreign,
        )

    fa_usable = False
    if eff_fa_path:
        try:
            fa_usable = Path(eff_fa_path).is_file()
        except OSError:
            fa_usable = False

    comparisons: list[dict[str, Any]] = []
    all_diffs: list[dict[str, Any]] = []
    all_metadata_diffs: list[dict[str, Any]] = []
    total_diff_count = 0
    total_metadata_diff_count = 0
    has_verification_error = False
    has_integrity_invalid = False
    has_integrity_unverified = False
    has_unverified_ref = not bool(target_sgbmids)
    unverified_reasons: list[str] = [] if target_sgbmids else ["Missing complete versioned SVT target list"]

    for rb_item in targets_resolved:
        full_sgbmid = rb_item.full_sgbmid
        cid = rb_item.cafd_id
        if not fa_usable:
            has_unverified_ref = True
            reason = "FA XML unavailable for expected NCD generation"
            unverified_reasons.append(reason)
            comparisons.append(
                {
                    "cafd_id": cid,
                    "cafd_sgbmid": full_sgbmid,
                    "readback_ncd": str(rb_item.path),
                    "reference_available": False,
                    "match": None,
                    "compliance_status": "unverified_read_only",
                    "reason": reason,
                }
            )
            continue

        expected_ncd_path = rb_dir / f"expected_fa_{safe_filename_slug(full_sgbmid)}.ncd"
        try:
            gen_res = esys_java.call(
                "generate_ncd",
                {
                    "fa_file": eff_fa_path,
                    "caf": full_sgbmid,
                    "vin": ctx.vin,
                    "out_ncd_file": str(expected_ncd_path),
                },
                timeout_s=120.0,
            )
        except UnresolvedExecutionError:
            raise
        except Exception as exc:
            has_unverified_ref = True
            reason = f"generate_ncd unavailable ({type(exc).__name__}: {exc})"
            unverified_reasons.append(reason)
            comparisons.append(
                {
                    "cafd_id": cid,
                    "cafd_sgbmid": full_sgbmid,
                    "readback_ncd": str(rb_item.path),
                    "reference_available": False,
                    "match": None,
                    "compliance_status": "unverified_read_only",
                    "reason": reason,
                }
            )
            continue

        if not isinstance(gen_res, dict) or not gen_res.get("ok"):
            has_unverified_ref = True
            err_detail = (
                str(gen_res.get("error") or "generate_ncd returned ok=False")
                if isinstance(gen_res, dict)
                else "generate_ncd returned invalid response"
            )
            reason = f"expected FA reference unavailable: {err_detail}"
            unverified_reasons.append(reason)
            comparisons.append(
                {
                    "cafd_id": cid,
                    "cafd_sgbmid": full_sgbmid,
                    "readback_ncd": str(rb_item.path),
                    "reference_available": False,
                    "match": None,
                    "compliance_status": "unverified_read_only",
                    "reason": reason,
                }
            )
            continue

        gen_path = Path(str(gen_res.get("out_ncd_file") or expected_ncd_path))
        try:
            if not gen_path.is_file():
                has_unverified_ref = True
                reason = f"generate_ncd did not write expected NCD file '{gen_path.name}'"
                unverified_reasons.append(reason)
                comparisons.append(
                    {
                        "cafd_id": cid,
                        "cafd_sgbmid": full_sgbmid,
                        "readback_ncd": str(rb_item.path),
                        "reference_available": False,
                        "match": None,
                        "compliance_status": "unverified_read_only",
                        "reason": reason,
                    }
                )
                continue
            gen_hdr, gen_cafds, gen_size = _extract_header_cafd_info(gen_path)
        except OSError as exc:
            has_unverified_ref = True
            reason = f"failed to read generated expected FA NCD: {exc}"
            unverified_reasons.append(reason)
            comparisons.append(
                {
                    "cafd_id": cid,
                    "cafd_sgbmid": full_sgbmid,
                    "readback_ncd": str(rb_item.path),
                    "reference_available": False,
                    "match": None,
                    "compliance_status": "unverified_read_only",
                    "reason": reason,
                }
            )
            continue

        if gen_size <= 0 or (gen_hdr is not None and _format_full_sgbmid(gen_hdr) != full_sgbmid) or (
            gen_cafds and gen_cafds != {cid}
        ):
            has_unverified_ref = True
            reason = f"generated expected FA NCD '{gen_path.name}' was empty or mismatched '{full_sgbmid}'"
            unverified_reasons.append(reason)
            comparisons.append(
                {
                    "cafd_id": cid,
                    "cafd_sgbmid": full_sgbmid,
                    "readback_ncd": str(rb_item.path),
                    "reference_available": False,
                    "match": None,
                    "compliance_status": "unverified_read_only",
                    "reason": reason,
                }
            )
            continue

        cmp_res = _compare_ncd_pair(
            esys_java=esys_java,
            ocm=ocm,
            cafd_id=cid,
            full_sgbmid=full_sgbmid,
            expected_path=gen_path,
            readback_path=rb_item.path,
            separate_metadata_diffs=True,
        )
        meta_cnt = int(cmp_res.get("metadata_diff_count") or 0)
        meta_list = list(cmp_res.get("metadata_diffs") or [])
        total_metadata_diff_count += meta_cnt
        if meta_list:
            all_metadata_diffs.extend(meta_list)

        reference_issues = generated_reference_issues(gen_res, vin=ctx.vin)
        if cmp_res.get("expected_valid_flag") is False:
            reference_issues.append("diff_ncd reported the reference NCD as invalid")
        integrity_status = "not_checked"
        integrity_detail = ""
        integrity_fields: dict[str, Any] = {}
        if cmp_res["status"] == "match":
            integrity_status, integrity_detail = matched_pair_integrity(cmp_res)
            if integrity_status == "unverified":
                integrity_status, integrity_detail, integrity_fields = _check_vo_ncd_integrity(
                    esys_java=esys_java,
                    eff_fa_path=eff_fa_path,
                    full_sgbmid=full_sgbmid,
                    readback_path=rb_item.path,
                )
            if reference_issues and integrity_status in {"exact_match", "verified"}:
                # Equality with a draft proves the settings only, not that the draft was right for this car.
                integrity_status, integrity_detail = "unverified", "; ".join(reference_issues)
            if integrity_status == "invalid":
                has_integrity_invalid = True
            elif integrity_status == "unverified":
                has_integrity_unverified = True

        entry: dict[str, Any] = {
            "cafd_id": cid,
            "cafd_sgbmid": full_sgbmid,
            "expected_fa_ncd": str(gen_path),
            "expected_fa_ncd_sha256": cmp_res.get("expected_sha256"),
            "readback_ncd": str(rb_item.path),
            "readback_ncd_sha256": cmp_res.get("readback_sha256"),
            "reference_available": True,
            "reference_confirmed": not reference_issues,
            **({"reference_issues": reference_issues} if reference_issues else {}),
            "method": cmp_res["method"],
            "diff_count": cmp_res["diff_count"],
            **({
                k: cmp_res[k]
                for k in _COMPARISON_DETAIL_KEYS
                if k in cmp_res
            }),
            "config_match": cmp_res["status"] == "match",
            "settings_match": _settings_match(cmp_res),
            "metadata_diff_count": meta_cnt,
            "metadata_diffs": meta_list,
            "integrity_status": integrity_status,
            "match": cmp_res["status"] == "match" and integrity_status != "invalid",
        }
        if integrity_detail:
            entry["integrity_detail"] = integrity_detail
        if integrity_fields:
            entry["integrity_checks"] = integrity_fields
        if cmp_res["status"] == "mismatch":
            total_diff_count += int(cmp_res["diff_count"])
            all_diffs.extend(cmp_res["diffs"])
            entry["compliance_status"] = "mismatch"
        elif cmp_res["status"] == "error":
            has_verification_error = True
            entry["compliance_status"] = "verification_failed"
            entry["error"] = cmp_res.get("error")
            if cmp_res.get("reason"):
                entry["reason"] = cmp_res["reason"]
        elif integrity_status == "invalid":
            entry["compliance_status"] = "integrity_failed"
            entry["error"] = f"Independent NCD integrity check failed: {integrity_detail}"
        elif integrity_status == "unverified":
            entry["compliance_status"] = "config_matched_integrity_unverified"
        else:
            entry["compliance_status"] = "verified_with_metadata_diffs" if meta_cnt > 0 else "verified"
        comparisons.append(entry)

    overall_integrity = (
        "invalid"
        if has_integrity_invalid
        else (
            "unverified"
            if has_integrity_unverified
            else (
                "verified"
                if any(c.get("integrity_status") == "verified" for c in comparisons)
                else ("exact_match" if comparisons and all(c.get("integrity_status") == "exact_match" for c in comparisons) else "not_checked")
            )
        )
    )
    rb_summary: dict[str, Any] = {
        "enabled": True,
        "readable": True,
        "mode": "fa",
        "ecu_diag_hex": ecu_diag_hex,
        "readback_dir": str(rb_dir),
        "saved_ncds": ecu_saved_ncds,
        "comparisons": comparisons,
        "diffs": all_diffs,
        "metadata_diffs": all_metadata_diffs,
        "metadata_diff_count": total_metadata_diff_count,
        "config_match": (
            True
            if (comparisons and total_diff_count == 0 and not has_verification_error and not has_unverified_ref)
            else (False if total_diff_count > 0 else None)
        ),
        "bytes_match": all(c.get("bytes_match") is True for c in comparisons) if comparisons else None,
        "integrity_status": overall_integrity,
    }
    if ignored_foreign:
        rb_summary["ignored_foreign_ncds"] = ignored_foreign

    out_live["readback_readable"] = True
    if total_diff_count > 0:
        rb_summary["verified"] = False
        rb_summary["compliance_status"] = "mismatch"
        rb_summary["rollback_hint"] = rollback_hint
        out_live["ok"] = False
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "mismatch"
        out_live["rollback_hint"] = rollback_hint
        out_live["error_code"] = "ERR_READBACK_MISMATCH"
        out_live["error"] = (
            f"Post-write VO (FA) read-back mismatch on ECU {ecu_diag_hex}: "
            f"{total_diff_count} coding difference(s) detected between expected FA NCD and ECU read-back."
        )
    elif has_verification_error:
        err_details = "; ".join(str(c["error"]) for c in comparisons if c.get("error")) or "read-back comparison failed"
        rb_summary["verified"] = False
        rb_summary["compliance_status"] = "verification_failed"
        rb_summary["rollback_hint"] = rollback_hint
        out_live["ok"] = False
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "verification_failed"
        out_live["rollback_hint"] = rollback_hint
        out_live["error_code"] = "ERR_READBACK_FAILED"
        out_live["error"] = f"Coding write finished, but post-write VO (FA) read-back verification failed: {err_details}"
    elif has_integrity_invalid:
        err_details = "; ".join(
            str(c.get("integrity_detail") or c.get("error") or "integrity check failed")
            for c in comparisons
            if c.get("integrity_status") == "invalid"
        )
        rb_summary["verified"] = False
        rb_summary["compliance_status"] = "integrity_failed"
        rb_summary["rollback_hint"] = rollback_hint
        out_live["ok"] = False
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "integrity_failed"
        out_live["rollback_hint"] = rollback_hint
        out_live["error_code"] = "ERR_READBACK_INTEGRITY_FAILED"
        out_live["error"] = (
            f"VO (FA) coding configuration matched on ECU {ecu_diag_hex}, but independent NCD integrity/signature "
            f"verification failed ({err_details}). Write was NOT retried."
        )
    elif has_unverified_ref or not comparisons:
        note = (
            f"Coding write finished and ECU {ecu_diag_hex} NCD read-back succeeded (readable), "
            "but VO (FA) coding compliance was not independently confirmed because expected FA NCD generation "
            f"was unavailable ({'; '.join(unverified_reasons) or 'no reference NCD'}). Write was NOT retried."
        )
        rb_summary["verified"] = False
        rb_summary["compliance_status"] = "unverified_read_only"
        rb_summary["note"] = note
        out_live["ok"] = True
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "unverified_read_only"
    elif has_integrity_unverified:
        details = "; ".join(dict.fromkeys(str(c["integrity_detail"]) for c in comparisons if c.get("integrity_detail")))
        note = (
            f"VO (FA) coding configuration matched on ECU {ecu_diag_hex} with {total_metadata_diff_count} "
            "metadata-only difference(s) (SIGNATURE/TL_ID), but validity and vehicle binding "
            f"were not independently confirmed ({details}). {UNVERIFIED_MATCH_ADVICE}"
        )
        rb_summary["verified"] = False
        rb_summary["compliance_status"] = "config_matched_integrity_unverified"
        rb_summary["note"] = note
        out_live["ok"] = True
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "config_matched_integrity_unverified"
    elif total_metadata_diff_count > 0:
        rb_summary["verified"] = True
        rb_summary["compliance_status"] = "verified_with_metadata_diffs"
        out_live["ok"] = True
        out_live["readback_verified"] = True
        out_live["compliance_status"] = "verified_with_metadata_diffs"
    else:
        rb_summary["verified"] = True
        rb_summary["compliance_status"] = "verified"
        out_live["ok"] = True
        out_live["readback_verified"] = True
        out_live["compliance_status"] = "verified"

    out_live["readback_verification"] = rb_summary
    return out_live


def run_coding_readback_verification(
    *,
    cfg: Any,
    esys_java: Any,
    ocm: Any,
    latch_fn: Any,
    ctx: ResolvedExecutionContext,
    ecu_diag_hex: str,
    ecu_norm: str,
    eff_type: str,
    eff_fa_path: str,
    svt_for_rb: str,
    snap_ncds_live: list[str],
    out_live: dict[str, Any],
    rollback_hint: str,
    source_ncd_paths: list[str] | None = None,
    artifact_hashes: dict[str, Any] | None = None,
    verified_path_map: dict[str, str] | None = None,
    verified_ncd_handoff: Sequence[Any] | None = None,
    use_server: bool = False,
    readback_dir: Path | None = None,
    settle_s: float = 1.5,
    expected_targets: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Reads back ECU NCD(s) after `cdDeploy` and verifies compliance without leaking local OSErrors into UNKNOWN latch."""
    written_metas, written_records = _build_written_ncd_metas(
        snap_ncds_live=snap_ncds_live,
        source_ncd_paths=source_ncd_paths,
        artifact_hashes=artifact_hashes,
        verified_path_map=verified_path_map,
        verified_ncd_handoff=verified_ncd_handoff,
    )

    rb_dir = readback_dir or (cfg.paths.exports_dir / f"readback_{safe_filename_slug(ecu_diag_hex)}_{unique_tag()}")
    # P1-16 defense-in-depth: NEVER open a competing second PSdZ connection when Batch Server session is active!
    if use_server:
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type=eff_type,
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg=(
                "Refusing to open a second competing PSdZ connection for post-write read-back while "
                "use_server=True Batch Server session is active. Write was NOT retried."
            ),
            readable=False,
            compliance_status="unsupported_batch_server_readback",
            written_records=written_records,
        )

    if settle_s > 0:
        time.sleep(settle_s)
    try:
        rb_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type=eff_type,
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg=f"Failed to prepare read-back directory '{rb_dir}': {exc}",
            written_records=written_records,
        )

    try:
        rb_res = esys_java.call(
            "live_read_ncds",
            _build_psdz_live_params(
                interface=ctx.interface,
                enet_ip=ctx.enet_ip,
                project=ctx.project,
                vehicle_info=ctx.vehicle_info,
                vin=ctx.vin,
                svt_file=str(svt_for_rb),
                out_dir=str(rb_dir),
                ecu_addrs=[ecu_norm],
            ),
            timeout_s=120.0,
        )
    except UnresolvedExecutionError:
        raise
    except Exception as exc:
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type=eff_type,
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg=f"live_read_ncds raised {type(exc).__name__}: {exc}",
            written_records=written_records,
        )

    lt_rb = latch_fn(
        rb_res,
        owner="esys",
        operation=f"esys_coding_readback_{ecu_diag_hex}",
        default_proc="java.exe",
        vin_hint=ctx.vin,
    )
    if lt_rb is not None:
        unk_err = "Post-write live_read_ncds ended in UNKNOWN state; bus latched."
        out_live["ok"] = False
        out_live["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
        out_live["error"] = unk_err
        out_live["execution_state"] = "UNKNOWN"
        out_live["bus_latched_unresolved"] = bool(lt_rb.get("persisted"))
        out_live["unresolved_operation"] = lt_rb
        out_live["do_not_retry_vehicle_operation"] = True
        out_live["readback_readable"] = False
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "unknown"
        out_live["readback_verification"] = {
            "enabled": True,
            "readable": False,
            "verified": False,
            "compliance_status": "unknown",
            "mode": eff_type,
            "ecu_diag_hex": ecu_diag_hex,
            "readback_dir": str(rb_dir),
            "error": unk_err,
            "do_not_retry_vehicle_operation": True,
            **({"written_ncds": written_records} if written_records else {}),
        }
        return out_live

    ecu_saved_ncds, ignored_foreign, rb_by_sgbmid, rb_by_cafd_id, identity_errors = _validate_and_index_readback_ncds(
        rb_res.get("saved_ncds") if isinstance(rb_res, dict) else None,
        ecu_norm,
    )

    if not isinstance(rb_res, dict) or not rb_res.get("ok") or not ecu_saved_ncds:
        if identity_errors:
            err_msg = "; ".join(identity_errors)
        elif ignored_foreign:
            err_msg = (
                f"ECU {ecu_diag_hex} returned no matching read-back NCD "
                f"(rejected {len(ignored_foreign)} foreign/unaddressed NCD record(s))."
            )
        else:
            err_msg = str(
                (rb_res or {}).get("error")
                if isinstance(rb_res, dict)
                else f"ECU {ecu_diag_hex} returned no readable NCD during post-write read-back."
            )
            if not err_msg:
                err_msg = f"ECU {ecu_diag_hex} returned no readable NCD during post-write read-back."
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type=eff_type,
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg=err_msg,
            readable=False,
            compliance_status="readback_failed",
            saved_ncds=ecu_saved_ncds,
            ignored_foreign_ncds=ignored_foreign,
            identity_errors=identity_errors,
            written_records=written_records,
        )

    if identity_errors:
        return _fail_readback(
            out_live=out_live,
            ecu_diag_hex=ecu_diag_hex,
            eff_type=eff_type,
            readback_dir=rb_dir,
            rollback_hint=rollback_hint,
            error_msg="; ".join(identity_errors),
            readable=False,
            compliance_status="verification_failed",
            saved_ncds=ecu_saved_ncds,
            ignored_foreign_ncds=ignored_foreign,
            identity_errors=identity_errors,
            written_records=written_records,
        )

    if eff_type == "fa":
        return _verify_fa_coding_readback(
            esys_java=esys_java,
            ocm=ocm,
            ctx=ctx,
            ecu_diag_hex=ecu_diag_hex,
            ecu_norm=ecu_norm,
            eff_fa_path=eff_fa_path,
            svt_for_rb=svt_for_rb,
            expected_targets=expected_targets,
            rb_dir=rb_dir,
            ecu_saved_ncds=ecu_saved_ncds,
            ignored_foreign=ignored_foreign,
            rb_by_sgbmid=rb_by_sgbmid,
            rb_by_cafd_id=rb_by_cafd_id,
            out_live=out_live,
            rollback_hint=rollback_hint,
        )

    if eff_type != "ncd" or not written_metas:
        # Shipment (or non-NCD without target files): readable confirmed, compliance unverified (A06).
        dup_errors: list[str] = []
        for sgbmid, items in rb_by_sgbmid.items():
            if len(items) > 1:
                dup_errors.append(f"Duplicate read-back NCDs ({len(items)}) for '{sgbmid}'.")
        for cid, items in rb_by_cafd_id.items():
            vers = sorted({x.full_sgbmid for x in items})
            if len(vers) > 1:
                dup_errors.append(f"Multiple CAFD versions returned for ID '{cid}': {vers}.")
        if dup_errors:
            return _fail_readback(
                out_live=out_live,
                ecu_diag_hex=ecu_diag_hex,
                eff_type=eff_type,
                readback_dir=rb_dir,
                rollback_hint=rollback_hint,
                error_msg="; ".join(dup_errors),
                readable=True,
                compliance_status="verification_failed",
                saved_ncds=ecu_saved_ncds,
                ignored_foreign_ncds=ignored_foreign,
            )
        note = (
            f"Coding write finished and ECU {ecu_diag_hex} NCD read-back succeeded (readable), "
            f"but coding_type='{eff_type}' compliance was not independently confirmed because no expected "
            "reference NCD can be reliably computed offline. Write was NOT retried."
        )
        out_live["ok"] = True
        out_live["readback_readable"] = True
        out_live["readback_verified"] = False
        out_live["compliance_status"] = "unverified_read_only"
        rb_ship: dict[str, Any] = {
            "enabled": True,
            "readable": True,
            "verified": False,
            "compliance_status": "unverified_read_only",
            "mode": eff_type,
            "ecu_diag_hex": ecu_diag_hex,
            "readback_dir": str(rb_dir),
            "saved_ncds": ecu_saved_ncds,
            "note": note,
        }
        if ignored_foreign:
            rb_ship["ignored_foreign_ncds"] = ignored_foreign
        out_live["readback_verification"] = rb_ship
        return out_live

    # FDL (`ncd`) read-back verification (A07 + A08 + A09 + P1-14)
    written_resolved: list[tuple[_WrittenNcdMeta, Path, str, str, str | None]] = []
    expected_id_counts: Counter[str] = Counter()
    for idx, meta in enumerate(written_metas):
        eff_written_path = meta.staged_path or meta.snap_path
        w_cid, full_sgbmid, w_err = _resolve_written_ncd_identity(
            eff_written_path,
            meta.source_path,
            verified_sgbmid=meta.full_sgbmid,
            verified_ecu=meta.ecu_hex,
            target_ecu=ecu_norm,
        )
        written_resolved.append((meta, eff_written_path, w_cid, full_sgbmid, w_err))
        if w_cid:
            expected_id_counts[w_cid] += 1
            if expected_id_counts[w_cid] > 1 and w_err is None:
                w_err = f"ERR_NCD_TARGET_COLLISION: duplicate written NCD target for ECU 0x{ecu_norm.upper()} CAFD '{w_cid}'."
                written_resolved[-1] = (meta, eff_written_path, w_cid, full_sgbmid, w_err)
            written_records[idx]["cafd_id"] = w_cid
        if full_sgbmid:
            written_records[idx]["cafd_sgbmid"] = full_sgbmid

    comparisons: list[dict[str, Any]] = []
    all_diffs: list[dict[str, Any]] = []
    all_matched = True
    has_readback_error = False
    total_diff_count = 0

    for meta, eff_written_path, w_cid, full_sgbmid, w_err in written_resolved:
        base_entry: dict[str, Any] = {
            "cafd_id": w_cid,
            "cafd_sgbmid": full_sgbmid or None,
            "written_ncd": meta.source_path,
            "written_ncd_source": meta.source_path,
            "written_ncd_sha256": meta.precomputed_sha256 or None,
            **({"staged_ncd": str(meta.staged_path)} if meta.staged_path is not None else {}),
            **({"ecu_hex": f"0x{normalize_ecu_hex(meta.ecu_hex).upper()}"} if normalize_ecu_hex(meta.ecu_hex) else {}),
        }
        if w_err is not None:
            all_matched = False
            has_readback_error = True
            comparisons.append({**base_entry, "readback_ncd": None, "match": False, "error": w_err})
            continue

        exact_matches = rb_by_sgbmid.get(full_sgbmid, [])
        same_id_matches = rb_by_cafd_id.get(w_cid, [])
        if len(exact_matches) == 0:
            all_matched = False
            has_readback_error = True
            comparisons.append(
                {
                    **base_entry,
                    "readback_ncd": None,
                    "match": False,
                    "error": (
                        f"No read-back NCD on ECU 0x{ecu_norm.upper()} matched full SGBMID '{full_sgbmid}' "
                        "(refusing fallback to unmatched read-back file)."
                    ),
                }
            )
            continue
        if len(exact_matches) > 1:
            all_matched = False
            has_readback_error = True
            comparisons.append(
                {
                    **base_entry,
                    "readback_ncd": None,
                    "match": False,
                    "error": (
                        f"Ambiguous read-back: ECU 0x{ecu_norm.upper()} returned {len(exact_matches)} "
                        f"duplicate NCD entries for '{full_sgbmid}'."
                    ),
                }
            )
            continue
        if len(same_id_matches) > expected_id_counts[w_cid]:
            all_matched = False
            has_readback_error = True
            vers = sorted({x.full_sgbmid for x in same_id_matches})
            comparisons.append(
                {
                    **base_entry,
                    "readback_ncd": None,
                    "match": False,
                    "error": (
                        f"Ambiguous read-back: ECU 0x{ecu_norm.upper()} returned multiple CAFD versions "
                        f"for ID '{w_cid}': {vers}."
                    ),
                }
            )
            continue

        rb_item = exact_matches[0]
        cmp_res = _compare_ncd_pair(
            esys_java=esys_java,
            ocm=ocm,
            cafd_id=w_cid,
            full_sgbmid=full_sgbmid,
            expected_path=eff_written_path,
            readback_path=rb_item.path,
            expected_sha_hint=meta.precomputed_sha256,
        )
        eff_written_sha = cmp_res.get("expected_sha256") or meta.precomputed_sha256 or None
        comp_entry: dict[str, Any] = {
            **base_entry,
            "written_ncd_sha256": eff_written_sha,
            "readback_ncd": str(rb_item.path),
            "readback_ncd_sha256": cmp_res.get("readback_sha256"),
            "method": cmp_res["method"],
            "diff_count": cmp_res["diff_count"],
            **({
                k: cmp_res[k]
                for k in _COMPARISON_DETAIL_KEYS
                if k in cmp_res
            }),
            "match": cmp_res["status"] == "match",
            "settings_match": _settings_match(cmp_res),
            "integrity_status": "not_checked",
        }
        if cmp_res["status"] == "match":
            comp_entry["integrity_status"], integrity_detail = matched_pair_integrity(cmp_res)
            if integrity_detail:
                comp_entry["integrity_detail"] = integrity_detail
            if comp_entry["integrity_status"] == "invalid":
                comp_entry["match"] = False
                comp_entry["error"] = f"NCD integrity check failed: {integrity_detail}"
        elif cmp_res["status"] == "mismatch":
            all_matched = False
            total_diff_count += int(cmp_res["diff_count"])
            all_diffs.extend(cmp_res["diffs"])
        elif cmp_res["status"] == "error":
            all_matched = False
            has_readback_error = True
            comp_entry["error"] = cmp_res.get("error")
            if cmp_res.get("reason"):
                comp_entry["reason"] = cmp_res["reason"]
        comparisons.append(comp_entry)

    integrity_states = {str(c.get("integrity_status") or "not_checked") for c in comparisons}
    overall_integrity = next((s for s in ("invalid", "unverified", "not_checked", "verified") if s in integrity_states), "exact_match")
    if not all_matched:
        compliance_status = "mismatch" if total_diff_count > 0 else "verification_failed"
    elif overall_integrity == "invalid":
        compliance_status = "integrity_failed"
    elif overall_integrity == "unverified":
        compliance_status = "config_matched_integrity_unverified"
    else:
        compliance_status = "verified"
    verified = compliance_status == "verified"
    out_live["readback_readable"] = True
    out_live["readback_verified"] = verified
    out_live["compliance_status"] = compliance_status
    rb_summary: dict[str, Any] = {
        "enabled": True,
        "readable": True,
        "verified": verified,
        "compliance_status": compliance_status,
        "integrity_status": overall_integrity,
        "bytes_match": all(c.get("bytes_match") is True for c in comparisons),
        "mode": eff_type,
        "ecu_diag_hex": ecu_diag_hex,
        "readback_dir": str(rb_dir),
        "saved_ncds": ecu_saved_ncds,
        "written_ncds": written_records,
        "comparisons": comparisons,
        "diffs": all_diffs,
    }
    if ignored_foreign:
        rb_summary["ignored_foreign_ncds"] = ignored_foreign
    if compliance_status == "config_matched_integrity_unverified":
        rb_summary["note"] = (
            f"Coding settings on ECU {ecu_diag_hex} match the written NCD, but the files are not byte-identical and "
            f"integrity was not independently confirmed. {UNVERIFIED_MATCH_ADVICE}"
        )
    elif compliance_status == "integrity_failed":
        rb_summary["rollback_hint"] = rollback_hint
        out_live["rollback_hint"] = rollback_hint
        out_live["ok"] = False
        out_live["error_code"] = "ERR_READBACK_INTEGRITY_FAILED"
        out_live["error"] = (
            f"Coding settings on ECU {ecu_diag_hex} match the written NCD, but the NCD read back is reported invalid. "
            f"{UNVERIFIED_MATCH_ADVICE}"
        )
    if not all_matched:
        rb_summary["rollback_hint"] = rollback_hint
        out_live["rollback_hint"] = rollback_hint
        out_live["ok"] = False
        if has_readback_error and total_diff_count == 0:
            err_details = "; ".join(str(c["error"]) for c in comparisons if c.get("error")) or "read-back comparison failed"
            out_live["error_code"] = "ERR_READBACK_FAILED"
            out_live["error"] = f"Coding write finished, but post-write ECU read-back verification failed: {err_details}"
        else:
            out_live["error_code"] = "ERR_READBACK_MISMATCH"
            out_live["error"] = (
                f"Post-write read-back mismatch on ECU {ecu_diag_hex}: "
                f"{total_diff_count} coding difference(s) detected between written NCD and ECU read-back."
            )
    out_live["readback_verification"] = rb_summary
    return out_live
