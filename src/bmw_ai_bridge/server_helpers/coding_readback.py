"""Post-write coding read-back verification helpers (A06, A07, A08, A09)."""

from __future__ import annotations

import re
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ..arbiter import UnresolvedExecutionError
from ..clients.esys_client import parse_cafd_sgbmid
from ..mcp_helpers import safe_filename_slug, unique_tag
from ..orchestrator import ResolvedExecutionContext
from ..safety import extract_cafd_id_and_version, normalize_ecu_hex, sha256_file
from .coding_validation import parse_svt_ecu_cafds
from .ncd_staging import (
    _extract_ncd_cafd_sgbmid_from_bytes,
    _read_ncd_bytes_for_id,
    _strip_utf8_bom_bytes,
)
from .transport import _build_psdz_live_params


_VO_METADATA_CLASSES: frozenset[str] = frozenset({"SIGNATURE", "TL_ID"})


@dataclass(frozen=True)
class DiffNcdEvaluation:
    """Structured outcome of evaluating a Java worker `diff_ncd` payload (A08, P1-15, #08, #10, #28)."""

    status: Literal["match", "mismatch", "evidence_missing", "error"]
    diff_count: int
    diffs: list[dict[str, Any]]
    reason: str = ""
    metadata_diff_count: int = 0
    metadata_diffs: tuple[dict[str, Any], ...] = ()
    diff_functions_count: int = 0
    diff_bytes_count: int = 0
    diff_blocks_count: int = 0
    raw_block_diff_count: int = 0
    comparison_mode: str = ""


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


def _opt_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return None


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


def _classify_vo_metadata_entry(entry: dict[str, Any]) -> Literal["metadata", "config", "ambiguous"]:
    """Classifies a diff entry for VO readback checking consistency across metadata_block, metadata_kind, class, and OCM (#10)."""
    if not isinstance(entry, dict):
        return "config"
    meta_flag = entry.get("metadata_block")
    meta_kind = str(entry.get("metadata_kind") or "").strip().upper()
    dg_cls = str(entry.get("datagroup_class") or "").strip().upper()
    dg_name = str(entry.get("datagroup") or "").strip().upper()
    ocm_untrusted = (
        str(entry.get("name_source") or "").strip().lower() == "opencafdmap"
        or entry.get("name_verified") is False
    )

    if meta_flag is True:
        if meta_kind not in _VO_METADATA_CLASSES:
            return "ambiguous"
        if dg_cls and dg_cls not in {"SYSTEM", "UNMAPPED", meta_kind}:
            return "ambiguous"
        return "metadata"
    if meta_flag is False:
        if meta_kind in _VO_METADATA_CLASSES or dg_cls in _VO_METADATA_CLASSES:
            return "ambiguous"
        return "config"

    # Legacy payload without explicit metadata_block boolean
    if meta_kind in _VO_METADATA_CLASSES:
        if dg_cls and dg_cls not in {"SYSTEM", "UNMAPPED", meta_kind}:
            return "ambiguous"
        return "metadata"
    if entry.get("raw_mismatch") or entry.get("unmapped_block"):
        return "config"
    if dg_cls:
        return "metadata" if dg_cls in _VO_METADATA_CLASSES else "config"
    if dg_name and not ocm_untrusted:
        return "metadata" if dg_name in _VO_METADATA_CLASSES else "config"
    return "config"


def _is_vo_metadata_diff_entry(entry: dict[str, Any]) -> bool:
    """Returns True ONLY when a diff entry belongs strictly to SIGNATURE or TL_ID metadata blocks (P1-15, #10)."""
    return _classify_vo_metadata_entry(entry) == "metadata"


def evaluate_diff_ncd_result(
    diff_res: Any,
    *,
    separate_metadata_diffs: bool = False,
) -> DiffNcdEvaluation:
    """Evaluates Java worker `diff_ncd` response requiring positive comparison evidence for a match (A08, P1-15, #08, #10, #28)."""
    if not isinstance(diff_res, dict) or not diff_res.get("ok"):
        err = (
            str(diff_res.get("error") or "diff_ncd returned ok=False")
            if isinstance(diff_res, dict)
            else "diff_ncd returned non-dict response"
        )
        return DiffNcdEvaluation(status="error", diff_count=0, diffs=[], reason=err)

    diffs_raw = (
        diff_res.get("differences")
        if ("differences" in diff_res and diff_res.get("differences") is not None)
        else diff_res.get("diffs")
    )
    diffs_list = [d for d in diffs_raw if isinstance(d, dict)] if isinstance(diffs_raw, list) else []
    parsed_count = len(diffs_list)
    for k in ("diff_count", "changed_functions", "changed_bytes", "total_diffs"):
        v = _opt_int(diff_res.get(k))
        if v is not None and v > 0:
            parsed_count = max(parsed_count, v)

    raw_blocks_raw = diff_res.get("raw_block_diffs")
    raw_blocks_list = (
        [d if isinstance(d, dict) else {"raw_block_diff": d} for d in raw_blocks_raw]
        if isinstance(raw_blocks_raw, list)
        else []
    )
    raw_count_val = _opt_int(diff_res.get("raw_block_diff_count"))
    raw_count = max(raw_count_val if (raw_count_val is not None and raw_count_val > 0) else 0, len(raw_blocks_list))

    coding_mode = str(diff_res.get("coding_mode") or "").strip().lower()
    raw_bytes_fallback = bool(diff_res.get("raw_bytes_fallback"))
    comp_mode = str(diff_res.get("comparison_mode") or "").strip().lower()
    if not comp_mode:
        if raw_bytes_fallback or coding_mode == "advanced":
            comp_mode = "advanced_bytes"
        elif coding_mode == "advanced_fdl":
            comp_mode = "advanced_fdl"
        else:
            comp_mode = "coding1_decoded"

    fn_cnt_opt = _opt_int(diff_res.get("diff_functions_count"))
    byte_cnt_opt = _opt_int(diff_res.get("diff_bytes_count"))
    blk_cnt_opt = _opt_int(diff_res.get("diff_blocks_count"))

    # #28: Separate counters without double-counting the same byte or function+block
    if comp_mode == "advanced_bytes":
        eff_byte_cnt = max(byte_cnt_opt if (byte_cnt_opt is not None and byte_cnt_opt >= 0) else 0, parsed_count)
        eff_fn_cnt = fn_cnt_opt if (fn_cnt_opt is not None and fn_cnt_opt >= 0) else 0
        total_count = eff_byte_cnt if eff_byte_cnt > 0 else raw_count
        combined_entries = list(diffs_list) if diffs_list else list(raw_blocks_list)
    else:
        eff_fn_cnt = max(fn_cnt_opt if (fn_cnt_opt is not None and fn_cnt_opt >= 0) else 0, parsed_count)
        eff_byte_cnt = byte_cnt_opt if (byte_cnt_opt is not None and byte_cnt_opt >= 0) else 0
        if eff_fn_cnt == 0:
            total_count = raw_count
            combined_entries = list(raw_blocks_list)
        else:
            decoded_dids = {str(d.get("did_hex") or "").strip().upper() for d in diffs_list if d.get("did_hex")}
            extra_raw_list = [
                rb for rb in raw_blocks_list
                if not (str(rb.get("did_hex") or "").strip().upper() in decoded_dids)
            ]
            if raw_blocks_list:
                extra_raw_cnt = len(extra_raw_list)
            else:
                covered_blks = len(decoded_dids) or (blk_cnt_opt or 0)
                extra_raw_cnt = max(0, raw_count - covered_blks) if covered_blks > 0 else 0
            total_count = eff_fn_cnt + extra_raw_cnt
            combined_entries = [*diffs_list, *extra_raw_list]

    all_dids = {str(e.get("did_hex") or "").strip().upper() for e in (*diffs_list, *raw_blocks_list) if e.get("did_hex")}
    eff_blk_cnt = max(blk_cnt_opt if (blk_cnt_opt is not None and blk_cnt_opt >= 0) else 0, len(all_dids), raw_count)

    def _ev(
        status: Literal["match", "mismatch", "evidence_missing", "error"],
        diff_count: int,
        diffs: list[dict[str, Any]],
        reason: str = "",
        metadata_diff_count: int = 0,
        metadata_diffs: tuple[dict[str, Any], ...] = (),
    ) -> DiffNcdEvaluation:
        return DiffNcdEvaluation(
            status=status,
            diff_count=diff_count,
            diffs=diffs,
            reason=reason,
            metadata_diff_count=metadata_diff_count,
            metadata_diffs=metadata_diffs,
            diff_functions_count=eff_fn_cnt,
            diff_bytes_count=eff_byte_cnt,
            diff_blocks_count=eff_blk_cnt,
            raw_block_diff_count=raw_count,
            comparison_mode=comp_mode,
        )

    comp_ev = diff_res.get("comparison_evidence")
    compared_blocks = _opt_int(diff_res.get("compared_blocks"))
    compared_functions = _opt_int(diff_res.get("compared_functions"))
    total_functions = _opt_int(diff_res.get("total_functions"))
    eff_functions = compared_functions if compared_functions is not None else total_functions
    config_equal = diff_res.get("config_equal")

    # #08: Canonical compared_config_blocks with legacy fallback, distinguishing None (missing) vs 0
    config_compared_blocks: int | None = None
    for _cfg_k in ("compared_config_blocks", "config_compared_blocks", "data_blocks_compared"):
        if _cfg_k in diff_res and diff_res.get(_cfg_k) is not None:
            config_compared_blocks = _opt_int(diff_res.get(_cfg_k))
            break

    if separate_metadata_diffs and total_count > 0:
        meta_entries: list[dict[str, Any]] = []
        cfg_entries: list[dict[str, Any]] = []
        ambig_entries: list[dict[str, Any]] = []
        for e in combined_entries:
            cls_e = _classify_vo_metadata_entry(e)
            if cls_e == "metadata":
                meta_entries.append(e)
            elif cls_e == "ambiguous":
                ambig_entries.append(e)
            else:
                cfg_entries.append(e)
        if ambig_entries:
            return _ev(
                "evidence_missing",
                0,
                [],
                reason="metadata_classification_ambiguous: inconsistent metadata_block/metadata_kind/datagroup_class",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        # If numeric counts exceed itemized entries, treat the unexplained remainder as config mismatch (fail-closed)
        unexplained = max(0, total_count - len(combined_entries))
        if cfg_entries or unexplained > 0:
            return _ev(
                "mismatch",
                len(cfg_entries) + unexplained,
                cfg_entries,
                reason="coding_differences_detected",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        # All detected diffs are strictly SIGNATURE / TL_ID metadata diffs.
        # Verify positive user/configuration data was actually compared and worker config_equal is not False.
        if comp_ev is False:
            return _ev(
                "evidence_missing",
                0,
                [],
                reason="comparison_evidence_missing: diff_ncd reported comparison_evidence=False",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        if config_equal is False:
            return _ev(
                "evidence_missing",
                0,
                [],
                reason="comparison_evidence_missing: diff_ncd reported config_equal=False despite metadata-only diffs",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        if config_compared_blocks is not None and config_compared_blocks <= 0:
            return _ev(
                "evidence_missing",
                0,
                [],
                reason="comparison_evidence_missing: no user/configuration data blocks were compared (metadata-only NCD)",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        meta_dids = {str(e.get("did_hex") or "").strip().lower() for e in meta_entries if e.get("did_hex")}
        min_meta_blocks = max(1, len(meta_dids))
        has_user_data_evidence = (
            (config_compared_blocks is not None and config_compared_blocks > 0)
            or (eff_functions is not None and eff_functions > 0)
            or (compared_blocks is not None and compared_blocks > min_meta_blocks)
        )
        if not has_user_data_evidence:
            return _ev(
                "evidence_missing",
                0,
                [],
                reason="comparison_evidence_missing: no configuration/user data blocks compared alongside metadata diffs",
                metadata_diff_count=len(meta_entries),
                metadata_diffs=tuple(meta_entries),
            )
        return _ev(
            "match",
            0,
            [],
            reason="config_match_metadata_diffs_only",
            metadata_diff_count=len(meta_entries),
            metadata_diffs=tuple(meta_entries),
        )

    if total_count > 0:
        return _ev("mismatch", total_count, combined_entries, reason="coding_differences_detected")

    # Check explicit lack of comparison evidence BEFORE matches_target=False so 0-block empty comparisons
    # are surfaced as comparison_evidence_missing (ERR_READBACK_FAILED) rather than false match or ambiguous mismatch.
    if comp_ev is False:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd reported comparison_evidence=False")
    if separate_metadata_diffs and config_compared_blocks is not None and config_compared_blocks <= 0:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: no user/configuration data blocks were compared")
    if separate_metadata_diffs and config_equal is False:
        return _ev(
            "evidence_missing",
            0,
            [],
            reason="comparison_evidence_missing: diff_ncd reported config_equal=False with 0 itemized diffs",
        )
    if compared_blocks is not None and compared_blocks <= 0:
        return _ev("evidence_missing", 0, [], reason=f"comparison_evidence_missing: diff_ncd compared {compared_blocks} block(s)")
    if coding_mode == "advanced_fdl" and eff_functions is not None and eff_functions <= 0:
        return _ev("evidence_missing", 0, [], reason=f"comparison_evidence_missing: diff_ncd compared {eff_functions} function(s)")
    if diff_res.get("filter_matched") is False:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd did_filter matched 0 items")

    matches_target = diff_res.get("matches_target")
    raw_bytes_equal = diff_res.get("raw_bytes_equal")
    if matches_target is False or raw_bytes_equal is False:
        return _ev(
            "mismatch",
            1,
            [
                {
                    "raw_mismatch": True,
                    "matches_target": matches_target,
                    "raw_bytes_equal": raw_bytes_equal,
                }
            ],
            reason="raw_or_target_mismatch",
        )

    # Positive match requires explicit matches_target=True AND quantitative comparison evidence.
    has_diffs_list = isinstance(diff_res.get("diffs"), list) or isinstance(diff_res.get("differences"), list)
    has_positive_scope = (
        (config_compared_blocks is not None and config_compared_blocks > 0)
        if (separate_metadata_diffs and config_compared_blocks is not None)
        else (
            (compared_blocks is not None and compared_blocks > 0)
            or (eff_functions is not None and eff_functions > 0)
        )
    )
    if matches_target is not True:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd did not explicitly confirm matches_target=True")
    if not has_positive_scope:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd omitted positive compared_blocks/compared_functions count")
    if not has_diffs_list:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd omitted diffs list")
    if "raw_bytes_equal" in diff_res and raw_bytes_equal is not True:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: diff_ncd raw_bytes_equal is not True")
    if coding_mode == "advanced_fdl" and eff_functions is None:
        return _ev("evidence_missing", 0, [], reason="comparison_evidence_missing: advanced_fdl diff_ncd omitted compared_functions")
    return _ev("match", 0, [])


def _count_diff_ncd_changes(diff_res: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    """Backwards-compatible wrapper returning `(diff_count, diff_entries)` from `evaluate_diff_ncd_result`."""
    ev = evaluate_diff_ncd_result(diff_res)
    if ev.status == "mismatch":
        return ev.diff_count, ev.diffs
    return 0, []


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


def _check_vo_ncd_integrity(
    *,
    esys_java: Any,
    eff_fa_path: str,
    full_sgbmid: str,
    readback_path: Path,
) -> tuple[str, str, dict[str, Any]]:
    """Runs independent `verify_ncd` integrity check consuming Java's structured fields without inferring signature from CAF/FP (#09)."""
    try:
        v_res = esys_java.call(
            "verify_ncd",
            {"fa_file": eff_fa_path, "caf": full_sgbmid, "ncd_file": str(readback_path)},
            timeout_s=60.0,
        )
    except UnresolvedExecutionError:
        raise
    except Exception as exc:
        return "unverified", f"verify_ncd unavailable ({type(exc).__name__}: {exc})", {}

    if not isinstance(v_res, dict):
        return "unverified", "verify_ncd returned non-dict response", {}

    caf_fp_ok = v_res.get("verified_against_caf_and_fp")
    ncd_valid_flag = v_res.get("ncd_valid_flag")
    factory_ref_ok = v_res.get("factory_reference_ok")
    sig_verified = v_res.get("signature_verified")
    raw_int_status = str(v_res.get("integrity_status") or "").strip().lower()
    details: dict[str, Any] = {
        k: v
        for k, v in (
            ("verified_against_caf_and_fp", caf_fp_ok),
            ("ncd_valid_flag", ncd_valid_flag),
            ("factory_reference_ok", factory_ref_ok),
            ("signature_verified", sig_verified),
            ("worker_integrity_status", raw_int_status or None),
        )
        if v is not None
    }

    # Explicit rejection/invalidity MUST map to "invalid" (verification error), NEVER "unverified" (even if ok=False)
    if raw_int_status in {"rejected", "invalid"}:
        detail = str(v_res.get("reason") or v_res.get("error") or f"verify_ncd reported integrity_status='{raw_int_status}'")
        return "invalid", detail, details
    if caf_fp_ok is False:
        detail = str(v_res.get("reason") or v_res.get("error") or "verify_ncd reported verified_against_caf_and_fp=False")
        return "invalid", detail, details
    if ncd_valid_flag is False:
        detail = str(v_res.get("reason") or v_res.get("error") or "verify_ncd reported ncd_valid_flag=False")
        return "invalid", detail, details
    if sig_verified is False:
        detail = str(v_res.get("reason") or v_res.get("error") or "verify_ncd reported signature_verified=False")
        return "invalid", detail, details
    for legacy_k in ("signature_valid", "valid", "verified"):
        if v_res.get(legacy_k) is False:
            detail = str(v_res.get("reason") or v_res.get("error") or f"verify_ncd reported {legacy_k}=False")
            return "invalid", detail, details

    if factory_ref_ok is False:
        err = str(v_res.get("error") or v_res.get("reason") or "verify_ncd factory_reference_ok=False (reference unavailable)")
        return "unverified", err, details
    if not v_res.get("ok"):
        err = str(v_res.get("error") or "verify_ncd returned ok=False")
        return "unverified", err, details

    # Positive signature verification: do NOT infer signature validity solely from verified_against_caf_and_fp=True
    if sig_verified is True:
        return "verified", "verify_ncd confirmed signature_verified=True", details
    if raw_int_status == "verified" and sig_verified is not False and caf_fp_ok is not False and ncd_valid_flag is not False:
        return "verified", "verify_ncd confirmed integrity_status='verified'", details
    if raw_int_status == "unverified":
        detail = str(v_res.get("reason") or "verify_ncd reported integrity_status='unverified' (signature not independently confirmed)")
        return "unverified", detail, details

    has_structured = any(
        k in v_res
        for k in ("verified_against_caf_and_fp", "ncd_valid_flag", "factory_reference_ok", "signature_verified", "integrity_status")
    )
    if not has_structured:
        for flag_key in ("signature_valid", "valid", "verified"):
            if v_res.get(flag_key) is True:
                return "verified", f"verify_ncd confirmed {flag_key}=True", details

    if caf_fp_ok is True:
        return "unverified", "verify_ncd matched CAF/FP but did not independently confirm cryptographic signature", details
    return "unverified", "verify_ncd did not explicitly confirm signature validity", details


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


def _verify_fa_coding_readback(
    *,
    esys_java: Any,
    ocm: Any,
    ctx: ResolvedExecutionContext,
    ecu_diag_hex: str,
    ecu_norm: str,
    eff_fa_path: str,
    svt_for_rb: str,
    rb_dir: Path,
    ecu_saved_ncds: list[dict[str, Any]],
    ignored_foreign: list[dict[str, Any]],
    rb_by_sgbmid: dict[str, list[_VerifiedReadbackNcd]],
    rb_by_cafd_id: dict[str, list[_VerifiedReadbackNcd]],
    out_live: dict[str, Any],
    rollback_hint: str,
) -> dict[str, Any]:
    """Verifies VO (`fa`) coding read-back against `generate_ncd` when available, else `unverified_read_only` (A06)."""
    svt_targets: list[str] = []
    if svt_for_rb:
        try:
            svt_p = Path(svt_for_rb)
            if svt_p.is_file():
                parsed_svt = parse_svt_ecu_cafds(svt_p, ecu_norm)
                if parsed_svt.parse_error is None and parsed_svt.cafd_sgbmids:
                    svt_targets = sorted({_format_full_sgbmid(t) for t in parsed_svt.cafd_sgbmids})
        except OSError:
            svt_targets = []

    target_sgbmids = svt_targets if svt_targets else sorted(rb_by_sgbmid.keys())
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
    has_unverified_ref = False
    unverified_reasons: list[str] = []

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

        integrity_status = "not_checked"
        integrity_detail = ""
        integrity_fields: dict[str, Any] = {}
        if cmp_res["status"] == "match" and meta_cnt > 0:
            integrity_status, integrity_detail, integrity_fields = _check_vo_ncd_integrity(
                esys_java=esys_java,
                eff_fa_path=eff_fa_path,
                full_sgbmid=full_sgbmid,
                readback_path=rb_item.path,
            )
            if integrity_status == "invalid":
                has_integrity_invalid = True
            elif integrity_status == "unverified":
                has_integrity_unverified = True
        elif cmp_res["status"] == "match":
            integrity_status = "exact_match"

        entry: dict[str, Any] = {
            "cafd_id": cid,
            "cafd_sgbmid": full_sgbmid,
            "expected_fa_ncd": str(gen_path),
            "expected_fa_ncd_sha256": cmp_res.get("expected_sha256"),
            "readback_ncd": str(rb_item.path),
            "readback_ncd_sha256": cmp_res.get("readback_sha256"),
            "reference_available": True,
            "method": cmp_res["method"],
            "diff_count": cmp_res["diff_count"],
            **({
                k: cmp_res[k]
                for k in ("diff_functions_count", "diff_bytes_count", "diff_blocks_count", "raw_block_diff_count", "comparison_mode")
                if k in cmp_res
            }),
            "config_match": cmp_res["status"] == "match",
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
        elif meta_cnt > 0:
            if integrity_status == "verified":
                entry["compliance_status"] = "verified_with_metadata_diffs"
            elif integrity_status == "invalid":
                entry["compliance_status"] = "integrity_failed"
                entry["error"] = f"Independent NCD integrity check failed: {integrity_detail}"
            else:
                entry["compliance_status"] = "config_matched_integrity_unverified"
        else:
            entry["compliance_status"] = "verified"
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
    elif total_metadata_diff_count > 0 and has_integrity_unverified:
        note = (
            f"VO (FA) coding configuration matched on ECU {ecu_diag_hex} with {total_metadata_diff_count} "
            "metadata-only difference(s) (SIGNATURE/TL_ID), but independent signature/integrity verification "
            "could not confirm validity. Write was NOT retried."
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
        out_live["rollback_hint"] = rollback_hint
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
            "rollback_hint": rollback_hint,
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
        eff_written_path = (
            meta.staged_path
            if (meta.staged_path is not None and meta.staged_path.is_file())
            else meta.snap_path
        )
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
                for k in ("diff_functions_count", "diff_bytes_count", "diff_blocks_count", "raw_block_diff_count", "comparison_mode")
                if k in cmp_res
            }),
            "match": cmp_res["status"] == "match",
        }
        if cmp_res["status"] == "mismatch":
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

    compliance_status = "verified" if all_matched else ("mismatch" if total_diff_count > 0 else "verification_failed")
    out_live["readback_readable"] = True
    out_live["readback_verified"] = all_matched
    out_live["compliance_status"] = compliance_status
    rb_summary: dict[str, Any] = {
        "enabled": True,
        "readable": True,
        "verified": all_matched,
        "compliance_status": compliance_status,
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
