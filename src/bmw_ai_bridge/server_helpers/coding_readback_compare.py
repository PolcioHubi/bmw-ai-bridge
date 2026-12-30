"""Offline comparison of an expected NCD with the one read back from an ECU: bytes, settings and integrity."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from ..arbiter import UnresolvedExecutionError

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


def _opt_int(val: Any) -> int | None:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    return None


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
    if raw_int_status == "unverified":
        detail = str(v_res.get("reason") or "verify_ncd reported integrity_status='unverified' (signature not independently confirmed)")
        return "unverified", detail, details

    if caf_fp_ok is True:
        return "unverified", "verify_ncd matched CAF/FP but did not independently confirm cryptographic signature", details
    return "unverified", "verify_ncd did not explicitly confirm signature validity", details


def _tri(val: Any) -> bool | None:
    return val if isinstance(val, bool) else None


def diff_integrity_flags(diff_res: Any) -> dict[str, Any]:
    """Validity flags of a `diff_ncd` reply; None means the worker did not say, which is not the same as False."""
    raw = diff_res.get("integrity") if isinstance(diff_res, dict) else None
    block: dict[str, Any] = raw if isinstance(raw, dict) else {}
    status = str(block.get("integrity_status") or (diff_res.get("integrity_status") if isinstance(diff_res, dict) else "") or "")
    return {
        "expected_valid_flag": _tri(block.get("ncd_a_valid_flag")),
        "readback_valid_flag": _tri(block.get("ncd_b_valid_flag")),
        "signature_verified": _tri(block.get("signature_verified")),
        "worker_integrity_status": status.strip().lower() or None,
    }


def generated_reference_issues(gen_res: dict[str, Any], *, vin: str) -> list[str]:
    """Why a `generate_ncd` result is only a draft reference; empty when it is valid and bound to this vehicle."""
    issues = []
    if gen_res.get("draft_only") is not False:
        issues.append("reference NCD is a draft")
    if gen_res.get("vin_bound") is not True:
        issues.append("reference NCD is not bound to the vehicle VIN")
    if gen_res.get("cps_verified") is not True:
        issues.append("reference NCD coding proof stamp (CPS) is not verified")
    raw_items = gen_res.get("ncds")
    items = raw_items if isinstance(raw_items, list) else []
    if not items or any(not isinstance(i, dict) or i.get("valid") is not True for i in items):
        issues.append("PSdZ did not confirm the reference NCD as valid")
    target = str(gen_res.get("target_vin") or "").strip().upper()
    if target and target != (vin or "").strip().upper():
        issues.append("reference NCD was generated for another VIN")
    return issues


def matched_pair_integrity(cmp_res: dict[str, Any]) -> tuple[str, str]:
    """Integrity that a settings match itself proves: only identical bytes are an exact match."""
    if cmp_res.get("readback_valid_flag") is False or cmp_res.get("worker_integrity_status") in {"invalid", "rejected"}:
        return "invalid", "diff_ncd reported the NCD read back from the ECU as invalid"
    if cmp_res.get("bytes_match") is True:
        return "exact_match", ""
    if cmp_res.get("expected_valid_flag") is False:
        return "unverified", "diff_ncd reported the expected NCD as invalid"
    if (
        cmp_res.get("worker_integrity_status") == "verified"
        and cmp_res.get("signature_verified") is True
        and cmp_res.get("expected_valid_flag") is True
        and cmp_res.get("readback_valid_flag") is True
    ):
        return "verified", ""
    return "unverified", "decoded settings match but the NCD files are not byte-identical; signature and integrity were not confirmed"


UNVERIFIED_MATCH_ADVICE = "Write was NOT retried; this result alone is no reason to repeat it."
