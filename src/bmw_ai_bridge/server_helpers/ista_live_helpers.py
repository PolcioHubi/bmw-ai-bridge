"""Pure stateless helpers for ISTA+ live vehicle test, ABL session, and TestAutomation snapshot/report checks."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Any, Callable, cast

from ..diagnostics import is_ecu_not_fitted_response, is_ecu_transport_error
from ..mcp_helpers import (
    classify_test_automation_config,
    extract_first_value,
    validate_test_automation_target_binding,
)
from ..mcp_helpers.ediabas_classifier import (
    CODING_JOB_TOKENS,
    classify_ediabas_mutating_risk,
    is_ediabas_job_mutating,
)
from ..mcp_helpers.ta_classifier import extract_test_automation_result_dir
from ..orchestrator import (
    _assert_no_symlink_or_junction,
    _detect_unresolved_execution,
)
from ..safety import (
    OperationRisk,
    _extract_sgbd_stem,
    is_dme_sgbd,
)
from ..telemetry_completeness import assess_ediabas_telemetry_completeness
from .esys_properties import _resolve_safe_export_path

_TA_CONFIG_MAX_BYTES = 16 * 1024 * 1024
_VALID_ABL_SESSION_ACTIONS: tuple[str, ...] = (
    "inspect_contract", "read_sessions", "service_procedures", "test_automation",
    "run_service_procedure", "reboot_ecus", "search", "inspect_abl", "execute_abl",
)
_ABL_POSITIVE_COMPLETION_STATUSES: frozenset[str] = frozenset({
    "completed", "complete", "ok", "okay", "passed", "pass",
    "success", "succeeded", "finished", "done", "executed", "completed_with_faults",
})
_ABL_NON_EXECUTION_STATUSES: frozenset[str] = frozenset({
    "failed", "error", "aborted", "crashed", "timeout", "timed_out", "timed out",
    "faulted", "unsuccessful", "cancelled", "canceled", "interrupted",
    "incomplete", "partial", "unfinished", "in_progress", "in progress", "running",
    "pending", "queued", "skipped", "not_run", "not_executed", "planned", "calculated",
})
_ABL_SEARCH_ACTION_LIMITATION = (
    "BMW TestAutomation.exe SearchAction only searches generated therapyplan/vehicle XML reports "
    "and does NOT directly launch arbitrary ABL Testmodule DLLs. Use ista_abl_session(action='search') "
    "or action='inspect_abl' to inspect ABL modules, or ista_abl_session(action='service_procedures') "
    "to list supported direct EDIABAS service procedures."
)


def _norm_abl_identifier(name: str) -> str:
    s = str(name or "").strip()
    if s.lower().endswith(".dll"):
        s = s[:-4]
    return re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")


def _verify_abl_execution_evidence(run_res: dict[str, Any], abl_name: str) -> dict[str, Any]:
    """Fail-closed C07 proof check: requires positive report evidence that the requested ABL completed."""
    target_norm = _norm_abl_identifier(abl_name)
    raw_stem = abl_name.strip()[:-4] if abl_name.strip().lower().endswith(".dll") else abl_name.strip()
    parsed = run_res.get("parsed_results") if isinstance(run_res, dict) else None
    if not isinstance(parsed, dict):
        return {"abl_executed": False, "requested_abl": abl_name, "reason": f"TestAutomation finished without parsed report proof for ABL '{abl_name}'; refusing to claim ABL execution."}
    if parsed.get("ok") is not True or parsed.get("partial") is True or int(parsed.get("skipped_source_files") or 0) > 0:
        return {"abl_executed": False, "requested_abl": abl_name, "report_status": parsed.get("status"), "reason": f"Parsed TestAutomation report is not clean/complete (status={parsed.get('status')!r}, partial={bool(parsed.get('partial'))}); execution of ABL '{abl_name}' is not proven."}
    rep_status = str(parsed.get("status") or "").strip().lower()
    if rep_status not in ("ok", "completed_with_faults", "completed"):
        return {"abl_executed": False, "requested_abl": abl_name, "report_status": parsed.get("status"), "reason": f"Parsed TestAutomation report status '{parsed.get('status')}' does not prove completion of ABL '{abl_name}'."}
    raw_items = [it for k in ("abl_executions", "executed_modules", "test_plan_items") if isinstance(parsed.get(k), list) for it in parsed[k] if isinstance(it, dict)]
    matched_completed: list[dict[str, Any]] = []
    matched_incomplete: list[dict[str, Any]] = []
    other_modules: list[str] = []
    exact_tok_re = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(raw_stem)}(?![A-Za-z0-9_])", re.IGNORECASE) if raw_stem else None
    for item in raw_items:
        cands = [str(item.get(ck) or "").strip() for ck in ("id", "name", "module", "abl_name", "title") if str(item.get(ck) or "").strip()]
        if not any((_norm_abl_identifier(c) == target_norm and bool(target_norm)) or (exact_tok_re is not None and bool(exact_tok_re.search(c))) for c in cands):
            if cands:
                other_modules.append(cands[0])
            continue
        st = str(item.get("status") or item.get("state") or item.get("result") or "").strip().lower()
        if st in _ABL_NON_EXECUTION_STATUSES:
            matched_incomplete.append({"item": item, "status": st})
        elif st in _ABL_POSITIVE_COMPLETION_STATUSES or ((item.get("completed") is True or item.get("executed") is True) and not st):
            matched_completed.append(item)
        else:
            matched_incomplete.append({"item": item, "status": st or "missing_status"})
    if matched_incomplete:
        bad_statuses = sorted({m["status"] for m in matched_incomplete})
        return {"abl_executed": False, "requested_abl": abl_name, "matched_incomplete_count": len(matched_incomplete), "reason": f"Parsed report recorded ABL '{abl_name}' without positive completion (statuses={bad_statuses})."}
    if not matched_completed:
        other_uniq = list(dict.fromkeys(other_modules))[:10]
        detail = f" Observed other module(s): {other_uniq}." if other_uniq else " Report contained no trace of the requested ABL module."
        return {"abl_executed": False, "requested_abl": abl_name, **({"other_modules": other_uniq} if other_uniq else {}), "reason": f"TestAutomation exited with code 0, but parsed report lacked positive execution evidence for ABL '{abl_name}'.{detail}"}
    return {"abl_executed": True, "requested_abl": abl_name, "evidence_count": len(matched_completed), "evidence_items": matched_completed[:10]}


def _read_live_ta_bytes(path: Path, label: str) -> tuple[bytes | None, dict[str, Any] | None]:
    """Reads bounded TA config bytes during live execution or returns a structured fail-closed error dict."""
    try:
        return _read_bounded_ta_config(path), None
    except ValueError as exc:
        return None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": str(exc)}
    except OSError as exc:
        return None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_FILE_NOT_FOUND", "error": f"Unable to read {label} '{path}': {exc}"}


def _read_bounded_ta_config(path: Path, max_bytes: int = _TA_CONFIG_MAX_BYTES) -> bytes:
    """Single-pass bounded read (max_bytes + 1) of a TestAutomation JSON config before UTF-8/BOM decoding.

    Returns the exact raw bytes on disk so callers reuse identical bytes for SHA-256 hashing,
    risk classification, result-dir extraction, and target-binding validation within a phase.
    """
    if max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise ValueError(
            f"TestAutomation config '{path.name}' exceeds maximum allowed size of {max_bytes} bytes "
            f"({max_bytes / (1024 * 1024):.0f} MiB)."
        )
    try:
        raw.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"TestAutomation config '{path.name}' is not valid UTF-8: {exc}") from exc
    return raw


# Files that may confirm a run. Keep identical to ConfirmingReportExtensions in IstaOperationBridge.ReportStatus.cs.
_TA_REPORT_EXTENSIONS: frozenset[str] = frozenset({".xml", ".json", ".html", ".htm"})


def _is_ta_report_artifact_path(norm_path: str) -> bool:
    """Returns True only for recognized TestAutomation final report file extensions (not auxiliary logs/temp files)."""
    return Path(norm_path).suffix.lower() in _TA_REPORT_EXTENSIONS


def _snapshot_result_dir_detailed(result_dir: Path, *, max_files: int = 10000) -> dict[str, Any]:
    """Captures a read-only file snapshot with explicit completeness & error tracking (audit #20).

    Never deletes or modifies pre-existing reports in result_dir.
    """
    snap: dict[str, tuple[int, int]] = {}
    errors: list[str] = []
    truncated = False
    skipped_symlinks = 0
    try:
        exists = result_dir.exists()
    except OSError as exc:
        return {
            "files": snap,
            "complete": False,
            "truncated": False,
            "errors": [f"exists:{result_dir}:{exc}"],
            "skipped_symlinks": 0,
            "dir_exists": False,
            "max_files": max_files,
        }
    if not exists:
        return {
            "files": snap,
            "complete": True,
            "truncated": False,
            "errors": [],
            "skipped_symlinks": 0,
            "dir_exists": False,
            "max_files": max_files,
        }
    try:
        is_dir = result_dir.is_dir()
    except OSError as exc:
        return {
            "files": snap,
            "complete": False,
            "truncated": False,
            "errors": [f"is_dir:{result_dir}:{exc}"],
            "skipped_symlinks": 0,
            "dir_exists": False,
            "max_files": max_files,
        }
    if not is_dir:
        return {
            "files": snap,
            "complete": False,
            "truncated": False,
            "errors": [f"not_a_directory:{result_dir}"],
            "skipped_symlinks": 0,
            "dir_exists": False,
            "max_files": max_files,
        }

    def _on_walk_error(exc: OSError) -> None:
        if len(errors) < 50:
            errors.append(f"walk:{exc}")

    count = 0
    for root, _dirs, files in os.walk(result_dir, followlinks=False, onerror=_on_walk_error):
        root_p = Path(root)
        for fname in files:
            if count >= max_files:
                truncated = True
                if len(errors) < 50:
                    errors.append(f"max_files_limit_reached:{max_files}")
                break
            fp = root_p / fname
            try:
                if fp.is_symlink():
                    skipped_symlinks += 1
                    continue
                st = fp.stat()
                norm_key = os.path.normcase(str(fp.resolve()))
                snap[norm_key] = (int(st.st_mtime_ns), int(st.st_size))
                count += 1
            except OSError as exc:
                if len(errors) < 50:
                    errors.append(f"stat:{fp.name}:{exc}")
                continue
        if truncated:
            break
    return {
        "files": snap,
        "complete": (not errors) and (not truncated),
        "truncated": truncated,
        "errors": errors,
        "skipped_symlinks": skipped_symlinks,
        "dir_exists": True,
        "max_files": max_files,
    }


def _snapshot_result_dir(result_dir: Path, *, max_files: int = 10000) -> dict[str, tuple[int, int]]:
    """Captures a read-only pre-launch file snapshot mapping normalized path -> (mtime_ns, size).

    Never deletes or modifies pre-existing reports in result_dir.
    """
    return dict(_snapshot_result_dir_detailed(result_dir, max_files=max_files)["files"])


def _diff_result_dir_snapshot(
    pre_snap: dict[str, tuple[int, int]],
    post_snap: dict[str, tuple[int, int]],
) -> list[str]:
    """Returns sorted normalized paths of files newly created or modified (mtime_ns/size changed) after pre_snap."""
    changed: list[str] = []
    for norm_path, sig in post_snap.items():
        prev_sig = pre_snap.get(norm_path)
        if prev_sig is None or prev_sig != sig:
            changed.append(norm_path)
    changed.sort()
    return changed


def _serialize_pre_launch_snapshot(
    pre_snap: dict[str, Any],
    *,
    limit: int = 500,
) -> list[dict[str, Any]]:
    raw_files = pre_snap.get("files") if isinstance(pre_snap, dict) and "complete" in pre_snap else pre_snap
    files_map: dict[str, tuple[int, int]] = raw_files if isinstance(raw_files, dict) else {}
    return [
        {"path": norm_p, "mtime_ns": m_ns, "size": sz}
        for norm_p, (m_ns, sz) in sorted(files_map.items())[:limit]
    ]


def _normalize_bound_report_path(raw: str, result_dir: Path | None = None) -> str:
    """Resolves a report path (relative to `result_dir` when provided) into a normalized case-folded key (#29)."""
    p = Path(raw)
    if not p.is_absolute() and result_dir is not None:
        p = result_dir / p
    try:
        return os.path.normcase(str(p.resolve()))
    except OSError:
        return os.path.normcase(str(p))


def _extract_final_report_paths(run_res: dict[str, Any], result_dir: Path | None = None) -> list[str]:
    """Extracts explicitly indicated final report file path(s) from C# canonical or legacy keys (#29)."""
    candidates: list[str] = []
    parsed = run_res.get("parsed_results")
    if isinstance(parsed, dict):
        for k in ("final_report_file", "final_report_path"):
            v = str(parsed.get(k) or "").strip()
            if v:
                candidates.append(v)
    for k in ("final_report_file", "final_report_path"):
        v = str(run_res.get(k) or "").strip()
        if v:
            candidates.append(v)
    normed: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        nk = _normalize_bound_report_path(c, result_dir)
        if nk not in seen:
            seen.add(nk)
            normed.append(nk)
    return normed


def _extract_bound_report_paths(run_res: dict[str, Any], result_dir: Path | None = None) -> list[str]:
    """Extracts normalized report file paths referenced by C# parsed_results/run_res (canonical + legacy keys, #29)."""
    candidates: list[str] = []
    parsed = run_res.get("parsed_results")
    if isinstance(parsed, dict):
        for k in ("final_report_file", "final_report_path", "report_path", "report_file"):
            v = str(parsed.get(k) or "").strip()
            if v:
                candidates.append(v)
        for k in ("correlated_report_files", "source_files", "report_files", "parsed_files"):
            lst = parsed.get(k)
            if isinstance(lst, list):
                for item in lst:
                    if isinstance(item, str) and item.strip():
                        candidates.append(item.strip())
                    elif isinstance(item, dict):
                        p = str(item.get("path") or item.get("file") or "").strip()
                        if p:
                            candidates.append(p)
    for k in ("final_report_file", "final_report_path", "report_path"):
        v = str(run_res.get(k) or "").strip()
        if v:
            candidates.append(v)
    top_corr = run_res.get("correlated_report_files")
    if isinstance(top_corr, list):
        for item in top_corr:
            if isinstance(item, str) and item.strip():
                candidates.append(item.strip())
            elif isinstance(item, dict):
                p = str(item.get("path") or item.get("file") or "").strip()
                if p:
                    candidates.append(p)
    normed: list[str] = []
    seen: set[str] = set()
    for c in candidates:
        nk = _normalize_bound_report_path(c, result_dir)
        if nk not in seen:
            seen.add(nk)
            normed.append(nk)
    return normed


def _promote_mutating_ta_unknown(out: dict[str, Any], *, reason_code: str | None = None) -> dict[str, Any]:
    """Marks a post-launch unconfirmed mutating TA result as UNKNOWN while preserving diagnostic evidence (#27)."""
    prev_code = str(out.get("error_code") or "").strip()
    if reason_code and reason_code != "ERR_EXECUTION_STATE_UNKNOWN":
        out.setdefault("diagnostic_error_code", reason_code)
    elif prev_code and prev_code != "ERR_EXECUTION_STATE_UNKNOWN":
        out.setdefault("diagnostic_error_code", prev_code)
    out["ok"] = False
    out["ta_process_launched"] = True
    out["execution_confirmed"] = False
    out["execution_state"] = "UNKNOWN"
    out["execution_outcome"] = "UNKNOWN"
    out["unresolved"] = True
    out["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
    return out


def _classify_mutating_ta_outcome(run_res: dict[str, Any]) -> dict[str, Any]:
    """Classifies a mutating TA result into NOT_SENT / CONFIRMED_OK / CONFIRMED_REJECTED / UNKNOWN (#27)."""
    if not isinstance(run_res, dict):
        return run_res
    out = dict(run_res)
    if (
        _detect_unresolved_execution(out) is not None
        or out.get("timed_out") is True
        or out.get("unresolved") is True
        or str(out.get("execution_outcome") or "").strip().upper() == "UNKNOWN"
    ):
        return _promote_mutating_ta_unknown(out)

    eo = str(out.get("execution_outcome") or "").strip().upper()
    launched = out.get("ta_process_launched")
    err_code = str(out.get("error_code") or "").strip().upper()
    has_post_launch_evidence = (
        launched is True
        or "exit_code" in out
        or "parsed_results" in out
        or "log_scan_status" in out
        or "stdout_tail" in out
    )

    if not has_post_launch_evidence and (
        eo == "NOT_SENT" or launched is False or out.get("blocked_by_safety") is True
        or err_code in ("ERR_TELEMETRY_STALE", "ERR_SAFETY_BLOCKED", "ERR_TA_SNAPSHOT_INCOMPLETE", "ERR_INVALID_INPUT", "ERR_FILE_NOT_FOUND")
    ):
        out["ta_process_launched"] = False
        out["execution_outcome"] = "NOT_SENT"
        out["unresolved"] = False
        return out

    if (out.get("ok") is True and out.get("execution_confirmed") is True
            and out.get("pre_snapshot_complete") is True and out.get("post_snapshot_complete") is True):
        out["ta_process_launched"] = True
        out["execution_outcome"] = "CONFIRMED_OK"
        out["execution_confirmed"] = True
        out["unresolved"] = False
        return out

    # A failed report step cannot exclude effects of earlier steps.
    if (eo == "CONFIRMED_REJECTED" and out.get("no_effects_confirmed") is True
            and out.get("ok") is False and out.get("pre_snapshot_complete") is True
            and out.get("post_snapshot_complete") is True):
        out["ta_process_launched"] = True
        out["execution_outcome"] = "CONFIRMED_REJECTED"
        out["execution_confirmed"] = False
        out["unresolved"] = False
        return out

    return _promote_mutating_ta_unknown(out)


def _enforce_new_ta_report_artifact(
    run_res: dict[str, Any],
    result_dir: Path,
    pre_snap: dict[str, Any],
    *,
    pre_snap_info: dict[str, Any] | None = None,
    is_mutating: bool = False,
) -> dict[str, Any]:
    """Fail-closed post-launch C10/#20/#27/#29 check: verifies snapshot completeness AND binds a new/modified final report artifact."""
    if not isinstance(run_res, dict):
        return run_res
    if _detect_unresolved_execution(run_res) is not None or run_res.get("timed_out"):
        return _classify_mutating_ta_outcome(run_res) if is_mutating else run_res
    if run_res.get("ok") is not True:
        return _classify_mutating_ta_outcome(run_res) if is_mutating else run_res

    if pre_snap_info is None and isinstance(pre_snap, dict) and isinstance(pre_snap.get("files"), dict) and "complete" in pre_snap:
        pre_snap_info = pre_snap
        pre_files: dict[str, tuple[int, int]] = dict(pre_snap["files"])
    else:
        pre_files = dict(pre_snap) if isinstance(pre_snap, dict) else {}

    pre_local_complete = bool(pre_snap_info.get("complete", True)) if isinstance(pre_snap_info, dict) else True
    pre_local_errors = list(pre_snap_info.get("errors") or []) if isinstance(pre_snap_info, dict) else []
    post_info = _snapshot_result_dir_detailed(result_dir)
    post_files: dict[str, tuple[int, int]] = post_info["files"]
    post_local_complete = bool(post_info["complete"])
    post_local_errors = list(post_info["errors"])

    worker_pre_complete = run_res.get("pre_snapshot_complete") is True
    worker_post_complete = run_res.get("post_snapshot_complete") is True
    worker_confirmed = run_res.get("execution_confirmed") is True

    pre_complete = pre_local_complete and worker_pre_complete
    post_complete = post_local_complete and worker_post_complete
    snapshot_errors: list[str] = []
    for err in pre_local_errors:
        snapshot_errors.append(f"pre:{err}")
    for err in post_local_errors:
        snapshot_errors.append(f"post:{err}")
    for w_err in (run_res.get("snapshot_errors") or []):
        ws = str(w_err or "").strip()
        if ws and ws not in snapshot_errors:
            snapshot_errors.append(ws)

    new_or_changed = _diff_result_dir_snapshot(pre_files, post_files)
    report_artifacts = [p for p in new_or_changed if _is_ta_report_artifact_path(p)]
    auxiliary_changed = [p for p in new_or_changed if not _is_ta_report_artifact_path(p)]
    final_report_paths = _extract_final_report_paths(run_res, result_dir)
    bound_report_paths = _extract_bound_report_paths(run_res, result_dir)

    out = dict(run_res)
    worker_outcome = out.get("execution_outcome")
    if not is_mutating and worker_outcome == "CONFIRMED_OK":
        out["execution_outcome"] = "INCOMPLETE"  # a reply refused below must not keep the worker's confirmation
    out["pre_launch_file_count"] = len(pre_files)
    out["pre_snapshot_complete"] = pre_complete
    out["post_snapshot_complete"] = post_complete
    if snapshot_errors:
        out["snapshot_errors"] = snapshot_errors[:50]
    if auxiliary_changed:
        out["auxiliary_changed_files"] = auxiliary_changed[:20]

    if not pre_complete or not post_complete or not worker_confirmed:
        out["ok"] = False
        out["execution_confirmed"] = False
        out["error_code"] = "ERR_TA_SNAPSHOT_INCOMPLETE"
        out["error"] = (
            f"TestAutomation snapshot completeness could not be verified in '{result_dir}' "
            f"(pre_complete={pre_complete}, post_complete={post_complete}, worker_confirmed={worker_confirmed}); "
            "cannot distinguish a fresh run report from a pre-existing stale report."
        )
        out["new_report_artifacts"] = report_artifacts[:50]
        out["new_report_artifact_count"] = len(report_artifacts)
        return _promote_mutating_ta_unknown(out, reason_code="ERR_TA_SNAPSHOT_INCOMPLETE") if is_mutating else out

    if not report_artifacts:
        out["ok"] = False
        out["execution_confirmed"] = False
        out["error_code"] = "ERR_STALE_OR_MISSING_TA_REPORT"
        aux_note = (
            f" Ignored {len(auxiliary_changed)} modified auxiliary/non-report file(s): {auxiliary_changed[:5]}."
            if auxiliary_changed
            else ""
        )
        out["error"] = (
            f"TestAutomation exited with ok=True, but no new or modified final report artifact (.xml/.json/.html) "
            f"was created in '{result_dir}' after launch (pre-existing files: {len(pre_files)}).{aux_note}"
        )
        out["new_report_artifacts"] = []
        out["new_report_artifact_count"] = 0
        return _promote_mutating_ta_unknown(out, reason_code="ERR_STALE_OR_MISSING_TA_REPORT") if is_mutating else out

    report_set = set(report_artifacts)
    if final_report_paths:
        missing_or_stale_final = [p for p in final_report_paths if p not in report_set or not Path(p).exists()]
        if missing_or_stale_final:
            out["ok"] = False
            out["execution_confirmed"] = False
            out["error_code"] = "ERR_STALE_OR_MISSING_TA_REPORT"
            out["error"] = (
                f"Indicated TestAutomation final_report_file {missing_or_stale_final[:5]} does not exist or was not "
                f"newly created/modified in '{result_dir}' during this run; refusing to confirm via another file."
            )
            out["new_report_artifacts"] = report_artifacts[:50]
            out["new_report_artifact_count"] = len(report_artifacts)
            out["bound_report_artifacts"] = []
            return _promote_mutating_ta_unknown(out, reason_code="ERR_STALE_OR_MISSING_TA_REPORT") if is_mutating else out

    if bound_report_paths:
        matched_bound = [p for p in bound_report_paths if p in report_set]
        if not matched_bound:
            out["ok"] = False
            out["execution_confirmed"] = False
            out["error_code"] = "ERR_STALE_OR_MISSING_TA_REPORT"
            out["error"] = (
                f"TestAutomation parsed report file(s) {bound_report_paths[:5]} were not newly created or modified "
                f"in '{result_dir}' after launch; refusing to bind a stale report to this run."
            )
            out["new_report_artifacts"] = report_artifacts[:50]
            out["new_report_artifact_count"] = len(report_artifacts)
            out["bound_report_artifacts"] = []
            return _promote_mutating_ta_unknown(out, reason_code="ERR_STALE_OR_MISSING_TA_REPORT") if is_mutating else out
        out["bound_report_artifacts"] = matched_bound[:50]

    out["execution_confirmed"] = True
    out["new_report_artifacts"] = report_artifacts[:50]
    out["new_report_artifact_count"] = len(report_artifacts)
    if is_mutating:
        out["ta_process_launched"] = True
        out["execution_outcome"] = "CONFIRMED_OK"
        out["unresolved"] = False
    elif worker_outcome is not None:
        out["execution_outcome"] = worker_outcome
    return out


def _normalize_reset_target_key(sgbd: str) -> str:
    """Case-insensitive normalized SGBD target key preserving distinction between group names and specific PRGs."""
    return sgbd.strip().rstrip(".").lower()


def _partition_reboot_targets(
    cand_sgbds: list[str],
    discovered_ecus: dict[str, Any],
    *,
    allow_dme_flash: bool,
) -> tuple[list[str], list[str]]:
    """Deduplicates reboot targets, excludes protected DME/DDE SGBDs unless authorized, and orders central gateways last."""
    dyn_dme_rb = {
        _extract_sgbd_stem(str(discovered_ecus.get(k) or ""))
        for k in ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013", "d_0010", "d_0014", "g_tee4")
        if discovered_ecus.get(k)
    }
    dyn_dme_rb.discard("")

    excluded_dme_sgbds: list[str] = []
    target_sgbds: list[str] = []
    seen_excl_keys: set[str] = set()
    seen_target_keys: set[str] = set()
    for sg in cand_sgbds:
        sg_norm_key = _normalize_reset_target_key(sg)
        sg_stem = _extract_sgbd_stem(sg)
        if (is_dme_sgbd(sg) or (sg_stem and sg_stem in dyn_dme_rb)) and not allow_dme_flash:
            if sg_norm_key not in seen_excl_keys:
                seen_excl_keys.add(sg_norm_key)
                excluded_dme_sgbds.append(sg)
            continue
        if sg_norm_key not in seen_target_keys:
            seen_target_keys.add(sg_norm_key)
            target_sgbds.append(sg)

    # Defer central gateway ECUs (BDC/BCP/FEM/CAS/ZGW/ZGM/JBBFE incl. .prg/.grp suffixes) to the END of reboot list
    # so resetting the gateway does NOT cut ENET/DoIP/D-CAN routing for all subsequent ECUs!
    gw_reboot_exact = {
        "g_cas", "g_zgw", "d_zgm", "d_cas", "g_mrzgw", "g_jbbfe", "d_jbbfe",
        "bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe",
    }
    gw_reboot_prefixes = ("bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe", "g_jbbfe", "d_jbbfe")

    def _is_gw_reboot(sg_name: str) -> bool:
        st = _extract_sgbd_stem(sg_name)
        return st in gw_reboot_exact or st.startswith(gw_reboot_prefixes)

    non_gw_sgbds = [sg for sg in target_sgbds if not _is_gw_reboot(sg)]
    gw_sgbds = [sg for sg in target_sgbds if _is_gw_reboot(sg)]
    return non_gw_sgbds + gw_sgbds, excluded_dme_sgbds


_GATEWAY_ALTERNATIVES = {"g_cas": "g_zgw", "g_zgw": "g_cas"}


def _ident_confirms_ecu(reply: Any) -> bool:
    return isinstance(reply, dict) and reply.get("ok") is True and assess_ediabas_telemetry_completeness(reply).trusted


def _plan_reboot_gateways(
    target_sgbds: list[str],
    discovered_ecus: dict[str, Any],
    ident: Callable[[str], dict[str, Any]],
) -> dict[str, Any]:
    """Settles which gateway a car has before the first reset of a reboot of all ECUs.

    Gateways are reset last, so a missing one used to show up only after every other ECU had been reset. A car has g_cas
    or g_zgw, and the absent one may be skipped only when the other one proves itself; g_zgw replaces g_cas only on cars
    with a BCP/IPB (same rule as EdiabasScanner). Returns `not_fitted` (group -> its IDENT reply), or `failed` with `reply`
    and `error_kind` when the equipment stays unclear, in which case nothing may be reset.
    """
    wanted = [sg for sg in target_sgbds if sg.strip().lower() in (*_GATEWAY_ALTERNATIVES, "d_cas")]
    known = {str(x).strip().lower() for pair in discovered_ecus.items() for x in pair}
    replies: dict[str, dict[str, Any]] = {}

    def _reply(group: str) -> dict[str, Any]:
        if group not in replies:
            replies[group] = ident(group)
        return replies[group]

    not_fitted: dict[str, dict[str, Any]] = {}
    for sg in wanted:
        group = sg.strip().lower()
        reply = _reply(group)
        if _detect_unresolved_execution(reply) is not None:
            return {"failed": sg, "reply": reply, "error_kind": "unknown", "not_fitted": {}}
        if _ident_confirms_ecu(reply):
            continue
        other = _GATEWAY_ALTERNATIVES.get(group)
        if other is not None and group not in known and is_ecu_not_fitted_response(reply):
            other_reply = _reply(other)
            if _detect_unresolved_execution(other_reply) is not None:
                return {"failed": other, "reply": other_reply, "error_kind": "unknown", "not_fitted": {}}
            variant = str(extract_first_value(other_reply, ("VARIANTE", "ECU_SGBD")) or "").strip().lower()
            if _ident_confirms_ecu(other_reply) and (other == "g_cas" or variant.startswith(("bcp", "ipb"))):
                not_fitted[group] = reply
                continue
            if is_ecu_transport_error(other_reply):
                return {"failed": other, "reply": other_reply, "error_kind": "transport_error", "not_fitted": {}}
        kind = "transport_error" if is_ecu_transport_error(reply) else "ident_read_error"
        return {"failed": sg, "reply": reply, "error_kind": kind, "not_fitted": {}}
    return {"not_fitted": not_fitted}


def _classify_abl_effective_risk(
    t_risk: OperationRisk,
    abl_real_name: str,
    insp: dict[str, Any],
) -> tuple[OperationRisk, bool]:
    """Fail-closed risk escalation combining TestAutomation classifier + ABL name/job coding/flash/security hints."""
    risk_rank: dict[str, int] = {
        "read": 0, "clear_faults": 1, "service_actuation": 2,
        "coding": 3, "fsc": 4, "flash": 5, "security_lifecycle": 6,
    }
    eff_abl_risk: OperationRisk = "service_actuation"
    if risk_rank.get(t_risk, 5) > risk_rank[eff_abl_risk]:
        eff_abl_risk = t_risk
    abl_upper = abl_real_name.upper()
    ref_jobs_upper = " ".join(str(x).upper() for x in (insp.get("referenced_ediabas_jobs") or []))
    if any(
        k in abl_upper or k in ref_jobs_upper
        for k in (
            "EWS", "ISN", "SK_SCHREIBEN", "SFA", "C_FG_SCHREIBEN",
            "FG_NR_SCHREIBEN", "FG_SCHREIBEN", "VIN_SCHREIBEN",
            "SECOC", "IPSEC", "MACSEC", "CERT", "ZERTIFIKAT",
            "TOKEN", "LCS", "ACL", "KEY_SCHREIBEN", "SCHLUESSEL",
        )
    ):
        if risk_rank["security_lifecycle"] > risk_rank[eff_abl_risk]:
            eff_abl_risk = "security_lifecycle"
    if any(k in abl_upper or k in ref_jobs_upper for k in ("FLASH", "PROGRAMMIER", "PROGRAMMING", "TAL_EXEC", "BTLD", "SWFL")):
        if risk_rank["flash"] > risk_rank[eff_abl_risk]:
            eff_abl_risk = "flash"
    if any(k in abl_upper or k in ref_jobs_upper for k in ("FSC", "SWT")):
        if risk_rank["fsc"] > risk_rank[eff_abl_risk]:
            eff_abl_risk = "fsc"
    if any(k in abl_upper or k in ref_jobs_upper for k in ("CODIER", "CODING", "CAFD", "FA_SCHREIBEN")):
        if risk_rank["coding"] > risk_rank[eff_abl_risk]:
            eff_abl_risk = "coding"
    # An ABL must not rank below a job it calls. The classifier's "coding" default for unknown names is not evidence
    # (nearly every ABL names some STATUS_/STEUERN_ job), so "coding" counts only when the name itself says so.
    for raw_job in insp.get("referenced_ediabas_jobs") or []:
        job = str(raw_job).strip().upper()
        if not is_ediabas_job_mutating(job):
            continue
        job_risk = classify_ediabas_mutating_risk(job)
        if job_risk == "coding" and not any(tok in job for tok in CODING_JOB_TOKENS):
            continue
        if risk_rank.get(job_risk, 5) > risk_rank[eff_abl_risk]:
            eff_abl_risk = cast(OperationRisk, job_risk)
    abl_jobs_truncated = bool(insp.get("referenced_ediabas_jobs_truncated"))
    if abl_jobs_truncated:
        if risk_rank["security_lifecycle"] > risk_rank[eff_abl_risk]:
            eff_abl_risk = "security_lifecycle"
    return eff_abl_risk, abl_jobs_truncated


def _evaluate_abl_support_and_warnings(
    t_actions: list[str],
    built: dict[str, Any],
) -> tuple[bool, bool, str, list[str]]:
    """Computes `(abl_direct_supported, ta_supports_search, limitation_msg, preview_warnings)` for execute_abl."""
    has_search_action = any(a.lower() == "searchaction" for a in t_actions)
    has_direct_abl_action = any(
        ("abl" in a.lower()) or a.lower() in ("executetestmoduleaction", "runtestmoduleaction")
        for a in t_actions
    )
    ta_supports_search = bool(built["supports_search_action"]) if "supports_search_action" in built else has_search_action
    if "abl_direct_execution_supported" in built:
        abl_direct_supported = bool(built["abl_direct_execution_supported"])
    elif "supported" in built:
        abl_direct_supported = bool(built["supported"])
    else:
        abl_direct_supported = has_direct_abl_action or (has_search_action and ta_supports_search)
    if not has_direct_abl_action and (not has_search_action or not ta_supports_search):
        abl_direct_supported = False
    preview_warnings = [str(w) for w in (built.get("warnings") or []) if str(w).strip()]
    limitation_msg = str(built.get("limitation") or "").strip()
    if not limitation_msg and not has_direct_abl_action:
        limitation_msg = (
            _ABL_SEARCH_ACTION_LIMITATION
            if ta_supports_search
            else "Installed TestAutomation.exe does not support SearchAction or direct ABL Testmodule execution; the named ABL cannot be executed directly via TestAutomation."
        )
    if limitation_msg and not any(limitation_msg.lower() in w.lower() for w in preview_warnings):
        preview_warnings.append(limitation_msg)
    return abl_direct_supported, ta_supports_search, limitation_msg, preview_warnings


def _validate_staged_abl_snapshot(
    *,
    snap_cfg: Path,
    exp_abl_sha: str,
    res_dir_path: str,
    abl_real_name: str,
    expected_ip: str,
    expected_vin: str,
    expected_interface: str,
    allowed_result_roots: tuple[Path, ...],
) -> tuple[str | None, dict[str, Any] | None]:
    """Verifies staged ABL TestAutomation config hash, actions, result_dir, and target binding before live launch."""
    snap_cfg_bytes, read_err = _read_live_ta_bytes(snap_cfg, "staged ABL TestAutomation config")
    if read_err is not None or snap_cfg_bytes is None:
        return None, read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
    if exp_abl_sha and hashlib.sha256(snap_cfg_bytes).hexdigest() != exp_abl_sha:
        return None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": f"Staged ABL TestAutomation snapshot '{snap_cfg.name}' hash mismatch; refusing execution.",
        }
    _, _, snap_actions = classify_test_automation_config(snap_cfg, config_bytes=snap_cfg_bytes)
    if not any(
        a.lower() == "searchaction" or ("abl" in a.lower()) or a.lower() in ("executetestmoduleaction", "runtestmoduleaction")
        for a in snap_actions
    ):
        return None, {
            "ok": False, "supported": False, "abl_direct_execution_supported": False, "abl_executed": False,
            "error_code": "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED",
            "error": f"Staged TestAutomation config lacks direct ABL execution and SearchAction for '{abl_real_name}'.",
            "abl_name": abl_real_name,
        }
    snap_res_dir = extract_test_automation_result_dir(snap_cfg_bytes)
    if not snap_res_dir:
        return None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED",
            "error": f"Staged ABL TestAutomation config '{snap_cfg.name}' is missing 'TestAutomationResult'; refusing execution.",
        }
    try:
        _assert_no_symlink_or_junction(Path(snap_res_dir), "TestAutomationResult")
    except OSError as exc:
        return None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": str(exc)}
    if Path(snap_res_dir).resolve() != Path(res_dir_path).resolve():
        return None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": f"Staged ABL TestAutomationResult '{snap_res_dir}' does not match planned reserved directory '{res_dir_path}'.",
        }
    ta_bind_err = validate_test_automation_target_binding(
        snap_cfg, expected_ip=expected_ip, expected_vin=expected_vin, expected_interface=expected_interface,
        config_bytes=snap_cfg_bytes, allowed_result_roots=allowed_result_roots,
        is_mutating=True, require_full_vin=True, require_result_dir=True,
    )
    if ta_bind_err:
        return None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
    return snap_res_dir, None


def _validate_staged_ta_snapshot(
    *,
    cfg_p: Path,
    snap_ta_cfg: Path,
    expected_cfg_sha: str,
    expected_risk: OperationRisk,
    expected_ip: str,
    expected_vin: str,
    expected_interface: str,
    allowed_result_roots: tuple[Path, ...],
) -> tuple[OperationRisk | None, list[str], str | None, dict[str, Any] | None]:
    """Verifies original + staged TestAutomation config SHA-256, risk invariance, result_dir, and target binding."""
    if not expected_cfg_sha:
        return None, [], None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": "Approved plan is missing bound SHA-256 for ta_config; refusing TestAutomation execution.",
        }
    live_cfg_bytes, live_read_err = _read_live_ta_bytes(cfg_p, "TestAutomation config during live execution")
    if live_read_err is not None or live_cfg_bytes is None:
        return None, [], None, live_read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
    live_cfg_sha = hashlib.sha256(live_cfg_bytes).hexdigest()
    if live_cfg_sha != expected_cfg_sha:
        return None, [], None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": f"TestAutomation config '{cfg_p.name}' was modified on disk after plan approval (expected sha256={expected_cfg_sha[:12]}..., got {live_cfg_sha[:12]}...); refusing execution.",
        }
    snap_cfg_bytes, snap_read_err = _read_live_ta_bytes(snap_ta_cfg, "staged TestAutomation config during live execution")
    if snap_read_err is not None or snap_cfg_bytes is None:
        return None, [], None, snap_read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
    if hashlib.sha256(snap_cfg_bytes).hexdigest() != expected_cfg_sha:
        return None, [], None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": f"Staged TestAutomation snapshot '{snap_ta_cfg.name}' hash mismatch; refusing execution.",
        }
    live_risk, _, live_actions = classify_test_automation_config(snap_ta_cfg, config_bytes=snap_cfg_bytes)
    if live_risk != expected_risk:
        return None, live_actions, None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH",
            "error": f"TestAutomation config risk changed from '{expected_risk}' to '{live_risk}' after plan approval; refusing execution.",
            "detected_actions": live_actions,
        }
    snap_res_dir = extract_test_automation_result_dir(snap_cfg_bytes)
    if not snap_res_dir:
        return None, live_actions, None, {
            "ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED",
            "error": f"Staged TestAutomation config '{snap_ta_cfg.name}' is missing 'TestAutomationResult'; refusing execution.",
        }
    try:
        _assert_no_symlink_or_junction(Path(snap_res_dir), "TestAutomationResult")
    except OSError as exc:
        return None, live_actions, None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": str(exc)}
    ta_bind_err = validate_test_automation_target_binding(
        snap_ta_cfg, expected_ip=expected_ip, expected_vin=expected_vin, expected_interface=expected_interface,
        config_bytes=snap_cfg_bytes, allowed_result_roots=allowed_result_roots,
        is_mutating=True, require_full_vin=True, require_result_dir=True,
    )
    if ta_bind_err:
        return None, live_actions, None, {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
    return live_risk, live_actions, snap_res_dir, None


def _resolve_existing_ta_workflow_config(
    cfg_p: Path,
    *,
    result_dir: str,
    exports_dir: Path,
) -> tuple[bytes | None, str, tuple[str, str, dict[str, Any] | None] | None]:
    """Reads an existing TestAutomation workflow JSON and validates caller result_dir consistency without fabricating paths."""
    try:
        wf_cfg_bytes = _read_bounded_ta_config(cfg_p)
    except ValueError as exc:
        return None, "", ("ERR_SAFETY_BLOCKED", str(exc), {"blocked_by_safety": True})
    except OSError as exc:
        return None, "", ("ERR_FILE_NOT_FOUND", f"Unreadable TestAutomation config '{cfg_p}': {exc}", None)
    cfg_res_dir = extract_test_automation_result_dir(wf_cfg_bytes)
    if result_dir:
        try:
            _assert_no_symlink_or_junction(Path(result_dir), "result_dir")
            caller_res_dir = str(_resolve_safe_export_path(result_dir, exports_dir, allow_dir=True))
            if cfg_res_dir:
                _assert_no_symlink_or_junction(Path(cfg_res_dir), "TestAutomationResult")
        except (OSError, ValueError) as exc:
            return None, "", ("ERR_INVALID_INPUT", str(exc), None)
        if not cfg_res_dir:
            return None, "", (
                "ERR_INVALID_INPUT",
                f"Existing config '{cfg_p.name}' does not declare 'TestAutomationResult', so caller result_dir '{caller_res_dir}' cannot be applied to the unmodified JSON. Add 'TestAutomationResult' to the JSON or omit config_json_path.",
                None,
            )
        if Path(cfg_res_dir).resolve() != Path(caller_res_dir).resolve():
            return None, "", (
                "ERR_INVALID_INPUT",
                f"Caller result_dir '{caller_res_dir}' conflicts with existing config's TestAutomationResult '{cfg_res_dir}'. Omit result_dir or match the config.",
                None,
            )
        return wf_cfg_bytes, cfg_res_dir, None
    if cfg_res_dir:
        try:
            _assert_no_symlink_or_junction(Path(cfg_res_dir), "TestAutomationResult")
        except OSError as exc:
            return None, "", ("ERR_INVALID_INPUT", str(exc), None)
    # C09: NEVER fabricate a fallback directory (such as existing_cfg.parent) not present in the JSON!
    return wf_cfg_bytes, cfg_res_dir, None


def _evaluate_functional_vehicle_test(
    id_res: dict[str, Any],
    fs_res: dict[str, Any],
    *,
    mode: str,
    func_prg: str,
) -> dict[str, Any]:
    """Evaluates functional IDENT_FUNKTIONAL + FS_LESEN_FUNKTIONAL responses for ECU completeness and read-loss."""
    def _norm_func_ecu_key(row_d: dict[str, Any]) -> tuple[str, str]:
        ru = {str(k).upper(): v for k, v in row_d.items()}
        for ak in ("ID_SG_ADR", "ADR", "ECU_ADR"):
            if ak in ru and ru[ak] is not None and str(ru[ak]).strip() != "":
                av = ru[ak]
                if isinstance(av, int) and not isinstance(av, bool):
                    return ("addr", f"0x{av:02X}")
                s_av = str(av).strip()
                try:
                    if s_av.lower().startswith("0x"):
                        return ("addr", f"0x{int(s_av, 16):02X}")
                    if re.fullmatch(r"[0-9A-Fa-f]{1,2}", s_av):
                        return ("addr", f"0x{int(s_av, 16):02X}")
                except ValueError:
                    pass
                return ("addr", s_av.upper())
        var_v = str(ru.get("VARIANTE") or ru.get("ECU_SGBD") or "").strip().upper()
        return ("variant", var_v) if var_v else ("", "")

    func_failed_sets: list[dict[str, Any]] = []
    ident_keys: set[tuple[str, str]] = set()
    fs_keys: set[tuple[str, str]] = set()
    unidentified_rows = 0
    worker_read_loss = False
    for job_label, job_res in (("ident_funktional", id_res), ("fs_lesen_funktional", fs_res)):
        if not isinstance(job_res, dict):
            continue
        sets_list = job_res.get("sets") or []
        saw_missing_in_sets = False
        for idx_s, row_s in enumerate(sets_list[1:], start=1):
            if not isinstance(row_s, dict):
                unidentified_rows += 1
                func_failed_sets.append({"job": job_label, "set_index": idx_s, "status": "UNIDENTIFIED_ECU", "ecu": ""})
                continue
            ru_s = {str(k).upper(): v for k, v in row_s.items()}
            st_val = str(ru_s.get("JOB_STATUS") or ru_s.get("STATUS") or "").strip().upper()
            key_kind, ecu_adr = _norm_func_ecu_key(row_s)
            if st_val in ("OKAY", "OK"):
                if ecu_adr:
                    if job_label == "ident_funktional":
                        ident_keys.add((key_kind, ecu_adr))
                    else:
                        fs_keys.add((key_kind, ecu_adr))
                else:
                    unidentified_rows += 1
                    func_failed_sets.append({"job": job_label, "set_index": idx_s, "status": "UNIDENTIFIED_ECU", "ecu": ""})
            else:
                if not st_val:
                    saw_missing_in_sets = True
                if not ecu_adr:
                    unidentified_rows += 1
                func_failed_sets.append({"job": job_label, "set_index": idx_s, "status": st_val or "MISSING_STATUS", "ecu": ecu_adr})
        if (
            job_res.get("missing_job_status")
            or job_res.get("job_status_missing")
            or int(job_res.get("missing_ecu_job_status_sets") or 0) > 0
        ) and not saw_missing_in_sets:
            func_failed_sets.append({"job": job_label, "set_index": 0, "status": "MISSING_STATUS", "ecu": ""})
        if (
            job_res.get("partial_ecu_errors")
            or job_res.get("binary_truncated")
            or job_res.get("sets_truncated")
            or job_res.get("fields_truncated")
            or int(job_res.get("unread_sets_count") or 0) > 0
            or int(job_res.get("unread_fields_count") or 0) > 0
        ):
            worker_read_loss = True
            func_failed_sets.append({
                "job": job_label,
                "set_index": 0,
                "status": "PARTIAL_WORKER_READ_LOSS",
                "ecu": "",
            })
    ident_ok_flag = bool(id_res.get("ok"))
    fs_ok_flag = bool(fs_res.get("ok"))
    ident_addrs = {v for _k, v in ident_keys}
    fs_addrs = {v for _k, v in fs_keys}
    ident_kinds = {k for k, _v in ident_keys}
    fs_kinds = {k for k, _v in fs_keys}
    if ident_ok_flag and not ident_keys:
        func_failed_sets.append({"job": "ident_funktional", "set_index": 0, "status": "NO_ECU_IDENTIFIED", "ecu": ""})
    if fs_ok_flag and not fs_keys:
        func_failed_sets.append({"job": "fs_lesen_funktional", "set_index": 0, "status": "NO_ECU_IDENTIFIED", "ecu": ""})
    comparable_ecu_sets = bool(ident_keys) and bool(fs_keys) and (ident_kinds == fs_kinds)
    if bool(ident_keys) and bool(fs_keys) and not comparable_ecu_sets:
        func_failed_sets.append({"job": "fs_lesen_funktional", "set_index": 0, "status": "INCOMPARABLE_ECU_IDENTIFIERS", "ecu": ""})
    missing_fs_ecus = sorted(v for _k, v in (ident_keys - fs_keys)) if (ident_keys and fs_keys) else sorted(ident_addrs - fs_addrs)
    missing_ident_ecus = sorted(v for _k, v in (fs_keys - ident_keys)) if (ident_keys and fs_keys) else []
    for m_adr in missing_fs_ecus:
        func_failed_sets.append({"job": "fs_lesen_funktional", "set_index": 0, "status": "MISSING_IN_FS_LESEN", "ecu": m_adr})
    for m_id in missing_ident_ecus:
        func_failed_sets.append({"job": "ident_funktional", "set_index": 0, "status": "MISSING_IN_IDENT", "ecu": m_id})
    fs_failed_sets = [f for f in func_failed_sets if f["job"] == "fs_lesen_funktional"]
    transport_ok = bool(ident_ok_flag and fs_ok_flag)
    dtc_scan_complete = (
        transport_ok
        and comparable_ecu_sets
        and unidentified_rows == 0
        and not missing_fs_ecus
        and not missing_ident_ecus
        and not func_failed_sets
        and not worker_read_loss
    )
    partial_func = (not dtc_scan_complete) and (ident_ok_flag or fs_ok_flag or bool(ident_addrs) or bool(fs_addrs))
    return {
        "ok": bool(transport_ok and bool(fs_addrs)),
        "transport_ok": transport_ok,
        "dtc_read_ok": bool(fs_ok_flag and bool(fs_addrs) and not fs_failed_sets and not worker_read_loss),
        "dtc_scan_complete": dtc_scan_complete,
        "partial_scan": partial_func,
        "comparable_ecu_sets": comparable_ecu_sets,
        "ident_ecu_count": len(ident_keys),
        "fs_ecu_count": len(fs_keys),
        "unidentified_rows": unidentified_rows,
        "missing_fs_ecus": missing_fs_ecus,
        **({"missing_ident_ecus": missing_ident_ecus} if missing_ident_ecus else {}),
        "functional_failed_sets": func_failed_sets,
        "scan_mode": mode,
        "functional_prg": func_prg,
        "ident_funktional": id_res,
        "fs_lesen_funktional": fs_res,
    }


__all__ = [
    "_ABL_NON_EXECUTION_STATUSES",
    "_ABL_POSITIVE_COMPLETION_STATUSES",
    "_ABL_SEARCH_ACTION_LIMITATION",
    "_TA_CONFIG_MAX_BYTES",
    "_VALID_ABL_SESSION_ACTIONS",
    "_classify_abl_effective_risk",
    "_classify_mutating_ta_outcome",
    "_diff_result_dir_snapshot",
    "_enforce_new_ta_report_artifact",
    "_evaluate_abl_support_and_warnings",
    "_evaluate_functional_vehicle_test",
    "_extract_bound_report_paths",
    "_extract_final_report_paths",
    "_norm_abl_identifier",
    "_normalize_reset_target_key",
    "_partition_reboot_targets",
    "_read_bounded_ta_config",
    "_read_live_ta_bytes",
    "_resolve_existing_ta_workflow_config",
    "_serialize_pre_launch_snapshot",
    "_snapshot_result_dir",
    "_snapshot_result_dir_detailed",
    "_validate_staged_abl_snapshot",
    "_validate_staged_ta_snapshot",
    "_verify_abl_execution_evidence",
]
