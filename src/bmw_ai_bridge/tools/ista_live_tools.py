"""ISTA+ live vehicle test, ABL service procedure session, and TestAutomation workflow tools."""

from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Annotated, Any, Callable

from pydantic import Field

from ..mcp_helpers import (
    MUTATING_VEHICLE_ANN,
    RO_LIVE_ANN,
    classify_test_automation_config,
    err_response,
    is_ediabas_job_mutating,
    json_dumps as _json,
    safe_filename_slug,
    unique_tag,
    validate_test_automation_target_binding,
)
from ..mcp_helpers.ta_classifier import extract_test_automation_result_dir
from ..orchestrator import (
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
    _assert_no_symlink_or_junction,
    _detect_unresolved_execution,
)
from ..presets import (
    ALL_SERVICE_PROCEDURES,
    F48_UKL2_GROUPS,
    F48_UKL2_PRGS,
    UNIVERSAL_SCAN_GROUPS,
    resolve_bmw_platform,
)
from ..safety import (
    OperationRisk,
    _extract_sgbd_stem,
    is_dme_sgbd,
    is_valid_sgbd_name,
)
from ..server_helpers import (
    _fresh_vehicle_ctx,
    _protected_dme_addrs,
    _resolve_live_ctx,
    _resolve_safe_export_path,
)
from .context import ServerContext
from .param_types import (
    AllowDmeFlashParam,
    ComPortParam,
    ConfirmPlanHashParam,
    ConfirmStationaryParam,
    DryRunParam,
    EnetIpParam,
    InterfaceParam,
    RpmParam,
    SeriesHintParam,
    VinParam,
    VoltageParam,
)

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


def _snapshot_result_dir(result_dir: Path, *, max_files: int = 10000) -> dict[str, tuple[int, int]]:
    """Captures a read-only pre-launch file snapshot mapping normalized path -> (mtime_ns, size).

    Never deletes or modifies pre-existing reports in result_dir.
    """
    snap: dict[str, tuple[int, int]] = {}
    if not result_dir.exists() or not result_dir.is_dir():
        return snap
    count = 0
    for root, _dirs, files in os.walk(result_dir, followlinks=False):
        root_p = Path(root)
        for fname in files:
            if count >= max_files:
                return snap
            fp = root_p / fname
            try:
                if fp.is_symlink():
                    continue
                st = fp.stat()
                norm_key = os.path.normcase(str(fp.resolve()))
                snap[norm_key] = (int(st.st_mtime_ns), int(st.st_size))
                count += 1
            except OSError:
                continue
    return snap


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
    pre_snap: dict[str, tuple[int, int]],
    *,
    limit: int = 500,
) -> list[dict[str, Any]]:
    return [
        {"path": norm_p, "mtime_ns": m_ns, "size": sz}
        for norm_p, (m_ns, sz) in sorted(pre_snap.items())[:limit]
    ]


def _enforce_new_ta_report_artifact(
    run_res: dict[str, Any],
    result_dir: Path,
    pre_snap: dict[str, tuple[int, int]],
) -> dict[str, Any]:
    """Fail-closed post-launch C10 check: requires at least one new/modified report artifact in result_dir."""
    if not isinstance(run_res, dict):
        return run_res
    if _detect_unresolved_execution(run_res) is not None or run_res.get("timed_out"):
        return run_res
    if run_res.get("ok") is not True:
        return run_res
    post_snap = _snapshot_result_dir(result_dir)
    new_or_changed = _diff_result_dir_snapshot(pre_snap, post_snap)
    out = dict(run_res)
    if not new_or_changed:
        out["ok"] = False
        out["error_code"] = "ERR_STALE_OR_MISSING_TA_REPORT"
        out["error"] = (
            f"TestAutomation exited with ok=True, but no new or modified report artifact was created in "
            f"'{result_dir}' after launch (pre-existing files: {len(pre_snap)})."
        )
        out["pre_launch_file_count"] = len(pre_snap)
        out["new_report_artifacts"] = []
        return out
    out["new_report_artifacts"] = new_or_changed[:50]
    out["new_report_artifact_count"] = len(new_or_changed)
    return out


def _normalize_reset_target_key(sgbd: str) -> str:
    """Case-insensitive normalized SGBD target key preserving distinction between group names and specific PRGs."""
    return sgbd.strip().rstrip(".").lower()


def register_ista_live_tools(mcp: Any, ctx: ServerContext) -> None:
    cfg = ctx.cfg
    orch = ctx.orch
    arbiter = ctx.arbiter
    safety = ctx.safety
    ista_net = ctx.ista_net
    _ediabas_bus_lease = ctx._ediabas_bus_lease
    wrap_tool_errors = ctx.wrap_tool_errors
    _bounded = ctx._bounded
    _latch_if_unresolved = ctx._latch_if_unresolved
    _allowed_ta_result_roots = ctx._allowed_ta_result_roots
    _infer_vehicle_architecture = ctx._infer_vehicle_architecture
    _probe_live_architecture_with_prg = ctx._probe_live_architecture_with_prg
    _resolve_transport_target = ctx._resolve_transport_target

    @mcp.tool(annotations=RO_LIVE_ANN)
    @wrap_tool_errors
    def ista_vehicle_test(
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        com_port: ComPortParam = "",
        sgbd_list: Annotated[list[str] | None, Field(description="Optional explicit list of SGBDs/groups to scan (not for 'functional').")] = None,
        scan_mode: Annotated[str, Field(description="Scan mode: 'auto', 'groups', 'f48_groups', 'f48_prg', 'eseries', 'motorrad', or 'functional'.")] = "auto",
        series_hint: SeriesHintParam = "",
        include_freeze_frames: Annotated[bool, Field(description="Read DTC freeze-frame environmental data for active faults.")] = False,
        decode_faults: Annotated[bool, Field(description="Decode DTC hex codes against factory .prg fault tables.")] = True,
        compact: Annotated[bool, Field(description="Return compact per-ECU DTC summaries instead of full raw job output.")] = True,
    ) -> str:
        """Universal BMW Group vehicle ECU & fault scan via ISTA's genuine EDIABAS engine (`auto`, `groups`, `eseries`, `motorrad`, `f48_prg`, or `functional`). Covers ALL E/F/G/U/I/MINI/RR/Motorrad ECUs (incl. V8/V12 `g_motor2` & EV `g_sme`/`g_eme`)."""
        mode = scan_mode.lower().strip()
        valid_vt_scan_modes = {"auto", "groups", "f48_groups", "f48_prg", "eseries", "motorrad", "functional"}
        if mode not in valid_vt_scan_modes:
            return err_response("ERR_INVALID_INPUT", f"Unknown scan_mode '{scan_mode}'. Valid: {sorted(valid_vt_scan_modes)}")
        if mode == "functional" and sgbd_list is not None:
            return err_response(
                "ERR_INVALID_INPUT",
                "scan_mode='functional' probes the platform functional PRG and does not accept sgbd_list; omit sgbd_list or use scan_mode='groups'.",
            )
        if sgbd_list is not None:
            cleaned_sgbds = [str(s).strip() for s in sgbd_list if str(s or "").strip()]
            if not cleaned_sgbds:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "sgbd_list cannot be empty; omit sgbd_list to scan default ECU groups.",
                )
            sgbd_list = cleaned_sgbds
        try:
            eff_target, _, _ = _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)
        except ValueError as ve:
            return err_response("ERR_INVALID_INPUT", str(ve))
        _, _, _, eff_ip = _resolve_live_ctx(arbiter, enet_ip=eff_target, interface=interface)
        ctx_now = _fresh_vehicle_ctx(arbiter)
        inferred_arch = _infer_vehicle_architecture(series_hint=series_hint, ctx_prev=ctx_now, interface=interface, target=eff_ip)
        arch = inferred_arch or "BN2020"
        results: list[dict[str, Any]] = []
        dtc_reads_ok = 0
        dtc_reads_failed = 0
        dtc_failed_ecus: list[str] = []
        with _ediabas_bus_lease("ista_operation", "ista_vehicle_test", interface=interface, target_ip=eff_ip):
            probed_func_prg = ""
            if not inferred_arch and mode in ("auto", "functional"):
                arch, probed_func_prg = _probe_live_architecture_with_prg(interface=interface, target=eff_ip, owner="ista_operation")
            if mode == "functional":
                ctx_target_ok = bool(
                    ctx_now
                    and (not eff_ip or not ctx_now.get("target_ip") or str(ctx_now.get("target_ip")).strip().lower() == str(eff_ip).strip().lower())
                    and (not ctx_now.get("interface") or str(ctx_now.get("interface")).strip().upper() == interface.strip().upper())
                )
                eff_ser = (series_hint or (str(ctx_now.get("series") or "") if ctx_target_ok else "")).strip()
                plat_fn = resolve_bmw_platform(eff_ser) if eff_ser else {}
                if plat_fn and plat_fn.get("architecture") != "UNKNOWN" and plat_fn.get("functional_prg") == "":
                    return err_response(
                        "ERR_UNSUPPORTED_OPERATION",
                        f"Series '{plat_fn.get('series') or eff_ser}' (pre-CAS DS2 platform) does not support functional broadcast PRG scanning; use scan_mode='eseries' or scan_mode='groups'.",
                        extra={"series": plat_fn.get("series") or eff_ser, "architecture": plat_fn.get("architecture")},
                    )
                func_prg = str(plat_fn.get("functional_prg") or "") or probed_func_prg or (
                    "e89x" if arch == "BN2000_E_SERIES" else ("x_k001" if arch == "MOTORRAD" else "f01")
                )
                id_res = ista_net.call("ediabas_job", {"sgbd": func_prg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                lt_id = _latch_if_unresolved(id_res, owner="ista_operation", operation=f"vehicle_test_ident_{func_prg}", default_proc="BmwIstaBridge.exe")
                if lt_id is not None:
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        f"ista_vehicle_test aborted on UNKNOWN IDENT_FUNKTIONAL ({func_prg}); bus latched safely.",
                        extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_id.get("persisted")), "unresolved_operation": lt_id, "ident_funktional": id_res},
                    )
                fs_res = ista_net.call("ediabas_job", {"sgbd": func_prg, "job": "FS_LESEN_FUNKTIONAL", "interface": interface, "remote_host": eff_ip})
                lt_fs = _latch_if_unresolved(fs_res, owner="ista_operation", operation=f"vehicle_test_fs_{func_prg}", default_proc="BmwIstaBridge.exe")
                if lt_fs is not None:
                    return err_response(
                        "ERR_EXECUTION_STATE_UNKNOWN",
                        f"ista_vehicle_test aborted on UNKNOWN FS_LESEN_FUNKTIONAL ({func_prg}); bus latched safely.",
                        extra={"execution_state": "UNKNOWN", "bus_latched_unresolved": bool(lt_fs.get("persisted")), "unresolved_operation": lt_fs, "ident_funktional": id_res, "fs_lesen_funktional": fs_res},
                    )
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
                return _bounded({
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
                }, prefix="vehicle_test")

            if sgbd_list:
                targets = list(sgbd_list)
            elif mode == "f48_prg":
                arch = "BN2020"
                targets = list(F48_UKL2_PRGS)
            elif mode == "f48_groups":
                arch = "BN2020"
                targets = list(F48_UKL2_GROUPS)
            elif mode == "eseries":
                arch = "BN2000_E_SERIES"
                targets = list(UNIVERSAL_SCAN_GROUPS["BN2000_E_SERIES"])
            elif mode == "motorrad":
                arch = "MOTORRAD"
                targets = list(UNIVERSAL_SCAN_GROUPS["MOTORRAD"])
            else:
                targets = list(UNIVERSAL_SCAN_GROUPS.get(arch, UNIVERSAL_SCAN_GROUPS["BN2020"]))

            vt_scanner = orch.make_scanner(owner="ista_operation")
            vt_scan = vt_scanner.scan_ecus(
                targets,
                interface=interface,
                remote_host=eff_ip,
                op_prefix="vehicle_test",
                init_first=False,
                run_ident=True,
                read_dtcs=True,
                include_freeze_frames=include_freeze_frames,
                decode_prg_dtcs=decode_faults,
                decode_kb_dtcs=False,
            )
            dtc_reads_ok = vt_scan.dtc_reads_ok
            dtc_reads_failed = vt_scan.dtc_reads_failed
            dtc_failed_ecus = vt_scan.dtc_failed_ecus
            for e in vt_scan.ecus:
                if not e.responding:
                    results.append({"sgbd": e.group, "responding": False, "error": e.extra.get("error", "")})
                    continue
                decoded_dtcs = [
                    {
                        "fault_hex": f["fault_hex"],
                        "ecu_text": f.get("ecu_text", ""),
                        "status": f.get("status", ""),
                        **({"raw_code": f["raw_code"]} if f.get("raw_code") is not None else {}),
                        **({"unparsed_dtc": True} if f.get("unparsed_dtc") else {}),
                        **({"prg_hits": f.get("prg_hits", [])} if decode_faults else {}),
                        **({"prg_lookup_error": f["prg_lookup_error"]} if f.get("prg_lookup_error") else {}),
                        **({"freeze_frame": f.get("freeze_frame")} if include_freeze_frames else {}),
                        **({"freeze_frame_error": f["freeze_frame_error"]} if f.get("freeze_frame_error") else {}),
                        **({"detail_partial": f["detail_partial"]} if include_freeze_frames and "detail_partial" in f else {}),
                        **({"detail_partial_reasons": f["detail_partial_reasons"]} if f.get("detail_partial_reasons") else {}),
                    }
                    for f in e.faults
                ]
                if compact:
                    if e.dtc_read_ok:
                        results.append({"sgbd": e.sgbd, "group": e.group, "responding": True, "dtc_read_ok": True, "fault_count": len(decoded_dtcs), "dtcs": decoded_dtcs})
                    else:
                        results.append({
                            "sgbd": e.sgbd,
                            "group": e.group,
                            "responding": True,
                            "dtc_read_ok": False,
                            "dtc_read_error": e.dtc_read_error or "FS_LESEN failed",
                            "fault_count": None,
                            **({"partial_fault_count": len(decoded_dtcs)} if decoded_dtcs else {}),
                            "dtcs": decoded_dtcs,
                        })
                else:
                    results.append({
                        "sgbd": e.sgbd,
                        "group": e.group,
                        "responding": True,
                        "dtc_read_ok": bool(e.dtc_read_ok),
                        "fault_count": len(decoded_dtcs) if e.dtc_read_ok else None,
                        "ident": e.ident,
                        "faults": e.fs_lesen,
                        "decoded_dtcs": decoded_dtcs,
                    })

        ok_count = sum(1 for r in results if r.get("responding"))
        return _bounded({
            "ok": vt_scan.ok,
            "scan_mode": mode,
            "architecture": arch,
            "ecu_count": len(results),
            "responding_ecus": ok_count,
            "coverage_ratio": vt_scan.coverage_ratio,
            "scan_status": vt_scan.scan_status,
            "partial_scan": vt_scan.partial_scan,
            "dtc_reads_ok": dtc_reads_ok,
            "dtc_reads_failed": dtc_reads_failed,
            "dtc_failed_ecus": dtc_failed_ecus,
            "dtc_scan_complete": vt_scan.dtc_scan_complete,
            **({"partial_detail_frames": vt_scan.partial_detail_frames} if vt_scan.partial_detail_frames else {}),
            **({"warnings": vt_scan.warnings} if vt_scan.warnings else {}),
            "ecus": results,
        }, prefix="vehicle_test")

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ista_abl_session(
        action: Annotated[str, Field(description="Hub action: 'inspect_contract', 'search', 'inspect_abl', 'execute_abl', 'service_procedures', 'run_service_procedure', 'reboot_ecus', 'read_sessions', or 'test_automation'.")] = "inspect_contract",
        abl_name: Annotated[str, Field(description="ABL Testmodule DLL name or search query.")] = "",
        procedure_name: Annotated[str, Field(description="Named EDIABAS service procedure key for 'run_service_procedure'.")] = "",
        test_automation_config_json: Annotated[str, Field(description="Path to TestAutomation SimulationConfig JSON for 'test_automation'.")] = "",
        interaction_responses: Annotated[list[dict[str, str]] | None, Field(description="Dialog responder rules for 'execute_abl' InteractionDataAction.")] = None,
        default_response: Annotated[bool, Field(description="Default boolean answer for unmatched ABL interaction dialogs.")] = False,
        vin: VinParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        voltage_v: VoltageParam = None,
        rpm: RpmParam = None,
        allow_dme_flash: AllowDmeFlashParam = False,
        confirm_vehicle_stationary_pn_brake: ConfirmStationaryParam = False,
        confirm_plan_hash: ConfirmPlanHashParam = "",
        timeout_sec: Annotated[int, Field(description="Maximum execution timeout in seconds.")] = 360,
        ecu_sgbds: Annotated[list[str] | None, Field(description="Target ECU SGBD list (or ['ALL']) for 'reboot_ecus'.")] = None,
        dry_run: DryRunParam = True,
    ) -> str:
        """Full ISTA+ Operations, ABL Inspection & Execution hub: `inspect_contract`, `search`, `inspect_abl` (offline deep CLR/IL inspection of any of 23,437 ABL Testmodule DLLs: methods, SGBDs, EDIABAS jobs & args), `execute_abl` (BMW `TestAutomation.exe` workflow builder/runner with `InteractionDataAction` + `SearchAction` + `GenerateReportAction`, SafetyGate, explicit unsupported reporting when direct ABL execution is unavailable, and positive report proof required for `abl_executed=True`), `service_procedures`, `run_service_procedure` (59 verified direct EDIABAS procedures), `reboot_ecus` (guarded `STEUERGERAETE_RESET` on one, many, or `['ALL']` ECUs with automatic DME/DDE protection), `read_sessions`, or `test_automation`."""
        act = action.lower().strip()
        if act not in _VALID_ABL_SESSION_ACTIONS:
            return err_response("ERR_INVALID_INPUT", f"Unknown action '{action}'. Valid: {sorted(_VALID_ABL_SESSION_ACTIONS)}")

        if act == "reboot_ecus":
            raw_targets = [str(x).strip() for x in (ecu_sgbds or []) if str(x).strip()]
            if not raw_targets:
                return err_response(
                    "ERR_INVALID_INPUT",
                    "ecu_sgbds is required for action='reboot_ecus' (pass e.g. ['bdc'], ['bdc', 'entrynav'], or ['ALL']).",
                )
            eff_vin_rb, _, _, eff_ip_rb = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            ctx_prev_rb = _fresh_vehicle_ctx(arbiter, eff_vin_rb)
            is_all_reboot = any(t.upper() == "ALL" for t in raw_targets)
            if is_all_reboot:
                arch_rb = _infer_vehicle_architecture(vin_hint=eff_vin_rb, ctx_prev=ctx_prev_rb, interface=interface, target=eff_ip_rb) or "BN2020"
                cand_sgbds = list(UNIVERSAL_SCAN_GROUPS.get(arch_rb, UNIVERSAL_SCAN_GROUPS["BN2020"]))
            else:
                invalid_rb = [sg for sg in raw_targets if not is_valid_sgbd_name(sg)]
                if invalid_rb:
                    return err_response(
                        "ERR_INVALID_INPUT",
                        f"Invalid SGBD name(s) in ecu_sgbds: {invalid_rb} (expected ASCII [A-Za-z0-9_.-]).",
                    )
                cand_sgbds = raw_targets

            disc_rb = ctx_prev_rb.get("discovered_ecus") or {}
            dyn_dme_rb = {
                _extract_sgbd_stem(str(disc_rb.get(k) or ""))
                for k in ("g_motor", "g_motor2", "d_motor", "d_motor2", "g_mrmot", "d_mrmot", "g_re_dme", "d_0012", "d_0013")
                if disc_rb.get(k)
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
            if not target_sgbds:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"All requested reboot targets ({cand_sgbds}) are protected DME/DDE SGBDs; pass allow_dme_flash=True to explicitly authorize engine ECU reset.",
                    extra={"blocked_by_safety": True, "excluded_dme_sgbds": excluded_dme_sgbds},
                )
            # Defer central gateway ECUs (BDC/BCP/FEM/CAS/ZGW/ZGM/JBBFE incl. .prg/.grp suffixes) to the END of reboot list
            # so resetting the gateway does NOT cut ENET/DoIP/D-CAN routing for all subsequent ECUs!
            _gw_reboot_exact = {
                "g_cas", "g_zgw", "d_zgm", "d_cas", "g_mrzgw", "g_jbbfe", "d_jbbfe",
                "bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe",
            }
            _gw_reboot_prefixes = ("bdc", "bcp", "fem", "zgw", "zgm", "cas", "jbbfe", "g_jbbfe", "d_jbbfe")

            def _is_gw_reboot(sg_name: str) -> bool:
                st = _extract_sgbd_stem(sg_name)
                return st in _gw_reboot_exact or st.startswith(_gw_reboot_prefixes)

            non_gw_sgbds = [sg for sg in target_sgbds if not _is_gw_reboot(sg)]
            gw_sgbds = [sg for sg in target_sgbds if _is_gw_reboot(sg)]
            target_sgbds = non_gw_sgbds + gw_sgbds

            def _reboot_dry(_ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                return {
                    "ok": True,
                    "action": "reboot_ecus",
                    "reboot_all_mode": is_all_reboot,
                    "target_sgbds": target_sgbds,
                    "excluded_dme_sgbds": excluded_dme_sgbds,
                    "job": "STEUERGERAETE_RESET",
                }

            def _reboot_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                init_r = ista_net.call("ediabas_init", {"interface": ctx.interface, "remote_host": ctx.enet_ip})
                unres_init = _detect_unresolved_execution(init_r)
                if unres_init is not None:
                    return {
                        "ok": False,
                        "action": "reboot_ecus",
                        "execution_state": "UNKNOWN",
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "process_left_running": bool(unres_init.get("process_left_running")),
                        "pid": unres_init.get("pid"),
                        "process_name": unres_init.get("process_name") or "BmwIstaBridge.exe",
                        "error": str(unres_init.get("error") or "EDIABAS init returned UNKNOWN/process_left_running; bus latched safely."),
                        "init": init_r,
                    }
                if not init_r.get("ok"):
                    return {"ok": False, "error_code": "ERR_EDIABAS_FAULT", "error": f"EDIABAS init failed: {init_r.get('error_text')}", "init": init_r}
                results_rb: list[dict[str, Any]] = []
                ok_cnt = 0
                fail_cnt = 0
                for sg in target_sgbds:
                    if is_all_reboot:
                        # Only reset actually fitted/responding ECUs when rebooting ALL
                        id_r = ista_net.call("ediabas_job", {"sgbd": sg, "job": "IDENT", "interface": ctx.interface, "remote_host": ctx.enet_ip})
                        unres_id = _detect_unresolved_execution(id_r)
                        if unres_id is not None:
                            results_rb.append({"sgbd": sg, "ok": False, "execution_state": "UNKNOWN", "error": unres_id.get("error_text") or unres_id.get("error")})
                            return {
                                "ok": False,
                                "action": "reboot_ecus",
                                "execution_state": "UNKNOWN",
                                "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                                "process_left_running": bool(unres_id.get("process_left_running")),
                                "pid": unres_id.get("pid"),
                                "process_name": unres_id.get("process_name") or "BmwIstaBridge.exe",
                                "error": f"IDENT on '{sg}' returned UNKNOWN/process_left_running; aborted remaining ECU reboots.",
                                "rebooted_ok": ok_cnt,
                                "rebooted_failed": fail_cnt + 1,
                                "excluded_dme_sgbds": excluded_dme_sgbds,
                                "results": results_rb,
                            }
                        if not id_r.get("ok"):
                            results_rb.append({"sgbd": sg, "skipped": True, "reason": "not_responding_to_ident"})
                            continue
                    r_rst = ista_net.call(
                        "ediabas_job",
                        {"sgbd": sg, "job": "STEUERGERAETE_RESET", "args": "", "interface": ctx.interface, "remote_host": ctx.enet_ip, "timeout_ms": 30000},
                        timeout_s=45.0,
                        authorize_write=True,
                        allow_dme_write=grant.allow_dme_write,
                        plan_hash=grant.plan_hash,
                    )
                    unres_rst = _detect_unresolved_execution(r_rst)
                    if unres_rst is not None or r_rst.get("timed_out"):
                        fail_cnt += 1
                        results_rb.append({
                            "sgbd": sg,
                            "ok": False,
                            "execution_state": "UNKNOWN",
                            "timed_out": bool(r_rst.get("timed_out")),
                            "process_left_running": bool(r_rst.get("process_left_running")),
                            "error": r_rst.get("error_text") or r_rst.get("error"),
                        })
                        return {
                            "ok": False,
                            "action": "reboot_ecus",
                            "execution_state": "UNKNOWN",
                            "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                            "timed_out": bool(r_rst.get("timed_out")),
                            "process_left_running": bool(r_rst.get("process_left_running") or (unres_rst and unres_rst.get("process_left_running"))),
                            "pid": r_rst.get("pid") or (unres_rst.get("pid") if unres_rst else None),
                            "process_name": r_rst.get("process_name") or (unres_rst.get("process_name") if unres_rst else "BmwIstaBridge.exe"),
                            "error": f"STEUERGERAETE_RESET on '{sg}' ended in UNKNOWN state; aborted remaining ECU reboots.",
                            "rebooted_ok": ok_cnt,
                            "rebooted_failed": fail_cnt,
                            "excluded_dme_sgbds": excluded_dme_sgbds,
                            "results": results_rb,
                        }
                    if r_rst.get("ok"):
                        ok_cnt += 1
                    else:
                        fail_cnt += 1
                    results_rb.append({"sgbd": sg, "ok": bool(r_rst.get("ok")), "job_status": r_rst.get("job_status"), "error": r_rst.get("error_text") or r_rst.get("error")})
                return {
                    "ok": (ok_cnt > 0 and fail_cnt == 0),
                    "action": "reboot_ecus",
                    "rebooted_ok": ok_cnt,
                    "rebooted_failed": fail_cnt,
                    "excluded_dme_sgbds": excluded_dme_sgbds,
                    "results": results_rb,
                }

            rb_spec = GuardedPlanSpec(
                audit_event="ista_reboot_ecus",
                op="reboot_ecus",
                risk="service_actuation",
                bus_owner="ediabas",
                bus_operation="ediabas_reboot_ecus",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                target_sgbd=target_sgbds[0],
                target_sgbds=list(target_sgbds),
                target_job="STEUERGERAETE_RESET",
                target_ecus_hex=(["0x12"] if any(is_dme_sgbd(s) for s in target_sgbds) else []),
                allow_dme_flash=allow_dme_flash,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                require_rpm=True,
                extra_plan_fields={"target_sgbds": target_sgbds, "excluded_dme_sgbds": excluded_dme_sgbds, "reboot_all_mode": is_all_reboot},
                blocked_message="SafetyGate blocked ECU reboot.",
            )
            return _bounded(
                orch.execute_guarded(
                    rb_spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_reboot_dry,
                    live_fn=_reboot_live,
                ),
                prefix="reboot_ecus",
            )

        if act == "inspect_contract":
            return _json(ista_net.call("ista_op_inspect"))
        if act == "read_sessions":
            return _bounded(ista_net.call("ista_read_sessions", {"limit": 15, "tail_lines": 40}), prefix="ista_sessions")
        if act == "service_procedures":
            return _json({"ok": True, "count": len(ALL_SERVICE_PROCEDURES), "procedures": ALL_SERVICE_PROCEDURES})
        if act == "inspect_abl":
            if not abl_name.strip():
                return err_response("ERR_INVALID_INPUT", "abl_name is required for action='inspect_abl'")
            return _bounded(ista_net.call("abl_inspect", {"abl_name": abl_name.strip()}), prefix=f"abl_inspect_{safe_filename_slug(abl_name)}")
        if act == "execute_abl":
            clean_abl = abl_name.strip()
            if not clean_abl:
                return err_response("ERR_INVALID_INPUT", "abl_name is required for action='execute_abl'")
            insp = ista_net.call("abl_inspect", {"abl_name": clean_abl})
            if not insp.get("ok"):
                return err_response("ERR_FILE_NOT_FOUND", str(insp.get("error") or f"ABL Testmodule not found: {clean_abl}"))

            abl_real_name = str(insp.get("abl_name") or clean_abl)
            abl_slug = safe_filename_slug(clean_abl)
            eff_timeout = max(30, min(int(timeout_sec), 3600))
            ref_sgbds = [str(s) for s in (insp.get("referenced_sgbds") or []) if str(s).strip()]
            dme_ref_sgbds = [s for s in ref_sgbds if is_dme_sgbd(s)]
            abl_name_hints_dme = bool(re.search(r"(?:^|_)(?:DME|DDE|EDME|RDME|MRBMS|MOTOR|MEVD|MEV|MED|MSV|MSD|MSS|MD1|MG1|BMS)[A-Z0-9]*(?:_|$)", abl_real_name.upper()))
            if test_automation_config_json.strip():
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    "Custom test_automation_config_json is NOT accepted in action='execute_abl' (prevents SearchAction/Pattern "
                    "swap bypassing ABL inspection). Use action='test_automation' for custom SimulationConfig JSON files.",
                    extra={"blocked_by_safety": True},
                )
            abl_target_sgbd = dme_ref_sgbds[0] if dme_ref_sgbds else ("g_motor" if abl_name_hints_dme else "")
            abl_dll_path = str(insp.get("dll_path") or "")
            eff_vin_abl, _, _, eff_ip_abl = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)

            # Deterministic base key per ABL inputs + unique per-attempt tag bound to plan_hash (C10)
            det_key = hashlib.sha256(
                json.dumps(
                    {
                        "abl": abl_real_name,
                        "vin": eff_vin_abl,
                        "interface": interface.strip().upper(),
                        "enet_ip": eff_ip_abl,
                        "interaction_responses": interaction_responses or [],
                        "default_response": bool(default_response),
                    },
                    sort_keys=True,
                ).encode("utf-8")
            ).hexdigest()[:12]

            built: dict[str, Any] = {}
            if dry_run:
                attempt_tag = unique_tag()
                cfg_out_path = cfg.paths.exports_dir / f"abl_ta_{abl_slug}_{det_key}_{attempt_tag}.json"
                res_dir_path = str(cfg.paths.exports_dir / f"abl_result_{abl_slug}_{det_key}_{attempt_tag}")
                built = ista_net.call("ista_build_ta_config", {
                    "workflow": "execute_abl",
                    "abl_name": abl_real_name,
                    "vin": eff_vin_abl,
                    "interface": interface.strip().upper(),
                    "enet_ip": eff_ip_abl,
                    "out_config_path": str(cfg_out_path),
                    "result_dir": res_dir_path,
                    "interaction_responses": interaction_responses or [],
                    "default_response": bool(default_response),
                })
                if not built.get("ok"):
                    return err_response("ERR_DRY_RUN_FAILED", str(built.get("error") or "Failed to build ABL TestAutomation config"))
                cfg_out_path = Path(str(built.get("config_path") or cfg_out_path))
            else:
                supplied_ph = (confirm_plan_hash or "").strip().lower()
                attempt_tag = ""
                planned_cfg_str = ""
                planned_res_str = ""
                if supplied_ph:
                    with safety._plan_lock:
                        rec_abl = safety._plans.get(supplied_ph)
                        if rec_abl is not None and rec_abl.op == "execute_abl":
                            rec_params = (rec_abl.payload or {}).get("params") or {}
                            attempt_tag = str(rec_params.get("attempt_tag") or "").strip()
                            planned_cfg_str = str(rec_params.get("reserved_config_path") or "").strip()
                            planned_res_str = str(rec_params.get("reserved_result_dir") or "").strip()
                if not supplied_ph or not attempt_tag or not planned_cfg_str or not planned_res_str:
                    return err_response(
                        "ERR_PLAN_HASH_MISMATCH",
                        "Missing or unrecognized confirm_plan_hash for execute_abl. Run execute_abl with dry_run=True first and pass the returned plan_hash.",
                        extra={"blocked_by_safety": True},
                    )
                cfg_out_path = Path(planned_cfg_str)
                res_dir_path = planned_res_str
                try:
                    _assert_no_symlink_or_junction(cfg_out_path, "ta_config")
                except OSError as exc:
                    return err_response("ERR_SAFETY_BLOCKED", str(exc), extra={"blocked_by_safety": True})
                if not cfg_out_path.exists():
                    return err_response(
                        "ERR_PLAN_HASH_MISMATCH",
                        f"ABL TestAutomation config '{cfg_out_path.name}' from dry-run does not exist. Run execute_abl with dry_run=True first.",
                        extra={"blocked_by_safety": True},
                    )

            try:
                _assert_no_symlink_or_junction(cfg_out_path, "ta_config")
                abl_cfg_bytes = _read_bounded_ta_config(cfg_out_path)
            except ValueError as exc:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    str(exc),
                    extra={"blocked_by_safety": True, "plan_registered": False},
                )
            except OSError as exc:
                return err_response(
                    "ERR_FILE_NOT_FOUND",
                    f"Unreadable ABL TestAutomation config '{cfg_out_path}': {exc}",
                    extra={"plan_registered": False},
                )

            t_risk, _, t_actions = classify_test_automation_config(cfg_out_path, config_bytes=abl_cfg_bytes)
            # Escalate risk fail-closed: combine TestAutomation classifier + ABL name/job coding/flash hints
            _risk_rank: dict[str, int] = {
                "read": 0, "clear_faults": 1, "service_actuation": 2,
                "coding": 3, "fsc": 4, "flash": 5, "security_lifecycle": 6,
            }
            eff_abl_risk: OperationRisk = "service_actuation"
            if _risk_rank.get(t_risk, 5) > _risk_rank[eff_abl_risk]:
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
                if _risk_rank["security_lifecycle"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "security_lifecycle"
            if any(k in abl_upper or k in ref_jobs_upper for k in ("FLASH", "PROGRAMMIER", "PROGRAMMING", "TAL_EXEC", "BTLD", "SWFL")):
                if _risk_rank["flash"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "flash"
            if any(k in abl_upper or k in ref_jobs_upper for k in ("FSC", "SWT")):
                if _risk_rank["fsc"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "fsc"
            if any(k in abl_upper or k in ref_jobs_upper for k in ("CODIER", "CODING", "CAFD", "FA_SCHREIBEN")):
                if _risk_rank["coding"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "coding"
            abl_jobs_truncated = bool(insp.get("referenced_ediabas_jobs_truncated"))
            if abl_jobs_truncated:
                if _risk_rank["security_lifecycle"] > _risk_rank[eff_abl_risk]:
                    eff_abl_risk = "security_lifecycle"

            actual_abl_res_dir = extract_test_automation_result_dir(abl_cfg_bytes)
            if not actual_abl_res_dir:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"Mutating ABL TestAutomation config '{cfg_out_path.name}' must declare a non-empty root 'TestAutomationResult' directory before plan registration or execution.",
                    extra={
                        "blocked_by_safety": True,
                        "risk": eff_abl_risk,
                        "classified_risk": eff_abl_risk,
                        "detected_actions": t_actions,
                        "plan_registered": False,
                    },
                )
            try:
                _assert_no_symlink_or_junction(Path(actual_abl_res_dir), "TestAutomationResult")
            except OSError as exc:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    str(exc),
                    extra={"blocked_by_safety": True, "risk": eff_abl_risk, "plan_registered": False},
                )
            if not dry_run and Path(actual_abl_res_dir).resolve() != Path(res_dir_path).resolve():
                return err_response(
                    "ERR_PLAN_HASH_MISMATCH",
                    f"ABL TestAutomation config TestAutomationResult '{actual_abl_res_dir}' does not match planned reserved directory '{res_dir_path}'.",
                    extra={"blocked_by_safety": True, "risk": eff_abl_risk, "plan_registered": False},
                )
            res_dir_path = actual_abl_res_dir

            _ta_allowed_roots = (
                cfg.paths.exports_dir,
                Path(tempfile.gettempdir()),
                cfg.paths.ista_home / "Temp",
                cfg.paths.ista_home / "Logs",
                cfg.paths.ista_release_bin / "TestAutomationResult",
            )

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

            def _abl_dry(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_out_path,
                    expected_ip=ctx.enet_ip,
                    expected_vin=ctx.vin,
                    expected_interface=ctx.interface,
                    config_bytes=abl_cfg_bytes,
                    allowed_result_roots=_ta_allowed_roots,
                    is_mutating=True,
                    require_full_vin=True,
                    require_result_dir=True,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                base_preview: dict[str, Any] = {
                    "abl_name": abl_real_name,
                    "supported": abl_direct_supported,
                    "abl_direct_execution_supported": abl_direct_supported,
                    "supports_search_action": ta_supports_search,
                    "abl_executed": False,
                    "classified_risk": eff_abl_risk,
                    "detected_actions": t_actions,
                    "dme_referenced_sgbds": dme_ref_sgbds,
                    "abl_inspection": {
                        "referenced_sgbds": ref_sgbds,
                        "referenced_ediabas_jobs": insp.get("referenced_ediabas_jobs", [])[:30],
                        "interaction_hints": insp.get("interaction_hints", [])[:15],
                    },
                    "config_path": str(cfg_out_path),
                    "result_dir": res_dir_path,
                    "attempt_tag": attempt_tag,
                    **({"limitation": limitation_msg} if limitation_msg else {}),
                    **({"warnings": preview_warnings} if preview_warnings else {}),
                }
                if not abl_direct_supported:
                    if not getattr(pf, "passed", True):
                        return {"ok": False, **base_preview}
                    return {
                        "ok": False,
                        "error_code": "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED",
                        "error": limitation_msg or f"Installed ISTA TestAutomation does not support direct execution of ABL '{abl_real_name}'.",
                        **base_preview,
                    }
                Path(res_dir_path).mkdir(parents=True, exist_ok=True)
                dry_exec = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_out_path), "dry_run": True, "timeout_sec": eff_timeout})
                return {"ok": bool(dry_exec.get("ok")), **base_preview, "execution": dry_exec}

            def _abl_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                exp_abl_sha = str((grant.artifact_hashes.get("ta_config") or {}).get("sha256") or "").strip().lower()
                snap_cfg = Path(grant.verified_snapshots.get("ta_config", str(cfg_out_path)))
                snap_cfg_bytes, read_err = _read_live_ta_bytes(snap_cfg, "staged ABL TestAutomation config")
                if read_err is not None or snap_cfg_bytes is None:
                    return read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
                if exp_abl_sha and hashlib.sha256(snap_cfg_bytes).hexdigest() != exp_abl_sha:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": f"Staged ABL TestAutomation snapshot '{snap_cfg.name}' hash mismatch; refusing execution."}
                _, _, snap_actions = classify_test_automation_config(snap_cfg, config_bytes=snap_cfg_bytes)
                if not any(a.lower() == "searchaction" or ("abl" in a.lower()) or a.lower() in ("executetestmoduleaction", "runtestmoduleaction") for a in snap_actions):
                    return {"ok": False, "supported": False, "abl_direct_execution_supported": False, "abl_executed": False, "error_code": "ERR_ABL_DIRECT_EXECUTION_UNSUPPORTED", "error": f"Staged TestAutomation config lacks direct ABL execution and SearchAction for '{abl_real_name}'.", "abl_name": abl_real_name}
                snap_res_dir = extract_test_automation_result_dir(snap_cfg_bytes)
                if not snap_res_dir:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Staged ABL TestAutomation config '{snap_cfg.name}' is missing 'TestAutomationResult'; refusing execution."}
                try:
                    _assert_no_symlink_or_junction(Path(snap_res_dir), "TestAutomationResult")
                except OSError as exc:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": str(exc)}
                if Path(snap_res_dir).resolve() != Path(res_dir_path).resolve():
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": f"Staged ABL TestAutomationResult '{snap_res_dir}' does not match planned reserved directory '{res_dir_path}'."}
                ta_bind_err = validate_test_automation_target_binding(
                    snap_cfg, expected_ip=ctx.enet_ip, expected_vin=ctx.vin, expected_interface=ctx.interface,
                    config_bytes=snap_cfg_bytes, allowed_result_roots=_ta_allowed_roots,
                    is_mutating=True, require_full_vin=True, require_result_dir=True,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                pre_snap = _snapshot_result_dir(Path(snap_res_dir))
                if hasattr(ista_net, "release_enet_session"):
                    try:
                        ista_net.release_enet_session()
                    except Exception:
                        pass
                run_res = ista_net.call(
                    "ista_test_automation",
                    {"config_json_path": str(snap_cfg), "dry_run": False, "timeout_sec": eff_timeout, "pre_launch_snapshot": _serialize_pre_launch_snapshot(pre_snap)},
                    timeout_s=float(max(60, eff_timeout + 30)),
                    authorize_write=True, allow_mutating_ta=grant.allow_mutating_ta,
                    plan_hash=grant.plan_hash, expected_config_sha256=exp_abl_sha,
                )
                run_res = _enforce_new_ta_report_artifact(run_res, Path(snap_res_dir), pre_snap)
                out_live: dict[str, Any] = {
                    "ok": False, "abl_executed": False, "abl_name": abl_real_name,
                    "classified_risk": eff_abl_risk, "detected_actions": t_actions,
                    "config_path": str(cfg_out_path), "result_dir": snap_res_dir, "attempt_tag": attempt_tag, "execution": run_res,
                }
                if _detect_unresolved_execution(run_res) is not None or run_res.get("timed_out"):
                    return out_live
                if run_res.get("ok") is True:
                    proof = _verify_abl_execution_evidence(run_res, abl_real_name)
                    out_live["abl_execution_proof"] = proof
                    if proof.get("abl_executed") is True:
                        out_live["ok"] = True
                        out_live["abl_executed"] = True
                    else:
                        out_live["error_code"] = "ERR_ABL_EXECUTION_UNPROVEN"
                        out_live["error"] = str(proof.get("reason") or f"Execution of ABL '{abl_real_name}' was not proven by parsed report.")
                else:
                    if run_res.get("error_code"):
                        out_live["error_code"] = run_res["error_code"]
                    if run_res.get("error"):
                        out_live["error"] = run_res["error"]
                return out_live

            abl_artifacts: dict[str, str] = {"ta_config": str(cfg_out_path)}
            if abl_dll_path and Path(abl_dll_path).exists():
                abl_artifacts["abl_dll"] = abl_dll_path

            abl_ref_jobs = [str(j).strip() for j in (insp.get("referenced_ediabas_jobs") or []) if str(j).strip()]
            abl_dme_refs = list(insp.get("dme_referenced_sgbds") or [])
            abl_sgbds_truncated = bool(insp.get("referenced_sgbds_truncated"))
            abl_dme_protected = (
                eff_abl_risk in ("coding", "fsc", "flash", "security_lifecycle")
                or bool(abl_dme_refs)
                or abl_sgbds_truncated
                or abl_jobs_truncated
            )
            spec = GuardedPlanSpec(
                audit_event="ista_execute_abl",
                op="execute_abl",
                risk=eff_abl_risk,
                bus_owner="ista_operation",
                bus_operation=f"abl_exec_{abl_slug}",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                target_sgbd=abl_target_sgbd,
                target_sgbds=list(dict.fromkeys(list(ref_sgbds) + abl_dme_refs)),
                target_job=abl_real_name,
                target_jobs=abl_ref_jobs,
                # Fail-closed DME/DDE protection whenever risk is coding/flash, any DME SGBD is referenced (pre-truncation), or SGBD list was truncated (RT-7)
                target_ecus_hex=_protected_dme_addrs(cfg) if abl_dme_protected else [],
                allow_dme_flash=allow_dme_flash,
                allow_mutating_ta=True,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths=abl_artifacts,
                extra_plan_fields={
                    "abl_name": abl_real_name,
                    "interaction_responses": interaction_responses or [],
                    "default_response": bool(default_response),
                    "timeout_sec": eff_timeout,
                    "attempt_tag": attempt_tag,
                    "reserved_result_dir": res_dir_path,
                    "reserved_config_path": str(cfg_out_path),
                },
                blocked_message=f"SafetyGate blocked ABL execution '{clean_abl}' (risk={eff_abl_risk}).",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_abl_dry,
                    live_fn=_abl_live,
                ),
                prefix=f"abl_{'dry' if dry_run else 'run'}_{abl_slug}",
            )

        if act == "test_automation":
            if not test_automation_config_json:
                return err_response("ERR_FILE_NOT_FOUND", f"test_automation_config_json not found: {test_automation_config_json}")
            cfg_p = Path(test_automation_config_json)
            try:
                _assert_no_symlink_or_junction(cfg_p, "test_automation_config_json")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            if not cfg_p.exists():
                return err_response("ERR_FILE_NOT_FOUND", f"test_automation_config_json not found: {test_automation_config_json}")

            eff_ta_timeout = max(30, min(int(timeout_sec), 7200))
            try:
                initial_cfg_bytes = _read_bounded_ta_config(cfg_p)
            except ValueError as exc:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    str(exc),
                    extra={"blocked_by_safety": True, "plan_registered": False},
                )
            except OSError as exc:
                return err_response("ERR_FILE_NOT_FOUND", f"Unreadable test_automation_config_json '{cfg_p}': {exc}")
            initial_cfg_sha = hashlib.sha256(initial_cfg_bytes).hexdigest()
            ta_risk, contains_measure_exec, ta_actions = classify_test_automation_config(cfg_p, config_bytes=initial_cfg_bytes)
            initial_res_dir = extract_test_automation_result_dir(initial_cfg_bytes)
            if ta_risk == "read":
                eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_p, expected_ip=eff_ip, expected_vin=eff_vin, expected_interface=interface,
                    config_bytes=initial_cfg_bytes,
                    allowed_result_roots=_allowed_ta_result_roots(),
                    is_mutating=False,
                    require_full_vin=False,
                    require_result_dir=False,
                )
                if ta_bind_err:
                    return err_response("ERR_SAFETY_BLOCKED", ta_bind_err, extra={"blocked_by_safety": True})
                if dry_run:
                    res = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_ta_timeout})
                    res["classified_risk"] = ta_risk
                    res["detected_actions"] = ta_actions
                    return _json(res)
                with arbiter.acquire("ista_operation", "ista_test_automation", interface=interface, target_ip=eff_ip, vin=eff_vin):
                    if hasattr(ista_net, "release_enet_session"):
                        try:
                            ista_net.release_enet_session()
                        except Exception:
                            pass
                    ro_params: dict[str, Any] = {"config_json_path": str(cfg_p), "dry_run": False, "timeout_sec": eff_ta_timeout}
                    if initial_res_dir:
                        ro_params["pre_launch_snapshot"] = _serialize_pre_launch_snapshot(_snapshot_result_dir(Path(initial_res_dir)))
                    res = ista_net.call(
                        "ista_test_automation",
                        ro_params,
                        timeout_s=float(max(60, eff_ta_timeout + 30)),
                        expected_config_sha256=initial_cfg_sha,
                    )
                    lt_ta = _latch_if_unresolved(
                        res,
                        owner="ista_operation",
                        operation="ista_test_automation",
                        default_proc="TestAutomation.exe",
                        vin_hint=eff_vin,
                    )
                if lt_ta is not None:
                    res["ok"] = False
                    res["execution_state"] = "UNKNOWN"
                    res["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                    res["bus_latched_unresolved"] = bool(lt_ta.get("persisted"))
                    res["unresolved_operation"] = lt_ta
                res["classified_risk"] = ta_risk
                res["detected_actions"] = ta_actions
                safety.write_audit("ista_test_automation", {"config": str(cfg_p), "risk": ta_risk, "dry_run": False, "ok": res.get("ok")})
                return _bounded(res, prefix="test_automation")

            if not initial_res_dir:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    f"Mutating TestAutomation config '{cfg_p.name}' must declare a valid non-empty root 'TestAutomationResult' directory before plan registration or execution.",
                    extra={
                        "blocked_by_safety": True,
                        "risk": ta_risk,
                        "classified_risk": ta_risk,
                        "detected_actions": ta_actions,
                        "plan_registered": False,
                    },
                )
            try:
                _assert_no_symlink_or_junction(Path(initial_res_dir), "TestAutomationResult")
            except OSError as exc:
                return err_response(
                    "ERR_SAFETY_BLOCKED",
                    str(exc),
                    extra={
                        "blocked_by_safety": True,
                        "risk": ta_risk,
                        "classified_risk": ta_risk,
                        "detected_actions": ta_actions,
                        "plan_registered": False,
                    },
                )

            def _ta_dry(ctx: ResolvedExecutionContext, _pf: Any) -> dict[str, Any]:
                ta_bind_err = validate_test_automation_target_binding(
                    cfg_p, expected_ip=ctx.enet_ip, expected_vin=ctx.vin, expected_interface=ctx.interface,
                    config_bytes=initial_cfg_bytes,
                    allowed_result_roots=_allowed_ta_result_roots(),
                    is_mutating=True,
                    require_full_vin=True,
                    require_result_dir=True,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                r = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_ta_timeout})
                r["classified_risk"] = ta_risk
                r["detected_actions"] = ta_actions
                r["result_dir"] = initial_res_dir
                return r

            def _ta_live(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
                expected_cfg_sha = str((grant.artifact_hashes.get("ta_config") or {}).get("sha256") or "").strip().lower()
                if not expected_cfg_sha:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": "Approved plan is missing bound SHA-256 for ta_config; refusing TestAutomation execution."}
                snap_ta_cfg = Path(grant.verified_snapshots.get("ta_config", str(cfg_p)))
                # First verify original cfg_p was not tampered on disk after plan approval; then execute immutable snap_ta_cfg
                live_cfg_bytes, live_read_err = _read_live_ta_bytes(cfg_p, "TestAutomation config during live execution")
                if live_read_err is not None or live_cfg_bytes is None:
                    return live_read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
                live_cfg_sha = hashlib.sha256(live_cfg_bytes).hexdigest()
                if live_cfg_sha != expected_cfg_sha:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": f"TestAutomation config '{cfg_p.name}' was modified on disk after plan approval (expected sha256={expected_cfg_sha[:12]}..., got {live_cfg_sha[:12]}...); refusing execution."}
                snap_cfg_bytes, snap_read_err = _read_live_ta_bytes(snap_ta_cfg, "staged TestAutomation config during live execution")
                if snap_read_err is not None or snap_cfg_bytes is None:
                    return snap_read_err or {"ok": False, "error_code": "ERR_FILE_NOT_FOUND"}
                if hashlib.sha256(snap_cfg_bytes).hexdigest() != expected_cfg_sha:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": f"Staged TestAutomation snapshot '{snap_ta_cfg.name}' hash mismatch; refusing execution."}
                live_risk, _, live_actions = classify_test_automation_config(snap_ta_cfg, config_bytes=snap_cfg_bytes)
                if live_risk != ta_risk:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_PLAN_HASH_MISMATCH", "error": f"TestAutomation config risk changed from '{ta_risk}' to '{live_risk}' after plan approval; refusing execution.", "detected_actions": live_actions}
                snap_res_dir = extract_test_automation_result_dir(snap_cfg_bytes)
                if not snap_res_dir:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": f"Staged TestAutomation config '{snap_ta_cfg.name}' is missing 'TestAutomationResult'; refusing execution."}
                try:
                    _assert_no_symlink_or_junction(Path(snap_res_dir), "TestAutomationResult")
                except OSError as exc:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": str(exc)}
                ta_bind_err = validate_test_automation_target_binding(
                    snap_ta_cfg, expected_ip=ctx.enet_ip, expected_vin=ctx.vin, expected_interface=ctx.interface,
                    config_bytes=snap_cfg_bytes, allowed_result_roots=_allowed_ta_result_roots(),
                    is_mutating=True, require_full_vin=True, require_result_dir=True,
                )
                if ta_bind_err:
                    return {"ok": False, "blocked_by_safety": True, "error_code": "ERR_SAFETY_BLOCKED", "error": ta_bind_err}
                pre_snap = _snapshot_result_dir(Path(snap_res_dir))
                ta_fresh_chk = orch.make_freshness_checker(spec, ctx)
                stale_pre_ta = ta_fresh_chk()
                if stale_pre_ta is not None:
                    return {**stale_pre_ta, "classified_risk": live_risk, "detected_actions": live_actions, "result_dir": snap_res_dir}
                ta_call_kw: dict[str, Any] = {
                    "timeout_s": float(max(60, eff_ta_timeout + 30)),
                    "authorize_write": True, "allow_mutating_ta": grant.allow_mutating_ta,
                    "plan_hash": grant.plan_hash, "expected_config_sha256": expected_cfg_sha,
                }
                try:
                    sig_ta = inspect.signature(ista_net.call)
                    if "assert_fresh" in sig_ta.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_ta.parameters.values()):
                        ta_call_kw["assert_fresh"] = ta_fresh_chk
                except (TypeError, ValueError):
                    pass
                r = ista_net.call(
                    "ista_test_automation",
                    {"config_json_path": str(snap_ta_cfg), "dry_run": False, "timeout_sec": eff_ta_timeout, "pre_launch_snapshot": _serialize_pre_launch_snapshot(pre_snap)},
                    **ta_call_kw,
                )
                if isinstance(r, dict) and r.get("error_code") == "ERR_TELEMETRY_STALE":
                    return {**r, "classified_risk": live_risk, "detected_actions": live_actions, "result_dir": snap_res_dir}
                r = _enforce_new_ta_report_artifact(r, Path(snap_res_dir), pre_snap)
                r["classified_risk"] = live_risk
                r["detected_actions"] = live_actions
                r["result_dir"] = snap_res_dir
                return r

            spec = GuardedPlanSpec(
                audit_event="ista_test_automation",
                op="ista_test_automation",
                risk=ta_risk,
                bus_owner="ista_operation",
                bus_operation="ista_test_automation",
                vin=vin,
                interface=interface,
                enet_ip=enet_ip,
                # Fail-closed DME protection on ALL non-read TestAutomation configs (not just ExecuteMeasurePlan!)
                target_ecus_hex=_protected_dme_addrs(cfg),
                allow_dme_flash=allow_dme_flash,
                allow_mutating_ta=True,
                confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                artifact_paths={"ta_config": str(cfg_p)},
                extra_plan_fields={
                    "actions": ta_actions,
                    "contains_measure_exec": contains_measure_exec,
                    "timeout_sec": eff_ta_timeout,
                    "result_dir": initial_res_dir,
                },
                blocked_message="SafetyGate blocked TestAutomation execution.",
            )
            return _bounded(
                orch.execute_guarded(
                    spec,
                    dry_run=dry_run,
                    confirm_plan_hash=confirm_plan_hash,
                    voltage_v=voltage_v,
                    rpm=rpm,
                    dry_run_fn=_ta_dry,
                    live_fn=_ta_live,
                    extra_block_details=lambda _ctx: {"classified_risk": ta_risk, "detected_actions": ta_actions},
                ),
                prefix="test_automation",
            )

        if act == "run_service_procedure":
            proc_key = procedure_name.strip().lower()
            proc = ALL_SERVICE_PROCEDURES.get(proc_key)
            if not proc:
                return err_response("ERR_INVALID_INPUT", f"Unknown procedure '{procedure_name}'. Available: {sorted(ALL_SERVICE_PROCEDURES)}")
            is_safe_dme_maint = bool(proc.get("safe_dme_maintenance"))
            primary_sgbd = str(proc["sgbd"])
            fallback_sgbd = str(proc.get("fallback_grp") or "")
            # On BN2000 E-series vehicles, promote verified d_* fallback group to primary SGBD BEFORE dry-run/plan_hash!
            if fallback_sgbd.lower().startswith("d_") and _fresh_vehicle_ctx(arbiter, vin).get("architecture") == "BN2000_E_SERIES":
                primary_sgbd = fallback_sgbd
                fallback_sgbd = ""

            is_mut = bool(proc.get("mutating")) or is_ediabas_job_mutating(str(proc.get("job") or ""))

            def _run_proc_ediabas(
                ctx: ResolvedExecutionContext,
                grant: LiveExecutionGrant | None,
                assert_fresh: Callable[[], dict[str, Any] | None] | None = None,
            ) -> dict[str, Any]:
                call_kw: dict[str, Any] = {
                    "timeout_s": 90.0,
                    "authorize_write": is_mut,
                    "allow_dme_write": grant.allow_dme_write if grant else bool(allow_dme_flash or is_safe_dme_maint),
                    "plan_hash": grant.plan_hash if grant else "",
                }
                if assert_fresh is not None:
                    try:
                        sig_p = inspect.signature(ista_net.call)
                        if "assert_fresh" in sig_p.parameters or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_p.parameters.values()):
                            call_kw["assert_fresh"] = assert_fresh
                    except (TypeError, ValueError):
                        pass
                res = ista_net.call(
                    "ediabas_job",
                    {
                        "sgbd": primary_sgbd, "job": proc["job"], "args": proc["args"],
                        "interface": ctx.interface, "remote_host": ctx.enet_ip,
                        "timeout_ms": 60000 if is_mut else 30000,
                    },
                    **call_kw,
                )
                if isinstance(res, dict) and res.get("error_code") == "ERR_TELEMETRY_STALE":
                    return {"procedure": proc_key, "completed_steps": [], **res}
                # Never invoke fallback SGBD if the primary call ended in UNKNOWN / process_left_running / timed_out!
                if _detect_unresolved_execution(res) is not None or res.get("timed_out"):
                    return {"procedure": proc_key, **res}
                err_txt = str(res.get("error_text") or res.get("error") or "").upper()
                is_prebus_sgbd_missing = (
                    (not res.get("timed_out"))
                    and (not res.get("job_status"))
                    and (
                        res.get("error_code") in (92, 95, 110)
                        or "SYS-0002" in err_txt
                        or "SYS-0005" in err_txt
                        or "OBJECT FILE NOT FOUND" in err_txt
                        or "SGBD FILE NOT FOUND" in err_txt
                    )
                )
                can_fallback = (
                    (not res.get("ok"))
                    and bool(fallback_sgbd)
                    and ((not is_mut) or is_prebus_sgbd_missing)
                )
                if can_fallback:
                    # P0-03: Re-check original telemetry freshness before sending to fallback group!
                    if assert_fresh is not None:
                        stale_fb = assert_fresh()
                        if stale_fb is not None:
                            return {
                                "procedure": proc_key,
                                "primary_attempt": res,
                                "fallback_skipped_grp": fallback_sgbd,
                                "completed_steps": [],
                                **stale_fb,
                            }
                    fb = ista_net.call(
                        "ediabas_job",
                        {
                            "sgbd": fallback_sgbd, "job": proc["job"], "args": proc["args"],
                            "interface": ctx.interface, "remote_host": ctx.enet_ip,
                            "timeout_ms": 60000 if is_mut else 30000,
                        },
                        **call_kw,
                    )
                    res = {"primary_attempt": res, "used_fallback_grp": fallback_sgbd, **fb}
                return {"procedure": proc_key, **res}

            if is_mut:
                spec = GuardedPlanSpec(
                    audit_event="ista_service_procedure",
                    op=f"service_{proc_key}",
                    risk="service_actuation",
                    bus_owner="ista_operation",
                    bus_operation=f"service_{proc_key}",
                    vin=vin,
                    interface=interface,
                    enet_ip=enet_ip,
                    target_sgbd=primary_sgbd,
                    fallback_sgbd=fallback_sgbd,
                    target_job=proc["job"],
                    allow_dme_flash=allow_dme_flash,
                    safe_dme_maintenance=is_safe_dme_maint,
                    allow_engine_running=bool(proc.get("allow_engine_running")),
                    engine_running_rpm_window=(
                        tuple(proc["rpm_window"]) if proc.get("allow_engine_running") and proc.get("rpm_window") else None
                    ),
                    confirm_vehicle_stationary_pn_brake=bool(confirm_vehicle_stationary_pn_brake),
                    require_rpm=True,
                    extra_plan_fields={"procedure": proc_key, "args": proc["args"]},
                    blocked_message=f"SafetyGate blocked service procedure '{proc_key}'.",
                )
                return _json(
                    orch.execute_guarded(
                        spec,
                        dry_run=dry_run,
                        confirm_plan_hash=confirm_plan_hash,
                        voltage_v=voltage_v,
                        rpm=rpm,
                        dry_run_fn=lambda _ctx, _pf: {"ok": True, "procedure": proc_key, **proc},
                        live_fn=lambda ctx, _pf, grant: _run_proc_ediabas(ctx, grant, assert_fresh=orch.make_freshness_checker(spec, ctx)),
                    )
                )

            if dry_run:
                return _json({
                    "ok": True,
                    "dry_run": True,
                    "procedure": proc_key,
                    **proc,
                    "mutating": False,
                    "sgbd": primary_sgbd,
                    "fallback_grp": fallback_sgbd,
                })
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            ro_ctx = ResolvedExecutionContext(
                vin=eff_vin, voltage_v=None, rpm=None, enet_ip=eff_ip,
                interface=interface.strip().upper(), project="", vehicle_info="",
                drivetrain="", telemetry_verified=None, telemetry_source="",
            )
            with _ediabas_bus_lease("ista_operation", f"service_{proc_key}", interface=interface, target_ip=eff_ip, vin=eff_vin):
                res = _run_proc_ediabas(ro_ctx, None)
                lt_svc = _latch_if_unresolved(
                    res,
                    owner="ista_operation",
                    operation=f"service_{proc_key}",
                    default_proc="BmwIstaBridge.exe",
                    vin_hint=eff_vin,
                )
            if lt_svc is not None:
                res["ok"] = False
                res["execution_state"] = "UNKNOWN"
                res["error_code"] = "ERR_EXECUTION_STATE_UNKNOWN"
                res["bus_latched_unresolved"] = bool(lt_svc.get("persisted"))
                res["unresolved_operation"] = lt_svc
            safety.write_audit("ista_service_procedure", {"procedure": proc_key, "ok": res.get("ok")})
            return _json(res)

        # action == 'search'
        matches = ista_net.call("abl_catalog", {"query": abl_name, "limit": 20})
        return _json({
            "ok": bool(matches.get("ok")),
            "action": act,
            "abl_name": abl_name,
            "matching_modules": matches,
            "ista_operation_exe": str(cfg.paths.ista_release_bin / "IstaOperation.exe"),
            "test_automation_exe": str(cfg.paths.ista_release_bin / "TestAutomation.exe"),
        })

    @mcp.tool(annotations=MUTATING_VEHICLE_ANN)
    @wrap_tool_errors
    def ista_test_automation_workflow(
        mode: Annotated[str, Field(description="Workflow mode: 'build', 'run', or 'parse_result'.")] = "build",
        workflow: Annotated[str, Field(description="Preset workflow: 'vin_ident_and_test', 'calculate_test_plan', 'calculate_measure_plan', 'vin_lookup_offline', or 'zip_results'.")] = "vin_ident_and_test",
        vin: VinParam = "",
        interface: InterfaceParam = "ENET",
        enet_ip: EnetIpParam = "",
        result_dir: Annotated[str, Field(description="Output or existing TestAutomation result directory path.")] = "",
        config_json_path: Annotated[str, Field(description="Optional SimulationConfig JSON path (output in mode='build', input in mode='run').")] = "",
        extra_actions: Annotated[list[dict[str, Any]] | None, Field(description="Optional additional TestAutomation action objects to append.")] = None,
        timeout_sec: Annotated[int, Field(description="Maximum TestAutomation execution timeout in seconds.")] = 300,
        dry_run: Annotated[bool, Field(description="Preview workflow config without launching TestAutomation (mutating workflows must use ista_abl_session).")] = True,
    ) -> str:
        """Schema-exact BMW signed `TestAutomation.exe` manager: `mode='build'` generates official `SimulationConfig` JSON (auto-ENET override; workflows: `vin_ident_and_test`, `calculate_test_plan`, `calculate_measure_plan`, `vin_lookup_offline`, `zip_results`); `mode='run'` uses an existing `config_json_path` (if it exists) or builds+executes with SafetyGate; `mode='parse_result'` parses output XML/HTML/JSON reports!"""
        m = mode.strip().lower()
        if m == "parse_result":
            if not result_dir:
                return err_response("ERR_INVALID_INPUT", "result_dir is required for mode='parse_result'")
            try:
                _assert_no_symlink_or_junction(Path(result_dir), "result_dir")
            except OSError as exc:
                return err_response("ERR_INVALID_INPUT", str(exc))
            allowed_roots = list(_allowed_ta_result_roots(include_extended_parse_roots=True))
            resolved_dir: Path | None = None
            last_err = ""
            for root_cand in allowed_roots:
                try:
                    resolved_dir = _resolve_safe_export_path(result_dir, root_cand, allow_dir=True)
                    break
                except ValueError as ve:
                    last_err = str(ve)
            if resolved_dir is None:
                return err_response(
                    "ERR_INVALID_INPUT",
                    f"result_dir '{result_dir}' is outside allowed ISTA/exports directories ({[str(r) for r in allowed_roots]}): {last_err}",
                    extra={"blocked_by_safety": True},
                )
            return _bounded(ista_net.call("ista_parse_ta_result", {"result_dir": str(resolved_dir)}), prefix="ta_result")

        if m in ("build", "run"):
            eff_vin, _, _, eff_ip = _resolve_live_ctx(arbiter, vin=vin, enet_ip=enet_ip, interface=interface)
            tag = unique_tag()
            existing_cfg: Path | None = None
            if m == "run" and config_json_path:
                cfg_cand = Path(config_json_path)
                try:
                    _assert_no_symlink_or_junction(cfg_cand, "config_json_path")
                except OSError as exc:
                    return err_response("ERR_INVALID_INPUT", str(exc))
                if not cfg_cand.exists():
                    return err_response("ERR_FILE_NOT_FOUND", f"config_json_path not found: {config_json_path}")
                existing_cfg = cfg_cand
            built: dict[str, Any] | None = None
            wf_cfg_bytes: bytes
            if existing_cfg is not None:
                cfg_p = existing_cfg
                try:
                    wf_cfg_bytes = _read_bounded_ta_config(cfg_p)
                except ValueError as exc:
                    return err_response("ERR_SAFETY_BLOCKED", str(exc), extra={"blocked_by_safety": True})
                except OSError as exc:
                    return err_response("ERR_FILE_NOT_FOUND", f"Unreadable TestAutomation config '{cfg_p}': {exc}")
                cfg_res_dir = extract_test_automation_result_dir(wf_cfg_bytes)
                if result_dir:
                    try:
                        _assert_no_symlink_or_junction(Path(result_dir), "result_dir")
                        caller_res_dir = str(_resolve_safe_export_path(result_dir, cfg.paths.exports_dir, allow_dir=True))
                        if cfg_res_dir:
                            _assert_no_symlink_or_junction(Path(cfg_res_dir), "TestAutomationResult")
                    except (OSError, ValueError) as exc:
                        return err_response("ERR_INVALID_INPUT", str(exc))
                    if not cfg_res_dir:
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Existing config '{cfg_p.name}' does not declare 'TestAutomationResult', so caller result_dir '{caller_res_dir}' cannot be applied to the unmodified JSON. Add 'TestAutomationResult' to the JSON or omit config_json_path.",
                        )
                    if Path(cfg_res_dir).resolve() != Path(caller_res_dir).resolve():
                        return err_response(
                            "ERR_INVALID_INPUT",
                            f"Caller result_dir '{caller_res_dir}' conflicts with existing config's TestAutomationResult '{cfg_res_dir}'. Omit result_dir or match the config.",
                        )
                    out_res_dir = cfg_res_dir
                else:
                    if cfg_res_dir:
                        try:
                            _assert_no_symlink_or_junction(Path(cfg_res_dir), "TestAutomationResult")
                        except OSError as exc:
                            return err_response("ERR_INVALID_INPUT", str(exc))
                    # C09: NEVER fabricate a fallback directory (such as existing_cfg.parent) not present in the JSON!
                    out_res_dir = cfg_res_dir
            else:
                if config_json_path:
                    try:
                        _assert_no_symlink_or_junction(Path(config_json_path), "config_json_path")
                        out_cfg = str(_resolve_safe_export_path(config_json_path, cfg.paths.exports_dir, allowed_exts={".json"}))
                    except (OSError, ValueError) as exc:
                        return err_response("ERR_INVALID_INPUT", str(exc))
                else:
                    out_cfg = str(cfg.paths.exports_dir / f"ta_{safe_filename_slug(workflow)}_{tag}.json")
                if result_dir:
                    try:
                        _assert_no_symlink_or_junction(Path(result_dir), "result_dir")
                        out_res_dir = str(_resolve_safe_export_path(result_dir, cfg.paths.exports_dir, allow_dir=True))
                    except (OSError, ValueError) as exc:
                        return err_response("ERR_INVALID_INPUT", str(exc))
                else:
                    out_res_dir = str(cfg.paths.exports_dir / f"ta_result_{safe_filename_slug(workflow)}_{tag}")
                build_params: dict[str, Any] = {
                    "workflow": workflow,
                    "vin": eff_vin,
                    "interface": interface,
                    "enet_ip": eff_ip,
                    "out_config_path": out_cfg,
                    "result_dir": out_res_dir,
                }
                if extra_actions:
                    build_params["extra_actions"] = extra_actions
                built = ista_net.call("ista_build_ta_config", build_params)
                if not built.get("ok") or m == "build":
                    return _json(built)
                cfg_p = Path(str(built.get("config_path") or out_cfg))
                try:
                    _assert_no_symlink_or_junction(cfg_p, "config_json_path")
                    wf_cfg_bytes = _read_bounded_ta_config(cfg_p)
                except ValueError as exc:
                    return err_response("ERR_SAFETY_BLOCKED", str(exc), extra={"blocked_by_safety": True})
                except OSError as exc:
                    return err_response("ERR_FILE_NOT_FOUND", f"Unreadable TestAutomation config '{cfg_p}': {exc}")
                # C09: always report the actual TestAutomationResult present in the generated JSON bytes
                out_res_dir = extract_test_automation_result_dir(wf_cfg_bytes)

            wf_cfg_sha = hashlib.sha256(wf_cfg_bytes).hexdigest()
            ta_risk, _, ta_actions = classify_test_automation_config(cfg_p, config_bytes=wf_cfg_bytes)
            wf_is_mutating = ta_risk != "read"
            ta_bind_err = validate_test_automation_target_binding(
                cfg_p, expected_ip=eff_ip, expected_vin=eff_vin, expected_interface=interface,
                config_bytes=wf_cfg_bytes,
                allowed_result_roots=_allowed_ta_result_roots(),
                is_mutating=wf_is_mutating,
                require_full_vin=wf_is_mutating,
                require_result_dir=wf_is_mutating,
            )
            if ta_bind_err:
                return err_response("ERR_SAFETY_BLOCKED", ta_bind_err, extra={"blocked_by_safety": True, "config_path": str(cfg_p)})
            eff_timeout = max(30, min(int(timeout_sec), 7200))
            if dry_run:
                run_res = ista_net.call("ista_test_automation", {"config_json_path": str(cfg_p), "dry_run": True, "timeout_sec": eff_timeout})
                return _json({
                    "ok": bool(run_res.get("ok")),
                    "dry_run": True,
                    "classified_risk": ta_risk,
                    "detected_actions": ta_actions,
                    "built": built,
                    "config_path": str(cfg_p),
                    "result_dir": out_res_dir or None,
                    "execution": run_res,
                })

            if ta_risk != "read":
                return err_response("ERR_SAFETY_BLOCKED", f"Workflow '{workflow}' classified as '{ta_risk}'; execute via ista_abl_session(action='test_automation') with full safety preflight.", extra={"classified_risk": ta_risk})

            with arbiter.acquire("ista_operation", f"ta_{workflow}", interface=interface, target_ip=eff_ip, vin=eff_vin):
                if hasattr(ista_net, "release_enet_session"):
                    try:
                        ista_net.release_enet_session()
                    except Exception:
                        pass
                wf_run_params: dict[str, Any] = {"config_json_path": str(cfg_p), "dry_run": False, "timeout_sec": eff_timeout}
                if out_res_dir:
                    wf_run_params["pre_launch_snapshot"] = _serialize_pre_launch_snapshot(_snapshot_result_dir(Path(out_res_dir)))
                run_res = ista_net.call(
                    "ista_test_automation",
                    wf_run_params,
                    timeout_s=float(max(60, eff_timeout + 30)),
                    expected_config_sha256=wf_cfg_sha,
                )
                lt_ta = _latch_if_unresolved(
                    run_res,
                    owner="ista_operation",
                    operation=f"ta_{workflow}",
                    default_proc="TestAutomation.exe",
                    vin_hint=eff_vin,
                )
            safety.write_audit("ista_test_automation_workflow", {"workflow": workflow, "ok": run_res.get("ok"), "result_dir": out_res_dir or None, "unresolved": bool(lt_ta)})
            if lt_ta is not None:
                return _bounded(
                    {
                        "ok": False,
                        "error_code": "ERR_EXECUTION_STATE_UNKNOWN",
                        "execution_state": "UNKNOWN",
                        "bus_latched_unresolved": bool(lt_ta.get("persisted")),
                        "unresolved_operation": lt_ta,
                        "workflow": workflow,
                        "config_path": str(cfg_p),
                        "result_dir": out_res_dir or None,
                        "execution": run_res,
                    },
                    prefix="ta_run",
                )
            return _bounded({"ok": bool(run_res.get("ok")), "workflow": workflow, "config_path": str(cfg_p), "result_dir": out_res_dir or None, "execution": run_res}, prefix="ta_run")

        return err_response("ERR_INVALID_INPUT", f"Unknown mode '{mode}'. Use 'build', 'run', or 'parse_result'.")
