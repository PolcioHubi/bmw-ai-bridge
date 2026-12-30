"""Shared ServerContext passed to all MCP tool registration modules."""

from __future__ import annotations

import contextlib
import functools
import json
import os
import re
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from ..arbiter import BusOwner, UnresolvedExecutionError, VehicleBusArbiter
from ..config import BridgeConfig
from ..mcp_helpers import json_bounded, set_tool_observer
from ..mcp_helpers import wrap_tool_errors as _base_wrap_tool_errors
from ..opencafdmap import OpenCafdMapStore
from ..orchestrator import (
    ExecutionOrchestrator,
    GuardedPlanSpec,
    LiveExecutionGrant,
    ResolvedExecutionContext,
)
from ..presets import resolve_bmw_platform
from ..safety import SafetyGate, extract_fa_xml_vins, is_valid_vin
from ..server_helpers import (
    _default_psdz_port,
    _interface_family_3way,
    _is_confirmed_non_hybrid_single_dme_ice,
    _is_hard_ediabas_init_error,
    _is_usable_svt_xml,
    _resolve_existing_path_candidates,
    _resolve_transport_target,
    _rewrite_snapshotted_properties_files,
    _validate_properties_target_binding,
)
from ..server_helpers.esys_properties import (
    _collect_properties_dependency_map,
    _iter_input_token_indices,
)
from ..ui_events import McpUiEventBus

_VER_CAFD_RE = re.compile(
    r"^(?:cafd[_-]?)?([0-9a-fA-F]{8})(?:\.caf\.|[_.-])(\d{1,3})[_.](\d{1,3})[_.](\d{1,3})$",
    re.IGNORECASE,
)


def audit_completed(safety: Any, result: dict[str, Any], event: str, payload: dict[str, Any]) -> None:
    """Preserve completed work if writing its final audit entry fails."""
    try:
        safety.write_audit(event, payload)
    except Exception as exc:
        result.update(audit_write_ok=False, audit_write_error=str(exc), do_not_retry_vehicle_operation=True,
                      post_publish_error={"stage": "audit_log", "error": str(exc)})


def _normalize_versioned_caf_id(raw_caf: str) -> str:
    """Canonicalizes explicit versioned CAFD IDs (e.g. '000017be-062_010_112', 'cafd_000017be-062_010_112',
    'CAFD-000017BE-062.010.112') to 'cafd_000017be.caf.062_010_112' without guessing versions for bare 8-hex IDs."""
    eff = (raw_caf or "").strip()
    vm = _VER_CAFD_RE.fullmatch(eff)
    if vm:
        return f"cafd_{vm.group(1).lower()}.caf.{int(vm.group(2)):03d}_{int(vm.group(3)):03d}_{int(vm.group(4)):03d}"
    return eff


def _validate_explicit_vin_against_fa(vin: str, fa_xml_path: str) -> tuple[str, str | None, str | None, bool]:
    """Validates an explicit 17-char VIN against an FA XML file fail-closed (A17).

    Returns `(normalized_vin, error_code, error_message, fa_had_vin)`.
    """
    vin_clean = (vin or "").strip().upper()
    if not vin_clean:
        return "", None, None, False
    if not is_valid_vin(vin_clean):
        return (
            "",
            "ERR_INVALID_INPUT",
            f"Invalid 17-character VIN '{vin}': must match ISO 3779 format (17 chars, A-H/J-N/P/R-Z/0-9).",
            False,
        )
    if not (fa_xml_path or "").strip():
        return vin_clean, None, None, False
    fa_p = Path(fa_xml_path)
    if not fa_p.is_file():
        return "", "ERR_FILE_NOT_FOUND", f"fa_xml_path not found: {fa_xml_path}", False
    try:
        root = ET.parse(fa_p).getroot()
    except (ET.ParseError, OSError, UnicodeError) as exc:
        return "", "ERR_INVALID_INPUT", f"Cannot validate vin against unreadable/malformed FA XML '{fa_xml_path}': {exc}", False
    fa_vins = extract_fa_xml_vins(root)
    if len(fa_vins) > 1:
        return (
            "",
            "ERR_VIN_MISMATCH",
            f"FA XML '{fa_xml_path}' contains conflicting VINs {fa_vins}; cannot validate explicit vin '{vin_clean}'.",
            True,
        )
    if len(fa_vins) == 1:
        if fa_vins[0] != vin_clean:
            return (
                "",
                "ERR_VIN_MISMATCH",
                f"Explicit vin '{vin_clean}' does NOT match FA XML VIN '{fa_vins[0]}' in '{fa_xml_path}'.",
                True,
            )
        return vin_clean, None, None, True
    return vin_clean, None, None, False


def _annotate_ncd_vin_binding_status(
    res: dict[str, Any],
    *,
    requested_vin: str = "",
    fa_had_vin: bool = False,
) -> None:
    """Surfaces explicit draft_only / vin_bound / approved_for_vehicle_write flags on generate_ncd responses (P1-11)."""
    if not isinstance(res, dict) or not res.get("ok"):
        return
    req_vin_clean = (requested_vin or "").strip().upper()
    raw_ncds = res.get("ncds")
    ncds: list[Any] = raw_ncds if isinstance(raw_ncds, list) else []

    def _is_zero_cps(val: Any) -> bool:
        s = str(val or "").strip().upper()
        if not s:
            return False
        if set(s) <= {"0"} and len(s) >= 8:
            return True
        return False

    worker_draft = bool(res.get("draft_only")) or any(
        isinstance(item, dict) and bool(item.get("draft_only")) for item in ncds
    )
    worker_unbound = (res.get("vin_bound") is False) or any(
        isinstance(item, dict) and item.get("vin_bound") is False for item in ncds
    )
    cps_zero = bool(res.get("cps_zero")) or res.get("cps_placeholder_zero") is True or _is_zero_cps(res.get("cps")) or any(
        isinstance(item, dict) and (bool(item.get("cps_zero")) or _is_zero_cps(item.get("cps")))
        for item in ncds
    )
    coding_schema = str(res.get("coding_schema") or res.get("coding_mode") or "").strip().lower()
    is_c23 = coding_schema in ("coding23", "advanced", "advanced_fdl") or any(
        isinstance(item, dict)
        and (
            bool(item.get("advanced_coding_hex"))
            or int(item.get("advanced_coding_bytes") or 0) > 0
            or str(item.get("coding_schema") or "").strip().lower() == "coding23"
        )
        for item in ncds
    )
    # Warning wording is evidence only for older workers that sent no binding fields: a bound NCD that PSdZ
    # merely marked invalid is a draft too, and its warning says so.
    has_binding_fields = isinstance(res.get("vin_bound"), bool) and isinstance(res.get("cps_verified"), bool)
    warn_blob = " ".join(
        str(w) for w in (res.get("warnings") or []) if w is not None
    ) + " " + str(res.get("cps_warning") or "") + " " + str(res.get("warning") or "")
    warn_lower = warn_blob.lower()
    warn_implies_unbound = not has_binding_fields and any(
        tok in warn_lower
        for tok in ("zero cps", "00000000000000000", "cps not updated", "not bound to vin", "draft_only")
    )
    explicit_vin_unconfirmed = (
        bool(req_vin_clean)
        and not fa_had_vin
        and (
            res.get("cps_updated") is False
            or worker_unbound
            or cps_zero
            or (is_c23 and res.get("vin_bound") is not True)
        )
    )

    vin_bound = (res.get("vin_bound") is True and res.get("cps_verified") is True
                 and not (worker_unbound or cps_zero or warn_implies_unbound or explicit_vin_unconfirmed))
    valid = bool(ncds) and res.get("valid") is not False and all(
        isinstance(item, dict) and item.get("valid") is True for item in ncds
    )
    res["validation_confirmed"] = valid
    res["vin_bound"] = vin_bound
    res["draft_only"] = worker_draft or not vin_bound or not valid
    # Offline generation cannot grant live SafetyGate authorization.
    res["approved_for_vehicle_write"] = False
    if res["draft_only"] and not res.get("draft_reason"):
        causes = [
            text
            for applies, text in (
                (not vin_bound, "Generated NCD lacks confirmed VIN/CPS binding."),
                (not valid, "PSdZ did not confirm the generated NCD as valid."),
            )
            if applies
        ]
        res["draft_reason"] = " ".join(causes) or "The worker marked the generated NCD as a draft."


def _annotate_diff_equality_metadata(
    res: dict[str, Any],
    *,
    did_filter: str = "",
    raw_block_count_hint: int | None = None,
) -> None:
    """Preserves & surfaces byte-level vs semantic equality flags and DID filter scope on diff responses (D09 / P1-27)."""
    if not isinstance(res, dict):
        return
    if not res.get("ok"):
        if res.get("filter_matched") is False:
            clean_filter = (did_filter or "").strip()
            if clean_filter and not res.get("did_filter"):
                res["did_filter"] = clean_filter
            res["semantic_equal"] = None
            res["semantic_equal_reason"] = "did_filter_unmatched"
        return
    clean_filter = (did_filter or "").strip()
    if clean_filter and not res.get("did_filter"):
        res["did_filter"] = clean_filter
    if "raw_block_diff_count" not in res or res.get("raw_block_diff_count") is None:
        if isinstance(res.get("raw_block_diffs"), list):
            res["raw_block_diff_count"] = len(res["raw_block_diffs"])
        elif raw_block_count_hint is not None:
            res["raw_block_diff_count"] = raw_block_count_hint
    if "raw_bytes_equal" not in res and "bytes_equal" in res and isinstance(res["bytes_equal"], bool):
        res["raw_bytes_equal"] = res["bytes_equal"]
    raw_blk_cnt = res.get("raw_block_diff_count")
    if "raw_bytes_equal" not in res and isinstance(raw_blk_cnt, int) and raw_blk_cnt > 0:
        res["raw_bytes_equal"] = False

    coding_mode = str(res.get("coding_mode") or "").strip().lower()
    comp_mode = str(res.get("comparison_mode") or "").strip().lower()

    defined_fns: int | None = None
    for k_def in ("defined_functions", "total_functions"):
        v_def = res.get(k_def)
        if isinstance(v_def, int) and not isinstance(v_def, bool):
            defined_fns = v_def
            break
    skipped_fns: int | None = None
    v_skip = res.get("skipped_functions")
    if isinstance(v_skip, int) and not isinstance(v_skip, bool):
        skipped_fns = v_skip

    # #11: Distinguish defined_functions, compared_functions, and skipped_functions.
    # Never treat defined_functions/total_functions as compared_functions when compared_functions or defined_functions is present.
    compared_fns: int | None = None
    v_cmp = res.get("compared_functions")
    if isinstance(v_cmp, int) and not isinstance(v_cmp, bool):
        compared_fns = v_cmp
    elif "compared_functions" not in res and "defined_functions" not in res and "skipped_functions" not in res:
        v_leg = res.get("total_functions")
        if isinstance(v_leg, int) and not isinstance(v_leg, bool):
            compared_fns = v_leg

    if "compared_config_functions" in res:
        config_count = res["compared_config_functions"]
        compared_fns = config_count if type(config_count) is int else None
    if defined_fns is not None and "defined_functions" not in res:
        res["defined_functions"] = defined_fns
    if skipped_fns is not None:
        res["skipped_functions"] = skipped_fns

    raw_bytes_fallback = (
        bool(res.get("raw_bytes_fallback"))
        or comp_mode == "advanced_bytes"
        or (coding_mode == "advanced" and (compared_fns is None or compared_fns <= 0))
    )

    # #20: Prefer Java `functional_diffs_count` (config-only function diffs, excluding metadata-only diffs)
    # over `diff_functions_count` (which includes metadata diffs), keeping raw bytes & metadata separate.
    fn_diff_cnt: int | None = None
    for k_cnt in ("functional_diffs_count", "diff_functions_count", "changed_function_count", "diff_count"):
        if k_cnt == "diff_count" and raw_bytes_fallback:
            continue
        v_cnt = res.get(k_cnt)
        if isinstance(v_cnt, int) and not isinstance(v_cnt, bool) and v_cnt >= 0:
            fn_diff_cnt = v_cnt
            break
    if fn_diff_cnt is None and not raw_bytes_fallback and isinstance(res.get("diffs"), list):
        fn_diff_cnt = len(res["diffs"])

    comp_evidence = res.get("comparison_evidence")

    # P1-27 / #11: semantic_equal is computed strictly from compared_functions > 0 with comparison_evidence=True;
    # never conflate raw byte equality with function equality.
    if res.get("filter_matched") is False:
        res["semantic_equal"] = None
        res["semantic_equal_reason"] = "did_filter_unmatched"
    elif comp_evidence is not True:
        res["semantic_equal"] = None
        res["semantic_equal_reason"] = "no_comparison_evidence"
    elif raw_bytes_fallback:
        res["semantic_equal"] = None
        res["semantic_equal_reason"] = "raw_bytes_only_no_function_decoder"
    elif compared_fns is None or compared_fns <= 0:
        res["semantic_equal"] = None
        res["semantic_equal_reason"] = (
            "all_functions_skipped" if (skipped_fns is not None and skipped_fns > 0) else "no_compared_functions"
        )
    elif fn_diff_cnt is not None:
        res["semantic_equal"] = (fn_diff_cnt == 0)
        res.pop("semantic_equal_reason", None)
    else:
        res["semantic_equal"] = None
        res["semantic_equal_reason"] = "missing_function_diff_count"

    if "matches_target" not in res:
        if res.get("filter_matched") is False:
            res["matches_target"] = False
        elif comp_evidence is False:
            res["matches_target"] = False
        elif isinstance(raw_blk_cnt, int) and raw_blk_cnt > 0:
            res["matches_target"] = False
        elif res.get("raw_bytes_equal") is False and not clean_filter:
            res["matches_target"] = False
        elif res.get("raw_bytes_equal") is True and fn_diff_cnt == 0 and comp_evidence is True:
            res["matches_target"] = True


class _UnresolvedExecutionAbort(Exception):
    def __init__(self, res: dict[str, Any], latch: dict[str, Any], operation: str) -> None:
        super().__init__(str(res.get("error") or res.get("error_text") or f"Operation '{operation}' ended in UNKNOWN state"))
        self.res = res
        self.latch = latch
        self.operation = operation


class ServerContext:
    """Holds live services, caches, bus lease wrappers, and shared guarded execution callbacks for MCP tools."""

    def __init__(self, cfg: BridgeConfig, orch: ExecutionOrchestrator) -> None:
        self.cfg: BridgeConfig = cfg
        self.orch: ExecutionOrchestrator = orch
        self.arbiter: VehicleBusArbiter = orch.arbiter
        self.safety: SafetyGate = orch.safety
        self.ista_kb = orch.ista_kb
        self.ista_net = orch.ista_net
        self.esys_cli = orch.esys_cli
        self.esys_java = orch.esys_java
        self.ocm_store: OpenCafdMapStore = OpenCafdMapStore(
            cfg.paths.opencafdmap_dir, cheatsheets_dir=cfg.paths.cheatsheets_dir
        )
        self._ocm_caf_struct_cache: dict[str, dict[str, Any]] = {}
        self._ocm_caf_struct_lock = threading.Lock()
        self._tls = threading.local()
        self.ui_bus: McpUiEventBus = McpUiEventBus(cfg.paths.audit_dir)
        set_tool_observer(self.ui_bus)

    @staticmethod
    def _normalize_versioned_caf_id(raw_caf: str) -> str:
        return _normalize_versioned_caf_id(raw_caf)

    @staticmethod
    def _is_confirmed_non_hybrid_single_dme_ice(vin_str: str, tci: dict[str, Any]) -> bool:
        return _is_confirmed_non_hybrid_single_dme_ice(vin_str, tci)

    @staticmethod
    def _is_usable_svt_xml(xml_raw: Any, ecus_list: Any = None) -> bool:
        return _is_usable_svt_xml(xml_raw, ecus_list)

    @staticmethod
    def _resolve_transport_target(
        interface: str,
        *,
        enet_ip: str = "",
        com_port: str = "",
    ) -> tuple[str, str, list[str]]:
        return _resolve_transport_target(interface, enet_ip=enet_ip, com_port=com_port)

    def _resolve_short_caf_id(self, raw_caf: str, *, strict: bool = False) -> tuple[str, dict[str, Any]]:
        """Resolves a short 8-hex CAFD ID (e.g. '000017BE' or 'cafd_000017be') to an installed PSdZData CAFD,
        and canonicalizes versioned CAFD IDs to 'cafd_<8hex>.caf.<MMM>_<SSS>_<PPP>'.

        When `strict=True`, ambiguous short IDs (multiple versions on disk) and unknown short IDs are NOT
        silently resolved to a guessed version; instead `meta` reports `unresolved_reason` and `available_versions`.
        """
        eff = (raw_caf or "").strip()
        meta: dict[str, Any] = {}
        canon_ver = _normalize_versioned_caf_id(eff)
        if canon_ver != eff:
            return canon_ver, {"normalized_from": eff, "resolved_caf_id": canon_ver}
        if ".caf." in eff.lower():
            return eff, meta
        short_m = re.fullmatch(r"(?:cafd[_-])?([0-9a-fA-F]{8})", eff, re.IGNORECASE)
        if short_m:
            cid_low = short_m.group(1).lower()
            swe_cafd_dir = self.cfg.paths.psdzdata_dir / "swe" / "cafd"
            cands: list[str] = []
            dir_exists = swe_cafd_dir.is_dir()
            if dir_exists:
                caf_ver_re = re.compile(rf"^cafd_{re.escape(cid_low)}\.caf\.(\d+)_(\d+)_(\d+)$", re.IGNORECASE)
                matched_cands: list[tuple[tuple[int, int, int], str]] = []
                for p in swe_cafd_dir.glob(f"cafd_{cid_low}.caf.*"):
                    if not p.is_file():
                        continue
                    vm = caf_ver_re.fullmatch(p.name)
                    if vm:
                        matched_cands.append(((int(vm.group(1)), int(vm.group(2)), int(vm.group(3))), p.name))
                matched_cands.sort(key=lambda item: (item[0], item[1]))
                cands = [name for _, name in matched_cands]
            if len(cands) == 1:
                eff = cands[0]
                meta = {
                    "resolved_from_short_id": raw_caf.strip(),
                    "resolved_caf_id": eff,
                    "available_versions_count": 1,
                    "available_versions_latest": cands,
                    "available_versions": cands,
                    "ambiguous_versions": False,
                }
            elif len(cands) > 1:
                if strict:
                    meta = {
                        "resolved_from_short_id": raw_caf.strip(),
                        "unresolved_reason": "ambiguous_multiple_versions",
                        "available_versions_count": len(cands),
                        "available_versions": cands,
                        "available_versions_latest": cands[-5:],
                        "ambiguous_versions": True,
                    }
                else:
                    eff = cands[-1]
                    meta = {
                        "resolved_from_short_id": raw_caf.strip(),
                        "resolved_caf_id": eff,
                        "available_versions_count": len(cands),
                        "available_versions_latest": cands[-5:],
                        "available_versions": cands,
                        "ambiguous_versions": True,
                    }
            elif strict:
                meta = {
                    "resolved_from_short_id": raw_caf.strip(),
                    "unresolved_reason": "not_found_in_psdzdata",
                    "available_versions_count": 0,
                    "available_versions": [],
                    "psdzdata_cafd_dir_exists": dir_exists,
                }
        elif strict:
            meta = {
                "unresolved_reason": "missing_or_unversioned_caf_id",
                "available_versions_count": 0,
                "available_versions": [],
            }
        return eff, meta

    def _get_ocm_caf_struct(self, caf_target: str) -> dict[str, Any] | None:
        key = (caf_target or "").strip().lower()
        if not key or not self.ocm_store.available:
            return None
        with self._ocm_caf_struct_lock:
            cached = self._ocm_caf_struct_cache.get(key)
        if cached is not None:
            return cached
        try:
            insp = self.esys_java.call("inspect_caf", {"target": caf_target}, timeout_s=60.0)
            if isinstance(insp, dict) and insp.get("ok"):
                with self._ocm_caf_struct_lock:
                    if len(self._ocm_caf_struct_cache) >= 32 and key not in self._ocm_caf_struct_cache:
                        self._ocm_caf_struct_cache.pop(next(iter(self._ocm_caf_struct_cache)))
                    self._ocm_caf_struct_cache[key] = insp
                return insp
        except Exception:
            return None
        return None

    @staticmethod
    def _is_session_close_unresolved(close_status: dict[str, Any] | None) -> bool:
        if not isinstance(close_status, dict):
            return False
        return (
            str(close_status.get("execution_state") or "").strip().upper() == "UNKNOWN"
            or close_status.get("bus_latched_unresolved") is True
            or close_status.get("process_left_running") is True
            or str(close_status.get("error_code") or "") == "ERR_EXECUTION_STATE_UNKNOWN"
        )

    @classmethod
    def attach_session_close(
        cls,
        payload: dict[str, Any],
        close_status: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Attaches structured `session_close` status to an MCP response without erasing the primary result (B11)."""
        if not isinstance(payload, dict) or not isinstance(close_status, dict):
            return payload
        if cls._is_session_close_unresolved(close_status):
            payload["session_close"] = close_status
            payload["session_close_unresolved"] = True
            payload["do_not_retry_vehicle_operation"] = True
            payload["bus_latched_unresolved"] = bool(close_status.get("bus_latched_unresolved", False))
            if close_status.get("bus_latch_persist_failed"):
                payload["bus_latch_persist_failed"] = True
                if close_status.get("bus_latch_error"):
                    payload["bus_latch_error"] = close_status["bus_latch_error"]
            if isinstance(close_status.get("unresolved_operation"), dict):
                payload.setdefault("unresolved_operation", close_status["unresolved_operation"])
            payload.setdefault(
                "session_close_warning",
                (
                    "Primary operation finished, but EDIABAS session close (ediabas_end) ended in UNKNOWN state "
                    "and the vehicle bus is latched unresolved. Do NOT retry the completed operation."
                ),
            )
        else:
            payload.setdefault("session_close", close_status)
        return payload

    def _inject_session_close_json(self, raw_out: Any, close_status: dict[str, Any] | None, *, max_bytes: int = 80_000) -> Any:
        if not isinstance(close_status, dict) or not isinstance(raw_out, str):
            return raw_out
        if not raw_out.lstrip().startswith("{"):
            return raw_out
        try:
            parsed = json.loads(raw_out)
        except Exception:
            return raw_out
        if not isinstance(parsed, dict):
            return raw_out
        self.attach_session_close(parsed, close_status)
        existing_full = str(parsed.get("full_output_path") or "").strip()
        data_exp = ""
        data_exp_field = ""
        if not existing_full:
            if str(parsed.get("report_json_path") or "").strip():
                data_exp = str(parsed["report_json_path"]).strip()
                data_exp_field = "report_json_path"
            elif str(parsed.get("samples_export_path") or "").strip():
                data_exp = str(parsed["samples_export_path"]).strip()
                data_exp_field = "samples_export_path"
            elif str(parsed.get("export_json_path") or "").strip():
                data_exp = str(parsed["export_json_path"]).strip()
                data_exp_field = "report_json_path"
        # Never write a second overflow file or write in RO mode; strictly enforce UTF-8 max_bytes (#39, #46, #47).
        return json_bounded(
            parsed,
            exports_dir=None,
            max_bytes=max_bytes,
            write_overflow_file=False,
            existing_export_path=existing_full,
            data_export_path=data_exp,
            data_export_field=data_exp_field,
            export_scope=str(parsed.get("export_scope") or ""),
        )

    def release_ediabas_session_status(
        self,
        *,
        owner: str = "ediabas",
        operation: str = "ediabas_end",
        vin_hint: str = "",
    ) -> dict[str, Any]:
        """Warm-releases EDIABAS session (__apiEnd) and returns structured close/latch status (B11)."""
        if self.arbiter.get_unresolved_operation():
            return {
                "ok": True,
                "released": False,
                "not_running": False,
                "skipped": True,
                "reason": "bus_already_latched_unresolved",
            }
        close_res: dict[str, Any]
        try:
            end_fn = getattr(self.ista_net, "ediabas_end", None)
            if callable(end_fn):
                raw_res = end_fn()
                close_res = raw_res if isinstance(raw_res, dict) else {"ok": True, "released": bool(raw_res), "not_running": False}
            elif hasattr(self.ista_net, "release_ediabas_session"):
                raw_rel = self.ista_net.release_ediabas_session()
                close_res = raw_rel if isinstance(raw_rel, dict) else {"ok": True, "released": bool(raw_rel), "not_running": False}
            else:
                close_res = {"ok": True, "released": False, "not_running": True}
        except Exception as exc:
            close_res = {
                "ok": False,
                "released": False,
                "not_running": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
        if self._is_session_close_unresolved(close_res):
            self._latch_if_unresolved(
                close_res,
                owner=owner,
                operation=operation,
                default_proc="BmwIstaBridge.exe",
                vin_hint=vin_hint,
            )
            try:
                self.safety.write_audit(
                    "ediabas_session_close_unresolved",
                    {
                        "owner": owner,
                        "operation": operation,
                        "vin": vin_hint,
                        "bus_latched_unresolved": bool(close_res.get("bus_latched_unresolved")),
                        "error_code": str(close_res.get("error_code") or "ERR_EXECUTION_STATE_UNKNOWN"),
                        "error": str(close_res.get("error") or ""),
                    },
                )
            except Exception:
                pass
        return close_res

    @contextlib.contextmanager
    def _ediabas_bus_lease(self, owner: BusOwner, operation: str, **kwargs: Any) -> Any:
        """Acquires arbiter bus lease and warm-releases EDIABAS session (__apiEnd) BEFORE dropping the bus mutex."""
        lease_state: dict[str, Any] = {"session_close": None}
        with self.arbiter.acquire(owner, operation, **kwargs):
            try:
                yield lease_state
            finally:
                close_res: dict[str, Any] | None = None
                try:
                    if not self.arbiter.get_unresolved_operation():
                        vin_h = str(kwargs.get("vin") or "").strip().upper()
                        close_res = self.release_ediabas_session_status(
                            owner=owner,
                            operation=f"{operation}:ediabas_end",
                            vin_hint=vin_h,
                        )
                except Exception as exc:
                    close_res = {
                        "ok": False,
                        "released": False,
                        "not_running": False,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                lease_state["session_close"] = close_res
                if close_res is not None and not close_res.get("skipped"):
                    self._tls.last_session_close = close_res

    def consume_pending_session_close(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Attaches any pending thread-local `session_close` onto `payload` before export/serialization (#39)."""
        close_res = getattr(self._tls, "last_session_close", None)
        if isinstance(payload, dict) and isinstance(close_res, dict):
            self.attach_session_close(payload, close_res)
            self._tls.session_close_attached = True
        return payload

    def wrap_tool_errors(self, fn: Any) -> Any:
        base_wrapped = _base_wrap_tool_errors(fn, observer=self.ui_bus)

        @functools.wraps(fn)
        def _with_session_close(*args: Any, **kwargs: Any) -> str:
            self._tls.last_session_close = None
            self._tls.session_close_attached = False
            try:
                out = base_wrapped(*args, **kwargs)
            finally:
                close_res = getattr(self._tls, "last_session_close", None)
                already_attached = bool(getattr(self._tls, "session_close_attached", False))
                self._tls.last_session_close = None
                self._tls.session_close_attached = False
            if already_attached:
                return str(out)
            return str(self._inject_session_close_json(out, close_res))

        return _with_session_close

    def _bounded(
        self,
        data: Any,
        prefix: str = "mcp_output",
        max_bytes: int = 80_000,
        *,
        write_overflow_file: bool = True,
        existing_export_path: str = "",
        data_export_path: str = "",
        data_export_field: str = "",
        export_scope: str = "",
    ) -> str:
        payload = data
        close_res = getattr(self._tls, "last_session_close", None)
        if isinstance(data, dict) and isinstance(close_res, dict) and not getattr(self._tls, "session_close_attached", False):
            payload = dict(data)
            self.attach_session_close(payload, close_res)
            self._tls.session_close_attached = True
        eff_data_export = str(data_export_path or "").strip()
        eff_data_field = str(data_export_field or "").strip()
        if not eff_data_export and not existing_export_path and isinstance(payload, dict):
            if str(payload.get("report_json_path") or "").strip():
                eff_data_export = str(payload["report_json_path"]).strip()
                eff_data_field = eff_data_field or "report_json_path"
            elif str(payload.get("samples_export_path") or "").strip():
                eff_data_export = str(payload["samples_export_path"]).strip()
                eff_data_field = eff_data_field or "samples_export_path"
            elif str(payload.get("export_json_path") or "").strip():
                eff_data_export = str(payload["export_json_path"]).strip()
                eff_data_field = eff_data_field or "report_json_path"
        eff_write_overflow = write_overflow_file and not eff_data_export
        return json_bounded(
            payload,
            exports_dir=self.cfg.paths.exports_dir,
            max_bytes=max_bytes,
            spill_prefix=prefix,
            write_overflow_file=eff_write_overflow,
            existing_export_path=existing_export_path,
            data_export_path=eff_data_export,
            data_export_field=eff_data_field,
            export_scope=export_scope,
        )

    def _bounded_ro(self, data: Any, prefix: str = "mcp_output", max_bytes: int = 80_000) -> str:
        """Read-only bounded JSON response helper: never writes overflow spill files to disk (#30)."""
        return self._bounded(
            data,
            prefix=prefix,
            max_bytes=max_bytes,
            write_overflow_file=False,
        )

    def _latch_if_unresolved(
        self,
        res: Any,
        *,
        owner: str,
        operation: str,
        default_proc: str = "BmwIstaBridge.exe",
        vin_hint: str = "",
    ) -> dict[str, Any] | None:
        """Delegates to ExecutionOrchestrator.latch_unresolved_result (SSOT for UNKNOWN bus latching)."""
        latch = self.orch.latch_unresolved_result(
            res,
            owner=owner,
            operation=operation,
            default_proc=default_proc,
            vin_hint=vin_hint,
        )
        if latch is not None and isinstance(res, dict):
            res["ok"] = False
        return latch

    def _allowed_ta_result_roots(self, *, include_extended_parse_roots: bool = False) -> tuple[Path, ...]:
        """Single Source of Truth for allowed ISTA TestAutomation result directories (synced with C# GetAllowedWriteRoots)."""
        ispi_proto_root = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "BMW" / "ISPI" / "data" / "protocols" / "ISTA"
        if include_extended_parse_roots:
            # parse_result must NOT allow arbitrary directories under system %TEMP%
            return (
                self.cfg.paths.exports_dir,
                self.cfg.paths.data_dir / "ista_results",
                self.cfg.paths.ista_home / "Temp",
                self.cfg.paths.ista_home / "Logs",
                self.cfg.paths.ista_release_bin / "TestAutomationResult",
                ispi_proto_root,
            )
        return (
            self.cfg.paths.exports_dir,
            self.cfg.paths.data_dir / "ista_results",
            Path(tempfile.gettempdir()),
            self.cfg.paths.ista_home / "Temp",
            self.cfg.paths.ista_home / "Logs",
            self.cfg.paths.ista_release_bin / "TestAutomationResult",
            ispi_proto_root,
        )

    def _check_telemetry_freshness_hook(
        self,
        *,
        ctx: ResolvedExecutionContext,
        grant: LiveExecutionGrant,
        preflight: Any = None,
        freshness_check: Any = None,
        op: str = "",
    ) -> dict[str, Any] | None:
        """Invokes the pre-dispatch telemetry freshness check hook right before live client execution (P0-03)."""
        if callable(freshness_check):
            res = freshness_check()
            if isinstance(res, dict):
                return res
            return None

        for attr in ("assert_telemetry_fresh", "check_telemetry_freshness", "check_freshness", "freshness_check"):
            grant_hook = getattr(grant, attr, None)
            if callable(grant_hook):
                res = grant_hook()
                if isinstance(res, dict):
                    return res
                return None

        orch_grant_hook = getattr(self.orch, "assert_telemetry_fresh_for_grant", None)
        if callable(orch_grant_hook):
            res = orch_grant_hook(grant, ctx, op=op)
            if isinstance(res, dict):
                return res
            return None

        orch_hook = getattr(self.orch, "assert_telemetry_fresh_before_mutation", None)
        if callable(orch_hook):
            existing_spec = getattr(grant, "spec", None)
            if isinstance(existing_spec, GuardedPlanSpec):
                recheck_spec = existing_spec
            else:
                confirm_pn = getattr(grant, "confirm_vehicle_stationary_pn_brake", None)
                if confirm_pn is None and preflight is not None:
                    confirm_pn = getattr(preflight, "confirm_vehicle_stationary_pn_brake", None)
                recheck_spec = GuardedPlanSpec(
                    audit_event=f"pre_dispatch_freshness_{op or 'esys_batch'}",
                    op=op or "esys_batch",
                    risk=grant.risk,
                    bus_owner="esys",
                    bus_operation=f"esys_{op or 'batch'}",
                    confirm_vehicle_stationary_pn_brake=bool(confirm_pn) if confirm_pn is not None else False,
                    vin=ctx.vin,
                    interface=ctx.interface,
                    enet_ip=ctx.enet_ip,
                )
            res = orch_hook(recheck_spec, ctx)
            if isinstance(res, dict):
                return res
        return None

    def _build_guarded_esys_batch_callbacks(
        self,
        *,
        cmd: str,
        extras: list[str],
        no_conn_lower: set[str],
        should_attach_conn: bool,
        use_server: bool,
        log_prefix: str,
        secure_diagnostics: bool = False,
        freshness_check: Any = None,
        expected_dependencies: dict[str, list[str]] | None = None,
    ) -> tuple[Any, Any]:
        """Single Source of Truth for TOCTOU snapshot-rewriting, .properties target binding, and dry/live E-Sys batch runners."""
        esys_cwd = self.cfg.paths.esys_home / "lib" / "environment"
        cmd_l = cmd.lower()
        prop_target_cmds = {"-anflash", "-executefv", "-certexecution"}
        esys_cli = self.esys_cli
        esys_home = self.cfg.paths.esys_home
        input_token_indices = _iter_input_token_indices(extras, cmd_lower=cmd_l)

        # P0-05: Collect required .properties input dependencies explicitly at plan creation time (fail-closed on I/O errors)
        plan_dep_map: dict[str, list[str]] = (
            dict(expected_dependencies)
            if expected_dependencies is not None
            else _collect_properties_dependency_map(
                extras,
                inspect_all_text=(cmd_l in no_conn_lower),
                base_dir=esys_cwd,
                extra_base_dirs=(esys_home,),
                cmd_lower=cmd_l,
            )
        )

        def _map_arg(a: str, pm: dict[str, str]) -> str:
            s = str(a or "").strip()
            if s in pm:
                return pm[s]
            cand = _resolve_existing_path_candidates(s, esys_cwd, esys_home)
            if cand is not None:
                if str(cand) in pm:
                    return pm[str(cand)]
                try:
                    cand_res = str(cand.resolve())
                    if cand_res in pm:
                        return pm[cand_res]
                except OSError:
                    pass
            return a

        def _map_input_args(args_in: list[str], pm: dict[str, str]) -> list[str]:
            # P0-05: Never rewrite output arguments (-out/-file/-dir/-trace/-log/-setLogPath) into temporary snapshot dirs
            return [
                _map_arg(a, pm) if idx in input_token_indices else a
                for idx, a in enumerate(args_in)
            ]

        def _build_args(
            ctx: ResolvedExecutionContext,
            *,
            explicit_target: bool = False,
            path_map: dict[str, str] | None = None,
        ) -> tuple[list[str], str]:
            pm = path_map or {}
            b_args = [cmd] + _map_input_args(extras, pm)
            c_str = ""
            if should_attach_conn and not use_server:
                c_cfg = esys_cli.write_connection_config(
                    project=ctx.project,
                    vehicle_info=ctx.vehicle_info,
                    interface=ctx.interface,
                    enet_ip=ctx.enet_ip,
                    vin=ctx.vin,
                    secure_diagnostics=secure_diagnostics,
                    require_explicit_target=explicit_target,
                )
                c_str = str(c_cfg)
                b_args += ["-connection", c_str]
            return b_args, c_str

        def _dry_cb(ctx: ResolvedExecutionContext, pf: Any) -> dict[str, Any]:
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=bool(getattr(pf, "passed", False)))
            except ValueError as ve:
                return {
                    "ok": False,
                    "blocked_by_safety": True,
                    "error_code": "ERR_INVALID_INPUT",
                    "error": str(ve),
                }
            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=True, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        def _live_cb(ctx: ResolvedExecutionContext, _pf: Any, grant: LiveExecutionGrant) -> dict[str, Any]:
            snap_extras = _map_input_args(extras, grant.verified_path_map)
            try:
                _rewrite_snapshotted_properties_files(
                    snap_extras,
                    grant.verified_path_map,
                    inspect_all_text=(cmd_l in no_conn_lower),
                    base_dirs=(esys_cwd, esys_home),
                    cmd_lower=cmd_l,
                    expected_dependencies=plan_dep_map,
                )
            except (OSError, ValueError, RuntimeError) as rw_exc:
                return {
                    "ok": False,
                    "error_code": "ERR_SAFETY_BLOCKED",
                    "blocked_by_safety": True,
                    "error": (
                        f"Failed to rewrite or verify snapshotted .properties files before E-Sys execution: {rw_exc}"
                    ),
                }
            if cmd_l in no_conn_lower:
                prop_err = _validate_properties_target_binding(
                    snap_extras,
                    expected_vin=ctx.vin,
                    expected_ip=ctx.enet_ip,
                    expected_port=_default_psdz_port(ctx.interface),
                    base_dir=esys_cwd,
                    extra_base_dirs=(esys_home,),
                    require_bound_target=(not use_server and cmd_l in prop_target_cmds),
                )
                if prop_err:
                    return {"ok": False, "error_code": "ERR_SAFETY_BLOCKED", "blocked_by_safety": True, "error": prop_err}
            try:
                b_args, c_str = _build_args(ctx, explicit_target=True, path_map=grant.verified_path_map)
            except ValueError as ve:
                return {"ok": False, "error_code": "ERR_INVALID_INPUT", "error": str(ve)}

            # P0-03: Re-check telemetry freshness right before invoking E-Sys client after prep/staging completes
            stale_err = self._check_telemetry_freshness_hook(
                ctx=ctx,
                grant=grant,
                preflight=_pf,
                freshness_check=freshness_check,
                op=cmd_l,
            )
            if stale_err is not None:
                return stale_err

            r = esys_cli.run_batch(b_args, use_server=use_server, dry_run=False, log_prefix=log_prefix)
            if c_str:
                r["connection_config"] = c_str
            return r

        return _dry_cb, _live_cb

    def _infer_vehicle_architecture(
        self,
        *,
        series_hint: str = "",
        vin_hint: str = "",
        ctx_prev: dict[str, Any] | None = None,
        interface: str = "",
        target: str = "",
    ) -> str:
        """Infers BMW vehicle architecture from series/VIN/cached context — NEVER from the adapter type (ENET vs K+DCAN)!"""
        if series_hint.strip():
            arch = str(resolve_bmw_platform(series_hint).get("architecture") or "")
            if arch and arch != "UNKNOWN":
                return arch
        if is_valid_vin(vin_hint):
            vd = self.ista_kb.decode_vin_offline(vin_hint.strip().upper())
            ch = str((vd.get("type_code_info") or {}).get("chassis") or "").split()
            if ch:
                arch = str(resolve_bmw_platform(ch[0]).get("architecture") or "")
                if arch and arch != "UNKNOWN":
                    return arch
        if ctx_prev and ctx_prev.get("architecture"):
            # Only reuse cached architecture when 3-way interface family (dcan/icom/enet) & target match (#161)
            prev_fam = _interface_family_3way(str(ctx_prev.get("interface") or ""))
            cur_fam = _interface_family_3way(interface)
            if cur_fam and prev_fam and prev_fam != cur_fam:
                return ""
            prev_tgt = str(ctx_prev.get("target_ip") or "").strip().upper()
            cur_tgt = (target or "").strip().upper()
            if cur_tgt and prev_tgt and cur_tgt != prev_tgt:
                return ""
            return str(ctx_prev["architecture"])
        return ""

    def _probe_live_architecture_with_prg(
        self,
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> tuple[str, str]:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) and returns `(arch, matched_func_prg)`."""
        if hint_arch:
            return hint_arch, ""
        for fprg, arch_name in (
            ("f01", "BN2020_F_G_I"),
            ("e89x", "BN2000_E_SERIES"),
            ("e60", "BN2000_E_SERIES"),
            ("e65", "BN2000_E_SERIES"),
            ("e70", "BN2000_E_SERIES"),
            ("r56", "BN2000_E_SERIES"),
            ("rr1", "BN2000_E_SERIES"),
            ("x_k001", "MOTORRAD"),
            ("x_ks01", "MOTORRAD"),
            ("x_x001", "MOTORRAD"),
            ("mrk24", "MOTORRAD"),
        ):
            pr = self.ista_net.call("ediabas_job", {"sgbd": fprg, "job": "IDENT_FUNKTIONAL", "interface": interface, "remote_host": target})
            lt_pr = self._latch_if_unresolved(pr, owner=owner, operation=f"probe_arch_{fprg}", default_proc="BmwIstaBridge.exe")
            if lt_pr is not None:
                raise UnresolvedExecutionError(
                    f"Live architecture probe '{fprg}.IDENT_FUNKTIONAL' ended in UNKNOWN/timeout state; bus latched safely.",
                    latch=lt_pr,
                    result=pr,
                    operation=f"probe_arch_{fprg}",
                )
            if pr.get("ok"):
                return arch_name, fprg
            if _is_hard_ediabas_init_error(pr):
                break
        return fallback_arch or "BN2020_F_G_I", ""

    def _probe_live_architecture(
        self,
        *,
        interface: str,
        target: str,
        hint_arch: str = "",
        fallback_arch: str = "BN2020_F_G_I",
        owner: str = "ediabas",
    ) -> str:
        """Probes functional SGBDs (BN2020 f01 vs BN2000 E-series vs Motorrad) inside an active EDIABAS session."""
        arch_out, _ = self._probe_live_architecture_with_prg(
            interface=interface, target=target, hint_arch=hint_arch, fallback_arch=fallback_arch, owner=owner
        )
        return arch_out
