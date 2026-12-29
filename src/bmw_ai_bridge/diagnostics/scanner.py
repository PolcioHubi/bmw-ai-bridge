from __future__ import annotations

import inspect
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ..arbiter import UnresolvedExecutionError
from ..mcp_helpers import extract_first_value, parse_all_dtc_hex_candidates, parse_dtc_hex
from ..mcp_helpers.responses import collect_ediabas_vin_candidates
from .completeness import OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS, compute_scan_completeness
from .dtc import (
    extract_unparsed_fault_fields,
    is_ecu_not_fitted_response,
    is_ecu_transport_error,
    is_unresolved_response,
)


def project_decoded_dtc(
    f: dict[str, Any],
    *,
    decode_faults: bool = False,
    include_freeze_frames: bool = False,
) -> dict[str, Any]:
    """Single canonical MCP projection for decoded DTC entries (#43).

    Preserves OCM description provenance, `description_suggestions`, `description_uncertain`,
    and `conflicting_codes` in both compact and full modes without promoting suggestions to
    confirmed descriptions.
    """
    out: dict[str, Any] = {
        "fault_hex": f.get("fault_hex", ""),
        "ecu_text": f.get("ecu_text", ""),
        "status": f.get("status", ""),
    }
    if f.get("raw_code") is not None:
        out["raw_code"] = f["raw_code"]
    if f.get("unparsed_dtc"):
        out["unparsed_dtc"] = True
    if f.get("conflicting_codes"):
        out["conflicting_codes"] = f["conflicting_codes"]
    if f.get("description"):
        out["description"] = f["description"]
    if f.get("description_source"):
        out["description_source"] = f["description_source"]
    if f.get("opencafdmap_dtc_hits"):
        out["opencafdmap_dtc_hits"] = f["opencafdmap_dtc_hits"]
    if f.get("description_suggestions"):
        out["description_suggestions"] = f["description_suggestions"]
    if f.get("description_uncertain"):
        out["description_uncertain"] = True
    if f.get("description_uncertainty_reason"):
        out["description_uncertainty_reason"] = f["description_uncertainty_reason"]
    if decode_faults:
        out["prg_hits"] = f.get("prg_hits", [])
    if f.get("prg_lookup_error"):
        out["prg_lookup_error"] = f["prg_lookup_error"]
    if "ista_kb_top" in f:
        out["ista_kb_top"] = f["ista_kb_top"]
    if f.get("ista_kb_error"):
        out["ista_kb_error"] = f["ista_kb_error"]
    if include_freeze_frames:
        out["freeze_frame"] = f.get("freeze_frame")
        if "detail_partial" in f:
            out["detail_partial"] = f["detail_partial"]
    if f.get("freeze_frame_error"):
        out["freeze_frame_error"] = f["freeze_frame_error"]
    if f.get("detail_partial_reasons"):
        out["detail_partial_reasons"] = f["detail_partial_reasons"]
    return out


def extract_ecu_physical_identity(
    ident_res: dict[str, Any] | None,
    *,
    fallback_prg: str = "",
) -> tuple[str, str] | None:
    """Extracts canonical physical ECU identity `(real_prg, ecu_addr_hex)` from an IDENT response (audit #23).

    Returns `None` when either `real_prg` or `ecu_addr` is missing so callers never assume
    independence for unidentified modules.
    """
    if not isinstance(ident_res, dict):
        return None
    real_prg = str(extract_first_value(ident_res, ("VARIANTE", "ECU_SGBD")) or fallback_prg or "").strip().lower()
    raw_adr_obj = extract_first_value(ident_res, ("ID_SG_ADR", "ADR", "ECU_ADR"))
    if isinstance(raw_adr_obj, int) and not isinstance(raw_adr_obj, bool):
        ecu_addr_raw = f"0x{raw_adr_obj:02x}"
    else:
        s_adr = str(raw_adr_obj or "").strip().lower()
        m_adr = re.fullmatch(r"(?:0x)?([0-9a-f]{1,4})", s_adr)
        ecu_addr_raw = f"0x{int(m_adr.group(1), 16):02x}" if m_adr else s_adr
    return (real_prg, ecu_addr_raw) if (real_prg and ecu_addr_raw) else None


def evaluate_ediabas_result_completeness(res: dict[str, Any] | None) -> list[str]:
    """Shared completeness/truncation check for IDENT, FS_LESEN, and FS_LESEN_DETAIL responses.

    Returns a list of machine-readable partial-read reasons (empty list means complete).
    """
    if not isinstance(res, dict):
        return []
    reasons: list[str] = []
    if res.get("sets_truncated"):
        reasons.append("sets_truncated")
    unread_sets = int(res.get("unread_sets_count") or 0)
    if unread_sets > 0:
        reasons.append(f"unread_sets_count={unread_sets}")
    if res.get("fields_truncated"):
        reasons.append("fields_truncated")
    unread_fields = int(res.get("unread_fields_count") or 0)
    if unread_fields > 0:
        reasons.append(f"unread_fields_count={unread_fields}")
    if res.get("binary_truncated"):
        reasons.append("binary_truncated")
    if res.get("data_loss"):
        reasons.append("data_loss")
    if res.get("read_incomplete"):
        reasons.append("read_incomplete")
    is_broadcast = res.get("is_broadcast")
    broadcast_missing_status = int(res.get("broadcast_missing_job_status_sets") or 0)
    legacy_missing_status = int(res.get("missing_ecu_job_status_sets") or 0)
    # #35: Single-ECU jobs (is_broadcast=False) place JOB_STATUS in Set 0 while data sets 1..N omit it.
    missing_status_sets = (
        broadcast_missing_status
        if is_broadcast is False
        else max(broadcast_missing_status, legacy_missing_status)
    )
    if missing_status_sets > 0:
        reasons.append(f"missing_ecu_job_status_sets={missing_status_sets}")
    if (
        res.get("missing_job_status")
        or res.get("job_status_missing")
        or str(res.get("job_status") or "").strip().upper() == "MISSING_JOB_STATUS"
    ):
        reasons.append("missing_job_status")
    if res.get("partial_ecu_errors"):
        reasons.append("partial_ecu_errors")
    return reasons


@dataclass
class EcuScanEntry:
    group: str
    sgbd: str
    responding: bool
    ident: dict[str, Any] | None = None
    fs_lesen: dict[str, Any] | None = None
    dtc_read_ok: bool | None = None
    dtc_read_error: str = ""
    faults: list[dict[str, Any]] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanSummary:
    ok: bool
    init_ok: bool
    init_result: dict[str, Any] | None
    probed_ecus: int
    responding_ecus: int
    dtc_reads_ok: int
    dtc_reads_failed: int
    dtc_failed_ecus: list[str]
    dtc_scan_complete: bool
    coverage_ratio: float
    scan_status: str
    partial_scan: bool
    discovered_ecus: dict[str, str]
    ecus: list[EcuScanEntry]
    faults_summary: list[dict[str, Any]]
    warnings: list[str]
    budget_exceeded: bool
    elapsed_s: float
    partial_detail_frames: list[dict[str, Any]] = field(default_factory=list)


class EdiabasScanner:
    """Unified, fail-closed EDIABAS ECU & DTC scanner shared across health report, vehicle test, pre-purchase audit, and DTC backup.

    Guarantees ONE consistent implementation for:
      - `ediabas_init` validation
      - Monotonic lease time budget (`max_duration_s`)
      - Immediate fail-fast + bus latching on ANY `UNKNOWN` / `process_left_running` / `detach_worker` response
      - Canonical `IDENT` -> `VARIANTE` -> `FS_LESEN` -> optional `FS_LESEN_DETAIL` & DTC decoding
      - Single 85% completeness formula (`compute_scan_completeness`)
    """

    def __init__(
        self,
        ista_net: Any,
        *,
        ista_kb: Any | None = None,
        ocm_store: Any | None = None,
        ocm_store_factory: Callable[[], Any | None] | None = None,
        latch_fn: Callable[[dict[str, Any], str], dict[str, Any] | None] | None = None,
    ) -> None:
        self._ista_net = ista_net
        self._ista_kb = ista_kb
        self._ocm_store = ocm_store
        self._ocm_store_factory = ocm_store_factory
        self._ocm_store_resolved = ocm_store is not None
        self._latch_fn = latch_fn

    def _get_ocm_store(self) -> Any | None:
        if self._ocm_store_resolved:
            return self._ocm_store
        self._ocm_store_resolved = True
        if self._ocm_store_factory is None:
            return None
        try:
            store = self._ocm_store_factory()
            if store is not None and getattr(store, "available", False):
                self._ocm_store = store
        except Exception:  # noqa: BLE001
            self._ocm_store = None
        return self._ocm_store

    def _call_checked(self, op_tag: str, cmd: str, params: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        call_params = dict(params)
        call_kwargs: dict[str, Any] = {}
        call_fn = self._ista_net.call
        if deadline is not None:
            rem_s = min(60.0, deadline - time.monotonic())
            if rem_s < 5.0:
                return {"ok": False, "error_code": "ERR_SCAN_BUDGET", "execution_outcome": "NOT_SENT"}
            if cmd == "ediabas_job":
                call_params["timeout_ms"] = min(int((rem_s - 2.0) * 1000), int(call_params.get("timeout_ms") or 60000))
            accepts_timeout_s = True
            try:
                sig = inspect.signature(call_fn)
                if "deadline_mono" in sig.parameters:
                    call_kwargs["deadline_mono"] = min(deadline, time.monotonic() + rem_s)
                accepts_timeout_s = "timeout_s" in sig.parameters or any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
                )
            except (TypeError, ValueError):
                accepts_timeout_s = True
            if accepts_timeout_s:
                call_kwargs["timeout_s"] = min(60.0, rem_s)
        res = call_fn(cmd, call_params, **call_kwargs)
        if is_unresolved_response(res):
            latch: dict[str, Any] | None = None
            if (
                isinstance(res, dict)
                and res.get("bus_latched_unresolved") is True
                and isinstance(res.get("unresolved_operation"), dict)
            ):
                latch = dict(res["unresolved_operation"])
            elif self._latch_fn is not None:
                latch = self._latch_fn(res, op_tag)
            elif isinstance(res, dict) and isinstance(res.get("unresolved_operation"), dict):
                latch = dict(res["unresolved_operation"])
            raise UnresolvedExecutionError(
                f"EDIABAS scan aborted immediately because '{op_tag}' returned UNKNOWN/process_left_running; bus latched safely.",
                latch=latch,
                result=res if isinstance(res, dict) else {"raw": res},
                operation=op_tag,
            )
        return res if isinstance(res, dict) else {"ok": False, "raw": res}

    def scan_ecus(
        self,
        targets: list[str],
        *,
        interface: str,
        remote_host: str,
        op_prefix: str = "ediabas_scan",
        init_first: bool = False,
        run_ident: bool = True,
        read_dtcs: bool = True,
        include_freeze_frames: bool = False,
        decode_prg_dtcs: bool = False,
        decode_kb_dtcs: bool = False,
        model_filter: str = "",
        max_duration_s: float | None = 120.0,
        on_ident_hook: Callable[[str, str, dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> ScanSummary:
        t0 = time.monotonic()
        deadline = (t0 + max(1.0, float(max_duration_s))) if max_duration_s is not None else None
        init_res: dict[str, Any] | None = None

        if init_first:
            init_res = self._call_checked(
                f"{op_prefix}_init",
                "ediabas_init",
                {"interface": interface, "remote_host": remote_host},
                deadline=deadline,
            )
            if not init_res.get("ok"):
                init_budget_exceeded = init_res.get("error_code") == "ERR_SCAN_BUDGET" or (deadline is not None and time.monotonic() >= deadline)
                return ScanSummary(
                    ok=False,
                    init_ok=False,
                    init_result=init_res,
                    probed_ecus=0,
                    responding_ecus=0,
                    dtc_reads_ok=0,
                    dtc_reads_failed=0,
                    dtc_failed_ecus=[],
                    dtc_scan_complete=False,
                    coverage_ratio=0.0,
                    scan_status="init_failed",
                    partial_scan=False,
                    discovered_ecus={},
                    ecus=[],
                    faults_summary=[],
                    warnings=[f"EDIABAS init failed: {init_res.get('error_text') or init_res.get('error') or 'init_failed'}"],
                    budget_exceeded=init_budget_exceeded,
                    elapsed_s=round(time.monotonic() - t0, 3),
                    partial_detail_frames=[],
                )

        ecus: list[EcuScanEntry] = []
        faults_summary: list[dict[str, Any]] = []
        partial_detail_frames: list[dict[str, Any]] = []
        discovered: dict[str, str] = {}
        responding = 0
        dtc_reads_ok = 0
        dtc_reads_failed = 0
        dtc_failed_ecus: list[str] = []
        budget_exceeded = False
        extra_warnings: list[str] = []

        if not run_ident and not read_dtcs:
            raise ValueError("EdiabasScanner.scan_ecus requires at least one of run_ident=True or read_dtcs=True")

        # Deduplicate target list case-insensitively while preserving order (#467)
        dedup_targets: list[str] = []
        seen_target_names: set[str] = set()
        for t in targets:
            t_norm = str(t or "").strip()
            if not t_norm:
                continue
            t_key = t_norm.lower()
            if t_key in seen_target_names:
                continue
            seen_target_names.add(t_key)
            dedup_targets.append(t_norm)
        targets = dedup_targets
        seen_ecu_identities: set[tuple[str, str]] = set()
        seen_ecu_vins: dict[tuple[str, str], set[str]] = {}
        failed_ecu_identities: dict[tuple[str, str], int] = {}
        skipped_alias_count = 0
        skipped_optional_unfitted_count = 0
        ident_transport_errors = 0
        ident_partial_loss = False

        for idx, sgbd in enumerate(targets):
            # Check deadline BEFORE idx == 0 as well so init overrun never starts IDENT past budget (#468)
            if deadline is not None and deadline - time.monotonic() < 5.0:
                budget_exceeded = True
                extra_warnings.append(
                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded after {idx}/{len(targets)} ECU(s); remaining ECUs were not probed."
                )
                break

            real_prg = ""
            ecu_addr_raw = ""
            ident_res: dict[str, Any] | None = None
            ecu_id_key: tuple[str, str] | None = None
            hook_extra: dict[str, Any] = {}
            if run_ident:
                ident_res = self._call_checked(
                    f"{op_prefix}_ident_{sgbd}",
                    "ediabas_job",
                    {"sgbd": sgbd, "job": "IDENT", "interface": interface, "remote_host": remote_host},
                    deadline=deadline,
                )
                if not ident_res.get("ok"):
                    is_unfitted = is_ecu_not_fitted_response(ident_res)
                    is_transport = is_ecu_transport_error(ident_res)
                    if is_unfitted and sgbd.lower() in OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS:
                        skipped_optional_unfitted_count += 1
                    elif is_transport:
                        ident_transport_errors += 1
                    if deadline is not None and time.monotonic() >= deadline:
                        budget_exceeded = True
                        extra_warnings.append(
                            f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during IDENT on {sgbd}."
                        )
                    ecus.append(
                        EcuScanEntry(
                            group=sgbd,
                            sgbd=sgbd,
                            responding=False,
                            ident=ident_res,
                            extra={
                                "error": str(ident_res.get("error_text") or ident_res.get("error") or ""),
                                "not_fitted": is_unfitted,
                            },
                        )
                    )
                    continue
                real_prg = str(extract_first_value(ident_res, ("VARIANTE", "ECU_SGBD")) or "").strip().lower()
                raw_adr_obj = extract_first_value(ident_res, ("ID_SG_ADR", "ADR", "ECU_ADR"))
                if isinstance(raw_adr_obj, int) and not isinstance(raw_adr_obj, bool):
                    ecu_addr_raw = f"0x{raw_adr_obj:02x}"
                else:
                    s_adr = str(raw_adr_obj or "").strip().lower()
                    m_adr = re.fullmatch(r"(?:0x)?([0-9a-f]{1,4})", s_adr)
                    ecu_addr_raw = f"0x{int(m_adr.group(1), 16):02x}" if m_adr else s_adr
                ecu_id_key = (real_prg, ecu_addr_raw) if (real_prg and ecu_addr_raw) else None
                if ecu_id_key is not None:
                    hook_extra["physical_ecu_id"] = ecu_id_key
                    hook_extra["ecu_addr"] = ecu_addr_raw
                vin_info = collect_ediabas_vin_candidates(ident_res)
                ident_full_vins: list[str] = list(vin_info["full_vins"])
                ident_short_vins: list[str] = list(vin_info["short_vins"])
                ident_all_vins: list[str] = list(dict.fromkeys([*ident_full_vins, *ident_short_vins]))
                if vin_info["vin_conflict"]:
                    hook_extra["vin_conflict"] = True
                    hook_extra["conflicting_vins"] = list(ident_full_vins)
                    extra_warnings.append(
                        f"Conflicting full 17-char VINs in IDENT on {real_prg or sgbd}: {ident_full_vins}."
                    )
                ident_partial_reasons = evaluate_ediabas_result_completeness(ident_res)
                if ident_partial_reasons:
                    ident_partial_loss = True
                    extra_warnings.append(
                        f"Partial EDIABAS result loss during IDENT on {real_prg or sgbd} ({', '.join(ident_partial_reasons)})."
                    )
                # Deduplicate alias targets ONLY AFTER inspecting all VIN candidates and IDENT completeness (#483, #484, #497, #41)
                if ecu_id_key is not None and ecu_id_key in seen_ecu_identities:
                    discovered[sgbd.lower()] = real_prg
                    prev_vins = seen_ecu_vins.setdefault(ecu_id_key, set())
                    prev_full = {v for v in prev_vins if len(v) == 17}
                    all_full = prev_full | set(ident_full_vins)
                    cross_alias_conflict = len(all_full) > 1
                    if cross_alias_conflict:
                        extra_warnings.append(
                            f"Conflicting full 17-char VINs across ECU alias {sgbd} ({real_prg}): {sorted(all_full)}."
                        )
                    new_vins = [v for v in ident_all_vins if v not in prev_vins]
                    if new_vins or vin_info["vin_conflict"] or cross_alias_conflict or ident_partial_reasons:
                        prev_vins.update(new_vins)
                        if on_ident_hook is not None:
                            on_ident_hook(sgbd, real_prg, ident_res)
                    skipped_alias_count += 1
                    continue
                if ecu_id_key is not None and ident_all_vins:
                    seen_ecu_vins.setdefault(ecu_id_key, set()).update(ident_all_vins)
                if ecu_id_key is None or ecu_id_key not in failed_ecu_identities:
                    responding += 1
                if real_prg:
                    discovered[sgbd.lower()] = real_prg
                if on_ident_hook is not None:
                    ext = on_ident_hook(sgbd, real_prg, ident_res)
                    if isinstance(ext, dict):
                        hook_extra.update(ext)

            if not read_dtcs:
                if ecu_id_key is not None:
                    seen_ecu_identities.add(ecu_id_key)
                if deadline is not None and time.monotonic() >= deadline:
                    budget_exceeded = True
                    extra_warnings.append(
                        f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during IDENT on {sgbd}."
                    )
                ecus.append(
                    EcuScanEntry(
                        group=sgbd,
                        sgbd=real_prg or sgbd,
                        responding=True,
                        ident=ident_res,
                        extra=hook_extra,
                    )
                )
                continue

            if deadline is not None and deadline - time.monotonic() < 5.0:
                budget_exceeded = True
                extra_warnings.append(
                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded before FS_LESEN on {sgbd}; remaining ECUs/DTC reads skipped."
                )
                if run_ident:
                    if ecu_id_key is not None and ecu_id_key in failed_ecu_identities:
                        skipped_alias_count += 1
                    else:
                        dtc_reads_failed += 1
                        dtc_failed_ecus.append(real_prg or sgbd)
                        ecus.append(
                            EcuScanEntry(
                                group=sgbd,
                                sgbd=real_prg or sgbd,
                                responding=True,
                                ident=ident_res,
                                dtc_read_ok=False,
                                dtc_read_error="budget_exceeded",
                                extra=hook_extra,
                            )
                        )
                break

            fs_res = self._call_checked(
                f"{op_prefix}_fs_{sgbd}",
                "ediabas_job",
                {"sgbd": sgbd, "job": "FS_LESEN", "interface": interface, "remote_host": remote_host},
                deadline=deadline,
            )
            if deadline is not None and time.monotonic() >= deadline:
                budget_exceeded = True
                extra_warnings.append(
                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during FS_LESEN on {sgbd}."
                )
            fs_partial_reasons = evaluate_ediabas_result_completeness(fs_res)
            fs_partial_loss = bool(fs_partial_reasons)
            if not fs_res.get("ok"):
                if not run_ident:
                    dtc_reads_failed += 1
                    dtc_failed_ecus.append(sgbd)
                    ecus.append(
                        EcuScanEntry(
                            group=sgbd,
                            sgbd=sgbd,
                            responding=False,
                            fs_lesen=fs_res,
                            dtc_read_ok=False,
                            dtc_read_error=str(fs_res.get("error_text") or fs_res.get("error") or "FS_LESEN failed"),
                        )
                    )
                    continue
                if ecu_id_key is not None and ecu_id_key in failed_ecu_identities:
                    prev_entry = ecus[failed_ecu_identities[ecu_id_key]]
                    prev_entry.extra.setdefault("dtc_observations", []).append(
                        {
                            "group": sgbd,
                            "sgbd": real_prg or sgbd,
                            "status": "failed",
                            "ok": False,
                            "partial_loss": False,
                            "partial_reasons": [],
                            "error": str(fs_res.get("error_text") or fs_res.get("error") or "FS_LESEN failed"),
                            "fault_codes": [],
                            "fault_count": 0,
                        }
                    )
                    skipped_alias_count += 1
                    continue
                dtc_reads_failed += 1
                dtc_failed_ecus.append(real_prg or sgbd)
                if ecu_id_key is not None:
                    failed_ecu_identities[ecu_id_key] = len(ecus)
                fail_err_msg = str(fs_res.get("error_text") or fs_res.get("error") or "FS_LESEN failed")
                fail_extra = dict(hook_extra)
                fail_extra["dtc_observations"] = [
                    {
                        "group": sgbd,
                        "sgbd": real_prg or sgbd,
                        "status": "failed",
                        "ok": False,
                        "partial_loss": False,
                        "partial_reasons": [],
                        "error": fail_err_msg,
                        "fault_codes": [],
                        "fault_count": 0,
                    }
                ]
                ecus.append(
                    EcuScanEntry(
                        group=sgbd,
                        sgbd=real_prg or sgbd,
                        responding=True,
                        ident=ident_res,
                        fs_lesen=fs_res,
                        dtc_read_ok=False,
                        dtc_read_error=fail_err_msg,
                        extra=fail_extra,
                    )
                )
                continue

            # P1-42: Parse available DTC rows BEFORE merging alias attempts so partial reads on a
            # secondary alias never lose decoded fault codes.
            dtc_hint = real_prg if real_prg else ("" if sgbd.lower().startswith(("g_", "d_")) else sgbd)
            ecu_faults: list[dict[str, Any]] = []
            ff_budget_warned = False
            decode_budget_warned = False
            for row in (fs_res.get("sets") or [])[1:]:
                if not isinstance(row, dict):
                    continue
                row_u = {str(k).upper(): v for k, v in row.items()}
                code_hex = parse_dtc_hex(row)
                if not code_hex:
                    # Preserve unrecognized/malformed stored fault rows instead of silently dropping them!
                    # Only skip pure status/header-only rows (e.g. F_VERSION, _REQUEST/_RESPONSE, zero placeholders) (#504).
                    meaningful_fault_keys = extract_unparsed_fault_fields(row)
                    if not meaningful_fault_keys:
                        continue
                    unparsed_entry: dict[str, Any] = {
                        "sgbd": real_prg or sgbd,
                        "group": sgbd,
                        "fault_hex": "",
                        "unparsed_dtc": True,
                        "raw_code": str(
                            row_u.get("F_ORT_NR")
                            or row_u.get("F_ORT")
                            or row_u.get("F_HEX_CODE")
                            or row_u.get("F_ORT_HEX")
                            or row_u.get("DTC")
                            or ""
                        ),
                        "ecu_text": str(row_u.get("F_ORT_TEXT") or ""),
                        "status": row_u.get("F_VORHANDEN_TEXT", row_u.get("F_VORHANDEN_NR", "")),
                    }
                    ecu_faults.append(unparsed_entry)
                    extra_warnings.append(
                        f"Unrecognized stored fault row on {real_prg or sgbd} (raw_code={unparsed_entry['raw_code']!r}); preserved as unparsed_dtc."
                    )
                    continue
                cand_codes = parse_all_dtc_hex_candidates(row)
                distinct_cands = {c.lstrip("0") or "0" for _fk, c in cand_codes}
                entry: dict[str, Any] = {
                    "sgbd": real_prg or sgbd,
                    "group": sgbd,
                    "fault_hex": code_hex,
                    "ecu_text": row_u.get("F_ORT_TEXT", ""),
                    "status": row_u.get("F_VORHANDEN_TEXT", row_u.get("F_VORHANDEN_NR", "")),
                }
                if len(distinct_cands) > 1:
                    entry["conflicting_codes"] = {fk: c for fk, c in cand_codes}
                    extra_warnings.append(
                        f"Conflicting DTC code fields in single FS_LESEN row on {real_prg or sgbd}: {entry['conflicting_codes']}"
                    )
                if include_freeze_frames:
                    if deadline is not None and deadline - time.monotonic() < 5.0:
                        budget_exceeded = True
                        if not ff_budget_warned:
                            ff_budget_warned = True
                            extra_warnings.append(
                                f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during FS_LESEN_DETAIL on {sgbd}; remaining freeze frames skipped."
                            )
                        entry["freeze_frame"] = None
                    else:
                        ff = self._call_checked(
                            f"{op_prefix}_ff_{sgbd}",
                            "ediabas_job",
                            {"sgbd": sgbd, "job": "FS_LESEN_DETAIL", "args": f"0x{code_hex}", "interface": interface, "remote_host": remote_host},
                            deadline=deadline,
                        )
                        if ff.get("ok"):
                            entry["freeze_frame"] = ff.get("sets")
                            ff_partial_reasons = evaluate_ediabas_result_completeness(ff)
                            if ff_partial_reasons:
                                entry["detail_partial"] = True
                                entry["detail_partial_reasons"] = ff_partial_reasons
                                partial_detail_frames.append({
                                    "sgbd": real_prg or sgbd,
                                    "group": sgbd,
                                    "fault_hex": code_hex,
                                    "reasons": list(ff_partial_reasons),
                                })
                                extra_warnings.append(
                                    f"Partial freeze-frame read (FS_LESEN_DETAIL) for DTC {code_hex} on {real_prg or sgbd}: {', '.join(ff_partial_reasons)}."
                                )
                            else:
                                entry["detail_partial"] = False
                        else:
                            entry["freeze_frame"] = None
                            ff_err = str(ff.get("error_text") or ff.get("error") or "FS_LESEN_DETAIL failed")
                            entry["freeze_frame_error"] = ff_err
                            extra_warnings.append(
                                f"Freeze frame read (FS_LESEN_DETAIL) failed for DTC {code_hex} on {real_prg or sgbd}: {ff_err}"
                            )
                        if deadline is not None and time.monotonic() >= deadline:
                            budget_exceeded = True
                            if not ff_budget_warned:
                                ff_budget_warned = True
                                extra_warnings.append(
                                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during FS_LESEN_DETAIL on {sgbd}."
                                )
                if decode_prg_dtcs:
                    if deadline is not None and time.monotonic() >= deadline:
                        budget_exceeded = True
                        if not decode_budget_warned:
                            decode_budget_warned = True
                            extra_warnings.append(
                                f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during DTC decoding on {sgbd}; remaining PRG/KB lookups skipped."
                            )
                        entry["prg_hits"] = []
                    else:
                        try:
                            prg_hit = self._call_checked(
                                f"{op_prefix}_dtc_lookup_{sgbd}",
                                "ediabas_lookup_dtc",
                                {"fault_hex": code_hex, "sgbd_hint": dtc_hint, "limit": 3},
                                deadline=deadline,
                            )
                            if isinstance(prg_hit, dict) and prg_hit.get("ok") is False:
                                entry["prg_hits"] = []
                                p_err = str(prg_hit.get("error") or prg_hit.get("error_text") or "ediabas_lookup_dtc returned ok=False")
                                entry["prg_lookup_error"] = p_err
                                extra_warnings.append(
                                    f"PRG DTC enrichment failed for {code_hex} on {real_prg or sgbd}: {p_err}"
                                )
                            else:
                                entry["prg_hits"] = (prg_hit.get("hits") or [])[:2] if isinstance(prg_hit, dict) else []
                        except UnresolvedExecutionError:
                            raise
                        except Exception as prg_err:  # noqa: BLE001
                            entry["prg_hits"] = []
                            entry["prg_lookup_error"] = f"{type(prg_err).__name__}: {prg_err}"
                            extra_warnings.append(
                                f"PRG DTC enrichment failed for {code_hex} on {real_prg or sgbd}: {type(prg_err).__name__}: {prg_err}"
                            )
                        if deadline is not None and time.monotonic() >= deadline:
                            budget_exceeded = True
                            if not decode_budget_warned:
                                decode_budget_warned = True
                                extra_warnings.append(
                                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during PRG DTC decoding on {sgbd}."
                                )
                if decode_kb_dtcs and self._ista_kb is not None:
                    if deadline is not None and time.monotonic() >= deadline:
                        budget_exceeded = True
                        if not decode_budget_warned:
                            decode_budget_warned = True
                            extra_warnings.append(
                                f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during DTC decoding on {sgbd}; remaining PRG/KB lookups skipped."
                            )
                        entry["ista_kb_top"] = []
                    else:
                        try:
                            kb_hit = self._ista_kb.lookup_fault_in_kb(code_hex, model_filter=model_filter, limit=2)
                            if isinstance(kb_hit, dict) and kb_hit.get("ok") is False:
                                entry["ista_kb_top"] = []
                                k_err = str(kb_hit.get("error") or "lookup_fault_in_kb returned ok=False")
                                entry["ista_kb_error"] = k_err
                                extra_warnings.append(
                                    f"ISTA KB enrichment failed for DTC {code_hex} on {real_prg or sgbd}: {k_err}"
                                )
                            else:
                                entry["ista_kb_top"] = [
                                    {"doc_id": r["doc_id"], "doc_type": r["doc_type"], "title": r["title"]}
                                    for r in (kb_hit.get("results") or [])[:2]
                                ]
                        except Exception as kb_err:  # noqa: BLE001
                            entry["ista_kb_top"] = []
                            entry["ista_kb_error"] = f"{type(kb_err).__name__}: {kb_err}"
                            extra_warnings.append(
                                f"ISTA KB enrichment failed for DTC {code_hex} on {real_prg or sgbd}: {type(kb_err).__name__}: {kb_err}"
                            )
                        if deadline is not None and time.monotonic() >= deadline:
                            budget_exceeded = True
                            if not decode_budget_warned:
                                decode_budget_warned = True
                                extra_warnings.append(
                                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded during ISTA KB decoding on {sgbd}."
                                )
                need_ocm_fallback = (decode_kb_dtcs and not entry.get("ista_kb_top")) or (
                    decode_prg_dtcs and not entry.get("prg_hits") and not str(entry.get("ecu_text") or "").strip()
                )
                if need_ocm_fallback and (deadline is None or time.monotonic() < deadline):
                    ocm_store = self._get_ocm_store()
                    if ocm_store is not None and getattr(ocm_store, "available", False):
                        try:
                            from ..cafd_norm import normalize_ecu_addr

                            norm_ecu_addr = normalize_ecu_addr(ecu_addr_raw) if ecu_addr_raw else ""
                            ecu_addr_hex = f"0x{norm_ecu_addr}" if norm_ecu_addr else ""
                            has_direct_desc = bool(
                                str(entry.get("ecu_text") or "").strip()
                                or str(entry.get("description") or "").strip()
                            )
                            if norm_ecu_addr:
                                ocm_hit = ocm_store.lookup_dtc(code_hex, ecu_addr=ecu_addr_hex, limit=2)
                                raw_hits = list(ocm_hit.get("hits") or []) if isinstance(ocm_hit, dict) and ocm_hit.get("ok") else []
                                exact_hits = [
                                    h for h in raw_hits
                                    if isinstance(h, dict) and normalize_ecu_addr(str(h.get("ecu_addr") or "")) == norm_ecu_addr
                                ]
                                if exact_hits:
                                    entry["opencafdmap_dtc_hits"] = exact_hits[:2]
                                    if not has_direct_desc:
                                        first_hit = exact_hits[0]
                                        primary_desc = str(
                                            first_hit.get("primary_en")
                                            or first_hit.get("primary_de")
                                            or ""
                                        ).strip()
                                        if primary_desc:
                                            entry["description"] = primary_desc
                                            entry["description_source"] = "opencafdmap_dtc"
                                else:
                                    # P1-43: Cross-ECU global matches are suggestions only; never assign to description.
                                    global_hit = ocm_store.lookup_dtc(code_hex, limit=5)
                                    g_hits = list(global_hit.get("hits") or []) if isinstance(global_hit, dict) and global_hit.get("ok") else []
                                    if g_hits:
                                        entry["description_suggestions"] = [
                                            {
                                                "ecu_addr": h.get("ecu_addr"),
                                                "module_en": h.get("module_en", ""),
                                                "module_de": h.get("module_de", ""),
                                                "primary_en": h.get("primary_en", ""),
                                                "primary_de": h.get("primary_de", ""),
                                                "source": "opencafdmap_dtc",
                                                "ecu_match": False,
                                            }
                                            for h in g_hits[:5]
                                            if isinstance(h, dict)
                                        ]
                            else:
                                # P1-43: Unknown ECU address — mark uncertainty and store global hits only as suggestions.
                                global_hit = ocm_store.lookup_dtc(code_hex, limit=5)
                                g_hits = list(global_hit.get("hits") or []) if isinstance(global_hit, dict) and global_hit.get("ok") else []
                                if g_hits:
                                    entry["description_suggestions"] = [
                                        {
                                            "ecu_addr": h.get("ecu_addr"),
                                            "module_en": h.get("module_en", ""),
                                            "module_de": h.get("module_de", ""),
                                            "primary_en": h.get("primary_en", ""),
                                            "primary_de": h.get("primary_de", ""),
                                            "source": "opencafdmap_dtc",
                                            "ecu_match": None,
                                        }
                                        for h in g_hits[:5]
                                        if isinstance(h, dict)
                                    ]
                                if not has_direct_desc:
                                    entry["description_uncertain"] = True
                                    entry["description_uncertainty_reason"] = "unknown_ecu_address"
                        except Exception:  # noqa: BLE001
                            pass
                ecu_faults.append(entry)

            obs_record: dict[str, Any] = {
                "group": sgbd,
                "sgbd": real_prg or sgbd,
                "status": "partial" if fs_partial_loss else "complete",
                "ok": True,
                "partial_loss": bool(fs_partial_loss),
                "partial_reasons": list(fs_partial_reasons),
                "error": "partial_worker_read_loss" if fs_partial_loss else "",
                "fault_codes": [str(f.get("fault_hex") or "") for f in ecu_faults if f.get("fault_hex")],
                "fault_count": len(ecu_faults),
            }

            if run_ident and ecu_id_key is not None and ecu_id_key in failed_ecu_identities:
                prev_idx = failed_ecu_identities[ecu_id_key]
                prev_entry = ecus[prev_idx]
                prev_obs = list(prev_entry.extra.get("dtc_observations") or [])
                prev_obs.append(obs_record)
                skipped_alias_count += 1
                if fs_partial_loss:
                    # Merge newly decoded faults into the existing ECU entry without duplicating physical ECU or faults.
                    existing_keys = {
                        (str(f.get("fault_hex") or "").upper(), str(f.get("raw_code") or ""), bool(f.get("unparsed_dtc")))
                        for f in prev_entry.faults
                    }
                    for ef in ecu_faults:
                        fk = (str(ef.get("fault_hex") or "").upper(), str(ef.get("raw_code") or ""), bool(ef.get("unparsed_dtc")))
                        if fk not in existing_keys:
                            existing_keys.add(fk)
                            prev_entry.faults.append(ef)
                            faults_summary.append(ef)
                    prev_entry.fs_lesen = fs_res
                    prev_entry.dtc_read_ok = False
                    prev_entry.dtc_read_error = "partial_worker_read_loss"
                    prev_entry.extra["dtc_observations"] = prev_obs
                    extra_warnings.append(
                        f"Partial EDIABAS result loss during FS_LESEN on {real_prg or sgbd} ({', '.join(fs_partial_reasons)})."
                    )
                else:
                    # Complete read resolves current state while preserving observation history without duplicating faults.
                    failed_ecu_identities.pop(ecu_id_key, None)
                    seen_ecu_identities.add(ecu_id_key)
                    prev_name = prev_entry.sgbd
                    if prev_entry.faults:
                        prev_fault_ids = {id(f) for f in prev_entry.faults}
                        faults_summary = [f for f in faults_summary if id(f) not in prev_fault_ids]
                    prev_entry.group = sgbd
                    prev_entry.sgbd = real_prg or sgbd
                    prev_entry.ident = ident_res
                    prev_entry.fs_lesen = fs_res
                    prev_entry.dtc_read_ok = True
                    prev_entry.dtc_read_error = ""
                    prev_entry.faults = ecu_faults
                    prev_entry.extra.update(hook_extra)
                    prev_entry.extra["dtc_observations"] = prev_obs
                    prev_entry.extra["resolved_by_alias"] = sgbd
                    faults_summary.extend(ecu_faults)
                    dtc_reads_failed = max(0, dtc_reads_failed - 1)
                    if prev_name in dtc_failed_ecus:
                        dtc_failed_ecus.remove(prev_name)
                    dtc_reads_ok += 1
            else:
                if not run_ident:
                    responding += 1
                elif ecu_id_key is not None:
                    if not fs_partial_loss:
                        seen_ecu_identities.add(ecu_id_key)
                    else:
                        failed_ecu_identities[ecu_id_key] = len(ecus)
                if fs_partial_loss:
                    dtc_reads_failed += 1
                    dtc_failed_ecus.append(real_prg or sgbd)
                    extra_warnings.append(
                        f"Partial EDIABAS result loss during FS_LESEN on {real_prg or sgbd} ({', '.join(fs_partial_reasons)})."
                    )
                else:
                    dtc_reads_ok += 1
                faults_summary.extend(ecu_faults)
                entry_extra = dict(hook_extra)
                entry_extra["dtc_observations"] = [obs_record]
                ecus.append(
                    EcuScanEntry(
                        group=sgbd,
                        sgbd=real_prg or sgbd,
                        responding=True,
                        ident=ident_res,
                        fs_lesen=fs_res,
                        dtc_read_ok=not fs_partial_loss,
                        dtc_read_error="partial_worker_read_loss" if fs_partial_loss else "",
                        faults=ecu_faults,
                        extra=entry_extra,
                    )
                )

        # On pure BEVs (no ICE engine, e.g. i3/i4/iX/iX1/CE 04), g_motor/g_mrmot cleanly returns IFH-0009 while HV ECUs respond.
        has_ev_drive = any(
            e.responding and e.group.strip().lower() in ("g_eme", "g_eme2", "g_sme", "g_mrsme")
            for e in ecus
        )
        if has_ev_drive:
            for e in ecus:
                if (
                    not e.responding
                    and e.group.strip().lower() in ("g_motor", "g_mrmot")
                    and is_ecu_not_fitted_response(e.ident)
                ):
                    skipped_optional_unfitted_count += 1

        # SP21/SP25 vs F/G gateway mutual exclusivity:
        # - On F/G with FEM/BDC/CAS4 (0x40), g_cas responds and unfitted g_zgw cleanly returns IFH-0009.
        # - On SP21/SP25 with BCP_SP21 (0x10), g_zgw responds as bcp*/ipb* and unfitted g_cas cleanly returns IFH-0009.
        has_g_cas = any(e.responding and e.group.strip().lower() == "g_cas" for e in ecus)
        has_sp21_bcp_gw = any(
            e.responding
            and e.group.strip().lower() == "g_zgw"
            and (e.sgbd or "").strip().lower().startswith(("bcp", "ipb"))
            for e in ecus
        )
        if has_g_cas:
            for e in ecus:
                if not e.responding and e.group.strip().lower() == "g_zgw" and is_ecu_not_fitted_response(e.ident):
                    skipped_optional_unfitted_count += 1
        if has_sp21_bcp_gw:
            for e in ecus:
                if not e.responding and e.group.strip().lower() == "g_cas" and is_ecu_not_fitted_response(e.ident):
                    skipped_optional_unfitted_count += 1

        # Pre-CAS DS2 E-series (E36/E38/E39/E46/E52/E53/E83/E85/E86) & R50/R52/R53 have no d_cas:
        # when d_motor plus another core E-series ECU responds cleanly, treat unfitted IFH-0009 d_cas as optional.
        has_eseries_core_no_cas = (
            any(e.responding and e.group.strip().lower() == "d_motor" for e in ecus)
            and any(e.responding and e.group.strip().lower() in ("d_kombi", "d_dsc", "d_airbag", "d_klima") for e in ecus)
        )
        if has_eseries_core_no_cas:
            for e in ecus:
                if not e.responding and e.group.strip().lower() == "d_cas" and is_ecu_not_fitted_response(e.ident):
                    skipped_optional_unfitted_count += 1

        raw_probed = max(0, len(targets) - skipped_alias_count)
        min_needed_for_optional_skip = min(2, raw_probed) if raw_probed > 0 else 1
        effective_probed = (
            max(responding, raw_probed - skipped_optional_unfitted_count)
            if responding >= min_needed_for_optional_skip
            else raw_probed
        )
        comp = compute_scan_completeness(
            probed=effective_probed,
            responding=responding,
            dtc_reads_ok=dtc_reads_ok,
            dtc_reads_failed=dtc_reads_failed,
            dtc_failed_ecus=dtc_failed_ecus,
            read_dtcs=read_dtcs,
        )
        all_warnings = list(comp["warnings"]) + extra_warnings
        scan_status = comp["scan_status"]
        partial_scan = comp["partial_scan"]
        if ident_transport_errors > 0:
            all_warnings.append(
                f"EDIABAS IDENT suffered {ident_transport_errors} transport/timeout error(s); vehicle scan is INCOMPLETE."
            )
        if (budget_exceeded or ident_partial_loss or ident_transport_errors > 0) and scan_status == "complete":
            scan_status = "partial"
            partial_scan = True

        return ScanSummary(
            ok=bool(comp["ok"]),
            init_ok=True,
            init_result=init_res,
            probed_ecus=comp["probed_ecus"],
            responding_ecus=comp["responding_ecus"],
            dtc_reads_ok=comp["dtc_reads_ok"],
            dtc_reads_failed=comp["dtc_reads_failed"],
            dtc_failed_ecus=comp["dtc_failed_ecus"],
            dtc_scan_complete=comp["dtc_scan_complete"] and not budget_exceeded and not ident_partial_loss and ident_transport_errors == 0,
            coverage_ratio=comp["coverage_ratio"],
            scan_status=scan_status,
            partial_scan=partial_scan,
            discovered_ecus=discovered,
            ecus=ecus,
            faults_summary=faults_summary,
            warnings=all_warnings,
            budget_exceeded=budget_exceeded,
            elapsed_s=round(time.monotonic() - t0, 3),
            partial_detail_frames=partial_detail_frames,
        )
