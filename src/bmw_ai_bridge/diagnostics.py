from __future__ import annotations

import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from .arbiter import UnresolvedExecutionError
from .mcp_helpers import extract_first_value, parse_all_dtc_hex_candidates, parse_dtc_hex

COMPLETE_COVERAGE_THRESHOLD: float = 0.85

# Mutually-exclusive drivetrain / optional equipment groups that legitimately return clean IFH-0009
# on healthy BMWs (e.g., 4-cyl ICE has no g_motor2/g_sme/g_eme/g_eme2; 6MT has no g_egs/d_egs).
OPTIONAL_MUTUALLY_EXCLUSIVE_GROUPS: frozenset[str] = frozenset({
    "g_motor2", "d_motor2", "g_sme", "g_eme", "g_eme2", "g_mrsme", "g_ccu", "g_kle",
    "g_egs", "d_egs", "g_lmv", "g_frm", "g_pdc", "g_pma", "g_icmql", "g_sas",
    "g_hkfm", "g_fas", "g_kafas", "g_trsvc", "g_iccam", "g_amp", "g_asd",
    "g_tcb", "g_atm", "g_ecall", "g_lhm_l", "g_lhm_r",
    "g_fzd", "g_smfa", "g_smbf", "g_vdp", "g_edc", "g_hkl",
    "d_zgm", "d_mmi", "d_lmv", "d_pdc", "d_frm", "d_amp", "d_tcb", "d_fzd", "d_smfa", "d_smbf",
    "g_mrzgw", "g_mrobc", "g_mresa", "g_mrdwa", "g_mrrdc", "g_mrtpm", "g_mrsaf", "g_mrslz", "g_mrbca", "g_mrbco",
})

_FS_LESEN_META_KEYS: frozenset[str] = frozenset({
    "JOB_STATUS", "VARIANTE", "ECU_SGBD", "SAETZE", "SET", "F_VERSION", "_REQUEST", "_RESPONSE",
})


def is_zero_fault_placeholder(val: Any) -> bool:
    """True when an FS_LESEN field value is a pure zero placeholder (0, 0x00, '00 00 00')."""
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return float(val) == 0.0
    sv = re.sub(r"\s+", "", str(val).strip().lower())
    if sv.startswith("0x"):
        sv = sv[2:]
    return bool(sv) and set(sv) == {"0"}


def extract_unparsed_fault_fields(row: dict[str, Any]) -> dict[str, Any]:
    """Returns non-metadata, non-zero fault-like keys on an FS_LESEN row where parse_dtc_hex returned empty."""
    row_u = {str(k).upper(): v for k, v in row.items()}
    return {
        k: v
        for k, v in row_u.items()
        if k not in _FS_LESEN_META_KEYS
        and v not in (None, "")
        and (k.startswith("F_") or "ORT" in k or "DTC" in k or "FAULT" in k or "FEHLER" in k)
        and not is_zero_fault_placeholder(v)
    }


def is_ecu_transport_error(res: Any) -> bool:
    """True when an EDIABAS response indicates a transport/timeout/bus error rather than a clean not-fitted ECU (#684, #686)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    if res.get("timed_out") is True or res.get("process_left_running") is True:
        return True
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return any(
        tok in err
        for tok in ("TIMEOUT", "TIMED OUT", "IFH-0003", "IFH-0006", "IFH-0010", "IFH-0018", "SYS-", "NET-", "BIP-", "APIBUSY", "DETACHED")
    )


def is_ecu_not_fitted_response(res: Any) -> bool:
    """True when EDIABAS reports a clean IFH-0009 / ECU-not-fitted response without transport/timeout failure (#686, #687)."""
    if not isinstance(res, dict) or res.get("ok"):
        return False
    if is_ecu_transport_error(res):
        return False
    err = f"{res.get('error_text') or ''} {res.get('error') or ''}".upper()
    return bool(re.search(r"\bIFH-0009\b", err)) or ("NO RESPONSE FROM CONTROLUNIT" in err)

CheckStatus = Literal["OK", "WARN", "FAIL", "UNAVAILABLE"]
AuditVerdict = Literal["HIGH_RISK", "REVIEW", "PASS", "INCOMPLETE"]


def is_unresolved_response(res: Any) -> bool:
    """Single source of truth for detecting UNKNOWN / detached / left-running live execution outcomes."""
    if not isinstance(res, dict):
        return False
    ec = str(res.get("error_code") or "").strip().upper()
    return (
        res.get("process_left_running") is True
        or res.get("detach_worker") is True
        or res.get("bus_latched_unresolved") is True
        or (res.get("timed_out") is True and res.get("process_left_running") is not False)
        or str(res.get("execution_state") or "").strip().upper() == "UNKNOWN"
        or ec == "ERR_EXECUTION_STATE_UNKNOWN"
        or (ec == "ERR_WORKER_TIMEOUT" and res.get("process_left_running") is not False)
    )


def expand_powertrain_groups(
    groups: list[str],
    *,
    is_eseries: bool = False,
    is_motorrad: bool = False,
) -> list[str]:
    """Ensures dual-DME (g_motor2/d_motor2) and EV/PHEV (g_sme/g_eme/g_eme2) groups are canonically present."""
    out: list[str] = []
    seen: set[str] = set()
    for g in groups:
        gl = str(g or "").strip().lower()
        if gl and gl not in seen:
            out.append(gl)
            seen.add(gl)
    if is_motorrad:
        extras = ["g_mrmot", "g_mrsme"]
    elif is_eseries:
        extras = ["d_motor", "d_motor2"]
    else:
        extras = ["g_motor", "g_motor2", "g_sme", "g_eme", "g_eme2"]
    for ex in extras:
        if ex not in seen:
            out.append(ex)
            seen.add(ex)
    return out


def compute_scan_completeness(
    *,
    probed: int,
    responding: int,
    dtc_reads_ok: int,
    dtc_reads_failed: int,
    dtc_failed_ecus: list[str],
    coverage_threshold: float = COMPLETE_COVERAGE_THRESHOLD,
    read_dtcs: bool = True,
) -> dict[str, Any]:
    """Single canonical formula for scan completeness (85% threshold for 'complete', fail-closed on FS_LESEN failures)."""
    coverage_ratio = round(responding / probed, 3) if probed > 0 else 0.0
    min_ok_ecus = min(2, probed) if probed > 0 else 1
    min_complete_ecus = max(2, math.ceil(probed * coverage_threshold)) if probed >= 4 else probed
    warnings: list[str] = []

    if responding >= min_ok_ecus:
        if read_dtcs and dtc_reads_ok == 0:
            scan_status = "dtc_read_failed"
            ok = False
            warnings.append(
                f"FS_LESEN failed on ALL {responding} responding ECU(s) ({dtc_failed_ecus}); fault memory could NOT be verified."
            )
        elif read_dtcs and dtc_reads_failed > 0:
            scan_status = "partial_dtc_errors"
            ok = True
            attempted = max(responding, dtc_reads_ok + dtc_reads_failed)
            warnings.append(
                f"FS_LESEN failed on {dtc_reads_failed}/{attempted} ECU(s) ({dtc_failed_ecus}); fault summary is INCOMPLETE."
            )
        else:
            is_complete_cov = (probed == 0) or (responding >= min_complete_ecus)
            scan_status = "complete" if is_complete_cov else "partial"
            ok = True
            if not is_complete_cov:
                warnings.append(
                    f"Partial vehicle health scan: {responding}/{probed} probed ECU(s) responded "
                    f"(coverage {coverage_ratio:.0%}, <{int(round(coverage_threshold * 100))}% threshold for 'complete')."
                )
    elif responding > 0:
        scan_status = "dtc_read_failed" if (read_dtcs and dtc_reads_ok == 0) else "incomplete"
        ok = False
        warnings.append(
            f"Incomplete vehicle health scan: only {responding}/{probed} ECU(s) responded (minimum {min_ok_ecus} required for ok=True)."
        )
        if dtc_reads_failed > 0:
            attempted_inc = max(responding, dtc_reads_ok + dtc_reads_failed)
            warnings.append(
                f"FS_LESEN failed on {dtc_reads_failed}/{attempted_inc} ECU(s) ({dtc_failed_ecus})."
            )
    else:
        scan_status = "failed"
        ok = False

    return {
        "ok": ok,
        "probed_ecus": probed,
        "responding_ecus": responding,
        "dtc_reads_ok": dtc_reads_ok,
        "dtc_reads_failed": dtc_reads_failed,
        "dtc_failed_ecus": list(dtc_failed_ecus),
        "dtc_scan_complete": bool(read_dtcs and ok and scan_status == "complete" and dtc_reads_ok > 0 and dtc_reads_failed == 0),
        "coverage_ratio": coverage_ratio,
        "scan_status": scan_status,
        "partial_scan": (responding > 0) and (scan_status != "complete"),
        "warnings": warnings,
    }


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
        latch_fn: Callable[[dict[str, Any], str], dict[str, Any] | None] | None = None,
    ) -> None:
        self._ista_net = ista_net
        self._ista_kb = ista_kb
        self._latch_fn = latch_fn

    def _call_checked(self, op_tag: str, cmd: str, params: dict[str, Any], *, deadline: float | None = None) -> dict[str, Any]:
        call_params = dict(params)
        call_kwargs: dict[str, Any] = {}
        if deadline is not None:
            rem_s = max(1.0, deadline - time.monotonic())
            call_kwargs["timeout_s"] = min(60.0, rem_s)
            if cmd == "ediabas_job" and "timeout_ms" not in call_params:
                call_params["timeout_ms"] = int(min(60.0, rem_s) * 1000)
        try:
            res = self._ista_net.call(cmd, call_params, **call_kwargs)
        except TypeError:
            # Test fakes with signature `(cmd, params)` without `timeout_s`
            res = self._ista_net.call(cmd, params)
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
                init_budget_exceeded = deadline is not None and time.monotonic() >= deadline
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
                )

        ecus: list[EcuScanEntry] = []
        faults_summary: list[dict[str, Any]] = []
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
            if deadline is not None and time.monotonic() >= deadline:
                budget_exceeded = True
                extra_warnings.append(
                    f"Scan lease time budget ({max_duration_s:.0f}s) exceeded after {idx}/{len(targets)} ECU(s); remaining ECUs were not probed."
                )
                break

            real_prg = ""
            ident_res: dict[str, Any] | None = None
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
                ecu_id_key: tuple[str, str] | None = (real_prg, ecu_addr_raw) if (real_prg and ecu_addr_raw) else None
                raw_ident_vin = ""
                for _vk in (
                    "AIF_FG_NR_LANG",
                    "CPS_VIN17",
                    "FGNUMMER",
                    "STAT_FGNR17_WERT",
                    "FGNR17",
                    "VIN17",
                    "FAHRGESTELLNUMMER_LANG",
                    "FAHRGESTELLNUMMER",
                    "FGNR",
                    "FG_NR",
                    "VIN",
                    "FAHRGESTELL",
                    "CPS_VIN7",
                    "AIF_FG_NR",
                    "ID_FGN",
                ):
                    _cand_v = str(extract_first_value(ident_res, (_vk,)) or "").strip().upper()
                    if not _cand_v or len(set(_cand_v)) <= 1:
                        continue
                    if len(_cand_v) == 18 and re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", _cand_v[:17]) and len(set(_cand_v[:17])) > 1:
                        _cand_v = _cand_v[:17]
                    # Strip 10-char placeholder padding around 7-char BMW short VINs (e.g. '00000000005E12345')
                    if len(_cand_v) == 17 and set(_cand_v[:10]) <= set("0FXYZ"):
                        _tail7 = _cand_v[10:]
                        if re.fullmatch(r"[A-HJ-NPR-Z0-9]{7}", _tail7) and len(set(_tail7)) > 1:
                            if not raw_ident_vin:
                                raw_ident_vin = _tail7
                            continue
                    if len(_cand_v) == 17 and re.fullmatch(r"[A-HJ-NPR-Z0-9]{17}", _cand_v) and len(set(_cand_v)) > 1:
                        raw_ident_vin = _cand_v
                        break
                    if len(_cand_v) == 7 and re.fullmatch(r"[A-HJ-NPR-Z0-9]{7}", _cand_v) and not raw_ident_vin:
                        raw_ident_vin = _cand_v
                # Deduplicate alias targets ONLY when an earlier alias already completed cleanly for the exact same physical ECU (#483, #484)
                # Still forward any newly observed or conflicting IDENT VIN to on_ident_hook so VIN mismatch checks never miss it (#497 [P1]).
                if ecu_id_key is not None and ecu_id_key in seen_ecu_identities:
                    discovered[sgbd.lower()] = real_prg
                    prev_vins = seen_ecu_vins.setdefault(ecu_id_key, set())
                    if raw_ident_vin and raw_ident_vin not in prev_vins:
                        prev_vins.add(raw_ident_vin)
                        if on_ident_hook is not None:
                            on_ident_hook(sgbd, real_prg, ident_res)
                    skipped_alias_count += 1
                    continue
                if ecu_id_key is not None and raw_ident_vin:
                    seen_ecu_vins.setdefault(ecu_id_key, set()).add(raw_ident_vin)
                if (
                    ident_res.get("partial_ecu_errors")
                    or ident_res.get("binary_truncated")
                    or int(ident_res.get("unread_sets_count") or 0) > 0
                    or int(ident_res.get("unread_fields_count") or 0) > 0
                ):
                    ident_partial_loss = True
                    extra_warnings.append(
                        f"Partial EDIABAS result loss during IDENT on {real_prg or sgbd} "
                        f"(unread_sets={ident_res.get('unread_sets_count', 0)}, unread_fields={ident_res.get('unread_fields_count', 0)}, binary_truncated={bool(ident_res.get('binary_truncated'))})."
                    )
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

            if deadline is not None and time.monotonic() >= deadline:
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
            fs_partial_loss = bool(
                fs_res.get("partial_ecu_errors")
                or fs_res.get("binary_truncated")
                or int(fs_res.get("unread_sets_count") or 0) > 0
                or int(fs_res.get("unread_fields_count") or 0) > 0
            )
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
                    skipped_alias_count += 1
                    continue
                dtc_reads_failed += 1
                dtc_failed_ecus.append(real_prg or sgbd)
                if ecu_id_key is not None:
                    failed_ecu_identities[ecu_id_key] = len(ecus)
                ecus.append(
                    EcuScanEntry(
                        group=sgbd,
                        sgbd=real_prg or sgbd,
                        responding=True,
                        ident=ident_res,
                        fs_lesen=fs_res,
                        dtc_read_ok=False,
                        dtc_read_error=str(fs_res.get("error_text") or fs_res.get("error") or "FS_LESEN failed"),
                        extra=hook_extra,
                    )
                )
                continue

            if not run_ident:
                responding += 1
            elif ecu_id_key is not None:
                if fs_partial_loss and ecu_id_key in failed_ecu_identities:
                    # Earlier alias already recorded failure/partial loss for this ECU; do not duplicate (#500)
                    skipped_alias_count += 1
                    continue
                if not fs_partial_loss and ecu_id_key in failed_ecu_identities:
                    # Fallback alias succeeded cleanly after earlier alias failed or had partial loss (#484, #500): supersede the failed/partial entry
                    prev_idx = failed_ecu_identities.pop(ecu_id_key)
                    prev_entry = ecus.pop(prev_idx)
                    prev_name = prev_entry.sgbd
                    if prev_entry.faults:
                        prev_fault_ids = {id(f) for f in prev_entry.faults}
                        faults_summary = [f for f in faults_summary if id(f) not in prev_fault_ids]
                    for fk, fidx in list(failed_ecu_identities.items()):
                        if fidx > prev_idx:
                            failed_ecu_identities[fk] = fidx - 1
                    dtc_reads_failed = max(0, dtc_reads_failed - 1)
                    if prev_name in dtc_failed_ecus:
                        dtc_failed_ecus.remove(prev_name)
                    skipped_alias_count += 1
                if not fs_partial_loss:
                    seen_ecu_identities.add(ecu_id_key)
                else:
                    failed_ecu_identities[ecu_id_key] = len(ecus)
            if fs_partial_loss:
                dtc_reads_failed += 1
                dtc_failed_ecus.append(real_prg or sgbd)
                extra_warnings.append(
                    f"Partial EDIABAS result loss during FS_LESEN on {real_prg or sgbd} "
                    f"(unread_sets={fs_res.get('unread_sets_count', 0)}, unread_fields={fs_res.get('unread_fields_count', 0)}, binary_truncated={bool(fs_res.get('binary_truncated'))})."
                )
            else:
                dtc_reads_ok += 1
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
                    faults_summary.append(unparsed_entry)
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
                    if deadline is not None and time.monotonic() >= deadline:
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
                ecu_faults.append(entry)
                faults_summary.append(entry)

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
                    extra=hook_extra,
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
        )


@dataclass(frozen=True)
class AuditCheck:
    name: str
    status: CheckStatus
    message: str = ""
    required_for_pass: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "required_for_pass": self.required_for_pass,
        }


class AuditVerdictBuilder:
    """Fail-closed forensic audit verdict aggregator.

    Mathematical by-construction invariant:
      `verdict == "PASS"` is IMPOSSIBLE unless:
        1. `vehicle_responded` is True
        2. `red_flags` is empty (no FAIL checks)
        3. `warnings` is empty (no WARN or UNAVAILABLE checks)
        4. At least ONE `required_for_pass=True` check was recorded
        5. EVERY `required_for_pass=True` check AND every declared `required_checks` name
           was explicitly recorded with `status == "OK"` (omitted branches CANNOT slip into PASS!)
    """

    def __init__(self, *, required_checks: list[str] | tuple[str, ...] | None = None) -> None:
        self._checks: list[AuditCheck] = []
        self._red_flags: list[str] = []
        self._warnings: list[str] = []
        self._expected_required: list[str] = list(dict.fromkeys(str(c).strip() for c in (required_checks or []) if str(c).strip()))

    def add_required(self, *names: str) -> None:
        """Declares additional mandatory check names that MUST be explicitly recorded as OK before PASS is allowed."""
        for n in names:
            ns = str(n or "").strip()
            if ns and ns not in self._expected_required:
                self._expected_required.append(ns)

    def ok(self, name: str, message: str = "", *, required_for_pass: bool = True) -> None:
        self._checks.append(AuditCheck(name=name, status="OK", message=message, required_for_pass=required_for_pass))

    def warn(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' reported a warning."
        self._checks.append(AuditCheck(name=name, status="WARN", message=eff_msg, required_for_pass=required_for_pass))
        self._warnings.append(eff_msg)

    def unavailable(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' was unavailable."
        self._checks.append(AuditCheck(name=name, status="UNAVAILABLE", message=eff_msg, required_for_pass=required_for_pass))
        self._warnings.append(eff_msg)

    def fail(self, name: str, message: str, *, required_for_pass: bool = True) -> None:
        eff_msg = message or f"Audit check '{name}' failed."
        self._checks.append(AuditCheck(name=name, status="FAIL", message=eff_msg, required_for_pass=required_for_pass))
        self._red_flags.append(eff_msg)

    def require(
        self,
        name: str,
        passed: bool,
        *,
        ok_message: str = "",
        fail_message: str = "",
        is_red_flag: bool = False,
        unavailable_on_fail: bool = False,
    ) -> None:
        if passed:
            self.ok(name, ok_message, required_for_pass=True)
        elif is_red_flag:
            self.fail(name, fail_message, required_for_pass=True)
        elif unavailable_on_fail:
            self.unavailable(name, fail_message, required_for_pass=True)
        else:
            self.warn(name, fail_message, required_for_pass=True)

    @property
    def red_flags(self) -> list[str]:
        return list(self._red_flags)

    @property
    def warnings(self) -> list[str]:
        return list(self._warnings)

    def build(self, *, vehicle_responded: bool = True) -> dict[str, Any]:
        checks = list(self._checks)
        red_flags = list(self._red_flags)
        warnings = list(self._warnings)

        # Fail-closed enforcement: any declared mandatory check omitted by skipped `if` branches (or marked non-required) becomes UNAVAILABLE!
        recorded_required_names = {c.name for c in checks if c.required_for_pass}
        if vehicle_responded:
            for req_name in self._expected_required:
                if req_name not in recorded_required_names:
                    msg = f"Mandatory audit check '{req_name}' was not completed; refusing to emit PASS (fail-closed)."
                    checks.append(AuditCheck(name=req_name, status="UNAVAILABLE", message=msg, required_for_pass=True))
                    warnings.append(msg)

        req_checks = [c for c in checks if c.required_for_pass]
        unmet_required = [c for c in req_checks if c.status != "OK"]

        verdict: AuditVerdict
        if red_flags:
            verdict = "HIGH_RISK"
        elif not vehicle_responded:
            verdict = "INCOMPLETE"
        elif warnings:
            verdict = "REVIEW"
        elif req_checks and not unmet_required:
            verdict = "PASS"
        else:
            verdict = "INCOMPLETE"
            if not req_checks:
                warnings.append("No required audit checks were completed; refusing to emit PASS (fail-closed).")
            elif unmet_required:
                names = [c.name for c in unmet_required]
                warnings.append(f"Required audit check(s) not OK ({names}); refusing to emit PASS (fail-closed).")

        return {
            "verdict": verdict,
            "red_flags": red_flags,
            "warnings": warnings,
            "audit_checks": [c.to_dict() for c in checks],
            "required_checks_total": len(req_checks),
            "required_checks_ok": sum(1 for c in req_checks if c.status == "OK"),
        }
